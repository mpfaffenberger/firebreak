"""DPDK runtime burst path: rte_eth_rx_burst/rte_eth_tx_burst adapters (Phase 4).

``firebreak.dpdkexec`` brings a modelled DPDK port up (EAL, mempool,
configure, queues, start) and its :class:`~firebreak.dpdkexec.DpdkRuntime`
boundary carries the runtime burst calls a real PMD performs after bring-up:
``rte_eth_rx_burst``, ``rte_eth_tx_burst``, TX completion drain, and
``rte_pktmbuf_free``. This module wires those calls into the ingestion
contract:

- :class:`DpdkBurstSource` is a ``FrameSource`` that bursts RX queues
  round-robin through ``runtime.eth_rx_burst(port_id, queue, nb_pkts)`` and
  tracks each in-flight frame's runtime mbuf handle and RX queue.
- :class:`DpdkBurstVerdictSink` is a ``VerdictSink`` that applies live
  decisions at the runtime boundary: ``pass`` sends the handle through
  ``runtime.eth_tx_burst`` on the queue-affine TX queue (draining completed
  TX and retrying once if the ring is full), ``drop`` frees the handle with
  ``runtime.pktmbuf_free``. Runtime failures and a still-full TX ring fail
  closed by freeing the handle and counting ``tx_full_drops`` or
  ``tx_error_drops``.
- :func:`pump_dpdk_burst` drives an :class:`~firebreak.ingest.IngestLoop`
  until the port has no pending frames and drains completed TX, and
  :func:`dpdk_burst_metrics` flattens source, sink, and runtime counters as
  ``dpdk_burst_*`` keys.

The simulated runtime implements the burst boundary over
:class:`firebreak.dpdkqueue.DpdkQueuePort` / ``DpdkQueuePeer`` built from
the bring-up plan's mempool and queue configuration, so the same adapter
code can later sit on a real Linux ``libdpdk`` runtime without changing the
ingestion path. See docs/dpdk-burst.md.
"""

from __future__ import annotations

from typing import Any

from .dpdkexec import DpdkBurstPacket, DpdkExecError, DpdkRuntime
from .ingest import IngestLoop
from .livepath import LiveDecision
from .pcap import RawFrame


def _check_positive(name: str, value: int) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(
            f"{name} must be a positive integer, got {value!r}"
        )


class DpdkBurstSource:
    """``FrameSource`` bursting through a DPDK runtime's eth_rx_burst calls.

    RX queues are polled round-robin starting after the queue that last
    returned frames, until ``max_frames`` are collected or every queue is
    empty. Each in-flight frame is recorded as ``(rx_queue, handle, length)``
    so the verdict sink can transmit or free the runtime mbuf handle.
    """

    def __init__(
        self, runtime: DpdkRuntime, port_id: int, *, rx_queues: int
    ) -> None:
        if (
            isinstance(port_id, bool)
            or not isinstance(port_id, int)
            or port_id < 0
        ):
            raise ValueError(
                f"port_id must be a non-negative integer, got {port_id!r}"
            )
        _check_positive("rx_queues", rx_queues)
        self.runtime = runtime
        self.port_id = port_id
        self.rx_queues = rx_queues
        self._in_flight: dict[int, tuple[int, int, int]] = {}
        self._next_queue = 0
        self.frames_received = 0
        self.frames_by_queue = [0] * rx_queues

    @property
    def in_flight(self) -> int:
        return len(self._in_flight)

    @property
    def exhausted(self) -> bool:
        return self.runtime.eth_rx_pending(self.port_id) == 0

    def receive(self, max_frames: int) -> list[RawFrame]:
        _check_positive("max_frames", max_frames)
        frames: list[RawFrame] = []
        remaining = max_frames
        start = self._next_queue
        while remaining > 0:
            progressed = False
            for offset in range(self.rx_queues):
                if remaining <= 0:
                    break
                queue = (start + offset) % self.rx_queues
                packets = self.runtime.eth_rx_burst(
                    self.port_id, queue, remaining
                )
                if not packets:
                    continue
                progressed = True
                remaining -= len(packets)
                self._next_queue = (queue + 1) % self.rx_queues
                for packet in packets:
                    frames.append(self._frame_for(packet, queue))
            if not progressed:
                break
            start = self._next_queue
        self.frames_received += len(frames)
        return frames

    def _frame_for(self, packet: DpdkBurstPacket, queue: int) -> RawFrame:
        if packet.index in self._in_flight:
            raise ValueError(
                f"frame index {packet.index} is already in flight; frame "
                "indexes must be unique while queued"
            )
        data = packet.data
        self._in_flight[packet.index] = (queue, packet.handle, len(data))
        self.frames_by_queue[queue] += 1
        return RawFrame(
            index=packet.index,
            ts_sec=packet.ts_sec,
            ts_frac=packet.ts_frac,
            ts_resolution=packet.ts_resolution,
            orig_len=packet.orig_len,
            data=data,
        )

    def take_in_flight(self, index: int) -> tuple[int, int, int] | None:
        """Remove and return ``(rx_queue, handle, length)`` for a frame."""
        return self._in_flight.pop(index, None)

    def metrics(self) -> dict[str, int]:
        return {
            "dpdk_burst_frames_received": self.frames_received,
            "dpdk_burst_frames_in_flight": len(self._in_flight),
        }


class DpdkBurstVerdictSink:
    """``VerdictSink`` applying decisions through runtime TX bursts.

    ``pass`` bursts the in-flight handle onto the queue-affine TX queue
    (``rx_queue % tx_queues``). If the TX ring is full, completed TX is
    drained through ``runtime.eth_tx_drain`` and the burst retried once; a
    still-full TX ring or a runtime error frees the handle fail-closed and
    counts ``tx_full_drops`` / ``tx_error_drops``. ``drop`` frees the handle
    immediately. Decisions with no in-flight frame are counted in
    ``unmatched_decisions`` and closed.
    """

    def __init__(
        self, source: DpdkBurstSource, *, tx_queues: int
    ) -> None:
        _check_positive("tx_queues", tx_queues)
        self.source = source
        self.runtime = source.runtime
        self.port_id = source.port_id
        self.tx_queues = tx_queues
        self.transmitted = 0
        self.transmitted_bytes = 0
        self.dropped_freed = 0
        self.tx_full_drops = 0
        self.tx_error_drops = 0
        self.unmatched_decisions = 0
        self.runtime_errors = 0
        self.free_errors = 0
        self.logged = 0
        self.marked = 0
        self.transmitted_by_queue = [0] * tx_queues
        self.dropped_by_rx_queue = [0] * source.rx_queues

    def emit(self, decision: LiveDecision) -> None:
        entry = self.source.take_in_flight(decision.index)
        if entry is None:
            self.unmatched_decisions += 1
            return
        rx_queue, handle, length = entry
        if decision.passed:
            tx_queue = rx_queue % self.tx_queues
            self._transmit(tx_queue, handle, length)
        else:
            self.dropped_freed += 1
            self.dropped_by_rx_queue[rx_queue] += 1
            self._free(handle)
        if decision.log:
            self.logged += 1
        if decision.mark:
            self.marked += 1

    def _transmit(self, tx_queue: int, handle: int, length: int) -> None:
        failed = False
        try:
            accepted = self.runtime.eth_tx_burst(
                self.port_id, tx_queue, [handle]
            )
        except DpdkExecError:
            accepted = 0
            failed = True
            self.runtime_errors += 1
        if accepted == 0 and not failed:
            try:
                self.runtime.eth_tx_drain(self.port_id)
                accepted = self.runtime.eth_tx_burst(
                    self.port_id, tx_queue, [handle]
                )
            except DpdkExecError:
                accepted = 0
                failed = True
                self.runtime_errors += 1
        if accepted == 1:
            self.transmitted += 1
            self.transmitted_by_queue[tx_queue] += 1
            self.transmitted_bytes += length
            return
        if accepted != 0:
            self.runtime_errors += 1
            failed = True
        if failed:
            self.tx_error_drops += 1
        else:
            self.tx_full_drops += 1
        self._free(handle)

    def _free(self, handle: int) -> None:
        try:
            freed = self.runtime.pktmbuf_free([handle])
        except DpdkExecError:
            self.free_errors += 1
            return
        if freed != 1:
            self.free_errors += 1

    def metrics(self) -> dict[str, int]:
        return {
            "dpdk_burst_enforced_passed": self.transmitted,
            "dpdk_burst_transmitted_bytes": self.transmitted_bytes,
            "dpdk_burst_enforced_dropped": self.dropped_freed,
            "dpdk_burst_tx_full_drops": self.tx_full_drops,
            "dpdk_burst_tx_error_drops": self.tx_error_drops,
            "dpdk_burst_unmatched_decisions": self.unmatched_decisions,
            "dpdk_burst_runtime_errors": self.runtime_errors,
            "dpdk_burst_free_errors": self.free_errors,
            "dpdk_burst_logged": self.logged,
            "dpdk_burst_marked": self.marked,
        }


def dpdk_burst_metrics(
    runtime: DpdkRuntime,
    source: DpdkBurstSource,
    sink: DpdkBurstVerdictSink,
) -> dict[str, Any]:
    """Flatten burst-path configuration, runtime, source and sink counters."""
    metrics: dict[str, Any] = {"dpdk_burst_port_id": source.port_id}
    for key, value in runtime.eth_burst_metrics(source.port_id).items():
        metrics[f"dpdk_burst_{key}"] = value
    metrics.update(source.metrics())
    metrics.update(sink.metrics())
    return metrics


def pump_dpdk_burst(
    loop: IngestLoop, source: DpdkBurstSource
) -> list[LiveDecision]:
    """Run ``loop`` until ``source`` is exhausted, then drain completed TX.

    ``IngestLoop.run`` returns when the source has no frames ready right now
    (for example while every pool mbuf is in flight). Each run drains the
    live path, so handles are transmitted or freed; the loop restarts until
    the runtime reports no pending frames. A pass that neither receives a
    frame nor frees an in-flight frame would stall forever, so it stops
    instead. Finally completed TX is drained so transmitted mbufs return to
    the pool.
    """
    decisions: list[LiveDecision] = []
    while True:
        before = source.frames_received
        decisions.extend(loop.run())
        if source.exhausted:
            break
        if source.frames_received == before and source.in_flight == 0:
            break
    while source.runtime.eth_tx_drain(source.port_id):
        pass
    return decisions


__all__ = [
    "DpdkBurstSource",
    "DpdkBurstVerdictSink",
    "dpdk_burst_metrics",
    "pump_dpdk_burst",
]
