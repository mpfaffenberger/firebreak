"""DPDK multi-queue pump adapter: ``LivePath`` pump over a DPDK queue port.

``firebreak.dpdkqueue`` models a DPDK port with several RX/TX queues sharing
one mbuf pool: ``DpdkQueueSource`` bursts ready descriptors round-robin and
``DpdkQueueVerdictSink`` enforces decisions with queue affinity. This module
glues that port to ``firebreak.livepath.LivePath`` as a direct pump adapter,
the DPDK counterpart of ``firebreak.xdpadapter``:

- Each adapter round calls ``source.receive(batch_size)`` (which polls TX,
  delivers pending frames to their RSS queues, and bursts ready descriptors),
  applies any staged rule reload that has become due at the adapter batch
  boundary, submits the batch to the live path (draining and retrying while
  ``LivePath.submit`` reports backpressure), and drains the path right away so
  every pass decision enters its queue-affine TX ring and every drop frees its
  mbuf chain. In-flight ownership therefore stays bounded by one batch.
- ``reloads`` (``(packet_index, ruleset, source)`` entries) are applied in
  index order, mirroring ``livepath.run_live`` and ``xdpadapter.run_xdp_adapter``.
  Decisions queued before a reload are drained first so they keep the policy
  generation that produced them. Multi-queue RX poll order need not match pcap
  order, so a reload becomes due once the highest frame index received so far
  reaches it; the whole batch containing that frame uses the newest rules.
- The loop stops when the source is exhausted, when ``max_polls`` receives
  have run, or when a receive returns no frames while frames are still pending
  (a stalled port, reported as ``stopped_by='stalled'`` instead of spinning).
  A final drain emits the remaining decisions and every TX queue is polled
  through the simulated peer so transmitted mbufs return to the shared pool.

No DPDK/EAL calls or real NIC queues are touched: ``DpdkQueuePeer`` stands in
for the PMD, so the adapter runs offline on any host, including the Windows
RTX 3090 host. See docs/dpdk-adapter.md.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from .dpdkqueue import DpdkQueueSource, DpdkQueueVerdictSink
from .livepath import LiveDecision, LivePath
from .rules import RuleSet

DEFAULT_ADAPTER_BATCH_SIZE = 256


def _positive_int(name: str, value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an integer, got {value!r}")
    if value < 1:
        raise ValueError(f"{name} must be at least 1, got {value}")
    return value


def _validate_reloads(
    reloads: Sequence[tuple[int, RuleSet, str | None]] | None,
) -> list[tuple[int, RuleSet, str | None]]:
    pending: list[tuple[int, RuleSet, str | None]] = []
    for entry in reloads or ():
        try:
            index, ruleset, source = entry
        except (TypeError, ValueError) as exc:
            raise ValueError(
                "each reload must be (packet_index, ruleset, source)"
            ) from exc
        if isinstance(index, bool) or not isinstance(index, int):
            raise ValueError(
                f"reload index must be an integer, got {index!r}"
            )
        if index < 0:
            raise ValueError(
                f"reload index must be non-negative, got {index}"
            )
        pending.append((index, ruleset, source))
    pending.sort(key=lambda item: item[0])
    return pending


class DpdkPumpAdapter:
    """Batch pump driving ``LivePath`` over a multi-queue DPDK port.

    Each round receives up to ``batch_size`` frames from ``source``, applies
    due staged rule reloads at the batch boundary, submits the batch to
    ``path`` (draining and retrying under backpressure), and drains the path
    into ``sink`` so mbufs are recycled after every batch. ``max_polls=None``
    runs until ``source.exhausted``; a positive bound stops after that many
    receives even if frames remain.

    ``run`` returns every decision in enforcement order and can be called only
    once. ``stats`` returns the flat ``dpdk_adapter_*`` counters used by
    telemetry, and ``to_dict`` adds the stop reason, the ``max_polls`` bound,
    and the applied reload indexes for JSON reports.
    """

    def __init__(
        self,
        source: DpdkQueueSource,
        sink: DpdkQueueVerdictSink,
        path: LivePath,
        *,
        batch_size: int = DEFAULT_ADAPTER_BATCH_SIZE,
        max_polls: int | None = None,
        reloads: Sequence[tuple[int, RuleSet, str | None]] | None = None,
    ) -> None:
        if not isinstance(source, DpdkQueueSource):
            raise ValueError(
                f"expected DpdkQueueSource, got {type(source).__name__}"
            )
        if not isinstance(sink, DpdkQueueVerdictSink):
            raise ValueError(
                f"expected DpdkQueueVerdictSink, got {type(sink).__name__}"
            )
        if sink.source is not source:
            raise ValueError(
                "sink must wrap the source passed to DpdkPumpAdapter"
            )
        if not isinstance(path, LivePath):
            raise ValueError(f"expected LivePath, got {type(path).__name__}")
        _positive_int("batch_size", batch_size)
        if max_polls is not None:
            _positive_int("max_polls", max_polls)
        self.source = source
        self.sink = sink
        self.path = path
        self.batch_size = batch_size
        self.max_polls = max_polls
        self._pending = _validate_reloads(reloads)
        self._ran = False
        self.receives = 0
        self.frames_received = 0
        self.empty_receives = 0
        self.batches = 0
        self.submit_retries = 0
        self.reloads_applied = 0
        self.drained_decisions = 0
        self.tx_drained = 0
        self.applied_reload_indexes: list[int] = []
        self.stopped_by = "not-run"

    def run(self) -> list[LiveDecision]:
        """Pump the source through the live path until it stops."""
        if self._ran:
            raise RuntimeError("DpdkPumpAdapter.run() can only be called once")
        self._ran = True
        source = self.source
        sink = self.sink
        path = self.path
        decisions: list[LiveDecision] = []

        def emit(batch: list[LiveDecision]) -> None:
            for decision in batch:
                decisions.append(decision)
                self.drained_decisions += 1
                sink.emit(decision)

        stopped_by: str | None = None
        while not source.exhausted and (
            self.max_polls is None or self.receives < self.max_polls
        ):
            self.receives += 1
            frames = source.receive(self.batch_size)
            if not frames:
                self.empty_receives += 1
                if not source.exhausted:
                    if (
                        self.max_polls is not None
                        and self.receives >= self.max_polls
                    ):
                        stopped_by = "max_polls"
                    else:
                        stopped_by = "stalled"
                break
            self.frames_received += len(frames)
            self.batches += 1
            batch_max = max(frame.index for frame in frames)
            due: list[tuple[int, RuleSet, str | None]] = []
            while self._pending and self._pending[0][0] <= batch_max:
                due.append(self._pending.pop(0))
            if due:
                emit(path.drain())
                for index, ruleset, reload_source in due:
                    path.stage(ruleset, source=reload_source)
                    path.activate()
                    self.reloads_applied += 1
                    self.applied_reload_indexes.append(index)
            while not path.submit(frames):
                self.submit_retries += 1
                emit(path.drain())
            emit(path.drain())
        emit(path.drain())
        if stopped_by is None:
            if source.exhausted:
                stopped_by = "exhausted"
            else:
                stopped_by = "max_polls"
        self.stopped_by = stopped_by
        while True:
            drained = source.peer.poll_tx()
            if not drained:
                break
            self.tx_drained += drained
        if self._pending:
            frame_label = "frame" if self.frames_received == 1 else "frames"
            raise ValueError(
                f"reload index {self._pending[0][0]} is out of range for "
                f"{self.frames_received} received {frame_label}"
            )
        return decisions

    def stats(self) -> dict[str, Any]:
        """Return the flat ``dpdk_adapter_*`` counters for exports."""
        return {
            "dpdk_adapter_batch_size": self.batch_size,
            "dpdk_adapter_receives": self.receives,
            "dpdk_adapter_frames_received": self.frames_received,
            "dpdk_adapter_empty_receives": self.empty_receives,
            "dpdk_adapter_batches": self.batches,
            "dpdk_adapter_submit_retries": self.submit_retries,
            "dpdk_adapter_reloads_applied": self.reloads_applied,
            "dpdk_adapter_decisions": self.drained_decisions,
            "dpdk_adapter_tx_drained": self.tx_drained,
            "dpdk_adapter_frames_in_flight": self.source.in_flight,
            "dpdk_adapter_mbufs_in_use": self.source.port.pool.in_use,
            "dpdk_adapter_exhausted": self.source.exhausted,
            "dpdk_adapter_stalled": self.stopped_by == "stalled",
        }

    def to_dict(self) -> dict[str, Any]:
        """Return the adapter stats plus stop reason and reload summary."""
        return {
            **self.stats(),
            "dpdk_adapter_max_polls": self.max_polls,
            "dpdk_adapter_stopped_by": self.stopped_by,
            "dpdk_adapter_applied_reload_indexes": list(
                self.applied_reload_indexes
            ),
        }
