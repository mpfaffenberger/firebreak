"""Multi-queue DPDK port reference model with RSS steering (Phase 4).

``firebreak.dpdk`` models a single-queue DPDK port: one RX ring and one TX
ring over a shared ``MbufPool``. Real DPDK ports expose several RX and TX
queues per port, steer each received frame to an RX queue with RSS (a
Toeplitz hash over the IPv4 5-tuple plus a redirection table, RETA), and
keep passed frames on a queue-affine TX queue. This module is the
platform-independent reference model for that layout:

- ``toeplitz_hash`` and ``RssConfig`` implement the 40-byte-key Toeplitz
  hash over the IPv4 5-tuple (source/destination address, source/destination
  port, protocol; absent ports hash as 0) and the RETA lookup
  ``reta[hash & (reta_size - 1)]``. Frames that are not parsed IPv4 frames
  fall back to RX queue 0 and are counted in ``rss_fallbacks``.
- ``DpdkQueuePort`` pairs one shared ``MbufPool`` with per-queue
  ``DpdkRxRing`` / ``DpdkTxRing`` descriptor rings and an RX-to-TX queue map
  (identity by default).
- ``DpdkQueuePeer`` is the simulated multi-queue PMD/NIC side: offered frames
  are steered to their RSS RX queue, delivered into that queue's RX ring from
  the shared pool, and TX descriptors on every queue are drained and their
  mbufs freed.
- ``DpdkQueueSource`` implements ``firebreak.ingest.FrameSource`` with a
  round-robin pull across RX queues and per-frame in-flight ownership
  recorded as ``(mbuf, length, rx_queue)``.
- ``DpdkQueueVerdictSink`` implements ``firebreak.ingest.VerdictSink``: a
  ``pass`` decision bursts the mbuf onto the TX queue mapped from the frame's
  RX queue (draining queued TX and retrying once if that ring is full), a
  ``drop`` frees the mbuf, and a still-full TX ring fails closed by freeing
  the mbuf and counting ``tx_full_drops``.

``firebreak dpdk-mq-replay`` replays a pcap through this path against the CPU
reference or the RTX 3090 GPU engine and prints per-queue stats. This is a
reference model, not a DPDK application; see docs/dpdk-queue.md.
"""

from __future__ import annotations

from collections import deque
from typing import Any, Iterable, Sequence

from .dpdk import (
    DEFAULT_MBUF_SIZE,
    DEFAULT_POOL_SIZE,
    DEFAULT_RX_DESC_SIZE,
    DEFAULT_TX_DESC_SIZE,
    DpdkDescriptor,
    DpdkRxRing,
    DpdkTxRing,
    MbufPool,
    _check_positive,
    _check_power_of_two,
)
from .livepath import LiveDecision
from .pcap import RawFrame, parse_frame

DEFAULT_NUM_QUEUES = 2
DEFAULT_RETA_SIZE = 64
RSS_KEY_LENGTH = 40

#: Default 40-byte Toeplitz RSS key (the DPDK testpmd default key).
DEFAULT_RSS_KEY = bytes((
    0x6D, 0x5A, 0x56, 0xDA, 0x25, 0x5B, 0x0E, 0xC2,
    0x41, 0x67, 0x25, 0x3D, 0x43, 0xA3, 0x8F, 0xDD,
    0x3A, 0xB7, 0x1D, 0x45, 0x55, 0x34, 0x44, 0x32,
    0x30, 0x3B, 0x6A, 0x2C, 0x3A, 0x75, 0x4A, 0x4B,
    0x3F, 0x51, 0x5F, 0x32, 0x6A, 0x7A, 0x31, 0x8E,
))


def toeplitz_hash(key: bytes, data: bytes) -> int:
    """Return the 32-bit Toeplitz hash of ``data`` with a 40-byte ``key``.

    Data bits are consumed most-significant-bit first across ``data``; each
    set bit XORs the 32-bit big-endian key window starting at that bit
    position into the result. ``key`` must be 40 bytes and ``data`` must be
    short enough for a full 32-bit window to fit in the key (at most 36
    bytes, which covers the 13-byte IPv4 5-tuple input).
    """
    if len(key) != RSS_KEY_LENGTH:
        raise ValueError(
            f"RSS key must be {RSS_KEY_LENGTH} bytes, got {len(key)}"
        )
    if len(data) * 8 > RSS_KEY_LENGTH * 8 - 32:
        raise ValueError(
            f"Toeplitz input of {len(data)} bytes exceeds the key window"
        )
    key_int = int.from_bytes(key, "big")
    key_bits = RSS_KEY_LENGTH * 8
    result = 0
    bit_index = 0
    for byte in data:
        for shift in range(7, -1, -1):
            if byte & (1 << shift):
                result ^= (
                    key_int >> (key_bits - 32 - bit_index)
                ) & 0xFFFFFFFF
            bit_index += 1
    return result


class RssConfig:
    """Toeplitz RSS configuration: 40-byte key plus RETA redirection table.

    ``reta`` has ``reta_size`` entries (a power of two) mapping hash buckets
    to RX queues: bucket ``hash & (reta_size - 1)`` selects the queue,
    matching DPDK's low-bit RETA indexing. By default buckets are spread
    round-robin over the ``num_queues`` RX queues.
    """

    def __init__(
        self,
        *,
        num_queues: int,
        key: bytes = DEFAULT_RSS_KEY,
        reta: Sequence[int] | None = None,
        reta_size: int = DEFAULT_RETA_SIZE,
    ) -> None:
        _check_positive("num_queues", num_queues)
        if len(key) != RSS_KEY_LENGTH:
            raise ValueError(
                f"RSS key must be {RSS_KEY_LENGTH} bytes, got {len(key)}"
            )
        _check_power_of_two("reta_size", reta_size)
        if reta is None:
            reta = [index % num_queues for index in range(reta_size)]
        if len(reta) != reta_size:
            raise ValueError(
                f"RETA has {len(reta)} entries, expected {reta_size}"
            )
        entries = tuple(int(entry) for entry in reta)
        for entry in entries:
            if entry < 0 or entry >= num_queues:
                raise ValueError(
                    f"RETA entry {entry} outside the {num_queues} RX queues"
                )
        self.num_queues = num_queues
        self.key = bytes(key)
        self.reta_size = reta_size
        self.reta = entries

    def flow_hash(
        self,
        src_ip: int,
        dst_ip: int,
        src_port: int | None,
        dst_port: int | None,
        protocol: int,
    ) -> int:
        """Hash an IPv4 5-tuple; absent ports hash as 0."""
        sport = 0 if src_port is None else src_port
        dport = 0 if dst_port is None else dst_port
        data = bytes((
            (src_ip >> 24) & 0xFF,
            (src_ip >> 16) & 0xFF,
            (src_ip >> 8) & 0xFF,
            src_ip & 0xFF,
            (dst_ip >> 24) & 0xFF,
            (dst_ip >> 16) & 0xFF,
            (dst_ip >> 8) & 0xFF,
            dst_ip & 0xFF,
            (sport >> 8) & 0xFF,
            sport & 0xFF,
            (dport >> 8) & 0xFF,
            dport & 0xFF,
            protocol & 0xFF,
        ))
        return toeplitz_hash(self.key, data)

    def queue_for_hash(self, hash_value: int) -> int:
        """Map a 32-bit hash to an RX queue through the RETA."""
        return self.reta[hash_value & (self.reta_size - 1)]

    def queue_for_frame(self, data: bytes) -> tuple[int, bool]:
        """Return ``(rx_queue, hashed)`` for a raw Ethernet frame.

        Parsed IPv4 frames are hashed over their 5-tuple; anything else
        (non-IPv4, malformed, truncated) falls back to RX queue 0 with
        ``hashed`` False so the caller can count the fallback.
        """
        packet = parse_frame(data)
        if not packet.parsed or packet.src_ip is None or packet.dst_ip is None:
            return 0, False
        if packet.protocol is None:
            return 0, False
        hash_value = self.flow_hash(
            packet.src_ip,
            packet.dst_ip,
            packet.src_port,
            packet.dst_port,
            packet.protocol,
        )
        return self.queue_for_hash(hash_value), True


class DpdkQueuePort:
    """Multi-queue DPDK port: one shared mbuf pool plus per-queue rings.

    ``num_queues`` RX rings and ``num_queues`` TX rings share a single
    ``MbufPool``; each ring is sized by ``rx_desc_size`` / ``tx_desc_size``
    (powers of two). ``tx_queue_map`` maps an RX queue to the TX queue used
    for queue-affine reinjection (identity by default). ``rss_key``, ``reta``
    and ``reta_size`` configure ``RssConfig``.
    """

    def __init__(
        self,
        *,
        num_queues: int = DEFAULT_NUM_QUEUES,
        mbuf_size: int = DEFAULT_MBUF_SIZE,
        pool_size: int = DEFAULT_POOL_SIZE,
        rx_desc_size: int = DEFAULT_RX_DESC_SIZE,
        tx_desc_size: int = DEFAULT_TX_DESC_SIZE,
        rss_key: bytes = DEFAULT_RSS_KEY,
        reta: Sequence[int] | None = None,
        reta_size: int = DEFAULT_RETA_SIZE,
        tx_queue_map: Sequence[int] | None = None,
    ) -> None:
        _check_positive("num_queues", num_queues)
        self.num_queues = num_queues
        self.pool = MbufPool(mbuf_size, pool_size)
        self.rx_queues = [
            DpdkRxRing(rx_desc_size, f"rx{index}")
            for index in range(num_queues)
        ]
        self.tx_queues = [
            DpdkTxRing(tx_desc_size, f"tx{index}")
            for index in range(num_queues)
        ]
        self.rss = RssConfig(
            num_queues=num_queues,
            key=rss_key,
            reta=reta,
            reta_size=reta_size,
        )
        if tx_queue_map is None:
            tx_queue_map = list(range(num_queues))
        if len(tx_queue_map) != num_queues:
            raise ValueError(
                f"tx_queue_map has {len(tx_queue_map)} entries, expected "
                f"{num_queues}"
            )
        mapped = tuple(int(entry) for entry in tx_queue_map)
        for entry in mapped:
            if entry < 0 or entry >= num_queues:
                raise ValueError(
                    f"TX queue {entry} outside the {num_queues} TX queues"
                )
        self.tx_queue_map = mapped
        self.rx_burst_packets = [0] * num_queues
        self.tx_burst_packets = [0] * num_queues
        self.refill_shortfalls = 0

    def _check_queue(self, queue: int) -> int:
        if queue < 0 or queue >= self.num_queues:
            raise IndexError(f"queue {queue} out of range")
        return queue

    def rx_ring(self, queue: int = 0) -> DpdkRxRing:
        return self.rx_queues[self._check_queue(queue)]

    def tx_ring(self, queue: int = 0) -> DpdkTxRing:
        return self.tx_queues[self._check_queue(queue)]

    def tx_queue_for(self, rx_queue: int) -> int:
        """Return the TX queue mapped from an RX queue."""
        return self.tx_queue_map[self._check_queue(rx_queue)]

    def refill_rx(self, count: int, queue: int = 0) -> int:
        """Allocate up to ``count`` shared-pool mbufs into RX ``queue``."""
        _check_positive("count", count)
        rx = self.rx_ring(queue)
        wanted = min(count, rx.free)
        available = min(wanted, self.pool.free_mbufs)
        if available < wanted:
            self.refill_shortfalls += wanted - available
        if available <= 0:
            return 0
        mbufs: list[int] = []
        for _ in range(available):
            mbuf = self.pool.alloc()
            if mbuf is None:  # pragma: no cover - guarded by free_mbufs
                break
            mbufs.append(mbuf)
        accepted = rx.refill(mbufs)
        if accepted < len(mbufs):  # pragma: no cover - guarded by rx.free
            for mbuf in mbufs[accepted:]:
                self.pool.free(mbuf)
            raise RuntimeError("RX ring unexpectedly full")
        return accepted

    def rx_burst(
        self, max_packets: int, queue: int = 0
    ) -> list[DpdkDescriptor]:
        """Return up to ``max_packets`` ready RX descriptors from ``queue``."""
        _check_positive("max_packets", max_packets)
        self._check_queue(queue)
        descriptors = self.rx_queues[queue].consume(max_packets)
        self.rx_burst_packets[queue] += len(descriptors)
        return descriptors

    def tx_burst(
        self, descriptors: Sequence[DpdkDescriptor], queue: int = 0
    ) -> int:
        """Enqueue as many descriptors as fit on TX ``queue``."""
        self._check_queue(queue)
        for descriptor in descriptors:
            if descriptor.mbuf < 0 or descriptor.mbuf >= self.pool.pool_size:
                raise IndexError(f"mbuf index {descriptor.mbuf} out of range")
            if not self.pool.is_allocated(descriptor.mbuf):
                raise ValueError(f"mbuf {descriptor.mbuf} is not allocated")
            if descriptor.length < 0 or descriptor.length > self.pool.mbuf_size:
                raise ValueError(
                    f"TX length {descriptor.length} outside mbuf size "
                    f"{self.pool.mbuf_size}"
                )
        accepted = self.tx_queues[queue].enqueue(descriptors)
        self.tx_burst_packets[queue] += accepted
        return accepted


class DpdkQueuePeer:
    """Simulated multi-queue NIC/PMD side of a ``DpdkQueuePort``.

    ``offer`` steers each frame to its RSS RX queue and queues it there;
    frames that are not parsed IPv4 fall back to RX queue 0 and increment
    ``rss_fallbacks``. ``deliver`` round-robins over RX queues with pending
    frames: each frame takes an empty descriptor on its queue (refilling that
    queue from the shared pool when needed), writes the payload, and marks
    the descriptor ready. A queue whose RX ring is full counts ``rx_missed``
    without blocking the other queues; an exhausted shared pool counts
    ``rx_nombuf`` once and stops delivery. ``poll_tx`` drains TX descriptors
    round-robin across TX queues (or on one ``queue``), records captured
    payloads, and frees each transmitted mbuf back to the shared pool.

    Replay metadata (frame index, timestamps) is keyed by mbuf index so
    ``DpdkQueueSource`` can rebuild the original ``RawFrame``.
    """

    def __init__(
        self,
        port: DpdkQueuePort,
        frames: Iterable[RawFrame] = (),
        *,
        capture_tx: bool = False,
    ) -> None:
        self.port = port
        self.capture_tx = capture_tx
        self.captured_tx: list[bytes] = []
        self.captured_tx_by_queue: list[list[bytes]] = [
            [] for _ in range(port.num_queues)
        ]
        self._pending: list[deque[RawFrame]] = [
            deque() for _ in range(port.num_queues)
        ]
        self._rx_meta: dict[int, RawFrame] = {}
        self.offered = 0
        self.delivered = 0
        self.delivered_by_queue = [0] * port.num_queues
        self.steered = [0] * port.num_queues
        self.rss_fallbacks = 0
        self.tx_consumed = 0
        self.tx_consumed_by_queue = [0] * port.num_queues
        self.transmitted_bytes = 0
        self.rx_missed = 0
        self.rx_missed_by_queue = [0] * port.num_queues
        self.rx_nombuf = 0
        for frame in frames:
            self.offer(frame)

    def offer(self, frame: RawFrame) -> None:
        """Steer one frame to its RSS RX queue and queue it for delivery."""
        if len(frame.data) > self.port.pool.mbuf_size:
            raise ValueError(
                f"frame {frame.index} is {len(frame.data)} bytes, larger than "
                f"the {self.port.pool.mbuf_size}-byte mbuf"
            )
        queue, hashed = self.port.rss.queue_for_frame(frame.data)
        if not hashed:
            self.rss_fallbacks += 1
        self._pending[queue].append(frame)
        self.steered[queue] += 1
        self.offered += 1

    @property
    def frames_pending(self) -> int:
        return sum(len(queue) for queue in self._pending)

    def pending_for_queue(self, queue: int) -> int:
        self.port._check_queue(queue)
        return len(self._pending[queue])

    def deliver(self, max_frames: int | None = None) -> int:
        """Move pending frames into ready RX descriptors on their queues."""
        if max_frames is not None:
            _check_positive("max_frames", max_frames)
        delivered = 0
        stalled = [False] * self.port.num_queues
        pool_dry = False
        while max_frames is None or delivered < max_frames:
            progressed = False
            for queue in range(self.port.num_queues):
                if max_frames is not None and delivered >= max_frames:
                    break
                if stalled[queue] or not self._pending[queue]:
                    continue
                rx = self.port.rx_queues[queue]
                mbuf = rx.next_empty_mbuf()
                if mbuf is None:
                    if rx.free <= 0:
                        stalled[queue] = True
                        self.rx_missed += 1
                        self.rx_missed_by_queue[queue] += 1
                        continue
                    if self.port.refill_rx(1, queue) == 0:
                        stalled[queue] = True
                        if not pool_dry:
                            pool_dry = True
                            self.rx_nombuf += 1
                        continue
                    mbuf = rx.next_empty_mbuf()
                    if mbuf is None:  # pragma: no cover - refill guarantees one
                        raise RuntimeError(
                            "RX refill did not provide an empty descriptor"
                        )
                frame = self._pending[queue].popleft()
                self.port.pool.write(mbuf, frame.data)
                marked = rx.mark_ready(len(frame.data))
                if marked != mbuf:  # pragma: no cover - state is consistent
                    raise RuntimeError(
                        "RX mark_ready did not match empty descriptor"
                    )
                self._rx_meta[mbuf] = frame
                self.delivered += 1
                self.delivered_by_queue[queue] += 1
                delivered += 1
                progressed = True
            if not progressed:
                break
        return delivered

    def take_rx_metadata(self, mbuf: int) -> RawFrame | None:
        """Return and remove the replay metadata stored for an RX mbuf."""
        return self._rx_meta.pop(mbuf, None)

    def poll_tx(
        self, max_frames: int | None = None, *, queue: int | None = None
    ) -> int:
        """Consume TX descriptors, capture payloads, and free their mbufs."""
        if max_frames is not None:
            _check_positive("max_frames", max_frames)
        if queue is not None:
            self.port._check_queue(queue)
            queues = [queue]
        else:
            queues = list(range(self.port.num_queues))
        consumed = 0
        port = self.port
        pool = port.pool
        while max_frames is None or consumed < max_frames:
            progressed = False
            for tx_queue in queues:
                if max_frames is not None and consumed >= max_frames:
                    break
                descriptors = port.tx_queues[tx_queue].dequeue(1)
                if not descriptors:
                    continue
                descriptor = descriptors[0]
                payload = pool.read(descriptor.mbuf, descriptor.length)
                if self.capture_tx:
                    self.captured_tx.append(payload)
                    self.captured_tx_by_queue[tx_queue].append(payload)
                self.transmitted_bytes += len(payload)
                pool.free(descriptor.mbuf)
                self.tx_consumed += 1
                self.tx_consumed_by_queue[tx_queue] += 1
                consumed += 1
                progressed = True
            if not progressed:
                break
        return consumed

    def metrics(self) -> dict[str, Any]:
        return {
            "dpdk_mq_peer_offered": self.offered,
            "dpdk_mq_peer_delivered": self.delivered,
            "dpdk_mq_peer_pending": self.frames_pending,
            "dpdk_mq_peer_tx_consumed": self.tx_consumed,
            "dpdk_mq_peer_tx_bytes": self.transmitted_bytes,
            "dpdk_mq_peer_rx_missed": self.rx_missed,
            "dpdk_mq_peer_rx_nombuf": self.rx_nombuf,
            "dpdk_mq_rss_fallbacks": self.rss_fallbacks,
        }


class DpdkQueueSource:
    """``FrameSource`` that pulls frames round-robin across RX queues.

    Each ``receive`` pumps the model (draining TX descriptors and delivering
    pending frames into RX), then takes ready descriptors one at a time from
    the RX queues in round-robin order until ``max_frames`` are collected or
    every queue is empty. In-flight ownership is recorded per frame index as
    ``(mbuf, length, rx_queue)`` so ``DpdkQueueVerdictSink`` can apply the
    verdict to the queue-affine TX queue.

    ``exhausted`` is true once the peer has no pending frames and every RX
    ring has no ready descriptors. ``receive`` can return an empty list while
    not exhausted when the shared mempool is held by frames in flight or by
    full RX rings; the caller runs ``IngestLoop`` again after the live path
    drains.
    """

    def __init__(self, port: DpdkQueuePort, peer: DpdkQueuePeer) -> None:
        self.port = port
        self.peer = peer
        self._in_flight: dict[int, tuple[int, int, int]] = {}
        self._synthetic_index = 0
        self._next_queue = 0
        self.frames_received = 0
        self.synthetic_metadata = 0
        self.received_by_queue = [0] * port.num_queues

    @property
    def in_flight(self) -> int:
        return len(self._in_flight)

    @property
    def exhausted(self) -> bool:
        return self.peer.frames_pending == 0 and all(
            rx.ready == 0 for rx in self.port.rx_queues
        )

    def _pump(self) -> None:
        self.peer.poll_tx()
        self.peer.deliver()

    def _build_frame(self, descriptor: DpdkDescriptor) -> RawFrame:
        payload = self.port.pool.read(descriptor.mbuf, descriptor.length)
        meta = self.peer.take_rx_metadata(descriptor.mbuf)
        if meta is None:
            self.synthetic_metadata += 1
            index = self._synthetic_index
            self._synthetic_index += 1
            return RawFrame(
                index=index,
                ts_sec=0,
                ts_frac=0,
                ts_resolution=1_000_000,
                orig_len=descriptor.length,
                data=payload,
            )
        return RawFrame(
            index=meta.index,
            ts_sec=meta.ts_sec,
            ts_frac=meta.ts_frac,
            ts_resolution=meta.ts_resolution,
            orig_len=meta.orig_len,
            data=payload,
        )

    def receive(self, max_frames: int) -> list[RawFrame]:
        _check_positive("max_frames", max_frames)
        self._pump()
        frames: list[RawFrame] = []
        queues = self.port.num_queues
        stalled = 0
        while len(frames) < max_frames and stalled < queues:
            queue = self._next_queue
            self._next_queue = (queue + 1) % queues
            descriptors = self.port.rx_burst(1, queue)
            if not descriptors:
                stalled += 1
                continue
            stalled = 0
            descriptor = descriptors[0]
            frame = self._build_frame(descriptor)
            if frame.index in self._in_flight:
                raise ValueError(
                    f"frame index {frame.index} is already in flight; frame "
                    "indexes must be unique while queued"
                )
            self._in_flight[frame.index] = (
                descriptor.mbuf,
                descriptor.length,
                queue,
            )
            self.received_by_queue[queue] += 1
            frames.append(frame)
        self.frames_received += len(frames)
        return frames

    def take_in_flight(self, index: int) -> tuple[int, int, int] | None:
        """Remove and return ``(mbuf, length, rx_queue)`` for one frame."""
        return self._in_flight.pop(index, None)

    def metrics(self) -> dict[str, Any]:
        pool = self.port.pool
        return {
            "dpdk_mq_frames_received": self.frames_received,
            "dpdk_mq_frames_in_flight": len(self._in_flight),
            "dpdk_mq_synthetic_metadata": self.synthetic_metadata,
            "dpdk_mq_mbufs_in_use": pool.in_use,
            "dpdk_mq_mbufs_free": pool.free_mbufs,
            "dpdk_mq_mbufs_allocated": pool.allocated,
            "dpdk_mq_mbufs_freed": pool.freed,
            "dpdk_mq_mbuf_alloc_failures": pool.alloc_failures,
            "dpdk_mq_refill_shortfalls": self.port.refill_shortfalls,
        }


class DpdkQueueVerdictSink:
    """Fail-closed ``VerdictSink`` with queue-affine TX transmission.

    A ``pass`` decision bursts the mbuf onto the TX queue mapped from the
    frame's RX queue; if that TX ring is full, queued TX descriptors are
    drained through the peer (freeing their mbufs) and the burst is retried
    once. If it still cannot be enqueued, the sink fails closed: the mbuf is
    freed and counted in ``tx_full_drops``. A ``drop`` decision frees the mbuf
    immediately. Per-RX-queue counters record transmitted, dropped, and
    TX-full frames.
    """

    def __init__(self, source: DpdkQueueSource) -> None:
        self.source = source
        queues = source.port.num_queues
        self.transmitted = 0
        self.dropped_freed = 0
        self.tx_full_drops = 0
        self.unmatched_decisions = 0
        self.logged = 0
        self.marked = 0
        self.transmitted_by_queue = [0] * queues
        self.dropped_by_queue = [0] * queues
        self.tx_full_drops_by_queue = [0] * queues

    def emit(self, decision: LiveDecision) -> None:
        entry = self.source.take_in_flight(decision.index)
        if entry is None:
            self.unmatched_decisions += 1
            return
        mbuf, length, rx_queue = entry
        port = self.source.port
        tx_queue = port.tx_queue_for(rx_queue)
        if decision.passed:
            descriptor = DpdkDescriptor(mbuf, length)
            accepted = port.tx_burst([descriptor], tx_queue)
            if accepted == 0:
                self.source.peer.poll_tx()
                accepted = port.tx_burst([descriptor], tx_queue)
            if accepted == 1:
                self.transmitted += 1
                self.transmitted_by_queue[rx_queue] += 1
            else:
                self.tx_full_drops += 1
                self.tx_full_drops_by_queue[rx_queue] += 1
                port.pool.free(mbuf)
        else:
            self.dropped_freed += 1
            self.dropped_by_queue[rx_queue] += 1
            port.pool.free(mbuf)
        if decision.log:
            self.logged += 1
        if decision.mark:
            self.marked += 1

    def metrics(self) -> dict[str, int]:
        return {
            "dpdk_mq_enforced_passed": self.transmitted,
            "dpdk_mq_enforced_dropped": self.dropped_freed,
            "dpdk_mq_tx_full_drops": self.tx_full_drops,
            "dpdk_mq_unmatched_decisions": self.unmatched_decisions,
            "dpdk_mq_logged": self.logged,
            "dpdk_mq_marked": self.marked,
        }


def dpdk_mq_queue_stats(
    port: DpdkQueuePort,
    peer: DpdkQueuePeer,
    source: DpdkQueueSource,
    sink: DpdkQueueVerdictSink,
) -> list[dict[str, int]]:
    """Per-RX-queue counters: steering, rings, bursts, and enforcement.

    The ``tx_*`` fields of an entry describe the TX queue mapped from that RX
    queue (``tx_queue``); when several RX queues map to one TX queue its ring
    counters appear on each of them.
    """
    entries: list[dict[str, int]] = []
    for index in range(port.num_queues):
        rx = port.rx_queues[index]
        tx_queue = port.tx_queue_map[index]
        tx = port.tx_queues[tx_queue]
        entries.append({
            "queue": index,
            "tx_queue": tx_queue,
            "steered": peer.steered[index],
            "received": source.received_by_queue[index],
            "transmitted": sink.transmitted_by_queue[index],
            "dropped": sink.dropped_by_queue[index],
            "tx_full_drops": sink.tx_full_drops_by_queue[index],
            "rx_ready": rx.ready,
            "rx_refilled": rx.refilled,
            "rx_consumed": rx.consumed,
            "rx_burst_packets": port.rx_burst_packets[index],
            "peer_delivered": peer.delivered_by_queue[index],
            "rx_missed": peer.rx_missed_by_queue[index],
            "tx_enqueued": tx.enqueued,
            "tx_dequeued": tx.dequeued,
            "tx_short_bursts": tx.short_bursts,
            "tx_full_events": tx.full_events,
            "tx_burst_packets": port.tx_burst_packets[tx_queue],
            "peer_tx_consumed": peer.tx_consumed_by_queue[tx_queue],
        })
    return entries


def dpdk_mq_metrics(
    port: DpdkQueuePort,
    peer: DpdkQueuePeer,
    source: DpdkQueueSource,
    sink: DpdkQueueVerdictSink,
) -> dict[str, Any]:
    """Flatten the multi-queue DPDK model configuration and counters."""
    metrics: dict[str, Any] = {
        "dpdk_mq_num_queues": port.num_queues,
        "dpdk_mq_mbuf_size": port.pool.mbuf_size,
        "dpdk_mq_pool_size": port.pool.pool_size,
        "dpdk_mq_rx_desc_size": port.rx_queues[0].size,
        "dpdk_mq_tx_desc_size": port.tx_queues[0].size,
        "dpdk_mq_reta_size": port.rss.reta_size,
    }
    metrics.update(source.metrics())
    metrics.update(peer.metrics())
    metrics.update(sink.metrics())
    metrics["dpdk_mq_per_queue"] = dpdk_mq_queue_stats(
        port, peer, source, sink
    )
    return metrics
