"""DPDK multi-queue RSS port model for ingestion (Phase 4).

Phase 4's DPDK ingestion path (``firebreak.dpdk``) models one RX ring and
one TX ring per port. Real DPDK ports expose several RX and TX queues per
port: the NIC hashes each frame (usually the IPv4 5-tuple through Toeplitz
RSS), looks the hash up in a redirection table (RETA) to pick an RX queue,
and userspace polls each RX queue with ``rte_eth_rx_burst``. Passed frames
go back out through a queue-affine TX queue.

This module models that multi-queue boundary in platform-independent Python:

- ``toeplitz_hash`` and ``DpdkRss`` implement Toeplitz RSS over the IPv4
  5-tuple with a 40-byte key and a power-of-two RETA. Non-IPv4 or malformed
  frames fall back to RX queue 0 and are counted in ``fallbacks``.
- ``DpdkQueuePort`` shares one ``MbufPool`` across ``rx_queues`` RX rings and
  ``tx_queues`` TX rings, with per-queue refill/burst methods and optional
  multi-segment mbuf chains (``max_segments``) for jumbo frames.
- ``DpdkQueuePeer`` is the simulated NIC/PMD side: it steers each offered
  frame to its RSS RX queue, chains extra mbuf segments for jumbo frames,
  records per-queue ``rx_missed``/``rx_nombuf`` stalls, then drains every TX
  queue and frees transmitted mbuf chains.
- ``DpdkQueueSource`` implements ``firebreak.ingest.FrameSource`` and bursts
  round-robin across RX queues, tracking ``(rx_queue, mbuf, length)`` per
  in-flight frame.
- ``DpdkQueueVerdictSink`` implements ``firebreak.ingest.VerdictSink`` with
  queue affinity: ``pass`` is transmitted on ``rx_queue % tx_queues`` (with
  one TX drain/retry, then fail-closed free), and ``drop`` frees the mbuf.
  It can optionally publish each decision into its RX queue's shard of a
  ``xdpaction.ShardedVerdictMap`` and enforce the shard's
  ``ShardedActionShim`` result instead.
- ``pump_dpdk_queues`` drives an ``IngestLoop`` until the source is exhausted
  and drains TX so every mbuf returns to the pool.

``firebreak dpdk-mq-replay`` replays a pcap through this stack on the CPU
reference or the RTX 3090 GPU engine. See docs/dpdk-multiqueue.md. This is a
reference model: it makes no EAL calls and touches no real NIC queues.
"""

from __future__ import annotations

from collections import deque
from typing import Any, Iterable, Sequence

from .dpdk import (
    DEFAULT_MAX_SEGMENTS,
    DEFAULT_MBUF_SIZE,
    DEFAULT_POOL_SIZE,
    DEFAULT_RX_DESC_SIZE,
    DEFAULT_TX_DESC_SIZE,
    DpdkDescriptor,
    DpdkRxRing,
    DpdkTxRing,
    MbufPool,
)
from .ingest import IngestLoop
from .livepath import DROP, PASS, LiveDecision
from .packet import Packet
from .pcap import RawFrame, parse_frame
from .xdpaction import (
    ShardedActionShim,
    ShardedVerdictMap,
    entry_from_decision,
    sharded_verdict_metrics,
)

DEFAULT_RX_QUEUES = 2
DEFAULT_TX_QUEUES = 2
DEFAULT_RETA_SIZE = 128
RSS_KEY_SIZE = 40

# DPDK's sample/testpmd default RSS key: 0x6d5a repeated to 40 bytes.
DEFAULT_RSS_KEY = bytes.fromhex("6d5a" * 20)


def _check_positive(name: str, value: int) -> None:
    if value < 1:
        raise ValueError(f"{name} must be at least 1, got {value}")


def _check_queue(name: str, queue: int, count: int) -> None:
    if (
        isinstance(queue, bool)
        or not isinstance(queue, int)
        or queue < 0
        or queue >= count
    ):
        raise IndexError(
            f"{name} queue {queue!r} out of range 0..{count - 1}"
        )


def toeplitz_hash(key: bytes, data: bytes) -> int:
    """Return the 32-bit Toeplitz hash of ``data`` under a 40-byte key.

    The key is treated as a bit matrix in network byte order; each set bit
    ``i`` of ``data`` (MSB first) selects the 32-bit key window starting at
    bit ``i`` and XORs it into the result. ``data`` must leave room for a
    32-bit window inside the key (at most 36 bytes for a 40-byte key).
    """
    if not isinstance(key, (bytes, bytearray)) or len(key) != RSS_KEY_SIZE:
        raise ValueError(
            f"RSS key must be {RSS_KEY_SIZE} bytes, got "
            f"{len(key) if isinstance(key, (bytes, bytearray)) else type(key)}"
        )
    if not isinstance(data, (bytes, bytearray)):
        raise ValueError("RSS input must be bytes")
    if len(data) * 8 + 32 > len(key) * 8:
        raise ValueError(
            f"RSS input of {len(data)} bytes is too long for a "
            f"{len(key)}-byte key"
        )
    key_int = int.from_bytes(key, "big")
    key_bits = len(key) * 8
    value = 0
    for byte_index, byte in enumerate(data):
        for bit in range(8):
            if byte & (0x80 >> bit):
                shift = key_bits - ((byte_index * 8 + bit) + 32)
                value ^= (key_int >> shift) & 0xFFFFFFFF
    return value


def rss_input_from_packet(packet: Packet) -> bytes:
    """Return the 13-byte IPv4 5-tuple RSS input for a parsed packet.

    Layout: src IPv4 (4 bytes), dst IPv4 (4), src port (2, big-endian),
    dst port (2, big-endian), IP protocol (1). Missing ports (ICMP, other
    protocols) are encoded as 0 so every parsed IPv4 packet hashes.
    """
    src_ip = packet.src_ip or 0
    dst_ip = packet.dst_ip or 0
    src_port = packet.src_port or 0
    dst_port = packet.dst_port or 0
    protocol = packet.protocol or 0
    return (
        (src_ip & 0xFFFFFFFF).to_bytes(4, "big")
        + (dst_ip & 0xFFFFFFFF).to_bytes(4, "big")
        + (src_port & 0xFFFF).to_bytes(2, "big")
        + (dst_port & 0xFFFF).to_bytes(2, "big")
        + bytes([protocol & 0xFF])
    )


class DpdkRss:
    """Toeplitz RSS selector mapping frames to RX queues through a RETA.

    ``queues`` is the number of RX queues. ``reta`` entries are RX queue
    indexes and must have a power-of-two length (default 128 entries
    round-robin across the queues); the low ``log2(len(reta))`` bits of the
    Toeplitz hash pick the entry. Parsed IPv4 frames are hashed on the
    5-tuple; any other frame is steered to queue 0 and increments
    ``fallbacks`` so unsupported traffic is visible instead of silently
    misclassified.
    """

    def __init__(
        self,
        queues: int,
        *,
        key: bytes = DEFAULT_RSS_KEY,
        reta: Sequence[int] | None = None,
    ) -> None:
        _check_positive("queues", queues)
        if not isinstance(key, (bytes, bytearray)) or len(key) != RSS_KEY_SIZE:
            raise ValueError(
                f"RSS key must be {RSS_KEY_SIZE} bytes"
            )
        self.queues = queues
        self.key = bytes(key)
        if reta is None:
            self.reta = tuple(
                index % queues for index in range(DEFAULT_RETA_SIZE)
            )
        else:
            entries = tuple(reta)
            if not entries:
                raise ValueError("RETA must not be empty")
            if len(entries) & (len(entries) - 1):
                raise ValueError(
                    f"RETA size must be a power of two, got {len(entries)}"
                )
            for entry in entries:
                if (
                    isinstance(entry, bool)
                    or not isinstance(entry, int)
                    or entry < 0
                    or entry >= queues
                ):
                    raise ValueError(
                        f"RETA entry {entry!r} outside 0..{queues - 1}"
                    )
            self.reta = entries
        self.steered = 0
        self.fallbacks = 0

    @property
    def reta_size(self) -> int:
        return len(self.reta)

    def hash_frame(self, frame: RawFrame) -> int | None:
        """Return the Toeplitz hash for ``frame`` or None if not IPv4."""
        packet = parse_frame(
            frame.data,
            index=frame.index,
            ts_sec=frame.ts_sec,
            ts_frac=frame.ts_frac,
            ts_resolution=frame.ts_resolution,
            orig_len=frame.orig_len,
        )
        if not packet.parsed:
            return None
        return toeplitz_hash(self.key, rss_input_from_packet(packet))

    def queue_for_hash(self, hash_value: int) -> int:
        if isinstance(hash_value, bool) or not isinstance(hash_value, int):
            raise ValueError(f"RSS hash must be an integer, got {hash_value!r}")
        if hash_value < 0:
            raise ValueError(
                f"RSS hash must not be negative, got {hash_value}"
            )
        return self.reta[hash_value & (len(self.reta) - 1)]

    def queue_for_frame(self, frame: RawFrame) -> int:
        """Pick the RX queue for ``frame`` and update steering counters."""
        hash_value = self.hash_frame(frame)
        if hash_value is None:
            self.fallbacks += 1
            return 0
        self.steered += 1
        return self.queue_for_hash(hash_value)

    def metrics(self) -> dict[str, int]:
        return {
            "dpdk_mq_rss_steered": self.steered,
            "dpdk_mq_rss_fallbacks": self.fallbacks,
        }


class DpdkQueuePort:
    """Multi-queue DPDK port: one shared mbuf pool plus RX/TX queue rings.

    ``rx_queues`` RX rings and ``tx_queues`` TX rings all draw mbufs from the
    same ``MbufPool``. RX queue ``q`` maps to TX queue ``q % tx_queues`` for
    queue-affine reinjection. Descriptor sizes and queue counts must be
    positive, and descriptor sizes must be powers of two (validated by the
    ring classes); per-queue sizes can be given with `rx_desc_sizes` /
    `tx_desc_sizes`. ``max_segments`` caps how many mbufs a frame may chain
    (default 1, so frames fit in a single mbuf); the maximum frame size is
    ``mbuf_size * max_segments`` (``max_frame_bytes``).
    """

    def __init__(
        self,
        *,
        mbuf_size: int = DEFAULT_MBUF_SIZE,
        pool_size: int = DEFAULT_POOL_SIZE,
        rx_queues: int = DEFAULT_RX_QUEUES,
        rx_desc_size: int = DEFAULT_RX_DESC_SIZE,
        tx_queues: int = DEFAULT_TX_QUEUES,
        tx_desc_size: int = DEFAULT_TX_DESC_SIZE,
        max_segments: int = DEFAULT_MAX_SEGMENTS,
        rx_desc_sizes: Sequence[int] | None = None,
        tx_desc_sizes: Sequence[int] | None = None,
    ) -> None:
        _check_positive("rx_queues", rx_queues)
        _check_positive("tx_queues", tx_queues)
        _check_positive("max_segments", max_segments)
        if rx_desc_sizes is None:
            rx_desc_sizes = [rx_desc_size] * rx_queues
        else:
            rx_desc_sizes = list(rx_desc_sizes)
            if len(rx_desc_sizes) != rx_queues:
                raise ValueError(
                    f"rx_desc_sizes must have {rx_queues} entries, got "
                    f"{len(rx_desc_sizes)}"
                )
        if tx_desc_sizes is None:
            tx_desc_sizes = [tx_desc_size] * tx_queues
        else:
            tx_desc_sizes = list(tx_desc_sizes)
            if len(tx_desc_sizes) != tx_queues:
                raise ValueError(
                    f"tx_desc_sizes must have {tx_queues} entries, got "
                    f"{len(tx_desc_sizes)}"
                )
        self.max_segments = max_segments
        self.pool = MbufPool(mbuf_size, pool_size)
        self.rx_queues = rx_queues
        self.tx_queues = tx_queues
        self.rx_rings = [
            DpdkRxRing(rx_desc_sizes[queue], f"rx-{queue}")
            for queue in range(rx_queues)
        ]
        self.tx_rings = [
            DpdkTxRing(tx_desc_sizes[queue], f"tx-{queue}")
            for queue in range(tx_queues)
        ]
        self.rx_burst_packets = [0] * rx_queues
        self.tx_burst_packets = [0] * tx_queues
        self.refill_shortfalls = [0] * rx_queues

    @property
    def max_frame_bytes(self) -> int:
        return self.pool.mbuf_size * self.max_segments

    def rx_ring(self, queue: int) -> DpdkRxRing:
        _check_queue("rx", queue, self.rx_queues)
        return self.rx_rings[queue]

    def tx_ring(self, queue: int) -> DpdkTxRing:
        _check_queue("tx", queue, self.tx_queues)
        return self.tx_rings[queue]

    def tx_queue_for_rx(self, queue: int) -> int:
        """Return the queue-affine TX queue for RX queue ``queue``."""
        _check_queue("rx", queue, self.rx_queues)
        return queue % self.tx_queues

    def refill_rx(self, queue: int, count: int) -> int:
        """Allocate up to ``count`` pool mbufs into RX queue's empty slots."""
        _check_queue("rx", queue, self.rx_queues)
        _check_positive("count", count)
        ring = self.rx_rings[queue]
        wanted = min(count, ring.free)
        available = min(wanted, self.pool.free_mbufs)
        if available < wanted:
            self.refill_shortfalls[queue] += wanted - available
        if available <= 0:
            return 0
        mbufs: list[int] = []
        for _ in range(available):
            mbuf = self.pool.alloc()
            if mbuf is None:  # pragma: no cover - guarded by free_mbufs
                break
            mbufs.append(mbuf)
        accepted = ring.refill(mbufs)
        if accepted < len(mbufs):  # pragma: no cover - guarded by ring.free
            for mbuf in mbufs[accepted:]:
                self.pool.free(mbuf)
            raise RuntimeError("RX queue ring unexpectedly full")
        return accepted

    def rx_burst(self, queue: int, max_packets: int) -> list[DpdkDescriptor]:
        """Return up to ``max_packets`` ready descriptors from RX queue."""
        _check_queue("rx", queue, self.rx_queues)
        _check_positive("max_packets", max_packets)
        descriptors = self.rx_rings[queue].consume(max_packets)
        self.rx_burst_packets[queue] += len(descriptors)
        return descriptors

    def tx_burst(
        self, queue: int, descriptors: Sequence[DpdkDescriptor]
    ) -> int:
        """Enqueue as many descriptors as fit on TX queue; return count."""
        _check_queue("tx", queue, self.tx_queues)
        for descriptor in descriptors:
            if descriptor.mbuf < 0 or descriptor.mbuf >= self.pool.pool_size:
                raise IndexError(
                    f"mbuf index {descriptor.mbuf} out of range"
                )
            if not self.pool.is_allocated(descriptor.mbuf):
                raise ValueError(f"mbuf {descriptor.mbuf} is not allocated")
            chain = self.pool.chain(descriptor.mbuf)
            if len(chain) > self.max_segments:
                raise ValueError(
                    f"TX mbuf chain of {len(chain)} segments exceeds "
                    f"max_segments {self.max_segments}"
                )
            capacity = len(chain) * self.pool.mbuf_size
            if descriptor.length < 0 or descriptor.length > capacity:
                raise ValueError(
                    f"TX length {descriptor.length} outside mbuf chain "
                    f"capacity {capacity}"
                )
        accepted = self.tx_rings[queue].enqueue(descriptors)
        self.tx_burst_packets[queue] += accepted
        return accepted


class DpdkQueuePeer:
    """Simulated NIC/PMD side of a multi-queue DPDK port.

    Offered frames are hashed once with ``rss`` and queued for their RX
    queue. ``deliver`` moves the head frame into its queue's RX ring when an
    empty descriptor and an mbuf are available; a full RX queue counts
    ``rx_missed[queue]`` and a dry pool counts ``rx_nombuf[queue]``, leaving
    the frame pending. A frame larger than one mbuf allocates and links extra
    tail segments from the shared pool (up to ``max_segments``) and counts
    ``segmented_frames`` when it spans more than one mbuf. ``poll_tx``
    round-robins across TX queues, captures payloads when requested, frees
    each transmitted mbuf chain, and records per-queue TX counters.
    """

    def __init__(
        self,
        port: DpdkQueuePort,
        frames: Iterable[RawFrame] = (),
        *,
        rss: DpdkRss | None = None,
        capture_tx: bool = False,
    ) -> None:
        self.port = port
        if rss is None:
            rss = DpdkRss(port.rx_queues)
        elif rss.queues != port.rx_queues:
            raise ValueError(
                f"RSS steers {rss.queues} queues but port has "
                f"{port.rx_queues} RX queues"
            )
        self.rss = rss
        self.capture_tx = capture_tx
        self.captured_tx: list[bytes] = []
        self._pending: deque[tuple[RawFrame, int]] = deque()
        self._rx_meta: dict[int, RawFrame] = {}
        self.offered = 0
        self.delivered = 0
        self.tx_consumed = 0
        self.transmitted_bytes = 0
        self.delivered_by_queue = [0] * port.rx_queues
        self.rx_missed = [0] * port.rx_queues
        self.rx_nombuf = [0] * port.rx_queues
        self.tx_consumed_by_queue = [0] * port.tx_queues
        self.tx_bytes_by_queue = [0] * port.tx_queues
        self.segmented_frames = 0
        self.segmented_frames_by_queue = [0] * port.rx_queues
        for frame in frames:
            self.offer(frame)

    def offer(self, frame: RawFrame) -> None:
        """Queue one frame for its RSS RX queue."""
        if len(frame.data) > self.port.max_frame_bytes:
            raise ValueError(
                f"frame {frame.index} is {len(frame.data)} bytes, larger "
                f"than the {self.port.max_frame_bytes}-byte mbuf capacity "
                f"({self.port.pool.mbuf_size} bytes x "
                f"{self.port.max_segments} segments)"
            )
        queue = self.rss.queue_for_frame(frame)
        self._pending.append((frame, queue))
        self.offered += 1

    @property
    def frames_pending(self) -> int:
        return len(self._pending)

    def deliver(self, max_frames: int | None = None) -> int:
        """Move pending frames into their RSS RX queue descriptors."""
        if max_frames is not None:
            _check_positive("max_frames", max_frames)
        port = self.port
        delivered = 0
        while self._pending and (
            max_frames is None or delivered < max_frames
        ):
            frame, queue = self._pending[0]
            ring = port.rx_rings[queue]
            mbuf = ring.next_empty_mbuf()
            if mbuf is None:
                if ring.free <= 0:
                    self.rx_missed[queue] += 1
                    break
                if port.refill_rx(queue, 1) == 0:
                    self.rx_nombuf[queue] += 1
                    break
                mbuf = ring.next_empty_mbuf()
                if mbuf is None:  # pragma: no cover - refill guarantees one
                    raise RuntimeError(
                        "RX refill did not provide an empty descriptor"
                    )
            segments = max(
                1,
                (len(frame.data) + port.pool.mbuf_size - 1)
                // port.pool.mbuf_size,
            )
            if segments > 1:
                extra = port.pool.alloc_chain(segments - 1)
                if extra is None:
                    self.rx_nombuf[queue] += 1
                    break
                port.pool.link(mbuf, extra)
            self._pending.popleft()
            port.pool.write_chain(mbuf, frame.data)
            marked = ring.mark_ready(len(frame.data))
            if marked != mbuf:  # pragma: no cover - state is consistent
                raise RuntimeError(
                    "RX mark_ready did not match empty descriptor"
                )
            self._rx_meta[mbuf] = frame
            if segments > 1:
                self.segmented_frames += 1
                self.segmented_frames_by_queue[queue] += 1
            self.delivered_by_queue[queue] += 1
            self.delivered += 1
            delivered += 1
        return delivered

    def take_rx_metadata(self, mbuf: int) -> RawFrame | None:
        """Return and remove the replay metadata stored for an RX mbuf."""
        return self._rx_meta.pop(mbuf, None)

    def poll_tx(self, max_frames: int | None = None) -> int:
        """Consume TX queues round-robin, capture payloads, free mbufs."""
        if max_frames is not None:
            _check_positive("max_frames", max_frames)
        port = self.port
        pool = port.pool
        consumed = 0
        while max_frames is None or consumed < max_frames:
            progressed = False
            for queue, ring in enumerate(port.tx_rings):
                if max_frames is not None and consumed >= max_frames:
                    break
                descriptors = ring.dequeue(1)
                if not descriptors:
                    continue
                descriptor = descriptors[0]
                payload = pool.read_chain(
                    descriptor.mbuf, descriptor.length
                )
                if self.capture_tx:
                    self.captured_tx.append(payload)
                self.transmitted_bytes += len(payload)
                pool.free_chain(descriptor.mbuf)
                self.tx_consumed += 1
                self.tx_consumed_by_queue[queue] += 1
                self.tx_bytes_by_queue[queue] += len(payload)
                consumed += 1
                progressed = True
            if not progressed:
                break
        return consumed

    def metrics(self) -> dict[str, int]:
        return {
            "dpdk_mq_peer_offered": self.offered,
            "dpdk_mq_peer_delivered": self.delivered,
            "dpdk_mq_segmented_frames": self.segmented_frames,
            "dpdk_mq_peer_pending": self.frames_pending,
            "dpdk_mq_peer_tx_consumed": self.tx_consumed,
            "dpdk_mq_peer_tx_bytes": self.transmitted_bytes,
            "dpdk_mq_peer_rx_missed": sum(self.rx_missed),
            "dpdk_mq_peer_rx_nombuf": sum(self.rx_nombuf),
        }


class DpdkQueueSource:
    """``FrameSource`` bursting round-robin across a multi-queue port.

    Each ``receive`` pumps the peer (drain TX, deliver pending frames), then
    bursts ready descriptors from RX queues round-robin until ``max_frames``
    is reached or every queue is empty. Ownership is recorded per in-flight
    frame as ``(rx_queue, mbuf, length)`` so the verdict sink can apply
    queue-affine TX or free the mbuf.
    """

    def __init__(self, port: DpdkQueuePort, peer: DpdkQueuePeer) -> None:
        self.port = port
        self.peer = peer
        self._in_flight: dict[int, tuple[int, int, int]] = {}
        self._synthetic_index = 0
        self._next_queue = 0
        self.frames_received = 0
        self.synthetic_metadata = 0
        self.frames_by_queue = [0] * port.rx_queues

    @property
    def in_flight(self) -> int:
        return len(self._in_flight)

    @property
    def exhausted(self) -> bool:
        return (
            self.peer.frames_pending == 0
            and all(ring.ready == 0 for ring in self.port.rx_rings)
        )

    def _pump(self) -> None:
        self.peer.poll_tx()
        self.peer.deliver()

    def _frame_for(
        self, descriptor: DpdkDescriptor, queue: int
    ) -> RawFrame:
        payload = self.port.pool.read_chain(
            descriptor.mbuf, descriptor.length
        )
        meta = self.peer.take_rx_metadata(descriptor.mbuf)
        if meta is None:
            self.synthetic_metadata += 1
            index = self._synthetic_index
            self._synthetic_index += 1
            frame = RawFrame(
                index=index,
                ts_sec=0,
                ts_frac=0,
                ts_resolution=1_000_000,
                orig_len=descriptor.length,
                data=payload,
            )
        else:
            frame = RawFrame(
                index=meta.index,
                ts_sec=meta.ts_sec,
                ts_frac=meta.ts_frac,
                ts_resolution=meta.ts_resolution,
                orig_len=meta.orig_len,
                data=payload,
            )
        if frame.index in self._in_flight:
            raise ValueError(
                f"frame index {frame.index} is already in flight; frame "
                "indexes must be unique while queued"
            )
        self._in_flight[frame.index] = (
            queue,
            descriptor.mbuf,
            descriptor.length,
        )
        self.frames_by_queue[queue] += 1
        return frame

    def receive(self, max_frames: int) -> list[RawFrame]:
        _check_positive("max_frames", max_frames)
        self._pump()
        frames: list[RawFrame] = []
        remaining = max_frames
        start = self._next_queue
        while remaining > 0:
            progressed = False
            for offset in range(self.port.rx_queues):
                if remaining <= 0:
                    break
                queue = (start + offset) % self.port.rx_queues
                descriptors = self.port.rx_burst(queue, remaining)
                if not descriptors:
                    continue
                progressed = True
                remaining -= len(descriptors)
                self._next_queue = (queue + 1) % self.port.rx_queues
                for descriptor in descriptors:
                    frames.append(
                        self._frame_for(descriptor, queue)
                    )
            if not progressed:
                break
            start = self._next_queue
        self.frames_received += len(frames)
        return frames

    def take_in_flight(self, index: int) -> tuple[int, int, int] | None:
        """Remove and return ``(rx_queue, mbuf, length)`` for a frame."""
        return self._in_flight.pop(index, None)

    def metrics(self) -> dict[str, int]:
        pool = self.port.pool
        rx_refilled = sum(ring.refilled for ring in self.port.rx_rings)
        rx_consumed = sum(ring.consumed for ring in self.port.rx_rings)
        tx_enqueued = sum(ring.enqueued for ring in self.port.tx_rings)
        tx_dequeued = sum(ring.dequeued for ring in self.port.tx_rings)
        tx_short = sum(ring.short_bursts for ring in self.port.tx_rings)
        tx_full = sum(ring.full_events for ring in self.port.tx_rings)
        return {
            "dpdk_mq_frames_received": self.frames_received,
            "dpdk_mq_frames_in_flight": len(self._in_flight),
            "dpdk_mq_synthetic_metadata": self.synthetic_metadata,
            "dpdk_mq_mbufs_in_use": pool.in_use,
            "dpdk_mq_mbufs_free": pool.free_mbufs,
            "dpdk_mq_mbufs_allocated": pool.allocated,
            "dpdk_mq_mbufs_freed": pool.freed,
            "dpdk_mq_mbuf_alloc_failures": pool.alloc_failures,
            "dpdk_mq_rx_refilled": rx_refilled,
            "dpdk_mq_rx_consumed": rx_consumed,
            "dpdk_mq_tx_enqueued": tx_enqueued,
            "dpdk_mq_tx_dequeued": tx_dequeued,
            "dpdk_mq_tx_short_bursts": tx_short,
            "dpdk_mq_tx_full_events": tx_full,
            "dpdk_mq_refill_shortfalls": sum(self.port.refill_shortfalls),
            "dpdk_mq_rx_burst_packets": sum(self.port.rx_burst_packets),
            "dpdk_mq_tx_burst_packets": sum(self.port.tx_burst_packets),
        }


class DpdkQueueVerdictSink:
    """``VerdictSink`` applying live decisions with queue affinity.

    A ``pass`` decision bursts the mbuf onto the TX queue mapped from its RX
    queue (``rx_queue % tx_queues``). If that TX ring is full, queued TX
    descriptors are drained through the peer (freeing their mbufs) and the
    burst is retried once; if it still cannot be enqueued the mbuf is freed
    fail-closed and counted in ``tx_full_drops``. A ``drop`` decision frees
    the mbuf immediately. Decisions with no in-flight frame are counted in
    ``unmatched_decisions`` and closed.

    ``tx_free_thresh`` (0 disables) keeps a headroom margin on each
    queue-affine TX ring: when the target ring's free descriptor count is
    at or below the threshold before a passed frame is enqueued, queued
    TX descriptors are drained through the peer first and the drain is
    counted in ``tx_headroom_drains``.

    With a sharded ``verdict_map`` (``xdpaction.ShardedVerdictMap`` with one
    shard per RX queue) each matched decision is first published into its RX
    queue's shard stamped with ``generation`` and then applied through the
    ``shim`` (``xdpaction.ShardedActionShim``, created over the map when not
    given). Enforcement follows the shim's ``XDP_PASS``/``XDP_DROP`` result
    instead of the raw decision, so every shim fail-closed reason (missing,
    mismatched, stale, invalid action, missing shard) frees the mbuf with the
    log flag and never the mark flag. Matched decisions whose enforcement
    action is neither ``pass`` nor ``drop`` are counted in
    ``invalid_decisions``; unmatched decisions are counted without being
    published. With the map disabled every ``dpdk_mq_verdict_*`` counter is
    0 and behavior is unchanged.
    """

    def __init__(
        self,
        source: DpdkQueueSource,
        verdict_map: ShardedVerdictMap | None = None,
        shim: ShardedActionShim | None = None,
        *,
        generation: int = 0,
        tx_free_thresh: int = 0,
    ) -> None:
        self.source = source
        if shim is not None and verdict_map is None:
            raise ValueError(
                "verdict_map is required when shim is provided"
            )
        if verdict_map is not None:
            if verdict_map.shards != source.port.rx_queues:
                raise ValueError(
                    f"verdict map has {verdict_map.shards} shards but the "
                    f"port has {source.port.rx_queues} RX queues"
                )
            if shim is None:
                shim = ShardedActionShim(verdict_map)
        if (
            isinstance(generation, bool)
            or not isinstance(generation, int)
            or generation < 0
        ):
            raise ValueError(
                "generation must be a non-negative integer, "
                f"got {generation!r}"
            )
        if (
            isinstance(tx_free_thresh, bool)
            or not isinstance(tx_free_thresh, int)
            or tx_free_thresh < 0
        ):
            raise ValueError(
                "tx_free_thresh must be a non-negative integer, "
                f"got {tx_free_thresh!r}"
            )
        tx_ring_size = source.port.tx_rings[0].size
        if tx_free_thresh >= tx_ring_size:
            raise ValueError(
                "tx_free_thresh must be smaller than the TX ring size "
                f"({tx_ring_size}), got {tx_free_thresh}"
            )
        self.tx_free_thresh = tx_free_thresh
        self.tx_headroom_drains = 0
        self.verdict_map = verdict_map
        self.shim = shim
        self.generation = generation
        self.invalid_decisions = 0
        self.transmitted = 0
        self.dropped_freed = 0
        self.tx_full_drops = 0
        self.unmatched_decisions = 0
        self.logged = 0
        self.marked = 0
        self.transmitted_by_queue = [0] * source.port.tx_queues
        self.dropped_by_rx_queue = [0] * source.port.rx_queues

    def emit(self, decision: LiveDecision) -> None:
        entry = self.source.take_in_flight(decision.index)
        if entry is None:
            self.unmatched_decisions += 1
            return
        rx_queue, mbuf, length = entry
        port = self.source.port
        tx_queue = port.tx_queue_for_rx(rx_queue)
        passed = decision.passed
        log = decision.log
        mark = decision.mark
        if self.verdict_map is not None:
            if decision.action not in (PASS, DROP):
                self.invalid_decisions += 1
            verdict_entry = entry_from_decision(
                decision, self.generation
            )
            self.verdict_map.put(rx_queue, verdict_entry)
            result = self.shim.apply(
                rx_queue, decision.index, self.generation
            )
            passed = result.passed
            log = result.log
            mark = result.mark
        if passed:
            tx_ring = port.tx_rings[tx_queue]
            if (
                self.tx_free_thresh
                and tx_ring.free <= self.tx_free_thresh
            ):
                self.source.peer.poll_tx()
                self.tx_headroom_drains += 1
            descriptor = DpdkDescriptor(mbuf, length)
            accepted = port.tx_burst(tx_queue, [descriptor])
            if accepted == 0:
                self.source.peer.poll_tx()
                accepted = port.tx_burst(tx_queue, [descriptor])
            if accepted == 1:
                self.transmitted += 1
                self.transmitted_by_queue[tx_queue] += 1
            else:
                self.tx_full_drops += 1
                port.pool.free_chain(mbuf)
        else:
            self.dropped_freed += 1
            self.dropped_by_rx_queue[rx_queue] += 1
            port.pool.free_chain(mbuf)
        if log:
            self.logged += 1
        if mark:
            self.marked += 1

    def metrics(self) -> dict[str, int]:
        metrics = {
            "dpdk_mq_enforced_passed": self.transmitted,
            "dpdk_mq_enforced_dropped": self.dropped_freed,
            "dpdk_mq_tx_full_drops": self.tx_full_drops,
            "dpdk_mq_tx_headroom_drains": self.tx_headroom_drains,
            "dpdk_mq_unmatched_decisions": self.unmatched_decisions,
            "dpdk_mq_logged": self.logged,
            "dpdk_mq_marked": self.marked,
        }
        metrics.update(
            sharded_verdict_metrics(
                "dpdk_mq",
                self.verdict_map,
                self.shim,
                invalid_decisions=self.invalid_decisions,
            )
        )
        return metrics


def queue_metrics(
    port: DpdkQueuePort, peer: DpdkQueuePeer, source: DpdkQueueSource
) -> dict[str, list[dict[str, int]]]:
    """Return per-RX-queue and per-TX-queue counters for reports."""
    rx_queue_docs: list[dict[str, int]] = []
    for queue in range(port.rx_queues):
        ring = port.rx_rings[queue]
        rx_queue_docs.append(
            {
                "queue": queue,
                "delivered": peer.delivered_by_queue[queue],
                "segmented": peer.segmented_frames_by_queue[queue],
                "missed": peer.rx_missed[queue],
                "nombuf": peer.rx_nombuf[queue],
                "refilled": ring.refilled,
                "consumed": ring.consumed,
                "burst_packets": port.rx_burst_packets[queue],
                "frames_received": source.frames_by_queue[queue],
                "refill_shortfalls": port.refill_shortfalls[queue],
            }
        )
    tx_queue_docs: list[dict[str, int]] = []
    for queue in range(port.tx_queues):
        ring = port.tx_rings[queue]
        tx_queue_docs.append(
            {
                "queue": queue,
                "enqueued": ring.enqueued,
                "dequeued": ring.dequeued,
                "short_bursts": ring.short_bursts,
                "full_events": ring.full_events,
                "burst_packets": port.tx_burst_packets[queue],
                "peer_consumed": peer.tx_consumed_by_queue[queue],
                "peer_bytes": peer.tx_bytes_by_queue[queue],
            }
        )
    return {"rx": rx_queue_docs, "tx": tx_queue_docs}


def dpdk_queue_metrics(
    port: DpdkQueuePort,
    peer: DpdkQueuePeer,
    source: DpdkQueueSource,
    sink: DpdkQueueVerdictSink,
) -> dict[str, Any]:
    """Flatten the multi-queue DPDK model configuration and counters."""
    metrics: dict[str, Any] = {
        "dpdk_mq_mbuf_size": port.pool.mbuf_size,
        "dpdk_mq_mbuf_segments": port.max_segments,
        "dpdk_mq_pool_size": port.pool.pool_size,
        "dpdk_mq_rx_queues": port.rx_queues,
        "dpdk_mq_tx_queues": port.tx_queues,
        "dpdk_mq_rx_desc_size": port.rx_rings[0].size,
        "dpdk_mq_tx_desc_size": port.tx_rings[0].size,
        "dpdk_mq_reta_size": peer.rss.reta_size,
    }
    metrics.update(peer.rss.metrics())
    metrics.update(peer.metrics())
    metrics.update(source.metrics())
    metrics.update(sink.metrics())
    return metrics


def pump_dpdk_queues(
    loop: IngestLoop, source: DpdkQueueSource
) -> list[LiveDecision]:
    """Run ``loop`` until ``source`` is exhausted, then drain every TX.

    ``IngestLoop.run`` returns when a source has no frames right now, which
    happens when in-flight frames hold every pool mbuf; each run drains the
    live path (so the verdict sink frees or transmits mbufs), then the loop
    is started again until the source is exhausted. Finally the peer drains
    all TX queues so the pool returns to all-free after shutdown.
    """
    decisions: list[LiveDecision] = []
    while True:
        decisions.extend(loop.run())
        if source.exhausted:
            break
    peer = source.peer
    while peer.poll_tx():
        pass
    return decisions
