"""DPDK mempool and RX/TX burst port reference model for ingestion (Phase 4).

Phase 4 targets AF_XDP or DPDK ingestion. ``firebreak.xdp`` models the AF_XDP
socket side (UMEM chunks and FILL/RX/TX/COMPLETION rings); this module models
the DPDK side in platform-independent Python:

- ``MbufPool`` is the packet buffer pool: fixed-size mbufs addressed by mbuf
  index, allocated and freed explicitly, with optional multi-segment mbuf
  chains (a head mbuf linked to tail segments) for jumbo frames, size
  validation, and alloc/free counters.
- ``DpdkRxRing`` / ``DpdkTxRing`` are fixed-size descriptor rings with
  free-running head/tail indexes and slot wraparound. RX descriptors are
  refilled with mbufs from the pool and become ready when the peer writes a
  frame into them; TX enqueue is a partial-accept burst (DPDK's
  ``rte_eth_tx_burst`` returns how many descriptors it accepted) instead of
  AF_XDP's all-or-nothing reserve.
- ``DpdkPort`` pairs a pool with an RX and a TX descriptor ring.
- ``DpdkPeer`` is the simulated NIC/PMD side: it refills RX descriptors from
  the pool, delivers pending frames into ready RX descriptors (chaining extra
  mbufs when a frame spans segments), consumes TX descriptors, frees
  transmitted mbufs/chains, and captures payloads.
- ``DpdkSource`` implements ``firebreak.ingest.FrameSource`` over RX bursts and
  tracks mbuf ownership per in-flight frame.
- ``DpdkVerdictSink`` implements ``firebreak.ingest.VerdictSink``: ``pass``
  bursts the mbuf onto TX (draining queued TX and retrying once when the TX
  ring is full), ``drop`` frees the mbuf, and a still-full TX ring fails closed
  by freeing the mbuf and counting ``tx_full_drops``. An optional
  ``xdpaction.VerdictShimPath`` routes each decision through the modelled XDP
  verdict map and action shim before enforcement.

Real DPDK ports need EAL, hugepages, a bound NIC and a Linux host, so the
adapter layer stays modelled here; the mbuf ownership and burst rules are the
golden reference for that adapter. See docs/dpdk.md.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from typing import Any, Iterable, Sequence

from .ingest import IngestLoop
from .livepath import LiveDecision
from .pcap import RawFrame
from .xdpaction import VerdictShimPath, verdict_shim_metrics

DEFAULT_MBUF_SIZE = 2048
DEFAULT_POOL_SIZE = 256
DEFAULT_MAX_SEGMENTS = 1
DEFAULT_RX_DESC_SIZE = 64
DEFAULT_TX_DESC_SIZE = 64


def _check_positive(name: str, value: int) -> None:
    if value < 1:
        raise ValueError(f"{name} must be at least 1, got {value}")


def _check_power_of_two(name: str, value: int) -> None:
    _check_positive(name, value)
    if value & (value - 1):
        raise ValueError(f"{name} must be a power of two, got {value}")


@dataclass(frozen=True)
class DpdkDescriptor:
    """One DPDK packet descriptor: an mbuf index and payload length."""

    mbuf: int
    length: int = 0


class MbufPool:
    """Fixed-size packet buffer pool addressed by mbuf index.

    Mbuf ``i`` has address ``i * mbuf_size``. Mbufs are allocated and freed
    explicitly; writing or reading only succeeds for an allocated mbuf, and a
    payload larger than ``mbuf_size`` is rejected. A DPDK mempool can run dry,
    which returns ``None`` from ``alloc``/``alloc_chain`` and increments
    ``alloc_failures`` so RX refill code can surface no-mbuf conditions instead
    of crashing. Mbufs can be linked into multi-segment chains (``link``,
    ``alloc_chain``) for jumbo frames; the chain's head carries the identity
    while ``write_chain``/``read_chain``/``free_chain`` span all segments.
    """

    def __init__(
        self,
        mbuf_size: int = DEFAULT_MBUF_SIZE,
        pool_size: int = DEFAULT_POOL_SIZE,
    ) -> None:
        _check_positive("mbuf_size", mbuf_size)
        _check_positive("pool_size", pool_size)
        self.mbuf_size = mbuf_size
        self.pool_size = pool_size
        self._data = bytearray(mbuf_size * pool_size)
        self._free_mbufs: deque[int] = deque(range(pool_size))
        self._in_use = [False] * pool_size
        self._next: list[int | None] = [None] * pool_size
        self.in_use = 0
        self.allocated = 0
        self.freed = 0
        self.alloc_failures = 0

    @property
    def free_mbufs(self) -> int:
        return len(self._free_mbufs)

    @property
    def total_bytes(self) -> int:
        return self.mbuf_size * self.pool_size

    def _check_index(self, index: int) -> None:
        if index < 0 or index >= self.pool_size:
            raise IndexError(f"mbuf index {index} out of range")

    def addr(self, index: int) -> int:
        self._check_index(index)
        return index * self.mbuf_size

    def index_of(self, addr: int) -> int:
        if addr < 0 or addr >= self.total_bytes or addr % self.mbuf_size:
            raise ValueError(f"address {addr} is not an mbuf boundary")
        return addr // self.mbuf_size

    def is_allocated(self, index: int) -> bool:
        self._check_index(index)
        return self._in_use[index]

    def alloc(self) -> int | None:
        """Allocate one mbuf; return its index or ``None`` when exhausted."""
        if not self._free_mbufs:
            self.alloc_failures += 1
            return None
        index = self._free_mbufs.popleft()
        self._in_use[index] = True
        self.in_use += 1
        self.allocated += 1
        return index

    def free(self, index: int) -> None:
        self._check_index(index)
        if not self._in_use[index]:
            raise ValueError(f"mbuf {index} is not allocated")
        if self._next[index] is not None:
            raise ValueError(
                f"mbuf {index} heads a multi-segment chain; free the chain"
            )
        self._in_use[index] = False
        self._free_mbufs.append(index)
        self.in_use -= 1
        self.freed += 1

    def link(self, head: int, tail: int) -> None:
        """Link an allocated tail mbuf/chain after an allocated head mbuf."""
        self._check_index(head)
        self._check_index(tail)
        if not self._in_use[head] or not self._in_use[tail]:
            raise ValueError("cannot link unallocated mbufs")
        if head == tail:
            raise ValueError("cannot link an mbuf to itself")
        if self._next[head] is not None:
            raise ValueError(f"mbuf {head} already has a next segment")
        cursor: int | None = tail
        while cursor is not None:
            if cursor == head:
                raise ValueError("linking would create an mbuf chain cycle")
            cursor = self._next[cursor]
        self._next[head] = tail

    def alloc_chain(self, segments: int) -> int | None:
        """Allocate an atomic chain of ``segments`` mbufs; return its head."""
        _check_positive("segments", segments)
        if segments > self.free_mbufs:
            self.alloc_failures += 1
            return None
        mbufs: list[int] = []
        for _ in range(segments):
            mbuf = self.alloc()
            if mbuf is None:  # pragma: no cover - guarded by free_mbufs
                raise RuntimeError("mbuf pool ran dry during chain allocation")
            mbufs.append(mbuf)
        for left, right in zip(mbufs, mbufs[1:]):
            self._next[left] = right
        return mbufs[0]

    def chain(self, head: int) -> tuple[int, ...]:
        """Return the mbuf indexes of the chain starting at ``head``."""
        self._check_index(head)
        if not self._in_use[head]:
            raise ValueError(f"mbuf {head} is not allocated")
        chain = [head]
        cursor = self._next[head]
        while cursor is not None:
            if cursor in chain or len(chain) >= self.pool_size:
                raise RuntimeError("mbuf chain is cyclic")
            self._check_index(cursor)
            if not self._in_use[cursor]:
                raise RuntimeError(
                    f"mbuf {cursor} in chain is not allocated"
                )
            chain.append(cursor)
            cursor = self._next[cursor]
        return tuple(chain)

    def chain_length(self, head: int) -> int:
        return len(self.chain(head))

    def capacity(self, head: int) -> int:
        """Total payload bytes across the chain starting at ``head``."""
        return self.chain_length(head) * self.mbuf_size

    def write_chain(self, head: int, payload: bytes) -> int:
        """Write ``payload`` across the chain starting at ``head``."""
        chain = self.chain(head)
        capacity = len(chain) * self.mbuf_size
        if len(payload) > capacity:
            raise ValueError(
                f"payload of {len(payload)} bytes does not fit in a "
                f"{len(chain)}-segment x {self.mbuf_size}-byte mbuf chain"
            )
        offset = 0
        for index in chain:
            if offset >= len(payload):
                break
            chunk = payload[offset:offset + self.mbuf_size]
            start = index * self.mbuf_size
            self._data[start:start + len(chunk)] = chunk
            offset += len(chunk)
        return len(payload)

    def read_chain(self, head: int, length: int) -> bytes:
        """Read ``length`` payload bytes across the chain at ``head``."""
        chain = self.chain(head)
        capacity = len(chain) * self.mbuf_size
        if length < 0 or length > capacity:
            raise ValueError(
                f"read length {length} outside mbuf chain capacity "
                f"{capacity}"
            )
        out = bytearray()
        remaining = length
        for index in chain:
            if remaining <= 0:
                break
            take = min(remaining, self.mbuf_size)
            start = index * self.mbuf_size
            out += self._data[start:start + take]
            remaining -= take
        return bytes(out)

    def free_chain(self, head: int) -> None:
        """Free every mbuf in the chain starting at ``head``."""
        chain = self.chain(head)
        for index in chain:
            self._next[index] = None
        for index in chain:
            self.free(index)

    def write(self, index: int, payload: bytes) -> int:
        self._check_index(index)
        if not self._in_use[index]:
            raise ValueError(f"mbuf {index} is not allocated")
        if len(payload) > self.mbuf_size:
            raise ValueError(
                f"payload of {len(payload)} bytes does not fit in a "
                f"{self.mbuf_size}-byte mbuf"
            )
        start = index * self.mbuf_size
        self._data[start:start + len(payload)] = payload
        return len(payload)

    def read(self, index: int, length: int) -> bytes:
        self._check_index(index)
        if not self._in_use[index]:
            raise ValueError(f"mbuf {index} is not allocated")
        if length < 0 or length > self.mbuf_size:
            raise ValueError(
                f"read length {length} outside mbuf size {self.mbuf_size}"
            )
        start = index * self.mbuf_size
        return bytes(self._data[start:start + length])

    def stats(self) -> dict[str, int]:
        return {
            "mbuf_size": self.mbuf_size,
            "pool_size": self.pool_size,
            "in_use": self.in_use,
            "free_mbufs": self.free_mbufs,
            "allocated": self.allocated,
            "freed": self.freed,
            "alloc_failures": self.alloc_failures,
        }


class DpdkRxRing:
    """Fixed-size NIC RX descriptor ring (driver producer, userspace consumer).

    Descriptors are refilled with mbuf indexes from the pool. A refilled
    descriptor is empty until the peer writes a frame and marks it ready;
    ``consume`` only hands out the ready prefix at the tail, freeing slots for
    refill. ``head`` and ``tail`` are free-running and wrap with
    ``index & (size - 1)``, so ``size`` must be a power of two.
    """

    def __init__(self, size: int, name: str = "rx") -> None:
        _check_power_of_two(f"{name} size", size)
        self.name = name
        self.size = size
        self.head = 0
        self.tail = 0
        self._slots: list[DpdkDescriptor | None] = [None] * size
        self._ready = [False] * size
        self.ready = 0
        self.refilled = 0
        self.marked = 0
        self.consumed = 0

    @property
    def available(self) -> int:
        """Refilled descriptors in the ring, ready or not."""
        return self.head - self.tail

    @property
    def free(self) -> int:
        """Slots the driver may refill."""
        return self.size - self.available

    @property
    def empty(self) -> int:
        """Refilled descriptors that do not yet hold a frame."""
        return self.available - self.ready

    def refill(self, mbufs: Sequence[int]) -> int:
        """Append empty descriptors for ``mbufs``; return how many fit."""
        accepted = min(len(mbufs), self.free)
        mask = self.size - 1
        for offset in range(accepted):
            slot = (self.head + offset) & mask
            self._slots[slot] = DpdkDescriptor(mbufs[offset], 0)
            self._ready[slot] = False
        self.head += accepted
        self.refilled += accepted
        return accepted

    def next_empty_mbuf(self) -> int | None:
        """Return the mbuf of the next empty descriptor, if any."""
        if self.ready >= self.available:
            return None
        slot = (self.tail + self.ready) & (self.size - 1)
        descriptor = self._slots[slot]
        return None if descriptor is None else descriptor.mbuf

    def mark_ready(self, length: int) -> int | None:
        """Fill the next empty descriptor with ``length``; return its mbuf."""
        if length < 0:
            raise ValueError(f"descriptor length must not be negative, got {length}")
        if self.ready >= self.available:
            return None
        slot = (self.tail + self.ready) & (self.size - 1)
        descriptor = self._slots[slot]
        if descriptor is None:
            return None
        self._slots[slot] = DpdkDescriptor(descriptor.mbuf, length)
        self._ready[slot] = True
        self.ready += 1
        self.marked += 1
        return descriptor.mbuf

    def consume(self, max_count: int) -> list[DpdkDescriptor]:
        """Consume up to ``max_count`` ready descriptors from the tail."""
        _check_positive("max_count", max_count)
        count = min(max_count, self.ready)
        if count == 0:
            return []
        mask = self.size - 1
        descriptors: list[DpdkDescriptor] = []
        for offset in range(count):
            slot = (self.tail + offset) & mask
            descriptor = self._slots[slot]
            if descriptor is None or not self._ready[slot]:
                raise RuntimeError("RX ring is out of sync with its ready count")
            descriptors.append(descriptor)
            self._slots[slot] = None
            self._ready[slot] = False
        self.tail += count
        self.ready -= count
        self.consumed += count
        return descriptors

    def stats(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "size": self.size,
            "head": self.head,
            "tail": self.tail,
            "available": self.available,
            "ready": self.ready,
            "empty": self.empty,
            "free": self.free,
            "refilled": self.refilled,
            "marked": self.marked,
            "consumed": self.consumed,
        }


class DpdkTxRing:
    """Fixed-size NIC TX descriptor ring with partial-accept burst enqueue.

    ``enqueue`` accepts up to ``free`` descriptors and returns the accepted
    count, matching ``rte_eth_tx_burst``; unaccepted descriptors stay with the
    caller (which must retry or free their mbufs rather than leaking them).
    ``dequeue`` is the driver side that consumes descriptors for transmission.
    """

    def __init__(self, size: int, name: str = "tx") -> None:
        _check_power_of_two(f"{name} size", size)
        self.name = name
        self.size = size
        self.head = 0
        self.tail = 0
        self._slots: list[DpdkDescriptor | None] = [None] * size
        self.enqueued = 0
        self.dequeued = 0
        self.short_bursts = 0
        self.full_events = 0

    @property
    def available(self) -> int:
        """Enqueued descriptors not yet dequeued by the driver."""
        return self.head - self.tail

    @property
    def free(self) -> int:
        return self.size - self.available

    def enqueue(self, descriptors: Sequence[DpdkDescriptor]) -> int:
        """Accept the prefix of ``descriptors`` that fits; return its length."""
        if not descriptors:
            return 0
        accepted = min(len(descriptors), self.free)
        mask = self.size - 1
        for offset in range(accepted):
            self._slots[(self.head + offset) & mask] = descriptors[offset]
        self.head += accepted
        self.enqueued += accepted
        if accepted < len(descriptors):
            self.short_bursts += 1
            if accepted == 0:
                self.full_events += 1
        return accepted

    def dequeue(self, max_count: int) -> list[DpdkDescriptor]:
        """Consume up to ``max_count`` descriptors from the tail."""
        _check_positive("max_count", max_count)
        count = min(max_count, self.available)
        if count == 0:
            return []
        mask = self.size - 1
        descriptors: list[DpdkDescriptor] = []
        for offset in range(count):
            slot = (self.tail + offset) & mask
            descriptor = self._slots[slot]
            if descriptor is None:
                raise RuntimeError("TX ring is out of sync with its head")
            descriptors.append(descriptor)
            self._slots[slot] = None
        self.tail += count
        self.dequeued += count
        return descriptors

    def stats(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "size": self.size,
            "head": self.head,
            "tail": self.tail,
            "available": self.available,
            "free": self.free,
            "enqueued": self.enqueued,
            "dequeued": self.dequeued,
            "short_bursts": self.short_bursts,
            "full_events": self.full_events,
        }


class DpdkPort:
    """DPDK port model: an mbuf pool plus RX and TX descriptor rings.

    The RX ring is sized by ``rx_desc_size`` and the TX ring by
    ``tx_desc_size`` (both powers of two). ``max_segments`` caps how many mbufs
    a frame may chain (default 1, so frames fit in a single mbuf); a port's
    maximum frame size is ``mbuf_size * max_segments``. Userspace calls
    ``rx_burst`` and ``tx_burst``; the driver/NIC side is simulated by
    ``DpdkPeer``. ``refill_rx`` allocates pool mbufs into empty RX descriptors
    the way a PMD refills its RX ring.
    """

    def __init__(
        self,
        *,
        mbuf_size: int = DEFAULT_MBUF_SIZE,
        pool_size: int = DEFAULT_POOL_SIZE,
        rx_desc_size: int = DEFAULT_RX_DESC_SIZE,
        tx_desc_size: int = DEFAULT_TX_DESC_SIZE,
        max_segments: int = DEFAULT_MAX_SEGMENTS,
    ) -> None:
        _check_positive("max_segments", max_segments)
        self.max_segments = max_segments
        self.pool = MbufPool(mbuf_size, pool_size)
        self.rx = DpdkRxRing(rx_desc_size, "rx")
        self.tx = DpdkTxRing(tx_desc_size, "tx")
        self.rx_burst_packets = 0
        self.tx_burst_packets = 0
        self.refill_shortfalls = 0

    @property
    def max_frame_bytes(self) -> int:
        return self.pool.mbuf_size * self.max_segments

    def rings(self) -> tuple[DpdkRxRing, DpdkTxRing]:
        return (self.rx, self.tx)

    def refill_rx(self, count: int) -> int:
        """Allocate up to ``count`` pool mbufs into empty RX descriptors."""
        _check_positive("count", count)
        wanted = min(count, self.rx.free)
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
        accepted = self.rx.refill(mbufs)
        if accepted < len(mbufs):  # pragma: no cover - guarded by rx.free
            for mbuf in mbufs[accepted:]:
                self.pool.free(mbuf)
            raise RuntimeError("RX ring unexpectedly full")
        return accepted

    def rx_burst(self, max_packets: int) -> list[DpdkDescriptor]:
        """Return up to ``max_packets`` ready RX descriptors."""
        _check_positive("max_packets", max_packets)
        descriptors = self.rx.consume(max_packets)
        self.rx_burst_packets += len(descriptors)
        return descriptors

    def tx_burst(self, descriptors: Sequence[DpdkDescriptor]) -> int:
        """Enqueue as many descriptors as fit; return the accepted count."""
        for descriptor in descriptors:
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
        accepted = self.tx.enqueue(descriptors)
        self.tx_burst_packets += accepted
        return accepted


class DpdkPeer:
    """Simulated NIC/PMD side of a DPDK port.

    Frames offered to the peer wait until ``deliver`` can refill an RX
    descriptor with a pool mbuf, write the payload, and mark it ready. If the
    RX ring is full of ready descriptors the peer counts ``rx_missed`` and
    stops; if the mempool is exhausted it counts ``rx_nombuf`` and stops
    without dropping the pending frame. ``poll_tx`` consumes TX descriptors,
    records the transmitted payload, frees each mbuf back to the pool, and
    returns how many descriptors it consumed.

    Replay metadata (frame index, timestamps) is keyed by mbuf index so
    ``DpdkSource`` can rebuild the original ``RawFrame``; a real adapter takes
    that metadata from the driver or supplies its own.
    """

    def __init__(
        self,
        port: DpdkPort,
        frames: Iterable[RawFrame] = (),
        *,
        capture_tx: bool = False,
    ) -> None:
        self.port = port
        self.capture_tx = capture_tx
        self.captured_tx: list[bytes] = []
        self._pending: deque[RawFrame] = deque()
        self._rx_meta: dict[int, RawFrame] = {}
        self.offered = 0
        self.delivered = 0
        self.segmented_frames = 0
        self.tx_consumed = 0
        self.transmitted_bytes = 0
        self.rx_missed = 0
        self.rx_nombuf = 0
        for frame in frames:
            self.offer(frame)

    def offer(self, frame: RawFrame) -> None:
        """Queue one frame for delivery into the RX ring."""
        if len(frame.data) > self.port.max_frame_bytes:
            raise ValueError(
                f"frame {frame.index} is {len(frame.data)} bytes, larger than "
                f"the {self.port.max_frame_bytes}-byte mbuf capacity "
                f"({self.port.pool.mbuf_size} bytes x "
                f"{self.port.max_segments} segments)"
            )
        self._pending.append(frame)
        self.offered += 1

    @property
    def frames_pending(self) -> int:
        return len(self._pending)

    def deliver(self, max_frames: int | None = None) -> int:
        """Move pending frames into ready RX descriptors."""
        if max_frames is not None:
            _check_positive("max_frames", max_frames)
        rx = self.port.rx
        delivered = 0
        while self._pending and (max_frames is None or delivered < max_frames):
            mbuf = rx.next_empty_mbuf()
            if mbuf is None:
                if rx.free <= 0:
                    self.rx_missed += 1
                    break
                if self.port.refill_rx(1) == 0:
                    self.rx_nombuf += 1
                    break
                mbuf = rx.next_empty_mbuf()
                if mbuf is None:  # pragma: no cover - refill guarantees one
                    raise RuntimeError(
                        "RX refill did not provide an empty descriptor"
                    )
            frame = self._pending[0]
            segments = max(
                1,
                (len(frame.data) + self.port.pool.mbuf_size - 1)
                // self.port.pool.mbuf_size,
            )
            if segments > 1:
                extra = self.port.pool.alloc_chain(segments - 1)
                if extra is None:
                    self.rx_nombuf += 1
                    break
                self.port.pool.link(mbuf, extra)
            self._pending.popleft()
            self.port.pool.write_chain(mbuf, frame.data)
            marked = rx.mark_ready(len(frame.data))
            if marked != mbuf:  # pragma: no cover - state is consistent
                raise RuntimeError("RX mark_ready did not match empty descriptor")
            self._rx_meta[mbuf] = frame
            if segments > 1:
                self.segmented_frames += 1
            self.delivered += 1
            delivered += 1
        return delivered

    def take_rx_metadata(self, mbuf: int) -> RawFrame | None:
        """Return and remove the replay metadata stored for an RX mbuf."""
        return self._rx_meta.pop(mbuf, None)

    def poll_tx(self, max_frames: int | None = None) -> int:
        """Consume TX descriptors, capture payloads, and free their mbufs."""
        if max_frames is not None:
            _check_positive("max_frames", max_frames)
        consumed = 0
        port = self.port
        pool = port.pool
        while max_frames is None or consumed < max_frames:
            descriptors = port.tx.dequeue(1)
            if not descriptors:
                break
            descriptor = descriptors[0]
            payload = pool.read_chain(
                descriptor.mbuf, descriptor.length
            )
            if self.capture_tx:
                self.captured_tx.append(payload)
            self.transmitted_bytes += len(payload)
            pool.free_chain(descriptor.mbuf)
            self.tx_consumed += 1
            consumed += 1
        return consumed

    def metrics(self) -> dict[str, Any]:
        return {
            "dpdk_peer_offered": self.offered,
            "dpdk_peer_delivered": self.delivered,
            "dpdk_segmented_frames": self.segmented_frames,
            "dpdk_peer_pending": self.frames_pending,
            "dpdk_peer_tx_consumed": self.tx_consumed,
            "dpdk_peer_tx_bytes": self.transmitted_bytes,
            "dpdk_peer_rx_missed": self.rx_missed,
            "dpdk_peer_rx_nombuf": self.rx_nombuf,
        }


class DpdkSource:
    """``FrameSource`` that receives frames from a DPDK port's RX ring.

    Each ``receive`` call first pumps the model: the peer drains queued TX
    descriptors (freeing mbufs) and delivers pending frames into RX
    descriptors, refilling from the mempool as needed. Then up to
    ``max_frames`` descriptors are taken with ``rx_burst``, payload bytes are
    copied out of the pool, and mbuf ownership is recorded per frame index so
    ``DpdkVerdictSink`` can transmit or free it after classification.

    ``exhausted`` is true once the peer has no pending frames and the RX ring
    has no ready descriptors. ``receive`` can return an empty list while not
    exhausted when the mempool is temporarily exhausted by frames in flight;
    the caller runs ``IngestLoop`` again after the live path drains.
    """

    def __init__(self, port: DpdkPort, peer: DpdkPeer) -> None:
        self.port = port
        self.peer = peer
        self._in_flight: dict[int, tuple[int, int]] = {}
        self._synthetic_index = 0
        self.frames_received = 0
        self.synthetic_metadata = 0

    @property
    def in_flight(self) -> int:
        return len(self._in_flight)

    @property
    def exhausted(self) -> bool:
        return self.peer.frames_pending == 0 and self.port.rx.ready == 0

    def _pump(self) -> None:
        self.peer.poll_tx()
        self.peer.deliver()

    def receive(self, max_frames: int) -> list[RawFrame]:
        _check_positive("max_frames", max_frames)
        self._pump()
        descriptors = self.port.rx_burst(max_frames)
        frames: list[RawFrame] = []
        for descriptor in descriptors:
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
                descriptor.mbuf,
                descriptor.length,
            )
            frames.append(frame)
        self.frames_received += len(frames)
        return frames

    def take_in_flight(self, index: int) -> tuple[int, int] | None:
        """Remove and return ``(mbuf, length)`` for one classified frame."""
        return self._in_flight.pop(index, None)

    def metrics(self) -> dict[str, Any]:
        pool = self.port.pool
        rx = self.port.rx
        tx = self.port.tx
        return {
            "dpdk_frames_received": self.frames_received,
            "dpdk_frames_in_flight": len(self._in_flight),
            "dpdk_synthetic_metadata": self.synthetic_metadata,
            "dpdk_mbufs_in_use": pool.in_use,
            "dpdk_mbufs_free": pool.free_mbufs,
            "dpdk_mbufs_allocated": pool.allocated,
            "dpdk_mbufs_freed": pool.freed,
            "dpdk_mbuf_alloc_failures": pool.alloc_failures,
            "dpdk_rx_refilled": rx.refilled,
            "dpdk_rx_consumed": rx.consumed,
            "dpdk_tx_enqueued": tx.enqueued,
            "dpdk_tx_dequeued": tx.dequeued,
            "dpdk_tx_short_bursts": tx.short_bursts,
            "dpdk_tx_full_events": tx.full_events,
            "dpdk_refill_shortfalls": self.port.refill_shortfalls,
            "dpdk_rx_burst_packets": self.port.rx_burst_packets,
            "dpdk_tx_burst_packets": self.port.tx_burst_packets,
        }


class DpdkVerdictSink:
    """``VerdictSink`` that applies live decisions to DPDK mbuf ownership.

    A ``pass`` decision bursts the mbuf onto the TX ring for reinjection; if
    the TX ring is full, queued TX descriptors are drained (which frees their
    mbufs) and the burst is retried once. If it still cannot be enqueued, the
    sink fails closed: the mbuf is freed and counted in ``tx_full_drops``.
    A ``drop`` decision frees the mbuf immediately (the whole chain for a
    multi-segment frame).

    ``tx_free_thresh`` (0 disables) keeps a headroom margin on the TX ring:
    when the ring's free descriptor count is at or below the threshold
    before a passed frame is enqueued, queued TX descriptors are drained
    through the peer first and the drain is counted in
    ``tx_headroom_drains``. This mirrors a DPDK TX ring configured with
    ``tx_free_thresh`` and avoids letting the ring hit zero free slots.

    With a ``verdict_path`` (``xdpaction.VerdictShimPath``) each matched
    decision is first published into an XDP verdict map and applied through
    the kernel-side action shim, and enforcement follows the shim's
    ``XDP_PASS``/``XDP_DROP`` result instead of the raw decision. A shim
    fail-closed result (missing, mismatched, or stale entry, or an action
    other than ``XDP_PASS``/``XDP_DROP``) drops the frame with the log flag
    and is counted in the ``dpdk_verdict_*`` metrics; unmatched decisions are
    counted without being published.
    """

    def __init__(
        self,
        source: DpdkSource,
        verdict_path: VerdictShimPath | None = None,
        *,
        tx_free_thresh: int = 0,
    ) -> None:
        if (
            isinstance(tx_free_thresh, bool)
            or not isinstance(tx_free_thresh, int)
            or tx_free_thresh < 0
        ):
            raise ValueError(
                "tx_free_thresh must be a non-negative integer, "
                f"got {tx_free_thresh!r}"
            )
        tx_ring_size = source.port.tx.size
        if tx_free_thresh >= tx_ring_size:
            raise ValueError(
                "tx_free_thresh must be smaller than the TX ring size "
                f"({tx_ring_size}), got {tx_free_thresh}"
            )
        self.source = source
        self.verdict_path = verdict_path
        self.tx_free_thresh = tx_free_thresh
        self.transmitted = 0
        self.dropped_freed = 0
        self.tx_full_drops = 0
        self.tx_headroom_drains = 0
        self.unmatched_decisions = 0
        self.logged = 0
        self.marked = 0

    def emit(self, decision: LiveDecision) -> None:
        entry = self.source.take_in_flight(decision.index)
        if entry is None:
            self.unmatched_decisions += 1
            return
        mbuf, length = entry
        port = self.source.port
        passed = decision.passed
        log = decision.log
        mark = decision.mark
        if self.verdict_path is not None:
            result = self.verdict_path.apply(decision)
            passed = result.passed
            log = result.log
            mark = result.mark
        if passed:
            if (
                self.tx_free_thresh
                and port.tx.free <= self.tx_free_thresh
            ):
                self.source.peer.poll_tx()
                self.tx_headroom_drains += 1
            descriptor = DpdkDescriptor(mbuf, length)
            accepted = port.tx_burst([descriptor])
            if accepted == 0:
                self.source.peer.poll_tx()
                accepted = port.tx_burst([descriptor])
            if accepted == 1:
                self.transmitted += 1
            else:
                self.tx_full_drops += 1
                port.pool.free_chain(mbuf)
        else:
            self.dropped_freed += 1
            port.pool.free_chain(mbuf)
        if log:
            self.logged += 1
        if mark:
            self.marked += 1

    def metrics(self) -> dict[str, int]:
        metrics = {
            "dpdk_enforced_passed": self.transmitted,
            "dpdk_enforced_dropped": self.dropped_freed,
            "dpdk_tx_full_drops": self.tx_full_drops,
            "dpdk_tx_headroom_drains": self.tx_headroom_drains,
            "dpdk_unmatched_decisions": self.unmatched_decisions,
            "dpdk_logged": self.logged,
            "dpdk_marked": self.marked,
        }
        metrics.update(verdict_shim_metrics("dpdk", self.verdict_path))
        return metrics


def dpdk_metrics(
    port: DpdkPort,
    peer: DpdkPeer,
    source: DpdkSource,
    sink: DpdkVerdictSink,
) -> dict[str, Any]:
    """Flatten the DPDK model configuration and counters for reports."""
    metrics: dict[str, Any] = {
        "dpdk_mbuf_size": port.pool.mbuf_size,
        "dpdk_mbuf_segments": port.max_segments,
        "dpdk_pool_size": port.pool.pool_size,
        "dpdk_rx_desc_size": port.rx.size,
        "dpdk_tx_desc_size": port.tx.size,
    }
    metrics.update(source.metrics())
    metrics.update(peer.metrics())
    metrics.update(sink.metrics())
    return metrics


def pump_dpdk(loop: IngestLoop, source: DpdkSource) -> list[LiveDecision]:
    """Run ``loop`` until ``source`` is exhausted, then drain queued TX.

    ``IngestLoop.run`` returns when a source has no frames right now, which
    happens in the DPDK model when in-flight frames hold every pool mbuf.
    Each run drains the live path (so the verdict sink frees or transmits
    mbufs), and the loop is started again until the source is exhausted.
    Finally the peer consumes queued TX descriptors and frees their mbufs so
    the pool returns to all-free after shutdown.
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
