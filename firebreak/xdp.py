"""AF_XDP UMEM and descriptor ring reference model for ingestion (Phase 4).

Phase 4's next step is AF_XDP or DPDK ingestion. ``firebreak.ingest`` defines
the transport-independent ``FrameSource -> IngestRing -> LivePath ->
VerdictSink`` contract; this module models the AF_XDP pieces a real socket
adapter has to manage, in platform-independent Python:

- ``Umem`` is the user memory area registered with the kernel: fixed-size
  chunks addressed by byte offset (the ``xdp_desc.addr`` field), allocated and
  freed explicitly, with alignment validation and alloc/free counters.
- ``XdpRing`` is a single-producer/single-consumer descriptor ring with the
  AF_XDP index semantics: ``reserve``/``write``/``submit`` on the producer
  side, ``peek``/``read``/``release`` on the consumer side, free-running
  indexes whose slots wrap at ``index & (size - 1)``, and reserve-failure
  counting when the ring is full.
- ``XdpSocket`` pairs a ``Umem`` with the four AF_XDP rings: ``fill`` and
  ``rx`` sized by ``rx_ring_size``, ``tx`` and ``completion`` sized by
  ``tx_ring_size`` (matching libbpf's ``xsk_socket_config``).
- ``XdpPeer`` is the simulated kernel/NIC side of a socket: it consumes FILL
  addresses to post RX descriptors for frames it has been given, consumes TX
  descriptors, and posts completions so chunks can be recycled.
- ``XdpSource`` implements ``firebreak.ingest.FrameSource`` over the RX ring:
  chunks move FILL -> RX -> (pass) TX -> COMPLETION -> UMEM or (drop) straight
  back to UMEM, and chunk ownership is tracked per in-flight frame.
- ``XdpVerdictSink`` implements ``firebreak.ingest.VerdictSink``: ``pass``
  queues the frame on the TX ring for reinjection, ``drop`` frees its chunk,
  and a full TX ring fails closed (the chunk is freed and counted). An
  optional ``xdpaction.VerdictShimPath`` routes each decision through the
  modelled XDP verdict map and action shim before enforcement.

Real AF_XDP sockets need a Linux host with a compatible NIC/driver and UMEM
registration, so the socket layer stays modelled here; the ring index math and
chunk ownership rules are the golden reference for that adapter. See
docs/xdp.md.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from typing import Any, Iterable, Sequence

from .ingest import IngestLoop
from .livepath import LiveDecision
from .pcap import RawFrame
from .xdpaction import VerdictShimPath, verdict_shim_metrics

DEFAULT_CHUNK_SIZE = 2048
DEFAULT_CHUNK_COUNT = 256
DEFAULT_RX_RING_SIZE = 64
DEFAULT_TX_RING_SIZE = 64


def _check_positive(name: str, value: int) -> None:
    if value < 1:
        raise ValueError(f"{name} must be at least 1, got {value}")


def _check_power_of_two(name: str, value: int) -> None:
    _check_positive(name, value)
    if value & (value - 1):
        raise ValueError(f"{name} must be a power of two, got {value}")


@dataclass(frozen=True)
class XdpDescriptor:
    """One ``struct xdp_desc``: a UMEM chunk address, length, and options."""

    addr: int
    length: int
    options: int = 0


class XdpRing:
    """Single-producer/single-consumer descriptor ring (AF_XDP ring model).

    Producer and consumer indexes are free-running counters; entry ``i`` lives
    in slot ``i & (size - 1)`` so ``size`` must be a power of two. The
    producer reserves a contiguous run of free slots (``reserve``), writes the
    entries (``write``), then publishes them (``submit``); the consumer peeks
    up to ``max_count`` published entries (``peek``), reads them (``read``),
    then releases the slots back to the producer (``release``).

    A ``reserve`` request larger than the free space returns ``None`` and
    increments ``reserve_failures`` (AF_XDP's ``ENOBUFS``), leaving the ring
    unchanged. ``push`` and ``pop`` are combined convenience operations.
    """

    def __init__(self, size: int, name: str = "ring") -> None:
        _check_power_of_two(f"{name} size", size)
        self.name = name
        self.size = size
        self.producer = 0
        self.consumer = 0
        self._cached_producer = 0
        self._cached_consumer = 0
        self._slots: list[Any] = [None] * size
        self.reserve_failures = 0
        self.entries_produced = 0
        self.entries_consumed = 0

    @property
    def free(self) -> int:
        """Slots the producer may still reserve, including unpublished ones."""
        return self.size - (self._cached_producer - self._cached_consumer)

    @property
    def available(self) -> int:
        """Published entries the consumer has not yet peeked."""
        return self.producer - self._cached_consumer

    def reserve(self, count: int) -> int | None:
        """Reserve ``count`` slots; return the start index or ``None`` if full."""
        _check_positive("count", count)
        if self._cached_producer != self.producer:
            raise ValueError(
                f"{self.name}: publish the outstanding reservation before "
                "reserving again"
            )
        if count > self.free:
            self.reserve_failures += 1
            return None
        start = self._cached_producer
        self._cached_producer += count
        return start

    def write(self, index: int, entries: Sequence[Any]) -> None:
        """Write ``entries`` into the outstanding reservation at ``index``."""
        pending = self._cached_producer - self.producer
        if index != self.producer:
            raise ValueError(
                f"{self.name}: write must start at the outstanding reservation "
                f"{self.producer}, got {index}"
            )
        if len(entries) != pending:
            raise ValueError(
                f"{self.name}: reservation holds {pending} slots, "
                f"got {len(entries)} entries"
            )
        mask = self.size - 1
        for offset, entry in enumerate(entries):
            self._slots[(index + offset) & mask] = entry

    def submit(self, count: int) -> None:
        """Publish the whole outstanding reservation."""
        pending = self._cached_producer - self.producer
        if count != pending:
            raise ValueError(
                f"{self.name}: submit must publish the {pending} reserved "
                f"entries, got {count}"
            )
        self.producer += count
        self.entries_produced += count

    def peek(self, max_count: int) -> tuple[int, int]:
        """Reserve up to ``max_count`` published entries for reading."""
        _check_positive("max_count", max_count)
        start = self._cached_consumer
        count = min(max_count, self.producer - start)
        self._cached_consumer += count
        return start, count

    def read(self, start: int, count: int) -> list[Any]:
        """Read ``count`` peeked entries starting at ``start``."""
        if count < 0:
            raise ValueError("count must not be negative")
        if start < self.consumer or start + count > self._cached_consumer:
            raise ValueError(
                f"{self.name}: read [{start}, {start + count}) is outside the "
                "peeked entries"
            )
        mask = self.size - 1
        return [self._slots[(start + offset) & mask] for offset in range(count)]

    def release(self, count: int) -> None:
        """Release ``count`` peeked slots back to the producer."""
        pending = self._cached_consumer - self.consumer
        if count < 0 or count > pending:
            raise ValueError(
                f"{self.name}: release {count} exceeds {pending} peeked entries"
            )
        self.consumer += count
        self.entries_consumed += count

    def push(self, entries: Sequence[Any]) -> bool:
        """Reserve, write and submit ``entries`` at once; False when full."""
        if not entries:
            return True
        start = self.reserve(len(entries))
        if start is None:
            return False
        self.write(start, entries)
        self.submit(len(entries))
        return True

    def pop(self, max_count: int) -> list[Any]:
        """Peek, read and release up to ``max_count`` published entries."""
        start, count = self.peek(max_count)
        if count == 0:
            return []
        entries = self.read(start, count)
        self.release(count)
        return entries

    def stats(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "size": self.size,
            "producer": self.producer,
            "consumer": self.consumer,
            "available": self.available,
            "free": self.free,
            "reserve_failures": self.reserve_failures,
            "entries_produced": self.entries_produced,
            "entries_consumed": self.entries_consumed,
        }


class Umem:
    """Fixed-size UMEM chunks addressed by byte offset.

    The UMEM is the user memory area registered with an AF_XDP socket. Each
    chunk has address ``chunk_index * chunk_size``, which is what ring
    descriptors carry in ``xdp_desc.addr``. Chunks are allocated and freed
    explicitly; writing or reading only succeeds for an allocated chunk, and
    a payload larger than ``chunk_size`` is rejected.
    """

    def __init__(
        self,
        chunk_size: int = DEFAULT_CHUNK_SIZE,
        chunk_count: int = DEFAULT_CHUNK_COUNT,
    ) -> None:
        _check_positive("chunk_size", chunk_size)
        _check_positive("chunk_count", chunk_count)
        self.chunk_size = chunk_size
        self.chunk_count = chunk_count
        self._data = bytearray(chunk_size * chunk_count)
        self._free_chunks: deque[int] = deque(range(chunk_count))
        self._in_use = [False] * chunk_count
        self.in_use = 0
        self.allocated = 0
        self.freed = 0
        self.alloc_failures = 0

    @property
    def free_chunks(self) -> int:
        return len(self._free_chunks)

    @property
    def total_bytes(self) -> int:
        return self.chunk_size * self.chunk_count

    def addr(self, chunk_index: int) -> int:
        if chunk_index < 0 or chunk_index >= self.chunk_count:
            raise IndexError(f"chunk index {chunk_index} out of range")
        return chunk_index * self.chunk_size

    def chunk_of(self, addr: int) -> int:
        if addr < 0 or addr >= self.total_bytes or addr % self.chunk_size:
            raise ValueError(f"address {addr} is not a UMEM chunk boundary")
        return addr // self.chunk_size

    def alloc(self) -> int | None:
        """Allocate one chunk; return its address or ``None`` when exhausted."""
        if not self._free_chunks:
            self.alloc_failures += 1
            return None
        chunk = self._free_chunks.popleft()
        self._in_use[chunk] = True
        self.in_use += 1
        self.allocated += 1
        return chunk * self.chunk_size

    def free(self, addr: int) -> None:
        chunk = self.chunk_of(addr)
        if not self._in_use[chunk]:
            raise ValueError(f"UMEM chunk at {addr} is not allocated")
        self._in_use[chunk] = False
        self._free_chunks.append(chunk)
        self.in_use -= 1
        self.freed += 1

    def write(self, addr: int, payload: bytes) -> int:
        chunk = self.chunk_of(addr)
        if not self._in_use[chunk]:
            raise ValueError(f"UMEM chunk at {addr} is not allocated")
        if len(payload) > self.chunk_size:
            raise ValueError(
                f"payload of {len(payload)} bytes does not fit in a "
                f"{self.chunk_size}-byte UMEM chunk"
            )
        self._data[addr:addr + len(payload)] = payload
        return len(payload)

    def read(self, addr: int, length: int) -> bytes:
        chunk = self.chunk_of(addr)
        if not self._in_use[chunk]:
            raise ValueError(f"UMEM chunk at {addr} is not allocated")
        if length < 0 or length > self.chunk_size:
            raise ValueError(
                f"read length {length} outside chunk size {self.chunk_size}"
            )
        return bytes(self._data[addr:addr + length])

    def stats(self) -> dict[str, int]:
        return {
            "chunk_size": self.chunk_size,
            "chunk_count": self.chunk_count,
            "in_use": self.in_use,
            "free_chunks": self.free_chunks,
            "allocated": self.allocated,
            "freed": self.freed,
            "alloc_failures": self.alloc_failures,
        }


class XdpSocket:
    """AF_XDP socket model: a UMEM plus FILL, RX, TX, and COMPLETION rings.

    Userspace owns the producer side of ``fill`` and ``tx`` and the consumer
    side of ``rx`` and ``completion``. ``fill`` and ``rx`` are sized by
    ``rx_ring_size``; ``tx`` and ``completion`` by ``tx_ring_size``, matching
    libbpf's ``xsk_socket_config``. The kernel side of the rings is driven by
    ``XdpPeer``.
    """

    def __init__(
        self,
        *,
        chunk_size: int = DEFAULT_CHUNK_SIZE,
        chunk_count: int = DEFAULT_CHUNK_COUNT,
        rx_ring_size: int = DEFAULT_RX_RING_SIZE,
        tx_ring_size: int = DEFAULT_TX_RING_SIZE,
    ) -> None:
        self.umem = Umem(chunk_size, chunk_count)
        self.fill = XdpRing(rx_ring_size, "fill")
        self.rx = XdpRing(rx_ring_size, "rx")
        self.tx = XdpRing(tx_ring_size, "tx")
        self.completion = XdpRing(tx_ring_size, "completion")
        self.fill_posted = 0
        self.rx_consumed = 0
        self.tx_submitted = 0
        self.completions_recycled = 0

    def rings(self) -> tuple[XdpRing, XdpRing, XdpRing, XdpRing]:
        return (self.fill, self.rx, self.tx, self.completion)

    # -- userspace side -----------------------------------------------------

    def provide_fill(self, count: int) -> int:
        """Allocate free chunks and post their addresses on the FILL ring.

        Returns how many addresses were posted, limited by ``count``, free
        FILL ring slots, and free UMEM chunks.
        """
        _check_positive("count", count)
        available = min(count, self.fill.free, self.umem.free_chunks)
        if available <= 0:
            return 0
        addresses: list[int] = []
        for _ in range(available):
            addr = self.umem.alloc()
            if addr is None:  # pragma: no cover - guarded by free_chunks
                break
            addresses.append(addr)
        if not addresses:
            return 0
        if not self.fill.push(addresses):  # pragma: no cover - guarded by free
            for addr in addresses:
                self.umem.free(addr)
            raise RuntimeError("FILL ring unexpectedly full")
        self.fill_posted += len(addresses)
        return len(addresses)

    def consume_rx(self, max_frames: int) -> list[XdpDescriptor]:
        """Peek, read, and release up to ``max_frames`` RX descriptors."""
        _check_positive("max_frames", max_frames)
        start, count = self.rx.peek(max_frames)
        if count == 0:
            return []
        descriptors: list[XdpDescriptor] = self.rx.read(start, count)
        self.rx.release(count)
        self.rx_consumed += count
        return descriptors

    def transmit(self, addr: int, length: int, options: int = 0) -> bool:
        """Queue one TX descriptor; return False when the TX ring is full."""
        self.umem.chunk_of(addr)
        if length < 1 or length > self.umem.chunk_size:
            raise ValueError(
                f"TX length {length} outside chunk size {self.umem.chunk_size}"
            )
        descriptor = XdpDescriptor(addr=addr, length=length, options=options)
        if not self.tx.push([descriptor]):
            return False
        self.tx_submitted += 1
        return True

    def recycle_completions(self) -> int:
        """Free UMEM chunks listed on the COMPLETION ring back to the pool."""
        addresses = self.completion.pop(self.completion.size)
        for addr in addresses:
            self.umem.free(addr)
        self.completions_recycled += len(addresses)
        return len(addresses)

    # -- kernel side (driven by XdpPeer) -----------------------------------

    def kernel_take_fill(self, max_count: int) -> list[int]:
        """Consume up to ``max_count`` FILL addresses (kernel side)."""
        _check_positive("max_count", max_count)
        return self.fill.pop(max_count)

    def kernel_push_rx(
        self, addr: int, length: int, options: int = 0
    ) -> bool:
        """Post one RX descriptor; return False when the RX ring is full."""
        descriptor = XdpDescriptor(addr=addr, length=length, options=options)
        return self.rx.push([descriptor])

    def kernel_take_tx(self, max_count: int) -> list[XdpDescriptor]:
        """Consume up to ``max_count`` TX descriptors (kernel side)."""
        _check_positive("max_count", max_count)
        return self.tx.pop(max_count)

    def kernel_push_completion(self, addr: int) -> bool:
        """Post one completed TX chunk address; False when COMPLETION is full."""
        return self.completion.push([addr])


class XdpPeer:
    """Simulated kernel/NIC side of an AF_XDP socket.

    Frames offered to the peer (pcap-style ``RawFrame`` records) wait until
    ``deliver`` can move them into UMEM chunks taken from the FILL ring and
    post RX descriptors. ``poll_tx`` consumes TX descriptors, records the
    transmitted payload, and posts the chunk address on the COMPLETION ring.

    The peer keeps each frame's replay metadata (index and timestamps) keyed
    by chunk address so ``XdpSource`` can rebuild the original ``RawFrame``; a
    real adapter takes that metadata from the driver or supplies its own.
    """

    def __init__(
        self,
        socket: XdpSocket,
        frames: Iterable[RawFrame] = (),
        *,
        capture_tx: bool = False,
    ) -> None:
        self.socket = socket
        self.capture_tx = capture_tx
        self.captured_tx: list[bytes] = []
        self._pending: deque[RawFrame] = deque()
        self._rx_meta: dict[int, RawFrame] = {}
        self._pending_completions: deque[int] = deque()
        self.offered = 0
        self.delivered = 0
        self.tx_consumed = 0
        self.transmitted_bytes = 0
        self.completed = 0
        for frame in frames:
            self.offer(frame)

    def offer(self, frame: RawFrame) -> None:
        """Queue one frame for delivery into the RX ring."""
        if len(frame.data) > self.socket.umem.chunk_size:
            raise ValueError(
                f"frame {frame.index} is {len(frame.data)} bytes, larger than "
                f"the {self.socket.umem.chunk_size}-byte UMEM chunk"
            )
        self._pending.append(frame)
        self.offered += 1

    @property
    def frames_pending(self) -> int:
        return len(self._pending)

    @property
    def pending_completions(self) -> int:
        return len(self._pending_completions)

    def deliver(self, max_frames: int | None = None) -> int:
        """Move pending frames into UMEM chunks and post RX descriptors."""
        if max_frames is not None:
            _check_positive("max_frames", max_frames)
        delivered = 0
        while self._pending and (max_frames is None or delivered < max_frames):
            if self.socket.rx.free <= 0 or self.socket.fill.available <= 0:
                break
            addresses = self.socket.kernel_take_fill(1)
            if not addresses:
                break
            addr = addresses[0]
            frame = self._pending.popleft()
            length = self.socket.umem.write(addr, frame.data)
            self._rx_meta[addr] = frame
            if not self.socket.kernel_push_rx(addr, length):
                # Guarded by the RX free check above; restore and fail loudly.
                self._pending.appendleft(frame)
                self._rx_meta.pop(addr, None)
                raise RuntimeError("RX ring filled while delivering a frame")
            self.delivered += 1
            delivered += 1
        return delivered

    def take_rx_metadata(self, addr: int) -> RawFrame | None:
        """Return and remove the replay metadata stored for an RX chunk."""
        return self._rx_meta.pop(addr, None)

    def poll_tx(self, max_frames: int | None = None) -> int:
        """Consume TX descriptors and post chunk completions."""
        if max_frames is not None:
            _check_positive("max_frames", max_frames)
        self._flush_completions()
        consumed = 0
        while max_frames is None or consumed < max_frames:
            if self.socket.completion.free <= 0:
                break
            descriptors = self.socket.kernel_take_tx(1)
            if not descriptors:
                break
            descriptor = descriptors[0]
            payload = self.socket.umem.read(descriptor.addr, descriptor.length)
            if self.capture_tx:
                self.captured_tx.append(payload)
            self.transmitted_bytes += len(payload)
            self.tx_consumed += 1
            self._pending_completions.append(descriptor.addr)
            self._flush_completions()
            consumed += 1
        return consumed

    def _flush_completions(self) -> int:
        posted = 0
        while self._pending_completions and self.socket.kernel_push_completion(
            self._pending_completions[0]
        ):
            self._pending_completions.popleft()
            self.completed += 1
            posted += 1
        return posted

    def metrics(self) -> dict[str, Any]:
        return {
            "xdp_peer_offered": self.offered,
            "xdp_peer_delivered": self.delivered,
            "xdp_peer_pending": self.frames_pending,
            "xdp_peer_tx_consumed": self.tx_consumed,
            "xdp_peer_tx_bytes": self.transmitted_bytes,
            "xdp_peer_completions_posted": self.completed,
            "xdp_peer_pending_completions": len(self._pending_completions),
        }


def drain_tx(socket: XdpSocket, peer: XdpPeer) -> None:
    """Consume queued TX descriptors and recycle their completions."""
    while True:
        consumed = peer.poll_tx()
        recycled = socket.recycle_completions()
        if consumed == 0 and recycled == 0:
            break


class XdpSource:
    """``FrameSource`` that receives frames from an AF_XDP socket's RX ring.

    Each ``receive`` call first pumps the model: TX completions are recycled
    into the UMEM pool, the peer posts completions for transmitted frames,
    free UMEM chunks are posted to the FILL ring, and the peer delivers
    pending frames into RX descriptors. Then up to ``max_frames`` RX
    descriptors are consumed, payload bytes are copied out of UMEM, and chunk
    ownership is recorded per frame index so ``XdpVerdictSink`` can transmit
    or free it after classification.

    ``exhausted`` is true once the peer has no pending frames and the RX ring
    is empty. ``receive`` can return an empty list while not exhausted when
    the UMEM chunk pool is temporarily exhausted by frames in flight; the
    caller runs ``IngestLoop`` again after the live path drains.
    """

    def __init__(self, socket: XdpSocket, peer: XdpPeer) -> None:
        self.socket = socket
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
        return (
            self.peer.frames_pending == 0 and self.socket.rx.available == 0
        )

    def _pump(self) -> None:
        self.socket.recycle_completions()
        self.peer.poll_tx()
        self.socket.recycle_completions()
        self.socket.provide_fill(self.socket.fill.size)
        self.peer.deliver()

    def receive(self, max_frames: int) -> list[RawFrame]:
        _check_positive("max_frames", max_frames)
        self._pump()
        descriptors = self.socket.consume_rx(max_frames)
        frames: list[RawFrame] = []
        for descriptor in descriptors:
            payload = self.socket.umem.read(descriptor.addr, descriptor.length)
            meta = self.peer.take_rx_metadata(descriptor.addr)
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
            self._in_flight[frame.index] = (descriptor.addr, descriptor.length)
            frames.append(frame)
        self.frames_received += len(frames)
        return frames

    def take_in_flight(self, index: int) -> tuple[int, int] | None:
        """Remove and return ``(addr, length)`` for one classified frame."""
        return self._in_flight.pop(index, None)

    def metrics(self) -> dict[str, Any]:
        ring_failures = {
            f"xdp_{ring.name}_reserve_failures": ring.reserve_failures
            for ring in self.socket.rings()
        }
        metrics: dict[str, Any] = {
            "xdp_frames_received": self.frames_received,
            "xdp_frames_in_flight": len(self._in_flight),
            "xdp_synthetic_metadata": self.synthetic_metadata,
            "xdp_umem_chunks_in_use": self.socket.umem.in_use,
            "xdp_umem_free_chunks": self.socket.umem.free_chunks,
            "xdp_umem_allocated": self.socket.umem.allocated,
            "xdp_umem_freed": self.socket.umem.freed,
            "xdp_umem_alloc_failures": self.socket.umem.alloc_failures,
            "xdp_fill_posted": self.socket.fill_posted,
            "xdp_rx_consumed": self.socket.rx_consumed,
            "xdp_tx_submitted": self.socket.tx_submitted,
            "xdp_completions_recycled": self.socket.completions_recycled,
        }
        metrics.update(ring_failures)
        return metrics


class XdpVerdictSink:
    """``VerdictSink`` that applies live decisions to AF_XDP ring ownership.

    A ``pass`` decision queues the frame on the TX ring for reinjection and a
    ``drop`` frees its UMEM chunk immediately. When the TX ring is full the
    sink applies backpressure the way ``IngestLoop`` drains ``LivePath``: it
    consumes queued TX descriptors, recycles their completions, and retries.
    If the TX ring is still full, the frame cannot be enforced, so the sink
    fails closed: the chunk is freed and the event is counted in
    ``tx_full_drops``.

    With a ``verdict_path`` (``xdpaction.VerdictShimPath``) each matched
    decision is first published into an XDP verdict map and applied through
    the kernel-side action shim, and enforcement follows the shim's
    ``XDP_PASS``/``XDP_DROP`` result instead of the raw decision. A shim
    fail-closed result (missing, mismatched, or stale entry, or an action
    other than ``XDP_PASS``/``XDP_DROP``) drops the frame with the log flag
    and is counted in the ``xdp_verdict_*`` metrics; unmatched decisions are
    counted without being published.
    """

    def __init__(
        self,
        source: XdpSource,
        verdict_path: VerdictShimPath | None = None,
    ) -> None:
        self.source = source
        self.verdict_path = verdict_path
        self.transmitted = 0
        self.dropped_freed = 0
        self.tx_full_drops = 0
        self.unmatched_decisions = 0
        self.logged = 0
        self.marked = 0

    def emit(self, decision: LiveDecision) -> None:
        entry = self.source.take_in_flight(decision.index)
        if entry is None:
            self.unmatched_decisions += 1
            return
        addr, length = entry
        socket = self.source.socket
        passed = decision.passed
        log = decision.log
        mark = decision.mark
        if self.verdict_path is not None:
            result = self.verdict_path.apply(decision)
            passed = result.passed
            log = result.log
            mark = result.mark
        if passed:
            sent = socket.transmit(addr, length)
            if not sent:
                drain_tx(socket, self.source.peer)
                sent = socket.transmit(addr, length)
            if sent:
                self.transmitted += 1
            else:
                self.tx_full_drops += 1
                socket.umem.free(addr)
        else:
            self.dropped_freed += 1
            socket.umem.free(addr)
        if log:
            self.logged += 1
        if mark:
            self.marked += 1

    def metrics(self) -> dict[str, int]:
        metrics = {
            "xdp_enforced_passed": self.transmitted,
            "xdp_enforced_dropped": self.dropped_freed,
            "xdp_tx_full_drops": self.tx_full_drops,
            "xdp_unmatched_decisions": self.unmatched_decisions,
            "xdp_logged": self.logged,
            "xdp_marked": self.marked,
        }
        metrics.update(verdict_shim_metrics("xdp", self.verdict_path))
        return metrics


def xdp_metrics(
    socket: XdpSocket,
    peer: XdpPeer,
    source: XdpSource,
    sink: XdpVerdictSink,
) -> dict[str, Any]:
    """Flatten the AF_XDP model configuration and counters for reports."""
    metrics: dict[str, Any] = {
        "xdp_chunk_size": socket.umem.chunk_size,
        "xdp_chunk_count": socket.umem.chunk_count,
        "xdp_fill_ring_size": socket.fill.size,
        "xdp_rx_ring_size": socket.rx.size,
        "xdp_tx_ring_size": socket.tx.size,
        "xdp_completion_ring_size": socket.completion.size,
    }
    metrics.update(source.metrics())
    metrics.update(peer.metrics())
    metrics.update(sink.metrics())
    return metrics


def pump_xdp(loop: IngestLoop, source: XdpSource) -> list[LiveDecision]:
    """Run ``loop`` until ``source`` is exhausted, then complete queued TX.

    ``IngestLoop.run`` returns when a source has no frames right now, which
    happens in the AF_XDP model when in-flight frames hold every UMEM chunk.
    Each run drains the live path (so the verdict sink frees or transmits
    chunks), and the loop is started again until the source is exhausted.
    Finally the peer consumes queued TX descriptors and completions are
    recycled so every chunk is back in the UMEM pool.
    """
    decisions: list[LiveDecision] = []
    while True:
        decisions.extend(loop.run())
        if source.exhausted:
            break
    drain_tx(source.socket, source.peer)
    return decisions
