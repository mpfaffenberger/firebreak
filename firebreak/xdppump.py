"""AF_XDP ring packet pump over the kernel-mapped rings (Phase 4).

``firebreak.xdpexec`` opens an AF_XDP socket and returns an open
``XdpSocketSession``; ``firebreak.xdpio`` adds the ``poll()``/``sendto()``
wakeup layer (``XdpSocketIo``) and attaches ``XdpRingBuffer`` views to the
four mapped ring regions. This module is the packet pump loop on top of that
I/O layer, the syscall-facing counterpart of the ``firebreak.xdp`` reference
model:

- :class:`XdpRingPump` wraps an :class:`~firebreak.xdpio.XdpSocketIo` (by
default one over the session's own syscall boundary) and bookkeeps UMEM
  chunk ownership between the free pool and the FILL/RX/TX/COMPLETION rings.
- ``provide_fill`` posts free chunks on the FILL ring, ``consume_rx`` reads
  RX descriptors and copies the frame bytes out of UMEM, ``alloc_chunk`` /
  ``write_chunk`` / ``transmit`` build and queue TX frames, ``release_chunk``
  returns a dropped chunk, and ``recycle_completions`` returns completed TX
  chunks to the free pool. Each FILL and TX submission is followed by an
  :meth:`XdpSocketIo.kick` wakeup (``sendto(fd, NULL, 0, MSG_DONTWAIT)``),
  and ``poll(timeout_ms)`` waits on the socket fd for readiness.
- Every descriptor is validated before its memory is touched: the address
  must be a chunk boundary inside UMEM, the length must fit the chunk, and
  the chunk must be owned by the side the descriptor names. A malformed
  batch discards the peeked descriptors (so the ring stays usable), keeps
  the chunks out of the free pool, and raises ``ValueError``.
- Because the syscall boundary is injectable, a simulated kernel with real
  allocated ring and UMEM memory can drive the pump on any host, including
  the Windows RTX 3090 host. See docs/xdp-pump.md.
"""

from __future__ import annotations

import ctypes
from collections import deque
from dataclasses import dataclass
from typing import Any

from .xdpabi import XdpDescriptor, XdpRingBuffer
from .xdpexec import XdpExecError, XdpSocketSession
from .xdpio import POLLIN, XdpPollResult, XdpSocketIo, XdpWakeupRecord

_RING_NAMES = ("fill", "rx", "tx", "completion")


def _positive_int(name: str, value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an integer, got {value!r}")
    if value < 1:
        raise ValueError(f"{name} must be at least 1, got {value}")
    return value


@dataclass(frozen=True)
class XdpRxFrame:
    """One frame read from the RX ring together with its UMEM chunk."""

    addr: int
    length: int
    options: int
    data: bytes

    def to_dict(self) -> dict[str, Any]:
        return {
            "addr": self.addr,
            "length": self.length,
            "options": self.options,
            "data_length": len(self.data),
        }


class XdpRingPump:
    """Packet pump over an open AF_XDP session's kernel-mapped rings.

    The pump wraps the session's :class:`~firebreak.xdpio.XdpSocketIo` ring
    views (``fill``/``rx`` sized like the plan's ``rx_ring_size`` and
    ``tx``/``completion`` like ``tx_ring_size``) and tracks each UMEM chunk
    through its owners: free in the pool, ``"fill"`` (posted to the kernel),
    ``"rx"`` (handed to the caller by ``consume_rx``), ``"app"`` (allocated
    with ``alloc_chunk`` for a TX frame), or ``"tx"`` (queued for
    transmission, waiting for its completion).

    Chunk addresses are UMEM byte offsets (``xdp_desc.addr``); payload bytes
    are copied from and into the UMEM at ``session.umem_addr + addr``.
    Mutating calls refuse a closed session, and every ring descriptor is
    validated before its memory is touched.
    """

    def __init__(
        self, session: XdpSocketSession, *, io: XdpSocketIo | None = None
    ) -> None:
        if not isinstance(session, XdpSocketSession):
            raise ValueError(
                f"expected XdpSocketSession, got {type(session).__name__}"
            )
        if session.closed:
            raise ValueError("cannot pump a closed AF_XDP socket session")
        if io is None:
            io = XdpSocketIo(session)
        elif not isinstance(io, XdpSocketIo):
            raise ValueError(
                f"expected XdpSocketIo, got {type(io).__name__}"
            )
        elif io.session is not session:
            raise ValueError("io must wrap the session passed to XdpRingPump")
        plan = session.plan
        self.session = session
        self.io = io
        self.plan = plan
        self.chunk_size = plan.chunk_size
        self.chunk_count = plan.chunk_count
        self.umem_addr = session.umem_addr
        if self.umem_addr <= 0:
            raise ValueError(
                f"session has no UMEM address ({self.umem_addr!r})"
            )
        self.rings: dict[str, XdpRingBuffer] = {
            name: io.ring(name) for name in _RING_NAMES
        }
        self.fill = self.rings["fill"]
        self.rx = self.rings["rx"]
        self.tx = self.rings["tx"]
        self.completion = self.rings["completion"]
        self._free: deque[int] = deque(
            index * self.chunk_size for index in range(self.chunk_count)
        )
        self._owners: dict[int, str] = {}
        self.fill_posted = 0
        self.rx_consumed = 0
        self.rx_bytes = 0
        self.tx_submitted = 0
        self.tx_bytes = 0
        self.completions_recycled = 0
        self.chunks_freed = 0
        self.alloc_failures = 0
        self.poll_ready = 0

    @property
    def kicks(self) -> int:
        return self.io.kicks

    @property
    def polls(self) -> int:
        return self.io.polls

    @property
    def free_chunks(self) -> int:
        return len(self._free)

    @property
    def owned_chunks(self) -> int:
        return len(self._owners)

    @property
    def umem_length(self) -> int:
        return self.chunk_size * self.chunk_count

    def _require_open(self, operation: str) -> None:
        if self.session.closed:
            raise XdpExecError(
                f"{operation} on a closed AF_XDP socket session"
            )

    def chunk_offset(self, addr: int) -> int:
        """Validate that ``addr`` is a UMEM chunk boundary; return it."""
        if isinstance(addr, bool) or not isinstance(addr, int):
            raise ValueError(f"UMEM address must be an integer, got {addr!r}")
        if (
            addr < 0
            or addr >= self.umem_length
            or addr % self.chunk_size
        ):
            raise ValueError(
                f"address {addr} is not a UMEM chunk boundary"
            )
        return addr

    def _check_length(self, length: int, label: str) -> int:
        if isinstance(length, bool) or not isinstance(length, int):
            raise ValueError(f"{label} must be an integer, got {length!r}")
        if length < 0 or length > self.chunk_size:
            raise ValueError(
                f"{label} {length} outside the "
                f"{self.chunk_size}-byte UMEM chunk"
            )
        return length

    def _read_umem(self, addr: int, length: int) -> bytes:
        if length == 0:
            return b""
        return ctypes.string_at(self.umem_addr + addr, length)

    def _write_umem(self, addr: int, payload: bytes) -> None:
        if payload:
            ctypes.memmove(self.umem_addr + addr, payload, len(payload))

    def kick(self, *, reason: str = "pump wakeup") -> XdpWakeupRecord:
        """Wake the kernel after ring updates via the I/O layer."""
        self._require_open("kick")
        return self.io.kick(reason=reason)

    def poll(
        self, timeout_ms: int = 0, *, events: int = POLLIN
    ) -> XdpPollResult:
        """Wait up to ``timeout_ms`` for socket readiness."""
        self._require_open("poll")
        result = self.io.poll(events=events, timeout_ms=timeout_ms)
        if result.ready:
            self.poll_ready += 1
        return result

    def _validate_rx(self, descriptors: list[XdpDescriptor]) -> None:
        seen: set[int] = set()
        for descriptor in descriptors:
            addr = self.chunk_offset(descriptor.addr)
            self._check_length(descriptor.length, "RX descriptor length")
            owner = self._owners.get(addr)
            if owner != "fill":
                raise ValueError(
                    f"RX descriptor for UMEM chunk {addr} is not owned "
                    f"by the kernel (owner: {owner or 'free'})"
                )
            if addr in seen:
                raise ValueError(
                    f"duplicate RX descriptor for UMEM chunk {addr}"
                )
            seen.add(addr)

    def _validate_completions(self, addresses: list[int]) -> None:
        seen: set[int] = set()
        for addr in addresses:
            addr = self.chunk_offset(addr)
            owner = self._owners.get(addr)
            if owner != "tx":
                raise ValueError(
                    f"completion for UMEM chunk {addr} does not match a "
                    f"queued TX chunk (owner: {owner or 'free'})"
                )
            if addr in seen:
                raise ValueError(
                    f"duplicate completion for UMEM chunk {addr}"
                )
            seen.add(addr)

    def provide_fill(self, count: int) -> int:
        """Post up to ``count`` free UMEM chunks on the FILL ring.

        Returns how many chunk addresses were posted, limited by ``count``,
        free FILL ring slots, and free UMEM chunks. Any submission is
        followed by a ``kick`` wake-up.
        """
        self._require_open("provide_fill")
        _positive_int("count", count)
        available = min(count, self.fill.free, len(self._free))
        if available <= 0:
            return 0
        start = self.fill.reserve(available)
        if start is None:  # pragma: no cover - guarded by free check
            return 0
        addresses = [self._free.popleft() for _ in range(available)]
        for addr in addresses:
            self._owners[addr] = "fill"
        self.fill.write_addrs(start, addresses)
        self.fill.submit(available)
        self.fill_posted += available
        self.io.kick(reason="fill")
        return available

    def consume_rx(self, max_frames: int) -> list[XdpRxFrame]:
        """Peek, read, and release up to ``max_frames`` RX descriptors.

        Every descriptor is validated first: its address must be a UMEM
        chunk boundary this pump posted on the FILL ring and its length
        must fit the chunk. The whole batch is checked before any chunk
        changes owner or data is copied. A malformed batch discards the
        peeked descriptors (so the ring stays usable) and raises
        ``ValueError``; the chunks it names stay out of the free pool.
        """
        self._require_open("consume_rx")
        _positive_int("max_frames", max_frames)
        start, count = self.rx.peek(max_frames)
        if count == 0:
            return []
        descriptors = self.rx.read_descs(start, count)
        try:
            self._validate_rx(descriptors)
        except ValueError:
            self.rx.release(count)
            raise
        frames: list[XdpRxFrame] = []
        for descriptor in descriptors:
            addr = descriptor.addr
            self._owners[addr] = "rx"
            data = self._read_umem(addr, descriptor.length)
            frames.append(
                XdpRxFrame(
                    addr=addr,
                    length=descriptor.length,
                    options=descriptor.options,
                    data=data,
                )
            )
        self.rx.release(count)
        self.rx_consumed += count
        self.rx_bytes += sum(len(frame.data) for frame in frames)
        return frames

    def alloc_chunk(self) -> int | None:
        """Allocate one free UMEM chunk for a TX frame; ``None`` if empty."""
        self._require_open("alloc_chunk")
        if not self._free:
            self.alloc_failures += 1
            return None
        addr = self._free.popleft()
        self._owners[addr] = "app"
        return addr

    def write_chunk(self, addr: int, payload: bytes) -> int:
        """Copy ``payload`` into an app- or RX-owned UMEM chunk."""
        self._require_open("write_chunk")
        addr = self.chunk_offset(addr)
        owner = self._owners.get(addr)
        if owner not in ("app", "rx"):
            raise ValueError(
                f"UMEM chunk at {addr} is not owned by userspace "
                f"(owner: {owner or 'free'})"
            )
        if not isinstance(payload, (bytes, bytearray, memoryview)):
            raise ValueError(
                f"payload must be bytes, got {type(payload).__name__}"
            )
        data = bytes(payload)
        self._check_length(len(data), "payload length")
        self._write_umem(addr, data)
        return len(data)

    def transmit(self, addr: int, length: int, options: int = 0) -> bool:
        """Queue one TX descriptor for a received or app-owned chunk.

        Writes the descriptor on the TX ring, submits it, and kicks the
        kernel. Returns ``False`` when the TX ring is full, leaving the
        chunk with the caller so it can retry after draining TX.
        """
        self._require_open("transmit")
        addr = self.chunk_offset(addr)
        owner = self._owners.get(addr)
        if owner not in ("rx", "app"):
            raise ValueError(
                f"UMEM chunk at {addr} is not owned by userspace "
                f"(owner: {owner or 'free'})"
            )
        _positive_int("TX length", length)
        self._check_length(length, "TX length")
        if (
            isinstance(options, bool)
            or not isinstance(options, int)
            or options < 0
            or options > 0xFFFFFFFF
        ):
            raise ValueError(
                "TX options must be a 32-bit unsigned integer, got "
                f"{options!r}"
            )
        start = self.tx.reserve(1)
        if start is None:
            return False
        descriptor = XdpDescriptor(
            addr=addr, length=length, options=options
        )
        self.tx.write_descs(start, [descriptor])
        self.tx.submit(1)
        self._owners[addr] = "tx"
        self.tx_submitted += 1
        self.tx_bytes += length
        self.io.kick(reason="tx")
        return True

    def release_chunk(self, addr: int) -> None:
        """Return a dropped RX or app-owned chunk to the free pool."""
        self._require_open("release_chunk")
        addr = self.chunk_offset(addr)
        owner = self._owners.get(addr)
        if owner not in ("rx", "app"):
            raise ValueError(
                f"UMEM chunk at {addr} is not owned by userspace "
                f"(owner: {owner or 'free'})"
            )
        del self._owners[addr]
        self._free.append(addr)
        self.chunks_freed += 1

    def recycle_completions(self) -> int:
        """Free completed TX chunks listed on the COMPLETION ring.

        Every completion address must name a chunk this pump queued on TX;
        the batch is validated before any chunk returns to the free pool. A
        malformed batch discards the peeked completions (so the ring stays
        usable) and raises ``ValueError``.
        """
        self._require_open("recycle_completions")
        start, count = self.completion.peek(self.completion.entries)
        if count == 0:
            return 0
        addresses = self.completion.read_addrs(start, count)
        try:
            self._validate_completions(addresses)
        except ValueError:
            self.completion.release(count)
            raise
        self.completion.release(count)
        for addr in addresses:
            del self._owners[addr]
            self._free.append(addr)
        self.completions_recycled += count
        return count

    def stats(self) -> dict[str, Any]:
        """Flatten pump configuration, chunk ownership, and counters."""
        return {
            "chunk_size": self.chunk_size,
            "chunk_count": self.chunk_count,
            "umem_addr": self.umem_addr,
            "free_chunks": self.free_chunks,
            "owned_chunks": self.owned_chunks,
            "fill_posted": self.fill_posted,
            "rx_consumed": self.rx_consumed,
            "rx_bytes": self.rx_bytes,
            "tx_submitted": self.tx_submitted,
            "tx_bytes": self.tx_bytes,
            "completions_recycled": self.completions_recycled,
            "chunks_freed": self.chunks_freed,
            "alloc_failures": self.alloc_failures,
            "kicks": self.io.kicks,
            "polls": self.io.polls,
            "timed_out_polls": self.io.timed_out_polls,
            "poll_ready": self.poll_ready,
            "rings": {
                name: ring.stats() for name, ring in self.rings.items()
            },
        }
