"""Simulated AF_XDP kernel boundary for offline socket, pump, and adapter runs.

``SimulatedXdpKernel`` implements the syscall boundary that
:func:`firebreak.xdpexec.execute_xdp_socket` and
:class:`firebreak.xdpio.XdpSocketIo` call (``socket``, ``setsockopt``,
``getsockopt``, ``mmap``, ``munmap``, ``bind``, ``close``, ``poll``, and
``sendto``) with real allocated UMEM and ring buffers. It is a reference
model, not a Linux kernel: setup writes the four rings into real ``ctypes``
buffers at the kernel-reported offsets, each ``sendto`` kick drains TX
descriptors into completions and delivers pending frames on RX through the
FILL ring, and ``poll`` reports RX/completion readiness.

The class is used by ``tests/test_xdppump.py`` and ``tests/test_xdpadapter.py``
and by ``firebreak xdp-adapter`` to replay a pcap through the AF_XDP pump
adapter on any host. See docs/xdp-adapter.md.
"""

from __future__ import annotations

import ctypes
from collections import deque
from typing import Any, Iterable

from .xdpabi import (
    AF_XDP,
    SOL_XDP,
    XDP_PKT_CONTD,
    XDP_USE_SG,
    XDP_MMAP_OFFSETS,
    XDP_UMEM_REG,
    XdpDescriptor,
    XdpMmapOffsets,
    XdpRingBuffer,
    XdpSocketPlan,
    pack_mmap_offsets,
    reference_mmap_offsets,
    unpack_umem_reg,
)
from .xdpio import POLLIN


class SimulatedXdpKernel:
    """Simulated Linux AF_XDP kernel with real ring and UMEM memory.

    ``execute_xdp_socket`` performs the setup into real ctypes buffers (the
    UMEM plus one buffer per ``mmap``ed ring), and the pump then drives those
    buffers the way libxdp does: each ``sendto`` kick drains the TX ring
    (posting completions) and takes FILL addresses to deliver pending frames
    on the RX ring, and ``poll`` reports RX/completion readiness.
    """

    def __init__(
        self,
        plan: XdpSocketPlan,
        frames: Iterable[bytes] = (),
        *,
        offsets: XdpMmapOffsets | None = None,
        segment_bytes: int | None = None,
    ) -> None:
        if not isinstance(plan, XdpSocketPlan):
            raise ValueError(
                f"expected XdpSocketPlan, got {type(plan).__name__}"
            )
        if segment_bytes is not None:
            if (
                isinstance(segment_bytes, bool)
                or not isinstance(segment_bytes, int)
                or segment_bytes < 1
                or segment_bytes > plan.chunk_size
            ):
                raise ValueError(
                    "segment_bytes must be an integer from 1 to "
                    f"{plan.chunk_size}, got {segment_bytes!r}"
                )
            if not (plan.bind_flags & XDP_USE_SG):
                raise ValueError(
                    "segment_bytes requires XDP_USE_SG in bind_flags"
                )
        self.plan = plan
        self.segment_bytes = segment_bytes
        self.offsets = (
            offsets if offsets is not None else reference_mmap_offsets(2)
        )
        self.getsockopt_payload = pack_mmap_offsets(self.offsets)
        self.regions = {
            region.offset: region
            for region in plan.mmap_regions(self.offsets)
        }
        payloads: list[bytes] = []
        for frame in frames:
            if not isinstance(frame, (bytes, bytearray, memoryview)):
                raise ValueError(
                    "simulated AF_XDP frames must be bytes, got "
                    f"{type(frame).__name__}"
                )
            data = bytes(frame)
            if segment_bytes is None:
                if len(data) > plan.chunk_size:
                    raise ValueError(
                        f"frame of {len(data)} bytes is larger than the "
                        f"{plan.chunk_size}-byte UMEM chunk"
                    )
            else:
                needed = max(
                    1,
                    (len(data) + segment_bytes - 1) // segment_bytes,
                )
                if needed > plan.chunk_count:
                    raise ValueError(
                        f"frame of {len(data)} bytes needs {needed} UMEM "
                        f"chunks at {segment_bytes} bytes per chunk, but "
                        f"the plan has only {plan.chunk_count}"
                    )
                if needed > plan.rx_ring_size:
                    raise ValueError(
                        f"frame of {len(data)} bytes needs {needed} RX "
                        f"descriptors, but rx_ring_size is "
                        f"{plan.rx_ring_size}"
                    )
            payloads.append(data)
        self.frames_queued = len(payloads)
        self.fd: int | None = None
        self.next_fd = 31
        self.umem_addr = 0
        self.umem_length = plan.umem_length
        self.buffers: dict[str, Any] = {}
        self.mappings: dict[str, tuple[int, int]] = {}
        self.kernel_rings: dict[str, XdpRingBuffer] = {}
        self.calls: list[tuple[Any, ...]] = []
        self.pending: deque[bytes] = deque(payloads)
        self.captured_tx: list[bytes] = []
        self.tx_descriptors: list[XdpDescriptor] = []
        self.delivered = 0
        self.rx_segments_delivered = 0
        self.segmented_frames = 0
        self.tx_consumed = 0
        self.tx_segmented_frames = 0
        self.completions_posted = 0
        self.kicks = 0
        self.polls = 0
        self.poll_timeouts = 0
        self.auto_service = True
        self._pending_completions: deque[int] = deque()
        self.closed = False

    # -- setup boundary ----------------------------------------------------

    def socket(self, domain: int, sock_type: int, protocol: int) -> int:
        if (domain, sock_type, protocol) != (AF_XDP, 3, 0):
            raise ValueError(
                "simulated AF_XDP kernel only supports "
                f"socket(AF_XDP, 3, 0), got {(domain, sock_type, protocol)!r}"
            )
        self.fd = self.next_fd
        self.calls.append(("socket", self.fd))
        return self.fd

    def setsockopt(
        self, fd: int, level: int, option: int, payload: bytes
    ) -> None:
        if fd != self.fd or level != SOL_XDP:
            raise ValueError(
                f"unexpected setsockopt on fd {fd}, level {level}"
            )
        if option == XDP_UMEM_REG:
            self.umem_addr = unpack_umem_reg(bytes(payload)).addr
        self.calls.append(("setsockopt", option))

    def getsockopt(
        self, fd: int, level: int, option: int, length: int
    ) -> bytes:
        if fd != self.fd or level != SOL_XDP or option != XDP_MMAP_OFFSETS:
            raise ValueError(
                f"unexpected getsockopt on fd {fd}, level {level}, "
                f"option {option}"
            )
        if length != len(self.getsockopt_payload):
            raise ValueError(
                f"XDP_MMAP_OFFSETS length {length} does not match "
                f"{len(self.getsockopt_payload)}"
            )
        return self.getsockopt_payload

    def mmap(
        self,
        addr: int,
        length: int,
        prot: int,
        flags: int,
        fd: int,
        offset: int,
    ) -> int:
        if addr != 0 or fd != self.fd:
            raise ValueError(
                f"unexpected mmap addr {addr}, fd {fd}"
            )
        region = self.regions.get(offset)
        if region is None:
            raise ValueError(f"mmap offset {offset} is not a ring region")
        name = region.name
        buffer = (ctypes.c_ubyte * length)()
        address = ctypes.addressof(buffer)
        self.buffers[name] = buffer
        self.mappings[name] = (address, length)
        entries = (
            self.plan.rx_ring_size
            if name in ("rx", "fill")
            else self.plan.tx_ring_size
        )
        kind = "addr" if name in ("fill", "completion") else "desc"
        self.kernel_rings[name] = XdpRingBuffer(
            memoryview(buffer),
            entries,
            getattr(self.offsets, name),
            kind=kind,
            name=f"{name}-kernel",
        )
        self.calls.append(("mmap", name, length))
        return address

    def munmap(self, addr: int, length: int) -> None:
        self.calls.append(("munmap", addr, length))

    def bind(self, fd: int, address: bytes) -> None:
        if fd != self.fd:
            raise ValueError(f"unexpected bind on fd {fd}")
        self.calls.append(("bind", len(bytes(address))))

    def close(self, fd: int) -> None:
        if fd != self.fd:
            raise ValueError(f"unexpected close on fd {fd}")
        self.calls.append(("close", fd))
        self.closed = True

    # -- packet I/O boundary -----------------------------------------------

    def poll(self, fd: int, events: int, timeout_ms: int) -> int:
        if fd != self.fd:
            raise ValueError(f"unexpected poll on fd {fd}")
        self.polls += 1
        self.calls.append(("poll", fd, events, timeout_ms))
        if self.ready():
            return events & POLLIN
        self.poll_timeouts += 1
        return 0

    def sendto(
        self,
        fd: int,
        payload: bytes,
        flags: int,
        address: Any = None,
    ) -> int:
        if fd != self.fd:
            raise ValueError(f"unexpected sendto on fd {fd}")
        if bytes(payload) != b"":
            raise ValueError("AF_XDP sendto kick must carry an empty payload")
        if address is not None:
            raise ValueError("AF_XDP sendto kick must not carry an address")
        self.calls.append(("sendto", fd, flags))
        self.kicks += 1
        if self.auto_service:
            self.service()
        return 0

    def ready(self) -> bool:
        return (
            self.kernel_rings["rx"].available > 0
            or self.kernel_rings["completion"].available > 0
            or (
                bool(self.pending)
                and self.kernel_rings["fill"].available > 0
            )
        )

    def service(self) -> None:
        self._drain_tx()
        self._deliver()

    def _drain_tx(self) -> None:
        ring = self.kernel_rings["tx"]
        start, count = ring.peek(ring.entries)
        if count == 0:
            return
        descriptors = ring.read_descs(start, count)
        ring.release(count)
        current_parts: list[bytes] = []
        current_descriptors = 0
        for descriptor in descriptors:
            if (
                descriptor.options & XDP_PKT_CONTD
                and not (self.plan.bind_flags & XDP_USE_SG)
            ):
                raise ValueError(
                    "TX descriptor sets XDP_PKT_CONTD but bind_flags does "
                    "not include XDP_USE_SG"
                )
            payload = ctypes.string_at(
                self.umem_addr + descriptor.addr, descriptor.length
            )
            self.tx_descriptors.append(descriptor)
            self.tx_consumed += 1
            self._pending_completions.append(descriptor.addr)
            current_parts.append(payload)
            current_descriptors += 1
            if not (descriptor.options & XDP_PKT_CONTD):
                self.captured_tx.append(b"".join(current_parts))
                if current_descriptors > 1:
                    self.tx_segmented_frames += 1
                current_parts = []
                current_descriptors = 0
        if current_parts:
            raise ValueError(
                "incomplete multi-buffer TX chain in simulated kernel"
            )
        self._flush_completions()

    def _flush_completions(self) -> None:
        ring = self.kernel_rings["completion"]
        while self._pending_completions and ring.free > 0:
            start = ring.reserve(1)
            if start is None:
                break
            ring.write_addrs(start, [self._pending_completions.popleft()])
            ring.submit(1)
            self.completions_posted += 1

    def _split_frame(self, data: bytes) -> list[bytes]:
        if self.segment_bytes is None:
            return [data]
        if not data:
            return [b""]
        return [
            data[offset : offset + self.segment_bytes]
            for offset in range(0, len(data), self.segment_bytes)
        ]

    def _deliver(self) -> None:
        fill = self.kernel_rings["fill"]
        rx = self.kernel_rings["rx"]
        while self.pending and rx.free > 0:
            segments = self._split_frame(self.pending[0])
            need = len(segments)
            if rx.free < need:
                break
            start, count = fill.peek(need)
            if count < need:
                break
            addresses = fill.read_addrs(start, need)
            fill.release(need)
            rx_start = rx.reserve(need)
            if rx_start is None:
                raise AssertionError("RX ring unexpectedly full")
            descriptors: list[XdpDescriptor] = []
            for index, (addr, segment) in enumerate(
                zip(addresses, segments)
            ):
                if segment:
                    ctypes.memmove(
                        self.umem_addr + addr, segment, len(segment)
                    )
                descriptors.append(
                    XdpDescriptor(
                        addr=addr,
                        length=len(segment),
                        options=(
                            XDP_PKT_CONTD if index < need - 1 else 0
                        ),
                    )
                )
            rx.write_descs(rx_start, descriptors)
            rx.submit(need)
            self.pending.popleft()
            self.delivered += 1
            self.rx_segments_delivered += need
            if need > 1:
                self.segmented_frames += 1

    def stats(self) -> dict[str, Any]:
        return {
            "frames_queued": self.frames_queued,
            "frames_pending": len(self.pending),
            "segment_bytes": self.segment_bytes,
            "delivered": self.delivered,
            "rx_segments_delivered": self.rx_segments_delivered,
            "segmented_frames": self.segmented_frames,
            "tx_consumed": self.tx_consumed,
            "tx_segmented_frames": self.tx_segmented_frames,
            "completions_posted": self.completions_posted,
            "captured_tx_frames": len(self.captured_tx),
            "captured_tx_bytes": sum(len(p) for p in self.captured_tx),
            "kicks": self.kicks,
            "polls": self.polls,
            "poll_timeouts": self.poll_timeouts,
            "fd": self.fd,
            "closed": self.closed,
            "umem_addr": self.umem_addr,
            "umem_length": self.umem_length,
            "calls": len(self.calls),
        }

    def to_dict(self) -> dict[str, Any]:
        """Render the simulated kernel counters as one JSON-friendly dict."""
        document = self.stats()
        document["call_names"] = [call[0] for call in self.calls]
        return document
