"""AF_XDP UAPI ABI layer and socket setup planner (Phase 4).

``firebreak.xdp`` models the AF_XDP UMEM and descriptor-ring semantics in
platform-independent Python. This module is the ABI layer between that model
and a real Linux AF_XDP socket:

- encoders/decoders for the ``include/uapi/linux/if_xdp.h`` structures
  (``xdp_umem_reg``, ``xdp_mmap_offsets``, ``sockaddr_xdp``, ``xdp_desc``);
- ``XdpSocketPlan`` validates a socket configuration and produces the exact
  ``setsockopt(SOL_XDP, ...)`` payloads and order, the page-aligned ring
  ``mmap`` regions and offsets, and the ``bind`` sockaddr for a socket setup;
- ``XdpRingBuffer`` is a byte-level view of one kernel-mapped ring region: it
  reads and writes the producer/consumer counters, ring flags and descriptor
  slots at the offsets the kernel reports through ``XDP_MMAP_OFFSETS``.

No syscalls are made here, so the planner and ring view can be tested on any
host (including the Windows RTX 3090 host, which has no AF_XDP). A Linux
adapter plugs its real ``mmap`` regions into ``XdpRingBuffer`` and issues the
planned calls; see docs/xdp-abi.md.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Any, Sequence

from .xdp import XdpDescriptor

# Linux AF_XDP UAPI constants (include/uapi/linux/if_xdp.h).
AF_XDP = 44
PF_XDP = AF_XDP
SOL_XDP = 283

XDP_MMAP_OFFSETS = 1
XDP_RX_RING = 2
XDP_TX_RING = 3
XDP_UMEM_REG = 4
XDP_UMEM_FILL_RING = 5
XDP_UMEM_COMPLETION_RING = 6
XDP_STATISTICS = 7
XDP_OPTIONS = 8

XDP_OPTION_NAMES = {
    XDP_MMAP_OFFSETS: "XDP_MMAP_OFFSETS",
    XDP_RX_RING: "XDP_RX_RING",
    XDP_TX_RING: "XDP_TX_RING",
    XDP_UMEM_REG: "XDP_UMEM_REG",
    XDP_UMEM_FILL_RING: "XDP_UMEM_FILL_RING",
    XDP_UMEM_COMPLETION_RING: "XDP_UMEM_COMPLETION_RING",
    XDP_STATISTICS: "XDP_STATISTICS",
    XDP_OPTIONS: "XDP_OPTIONS",
}

XDP_SHARED_UMEM = 1 << 0
XDP_COPY = 1 << 1
XDP_ZEROCOPY = 1 << 2
XDP_USE_NEED_WAKEUP = 1 << 3
XDP_USE_SG = 1 << 4

XDP_UMEM_UNALIGNED_CHUNK_FLAG = 1 << 0
XDP_UMEM_TX_SW_CSUM = 1 << 1
XDP_UMEM_TX_METADATA_LEN = 1 << 2

XDP_RING_NEED_WAKEUP = 1 << 0
XDP_PKT_CONTD = 1 << 0
XDP_TX_METADATA = 1 << 1

XDP_OPTIONS_ZEROCOPY = 1 << 0

XDP_PGOFF_RX_RING = 0
XDP_PGOFF_TX_RING = 0x80000000
XDP_UMEM_PGOFF_FILL_RING = 0x100000000
XDP_UMEM_PGOFF_COMPLETION_RING = 0x180000000

XDP_UMEM_MIN_CHUNK_SIZE = 2048
DEFAULT_PAGE_SIZE = 4096

BIND_FLAG_NAMES = {
    "shared-umem": XDP_SHARED_UMEM,
    "copy": XDP_COPY,
    "zerocopy": XDP_ZEROCOPY,
    "need-wakeup": XDP_USE_NEED_WAKEUP,
    "sg": XDP_USE_SG,
}
UMEM_FLAG_NAMES = {
    "unaligned": XDP_UMEM_UNALIGNED_CHUNK_FLAG,
    "tx-sw-csum": XDP_UMEM_TX_SW_CSUM,
    "tx-metadata": XDP_UMEM_TX_METADATA_LEN,
}
OPTIONS_FLAG_NAMES = {
    "zerocopy": XDP_OPTIONS_ZEROCOPY,
}

_UMEM_REG_V1 = struct.Struct("<QQII")
_UMEM_REG_V2 = struct.Struct("<QQIIII")
_RING_OFFSET_V1 = struct.Struct("<QQQ")
_RING_OFFSET_V2 = struct.Struct("<QQQQ")
_SOCKADDR_XDP = struct.Struct("<HHIII")
_XDP_DESC = struct.Struct("<QII")
_U64 = struct.Struct("<Q")
_U32 = struct.Struct("<I")
_XDP_STATISTICS = struct.Struct("<6Q")
_XDP_OPTIONS = struct.Struct("<I")

XDP_UMEM_REG_V1_SIZE = _UMEM_REG_V1.size
XDP_UMEM_REG_SIZE = _UMEM_REG_V2.size
XDP_RING_OFFSET_V1_SIZE = _RING_OFFSET_V1.size
XDP_RING_OFFSET_SIZE = _RING_OFFSET_V2.size
XDP_MMAP_OFFSETS_V1_SIZE = 4 * XDP_RING_OFFSET_V1_SIZE
XDP_MMAP_OFFSETS_SIZE = 4 * XDP_RING_OFFSET_SIZE
XDP_SOCKADDR_XDP_SIZE = _SOCKADDR_XDP.size
XDP_DESC_SIZE = _XDP_DESC.size
XDP_UMEM_DESC_SIZE = _U64.size
XDP_STATISTICS_MIN_SIZE = 3 * _U64.size
XDP_STATISTICS_SIZE = _XDP_STATISTICS.size
XDP_OPTIONS_SIZE = _XDP_OPTIONS.size

_STATISTICS_FIELDS = (
    "rx_dropped",
    "rx_invalid_descs",
    "tx_invalid_descs",
    "rx_ring_full",
    "rx_fill_ring_empty_descs",
    "tx_ring_empty_descs",
)

_RING_ENTRY_SIZES = {"desc": XDP_DESC_SIZE, "addr": XDP_UMEM_DESC_SIZE}


def _check_uint(name: str, value: int, bits: int) -> None:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an integer, got {value!r}")
    if value < 0 or value >= (1 << bits):
        raise ValueError(f"{name} must fit in {bits} bits, got {value}")


def _check_power_of_two(name: str, value: int) -> None:
    _check_uint(name, value, 32)
    if value < 1 or value & (value - 1):
        raise ValueError(f"{name} must be a power of two, got {value}")


def page_align(value: int, page_size: int = DEFAULT_PAGE_SIZE) -> int:
    """Round ``value`` up to a multiple of ``page_size``."""
    _check_uint("value", value, 64)
    _check_power_of_two("page_size", page_size)
    return ((value + page_size - 1) // page_size) * page_size


@dataclass(frozen=True)
class XdpRingOffset:
    """One ``struct xdp_ring_offset``: byte offsets inside a ring mapping."""

    producer: int
    consumer: int
    desc: int
    flags: int | None = None

    def __post_init__(self) -> None:
        for field_name in ("producer", "consumer", "desc"):
            _check_uint(
                f"xdp_ring_offset.{field_name}",
                getattr(self, field_name),
                64,
            )
        if self.flags is not None:
            _check_uint("xdp_ring_offset.flags", self.flags, 64)
        ranges = [
            ("producer", self.producer, self.producer + 4),
            ("consumer", self.consumer, self.consumer + 4),
        ]
        if self.flags is not None:
            ranges.append(("flags", self.flags, self.flags + 4))
        ordered = sorted(ranges, key=lambda item: item[1])
        for previous, current in zip(ordered, ordered[1:]):
            if current[1] < previous[2]:
                raise ValueError(
                    "xdp_ring_offset fields overlap: "
                    f"{previous[0]} at {previous[1]} and "
                    f"{current[0]} at {current[1]}"
                )
        desc_start = self.desc
        counter_end = max(end for _, _, end in ranges)
        if desc_start < counter_end:
            raise ValueError(
                f"xdp_ring_offset desc offset {desc_start} must follow the "
                f"counter/flag fields (end {counter_end})"
            )

    def to_dict(self) -> dict[str, Any]:
        document: dict[str, Any] = {
            "producer": self.producer,
            "consumer": self.consumer,
            "desc": self.desc,
        }
        if self.flags is not None:
            document["flags"] = self.flags
        return document


@dataclass(frozen=True)
class XdpMmapOffsets:
    """``struct xdp_mmap_offsets``: ring offsets reported by the kernel."""

    rx: XdpRingOffset
    tx: XdpRingOffset
    fill: XdpRingOffset
    completion: XdpRingOffset

    def __post_init__(self) -> None:
        has_flags = {
            ring.flags is not None
            for ring in (self.rx, self.tx, self.fill, self.completion)
        }
        if len(has_flags) > 1:
            raise ValueError(
                "xdp_mmap_offsets must be all v1 (no flags offsets) or "
                "all v2 (with flags offsets)"
            )

    @property
    def version(self) -> int:
        return 2 if self.rx.flags is not None else 1

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "rx": self.rx.to_dict(),
            "tx": self.tx.to_dict(),
            "fill": self.fill.to_dict(),
            "completion": self.completion.to_dict(),
        }


@dataclass(frozen=True)
class XdpUmemReg:
    """One ``struct xdp_umem_reg`` (v2 layout; v1 drops flags/metadata)."""

    addr: int
    length: int
    chunk_size: int
    headroom: int = 0
    flags: int = 0
    tx_metadata_len: int = 0

    def __post_init__(self) -> None:
        _check_uint("umem_reg.addr", self.addr, 64)
        _check_uint("umem_reg.length", self.length, 64)
        _check_uint("umem_reg.chunk_size", self.chunk_size, 32)
        _check_uint("umem_reg.headroom", self.headroom, 32)
        _check_uint("umem_reg.flags", self.flags, 32)
        _check_uint("umem_reg.tx_metadata_len", self.tx_metadata_len, 32)


@dataclass(frozen=True)
class SockaddrXdp:
    """One ``struct sockaddr_xdp`` (family is always ``AF_XDP``)."""

    ifindex: int
    queue_id: int = 0
    flags: int = 0
    shared_umem_fd: int = 0


@dataclass(frozen=True)
class XdpStatistics:
    """One ``struct xdp_statistics``: AF_XDP kernel counters.

    Current kernels report all six ``u64`` counters (48 bytes); older
    kernels report a prefix of them, and :func:`unpack_statistics`
    zero-fills the counters the kernel did not send.
    """

    rx_dropped: int = 0
    rx_invalid_descs: int = 0
    tx_invalid_descs: int = 0
    rx_ring_full: int = 0
    rx_fill_ring_empty_descs: int = 0
    tx_ring_empty_descs: int = 0

    def __post_init__(self) -> None:
        for field_name in _STATISTICS_FIELDS:
            _check_uint(
                f"xdp_statistics.{field_name}",
                getattr(self, field_name),
                64,
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            field_name: getattr(self, field_name)
            for field_name in _STATISTICS_FIELDS
        }


@dataclass(frozen=True)
class XdpOptions:
    """One ``struct xdp_options``: AF_XDP socket mode flags."""

    flags: int = 0

    def __post_init__(self) -> None:
        _check_uint("xdp_options.flags", self.flags, 32)

    @property
    def zerocopy(self) -> bool:
        return bool(self.flags & XDP_OPTIONS_ZEROCOPY)

    @property
    def flag_names(self) -> list[str]:
        return format_flags(self.flags, OPTIONS_FLAG_NAMES)

    @property
    def unknown_flags(self) -> int:
        known = sum(OPTIONS_FLAG_NAMES.values())
        return self.flags & ~known

    def to_dict(self) -> dict[str, Any]:
        return {
            "flags": self.flags,
            "flag_names": self.flag_names,
            "zerocopy": self.zerocopy,
            "unknown_flags": self.unknown_flags,
        }


@dataclass(frozen=True)
class XdpSockoptCall:
    """One ``setsockopt(SOL_XDP, option, payload)`` call of a socket setup."""

    option: int
    name: str
    payload: bytes

    @property
    def length(self) -> int:
        return len(self.payload)

    def to_dict(self) -> dict[str, Any]:
        return {
            "option": self.option,
            "name": self.name,
            "length": self.length,
            "payload_hex": self.payload.hex(),
        }


@dataclass(frozen=True)
class XdpMmapRegion:
    """One ring ``mmap`` region: byte offset, pgoff, and page-aligned length."""

    name: str
    offset: int
    pgoff: int
    length: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "offset": self.offset,
            "pgoff": self.pgoff,
            "length": self.length,
        }


def pack_umem_reg(reg: XdpUmemReg, version: int = 2) -> bytes:
    """Encode ``struct xdp_umem_reg`` (v1 is 24 bytes, v2 is 32 bytes)."""
    if version == 1:
        if reg.flags or reg.tx_metadata_len:
            raise ValueError(
                "xdp_umem_reg v1 has no flags or tx_metadata_len fields"
            )
        return _UMEM_REG_V1.pack(
            reg.addr, reg.length, reg.chunk_size, reg.headroom
        )
    if version == 2:
        return _UMEM_REG_V2.pack(
            reg.addr,
            reg.length,
            reg.chunk_size,
            reg.headroom,
            reg.flags,
            reg.tx_metadata_len,
        )
    raise ValueError(f"unsupported xdp_umem_reg version {version}")


def unpack_umem_reg(data: bytes) -> XdpUmemReg:
    """Decode ``struct xdp_umem_reg``, treating <32 bytes as the v1 form."""
    if len(data) < XDP_UMEM_REG_V1_SIZE:
        raise ValueError(
            f"xdp_umem_reg needs at least {XDP_UMEM_REG_V1_SIZE} bytes, "
            f"got {len(data)}"
        )
    if len(data) < XDP_UMEM_REG_SIZE:
        addr, length, chunk_size, headroom = _UMEM_REG_V1.unpack_from(data, 0)
        return XdpUmemReg(
            addr=addr,
            length=length,
            chunk_size=chunk_size,
            headroom=headroom,
        )
    (
        addr,
        length,
        chunk_size,
        headroom,
        flags,
        tx_metadata_len,
    ) = _UMEM_REG_V2.unpack_from(data, 0)
    return XdpUmemReg(
        addr=addr,
        length=length,
        chunk_size=chunk_size,
        headroom=headroom,
        flags=flags,
        tx_metadata_len=tx_metadata_len,
    )


def pack_sockaddr_xdp(addr: SockaddrXdp) -> bytes:
    """Encode ``struct sockaddr_xdp`` (16 bytes, little-endian)."""
    _check_uint("sockaddr_xdp.ifindex", addr.ifindex, 32)
    _check_uint("sockaddr_xdp.queue_id", addr.queue_id, 32)
    _check_uint("sockaddr_xdp.flags", addr.flags, 16)
    _check_uint("sockaddr_xdp.shared_umem_fd", addr.shared_umem_fd, 32)
    return _SOCKADDR_XDP.pack(
        AF_XDP,
        addr.flags,
        addr.ifindex,
        addr.queue_id,
        addr.shared_umem_fd,
    )


def unpack_sockaddr_xdp(data: bytes) -> SockaddrXdp:
    """Decode ``struct sockaddr_xdp`` and check its address family."""
    if len(data) < XDP_SOCKADDR_XDP_SIZE:
        raise ValueError(
            f"sockaddr_xdp needs at least {XDP_SOCKADDR_XDP_SIZE} bytes, "
            f"got {len(data)}"
        )
    family, flags, ifindex, queue_id, shared_umem_fd = (
        _SOCKADDR_XDP.unpack_from(data, 0)
    )
    if family != AF_XDP:
        raise ValueError(
            f"sockaddr_xdp family must be AF_XDP ({AF_XDP}), got {family}"
        )
    return SockaddrXdp(
        ifindex=ifindex,
        queue_id=queue_id,
        flags=flags,
        shared_umem_fd=shared_umem_fd,
    )


def pack_xdp_desc(desc: XdpDescriptor) -> bytes:
    """Encode one ``struct xdp_desc`` (16 bytes)."""
    _check_uint("xdp_desc.addr", desc.addr, 64)
    _check_uint("xdp_desc.length", desc.length, 32)
    _check_uint("xdp_desc.options", desc.options, 32)
    return _XDP_DESC.pack(desc.addr, desc.length, desc.options)


def unpack_xdp_desc(data: bytes, offset: int = 0) -> XdpDescriptor:
    """Decode one ``struct xdp_desc`` at ``offset``."""
    if offset < 0 or len(data) - offset < XDP_DESC_SIZE:
        raise ValueError(
            f"xdp_desc needs {XDP_DESC_SIZE} bytes at offset {offset}, "
            f"got {max(0, len(data) - offset)}"
        )
    addr, length, options = _XDP_DESC.unpack_from(data, offset)
    return XdpDescriptor(addr=addr, length=length, options=options)


def pack_ring_offset(
    offset: XdpRingOffset, include_flags: bool = True
) -> bytes:
    """Encode one ``struct xdp_ring_offset`` (24-byte v1 or 32-byte v2)."""
    if include_flags:
        if offset.flags is None:
            raise ValueError("xdp_ring_offset flags are required for a v2 layout")
        return _RING_OFFSET_V2.pack(
            offset.producer, offset.consumer, offset.desc, offset.flags
        )
    return _RING_OFFSET_V1.pack(offset.producer, offset.consumer, offset.desc)


def pack_mmap_offsets(
    offsets: XdpMmapOffsets, version: int | None = None
) -> bytes:
    """Encode ``struct xdp_mmap_offsets`` as v1 (96 B) or v2 (128 B)."""
    chosen = offsets.version if version is None else version
    if chosen == 1:
        return b"".join(
            pack_ring_offset(ring, include_flags=False)
            for ring in (offsets.rx, offsets.tx, offsets.fill, offsets.completion)
        )
    if chosen == 2:
        if offsets.version != 2:
            raise ValueError(
                "v2 xdp_mmap_offsets requires per-ring flags offsets"
            )
        return b"".join(
            pack_ring_offset(ring, include_flags=True)
            for ring in (offsets.rx, offsets.tx, offsets.fill, offsets.completion)
        )
    raise ValueError(f"unsupported xdp_mmap_offsets version {chosen}")


def unpack_mmap_offsets(data: bytes) -> XdpMmapOffsets:
    """Decode ``struct xdp_mmap_offsets`` based on the returned length."""
    if len(data) < XDP_MMAP_OFFSETS_V1_SIZE:
        raise ValueError(
            f"xdp_mmap_offsets needs at least {XDP_MMAP_OFFSETS_V1_SIZE} "
            f"bytes, got {len(data)}"
        )
    if len(data) < XDP_MMAP_OFFSETS_SIZE:
        rings = []
        for index in range(4):
            producer, consumer, desc = _RING_OFFSET_V1.unpack_from(
                data, index * XDP_RING_OFFSET_V1_SIZE
            )
            rings.append(
                XdpRingOffset(
                    producer=producer, consumer=consumer, desc=desc
                )
            )
        return XdpMmapOffsets(
            rx=rings[0], tx=rings[1], fill=rings[2], completion=rings[3]
        )
    rings = []
    for index in range(4):
        producer, consumer, desc, flags = _RING_OFFSET_V2.unpack_from(
            data, index * XDP_RING_OFFSET_SIZE
        )
        rings.append(
            XdpRingOffset(
                producer=producer,
                consumer=consumer,
                desc=desc,
                flags=flags,
            )
        )
    return XdpMmapOffsets(
        rx=rings[0], tx=rings[1], fill=rings[2], completion=rings[3]
    )


def pack_statistics(stats: XdpStatistics) -> bytes:
    """Encode ``struct xdp_statistics`` (48 bytes, six ``u64`` counters)."""
    if not isinstance(stats, XdpStatistics):
        raise ValueError(
            f"expected XdpStatistics, got {type(stats).__name__}"
        )
    return _XDP_STATISTICS.pack(
        *(getattr(stats, field_name) for field_name in _STATISTICS_FIELDS)
    )


def unpack_statistics(data: bytes) -> XdpStatistics:
    """Decode ``struct xdp_statistics`` from a kernel getsockopt payload.

    The six counters are ``u64`` little-endian values. Kernels that predate
    the later counters report a shorter struct (24..40 bytes); missing
    counters decode as zero and bytes past the sixth counter are ignored.
    Fewer than three counters (24 bytes) is rejected.
    """
    if len(data) < XDP_STATISTICS_MIN_SIZE:
        raise ValueError(
            f"xdp_statistics needs at least {XDP_STATISTICS_MIN_SIZE} "
            f"bytes, got {len(data)}"
        )
    padded = bytes(data[:XDP_STATISTICS_SIZE]).ljust(
        XDP_STATISTICS_SIZE, b"\0"
    )
    values = _XDP_STATISTICS.unpack(padded)
    return XdpStatistics(
        **dict(zip(_STATISTICS_FIELDS, values))
    )


def pack_options(options: XdpOptions) -> bytes:
    """Encode ``struct xdp_options`` (4 bytes, ``u32`` flags)."""
    if not isinstance(options, XdpOptions):
        raise ValueError(
            f"expected XdpOptions, got {type(options).__name__}"
        )
    return _XDP_OPTIONS.pack(options.flags)


def unpack_options(data: bytes) -> XdpOptions:
    """Decode ``struct xdp_options`` (``u32`` flags); trailing bytes ignored."""
    if len(data) < XDP_OPTIONS_SIZE:
        raise ValueError(
            f"xdp_options needs at least {XDP_OPTIONS_SIZE} bytes, "
            f"got {len(data)}"
        )
    (flags,) = _XDP_OPTIONS.unpack_from(data, 0)
    return XdpOptions(flags=flags)


# Reference L1-cacheline-padded ring layout (64-byte cache lines) for the
# Linux x86_64 xdp_ring/xdp_rxtx_ring shape. A real adapter must always use
# the offsets the kernel reports through XDP_MMAP_OFFSETS; this layout exists
# so plans can be rendered and the ring view tested without a live socket.
REFERENCE_PRODUCER_OFFSET = 0
REFERENCE_CONSUMER_OFFSET = 128
REFERENCE_FLAGS_OFFSET = 196
REFERENCE_DESC_OFFSET = 320


def reference_mmap_offsets(version: int = 2) -> XdpMmapOffsets:
    """Return the reference ring layout for a v1 or v2 ``xdp_mmap_offsets``."""
    if version not in (1, 2):
        raise ValueError(f"unsupported xdp_mmap_offsets version {version}")
    flags = REFERENCE_FLAGS_OFFSET if version == 2 else None
    ring = XdpRingOffset(
        producer=REFERENCE_PRODUCER_OFFSET,
        consumer=REFERENCE_CONSUMER_OFFSET,
        desc=REFERENCE_DESC_OFFSET,
        flags=flags,
    )
    return XdpMmapOffsets(rx=ring, tx=ring, fill=ring, completion=ring)


def parse_flags(value: str, names: dict[str, int], label: str) -> int:
    """Parse comma-separated flag names (or ``none``) into a bitmask."""
    text = value.strip().lower()
    if not text or text == "none":
        return 0
    bits = 0
    for token in text.replace("+", ",").replace(" ", ",").split(","):
        token = token.strip()
        if not token:
            continue
        if token not in names:
            valid = ", ".join(sorted(names))
            raise ValueError(
                f"unknown {label} flag {token!r}; expected none or: {valid}"
            )
        bits |= names[token]
    return bits


def parse_bind_flags(value: str) -> int:
    return parse_flags(value, BIND_FLAG_NAMES, "bind")


def parse_umem_flags(value: str) -> int:
    return parse_flags(value, UMEM_FLAG_NAMES, "umem")


def format_flags(bits: int, names: dict[str, int]) -> list[str]:
    return [name for name, bit in names.items() if bits & bit]


class XdpSocketPlan:
    """Validated AF_XDP socket setup plan.

    The plan covers the configuration side of a real AF_XDP adapter: UMEM
    registration, ring sizing, the kernel-reported ``XDP_MMAP_OFFSETS`` get,
    the four ring ``mmap`` regions, and the ``bind`` sockaddr. It performs no
    syscalls; a Linux adapter executes ``setsockopt_calls()`` in order, reads
    ``XDP_MMAP_OFFSETS``, maps the regions from ``mmap_regions()``, and calls
    ``bind`` with ``bind_bytes()``.
    """

    def __init__(
        self,
        ifindex: int = 1,
        queue_id: int = 0,
        chunk_size: int = 2048,
        chunk_count: int = 256,
        rx_ring_size: int = 64,
        tx_ring_size: int = 64,
        headroom: int = 0,
        umem_addr: int = 0,
        bind_flags: int = XDP_COPY,
        shared_umem_fd: int = 0,
        umem_flags: int = 0,
        tx_metadata_len: int = 0,
        page_size: int = DEFAULT_PAGE_SIZE,
    ) -> None:
        _check_uint("ifindex", ifindex, 32)
        if ifindex < 1:
            raise ValueError(f"ifindex must be at least 1, got {ifindex}")
        _check_uint("queue_id", queue_id, 32)
        _check_power_of_two("page_size", page_size)
        _check_power_of_two("chunk_size", chunk_size)
        if chunk_size < XDP_UMEM_MIN_CHUNK_SIZE:
            raise ValueError(
                f"chunk_size must be at least {XDP_UMEM_MIN_CHUNK_SIZE}, "
                f"got {chunk_size}"
            )
        if chunk_size > page_size:
            raise ValueError(
                f"chunk_size must not exceed the {page_size}-byte page size, "
                f"got {chunk_size}"
            )
        _check_uint("chunk_count", chunk_count, 32)
        if chunk_count < 1:
            raise ValueError(f"chunk_count must be at least 1, got {chunk_count}")
        _check_uint("umem length", chunk_size * chunk_count, 64)
        _check_uint("headroom", headroom, 32)
        if headroom >= chunk_size:
            raise ValueError(
                f"headroom must be smaller than chunk_size ({chunk_size}), "
                f"got {headroom}"
            )
        _check_uint("umem_addr", umem_addr, 64)
        if umem_addr % page_size:
            raise ValueError(
                f"umem_addr must be {page_size}-byte page aligned, "
                f"got {umem_addr}"
            )
        _check_power_of_two("rx_ring_size", rx_ring_size)
        _check_power_of_two("tx_ring_size", tx_ring_size)

        _check_uint("bind_flags", bind_flags, 16)
        known_bind = sum(BIND_FLAG_NAMES.values())
        unknown_bind = bind_flags & ~known_bind
        if unknown_bind:
            raise ValueError(f"unknown bind_flags bits 0x{unknown_bind:x}")
        if (bind_flags & XDP_COPY) and (bind_flags & XDP_ZEROCOPY):
            raise ValueError(
                "bind_flags cannot set both XDP_COPY and XDP_ZEROCOPY"
            )
        _check_uint("shared_umem_fd", shared_umem_fd, 32)
        if bind_flags & XDP_SHARED_UMEM:
            if shared_umem_fd < 1:
                raise ValueError(
                    "XDP_SHARED_UMEM requires a positive shared_umem_fd"
                )
        elif shared_umem_fd:
            raise ValueError(
                "shared_umem_fd requires XDP_SHARED_UMEM in bind_flags"
            )

        _check_uint("umem_flags", umem_flags, 32)
        known_umem = sum(UMEM_FLAG_NAMES.values())
        unknown_umem = umem_flags & ~known_umem
        if unknown_umem:
            raise ValueError(f"unknown umem_flags bits 0x{unknown_umem:x}")
        _check_uint("tx_metadata_len", tx_metadata_len, 32)
        if umem_flags & XDP_UMEM_TX_METADATA_LEN:
            if (
                tx_metadata_len < 16
                or tx_metadata_len >= 256
                or tx_metadata_len % 8
            ):
                raise ValueError(
                    "tx_metadata_len with XDP_UMEM_TX_METADATA_LEN must be "
                    "16..248 and a multiple of 8"
                )
        elif tx_metadata_len:
            raise ValueError(
                "tx_metadata_len requires XDP_UMEM_TX_METADATA_LEN in "
                "umem_flags"
            )

        self.ifindex = ifindex
        self.queue_id = queue_id
        self.chunk_size = chunk_size
        self.chunk_count = chunk_count
        self.rx_ring_size = rx_ring_size
        self.tx_ring_size = tx_ring_size
        self.headroom = headroom
        self.umem_addr = umem_addr
        self.bind_flags = bind_flags
        self.shared_umem_fd = shared_umem_fd
        self.umem_flags = umem_flags
        self.tx_metadata_len = tx_metadata_len
        self.page_size = page_size

    @property
    def umem_length(self) -> int:
        return self.chunk_size * self.chunk_count

    @property
    def umem_allocation_length(self) -> int:
        return page_align(self.umem_length, self.page_size)

    @property
    def bind_flag_names(self) -> list[str]:
        return format_flags(self.bind_flags, BIND_FLAG_NAMES)

    @property
    def umem_flag_names(self) -> list[str]:
        return format_flags(self.umem_flags, UMEM_FLAG_NAMES)

    def umem_reg(self) -> XdpUmemReg:
        return XdpUmemReg(
            addr=self.umem_addr,
            length=self.umem_length,
            chunk_size=self.chunk_size,
            headroom=self.headroom,
            flags=self.umem_flags,
            tx_metadata_len=self.tx_metadata_len,
        )

    def umem_reg_bytes(self, version: int = 2) -> bytes:
        return pack_umem_reg(self.umem_reg(), version=version)

    def setsockopt_calls(
        self, umem_reg_version: int = 2
    ) -> list[XdpSockoptCall]:
        if umem_reg_version not in (1, 2):
            raise ValueError(
                f"unsupported xdp_umem_reg version {umem_reg_version}"
            )
        return [
            XdpSockoptCall(
                XDP_UMEM_REG,
                XDP_OPTION_NAMES[XDP_UMEM_REG],
                self.umem_reg_bytes(umem_reg_version),
            ),
            XdpSockoptCall(
                XDP_UMEM_FILL_RING,
                XDP_OPTION_NAMES[XDP_UMEM_FILL_RING],
                _U32.pack(self.rx_ring_size),
            ),
            XdpSockoptCall(
                XDP_UMEM_COMPLETION_RING,
                XDP_OPTION_NAMES[XDP_UMEM_COMPLETION_RING],
                _U32.pack(self.tx_ring_size),
            ),
            XdpSockoptCall(
                XDP_RX_RING,
                XDP_OPTION_NAMES[XDP_RX_RING],
                _U32.pack(self.rx_ring_size),
            ),
            XdpSockoptCall(
                XDP_TX_RING,
                XDP_OPTION_NAMES[XDP_TX_RING],
                _U32.pack(self.tx_ring_size),
            ),
        ]

    def bind_address(self) -> SockaddrXdp:
        return SockaddrXdp(
            ifindex=self.ifindex,
            queue_id=self.queue_id,
            flags=self.bind_flags,
            shared_umem_fd=self.shared_umem_fd,
        )

    def bind_bytes(self) -> bytes:
        return pack_sockaddr_xdp(self.bind_address())

    def mmap_regions(self, offsets: XdpMmapOffsets) -> list[XdpMmapRegion]:
        """Page-aligned mmap regions for the four rings given kernel offsets.

        ``fill`` is sized like ``rx`` and ``completion`` like ``tx``,
        matching ``firebreak.xdp.XdpSocket`` and ``xsk_socket_config``.
        """
        specs = (
            (
                "rx",
                XDP_PGOFF_RX_RING,
                offsets.rx,
                self.rx_ring_size,
                XDP_DESC_SIZE,
            ),
            (
                "tx",
                XDP_PGOFF_TX_RING,
                offsets.tx,
                self.tx_ring_size,
                XDP_DESC_SIZE,
            ),
            (
                "fill",
                XDP_UMEM_PGOFF_FILL_RING,
                offsets.fill,
                self.rx_ring_size,
                XDP_UMEM_DESC_SIZE,
            ),
            (
                "completion",
                XDP_UMEM_PGOFF_COMPLETION_RING,
                offsets.completion,
                self.tx_ring_size,
                XDP_UMEM_DESC_SIZE,
            ),
        )
        regions = []
        for name, byte_offset, ring_offset, entries, entry_size in specs:
            if byte_offset % self.page_size:
                raise ValueError(
                    f"{name} ring mmap offset 0x{byte_offset:x} is not "
                    f"{self.page_size}-byte page aligned"
                )
            length = page_align(
                ring_offset.desc + entries * entry_size, self.page_size
            )
            regions.append(
                XdpMmapRegion(
                    name=name,
                    offset=byte_offset,
                    pgoff=byte_offset // self.page_size,
                    length=length,
                )
            )
        return regions

    def getsockopt_length(self, offsets: XdpMmapOffsets | None) -> int:
        if offsets is not None and offsets.version == 1:
            return XDP_MMAP_OFFSETS_V1_SIZE
        return XDP_MMAP_OFFSETS_SIZE

    def to_dict(
        self,
        offsets: XdpMmapOffsets | None = None,
        umem_reg_version: int = 2,
        offsets_source: str | None = None,
    ) -> dict[str, Any]:
        calls = self.setsockopt_calls(umem_reg_version=umem_reg_version)
        reg_bytes = self.umem_reg_bytes(umem_reg_version)
        bind_bytes = self.bind_bytes()
        document: dict[str, Any] = {
            "ifindex": self.ifindex,
            "queue_id": self.queue_id,
            "page_size": self.page_size,
            "umem": {
                "addr": self.umem_addr,
                "length": self.umem_length,
                "allocation_length": self.umem_allocation_length,
                "chunk_size": self.chunk_size,
                "chunk_count": self.chunk_count,
                "headroom": self.headroom,
                "flags": self.umem_flags,
                "flag_names": self.umem_flag_names,
                "tx_metadata_len": self.tx_metadata_len,
                "reg_version": umem_reg_version,
                "reg_size": len(reg_bytes),
                "reg_hex": reg_bytes.hex(),
            },
            "rings": {
                "rx_ring_size": self.rx_ring_size,
                "tx_ring_size": self.tx_ring_size,
                "fill_ring_size": self.rx_ring_size,
                "completion_ring_size": self.tx_ring_size,
            },
            "setsockopt": [call.to_dict() for call in calls],
            "getsockopt": {
                "option": XDP_MMAP_OFFSETS,
                "name": XDP_OPTION_NAMES[XDP_MMAP_OFFSETS],
                "length": self.getsockopt_length(offsets),
            },
            "bind": {
                "family": AF_XDP,
                "ifindex": self.ifindex,
                "queue_id": self.queue_id,
                "flags": self.bind_flags,
                "flag_names": self.bind_flag_names,
                "shared_umem_fd": self.shared_umem_fd,
                "length": len(bind_bytes),
                "bytes_hex": bind_bytes.hex(),
            },
            "mmap_offsets": None,
            "mmap_offsets_source": None,
            "mmap_regions": [],
        }
        if offsets is not None:
            document["mmap_offsets"] = offsets.to_dict()
            document["mmap_offsets_source"] = offsets_source or "provided"
            document["mmap_regions"] = [
                region.to_dict() for region in self.mmap_regions(offsets)
            ]
        return document


class XdpRingBuffer:
    """Byte-level view of one kernel-mapped AF_XDP ring region.

    The buffer is the writable memory returned by ``mmap`` for one ring
    (RX/TX descriptor rings or FILL/COMPLETION address rings). Producer and
    consumer counters, optional ring flags, and descriptor slots are read and
    written in place at the offsets the kernel reported via
    ``XDP_MMAP_OFFSETS``. ``desc`` rings hold 16-byte ``xdp_desc`` entries;
    ``addr`` rings hold 8-byte UMEM chunk addresses.

    Producer and consumer calls mirror ``firebreak.xdp.XdpRing``:
    ``reserve``, ``write_descs``/``write_addrs``, ``submit``; ``peek``,
    ``read_descs``/``read_addrs``, ``release``. Two views over the same
    buffer can model the kernel side and the userspace side of a ring. The
    counter setters simulate the opposite side advancing a counter.
    """

    def __init__(
        self,
        buffer: bytearray | memoryview,
        entries: int,
        offsets: XdpRingOffset,
        kind: str = "desc",
        name: str = "ring",
    ) -> None:
        if kind not in _RING_ENTRY_SIZES:
            raise ValueError(
                f"ring kind must be one of {sorted(_RING_ENTRY_SIZES)}, "
                f"got {kind!r}"
            )
        _check_power_of_two(f"{name} entries", entries)
        view = memoryview(buffer)
        if view.readonly:
            raise ValueError(f"{name}: ring buffer must be writable")
        if view.format != "B" or view.ndim != 1:
            view = view.cast("B")
        self.name = name
        self.kind = kind
        self.entries = entries
        self.offsets = offsets
        self.entry_size = _RING_ENTRY_SIZES[kind]
        required = offsets.desc + entries * self.entry_size
        if len(view) < required:
            raise ValueError(
                f"{name}: {len(view)}-byte buffer is too small for "
                f"{entries} {self.entry_size}-byte entries at desc offset "
                f"{offsets.desc} (need {required} bytes)"
            )
        for label, offset in (
            ("producer", offsets.producer),
            ("consumer", offsets.consumer),
            ("flags", offsets.flags),
        ):
            if offset is not None and offset + 4 > len(view):
                raise ValueError(
                    f"{name}: {label} offset {offset} is outside the "
                    f"{len(view)}-byte buffer"
                )
        self.buffer = view
        self.mask = entries - 1
        self.reserve_failures = 0
        self.entries_produced = 0
        self.entries_consumed = 0
        self._cached_consumer = self.consumer
        self._pending_write: int | None = None
        self._pending_start = 0

    @property
    def producer(self) -> int:
        return _U32.unpack_from(self.buffer, self.offsets.producer)[0]

    @producer.setter
    def producer(self, value: int) -> None:
        _check_uint(f"{self.name} producer", value, 32)
        if self._pending_write is not None:
            raise ValueError(
                f"{self.name}: publish the outstanding reservation before "
                "changing the producer counter"
            )
        _U32.pack_into(self.buffer, self.offsets.producer, value)

    @property
    def consumer(self) -> int:
        return _U32.unpack_from(self.buffer, self.offsets.consumer)[0]

    @consumer.setter
    def consumer(self, value: int) -> None:
        _check_uint(f"{self.name} consumer", value, 32)
        _U32.pack_into(self.buffer, self.offsets.consumer, value)
        self._cached_consumer = value

    def _sync_cached_consumer(self) -> None:
        stored = self.consumer
        ahead = (self._cached_consumer - stored) & 0xFFFFFFFF
        if ahead > self.entries:
            self._cached_consumer = stored

    def _published(self, start: int) -> int:
        published = (self.producer - start) & 0xFFFFFFFF
        if published > self.entries:
            raise ValueError(
                f"{self.name}: producer {self.producer} is more than "
                f"{self.entries} entries ahead of {start}"
            )
        return published

    def _occupancy(self) -> int:
        return self._published(self.consumer)

    @property
    def occupied(self) -> int:
        return self._occupancy()

    @property
    def free(self) -> int:
        pending = self._pending_write or 0
        return self.entries - self._occupancy() - pending

    @property
    def available(self) -> int:
        self._sync_cached_consumer()
        return self._published(self._cached_consumer)

    def reserve(self, count: int) -> int | None:
        _check_uint("count", count, 32)
        if count < 1:
            raise ValueError(f"count must be at least 1, got {count}")
        if self._pending_write is not None:
            raise ValueError(
                f"{self.name}: publish the outstanding reservation before "
                "reserving again"
            )
        if count > self.free:
            self.reserve_failures += 1
            return None
        start = self.producer
        self._pending_write = count
        self._pending_start = start
        return start

    def _check_write(self, start: int, count: int) -> None:
        if self._pending_write is None:
            raise ValueError(
                f"{self.name}: write requires an outstanding reservation"
            )
        if start != self._pending_start or count != self._pending_write:
            raise ValueError(
                f"{self.name}: write must fill reserved start "
                f"{self._pending_start} with {self._pending_write} entries, "
                f"got start {start} and {count} entries"
            )

    def write_descs(
        self, start: int, descs: Sequence[XdpDescriptor]
    ) -> None:
        if self.kind != "desc":
            raise ValueError(
                f"{self.name}: addr ring cannot hold xdp_desc entries"
            )
        entries = list(descs)
        self._check_write(start, len(entries))
        base = self.offsets.desc
        for index, desc in enumerate(entries):
            if not isinstance(desc, XdpDescriptor):
                raise ValueError(
                    f"{self.name}: expected XdpDescriptor entries, got "
                    f"{type(desc).__name__}"
                )
            slot = (start + index) & self.mask
            offset = base + slot * self.entry_size
            self.buffer[offset : offset + XDP_DESC_SIZE] = pack_xdp_desc(desc)

    def write_addrs(self, start: int, addrs: Sequence[int]) -> None:
        if self.kind != "addr":
            raise ValueError(
                f"{self.name}: desc ring cannot hold UMEM addresses"
            )
        entries = list(addrs)
        self._check_write(start, len(entries))
        base = self.offsets.desc
        for index, addr in enumerate(entries):
            _check_uint(f"{self.name} addr", addr, 64)
            slot = (start + index) & self.mask
            _U64.pack_into(self.buffer, base + slot * self.entry_size, addr)

    def submit(self, count: int) -> None:
        if self._pending_write is None:
            raise ValueError(
                f"{self.name}: no outstanding reservation to submit"
            )
        if count != self._pending_write:
            raise ValueError(
                f"{self.name}: submit must publish the "
                f"{self._pending_write} reserved entries, got {count}"
            )
        new_producer = (self.producer + count) & 0xFFFFFFFF
        _U32.pack_into(self.buffer, self.offsets.producer, new_producer)
        self.entries_produced += count
        self._pending_write = None
        self._pending_start = 0

    def peek(self, max_count: int) -> tuple[int, int]:
        _check_uint("max_count", max_count, 32)
        if max_count < 1:
            raise ValueError(f"max_count must be at least 1, got {max_count}")
        self._sync_cached_consumer()
        start = self._cached_consumer
        available = self._published(start)
        count = min(max_count, available)
        self._cached_consumer = (start + count) & 0xFFFFFFFF
        return start, count

    def _check_read(self, start: int, count: int, kind: str) -> None:
        if self.kind != kind:
            raise ValueError(
                f"{self.name}: ring entries are {self.kind}, not {kind}"
            )
        if count < 0:
            raise ValueError("count must not be negative")
        self._sync_cached_consumer()
        consumer = self.consumer
        peeked = (self._cached_consumer - consumer) & 0xFFFFFFFF
        offset = (start - consumer) & 0xFFFFFFFF
        if offset > peeked or count > peeked - offset:
            raise ValueError(
                f"{self.name}: read [{start}, {start + count}) is outside "
                f"the peeked range starting at {consumer} ({peeked} entries)"
            )

    def read_descs(self, start: int, count: int) -> list[XdpDescriptor]:
        self._check_read(start, count, "desc")
        base = self.offsets.desc
        descs = []
        for index in range(count):
            slot = (start + index) & self.mask
            offset = base + slot * self.entry_size
            addr, length, options = _XDP_DESC.unpack_from(self.buffer, offset)
            descs.append(
                XdpDescriptor(addr=addr, length=length, options=options)
            )
        return descs

    def read_addrs(self, start: int, count: int) -> list[int]:
        self._check_read(start, count, "addr")
        base = self.offsets.desc
        addrs = []
        for index in range(count):
            slot = (start + index) & self.mask
            offset = base + slot * self.entry_size
            addrs.append(_U64.unpack_from(self.buffer, offset)[0])
        return addrs

    def release(self, count: int) -> None:
        _check_uint("count", count, 32)
        self._sync_cached_consumer()
        consumer = self.consumer
        pending = (self._cached_consumer - consumer) & 0xFFFFFFFF
        if count > pending:
            raise ValueError(
                f"{self.name}: release {count} exceeds {pending} peeked entries"
            )
        new_consumer = (consumer + count) & 0xFFFFFFFF
        _U32.pack_into(self.buffer, self.offsets.consumer, new_consumer)
        self.entries_consumed += count

    @property
    def ring_flags(self) -> int | None:
        if self.offsets.flags is None:
            return None
        return _U32.unpack_from(self.buffer, self.offsets.flags)[0]

    @ring_flags.setter
    def ring_flags(self, value: int) -> None:
        if self.offsets.flags is None:
            raise ValueError(
                f"{self.name}: this ring layout has no flags field "
                "(XDP_MMAP_OFFSETS v1)"
            )
        _check_uint(f"{self.name} ring_flags", value, 32)
        _U32.pack_into(self.buffer, self.offsets.flags, value)

    @property
    def needs_wakeup(self) -> bool:
        flags = self.ring_flags
        return bool(flags is not None and flags & XDP_RING_NEED_WAKEUP)

    def stats(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "kind": self.kind,
            "entries": self.entries,
            "producer": self.producer,
            "consumer": self.consumer,
            "occupied": self._occupancy(),
            "free": self.free,
            "available": self.available,
            "ring_flags": self.ring_flags,
            "reserve_failures": self.reserve_failures,
            "entries_produced": self.entries_produced,
            "entries_consumed": self.entries_consumed,
        }
