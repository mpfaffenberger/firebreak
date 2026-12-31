"""AF_XDP ``poll()``/``sendto()`` wakeup and readiness I/O layer (Phase 4).

``firebreak.xdpexec`` opens an AF_XDP socket, registers UMEM, maps the four
rings and binds, returning an :class:`~firebreak.xdpexec.XdpSocketSession`.
This module adds the I/O syscall pair a packet pump needs on top of that
session:

- :func:`pack_pollfd` / :func:`unpack_pollfd` encode and decode
  ``struct pollfd`` for ``poll()`` readiness checks.
- :class:`XdpSocketIo` wraps an open session and issues the AF_XDP wakeup
  ``sendto(fd, NULL, 0, MSG_DONTWAIT, NULL, 0)`` (:meth:`XdpSocketIo.kick`)
  and ``poll(fd, POLLIN|POLLOUT, timeout)`` (:meth:`XdpSocketIo.poll`),
  returning decoded :class:`XdpPollResult` records. ``ring(name)`` attaches
  an :class:`~firebreak.xdpabi.XdpRingBuffer` byte view to each kernel-mapped
  ring region, and ``kick_if_needed(name)`` implements the libbpf
  ``XDP_RING_NEED_WAKEUP`` pattern.
- :class:`LinuxXdpIoSyscall` extends
  :class:`~firebreak.xdpexec.LinuxXdpSocketSyscall` with libc ``poll()`` and
  ``sendto()`` wrappers and errno translation. The syscall boundary stays
  injectable, so the whole layer is tested on the Windows RTX 3090 host with
  a simulated kernel and real allocated ring buffers.

The full AF_XDP packet pump loop and wiring the session to
``XdpSource``/``XdpVerdictSink`` remain open. See docs/xdp-io.md.
"""

from __future__ import annotations

import ctypes
import struct
from dataclasses import dataclass
from typing import Any

from .xdpabi import XdpRingBuffer
from .xdpexec import (
    LinuxXdpSocketSyscall,
    XdpExecError,
    XdpSocketSession,
    _invoke,
    _raise_errno,
)

# Linux poll() event bits (bits/poll.h).
POLLIN = 0x0001
POLLOUT = 0x0004
POLLERR = 0x0008
POLLHUP = 0x0010
POLLNVAL = 0x0020
POLL_NAMES = {
    POLLIN: "POLLIN",
    POLLOUT: "POLLOUT",
    POLLERR: "POLLERR",
    POLLHUP: "POLLHUP",
    POLLNVAL: "POLLNVAL",
}
POLL_EVENT_MASK = POLLIN | POLLOUT

# Linux sendto() flags used for the AF_XDP wakeup kick.
MSG_DONTWAIT = 0x40

_POLLFD = struct.Struct("<iHH")
XDP_POLLFD_SIZE = _POLLFD.size


def _check_int(name: str, value: int, low: int, high: int) -> None:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an integer, got {value!r}")
    if value < low or value > high:
        raise ValueError(
            f"{name} must be between {low} and {high}, got {value}"
        )


def pack_pollfd(fd: int, events: int) -> bytes:
    """Encode one ``struct pollfd`` (8 bytes, little-endian)."""
    _check_int("fd", fd, 0, 0x7FFFFFFF)
    _check_int("events", events, 0, 0xFFFF)
    return _POLLFD.pack(fd, events, 0)


def unpack_pollfd(data: bytes) -> tuple[int, int, int]:
    """Decode ``(fd, events, revents)`` from one ``struct pollfd``."""
    raw = bytes(data)
    if len(raw) < XDP_POLLFD_SIZE:
        raise ValueError(
            f"struct pollfd needs at least {XDP_POLLFD_SIZE} bytes, "
            f"got {len(raw)}"
        )
    return _POLLFD.unpack_from(raw, 0)


def poll_flag_names(bits: int) -> list[str]:
    """Return symbolic names for a ``poll()`` event mask."""
    _check_int("bits", bits, 0, 0xFFFF)
    names = [name for bit, name in POLL_NAMES.items() if bits & bit]
    known = POLLIN | POLLOUT | POLLERR | POLLHUP | POLLNVAL
    unknown = bits & ~known
    if unknown:
        names.append(f"0x{unknown:x}")
    return names


@dataclass(frozen=True)
class XdpPollResult:
    """Decoded result of one ``poll()`` call on the AF_XDP socket."""

    fd: int
    events: int
    revents: int
    timeout_ms: int

    @property
    def timed_out(self) -> bool:
        return self.revents == 0

    @property
    def ready(self) -> bool:
        return self.revents != 0

    @property
    def rx_ready(self) -> bool:
        return bool(self.revents & POLLIN)

    @property
    def tx_ready(self) -> bool:
        return bool(self.revents & POLLOUT)

    @property
    def error(self) -> bool:
        return bool(self.revents & POLLERR)

    @property
    def hangup(self) -> bool:
        return bool(self.revents & POLLHUP)

    @property
    def invalid(self) -> bool:
        return bool(self.revents & POLLNVAL)

    @property
    def flag_names(self) -> list[str]:
        return poll_flag_names(self.revents)

    def to_dict(self) -> dict[str, Any]:
        return {
            "fd": self.fd,
            "events": self.events,
            "event_names": poll_flag_names(self.events),
            "revents": self.revents,
            "flag_names": self.flag_names,
            "timeout_ms": self.timeout_ms,
            "timed_out": self.timed_out,
            "ready": self.ready,
            "rx_ready": self.rx_ready,
            "tx_ready": self.tx_ready,
            "error": self.error,
            "hangup": self.hangup,
            "invalid": self.invalid,
        }


@dataclass(frozen=True)
class XdpWakeupRecord:
    """One AF_XDP ``sendto()`` wakeup kick."""

    fd: int
    flags: int
    bytes_sent: int
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "fd": self.fd,
            "flags": self.flags,
            "bytes_sent": self.bytes_sent,
            "reason": self.reason,
        }


_RING_SPECS = {
    "rx": ("desc", "rx_ring_size", "rx"),
    "tx": ("desc", "tx_ring_size", "tx"),
    "fill": ("addr", "rx_ring_size", "fill"),
    "completion": ("addr", "tx_ring_size", "completion"),
}
_RING_NAMES = ("rx", "tx", "fill", "completion")
_IO_METHODS = ("poll", "sendto")


class XdpSocketIo:
    """AF_XDP wakeup/readiness I/O around an open socket session.

    ``kick()`` issues the ``sendto`` wakeup the kernel needs after userspace
    publishes FILL or TX descriptors; ``poll()`` waits for RX/TX readiness
    and decodes ``revents`` into an :class:`XdpPollResult`. ``ring(name)``
    returns the :class:`XdpRingBuffer` view over the session's mmap'd ring
    region so callers can move descriptors in place. ``kick_if_needed()``
    checks the ring's ``XDP_RING_NEED_WAKEUP`` flag before kicking.
    """

    def __init__(
        self,
        session: XdpSocketSession,
        *,
        syscall: Any = None,
    ) -> None:
        if not isinstance(session, XdpSocketSession):
            raise ValueError(
                f"expected XdpSocketSession, got {type(session).__name__}"
            )
        boundary = session.syscall if syscall is None else syscall
        for name in _IO_METHODS:
            if not callable(getattr(boundary, name, None)):
                raise ValueError(
                    "I/O syscall boundary must provide a callable "
                    f"{name}() method; pass LinuxXdpIoSyscall (or a "
                    "simulated boundary) to XdpSocketIo"
                )
        self.session = session
        self.syscall = boundary
        self.kicks = 0
        self.polls = 0
        self.timed_out_polls = 0
        self.error_polls = 0
        self.wakeups: list[XdpWakeupRecord] = []
        self.poll_results: list[XdpPollResult] = []
        self._rings: dict[str, XdpRingBuffer] = {}
        self._ring_buffers: list[Any] = []

    def _check_open(self, operation: str) -> None:
        if self.session.closed:
            raise XdpExecError(
                f"{operation} requires an open AF_XDP socket; the "
                "session is closed"
            )

    def ring(self, name: str) -> XdpRingBuffer:
        """Return the ring buffer view over the mapped ``name`` ring."""
        self._check_open(f"ring({name!r})")
        if name in self._rings:
            return self._rings[name]
        if name not in _RING_SPECS:
            known = ", ".join(_RING_NAMES)
            raise KeyError(f"unknown ring {name!r}; known {known}")
        mapping = self.session.mapping(name)
        if mapping.address <= 0:
            raise XdpExecError(
                f"{name} mapping has no valid address "
                f"(0x{mapping.address:x})"
            )
        kind, size_attr, offset_attr = _RING_SPECS[name]
        entries = getattr(self.session.plan, size_attr)
        offsets = getattr(self.session.offsets, offset_attr)
        storage = (ctypes.c_ubyte * mapping.length).from_address(
            mapping.address
        )
        self._ring_buffers.append(storage)
        ring = XdpRingBuffer(
            storage,
            entries,
            offsets,
            kind=kind,
            name=name,
        )
        self._rings[name] = ring
        return ring

    def kick(self, *, reason: str = "wakeup") -> XdpWakeupRecord:
        """Wake the kernel with ``sendto(fd, NULL, 0, MSG_DONTWAIT, ...)``."""
        self._check_open("kick")
        if not isinstance(reason, str) or not reason:
            raise ValueError("reason must be a non-empty string")
        operation = "sendto(AF_XDP kick)"
        sent = _invoke(
            operation,
            self.syscall.sendto,
            self.session.fd,
            b"",
            MSG_DONTWAIT,
            None,
        )
        if isinstance(sent, bool) or not isinstance(sent, int):
            raise XdpExecError(
                f"{operation} returned {sent!r}, expected an integer"
            )
        if sent < 0:
            raise XdpExecError(
                f"{operation} returned {sent}, expected a non-negative "
                "byte count"
            )
        record = XdpWakeupRecord(
            fd=self.session.fd,
            flags=MSG_DONTWAIT,
            bytes_sent=sent,
            reason=reason,
        )
        self.kicks += 1
        self.wakeups.append(record)
        return record

    def poll(
        self,
        *,
        events: int = POLLIN | POLLOUT,
        timeout_ms: int = 0,
    ) -> XdpPollResult:
        """Poll the socket for RX/TX readiness and decode ``revents``."""
        self._check_open("poll")
        if isinstance(events, bool) or not isinstance(events, int):
            raise ValueError(f"events must be an integer, got {events!r}")
        if events < 0 or events & ~POLL_EVENT_MASK:
            raise ValueError(
                "events may only request POLLIN and POLLOUT, "
                f"got 0x{events:x}"
            )
        if isinstance(timeout_ms, bool) or not isinstance(timeout_ms, int):
            raise ValueError(
                f"timeout_ms must be an integer, got {timeout_ms!r}"
            )
        if timeout_ms < -1 or timeout_ms > 0x7FFFFFFF:
            raise ValueError(
                "timeout_ms must be -1 (block) or 0..2147483647, "
                f"got {timeout_ms}"
            )
        operation = "poll(AF_XDP)"
        revents = _invoke(
            operation,
            self.syscall.poll,
            self.session.fd,
            events,
            timeout_ms,
        )
        if isinstance(revents, bool) or not isinstance(revents, int):
            raise XdpExecError(
                f"{operation} returned {revents!r}, expected an integer"
            )
        if revents < 0 or revents > 0xFFFF:
            raise XdpExecError(
                f"{operation} returned out-of-range revents 0x{revents:x}"
            )
        result = XdpPollResult(
            fd=self.session.fd,
            events=events,
            revents=revents,
            timeout_ms=timeout_ms,
        )
        self.polls += 1
        self.poll_results.append(result)
        if result.timed_out:
            self.timed_out_polls += 1
        if result.revents & (POLLERR | POLLHUP | POLLNVAL):
            self.error_polls += 1
        return result

    def kick_if_needed(
        self, ring_name: str, *, reason: str | None = None
    ) -> XdpWakeupRecord | None:
        """Kick only when ``ring_name`` reports ``XDP_RING_NEED_WAKEUP``."""
        ring = self.ring(ring_name)
        if not ring.needs_wakeup:
            return None
        return self.kick(reason=reason or f"{ring_name} ring")

    def stats(self) -> dict[str, Any]:
        return {
            "fd": self.session.fd,
            "closed": self.session.closed,
            "kicks": self.kicks,
            "polls": self.polls,
            "timed_out_polls": self.timed_out_polls,
            "error_polls": self.error_polls,
            "rings": [name for name in _RING_NAMES if name in self._rings],
            "last_kick": (
                self.wakeups[-1].to_dict() if self.wakeups else None
            ),
            "last_poll": (
                self.poll_results[-1].to_dict()
                if self.poll_results
                else None
            ),
        }


class LinuxXdpIoSyscall(LinuxXdpSocketSyscall):
    """Linux AF_XDP socket boundary with ``poll()``/``sendto()`` wakeups."""

    def __init__(
        self,
        *,
        platform_name: str | None = None,
        libc: Any = None,
    ) -> None:
        super().__init__(platform_name=platform_name, libc=libc)
        self._poll_fn = self._libc.poll
        self._poll_fn.restype = ctypes.c_int
        self._poll_fn.argtypes = [
            ctypes.c_void_p,
            ctypes.c_ulong,
            ctypes.c_int,
        ]
        self._sendto_fn = self._libc.sendto
        self._sendto_fn.restype = ctypes.c_ssize_t
        self._sendto_fn.argtypes = [
            ctypes.c_int,
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.c_int,
            ctypes.c_void_p,
            ctypes.c_uint32,
        ]

    def poll(self, fd: int, events: int, timeout_ms: int = 0) -> int:
        payload = pack_pollfd(fd, events)
        if (
            isinstance(timeout_ms, bool)
            or not isinstance(timeout_ms, int)
            or timeout_ms < -1
            or timeout_ms > 0x7FFFFFFF
        ):
            raise ValueError(
                "timeout_ms must be -1 or 0..2147483647, "
                f"got {timeout_ms!r}"
            )
        pfd = ctypes.create_string_buffer(payload, XDP_POLLFD_SIZE)
        ctypes.set_errno(0)
        rc = self._poll_fn(ctypes.addressof(pfd), 1, timeout_ms)
        if rc < 0:
            _raise_errno("poll(AF_XDP)")
        _fd, _events, revents = unpack_pollfd(pfd.raw)
        return revents

    def sendto(
        self,
        fd: int,
        data: bytes | bytearray = b"",
        flags: int = 0,
        address: bytes | bytearray | None = None,
    ) -> int:
        _check_int("fd", fd, 0, 0x7FFFFFFF)
        if not isinstance(data, (bytes, bytearray)):
            raise ValueError(
                f"data must be bytes, got {type(data).__name__}"
            )
        if isinstance(flags, bool) or not isinstance(flags, int):
            raise ValueError(f"flags must be an integer, got {flags!r}")
        if address is not None and not isinstance(
            address, (bytes, bytearray)
        ):
            raise ValueError(
                "address must be bytes or None, got "
                f"{type(address).__name__}"
            )
        payload = bytes(data)
        addr = bytes(address) if address is not None else b""
        data_buffer = (
            ctypes.create_string_buffer(payload, len(payload))
            if payload
            else None
        )
        addr_buffer = (
            ctypes.create_string_buffer(addr, len(addr)) if addr else None
        )
        data_ptr = (
            ctypes.addressof(data_buffer)
            if data_buffer is not None
            else None
        )
        addr_ptr = (
            ctypes.addressof(addr_buffer)
            if addr_buffer is not None
            else None
        )
        ctypes.set_errno(0)
        rc = self._sendto_fn(
            fd, data_ptr, len(payload), flags, addr_ptr, len(addr)
        )
        if rc < 0:
            _raise_errno("sendto(AF_XDP)")
        return int(rc)
