"""Linux AF_XDP socket setup executor for the socket plan (Phase 4).

``firebreak.xdpabi`` encodes the ``if_xdp.h`` structures and plans an AF_XDP
socket setup (``XDP_UMEM_REG``, ring sizes, ``XDP_MMAP_OFFSETS``, the four ring
mmap regions, and the bind sockaddr) without making syscalls. This module
executes that plan against a Linux AF_XDP socket, mirroring
``firebreak.bpfexec`` on the ``bpf()`` side:

- :class:`LinuxXdpSocketSyscall` issues ``socket(AF_XDP, SOCK_RAW, 0)``,
  ``setsockopt(SOL_XDP, ...)``, ``getsockopt(SOL_XDP, XDP_MMAP_OFFSETS)``,
  ``mmap``/``munmap``, ``bind`` and ``close`` through libc/ctypes on Linux
  and turns a failed call plus ``errno`` into :class:`XdpSyscallError`.
  Instantiating it on a non-Linux host raises :class:`XdpPlatformError`.
- :func:`execute_xdp_socket` runs the plan through an injectable syscall
  boundary: it allocates a page-aligned UMEM buffer when
  ``plan.umem_addr == 0`` and patches the real address into the
  ``xdp_umem_reg`` payload, issues the five ordered ``setsockopt`` calls,
  reads and decodes the kernel's ``XDP_MMAP_OFFSETS``, maps the RX, TX, FILL
  and COMPLETION rings at the kernel-reported offsets, and binds the socket
  to ``plan.ifindex``/``plan.queue_id``; any failure unmaps the regions
  mapped so far and closes the fd before the error is re-raised.
- :class:`XdpSocketSession` owns the fd, UMEM buffer, decoded offsets, and
  ring mappings; ``statistics()`` and ``options()`` query
  ``XDP_STATISTICS``/``XDP_OPTIONS`` on the open socket; ``close()`` unmaps
  every region and closes the fd (attempting every cleanup), and
  ``to_dict()`` renders the session as one JSON-friendly document.
- :func:`describe_xdp_socket` resolves the same setup without syscalls,
  which is the ``firebreak xdp-exec --dry-run`` path.

The syscall boundary is a plain object with ``socket``, ``setsockopt``,
``getsockopt``, ``mmap``, ``munmap``, ``bind`` and ``close`` methods, so the
executor can be tested against a simulated kernel on any host, including the
Windows RTX 3090 host, which has no AF_XDP support. Pumping packets on
``poll()``/``sendto()`` remains open. See docs/xdp-exec.md.
"""

from __future__ import annotations

import ctypes
import errno as errno_module
import os
import sys
from dataclasses import dataclass, replace
from typing import Any, Callable

from .xdpabi import (
    AF_XDP,
    SOL_XDP,
    XDP_MMAP_OFFSETS,
    XDP_MMAP_OFFSETS_SIZE,
    XDP_OPTION_NAMES,
    XDP_OPTIONS,
    XDP_OPTIONS_SIZE,
    XDP_STATISTICS,
    XDP_STATISTICS_SIZE,
    XdpMmapOffsets,
    XdpOptions,
    XdpSockoptCall,
    XdpSocketPlan,
    XdpStatistics,
    pack_umem_reg,
    reference_mmap_offsets,
    unpack_mmap_offsets,
    unpack_options,
    unpack_statistics,
)

SOCK_RAW = 3
PROT_READ = 1
PROT_WRITE = 2
MAP_SHARED = 1

_MAP_FAILED = (1 << (ctypes.sizeof(ctypes.c_void_p) * 8)) - 1

_BOUNDARY_METHODS = (
    "socket",
    "setsockopt",
    "getsockopt",
    "mmap",
    "munmap",
    "bind",
    "close",
)


class XdpExecError(RuntimeError):
    """Base error for executing an AF_XDP socket setup plan."""


class XdpPlatformError(XdpExecError):
    """The host cannot issue AF_XDP socket syscalls."""


class XdpSyscallError(XdpExecError):
    """An AF_XDP socket syscall failed with a Linux ``errno``."""

    def __init__(
        self, operation: str, errno_value: int, detail: str | None = None
    ) -> None:
        if isinstance(errno_value, bool) or not isinstance(errno_value, int):
            raise ValueError(
                f"errno must be an integer, got {errno_value!r}"
            )
        errno_name = _errno_name(errno_value)
        text = os.strerror(errno_value) if errno_value > 0 else "error"
        message = (
            f"{operation} failed: {text} "
            f"(errno {errno_value}, {errno_name})"
        )
        if detail:
            message = f"{message}: {detail}"
        super().__init__(message)
        self.operation = operation
        self.errno = errno_value
        self.errno_name = errno_name
        self.detail = detail


def _option_name(option: int) -> str:
    return XDP_OPTION_NAMES.get(option, f"option {option}")


def _errno_name(value: int) -> str:
    name = errno_module.errorcode.get(value, f"ERRNO_{value}")
    if name.startswith("WSA"):
        name = name[3:]
    return name


def _raise_errno(operation: str) -> None:
    value = ctypes.get_errno()
    if value <= 0:
        value = errno_module.EPERM
    raise XdpSyscallError(operation, value)


class LinuxXdpSocketSyscall:
    """AF_XDP socket libc calls through ctypes on Linux.

    The methods match the syscall boundary :func:`execute_xdp_socket`
    expects: ``socket`` returns the fd, ``getsockopt`` returns the bytes the
    kernel wrote, ``mmap`` returns the mapped address, and the remaining
    calls return ``None``. Any failed libc call raises
    :class:`XdpSyscallError` with the operation name and ``errno``.

    ``platform_name`` and ``libc`` exist so the wrapper can be constructed
    in tests; the defaults target the running host.
    """

    def __init__(
        self,
        *,
        platform_name: str | None = None,
        libc: Any = None,
    ) -> None:
        host = sys.platform if platform_name is None else platform_name
        if not str(host).startswith("linux"):
            raise XdpPlatformError(
                f"AF_XDP socket syscalls require Linux, this host is "
                f"{host!r}; use a simulated syscall boundary or --dry-run"
            )
        self.platform_name = host
        self._libc = (
            libc if libc is not None else ctypes.CDLL(None, use_errno=True)
        )
        self._socket = self._libc.socket
        self._socket.restype = ctypes.c_int
        self._socket.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_int]
        self._setsockopt = self._libc.setsockopt
        self._setsockopt.restype = ctypes.c_int
        self._setsockopt.argtypes = [
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_void_p,
            ctypes.c_uint32,
        ]
        self._getsockopt = self._libc.getsockopt
        self._getsockopt.restype = ctypes.c_int
        self._getsockopt.argtypes = [
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_uint32),
        ]
        self._mmap = self._libc.mmap
        self._mmap.restype = ctypes.c_void_p
        self._mmap.argtypes = [
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_long,
        ]
        self._munmap = self._libc.munmap
        self._munmap.restype = ctypes.c_int
        self._munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
        self._bind = self._libc.bind
        self._bind.restype = ctypes.c_int
        self._bind.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
        self._close = self._libc.close
        self._close.restype = ctypes.c_int
        self._close.argtypes = [ctypes.c_int]

    def socket(self, domain: int, sock_type: int, protocol: int) -> int:
        ctypes.set_errno(0)
        rc = self._socket(domain, sock_type, protocol)
        if rc < 0:
            _raise_errno("socket(AF_XDP)")
        return int(rc)

    def setsockopt(
        self, fd: int, level: int, option: int, payload: bytes
    ) -> None:
        data = bytes(payload)
        buf = ctypes.create_string_buffer(data, len(data))
        ctypes.set_errno(0)
        rc = self._setsockopt(
            fd,
            level,
            option,
            ctypes.addressof(buf),
            len(data),
        )
        if rc != 0:
            _raise_errno(f"setsockopt({_option_name(option)})")

    def getsockopt(
        self, fd: int, level: int, option: int, length: int
    ) -> bytes:
        buf = ctypes.create_string_buffer(length)
        optlen = ctypes.c_uint32(length)
        optlen_ptr = ctypes.cast(
            ctypes.pointer(optlen), ctypes.POINTER(ctypes.c_uint32)
        )
        ctypes.set_errno(0)
        rc = self._getsockopt(
            fd,
            level,
            option,
            ctypes.addressof(buf),
            optlen_ptr,
        )
        if rc != 0:
            _raise_errno(f"getsockopt({_option_name(option)})")
        written = int(optlen.value)
        if written < 0 or written > length:
            raise XdpExecError(
                f"getsockopt({_option_name(option)}) reported "
                f"{written} bytes for a {length}-byte buffer"
            )
        return bytes(buf.raw[:written])

    def mmap(
        self,
        addr: int,
        length: int,
        prot: int,
        flags: int,
        fd: int,
        offset: int,
    ) -> int:
        ctypes.set_errno(0)
        result = self._mmap(
            addr, length, prot, flags, fd, offset
        )
        if result is None or result == _MAP_FAILED:
            _raise_errno("mmap")
        address = int(result)
        if address <= 0 or address >= _MAP_FAILED:
            _raise_errno("mmap")
        return address

    def munmap(self, addr: int, length: int) -> None:
        ctypes.set_errno(0)
        rc = self._munmap(addr, length)
        if rc != 0:
            _raise_errno("munmap")

    def bind(self, fd: int, address: bytes) -> None:
        data = bytes(address)
        buf = ctypes.create_string_buffer(data, len(data))
        ctypes.set_errno(0)
        rc = self._bind(
            fd,
            ctypes.addressof(buf),
            len(data),
        )
        if rc != 0:
            _raise_errno("bind(sockaddr_xdp)")

    def close(self, fd: int) -> None:
        ctypes.set_errno(0)
        rc = self._close(fd)
        if rc != 0:
            _raise_errno("close")


@dataclass(frozen=True)
class XdpCallRecord:
    """One socket setup step that succeeded."""

    operation: str
    name: str
    length: int
    result: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "operation": self.operation,
            "name": self.name,
            "length": self.length,
            "result": self.result,
        }


@dataclass(frozen=True)
class XdpMapping:
    """One ring region mapped by ``mmap`` at a kernel-reported offset."""

    name: str
    offset: int
    pgoff: int
    length: int
    address: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "offset": self.offset,
            "pgoff": self.pgoff,
            "length": self.length,
            "address": self.address,
            "address_hex": f"0x{self.address:x}",
        }


def _check_boundary(syscall: Any) -> None:
    for name in _BOUNDARY_METHODS:
        if not callable(getattr(syscall, name, None)):
            raise ValueError(
                "syscall boundary must provide a callable "
                f"{name}() method"
            )


def _invoke(operation: str, fn: Callable[..., Any], *args: Any) -> Any:
    try:
        return fn(*args)
    except XdpSyscallError as exc:
        if exc.operation == operation:
            raise
        raise XdpSyscallError(operation, exc.errno) from exc
    except OSError as exc:
        value = exc.errno if exc.errno else errno_module.EIO
        raise XdpSyscallError(operation, value) from exc


def _check_fd(operation: str, result: Any) -> int:
    if isinstance(result, bool) or not isinstance(result, int):
        raise XdpExecError(
            f"{operation} returned {result!r}, expected a file descriptor"
        )
    if result < 0:
        raise XdpSyscallError(
            operation, -result if result < -1 else errno_module.EPERM
        )
    return result


def _allocate_umem(
    length: int, page_size: int, data: bytes | None
) -> tuple[Any, int]:
    """Allocate ``length`` bytes inside a page-aligned ctypes buffer.

    The raw buffer is over-allocated by one page so rounding its base up to
    ``page_size`` still leaves ``length`` writable bytes at the returned
    address. The caller keeps the raw buffer alive.
    """
    raw = (ctypes.c_char * (length + page_size))()
    base = ctypes.addressof(raw)
    aligned = (base + page_size - 1) & ~(page_size - 1)
    if data:
        ctypes.memmove(aligned, data, len(data))
    return raw, aligned


class XdpSocketSession:
    """Open AF_XDP socket, UMEM buffer, ring mappings, and kernel offsets.

    ``fd`` is the ``AF_XDP`` socket. ``umem_addr`` is the address registered
    in ``xdp_umem_reg``: either the plan's own ``umem_addr`` or the address
    of the page-aligned buffer the executor allocated when the plan left it
    zero, which ``umem_allocated`` and ``umem_size`` (the allocation length,
    else ``0``) record. ``offsets`` is the ``XDP_MMAP_OFFSETS`` layout the
    kernel returned and ``mappings`` are the four ring regions mapped at it.
    ``calls`` records every step that succeeded. ``statistics_result`` and
    ``options_result`` hold the last decoded ``XDP_STATISTICS`` and
    ``XDP_OPTIONS`` results (``None`` until queried with :meth:`statistics`
    and :meth:`options`).
    """

    def __init__(
        self,
        plan: XdpSocketPlan,
        *,
        fd: int,
        umem_addr: int,
        umem_size: int,
        umem_allocated: bool,
        umem_reg_version: int,
        offsets: XdpMmapOffsets,
        mappings: list[XdpMapping],
        calls: list[XdpCallRecord],
        syscall: Any,
        umem_buffer: Any = None,
    ) -> None:
        self.plan = plan
        self.fd = fd
        self.umem_addr = umem_addr
        self.umem_size = umem_size
        self.umem_allocated = umem_allocated
        self.umem_reg_version = umem_reg_version
        self.offsets = offsets
        self.mappings = list(mappings)
        self.calls = list(calls)
        self.closed = False
        self.closed_mappings: list[str] = []
        self.closed_fd: int | None = None
        self.statistics_result: XdpStatistics | None = None
        self.options_result: XdpOptions | None = None
        self._syscall = syscall
        self._umem_buffer = umem_buffer

    def __enter__(self) -> "XdpSocketSession":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> bool:
        self.close()
        return False

    @property
    def syscall(self) -> Any:
        """Return the syscall boundary used to set up the socket."""
        return self._syscall

    def mapping(self, name: str) -> XdpMapping:
        """Return the mapped region called ``name`` (rx/tx/fill/completion)."""
        for mapping in self.mappings:
            if mapping.name == name:
                return mapping
        known = ", ".join(mapping.name for mapping in self.mappings)
        raise KeyError(f"unknown ring mapping {name!r}; known {known}")

    def _require_open(self, operation: str) -> None:
        if self.closed:
            raise XdpExecError(
                f"{operation} on a closed AF_XDP socket session"
            )

    def _query(
        self, option: int, name: str, length: int
    ) -> bytes:
        operation = f"getsockopt({name})"
        raw = _invoke(
            operation,
            self._syscall.getsockopt,
            self.fd,
            SOL_XDP,
            option,
            length,
        )
        if not isinstance(raw, (bytes, bytearray)):
            raise XdpExecError(
                f"{operation} returned {type(raw).__name__}, "
                "expected bytes"
            )
        raw = bytes(raw)
        if len(raw) > length:
            raise XdpExecError(
                f"{operation} returned {len(raw)} bytes for a "
                f"{length}-byte request"
            )
        return raw

    def statistics(self) -> XdpStatistics:
        """Query ``XDP_STATISTICS`` on the open socket.

        Issues ``getsockopt(fd, SOL_XDP, XDP_STATISTICS)`` through the
        syscall boundary, decodes the kernel's ``xdp_statistics`` counters,
        records the call in ``calls``, caches the result in
        ``statistics_result``, and returns it.
        """
        operation = "getsockopt(XDP_STATISTICS)"
        self._require_open(operation)
        raw = self._query(
            XDP_STATISTICS, "XDP_STATISTICS", XDP_STATISTICS_SIZE
        )
        try:
            stats = unpack_statistics(raw)
        except ValueError as exc:
            raise XdpExecError(
                f"invalid XDP_STATISTICS payload: {exc}"
            ) from exc
        self.statistics_result = stats
        self.calls.append(
            XdpCallRecord(
                "getsockopt",
                "XDP_STATISTICS",
                XDP_STATISTICS_SIZE,
                f"{len(raw)} bytes",
            )
        )
        return stats

    def options(self) -> XdpOptions:
        """Query ``XDP_OPTIONS`` on the open socket.

        Issues ``getsockopt(fd, SOL_XDP, XDP_OPTIONS)`` through the syscall
        boundary, decodes the socket's mode flags, records the call in
        ``calls``, caches the result in ``options_result``, and returns it.
        """
        operation = "getsockopt(XDP_OPTIONS)"
        self._require_open(operation)
        raw = self._query(XDP_OPTIONS, "XDP_OPTIONS", XDP_OPTIONS_SIZE)
        try:
            options = unpack_options(raw)
        except ValueError as exc:
            raise XdpExecError(
                f"invalid XDP_OPTIONS payload: {exc}"
            ) from exc
        self.options_result = options
        self.calls.append(
            XdpCallRecord(
                "getsockopt",
                "XDP_OPTIONS",
                XDP_OPTIONS_SIZE,
                f"flags=0x{options.flags:x}",
            )
        )
        return options

    def close(self) -> list[str]:
        """Unmap every ring region and close the socket fd.

        Regions are unmapped in reverse mapping order and the fd is closed
        last; every cleanup is attempted even if an earlier one fails. Names
        unmapped by this call are returned and recorded in
        ``closed_mappings``. Closing an already closed session is a no-op.
        """
        if self.closed:
            return []
        errors: list[str] = []
        closed_now: list[str] = []
        for mapping in reversed(self.mappings):
            label = f"{mapping.name} mapping 0x{mapping.address:x}"
            try:
                _invoke(
                    f"munmap({mapping.name})",
                    self._syscall.munmap,
                    mapping.address,
                    mapping.length,
                )
            except XdpExecError as exc:
                errors.append(f"{label}: {exc}")
            else:
                closed_now.append(mapping.name)
                self.closed_mappings.append(mapping.name)
        try:
            _invoke("close", self._syscall.close, self.fd)
        except XdpExecError as exc:
            errors.append(f"fd {self.fd}: {exc}")
        else:
            self.closed_fd = self.fd
        self.closed = True
        if errors:
            raise XdpExecError(
                "failed to close AF_XDP socket: " + "; ".join(errors)
            )
        return closed_now

    def to_dict(self) -> dict[str, Any]:
        """Render the session as one JSON-friendly document."""
        document = self.plan.to_dict(
            offsets=self.offsets,
            umem_reg_version=self.umem_reg_version,
            offsets_source="kernel",
        )
        document["fd"] = self.fd
        document["closed"] = self.closed
        umem = document["umem"]
        umem["addr"] = self.umem_addr
        umem["allocated"] = self.umem_allocated
        umem["size"] = self.umem_size
        document["mappings"] = [
            mapping.to_dict() for mapping in self.mappings
        ]
        document["calls"] = [record.to_dict() for record in self.calls]
        document["statistics"] = (
            self.statistics_result.to_dict()
            if self.statistics_result is not None
            else None
        )
        document["options"] = (
            self.options_result.to_dict()
            if self.options_result is not None
            else None
        )
        if self.closed:
            document["closed_mappings"] = list(self.closed_mappings)
            document["closed_fd"] = self.closed_fd
        return document


def execute_xdp_socket(
    plan: XdpSocketPlan,
    *,
    syscall: Any = None,
    umem_data: bytes | bytearray | None = None,
    umem_reg_version: int = 2,
) -> XdpSocketSession:
    """Execute an :class:`XdpSocketPlan` and return the open session.

    When ``plan.umem_addr`` is zero the executor allocates a page-aligned
    UMEM buffer of ``plan.umem_allocation_length`` bytes (optionally seeded
    with ``umem_data``) and patches its address into the ``XDP_UMEM_REG``
    payload; the session keeps the buffer alive. A non-zero ``plan.umem_addr``
    is registered as-is and ``umem_data`` must then be omitted.

    The executor opens ``socket(AF_XDP, SOCK_RAW, 0)``, issues the five
    ordered ``SOL_XDP`` setsockopt calls, requests ``XDP_MMAP_OFFSETS``,
    decodes the returned layout, maps the RX, TX, FILL and COMPLETION rings
    at the kernel-reported byte offsets, and binds ``plan.bind_bytes()``.

    ``syscall`` defaults to :class:`LinuxXdpSocketSyscall`, so calling this
    on a non-Linux host without a simulated boundary raises
    :class:`XdpPlatformError`. If any step fails, the regions mapped so far
    are unmapped in reverse order and the fd is closed before the error is
    re-raised, so a failed setup leaks neither mappings nor the socket.
    """
    if not isinstance(plan, XdpSocketPlan):
        raise ValueError(
            f"expected XdpSocketPlan, got {type(plan).__name__}"
        )
    calls = plan.setsockopt_calls(umem_reg_version=umem_reg_version)
    if umem_data is not None:
        if not isinstance(umem_data, (bytes, bytearray)):
            raise ValueError(
                "umem_data must be bytes, got "
                f"{type(umem_data).__name__}"
            )
        if plan.umem_addr != 0:
            raise ValueError(
                "umem_data requires plan.umem_addr == 0; the executor only "
                "allocates UMEM when the plan leaves umem_addr unset"
            )
        if len(umem_data) > plan.umem_allocation_length:
            raise ValueError(
                f"umem_data is {len(umem_data)} bytes but the UMEM "
                f"allocation is {plan.umem_allocation_length} bytes"
            )
    if syscall is None:
        syscall = LinuxXdpSocketSyscall()
    _check_boundary(syscall)

    umem_allocated = plan.umem_addr == 0
    umem_buffer = None
    umem_addr = plan.umem_addr
    umem_size = 0
    if umem_allocated:
        data = bytes(umem_data) if umem_data is not None else None
        umem_buffer, umem_addr = _allocate_umem(
            plan.umem_allocation_length, plan.page_size, data
        )
        umem_size = plan.umem_allocation_length
        reg = replace(plan.umem_reg(), addr=umem_addr)
        calls[0] = XdpSockoptCall(
            calls[0].option,
            calls[0].name,
            pack_umem_reg(reg, version=umem_reg_version),
        )

    records: list[XdpCallRecord] = []
    mappings: list[XdpMapping] = []
    fd: int | None = None

    def rollback() -> None:
        for mapping in reversed(mappings):
            try:
                syscall.munmap(mapping.address, mapping.length)
            except Exception:
                pass
        mappings.clear()
        if fd is not None:
            try:
                syscall.close(fd)
            except Exception:
                pass

    try:
        fd = _check_fd(
            "socket(AF_XDP)",
            _invoke(
                "socket(AF_XDP)", syscall.socket, AF_XDP, SOCK_RAW, 0
            ),
        )
        records.append(
            XdpCallRecord("socket", "AF_XDP", 0, f"fd={fd}")
        )
        for call in calls:
            operation = f"setsockopt({call.name})"
            _invoke(
                operation,
                syscall.setsockopt,
                fd,
                SOL_XDP,
                call.option,
                call.payload,
            )
            records.append(
                XdpCallRecord(
                    "setsockopt", call.name, call.length, "ok"
                )
            )
        operation = "getsockopt(XDP_MMAP_OFFSETS)"
        raw = _invoke(
            operation,
            syscall.getsockopt,
            fd,
            SOL_XDP,
            XDP_MMAP_OFFSETS,
            XDP_MMAP_OFFSETS_SIZE,
        )
        if not isinstance(raw, (bytes, bytearray)):
            raise XdpExecError(
                f"{operation} returned {type(raw).__name__}, "
                "expected bytes"
            )
        raw = bytes(raw)
        if len(raw) > XDP_MMAP_OFFSETS_SIZE:
            raise XdpExecError(
                f"{operation} returned {len(raw)} bytes for a "
                f"{XDP_MMAP_OFFSETS_SIZE}-byte request"
            )
        try:
            offsets = unpack_mmap_offsets(raw)
        except ValueError as exc:
            raise XdpExecError(
                f"invalid XDP_MMAP_OFFSETS payload: {exc}"
            ) from exc
        records.append(
            XdpCallRecord(
                "getsockopt",
                "XDP_MMAP_OFFSETS",
                XDP_MMAP_OFFSETS_SIZE,
                f"{len(raw)} bytes, v{offsets.version} layout",
            )
        )
        for region in plan.mmap_regions(offsets):
            operation = f"mmap({region.name})"
            address = _invoke(
                operation,
                syscall.mmap,
                0,
                region.length,
                PROT_READ | PROT_WRITE,
                MAP_SHARED,
                fd,
                region.offset,
            )
            if (
                isinstance(address, bool)
                or not isinstance(address, int)
                or address <= 0
            ):
                raise XdpExecError(
                    f"{operation} returned {address!r}, "
                    "expected a mapped address"
                )
            mappings.append(
                XdpMapping(
                    name=region.name,
                    offset=region.offset,
                    pgoff=region.pgoff,
                    length=region.length,
                    address=address,
                )
            )
            records.append(
                XdpCallRecord(
                    "mmap",
                    region.name,
                    region.length,
                    f"addr=0x{address:x}",
                )
            )
        bind_bytes = plan.bind_bytes()
        _invoke(
            "bind(sockaddr_xdp)", syscall.bind, fd, bind_bytes
        )
        records.append(
            XdpCallRecord(
                "bind", "sockaddr_xdp", len(bind_bytes), "ok"
            )
        )
    except BaseException:
        rollback()
        raise

    return XdpSocketSession(
        plan,
        fd=fd,
        umem_addr=umem_addr,
        umem_size=umem_size,
        umem_allocated=umem_allocated,
        umem_reg_version=umem_reg_version,
        offsets=offsets,
        mappings=mappings,
        calls=records,
        syscall=syscall,
        umem_buffer=umem_buffer,
    )


def describe_xdp_socket(
    plan: XdpSocketPlan,
    *,
    offsets: XdpMmapOffsets | None = None,
    umem_reg_version: int = 2,
    offsets_source: str | None = None,
    query_statistics: bool = False,
    query_options: bool = False,
) -> dict[str, Any]:
    """Describe what :func:`execute_xdp_socket` would issue, without syscalls.

    Returns the plan document (UMEM, ordered setsockopt payloads, getsockopt
    length, bind sockaddr, and mmap regions) plus the ordered ``sequence``
    of socket calls the executor issues. ``offsets`` supplies the ring
    offsets used to preview the mmap regions; when omitted the reference
    x86_64 layout (``reference_mmap_offsets(2)``) is used and labeled
    ``reference-v2``. A real run always maps the kernel-reported offsets.
    """
    if not isinstance(plan, XdpSocketPlan):
        raise ValueError(
            f"expected XdpSocketPlan, got {type(plan).__name__}"
        )
    if offsets is None:
        offsets = reference_mmap_offsets(2)
        source = offsets_source or "reference-v2"
    else:
        source = offsets_source or "provided"
    calls = plan.setsockopt_calls(umem_reg_version=umem_reg_version)
    document = plan.to_dict(
        offsets=offsets,
        umem_reg_version=umem_reg_version,
        offsets_source=source,
    )
    allocated = plan.umem_addr == 0
    document["umem"]["allocated"] = allocated
    sequence = ["socket(AF_XDP, SOCK_RAW, 0) -> xdp_fd"]
    for index, call in enumerate(calls):
        note = ""
        if index == 0 and allocated:
            note = (
                " (xdp_umem_reg.addr patched with the allocated "
                f"{plan.umem_allocation_length}-byte page-aligned UMEM "
                "buffer)"
            )
        sequence.append(
            f"setsockopt({call.name}, {call.length} bytes) -> ok{note}"
        )
    sequence.append(
        "getsockopt(XDP_MMAP_OFFSETS, "
        f"{plan.getsockopt_length(offsets)} bytes) -> ring offsets"
    )
    for region in plan.mmap_regions(offsets):
        sequence.append(
            f"mmap({region.name}, offset 0x{region.offset:x}, "
            f"{region.length} bytes) -> {region.name}_addr"
        )
    sequence.append(
        f"bind(sockaddr_xdp, ifindex {plan.ifindex}, "
        f"queue {plan.queue_id}) -> ok"
    )
    queries: list[dict[str, Any]] = []
    if query_statistics:
        queries.append(
            {
                "option": XDP_STATISTICS,
                "name": "XDP_STATISTICS",
                "length": XDP_STATISTICS_SIZE,
            }
        )
    if query_options:
        queries.append(
            {
                "option": XDP_OPTIONS,
                "name": "XDP_OPTIONS",
                "length": XDP_OPTIONS_SIZE,
            }
        )
    document["queries"] = queries
    for query in queries:
        result = (
            "xdp_statistics counters"
            if query["name"] == "XDP_STATISTICS"
            else "xdp_options flags"
        )
        sequence.append(
            f"getsockopt({query['name']}, {query['length']} bytes) -> "
            f"{result}"
        )
    document["sequence"] = sequence
    return document
