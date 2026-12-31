"""Linux ``bpf()`` syscall executor for the XDP verdict load plan (Phase 4).

``firebreak.bpfabi`` encodes the Linux ``union bpf_attr`` payloads of the
commands the XDP verdict path needs and plans the load as ``BPF_MAP_CREATE``
-> ``BPF_PROG_LOAD`` -> ``BPF_LINK_CREATE``. This module executes that plan:
it allocates the instruction and license buffers in the calling process,
patches their addresses into the ``BPF_PROG_LOAD`` attribute, passes the real
file descriptors between calls, and returns a :class:`BpfLoadSession` that
owns the map, program, and link fds and publishes verdict entries through
the verdict map.

- :class:`LinuxBpfSyscall` issues ``syscall(__NR_bpf, command, attr, size)``
  through libc/ctypes on Linux and turns a negative return plus ``errno``
  into :class:`BpfSyscallError`. Instantiating it on a non-Linux host raises
  :class:`BpfPlatformError`.
- :func:`execute_bpf_load` runs the plan through an injectable ``syscall``
  callable and rolls back any fds already opened (closing them in reverse
  order) when a later call fails.
- :class:`BpfLoadSession` exposes ``map_fd``/``prog_fd``/``link_fd``,
  ``close()`` plus context-manager cleanup, and the slot-level
  ``update_slot``/``lookup_slot``/``delete_slot`` map element calls.
- :func:`describe_bpf_load` resolves the same load without issuing syscalls,
  which is the ``firebreak bpf-exec --dry-run`` path.

The syscall boundary is a plain callable, so the whole executor can be tested
against a simulated kernel on any host, including the Windows RTX 3090 host,
which has no ``bpf()``: the simulated syscall decodes the ``union bpf_attr``
from the payload and reads the buffers through the patched pointers. See
docs/bpf-exec.md.
"""

from __future__ import annotations

import ctypes
import errno as errno_module
import os
import platform
import struct
import sys
from dataclasses import replace
from typing import Any, Callable

from .bpfabi import (
    ATTACH_TYPE_NAMES,
    BPF_ANY,
    BPF_COMMAND_NAMES,
    BPF_LINK_CREATE,
    BPF_MAP_CREATE,
    BPF_MAP_DELETE_ELEM,
    BPF_MAP_LOOKUP_ELEM,
    BPF_MAP_UPDATE_ELEM,
    BPF_PROG_LOAD,
    BPF_SYSCALL_NUMBERS,
    BpfMapElemAttr,
    BpfSyscallCall,
    BpfXdpLoadPlan,
    bpf_syscall_call,
    pack_link_create,
    pack_map_create,
    pack_map_elem,
    pack_prog_load,
)

SyscallFn = Callable[[int, bytes], int]
CloseFn = Callable[[int], None]

_MACHINE_SYSCALL_NUMBERS = {
    "x86_64": BPF_SYSCALL_NUMBERS["x86_64"],
    "amd64": BPF_SYSCALL_NUMBERS["x86_64"],
    "aarch64": BPF_SYSCALL_NUMBERS["aarch64"],
    "arm64": BPF_SYSCALL_NUMBERS["aarch64"],
}


def bpf_syscall_number(machine: str | None = None) -> int:
    """Return the ``__NR_bpf`` syscall number for ``machine``.

    ``machine`` defaults to ``platform.machine()``; the x86_64 and aarch64
    numbers come from :data:`firebreak.bpfabi.BPF_SYSCALL_NUMBERS`.
    """
    name = platform.machine() if machine is None else machine
    key = name.lower() if isinstance(name, str) else str(name)
    if key not in _MACHINE_SYSCALL_NUMBERS:
        known = ", ".join(sorted(_MACHINE_SYSCALL_NUMBERS))
        raise BpfPlatformError(
            f"unsupported machine {name!r} for bpf(): known {known}"
        )
    return _MACHINE_SYSCALL_NUMBERS[key]


class BpfExecError(RuntimeError):
    """Base error for executing a ``bpf()`` load plan."""


class BpfPlatformError(BpfExecError):
    """The host cannot issue ``bpf()`` syscalls."""


class BpfSyscallError(BpfExecError):
    """A ``bpf()`` syscall returned a Linux ``errno``."""

    def __init__(
        self, command: int, errno_value: int, detail: str | None = None
    ) -> None:
        if isinstance(errno_value, bool) or not isinstance(errno_value, int):
            raise ValueError(
                f"errno must be an integer, got {errno_value!r}"
            )
        name = BPF_COMMAND_NAMES.get(command, f"bpf command {command}")
        errno_name = errno_module.errorcode.get(
            errno_value, f"ERRNO_{errno_value}"
        )
        text = os.strerror(errno_value) if errno_value > 0 else "error"
        message = (
            f"{name} failed: {text} (errno {errno_value}, {errno_name})"
        )
        if detail:
            message = f"{message}: {detail}"
        super().__init__(message)
        self.command = command
        self.command_name = name
        self.errno = errno_value
        self.errno_name = errno_name
        self.detail = detail


class LinuxBpfSyscall:
    """``syscall(__NR_bpf, command, attr, size)`` through libc on Linux.

    The callable form matches :data:`SyscallFn`: it takes a ``bpf_cmd`` and
    the encoded ``union bpf_attr`` payload and returns the non-negative
    result (a file descriptor for ``BPF_MAP_CREATE``, ``BPF_PROG_LOAD``, and
    ``BPF_LINK_CREATE``, ``0`` for the map element commands). A negative
    libc return with ``errno`` raises :class:`BpfSyscallError`.

    ``platform_name``, ``machine``, and ``libc`` exist so the wrapper can be
    constructed in tests; the defaults target the running host.
    """

    def __init__(
        self,
        *,
        platform_name: str | None = None,
        machine: str | None = None,
        libc: Any = None,
    ) -> None:
        host = sys.platform if platform_name is None else platform_name
        if not str(host).startswith("linux"):
            raise BpfPlatformError(
                f"bpf() syscalls require Linux, this host is {host!r}; "
                "use a simulated syscall callable or --dry-run"
            )
        self.platform_name = host
        self.syscall_number = bpf_syscall_number(machine)
        self._libc = (
            libc if libc is not None else ctypes.CDLL(None, use_errno=True)
        )
        self._fn = self._libc.syscall
        self._fn.restype = ctypes.c_long
        self._fn.argtypes = [
            ctypes.c_long,
            ctypes.c_int,
            ctypes.c_void_p,
            ctypes.c_uint,
        ]

    def __call__(self, command: int, payload: bytes) -> int:
        if command not in BPF_COMMAND_NAMES:
            raise ValueError(f"unknown bpf command {command!r}")
        if not isinstance(payload, (bytes, bytearray)):
            raise ValueError(
                "bpf command payload must be bytes, got "
                f"{type(payload).__name__}"
            )
        data = bytes(payload)
        if not data:
            raise ValueError("bpf command payload must not be empty")
        attr = ctypes.create_string_buffer(data, len(data))
        ctypes.set_errno(0)
        rc = self._fn(
            self.syscall_number,
            command,
            ctypes.cast(attr, ctypes.c_void_p),
            len(data),
        )
        if rc < 0:
            value = ctypes.get_errno()
            if value <= 0:
                value = -rc if rc < -1 else errno_module.EPERM
            raise BpfSyscallError(command, value)
        return int(rc)


def _command_name(command: int) -> str:
    return BPF_COMMAND_NAMES.get(command, f"bpf command {command}")


def _check_fd(command: int, result: Any) -> int:
    name = _command_name(command)
    if isinstance(result, bool) or not isinstance(result, int):
        raise BpfExecError(
            f"{name} returned {result!r}, expected a file descriptor"
        )
    if result < 0:
        raise BpfSyscallError(
            command, -result if result < -1 else errno_module.EPERM
        )
    return result


def _check_zero(command: int, result: Any) -> int:
    name = _command_name(command)
    if isinstance(result, bool) or not isinstance(result, int):
        raise BpfExecError(f"{name} returned {result!r}, expected 0")
    if result < 0:
        raise BpfSyscallError(
            command, -result if result < -1 else errno_module.EPERM
        )
    if result != 0:
        raise BpfExecError(f"{name} returned {result}, expected 0")
    return result


def _resolve_program(
    plan: BpfXdpLoadPlan, program: bytes | bytearray | None
) -> bytes:
    if program is None:
        program = getattr(plan, "program", None)
    if program is None:
        raise BpfExecError(
            "no instruction bytes to load: pass program=... or build the "
            "plan from the --program bytes"
        )
    if not isinstance(program, (bytes, bytearray)):
        raise ValueError(
            f"program must be bytes, got {type(program).__name__}"
        )
    data = bytes(program)
    if len(data) != plan.program_size:
        raise BpfExecError(
            f"program is {len(data)} bytes but the plan expects "
            f"{plan.program_size} bytes ({plan.insn_count} instructions)"
        )
    return data


class BpfLoadSession:
    """File descriptors, buffers, and map access from one executed load.

    ``map_fd``/``prog_fd``/``link_fd`` are the fds returned by
    ``BPF_MAP_CREATE``, ``BPF_PROG_LOAD``, and ``BPF_LINK_CREATE``. The
    instruction and license buffers stay alive for the lifetime of the
    session because the kernel may read the program instructions and license
    string after ``BPF_PROG_LOAD`` returns.

    ``update_slot``/``lookup_slot``/``delete_slot`` publish and read verdict
    entries through the map: the key is the little-endian u32 slot index,
    bounds-checked against ``plan.map_slots``, and the value is exactly
    ``plan.value_size`` bytes copied through real userspace buffers.
    """

    def __init__(
        self,
        plan: BpfXdpLoadPlan,
        program: bytes,
        *,
        map_fd: int,
        prog_fd: int,
        link_fd: int,
        syscall: SyscallFn,
        close_fd: CloseFn,
        insns_buffer: Any,
        license_buffer: Any,
        calls: list[BpfSyscallCall],
    ) -> None:
        self.plan = plan
        self.program = program
        self.map_fd = map_fd
        self.prog_fd = prog_fd
        self.link_fd = link_fd
        self.insns_addr = ctypes.addressof(insns_buffer)
        self.license_addr = ctypes.addressof(license_buffer)
        self.insns_size = len(program)
        self.license_size = len(plan.license.encode("ascii")) + 1
        self.calls = list(calls)
        self.closed = False
        self.closed_fds: list[int] = []
        self._syscall = syscall
        self._close_fd = close_fd
        self._insns_buffer = insns_buffer
        self._license_buffer = license_buffer

    def __enter__(self) -> "BpfLoadSession":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> bool:
        self.close()
        return False

    @property
    def fds(self) -> dict[str, int]:
        """The open fds keyed as ``map``, ``prog``, and ``link``."""
        return {"map": self.map_fd, "prog": self.prog_fd, "link": self.link_fd}

    def _require_open(self) -> None:
        if self.closed:
            raise BpfExecError("bpf load session is closed")

    def close(self) -> list[int]:
        """Close link, prog, and map fds in reverse order.

        Every close is attempted even if an earlier one fails; fds that
        closed are recorded in :attr:`closed_fds`. Closing an already closed
        session is a no-op. Returns the fds closed by this call.
        """
        if self.closed:
            return []
        errors: list[str] = []
        closed_now: list[int] = []
        for label, fd in (
            ("link", self.link_fd),
            ("prog", self.prog_fd),
            ("map", self.map_fd),
        ):
            try:
                self._close_fd(fd)
            except OSError as exc:
                errors.append(f"{label} fd {fd}: {exc}")
            else:
                closed_now.append(fd)
                self.closed_fds.append(fd)
        self.closed = True
        if errors:
            raise BpfExecError(
                "failed to close bpf fd(s): " + "; ".join(errors)
            )
        return closed_now

    def _slot_key(self, slot: int) -> bytes:
        if isinstance(slot, bool) or not isinstance(slot, int):
            raise ValueError(f"slot must be an integer, got {slot!r}")
        if slot < 0 or slot >= self.plan.map_slots:
            raise ValueError(
                f"slot {slot} is outside the {self.plan.map_slots}-slot "
                "verdict map"
            )
        return struct.pack("<I", slot)

    def _elem_call(
        self, command: int, key_buffer: Any, value_addr: int, flags: int
    ) -> BpfSyscallCall:
        attr = BpfMapElemAttr(
            map_fd=self.map_fd,
            key=ctypes.addressof(key_buffer),
            value=value_addr,
            flags=flags,
        )
        return bpf_syscall_call(command, pack_map_elem(attr))

    def update_slot(
        self, slot: int, value: bytes, flags: int = BPF_ANY
    ) -> BpfSyscallCall:
        """Write one verdict value to ``slot`` (``BPF_MAP_UPDATE_ELEM``)."""
        self._require_open()
        if not isinstance(value, (bytes, bytearray)):
            raise ValueError(
                f"value must be bytes, got {type(value).__name__}"
            )
        data = bytes(value)
        if len(data) != self.plan.value_size:
            raise ValueError(
                f"value must be exactly {self.plan.value_size} bytes, "
                f"got {len(data)}"
            )
        key = self._slot_key(slot)
        key_buffer = ctypes.create_string_buffer(key, len(key))
        value_buffer = ctypes.create_string_buffer(data, len(data))
        call = self._elem_call(
            BPF_MAP_UPDATE_ELEM,
            key_buffer,
            ctypes.addressof(value_buffer),
            flags,
        )
        _check_zero(call.command, self._syscall(call.command, call.payload))
        self.calls.append(call)
        return call

    def lookup_slot(self, slot: int) -> bytes:
        """Read one verdict value from ``slot`` (``BPF_MAP_LOOKUP_ELEM``)."""
        self._require_open()
        key = self._slot_key(slot)
        key_buffer = ctypes.create_string_buffer(key, len(key))
        value_buffer = ctypes.create_string_buffer(self.plan.value_size)
        call = self._elem_call(
            BPF_MAP_LOOKUP_ELEM,
            key_buffer,
            ctypes.addressof(value_buffer),
            BPF_ANY,
        )
        _check_zero(call.command, self._syscall(call.command, call.payload))
        self.calls.append(call)
        return bytes(value_buffer.raw[: self.plan.value_size])

    def delete_slot(self, slot: int) -> BpfSyscallCall:
        """Remove ``slot`` from the verdict map (``BPF_MAP_DELETE_ELEM``)."""
        self._require_open()
        key = self._slot_key(slot)
        key_buffer = ctypes.create_string_buffer(key, len(key))
        call = self._elem_call(BPF_MAP_DELETE_ELEM, key_buffer, 0, BPF_ANY)
        _check_zero(call.command, self._syscall(call.command, call.payload))
        self.calls.append(call)
        return call

    def to_dict(self) -> dict[str, Any]:
        """Render the session as one JSON-friendly document."""
        map_attr = self.plan.map_create_attr()
        return {
            "ifindex": self.plan.ifindex,
            "map_fd": self.map_fd,
            "prog_fd": self.prog_fd,
            "link_fd": self.link_fd,
            "closed": self.closed,
            "map": {
                "name": self.plan.map_name,
                "slots": self.plan.map_slots,
                "slot_mask": self.plan.slot_mask,
                "key_size": map_attr.key_size,
                "value_size": self.plan.value_size,
            },
            "program": {
                "name": self.plan.prog_name,
                "insn_count": self.plan.insn_count,
                "program_size": self.plan.program_size,
                "license": self.plan.license,
            },
            "buffers": {
                "insns_addr": self.insns_addr,
                "insns_size": self.insns_size,
                "license_addr": self.license_addr,
                "license_size": self.license_size,
            },
            "calls": [call.to_dict() for call in self.calls],
        }


def execute_bpf_load(
    plan: BpfXdpLoadPlan,
    *,
    program: bytes | bytearray | None = None,
    program_for_map_fd: Callable[[int], bytes | bytearray] | None = None,
    syscall: SyscallFn | None = None,
    close_fd: CloseFn | None = None,
) -> BpfLoadSession:
    """Execute a :class:`BpfXdpLoadPlan` and return the open session.

    Allocates the instruction and NUL-terminated license buffers, patches
    their real addresses into the ``BPF_PROG_LOAD`` attribute, and issues
    ``BPF_MAP_CREATE`` -> ``BPF_PROG_LOAD`` -> ``BPF_LINK_CREATE`` with the
    fds the kernel returns. ``program`` defaults to the bytes the plan was
    built from; it must be exactly ``plan.program_size`` bytes.

    ``program_for_map_fd``, when given, is called with the ``map_fd``
    returned by ``BPF_MAP_CREATE`` and must return replacement instruction
    bytes of exactly ``plan.program_size`` length. The buffer the kernel
    reads during ``BPF_PROG_LOAD`` is rewritten in place with those bytes,
    which lets a caller patch the map fd into ``BPF_PSEUDO_MAP_FD`` map
    references before loading. A callback error or wrong-sized result rolls
    back the map fd like any other failed step.

    ``syscall`` defaults to :class:`LinuxBpfSyscall` (so calling this on a
    non-Linux host without a simulated syscall raises
    :class:`BpfPlatformError`); ``close_fd`` defaults to ``os.close`` and is
    used both for rollback and by the returned session. When a call fails,
    every fd opened earlier is closed in reverse order before the error is
    re-raised, so a failed load leaks neither the map nor the program.
    """
    if not isinstance(plan, BpfXdpLoadPlan):
        raise ValueError(
            f"expected BpfXdpLoadPlan, got {type(plan).__name__}"
        )
    data = _resolve_program(plan, program)
    if syscall is None:
        syscall = LinuxBpfSyscall()
    if not callable(syscall):
        raise ValueError("syscall must be callable")
    if program_for_map_fd is not None and not callable(program_for_map_fd):
        raise ValueError("program_for_map_fd must be callable")
    if close_fd is None:
        close_fd = os.close

    insns_buffer = ctypes.create_string_buffer(data, len(data))
    license_raw = plan.license.encode("ascii") + b"\x00"
    license_buffer = ctypes.create_string_buffer(license_raw, len(license_raw))
    insns_addr = ctypes.addressof(insns_buffer)
    license_addr = ctypes.addressof(license_buffer)

    calls: list[BpfSyscallCall] = []
    opened: list[int] = []

    def rollback() -> None:
        for fd in reversed(opened):
            try:
                close_fd(fd)
            except OSError:
                pass
        opened.clear()

    try:
        map_call = bpf_syscall_call(
            BPF_MAP_CREATE, pack_map_create(plan.map_create_attr())
        )
        map_fd = _check_fd(
            map_call.command, syscall(map_call.command, map_call.payload)
        )
        calls.append(map_call)
        opened.append(map_fd)

        if program_for_map_fd is not None:
            patched = program_for_map_fd(map_fd)
            if not isinstance(patched, (bytes, bytearray)):
                raise ValueError(
                    "program_for_map_fd must return bytes, got "
                    f"{type(patched).__name__}"
                )
            patched_data = bytes(patched)
            if len(patched_data) != plan.program_size:
                raise ValueError(
                    f"patched program is {len(patched_data)} bytes but the "
                    f"plan expects {plan.program_size} bytes"
                )
            ctypes.memmove(insns_addr, patched_data, len(patched_data))
            data = patched_data

        prog_attr = replace(
            plan.prog_load_attr(), insns=insns_addr, license=license_addr
        )
        prog_call = bpf_syscall_call(BPF_PROG_LOAD, pack_prog_load(prog_attr))
        prog_fd = _check_fd(
            prog_call.command, syscall(prog_call.command, prog_call.payload)
        )
        calls.append(prog_call)
        opened.append(prog_fd)

        link_attr = plan.link_create_attr(prog_fd)
        link_call = bpf_syscall_call(
            BPF_LINK_CREATE, pack_link_create(link_attr)
        )
        link_fd = _check_fd(
            link_call.command, syscall(link_call.command, link_call.payload)
        )
        calls.append(link_call)
        opened.append(link_fd)
    except BaseException:
        rollback()
        raise

    return BpfLoadSession(
        plan,
        data,
        map_fd=map_fd,
        prog_fd=prog_fd,
        link_fd=link_fd,
        syscall=syscall,
        close_fd=close_fd,
        insns_buffer=insns_buffer,
        license_buffer=license_buffer,
        calls=calls,
    )


def describe_bpf_load(
    plan: BpfXdpLoadPlan, *, program: bytes | bytearray | None = None
) -> dict[str, Any]:
    """Describe what :func:`execute_bpf_load` would issue, without syscalls."""
    if not isinstance(plan, BpfXdpLoadPlan):
        raise ValueError(
            f"expected BpfXdpLoadPlan, got {type(plan).__name__}"
        )
    data = _resolve_program(plan, program)
    map_attr = plan.map_create_attr()
    prog_attr = plan.prog_load_attr()
    link_attr = plan.link_create_attr()
    calls = [
        bpf_syscall_call(BPF_MAP_CREATE, pack_map_create(map_attr)),
        bpf_syscall_call(BPF_PROG_LOAD, pack_prog_load(prog_attr)),
        bpf_syscall_call(BPF_LINK_CREATE, pack_link_create(link_attr)),
    ]
    license_size = len(plan.license.encode("ascii")) + 1
    return {
        "ifindex": plan.ifindex,
        "map": {
            "name": plan.map_name,
            "type": map_attr.map_type,
            "type_name": map_attr.map_type_name,
            "slots": plan.map_slots,
            "slot_mask": plan.slot_mask,
            "key_size": map_attr.key_size,
            "value_size": map_attr.value_size,
            "attr_size": len(calls[0].payload),
        },
        "program": {
            "name": plan.prog_name,
            "type": prog_attr.prog_type,
            "type_name": prog_attr.prog_type_name,
            "insn_count": plan.insn_count,
            "program_size": plan.program_size,
            "license": plan.license,
            "license_size": license_size,
            "attr_size": len(calls[1].payload),
        },
        "link": {
            "target_ifindex": link_attr.target_ifindex,
            "attach_type": link_attr.attach_type,
            "attach_type_name": ATTACH_TYPE_NAMES.get(
                link_attr.attach_type, f"UNKNOWN({link_attr.attach_type})"
            ),
            "attr_size": len(calls[2].payload),
        },
        "buffers": {
            "insns_size": len(data),
            "license_size": license_size,
        },
        "fd_flow": [
            "BPF_MAP_CREATE -> map_fd",
            "BPF_PROG_LOAD(insns, license) -> prog_fd",
            "BPF_LINK_CREATE(prog_fd, ifindex) -> link_fd",
        ],
        "syscalls": [
            {
                "command": call.command,
                "name": call.name,
                "length": call.length,
                "result": ("map_fd", "prog_fd", "link_fd")[index],
            }
            for index, call in enumerate(calls)
        ],
    }
