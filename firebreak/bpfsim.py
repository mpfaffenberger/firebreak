"""Reusable simulated Linux ``bpf()`` kernel for offline runs (Phase 4).

``firebreak.bpfexec`` executes a :class:`~firebreak.bpfabi.BpfXdpLoadPlan`
over an injectable ``syscall(command, payload) -> int`` / ``close_fd(fd)``
boundary. On Linux :class:`~firebreak.bpfexec.LinuxBpfSyscall` issues the real
``bpf()`` syscall; on hosts without a Linux kernel (the Windows RTX 3090 test
host) the loader, verifier, and CLI need a simulated kernel to run against.
``SimulatedBpfKernel`` is that reusable boundary, the ``bpf()`` counterpart of
``firebreak.xdpsim.SimulatedXdpKernel``:

- it decodes every ``union bpf_attr`` payload with :mod:`firebreak.bpfabi`,
- returns fake fds for ``BPF_MAP_CREATE``, ``BPF_PROG_LOAD``, and
  ``BPF_LINK_CREATE`` (recording the attrs and, for programs, the instruction
  and license bytes read through the pointers carried in the payload),
- stores, reads, and deletes map elements through the real userspace
  key/value buffers so pointer patching is exercised in-process,
- records every call and closed fd, and can inject failures per command
  (``fail_on={command: errno}``) to test rollback.

This is a reference model for offline runs: it makes no syscalls and does not
model kernel verifier behavior (that is ``firebreak.xdpverify``). See
docs/xdp-program-path.md.
"""

from __future__ import annotations

import ctypes
import errno
from typing import Any, Mapping

from . import bpfabi
from .bpfexec import BpfSyscallError


def _command_name(command: int) -> str:
    return bpfabi.BPF_COMMAND_NAMES.get(command, f"bpf command {command}")


class SimulatedBpfKernel:
    """Simulated Linux ``bpf()`` kernel over the encoded payloads.

    Callable as ``syscall(command, payload) -> int`` for
    :func:`firebreak.bpfexec.execute_bpf_load` and
    :func:`firebreak.xdpload.load_xdp_program`; ``close_fd`` implements the
    matching fd-closing boundary. Every ``union bpf_attr`` payload is decoded
    with :mod:`firebreak.bpfabi`; map element reads/writes copy through the
    real userspace buffers referenced by the payload.
    """

    def __init__(
        self,
        *,
        fail_on: Mapping[int, int] | None = None,
        missing_error: bool = False,
        first_fd: int = 100,
    ) -> None:
        self.fail_on = {
            int(command): int(error_code)
            for command, error_code in (fail_on or {}).items()
        }
        if isinstance(first_fd, bool) or not isinstance(first_fd, int) or first_fd < 0:
            raise ValueError(
                f"first_fd must be a non-negative integer, got {first_fd!r}"
            )
        self.missing_error = bool(missing_error)
        self.first_fd = first_fd
        self.next_fd = first_fd
        self.calls: list[tuple[int, bytes]] = []
        self.failed: list[tuple[int, int]] = []
        self.maps: dict[int, dict[str, Any]] = {}
        self.programs: dict[int, dict[str, Any]] = {}
        self.links: dict[int, Any] = {}
        self.closed: list[int] = []

    def _fd(self) -> int:
        fd = self.next_fd
        self.next_fd += 1
        return fd

    def _known_fd(self, fd: int) -> bool:
        return fd in self.maps or fd in self.programs or fd in self.links

    def __call__(self, command: int, payload: bytes) -> int:
        data = bytes(payload)
        self.calls.append((command, data))
        if command in self.fail_on:
            error_code = self.fail_on[command]
            self.failed.append((command, error_code))
            raise BpfSyscallError(command, error_code)
        if command == bpfabi.BPF_MAP_CREATE:
            attr = bpfabi.unpack_map_create(data)
            fd = self._fd()
            self.maps[fd] = {"attr": attr, "values": {}}
            return fd
        if command == bpfabi.BPF_PROG_LOAD:
            attr = bpfabi.unpack_prog_load(data)
            insns = ctypes.string_at(attr.insns, attr.insn_cnt * 8)
            license_raw = ctypes.string_at(attr.license)
            fd = self._fd()
            self.programs[fd] = {
                "attr": attr,
                "insns": insns,
                "license": license_raw,
            }
            return fd
        if command == bpfabi.BPF_LINK_CREATE:
            attr = bpfabi.unpack_link_create(data)
            if attr.prog_fd not in self.programs:
                raise BpfSyscallError(command, errno.EBADF)
            fd = self._fd()
            self.links[fd] = attr
            return fd
        if command in (
            bpfabi.BPF_MAP_UPDATE_ELEM,
            bpfabi.BPF_MAP_LOOKUP_ELEM,
            bpfabi.BPF_MAP_DELETE_ELEM,
        ):
            attr = bpfabi.unpack_map_elem(data)
            entry = self.maps.get(attr.map_fd)
            if entry is None:
                raise BpfSyscallError(command, errno.EBADF)
            key = ctypes.string_at(attr.key, 4)
            values = entry["values"]
            size = entry["attr"].value_size
            if command == bpfabi.BPF_MAP_UPDATE_ELEM:
                values[key] = ctypes.string_at(attr.value, size)
                return 0
            if command == bpfabi.BPF_MAP_LOOKUP_ELEM:
                if key not in values and self.missing_error:
                    raise BpfSyscallError(command, errno.ENOENT)
                ctypes.memmove(
                    attr.value,
                    values.get(key, b"\x00" * size),
                    size,
                )
                return 0
            if key not in values and self.missing_error:
                raise BpfSyscallError(command, errno.ENOENT)
            values.pop(key, None)
            return 0
        raise BpfSyscallError(command, errno.EINVAL)

    def close_fd(self, fd: int) -> None:
        """Close one simulated fd, raising ``EBADF`` for an unknown one."""
        if fd in self.closed or not self._known_fd(fd):
            raise OSError(errno.EBADF, f"bad fd {fd}")
        self.closed.append(fd)

    def map_values(self, map_fd: int) -> dict[bytes, bytes]:
        """Return a copy of one map's stored slot values."""
        if map_fd not in self.maps:
            raise KeyError(f"unknown map fd {map_fd}")
        return dict(self.maps[map_fd]["values"])

    def stats(self) -> dict[str, int]:
        open_fds = [
            fd
            for fd in (*self.maps, *self.programs, *self.links)
            if fd not in self.closed
        ]
        return {
            "calls": len(self.calls),
            "failed_calls": len(self.failed),
            "maps": len(self.maps),
            "programs": len(self.programs),
            "links": len(self.links),
            "closed_fds": len(self.closed),
            "open_fds": len(open_fds),
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            **self.stats(),
            "call_names": [
                _command_name(command) for command, _ in self.calls
            ],
            "fds": {
                "map": sorted(self.maps),
                "program": sorted(self.programs),
                "link": sorted(self.links),
            },
            "closed": list(self.closed),
            "failed": [
                {
                    "command": command,
                    "command_name": _command_name(command),
                    "errno": error_code,
                    "errno_name": errno.errorcode.get(
                        error_code, str(error_code)
                    ),
                }
                for command, error_code in self.failed
            ],
        }
