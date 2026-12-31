"""Linux ``bpf()`` syscall ABI layer and XDP verdict load plan (Phase 4).

``firebreak.xdpabi`` encodes the AF_XDP ``if_xdp.h`` UAPI structures and
plans an AF_XDP socket setup. This module is the matching ABI layer for the
``bpf()`` syscall side of the XDP verdict path (``firebreak.xdpaction``):
userspace creates the verdict map, loads the XDP verdict program, attaches
it to an interface, and publishes or reads verdict entries through map
element syscalls.

- Encoders/decoders for the Linux ``union bpf_attr`` payloads of the
  commands the verdict path needs: ``BPF_MAP_CREATE``, ``BPF_MAP_LOOKUP_ELEM``,
  ``BPF_MAP_UPDATE_ELEM``, ``BPF_MAP_DELETE_ELEM``, ``BPF_PROG_LOAD``, and
  ``BPF_LINK_CREATE`` (little-endian, byte-exact Linux UAPI layouts).
- ``BpfXdpLoadPlan`` validates a verdict-map and program configuration and
  emits the ordered syscall plan ``BPF_MAP_CREATE`` -> ``BPF_PROG_LOAD`` ->
  ``BPF_LINK_CREATE`` with the encoded payload for each call, plus the
  verdict-map slot mask the program uses to index the map.
- UAPI constants: commands, map/prog/attach types, element, map and prog
  flag bit names, and the bpf syscall numbers for x86_64 and aarch64.

No syscalls are made here, so the codecs and plan can be tested on any host
(including the Windows RTX 3090 host, which has no ``bpf()``). A Linux adapter
issues the planned syscalls and fills the userspace pointer fields (``insns``,
``license``, element ``key``/``value``) with real addresses in its own
address space. See docs/bpf-abi.md.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Any

from .xdpabi import format_flags, parse_flags

BPF_OBJ_NAME_LEN = 16
BPF_INSN_SIZE = 8
BPF_MAXINSNS = 1_000_000
BPF_LICENSE_MAX_LEN = 127
DEFAULT_XDP_MAP_SLOTS = 256
DEFAULT_MAP_VALUE_SIZE = 16

# bpf() syscall numbers (arch/x86/entry/syscalls/syscall_64.tbl and
# include/uapi/asm-generic/unistd.h).
BPF_SYSCALL_X86_64 = 321
BPF_SYSCALL_AARCH64 = 280
BPF_SYSCALL_NUMBERS = {
    "x86_64": BPF_SYSCALL_X86_64,
    "aarch64": BPF_SYSCALL_AARCH64,
}

# enum bpf_cmd (include/uapi/linux/bpf.h).
BPF_MAP_CREATE = 0
BPF_MAP_LOOKUP_ELEM = 1
BPF_MAP_UPDATE_ELEM = 2
BPF_MAP_DELETE_ELEM = 3
BPF_MAP_GET_NEXT_KEY = 4
BPF_PROG_LOAD = 5
BPF_OBJ_PIN = 6
BPF_OBJ_GET = 7
BPF_PROG_ATTACH = 8
BPF_PROG_DETACH = 9
BPF_PROG_TEST_RUN = 10
BPF_OBJ_GET_INFO_BY_FD = 15
BPF_LINK_CREATE = 28
BPF_LINK_UPDATE = 29
BPF_LINK_DETACH = 34

BPF_COMMAND_NAMES = {
    BPF_MAP_CREATE: "BPF_MAP_CREATE",
    BPF_MAP_LOOKUP_ELEM: "BPF_MAP_LOOKUP_ELEM",
    BPF_MAP_UPDATE_ELEM: "BPF_MAP_UPDATE_ELEM",
    BPF_MAP_DELETE_ELEM: "BPF_MAP_DELETE_ELEM",
    BPF_MAP_GET_NEXT_KEY: "BPF_MAP_GET_NEXT_KEY",
    BPF_PROG_LOAD: "BPF_PROG_LOAD",
    BPF_OBJ_PIN: "BPF_OBJ_PIN",
    BPF_OBJ_GET: "BPF_OBJ_GET",
    BPF_PROG_ATTACH: "BPF_PROG_ATTACH",
    BPF_PROG_DETACH: "BPF_PROG_DETACH",
    BPF_PROG_TEST_RUN: "BPF_PROG_TEST_RUN",
    BPF_OBJ_GET_INFO_BY_FD: "BPF_OBJ_GET_INFO_BY_FD",
    BPF_LINK_CREATE: "BPF_LINK_CREATE",
    BPF_LINK_UPDATE: "BPF_LINK_UPDATE",
    BPF_LINK_DETACH: "BPF_LINK_DETACH",
}

# enum bpf_map_type / enum bpf_prog_type / enum bpf_attach_type.
BPF_MAP_TYPE_UNSPEC = 0
BPF_MAP_TYPE_HASH = 1
BPF_MAP_TYPE_ARRAY = 2
BPF_MAP_TYPE_PROG_ARRAY = 3

MAP_TYPE_NAMES = {
    BPF_MAP_TYPE_UNSPEC: "BPF_MAP_TYPE_UNSPEC",
    BPF_MAP_TYPE_HASH: "BPF_MAP_TYPE_HASH",
    BPF_MAP_TYPE_ARRAY: "BPF_MAP_TYPE_ARRAY",
    BPF_MAP_TYPE_PROG_ARRAY: "BPF_MAP_TYPE_PROG_ARRAY",
}

BPF_PROG_TYPE_UNSPEC = 0
BPF_PROG_TYPE_XDP = 6

PROG_TYPE_NAMES = {
    BPF_PROG_TYPE_UNSPEC: "BPF_PROG_TYPE_UNSPEC",
    BPF_PROG_TYPE_XDP: "BPF_PROG_TYPE_XDP",
}

# The generic XDP attach type (BPF_XDP in enum bpf_attach_type).
BPF_XDP = 37

ATTACH_TYPE_NAMES = {
    BPF_XDP: "BPF_XDP",
}

# Element update flags (enum bpf_map_update_elem flags).
BPF_ANY = 0
BPF_NOEXIST = 1
BPF_EXIST = 2
BPF_F_LOCK = 1 << 2

ELEM_FLAG_NAMES = {
    "any": BPF_ANY,
    "noexist": BPF_NOEXIST,
    "exist": BPF_EXIST,
    "lock": BPF_F_LOCK,
}

MAP_FLAG_NAMES = {
    "no-prealloc": 1 << 0,
    "numa-node": 1 << 2,
    "rdonly": 1 << 3,
    "wronly": 1 << 4,
    "mmapable": 1 << 10,
}

PROG_FLAG_NAMES = {
    "strict-alignment": 1 << 0,
    "any-alignment": 1 << 1,
    "test-state-freq": 1 << 3,
    "sleepable": 1 << 4,
}

# union bpf_attr layouts (little-endian):
#   BPF_MAP_CREATE: through map_extra (offset 64), 72 bytes
#   map element commands: map_fd, key, value/next_key, flags, 32 bytes
#   BPF_PROG_LOAD: through expected_attach_type (offset 68), 72 bytes
#   BPF_LINK_CREATE: prog_fd, target_fd/target_ifindex, attach_type,
#                    flags, 16 bytes
_MAP_CREATE = struct.Struct("<IIIIIII16sIIIIIQ")
_MAP_ELEM = struct.Struct("<I4xQQQ")
_PROG_LOAD = struct.Struct("<IIQQIIQII16sII")
_LINK_CREATE = struct.Struct("<IIII")

BPF_MAP_CREATE_ATTR_SIZE = _MAP_CREATE.size
BPF_MAP_ELEM_ATTR_SIZE = _MAP_ELEM.size
BPF_PROG_LOAD_ATTR_SIZE = _PROG_LOAD.size
BPF_LINK_CREATE_ATTR_SIZE = _LINK_CREATE.size


def _check_uint(name: str, value: int, bits: int) -> None:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an integer, got {value!r}")
    if value < 0 or value >= (1 << bits):
        raise ValueError(f"{name} must fit in {bits} bits, got {value}")


def _check_power_of_two(name: str, value: int) -> None:
    _check_uint(name, value, 32)
    if value < 1 or value & (value - 1):
        raise ValueError(f"{name} must be a power of two, got {value}")


def _check_obj_name(name: str, value: str) -> None:
    if not isinstance(value, str):
        raise ValueError(f"{name} must be a string, got {value!r}")
    try:
        raw = value.encode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError(f"{name} must be ASCII, got {value!r}") from exc
    if not raw:
        raise ValueError(f"{name} must not be empty")
    if len(raw) >= BPF_OBJ_NAME_LEN:
        raise ValueError(
            f"{name} must be at most {BPF_OBJ_NAME_LEN - 1} characters, "
            f"got {len(raw)}"
        )
    allowed = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_."
    if any(byte not in allowed for byte in raw):
        raise ValueError(
            f"{name} must contain only letters, digits, '_' or '.', "
            f"got {value!r}"
        )


def _encode_obj_name(name: str, value: str) -> bytes:
    _check_obj_name(name, value)
    return value.encode("ascii").ljust(BPF_OBJ_NAME_LEN, b"\x00")


def _decode_obj_name(field: str, raw: bytes) -> str:
    text = raw.split(b"\x00", 1)[0]
    try:
        return text.decode("ascii")
    except UnicodeDecodeError as exc:
        raise ValueError(f"{field} is not ASCII: {raw!r}") from exc


def _check_license(value: str) -> bytes:
    if not isinstance(value, str):
        raise ValueError(f"license must be a string, got {value!r}")
    try:
        raw = value.encode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError(f"license must be ASCII, got {value!r}") from exc
    if not raw:
        raise ValueError("license must not be empty")
    if len(raw) > BPF_LICENSE_MAX_LEN:
        raise ValueError(
            f"license must be at most {BPF_LICENSE_MAX_LEN} bytes, "
            f"got {len(raw)}"
        )
    if b"\x00" in raw:
        raise ValueError("license must not contain NUL bytes")
    return raw


def _check_tail(data: bytes, size: int, label: str) -> None:
    if len(data) < size:
        raise ValueError(
            f"{label} needs at least {size} bytes, got {len(data)}"
        )
    if any(data[size:]):
        raise ValueError(
            f"{label}: {len(data) - size} trailing byte(s) beyond the "
            f"{size}-byte layout must be zero"
        )


@dataclass(frozen=True)
class BpfMapCreateAttr:
    """``union bpf_attr`` payload for ``BPF_MAP_CREATE`` (72 bytes).

    Field order and offsets mirror ``struct { ... }`` of the
    ``BPF_MAP_CREATE`` command in ``include/uapi/linux/bpf.h``. ``map_name``
    is an optional ``BPF_OBJ_NAME_LEN``-limited object name (empty for an
    anonymous map).
    """

    map_type: int
    key_size: int
    value_size: int
    max_entries: int
    map_flags: int = 0
    inner_map_fd: int = 0
    numa_node: int = 0
    map_name: str = ""
    map_ifindex: int = 0
    btf_fd: int = 0
    btf_key_type_id: int = 0
    btf_value_type_id: int = 0
    btf_vmlinux_value_type_id: int = 0
    map_extra: int = 0

    def __post_init__(self) -> None:
        _check_uint("map_create.map_type", self.map_type, 32)
        _check_uint("map_create.key_size", self.key_size, 32)
        _check_uint("map_create.value_size", self.value_size, 32)
        _check_uint("map_create.max_entries", self.max_entries, 32)
        _check_uint("map_create.map_flags", self.map_flags, 32)
        _check_uint("map_create.inner_map_fd", self.inner_map_fd, 32)
        _check_uint("map_create.numa_node", self.numa_node, 32)
        _check_uint("map_create.map_ifindex", self.map_ifindex, 32)
        _check_uint("map_create.btf_fd", self.btf_fd, 32)
        _check_uint("map_create.btf_key_type_id", self.btf_key_type_id, 32)
        _check_uint(
            "map_create.btf_value_type_id", self.btf_value_type_id, 32
        )
        _check_uint(
            "map_create.btf_vmlinux_value_type_id",
            self.btf_vmlinux_value_type_id,
            32,
        )
        _check_uint("map_create.map_extra", self.map_extra, 64)
        if self.key_size < 1:
            raise ValueError(
                f"map_create.key_size must be at least 1, got {self.key_size}"
            )
        if self.value_size < 1:
            raise ValueError(
                "map_create.value_size must be at least 1, "
                f"got {self.value_size}"
            )
        if self.max_entries < 1:
            raise ValueError(
                "map_create.max_entries must be at least 1, "
                f"got {self.max_entries}"
            )
        known = sum(MAP_FLAG_NAMES.values())
        unknown = self.map_flags & ~known
        if unknown:
            raise ValueError(
                f"map_create.map_flags has unknown bits 0x{unknown:x}"
            )
        if self.map_name:
            _check_obj_name("map_create.map_name", self.map_name)

    @property
    def map_type_name(self) -> str:
        return MAP_TYPE_NAMES.get(
            self.map_type, f"UNKNOWN({self.map_type})"
        )


def pack_map_create(attr: BpfMapCreateAttr) -> bytes:
    """Encode ``BPF_MAP_CREATE`` ``union bpf_attr`` (72 bytes)."""
    if not isinstance(attr, BpfMapCreateAttr):
        raise ValueError(
            f"expected BpfMapCreateAttr, got {type(attr).__name__}"
        )
    name = (
        _encode_obj_name("map_name", attr.map_name)
        if attr.map_name
        else b"\x00" * BPF_OBJ_NAME_LEN
    )
    return _MAP_CREATE.pack(
        attr.map_type,
        attr.key_size,
        attr.value_size,
        attr.max_entries,
        attr.map_flags,
        attr.inner_map_fd,
        attr.numa_node,
        name,
        attr.map_ifindex,
        attr.btf_fd,
        attr.btf_key_type_id,
        attr.btf_value_type_id,
        attr.btf_vmlinux_value_type_id,
        attr.map_extra,
    )


def unpack_map_create(data: bytes) -> BpfMapCreateAttr:
    """Decode ``BPF_MAP_CREATE`` ``union bpf_attr``."""
    _check_tail(data, BPF_MAP_CREATE_ATTR_SIZE, "bpf_attr (BPF_MAP_CREATE)")
    (
        map_type,
        key_size,
        value_size,
        max_entries,
        map_flags,
        inner_map_fd,
        numa_node,
        map_name,
        map_ifindex,
        btf_fd,
        btf_key_type_id,
        btf_value_type_id,
        btf_vmlinux_value_type_id,
        map_extra,
    ) = _MAP_CREATE.unpack_from(data, 0)
    return BpfMapCreateAttr(
        map_type=map_type,
        key_size=key_size,
        value_size=value_size,
        max_entries=max_entries,
        map_flags=map_flags,
        inner_map_fd=inner_map_fd,
        numa_node=numa_node,
        map_name=_decode_obj_name("map_name", map_name),
        map_ifindex=map_ifindex,
        btf_fd=btf_fd,
        btf_key_type_id=btf_key_type_id,
        btf_value_type_id=btf_value_type_id,
        btf_vmlinux_value_type_id=btf_vmlinux_value_type_id,
        map_extra=map_extra,
    )


@dataclass(frozen=True)
class BpfMapElemAttr:
    """``union bpf_attr`` payload for map element commands (32 bytes).

    ``key`` and ``value`` are userspace pointers to the key and value
    buffers; for ``BPF_MAP_LOOKUP_ELEM`` the kernel writes the value (or, for
    ``BPF_MAP_GET_NEXT_KEY``, the next key) through ``value``. ``flags`` is
    ``BPF_ANY`` for update/lookup/delete, or ``BPF_NOEXIST``/``BPF_EXIST``
    (optionally ``BPF_F_LOCK``) for update.
    """

    map_fd: int
    key: int
    value: int = 0
    flags: int = 0

    def __post_init__(self) -> None:
        _check_uint("map_elem.map_fd", self.map_fd, 32)
        _check_uint("map_elem.key", self.key, 64)
        _check_uint("map_elem.value", self.value, 64)
        _check_uint("map_elem.flags", self.flags, 32)
        if (self.flags & BPF_NOEXIST) and (self.flags & BPF_EXIST):
            raise ValueError(
                "map_elem.flags cannot combine BPF_NOEXIST and BPF_EXIST"
            )
        known = sum(ELEM_FLAG_NAMES.values())
        unknown = self.flags & ~known
        if unknown:
            raise ValueError(
                f"map_elem.flags has unknown bits 0x{unknown:x}"
            )


def pack_map_elem(attr: BpfMapElemAttr) -> bytes:
    """Encode a map element ``union bpf_attr`` (32 bytes)."""
    if not isinstance(attr, BpfMapElemAttr):
        raise ValueError(
            f"expected BpfMapElemAttr, got {type(attr).__name__}"
        )
    return _MAP_ELEM.pack(attr.map_fd, attr.key, attr.value, attr.flags)


def unpack_map_elem(data: bytes) -> BpfMapElemAttr:
    """Decode a map element ``union bpf_attr``."""
    _check_tail(data, BPF_MAP_ELEM_ATTR_SIZE, "bpf_attr (map element)")
    map_fd, key, value, flags = _MAP_ELEM.unpack_from(data, 0)
    return BpfMapElemAttr(map_fd=map_fd, key=key, value=value, flags=flags)


@dataclass(frozen=True)
class BpfProgLoadAttr:
    """``union bpf_attr`` payload for ``BPF_PROG_LOAD`` (72 bytes).

    ``insns`` and ``license`` are userspace pointers to the instruction array
    (``insn_cnt`` 8-byte instructions) and the NUL-terminated license string.
    ``expected_attach_type`` is ``BPF_XDP`` for a generic XDP program.
    """

    prog_type: int
    insn_cnt: int
    insns: int
    license: int
    log_level: int = 0
    log_size: int = 0
    log_buf: int = 0
    kern_version: int = 0
    prog_flags: int = 0
    prog_name: str = ""
    prog_ifindex: int = 0
    expected_attach_type: int = 0

    def __post_init__(self) -> None:
        _check_uint("prog_load.prog_type", self.prog_type, 32)
        _check_uint("prog_load.insn_cnt", self.insn_cnt, 32)
        _check_uint("prog_load.insns", self.insns, 64)
        _check_uint("prog_load.license", self.license, 64)
        _check_uint("prog_load.log_level", self.log_level, 32)
        _check_uint("prog_load.log_size", self.log_size, 32)
        _check_uint("prog_load.log_buf", self.log_buf, 64)
        _check_uint("prog_load.kern_version", self.kern_version, 32)
        _check_uint("prog_load.prog_flags", self.prog_flags, 32)
        _check_uint("prog_load.prog_ifindex", self.prog_ifindex, 32)
        _check_uint(
            "prog_load.expected_attach_type",
            self.expected_attach_type,
            32,
        )
        if self.insn_cnt < 1 or self.insn_cnt > BPF_MAXINSNS:
            raise ValueError(
                f"prog_load.insn_cnt must be 1..{BPF_MAXINSNS}, "
                f"got {self.insn_cnt}"
            )
        known = sum(PROG_FLAG_NAMES.values())
        unknown = self.prog_flags & ~known
        if unknown:
            raise ValueError(
                f"prog_load.prog_flags has unknown bits 0x{unknown:x}"
            )
        if self.prog_name:
            _check_obj_name("prog_load.prog_name", self.prog_name)

    @property
    def prog_type_name(self) -> str:
        return PROG_TYPE_NAMES.get(
            self.prog_type, f"UNKNOWN({self.prog_type})"
        )


def pack_prog_load(attr: BpfProgLoadAttr) -> bytes:
    """Encode ``BPF_PROG_LOAD`` ``union bpf_attr`` (72 bytes)."""
    if not isinstance(attr, BpfProgLoadAttr):
        raise ValueError(
            f"expected BpfProgLoadAttr, got {type(attr).__name__}"
        )
    name = (
        _encode_obj_name("prog_name", attr.prog_name)
        if attr.prog_name
        else b"\x00" * BPF_OBJ_NAME_LEN
    )
    return _PROG_LOAD.pack(
        attr.prog_type,
        attr.insn_cnt,
        attr.insns,
        attr.license,
        attr.log_level,
        attr.log_size,
        attr.log_buf,
        attr.kern_version,
        attr.prog_flags,
        name,
        attr.prog_ifindex,
        attr.expected_attach_type,
    )


def unpack_prog_load(data: bytes) -> BpfProgLoadAttr:
    """Decode ``BPF_PROG_LOAD`` ``union bpf_attr``."""
    _check_tail(data, BPF_PROG_LOAD_ATTR_SIZE, "bpf_attr (BPF_PROG_LOAD)")
    (
        prog_type,
        insn_cnt,
        insns,
        license,
        log_level,
        log_size,
        log_buf,
        kern_version,
        prog_flags,
        prog_name,
        prog_ifindex,
        expected_attach_type,
    ) = _PROG_LOAD.unpack_from(data, 0)
    return BpfProgLoadAttr(
        prog_type=prog_type,
        insn_cnt=insn_cnt,
        insns=insns,
        license=license,
        log_level=log_level,
        log_size=log_size,
        log_buf=log_buf,
        kern_version=kern_version,
        prog_flags=prog_flags,
        prog_name=_decode_obj_name("prog_name", prog_name),
        prog_ifindex=prog_ifindex,
        expected_attach_type=expected_attach_type,
    )


@dataclass(frozen=True)
class BpfLinkCreateAttr:
    """``union bpf_attr`` payload for ``BPF_LINK_CREATE`` (16 bytes).

    For an XDP link the kernel reads the ``target_fd``/``target_ifindex``
    union member as the interface index, so ``target_ifindex`` carries the
    interface the program attaches to. The union payload beyond ``flags``
    (``bpf_cookie`` and friends) is left zero in this model.
    """

    prog_fd: int
    target_ifindex: int
    attach_type: int
    flags: int = 0

    def __post_init__(self) -> None:
        _check_uint("link_create.prog_fd", self.prog_fd, 32)
        _check_uint("link_create.target_ifindex", self.target_ifindex, 32)
        _check_uint("link_create.attach_type", self.attach_type, 32)
        _check_uint("link_create.flags", self.flags, 32)


@dataclass(frozen=True)
class BpfSyscallCall:
    """One planned ``syscall(__NR_bpf, command, &attr, size)`` call."""

    command: int
    name: str
    payload: bytes

    @property
    def length(self) -> int:
        return len(self.payload)

    def to_dict(self) -> dict[str, Any]:
        return {
            "command": self.command,
            "name": self.name,
            "length": self.length,
            "payload_hex": self.payload.hex(),
        }


def pack_link_create(attr: BpfLinkCreateAttr) -> bytes:
    """Encode ``BPF_LINK_CREATE`` ``union bpf_attr`` (16 bytes)."""
    if not isinstance(attr, BpfLinkCreateAttr):
        raise ValueError(
            f"expected BpfLinkCreateAttr, got {type(attr).__name__}"
        )
    return _LINK_CREATE.pack(
        attr.prog_fd, attr.target_ifindex, attr.attach_type, attr.flags
    )


def unpack_link_create(data: bytes) -> BpfLinkCreateAttr:
    """Decode ``BPF_LINK_CREATE`` ``union bpf_attr``."""
    _check_tail(data, BPF_LINK_CREATE_ATTR_SIZE, "bpf_attr (BPF_LINK_CREATE)")
    prog_fd, target_ifindex, attach_type, flags = _LINK_CREATE.unpack_from(
        data, 0
    )
    return BpfLinkCreateAttr(
        prog_fd=prog_fd,
        target_ifindex=target_ifindex,
        attach_type=attach_type,
        flags=flags,
    )


def bpf_syscall_call(command: int, payload: bytes) -> BpfSyscallCall:
    """Wrap an encoded ``union bpf_attr`` payload as a planned bpf() call."""
    if command not in BPF_COMMAND_NAMES:
        raise ValueError(f"unknown bpf command {command!r}")
    if not isinstance(payload, (bytes, bytearray)):
        raise ValueError(
            f"bpf command payload must be bytes, got {type(payload).__name__}"
        )
    data = bytes(payload)
    if not data:
        raise ValueError("bpf command payload must not be empty")
    return BpfSyscallCall(
        command=command, name=BPF_COMMAND_NAMES[command], payload=data
    )


def map_update_call(
    map_fd: int, key: int, value: int, flags: int = BPF_ANY
) -> BpfSyscallCall:
    """Planned ``BPF_MAP_UPDATE_ELEM`` call for one key/value pointer pair."""
    attr = BpfMapElemAttr(map_fd=map_fd, key=key, value=value, flags=flags)
    return bpf_syscall_call(BPF_MAP_UPDATE_ELEM, pack_map_elem(attr))


def map_lookup_call(map_fd: int, key: int, value: int) -> BpfSyscallCall:
    """Planned ``BPF_MAP_LOOKUP_ELEM`` call for one key/value pointer pair."""
    attr = BpfMapElemAttr(map_fd=map_fd, key=key, value=value)
    return bpf_syscall_call(BPF_MAP_LOOKUP_ELEM, pack_map_elem(attr))


def map_delete_call(map_fd: int, key: int) -> BpfSyscallCall:
    """Planned ``BPF_MAP_DELETE_ELEM`` call for one key pointer."""
    attr = BpfMapElemAttr(map_fd=map_fd, key=key)
    return bpf_syscall_call(BPF_MAP_DELETE_ELEM, pack_map_elem(attr))


def parse_map_flags(value: str) -> int:
    """Parse comma-separated map flag names (or ``none``) into a bitmask."""
    return parse_flags(value, MAP_FLAG_NAMES, "map")


def parse_prog_flags(value: str) -> int:
    """Parse comma-separated program flag names into a bitmask."""
    return parse_flags(value, PROG_FLAG_NAMES, "program")


class BpfXdpLoadPlan:
    """Validated ``bpf()`` syscall plan for the XDP verdict map and program.

    The plan covers loading the verdict map, loading the XDP verdict program,
    and attaching it to ``ifindex`` with an XDP link, in that order:

    1. ``BPF_MAP_CREATE`` creates a ``BPF_MAP_TYPE_ARRAY`` verdict map with
       ``key_size=4`` (the u32 map slot index), ``value_size`` bytes per
       verdict entry, and ``map_slots`` entries (a power of two, so the
       program masks a frame index with ``slot_mask = map_slots - 1``);
    2. ``BPF_PROG_LOAD`` loads the ``BPF_PROG_TYPE_XDP`` program with
       ``expected_attach_type=BPF_XDP``, the instruction count, and the
       license string pointer;
    3. ``BPF_LINK_CREATE`` attaches the loaded program fd to the interface
       index with attach type ``BPF_XDP``.

    ``program`` may be raw eBPF instruction bytes (8 bytes per instruction);
    otherwise ``insn_count`` gives the instruction count (default 1). The
    raw bytes are kept as ``program`` (``None`` when only ``insn_count`` is
    given) so ``firebreak bpf-exec`` can load them.
    ``insns_addr``, ``license_addr``, and the ``prog_fd`` passed to
    ``syscalls``/``to_dict`` are userspace values the Linux adapter fills in
    at syscall time; the default of 0 is an unresolved template.
    """

    def __init__(
        self,
        *,
        map_slots: int = DEFAULT_XDP_MAP_SLOTS,
        value_size: int = DEFAULT_MAP_VALUE_SIZE,
        map_flags: int = 0,
        map_name: str = "firebreak_vmap",
        program: bytes | None = None,
        insn_count: int | None = None,
        license: str = "GPL",
        prog_name: str = "firebreak_xdp",
        prog_flags: int = 0,
        insns_addr: int = 0,
        license_addr: int = 0,
        ifindex: int = 1,
    ) -> None:
        _check_uint("ifindex", ifindex, 32)
        if ifindex < 1:
            raise ValueError(f"ifindex must be at least 1, got {ifindex}")
        _check_power_of_two("map_slots", map_slots)
        if map_slots > 1 << 31:
            raise ValueError(
                f"map_slots must be at most {1 << 31}, got {map_slots}"
            )
        _check_uint("value_size", value_size, 32)
        if value_size < 1:
            raise ValueError(
                f"value_size must be at least 1, got {value_size}"
            )
        _check_uint("map_flags", map_flags, 32)
        known_map = sum(MAP_FLAG_NAMES.values())
        unknown_map = map_flags & ~known_map
        if unknown_map:
            raise ValueError(
                f"map_flags has unknown bits 0x{unknown_map:x}"
            )
        _check_obj_name("map_name", map_name)
        if program is not None:
            if not isinstance(program, (bytes, bytearray)):
                raise ValueError(
                    "program must be bytes, got "
                    f"{type(program).__name__}"
                )
            if not program:
                raise ValueError(
                    "program must contain at least one instruction"
                )
            if len(program) % BPF_INSN_SIZE:
                raise ValueError(
                    f"program length {len(program)} is not a multiple of "
                    f"{BPF_INSN_SIZE} bytes per instruction"
                )
            derived = len(program) // BPF_INSN_SIZE
            if insn_count is not None and insn_count != derived:
                raise ValueError(
                    f"insn_count {insn_count} does not match the "
                    f"{derived} instructions in program"
                )
            insn_count = derived
            program_size = len(program)
        else:
            if insn_count is None:
                insn_count = 1
            program_size = insn_count * BPF_INSN_SIZE
        if isinstance(insn_count, bool) or not isinstance(insn_count, int):
            raise ValueError(
                f"insn_count must be an integer, got {insn_count!r}"
            )
        if insn_count < 1 or insn_count > BPF_MAXINSNS:
            raise ValueError(
                f"insn_count must be 1..{BPF_MAXINSNS}, got {insn_count}"
            )
        _check_license(license)
        _check_obj_name("prog_name", prog_name)
        _check_uint("prog_flags", prog_flags, 32)
        known_prog = sum(PROG_FLAG_NAMES.values())
        unknown_prog = prog_flags & ~known_prog
        if unknown_prog:
            raise ValueError(
                f"prog_flags has unknown bits 0x{unknown_prog:x}"
            )
        _check_uint("insns_addr", insns_addr, 64)
        _check_uint("license_addr", license_addr, 64)

        self.map_slots = map_slots
        self.value_size = value_size
        self.map_flags = map_flags
        self.map_name = map_name
        self.insn_count = insn_count
        self.program_size = program_size
        self.program = bytes(program) if program is not None else None
        self.license = license
        self.prog_name = prog_name
        self.prog_flags = prog_flags
        self.insns_addr = insns_addr
        self.license_addr = license_addr
        self.ifindex = ifindex

    @property
    def slot_mask(self) -> int:
        return self.map_slots - 1

    def map_create_attr(self) -> BpfMapCreateAttr:
        """The ``BPF_MAP_CREATE`` attributes for the verdict array map."""
        return BpfMapCreateAttr(
            map_type=BPF_MAP_TYPE_ARRAY,
            key_size=4,
            value_size=self.value_size,
            max_entries=self.map_slots,
            map_flags=self.map_flags,
            map_name=self.map_name,
        )

    def prog_load_attr(self) -> BpfProgLoadAttr:
        """The ``BPF_PROG_LOAD`` attributes for the XDP verdict program."""
        return BpfProgLoadAttr(
            prog_type=BPF_PROG_TYPE_XDP,
            insn_cnt=self.insn_count,
            insns=self.insns_addr,
            license=self.license_addr,
            prog_flags=self.prog_flags,
            prog_name=self.prog_name,
            expected_attach_type=BPF_XDP,
        )

    def link_create_attr(self, prog_fd: int = 0) -> BpfLinkCreateAttr:
        """The ``BPF_LINK_CREATE`` attributes for attaching to ``ifindex``."""
        _check_uint("prog_fd", prog_fd, 32)
        return BpfLinkCreateAttr(
            prog_fd=prog_fd,
            target_ifindex=self.ifindex,
            attach_type=BPF_XDP,
            flags=0,
        )

    def syscalls(self, prog_fd: int = 0) -> list[BpfSyscallCall]:
        """The ordered MAP_CREATE, PROG_LOAD, LINK_CREATE calls."""
        return [
            bpf_syscall_call(
                BPF_MAP_CREATE, pack_map_create(self.map_create_attr())
            ),
            bpf_syscall_call(
                BPF_PROG_LOAD, pack_prog_load(self.prog_load_attr())
            ),
            bpf_syscall_call(
                BPF_LINK_CREATE,
                pack_link_create(self.link_create_attr(prog_fd)),
            ),
        ]

    def to_dict(self, prog_fd: int = 0) -> dict[str, Any]:
        """Render the plan as one JSON-friendly document."""
        map_attr = self.map_create_attr()
        prog_attr = self.prog_load_attr()
        link_attr = self.link_create_attr(prog_fd)
        calls = self.syscalls(prog_fd)
        return {
            "ifindex": self.ifindex,
            "map": {
                "name": self.map_name,
                "type": map_attr.map_type,
                "type_name": map_attr.map_type_name,
                "slots": self.map_slots,
                "slot_mask": self.slot_mask,
                "key_size": map_attr.key_size,
                "value_size": map_attr.value_size,
                "max_entries": map_attr.max_entries,
                "flags": self.map_flags,
                "flag_names": format_flags(self.map_flags, MAP_FLAG_NAMES),
                "attr_size": BPF_MAP_CREATE_ATTR_SIZE,
            },
            "program": {
                "name": self.prog_name,
                "type": prog_attr.prog_type,
                "type_name": prog_attr.prog_type_name,
                "insn_count": self.insn_count,
                "program_size": self.program_size,
                "insns_addr": self.insns_addr,
                "license": self.license,
                "license_addr": self.license_addr,
                "expected_attach_type": BPF_XDP,
                "attach_type_name": ATTACH_TYPE_NAMES[BPF_XDP],
                "flags": self.prog_flags,
                "flag_names": format_flags(
                    self.prog_flags, PROG_FLAG_NAMES
                ),
                "attr_size": BPF_PROG_LOAD_ATTR_SIZE,
            },
            "link": {
                "prog_fd": prog_fd,
                "target_ifindex": self.ifindex,
                "attach_type": BPF_XDP,
                "attach_type_name": ATTACH_TYPE_NAMES[BPF_XDP],
                "flags": link_attr.flags,
                "attr_size": BPF_LINK_CREATE_ATTR_SIZE,
            },
            "syscalls": [call.to_dict() for call in calls],
        }
