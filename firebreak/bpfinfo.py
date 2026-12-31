"""BPF object identity queries and bpffs pinning for the verdict path (Phase 4).

``firebreak.bpfexec`` loads the XDP verdict map, program, and link and
returns their file descriptors; ``firebreak.xdpload`` wires the verdict
program to its map. A live control plane also needs the read side of that
load: confirm what the kernel actually holds and keep the objects alive
beyond the loader process.

- ``pack_obj_info_attr`` / ``unpack_obj_info_attr`` encode the 16-byte
  ``union bpf_attr`` payload of ``BPF_OBJ_GET_INFO_BY_FD`` (``bpf_fd``,
  ``info_len``, ``info`` pointer).
- ``pack_obj_pin_attr`` / ``unpack_obj_pin_attr`` encode the 16-byte payload
  of ``BPF_OBJ_PIN`` / ``BPF_OBJ_GET`` (``pathname`` pointer, ``bpf_fd``,
  ``file_flags``).
- ``BpfMapInfo`` mirrors ``struct bpf_map_info`` (88 bytes) and
  ``BpfProgInfo`` mirrors ``struct bpf_prog_info`` (232 bytes), both
  little-endian against the Linux 6.6 UAPI layout, with ``pack_*`` /
  ``unpack_*`` codecs and JSON ``to_dict()``.
- ``check_verdict_identity`` / ``require_verdict_identity`` compare
  kernel-reported info against a ``BpfXdpLoadPlan`` and fail closed on a
  mismatch.
- ``BpfObjectQuery`` issues map/program info queries and pin/get calls over
  an injectable ``bpf()`` syscall boundary; ``query_map_info``,
  ``query_prog_info``, ``pin_object``, and ``get_pinned_object`` wrap it.
- ``describe_bpf_info`` renders the dry-run document behind
  ``firebreak bpf-info``.

No syscalls are issued until a caller supplies a syscall boundary or uses
the query helpers on Linux, so the codecs, identity checks, and simulated
syscall paths run on any host, including the Windows RTX 3090 host (which
has no ``bpf()``). See docs/bpf-info.md.
"""

from __future__ import annotations

import ctypes
import errno as errno_module
import struct
from dataclasses import dataclass
from typing import Any

from .bpfabi import (
    BPF_COMMAND_NAMES,
    BPF_MAP_TYPE_ARRAY,
    BPF_OBJ_GET,
    BPF_OBJ_GET_INFO_BY_FD,
    BPF_OBJ_NAME_LEN,
    BPF_OBJ_PIN,
    BPF_PROG_TYPE_XDP,
    MAP_FLAG_NAMES,
    MAP_TYPE_NAMES,
    PROG_TYPE_NAMES,
    BpfSyscallCall,
    BpfXdpLoadPlan,
    bpf_syscall_call,
)
from .bpfexec import BpfExecError, BpfSyscallError, LinuxBpfSyscall, SyscallFn
from .xdpabi import format_flags

BPF_TAG_SIZE = 8
BPF_MAP_INFO_ATTR_SIZE = 16
BPF_OBJ_PIN_ATTR_SIZE = 16
BPF_MAP_INFO_SIZE = 88
BPF_PROG_INFO_SIZE = 232
BPF_PIN_PATH_MAX_BYTES = 4095

_U32_MAX = (1 << 32) - 1
_U64_MAX = (1 << 64) - 1
_NAME_ALLOWED = (
    b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_."
)

# union bpf_attr layouts (little-endian):
#   BPF_OBJ_GET_INFO_BY_FD: bpf_fd (u32), info_len (u32), info (u64), 16 bytes
#   BPF_OBJ_PIN/BPF_OBJ_GET: pathname (u64), bpf_fd (u32), file_flags (u32), 16 bytes
_OBJ_INFO = struct.Struct("<IIQ")
_OBJ_PIN = struct.Struct("<QII")

# struct bpf_map_info (include/uapi/linux/bpf.h, Linux 6.6, 88 bytes):
#   6 x u32 (type, id, key_size, value_size, max_entries, map_flags),
#   char name[16], u32 ifindex, u32 btf_vmlinux_value_type_id,
#   u64 netns_dev, u64 netns_ino, 4 x u32 (btf_id, btf_key_type_id,
#   btf_value_type_id, alignment pad), u64 map_extra.
_MAP_INFO = struct.Struct("<6I16sIIQQIIIIQ")

# struct bpf_prog_info (include/uapi/linux/bpf.h, Linux 6.6, 232 bytes):
#   u32 type, u32 id, u8 tag[8], u32 jited_prog_len, u32 xlated_prog_len,
#   u64 jited_prog_insns, u64 xlated_prog_insns, u64 load_time,
#   u32 created_by_uid, u32 nr_map_ids, u64 map_ids, char name[16],
#   u32 ifindex, u32 gpl_compatible:1 + 31 pad, u64 netns_dev, u64 netns_ino,
#   u32 nr_jited_ksyms, u32 nr_jited_func_lens, u64 jited_ksyms,
#   u64 jited_func_lens, u32 btf_id, u32 func_info_rec_size, u64 func_info,
#   u32 nr_func_info, u32 nr_line_info, u64 line_info, u64 jited_line_info,
#   u32 nr_jited_line_info, u32 line_info_rec_size,
#   u32 jited_line_info_rec_size, u32 nr_prog_tags, u64 prog_tags,
#   u64 run_time_ns, u64 run_cnt, u64 recursion_misses, u32 verified_insns,
#   u32 attach_btf_obj_id, u32 attach_btf_id, 4 pad bytes.
_PROG_INFO = struct.Struct(
    "<II8sIIQQQIIQ16sIIQQIIQQIIQIIQQIIIIQQQQIII4x"
)


def _check_uint(name: str, value: int, bits: int) -> None:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an integer, got {value!r}")
    if value < 0 or value >= (1 << bits):
        raise ValueError(
            f"{name} must fit in {bits} bits, got {value}"
        )


def _check_obj_name(name: str, value: str, *, allow_empty: bool) -> None:
    if not isinstance(value, str):
        raise ValueError(f"{name} must be a string, got {value!r}")
    if not value:
        if allow_empty:
            return
        raise ValueError(f"{name} must not be empty")
    try:
        raw = value.encode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError(
            f"{name} must be ASCII, got {value!r}"
        ) from exc
    if len(raw) >= BPF_OBJ_NAME_LEN:
        raise ValueError(
            f"{name} must be at most {BPF_OBJ_NAME_LEN - 1} characters, "
            f"got {len(raw)}"
        )
    if any(byte not in _NAME_ALLOWED for byte in raw):
        raise ValueError(
            f"{name} must contain only letters, digits, '_' or '.', "
            f"got {value!r}"
        )


def _encode_obj_name(name: str, value: str) -> bytes:
    _check_obj_name(name, value, allow_empty=False)
    return value.encode("ascii").ljust(BPF_OBJ_NAME_LEN, b"\x00")


def _decode_obj_name(field: str, raw: bytes) -> str:
    text = raw.split(b"\x00", 1)[0]
    try:
        return text.decode("ascii")
    except UnicodeDecodeError as exc:
        raise ValueError(f"{field} is not ASCII: {raw!r}") from exc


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


def _format_flag_word(bits: int, names: dict[str, int]) -> str:
    known = sum(names.values())
    unknown = bits & ~known
    parts = format_flags(bits, names)
    text = ", ".join(parts) if parts else "none"
    if unknown:
        text += f" + unknown 0x{unknown:x}"
    return f"0x{bits:x} ({text})"


def _unknown_flags(bits: int, names: dict[str, int]) -> int:
    return bits & ~sum(names.values())


def _check_bytes(name: str, value: bytes | bytearray) -> bytes:
    if not isinstance(value, (bytes, bytearray)):
        raise ValueError(
            f"{name} must be bytes, got {type(value).__name__}"
        )
    return bytes(value)


@dataclass(frozen=True)
class BpfObjInfoAttr:
    """``union bpf_attr`` payload for ``BPF_OBJ_GET_INFO_BY_FD`` (16 bytes).

    ``bpf_fd`` is the map, program, or link descriptor to query, ``info_len``
    is the caller-provided size of the object-info buffer (at least the
    leading 4-byte ``type`` field), and ``info`` is the userspace pointer
    the kernel writes ``bpf_map_info`` / ``bpf_prog_info`` into.
    """

    bpf_fd: int
    info_len: int
    info: int = 0

    def __post_init__(self) -> None:
        _check_uint("obj_info.bpf_fd", self.bpf_fd, 32)
        _check_uint("obj_info.info_len", self.info_len, 32)
        _check_uint("obj_info.info", self.info, 64)
        if self.info_len < 4:
            raise ValueError(
                "obj_info.info_len must be at least 4 (the object type "
                f"field), got {self.info_len}"
            )


def pack_obj_info_attr(attr: BpfObjInfoAttr) -> bytes:
    """Encode the 16-byte ``BPF_OBJ_GET_INFO_BY_FD`` ``union bpf_attr``."""
    if not isinstance(attr, BpfObjInfoAttr):
        raise ValueError(
            f"expected BpfObjInfoAttr, got {type(attr).__name__}"
        )
    return _OBJ_INFO.pack(attr.bpf_fd, attr.info_len, attr.info)


def unpack_obj_info_attr(data: bytes) -> BpfObjInfoAttr:
    """Decode a ``BPF_OBJ_GET_INFO_BY_FD`` ``union bpf_attr``."""
    raw = _check_bytes("bpf_attr (BPF_OBJ_GET_INFO_BY_FD)", data)
    _check_tail(
        raw, BPF_MAP_INFO_ATTR_SIZE, "bpf_attr (BPF_OBJ_GET_INFO_BY_FD)"
    )
    bpf_fd, info_len, info = _OBJ_INFO.unpack_from(raw, 0)
    return BpfObjInfoAttr(bpf_fd=bpf_fd, info_len=info_len, info=info)


@dataclass(frozen=True)
class BpfObjPinAttr:
    """``union bpf_attr`` payload for ``BPF_OBJ_PIN`` / ``BPF_OBJ_GET``.

    ``pathname`` is a userspace pointer to the NUL-terminated bpffs path,
    ``bpf_fd`` is the map/program fd to pin (``0`` for ``BPF_OBJ_GET``,
    which returns a new fd for the pinned object), and ``file_flags`` is
    ``0`` in this pathname-based model (``BPF_F_PATH_FD`` is out of scope).
    """

    pathname: int
    bpf_fd: int
    file_flags: int = 0

    def __post_init__(self) -> None:
        _check_uint("obj_pin.pathname", self.pathname, 64)
        _check_uint("obj_pin.bpf_fd", self.bpf_fd, 32)
        _check_uint("obj_pin.file_flags", self.file_flags, 32)
        if self.file_flags != 0:
            raise ValueError(
                "obj_pin.file_flags must be 0 for pathname-based pinning, "
                f"got {self.file_flags}"
            )


def pack_obj_pin_attr(attr: BpfObjPinAttr) -> bytes:
    """Encode the 16-byte ``BPF_OBJ_PIN``/``BPF_OBJ_GET`` bpf_attr."""
    if not isinstance(attr, BpfObjPinAttr):
        raise ValueError(
            f"expected BpfObjPinAttr, got {type(attr).__name__}"
        )
    return _OBJ_PIN.pack(attr.pathname, attr.bpf_fd, attr.file_flags)


def unpack_obj_pin_attr(data: bytes) -> BpfObjPinAttr:
    """Decode a ``BPF_OBJ_PIN``/``BPF_OBJ_GET`` ``union bpf_attr``."""
    raw = _check_bytes("bpf_attr (BPF_OBJ_PIN/BPF_OBJ_GET)", data)
    _check_tail(
        raw, BPF_OBJ_PIN_ATTR_SIZE, "bpf_attr (BPF_OBJ_PIN/BPF_OBJ_GET)"
    )
    pathname, bpf_fd, file_flags = _OBJ_PIN.unpack_from(raw, 0)
    return BpfObjPinAttr(
        pathname=pathname, bpf_fd=bpf_fd, file_flags=file_flags
    )


@dataclass(frozen=True)
class BpfMapInfo:
    """Decoded ``struct bpf_map_info`` (88 bytes, Linux 6.6 UAPI).

    Field order and offsets mirror the kernel structure returned by
    ``BPF_OBJ_GET_INFO_BY_FD`` for a map fd.
    """

    type: int
    id: int
    key_size: int
    value_size: int
    max_entries: int
    map_flags: int = 0
    name: str = ""
    ifindex: int = 0
    btf_vmlinux_value_type_id: int = 0
    netns_dev: int = 0
    netns_ino: int = 0
    btf_id: int = 0
    btf_key_type_id: int = 0
    btf_value_type_id: int = 0
    map_extra: int = 0

    def __post_init__(self) -> None:
        _check_uint("map_info.type", self.type, 32)
        _check_uint("map_info.id", self.id, 32)
        _check_uint("map_info.key_size", self.key_size, 32)
        _check_uint("map_info.value_size", self.value_size, 32)
        _check_uint("map_info.max_entries", self.max_entries, 32)
        _check_uint("map_info.map_flags", self.map_flags, 32)
        _check_obj_name("map_info.name", self.name, allow_empty=True)
        _check_uint("map_info.ifindex", self.ifindex, 32)
        _check_uint(
            "map_info.btf_vmlinux_value_type_id",
            self.btf_vmlinux_value_type_id,
            32,
        )
        _check_uint("map_info.netns_dev", self.netns_dev, 64)
        _check_uint("map_info.netns_ino", self.netns_ino, 64)
        _check_uint("map_info.btf_id", self.btf_id, 32)
        _check_uint("map_info.btf_key_type_id", self.btf_key_type_id, 32)
        _check_uint(
            "map_info.btf_value_type_id", self.btf_value_type_id, 32
        )
        _check_uint("map_info.map_extra", self.map_extra, 64)

    @property
    def type_name(self) -> str:
        return MAP_TYPE_NAMES.get(self.type, f"UNKNOWN({self.type})")

    @property
    def flag_names(self) -> list[str]:
        return format_flags(self.map_flags, MAP_FLAG_NAMES)

    @property
    def unknown_flags(self) -> int:
        return _unknown_flags(self.map_flags, MAP_FLAG_NAMES)

    def to_dict(self) -> dict[str, Any]:
        """Render the map info as one JSON-friendly document."""
        return {
            "type": self.type,
            "type_name": self.type_name,
            "id": self.id,
            "key_size": self.key_size,
            "value_size": self.value_size,
            "max_entries": self.max_entries,
            "map_flags": self.map_flags,
            "flag_names": self.flag_names,
            "unknown_flags": self.unknown_flags,
            "name": self.name,
            "ifindex": self.ifindex,
            "btf_vmlinux_value_type_id": self.btf_vmlinux_value_type_id,
            "netns_dev": self.netns_dev,
            "netns_ino": self.netns_ino,
            "btf_id": self.btf_id,
            "btf_key_type_id": self.btf_key_type_id,
            "btf_value_type_id": self.btf_value_type_id,
            "map_extra": self.map_extra,
            "size": BPF_MAP_INFO_SIZE,
        }


def pack_map_info(info: BpfMapInfo) -> bytes:
    """Encode a ``BpfMapInfo`` into the 88-byte ``bpf_map_info`` layout."""
    if not isinstance(info, BpfMapInfo):
        raise ValueError(f"expected BpfMapInfo, got {type(info).__name__}")
    name = (
        _encode_obj_name("map_info.name", info.name)
        if info.name
        else b"\x00" * BPF_OBJ_NAME_LEN
    )
    return _MAP_INFO.pack(
        info.type,
        info.id,
        info.key_size,
        info.value_size,
        info.max_entries,
        info.map_flags,
        name,
        info.ifindex,
        info.btf_vmlinux_value_type_id,
        info.netns_dev,
        info.netns_ino,
        info.btf_id,
        info.btf_key_type_id,
        info.btf_value_type_id,
        0,
        info.map_extra,
    )


def unpack_map_info(data: bytes) -> BpfMapInfo:
    """Decode an 88-byte ``struct bpf_map_info`` buffer."""
    raw = _check_bytes("bpf_map_info", data)
    _check_tail(raw, BPF_MAP_INFO_SIZE, "bpf_map_info")
    (
        map_type,
        map_id,
        key_size,
        value_size,
        max_entries,
        map_flags,
        name,
        ifindex,
        btf_vmlinux_value_type_id,
        netns_dev,
        netns_ino,
        btf_id,
        btf_key_type_id,
        btf_value_type_id,
        padding,
        map_extra,
    ) = _MAP_INFO.unpack_from(raw, 0)
    if padding:
        raise ValueError(
            "bpf_map_info alignment pad must be zero, "
            f"got 0x{padding:x}"
        )
    return BpfMapInfo(
        type=map_type,
        id=map_id,
        key_size=key_size,
        value_size=value_size,
        max_entries=max_entries,
        map_flags=map_flags,
        name=_decode_obj_name("map_info.name", name),
        ifindex=ifindex,
        btf_vmlinux_value_type_id=btf_vmlinux_value_type_id,
        netns_dev=netns_dev,
        netns_ino=netns_ino,
        btf_id=btf_id,
        btf_key_type_id=btf_key_type_id,
        btf_value_type_id=btf_value_type_id,
        map_extra=map_extra,
    )


@dataclass(frozen=True)
class BpfProgInfo:
    """Decoded ``struct bpf_prog_info`` (232 bytes, Linux 6.6 UAPI).

    Field order and offsets mirror the kernel structure returned by
    ``BPF_OBJ_GET_INFO_BY_FD`` for a program fd. ``tag`` is the kernel's
    8-byte SHA-1 program tag, ``xlated_prog_len`` and ``jited_prog_len``
    are the translated and JITed instruction byte sizes, and
    ``verified_insns`` is the kernel verifier's instruction count.
    """

    type: int
    id: int
    tag: bytes = b"\x00" * BPF_TAG_SIZE
    jited_prog_len: int = 0
    xlated_prog_len: int = 0
    jited_prog_insns: int = 0
    xlated_prog_insns: int = 0
    load_time: int = 0
    created_by_uid: int = 0
    nr_map_ids: int = 0
    map_ids: int = 0
    name: str = ""
    ifindex: int = 0
    gpl_compatible: bool = False
    netns_dev: int = 0
    netns_ino: int = 0
    nr_jited_ksyms: int = 0
    nr_jited_func_lens: int = 0
    jited_ksyms: int = 0
    jited_func_lens: int = 0
    btf_id: int = 0
    func_info_rec_size: int = 0
    func_info: int = 0
    nr_func_info: int = 0
    nr_line_info: int = 0
    line_info: int = 0
    jited_line_info: int = 0
    nr_jited_line_info: int = 0
    line_info_rec_size: int = 0
    jited_line_info_rec_size: int = 0
    nr_prog_tags: int = 0
    prog_tags: int = 0
    run_time_ns: int = 0
    run_cnt: int = 0
    recursion_misses: int = 0
    verified_insns: int = 0
    attach_btf_obj_id: int = 0
    attach_btf_id: int = 0

    def __post_init__(self) -> None:
        _check_uint("prog_info.type", self.type, 32)
        _check_uint("prog_info.id", self.id, 32)
        if not isinstance(self.tag, (bytes, bytearray)):
            raise ValueError(
                "prog_info.tag must be bytes, got "
                f"{type(self.tag).__name__}"
            )
        if len(self.tag) != BPF_TAG_SIZE:
            raise ValueError(
                f"prog_info.tag must be {BPF_TAG_SIZE} bytes, "
                f"got {len(self.tag)}"
            )
        object.__setattr__(self, "tag", bytes(self.tag))
        for field in (
            "jited_prog_len",
            "xlated_prog_len",
            "created_by_uid",
            "nr_map_ids",
            "ifindex",
            "nr_jited_ksyms",
            "nr_jited_func_lens",
            "btf_id",
            "func_info_rec_size",
            "nr_func_info",
            "nr_line_info",
            "nr_jited_line_info",
            "line_info_rec_size",
            "jited_line_info_rec_size",
            "nr_prog_tags",
            "verified_insns",
            "attach_btf_obj_id",
            "attach_btf_id",
        ):
            _check_uint(f"prog_info.{field}", getattr(self, field), 32)
        for field in (
            "jited_prog_insns",
            "xlated_prog_insns",
            "load_time",
            "map_ids",
            "netns_dev",
            "netns_ino",
            "jited_ksyms",
            "jited_func_lens",
            "func_info",
            "line_info",
            "jited_line_info",
            "prog_tags",
            "run_time_ns",
            "run_cnt",
            "recursion_misses",
        ):
            _check_uint(f"prog_info.{field}", getattr(self, field), 64)
        if not isinstance(self.gpl_compatible, bool):
            raise ValueError(
                "prog_info.gpl_compatible must be a bool, got "
                f"{self.gpl_compatible!r}"
            )
        _check_obj_name("prog_info.name", self.name, allow_empty=True)

    @property
    def type_name(self) -> str:
        return PROG_TYPE_NAMES.get(self.type, f"UNKNOWN({self.type})")

    @property
    def tag_hex(self) -> str:
        return self.tag.hex()

    def to_dict(self) -> dict[str, Any]:
        """Render the program info as one JSON-friendly document."""
        return {
            "type": self.type,
            "type_name": self.type_name,
            "id": self.id,
            "tag": self.tag_hex,
            "jited_prog_len": self.jited_prog_len,
            "xlated_prog_len": self.xlated_prog_len,
            "jited_prog_insns": self.jited_prog_insns,
            "xlated_prog_insns": self.xlated_prog_insns,
            "load_time": self.load_time,
            "created_by_uid": self.created_by_uid,
            "nr_map_ids": self.nr_map_ids,
            "map_ids": self.map_ids,
            "name": self.name,
            "ifindex": self.ifindex,
            "gpl_compatible": self.gpl_compatible,
            "netns_dev": self.netns_dev,
            "netns_ino": self.netns_ino,
            "nr_jited_ksyms": self.nr_jited_ksyms,
            "nr_jited_func_lens": self.nr_jited_func_lens,
            "jited_ksyms": self.jited_ksyms,
            "jited_func_lens": self.jited_func_lens,
            "btf_id": self.btf_id,
            "func_info_rec_size": self.func_info_rec_size,
            "func_info": self.func_info,
            "nr_func_info": self.nr_func_info,
            "nr_line_info": self.nr_line_info,
            "line_info": self.line_info,
            "jited_line_info": self.jited_line_info,
            "nr_jited_line_info": self.nr_jited_line_info,
            "line_info_rec_size": self.line_info_rec_size,
            "jited_line_info_rec_size": self.jited_line_info_rec_size,
            "nr_prog_tags": self.nr_prog_tags,
            "prog_tags": self.prog_tags,
            "run_time_ns": self.run_time_ns,
            "run_cnt": self.run_cnt,
            "recursion_misses": self.recursion_misses,
            "verified_insns": self.verified_insns,
            "attach_btf_obj_id": self.attach_btf_obj_id,
            "attach_btf_id": self.attach_btf_id,
            "size": BPF_PROG_INFO_SIZE,
        }


def pack_prog_info(info: BpfProgInfo) -> bytes:
    """Encode a ``BpfProgInfo`` into the 232-byte layout."""
    if not isinstance(info, BpfProgInfo):
        raise ValueError(f"expected BpfProgInfo, got {type(info).__name__}")
    name = (
        _encode_obj_name("prog_info.name", info.name)
        if info.name
        else b"\x00" * BPF_OBJ_NAME_LEN
    )
    return _PROG_INFO.pack(
        info.type,
        info.id,
        info.tag,
        info.jited_prog_len,
        info.xlated_prog_len,
        info.jited_prog_insns,
        info.xlated_prog_insns,
        info.load_time,
        info.created_by_uid,
        info.nr_map_ids,
        info.map_ids,
        name,
        info.ifindex,
        1 if info.gpl_compatible else 0,
        info.netns_dev,
        info.netns_ino,
        info.nr_jited_ksyms,
        info.nr_jited_func_lens,
        info.jited_ksyms,
        info.jited_func_lens,
        info.btf_id,
        info.func_info_rec_size,
        info.func_info,
        info.nr_func_info,
        info.nr_line_info,
        info.line_info,
        info.jited_line_info,
        info.nr_jited_line_info,
        info.line_info_rec_size,
        info.jited_line_info_rec_size,
        info.nr_prog_tags,
        info.prog_tags,
        info.run_time_ns,
        info.run_cnt,
        info.recursion_misses,
        info.verified_insns,
        info.attach_btf_obj_id,
        info.attach_btf_id,
    )


def unpack_prog_info(data: bytes) -> BpfProgInfo:
    """Decode a 232-byte ``struct bpf_prog_info`` buffer."""
    raw = _check_bytes("bpf_prog_info", data)
    _check_tail(raw, BPF_PROG_INFO_SIZE, "bpf_prog_info")
    (
        prog_type,
        prog_id,
        tag,
        jited_prog_len,
        xlated_prog_len,
        jited_prog_insns,
        xlated_prog_insns,
        load_time,
        created_by_uid,
        nr_map_ids,
        map_ids,
        name,
        ifindex,
        gpl_word,
        netns_dev,
        netns_ino,
        nr_jited_ksyms,
        nr_jited_func_lens,
        jited_ksyms,
        jited_func_lens,
        btf_id,
        func_info_rec_size,
        func_info,
        nr_func_info,
        nr_line_info,
        line_info,
        jited_line_info,
        nr_jited_line_info,
        line_info_rec_size,
        jited_line_info_rec_size,
        nr_prog_tags,
        prog_tags,
        run_time_ns,
        run_cnt,
        recursion_misses,
        verified_insns,
        attach_btf_obj_id,
        attach_btf_id,
    ) = _PROG_INFO.unpack_from(raw, 0)
    if gpl_word & ~1:
        raise ValueError(
            "bpf_prog_info.gpl_compatible bitfield has unexpected bits "
            f"0x{gpl_word & ~1:x}"
        )
    return BpfProgInfo(
        type=prog_type,
        id=prog_id,
        tag=tag,
        jited_prog_len=jited_prog_len,
        xlated_prog_len=xlated_prog_len,
        jited_prog_insns=jited_prog_insns,
        xlated_prog_insns=xlated_prog_insns,
        load_time=load_time,
        created_by_uid=created_by_uid,
        nr_map_ids=nr_map_ids,
        map_ids=map_ids,
        name=_decode_obj_name("prog_info.name", name),
        ifindex=ifindex,
        gpl_compatible=bool(gpl_word & 1),
        netns_dev=netns_dev,
        netns_ino=netns_ino,
        nr_jited_ksyms=nr_jited_ksyms,
        nr_jited_func_lens=nr_jited_func_lens,
        jited_ksyms=jited_ksyms,
        jited_func_lens=jited_func_lens,
        btf_id=btf_id,
        func_info_rec_size=func_info_rec_size,
        func_info=func_info,
        nr_func_info=nr_func_info,
        nr_line_info=nr_line_info,
        line_info=line_info,
        jited_line_info=jited_line_info,
        nr_jited_line_info=nr_jited_line_info,
        line_info_rec_size=line_info_rec_size,
        jited_line_info_rec_size=jited_line_info_rec_size,
        nr_prog_tags=nr_prog_tags,
        prog_tags=prog_tags,
        run_time_ns=run_time_ns,
        run_cnt=run_cnt,
        recursion_misses=recursion_misses,
        verified_insns=verified_insns,
        attach_btf_obj_id=attach_btf_obj_id,
        attach_btf_id=attach_btf_id,
    )


@dataclass(frozen=True)
class VerdictIdentity:
    """Result of comparing kernel BPF object info with a load plan."""

    ok: bool
    mismatches: tuple[str, ...]
    checks: tuple[dict[str, Any], ...]
    map_info: BpfMapInfo | None = None
    prog_info: BpfProgInfo | None = None

    def to_dict(self) -> dict[str, Any]:
        """Render the identity verdict as one JSON-friendly document."""
        return {
            "ok": self.ok,
            "mismatches": list(self.mismatches),
            "checks": [dict(check) for check in self.checks],
            "map": (
                self.map_info.to_dict()
                if self.map_info is not None
                else None
            ),
            "program": (
                self.prog_info.to_dict()
                if self.prog_info is not None
                else None
            ),
        }


class BpfIdentityError(BpfExecError):
    """Kernel-reported BPF object info does not match the verdict plan."""

    def __init__(self, identity: VerdictIdentity) -> None:
        if not isinstance(identity, VerdictIdentity):
            raise ValueError(
                f"expected VerdictIdentity, got {type(identity).__name__}"
            )
        if identity.ok:
            raise ValueError(
                "BpfIdentityError requires a failed identity check"
            )
        message = (
            "kernel BPF object identity does not match the verdict plan: "
            + "; ".join(identity.mismatches)
        )
        super().__init__(message)
        self.mismatches = identity.mismatches
        self.identity = identity


def _map_type_label(value: int) -> str:
    name = MAP_TYPE_NAMES.get(value, f"UNKNOWN({value})")
    return f"{name} ({value})"


def _prog_type_label(value: int) -> str:
    name = PROG_TYPE_NAMES.get(value, f"UNKNOWN({value})")
    return f"{name} ({value})"


def _map_flags_label(value: int) -> str:
    return _format_flag_word(value, MAP_FLAG_NAMES)


def check_verdict_identity(
    plan: BpfXdpLoadPlan,
    *,
    map_info: BpfMapInfo | None = None,
    prog_info: BpfProgInfo | None = None,
) -> VerdictIdentity:
    """Compare kernel-reported map/program info against ``plan``.

    Checks that the verdict map is a ``BPF_MAP_TYPE_ARRAY`` with a 4-byte
    key, the planned slot count, value size, flags, and name, and that the
    verdict program is the planned ``BPF_PROG_TYPE_XDP`` program with the
    planned name and translated byte size. Every mismatch is collected so
    the caller fails closed with the full list.
    """
    if not isinstance(plan, BpfXdpLoadPlan):
        raise ValueError(
            f"expected BpfXdpLoadPlan, got {type(plan).__name__}"
        )
    if map_info is not None and not isinstance(map_info, BpfMapInfo):
        raise ValueError(
            f"expected BpfMapInfo, got {type(map_info).__name__}"
        )
    if prog_info is not None and not isinstance(prog_info, BpfProgInfo):
        raise ValueError(
            f"expected BpfProgInfo, got {type(prog_info).__name__}"
        )
    if map_info is None and prog_info is None:
        raise ValueError(
            "check_verdict_identity requires map_info, prog_info, or both"
        )
    checks: list[dict[str, Any]] = []
    mismatches: list[str] = []

    def record(
        obj: str, field: str, expected: Any, actual: Any, fmt: Any
    ) -> None:
        ok = expected == actual
        expected_text = fmt(expected)
        actual_text = fmt(actual)
        checks.append(
            {
                "object": obj,
                "field": field,
                "expected": expected_text,
                "actual": actual_text,
                "ok": ok,
            }
        )
        if not ok:
            mismatches.append(
                f"{obj}.{field}: expected {expected_text}, "
                f"got {actual_text}"
            )

    if map_info is not None:
        record(
            "map",
            "type",
            BPF_MAP_TYPE_ARRAY,
            map_info.type,
            _map_type_label,
        )
        record("map", "key_size", 4, map_info.key_size, str)
        record(
            "map", "value_size", plan.value_size, map_info.value_size, str
        )
        record(
            "map",
            "max_entries",
            plan.map_slots,
            map_info.max_entries,
            str,
        )
        record(
            "map",
            "map_flags",
            plan.map_flags,
            map_info.map_flags,
            _map_flags_label,
        )
        record("map", "name", plan.map_name, map_info.name, repr)
    if prog_info is not None:
        record(
            "program",
            "type",
            BPF_PROG_TYPE_XDP,
            prog_info.type,
            _prog_type_label,
        )
        record("program", "name", plan.prog_name, prog_info.name, repr)
        record(
            "program",
            "xlated_prog_len",
            plan.program_size,
            prog_info.xlated_prog_len,
            str,
        )
    return VerdictIdentity(
        ok=not mismatches,
        mismatches=tuple(mismatches),
        checks=tuple(checks),
        map_info=map_info,
        prog_info=prog_info,
    )


def require_verdict_identity(
    plan: BpfXdpLoadPlan,
    *,
    map_info: BpfMapInfo | None = None,
    prog_info: BpfProgInfo | None = None,
) -> VerdictIdentity:
    """Like :func:`check_verdict_identity`, raising on any mismatch."""
    identity = check_verdict_identity(
        plan, map_info=map_info, prog_info=prog_info
    )
    if not identity.ok:
        raise BpfIdentityError(identity)
    return identity


def validate_bpf_pin_path(path: str) -> str:
    """Validate a bpffs object path for ``BPF_OBJ_PIN``/``BPF_OBJ_GET``.

    Requires an absolute, NUL-free, control-character-free UTF-8 path of at
    most :data:`BPF_PIN_PATH_MAX_BYTES` bytes with no empty, ``.``, or
    ``..`` components and not the filesystem root. Whether the path lives
    on a bpffs mount is the kernel's check.
    """
    if not isinstance(path, str):
        raise ValueError(f"pin path must be a string, got {path!r}")
    if not path:
        raise ValueError("pin path must not be empty")
    if "\x00" in path:
        raise ValueError("pin path must not contain NUL bytes")
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in path):
        raise ValueError(
            f"pin path must not contain control characters, got {path!r}"
        )
    try:
        encoded = path.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError(
            f"pin path is not valid UTF-8: {path!r}"
        ) from exc
    if len(encoded) > BPF_PIN_PATH_MAX_BYTES:
        raise ValueError(
            f"pin path must be at most {BPF_PIN_PATH_MAX_BYTES} bytes, "
            f"got {len(encoded)}"
        )
    if not path.startswith("/"):
        raise ValueError(f"pin path must be absolute, got {path!r}")
    if path != "/" and path.endswith("/"):
        raise ValueError(
            f"pin path must not end with '/', got {path!r}"
        )
    if path == "/":
        raise ValueError(
            "pin path must name an object under a bpffs mount, got '/'"
        )
    parts = path.split("/")[1:]
    for part in parts:
        if part == "":
            raise ValueError(
                "pin path must not contain empty components, "
                f"got {path!r}"
            )
        if part in (".", ".."):
            raise ValueError(
                "pin path must not contain '.' or '..' components, "
                f"got {path!r}"
            )
    return path


def pin_path_bytes(path: str) -> bytes:
    """Validate ``path`` and return its NUL-terminated UTF-8 bytes."""
    validate_bpf_pin_path(path)
    return path.encode("utf-8") + b"\x00"


def _expect_zero(command: int, result: Any) -> int:
    name = BPF_COMMAND_NAMES.get(command, f"bpf command {command}")
    if isinstance(result, bool) or not isinstance(result, int):
        raise BpfExecError(f"{name} returned {result!r}, expected 0")
    if result < 0:
        raise BpfSyscallError(
            command, -result if result < -1 else errno_module.EPERM
        )
    if result != 0:
        raise BpfExecError(f"{name} returned {result}, expected 0")
    return result


def _expect_fd(command: int, result: Any) -> int:
    name = BPF_COMMAND_NAMES.get(command, f"bpf command {command}")
    if isinstance(result, bool) or not isinstance(result, int):
        raise BpfExecError(
            f"{name} returned {result!r}, expected a file descriptor"
        )
    if result < 0:
        raise BpfSyscallError(
            command, -result if result < -1 else errno_module.EPERM
        )
    return result


def _check_fd_arg(name: str, value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an integer, got {value!r}")
    if value < 0:
        raise ValueError(f"{name} must be non-negative, got {value}")
    if value > _U32_MAX:
        raise ValueError(f"{name} must fit in 32 bits, got {value}")
    return value


class BpfObjectQuery:
    """Issue ``bpf()`` object-info and pin/get calls over a syscall boundary.

    ``syscall`` matches :data:`firebreak.bpfexec.SyscallFn` and defaults to
    :class:`firebreak.bpfexec.LinuxBpfSyscall`, so constructing this on a
    non-Linux host without a simulated syscall raises
    :class:`firebreak.bpfexec.BpfPlatformError`. Every issued call is kept
    in :attr:`calls`, and the userspace buffers stay alive on the object.
    """

    def __init__(self, *, syscall: SyscallFn | None = None) -> None:
        if syscall is None:
            syscall = LinuxBpfSyscall()
        if not callable(syscall):
            raise ValueError("syscall must be callable")
        self._syscall = syscall
        self.calls: list[BpfSyscallCall] = []
        self._buffers: list[Any] = []

    def _info_call(self, fd_name: str, bpf_fd: int, size: int) -> bytes:
        _check_fd_arg(fd_name, bpf_fd)
        buffer = ctypes.create_string_buffer(size)
        self._buffers.append(buffer)
        attr = BpfObjInfoAttr(
            bpf_fd=bpf_fd, info_len=size, info=ctypes.addressof(buffer)
        )
        call = bpf_syscall_call(
            BPF_OBJ_GET_INFO_BY_FD, pack_obj_info_attr(attr)
        )
        _expect_zero(call.command, self._syscall(call.command, call.payload))
        self.calls.append(call)
        return bytes(buffer.raw[:size])

    def map_info(self, map_fd: int) -> BpfMapInfo:
        """Query ``BPF_OBJ_GET_INFO_BY_FD`` for a verdict map fd."""
        return unpack_map_info(
            self._info_call("map_fd", map_fd, BPF_MAP_INFO_SIZE)
        )

    def prog_info(self, prog_fd: int) -> BpfProgInfo:
        """Query ``BPF_OBJ_GET_INFO_BY_FD`` for a verdict program fd."""
        return unpack_prog_info(
            self._info_call("prog_fd", prog_fd, BPF_PROG_INFO_SIZE)
        )

    def _path_call(
        self, command: int, bpf_fd: int, path: str
    ) -> BpfSyscallCall:
        raw = pin_path_bytes(path)
        buffer = ctypes.create_string_buffer(raw, len(raw))
        self._buffers.append(buffer)
        attr = BpfObjPinAttr(
            pathname=ctypes.addressof(buffer), bpf_fd=bpf_fd, file_flags=0
        )
        return bpf_syscall_call(command, pack_obj_pin_attr(attr))

    def pin(self, bpf_fd: int, path: str) -> BpfSyscallCall:
        """Pin a map or program fd at ``path`` (``BPF_OBJ_PIN``)."""
        _check_fd_arg("bpf_fd", bpf_fd)
        call = self._path_call(BPF_OBJ_PIN, bpf_fd, path)
        _expect_zero(call.command, self._syscall(call.command, call.payload))
        self.calls.append(call)
        return call

    def get(self, path: str) -> int:
        """Open a pinned object at ``path`` (``BPF_OBJ_GET``) -> fd."""
        call = self._path_call(BPF_OBJ_GET, 0, path)
        fd = _expect_fd(
            call.command, self._syscall(call.command, call.payload)
        )
        self.calls.append(call)
        return fd


def query_map_info(
    map_fd: int, *, syscall: SyscallFn | None = None
) -> BpfMapInfo:
    """Query kernel ``bpf_map_info`` for ``map_fd``."""
    return BpfObjectQuery(syscall=syscall).map_info(map_fd)


def query_prog_info(
    prog_fd: int, *, syscall: SyscallFn | None = None
) -> BpfProgInfo:
    """Query kernel ``bpf_prog_info`` for ``prog_fd``."""
    return BpfObjectQuery(syscall=syscall).prog_info(prog_fd)


def pin_object(
    bpf_fd: int, path: str, *, syscall: SyscallFn | None = None
) -> BpfSyscallCall:
    """Pin ``bpf_fd`` (map or program) at ``path`` with ``BPF_OBJ_PIN``."""
    return BpfObjectQuery(syscall=syscall).pin(bpf_fd, path)


def get_pinned_object(
    path: str, *, syscall: SyscallFn | None = None
) -> int:
    """Open the object pinned at ``path`` with ``BPF_OBJ_GET``."""
    return BpfObjectQuery(syscall=syscall).get(path)


def _plan_document(plan: BpfXdpLoadPlan) -> dict[str, Any]:
    return {
        "ifindex": plan.ifindex,
        "map": {
            "name": plan.map_name,
            "type": BPF_MAP_TYPE_ARRAY,
            "type_name": MAP_TYPE_NAMES[BPF_MAP_TYPE_ARRAY],
            "slots": plan.map_slots,
            "slot_mask": plan.slot_mask,
            "key_size": 4,
            "value_size": plan.value_size,
            "max_entries": plan.map_slots,
            "flags": plan.map_flags,
            "flag_names": format_flags(plan.map_flags, MAP_FLAG_NAMES),
            "info_size": BPF_MAP_INFO_SIZE,
        },
        "program": {
            "name": plan.prog_name,
            "type": BPF_PROG_TYPE_XDP,
            "type_name": PROG_TYPE_NAMES[BPF_PROG_TYPE_XDP],
            "insn_count": plan.insn_count,
            "program_size": plan.program_size,
            "info_size": BPF_PROG_INFO_SIZE,
        },
    }


def _path_call_document(
    action: str,
    command: int,
    path: str,
    fd_source: str | None,
    result: str,
) -> dict[str, Any]:
    raw = pin_path_bytes(path)
    call = bpf_syscall_call(
        command,
        pack_obj_pin_attr(
            BpfObjPinAttr(pathname=0, bpf_fd=0, file_flags=0)
        ),
    )
    return {
        "action": action,
        "command": call.command,
        "name": call.name,
        "length": call.length,
        "payload_hex": call.payload.hex(),
        "path": path,
        "path_bytes": raw.hex(),
        "path_len": len(raw),
        "fd_source": fd_source,
        "result": result,
    }


def describe_bpf_info(
    plan: BpfXdpLoadPlan,
    *,
    map_info: BpfMapInfo | None = None,
    prog_info: BpfProgInfo | None = None,
    pin_map: str | None = None,
    pin_prog: str | None = None,
    get_path: str | None = None,
) -> dict[str, Any]:
    """Describe decoded object info, identity checks, and pin calls.

    The pin/get calls keep ``pathname`` and ``bpf_fd`` as zero placeholders
    because the real pointer and fd are filled in by the Linux adapter at
    syscall time; the validated NUL-terminated path bytes are included in
    each call entry.
    """
    if not isinstance(plan, BpfXdpLoadPlan):
        raise ValueError(
            f"expected BpfXdpLoadPlan, got {type(plan).__name__}"
        )
    if map_info is not None and not isinstance(map_info, BpfMapInfo):
        raise ValueError(
            f"expected BpfMapInfo, got {type(map_info).__name__}"
        )
    if prog_info is not None and not isinstance(prog_info, BpfProgInfo):
        raise ValueError(
            f"expected BpfProgInfo, got {type(prog_info).__name__}"
        )
    if (
        map_info is None
        and prog_info is None
        and pin_map is None
        and pin_prog is None
        and get_path is None
    ):
        raise ValueError(
            "describe_bpf_info requires at least one of map_info, "
            "prog_info, pin_map, pin_prog, or get_path"
        )
    identity = None
    if map_info is not None or prog_info is not None:
        identity = check_verdict_identity(
            plan, map_info=map_info, prog_info=prog_info
        )
    calls: list[dict[str, Any]] = []
    if pin_map is not None:
        calls.append(
            _path_call_document(
                "pin-map", BPF_OBJ_PIN, pin_map, "map_fd", "0"
            )
        )
    if pin_prog is not None:
        calls.append(
            _path_call_document(
                "pin-prog", BPF_OBJ_PIN, pin_prog, "prog_fd", "0"
            )
        )
    if get_path is not None:
        calls.append(
            _path_call_document("get", BPF_OBJ_GET, get_path, None, "fd")
        )
    return {
        "plan": _plan_document(plan),
        "map_info": (
            map_info.to_dict() if map_info is not None else None
        ),
        "program_info": (
            prog_info.to_dict() if prog_info is not None else None
        ),
        "identity": identity.to_dict() if identity is not None else None,
        "calls": calls,
    }


def _parse_hex_bytes(text: str, size: int, label: str) -> bytes:
    if not isinstance(text, str):
        raise ValueError(f"{label} must be a hex string, got {text!r}")
    cleaned = text.strip().replace(":", "").replace(" ", "")
    if cleaned[:2].lower() == "0x":
        cleaned = cleaned[2:]
    try:
        data = bytes.fromhex(cleaned)
    except ValueError as exc:
        raise ValueError(f"{label} is not valid hex") from exc
    if len(data) != size:
        raise ValueError(
            f"{label} must be {size} bytes ({size * 2} hex characters), "
            f"got {len(data)}"
        )
    return data


def parse_map_info_hex(text: str) -> BpfMapInfo:
    """Decode a hex-encoded 88-byte ``struct bpf_map_info`` buffer."""
    return unpack_map_info(
        _parse_hex_bytes(text, BPF_MAP_INFO_SIZE, "map info hex")
    )


def parse_prog_info_hex(text: str) -> BpfProgInfo:
    """Decode a hex-encoded 232-byte ``struct bpf_prog_info`` buffer."""
    return unpack_prog_info(
        _parse_hex_bytes(text, BPF_PROG_INFO_SIZE, "program info hex")
    )
