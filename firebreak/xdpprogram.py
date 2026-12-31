"""eBPF XDP verdict program model and in-process interpreter (Phase 4).

``firebreak.xdpaction`` models the kernel-side verdict shim in Python and
``firebreak.bpfabi`` encodes the ``bpf()`` syscalls that load a verdict map
and an XDP program. This module supplies the piece between them: the eBPF
instruction model for the verdict program itself.

- :class:`BpfInstruction` plus ``pack_instruction``/``unpack_instruction``
  and ``pack_program``/``unpack_program`` encode and decode the 8-byte
  little-endian eBPF instruction subset the verdict shim needs.
- :func:`assemble_bpf` is a small assembler with labels and
  :func:`disassemble_bpf` renders an instruction listing.
- :func:`pack_verdict_value` / :func:`unpack_verdict_value` encode an
  :class:`~firebreak.xdpaction.XdpVerdictEntry` as the 16-byte little-endian
  verdict map value (action, frame, generation, flags).
- :func:`build_verdict_program` emits the XDP program that mirrors
  ``XdpActionShim``: it reads the frame key from ``xdp_md.data_meta`` (the
  model field at offset 8), masks it with ``slot_mask = map_slots - 1``,
  looks up the verdict map entry with ``bpf_map_lookup_elem``, verifies the
  entry's frame and policy generation, and returns ``XDP_PASS`` only for a
  matching ``XDP_PASS`` entry; everything else (null context pointer,
  missing entry, mismatched frame, stale generation, or any other action
  code) fails closed to ``XDP_DROP``.
- :class:`BpfInterpreter` executes the emitted program in process against a
  map-lookup callback, so the program is differentially testable against
  ``XdpActionShim`` on any host (including the Windows RTX 3090 host, which
  has no Linux kernel). Out-of-bounds loads/stores, unknown helpers, unknown
  opcodes, division by zero, and reads of uninitialized registers raise
  instead of returning garbage.

This is a model: it makes no syscalls, creates no maps, and does not load
programs into a real kernel. See docs/xdp-program.md.
"""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass, replace
from typing import Any, Callable, Sequence

from .bpfabi import (
    BPF_INSN_SIZE,
    BPF_MAXINSNS,
    DEFAULT_MAP_VALUE_SIZE,
    DEFAULT_XDP_MAP_SLOTS,
)
from .xdpaction import XdpAction, XdpVerdictEntry, XdpVerdictMap

MASK32 = (1 << 32) - 1
MASK64 = (1 << 64) - 1

# eBPF instruction classes (code & 0x07).
BPF_LD = 0x00
BPF_LDX = 0x01
BPF_ST = 0x02
BPF_STX = 0x03
BPF_ALU = 0x04
BPF_JMP = 0x05
BPF_JMP32 = 0x06
BPF_ALU64 = 0x07

# Source operand (code & 0x08).
BPF_K = 0x00
BPF_X = 0x08

# Load/store size (code & 0x18) and mode (code & 0xE0).
BPF_W = 0x00
BPF_H = 0x08
BPF_B = 0x10
BPF_DW = 0x18

BPF_IMM = 0x00
BPF_MEM = 0x60

# ALU operations (code & 0xF0).
BPF_ADD = 0x00
BPF_SUB = 0x10
BPF_MUL = 0x20
BPF_DIV = 0x30
BPF_OR = 0x40
BPF_AND = 0x50
BPF_LSH = 0x60
BPF_RSH = 0x70
BPF_NEG = 0x80
BPF_MOD = 0x90
BPF_XOR = 0xA0
BPF_MOV = 0xB0
BPF_ARSH = 0xC0

# Jump operations (code & 0xF0).
BPF_JA = 0x00
BPF_JEQ = 0x10
BPF_JGT = 0x20
BPF_JGE = 0x30
BPF_JSET = 0x40
BPF_JNE = 0x50
BPF_JSGT = 0x60
BPF_JSGE = 0x70
BPF_CALL = 0x80
BPF_EXIT = 0x90
BPF_JLT = 0xA0
BPF_JLE = 0xB0
BPF_JSLT = 0xC0
BPF_JSLE = 0xD0

# Pseudo instruction source and helper ids used by the verdict program.
BPF_PSEUDO_MAP_FD = 1
BPF_FUNC_MAP_LOOKUP_ELEM = 1
HELPER_NAMES = {BPF_FUNC_MAP_LOOKUP_ELEM: "map_lookup"}
HELPER_IDS = {"map_lookup": BPF_FUNC_MAP_LOOKUP_ELEM}

OPCODE_LD_IMM64 = BPF_LD | BPF_DW | BPF_IMM
OPCODE_LDX_W = BPF_LDX | BPF_MEM | BPF_W
OPCODE_STX_W = BPF_STX | BPF_MEM | BPF_W
OPCODE_ST_W = BPF_ST | BPF_MEM | BPF_W
OPCODE_MOV64_IMM = BPF_ALU64 | BPF_MOV | BPF_K
OPCODE_MOV64_REG = BPF_ALU64 | BPF_MOV | BPF_X
OPCODE_AND64_IMM = BPF_ALU64 | BPF_AND | BPF_K
OPCODE_ADD64_IMM = BPF_ALU64 | BPF_ADD | BPF_K
OPCODE_JEQ_IMM = BPF_JMP | BPF_JEQ | BPF_K
OPCODE_JNE_IMM = BPF_JMP | BPF_JNE | BPF_K
OPCODE_JNE_REG = BPF_JMP | BPF_JNE | BPF_X
OPCODE_CALL = BPF_JMP | BPF_CALL
OPCODE_EXIT = BPF_JMP | BPF_EXIT

# Verdict map value layout: action u32, frame u32, generation u32, flags u32.
VERDICT_ACTION_OFFSET = 0
VERDICT_FRAME_OFFSET = 4
VERDICT_GENERATION_OFFSET = 8
VERDICT_FLAGS_OFFSET = 12
VERDICT_VALUE_SIZE = DEFAULT_MAP_VALUE_SIZE

# Modelled struct xdp_md layout (six little-endian u32 fields).
XDP_MD_DATA_OFFSET = 0
XDP_MD_DATA_END_OFFSET = 4
XDP_MD_DATA_META_OFFSET = 8
XDP_MD_INGRESS_IFINDEX_OFFSET = 12
XDP_MD_RX_QUEUE_INDEX_OFFSET = 16
XDP_MD_EGRESS_IFINDEX_OFFSET = 20
XDP_MD_SIZE = 24

_INSN_STRUCT = struct.Struct("<BBhi")
_VERDICT_STRUCT = struct.Struct("<IIII")
_XDP_MD_STRUCT = struct.Struct("<6I")


class BpfAssemblyError(ValueError):
    """The assembly source cannot be parsed or resolved."""


class BpfInterpreterError(RuntimeError):
    """Base error for executing an eBPF program in process."""


class BpfProgramError(BpfInterpreterError):
    """The program is malformed or hit an unsupported opcode/state."""


class BpfMemoryError(BpfInterpreterError):
    """A load or store touched memory outside a mapped region."""


class BpfHelperError(BpfInterpreterError):
    """A helper call is unknown, unsupported, or misconfigured."""


@dataclass(frozen=True)
class BpfInstruction:
    """One 8-byte eBPF instruction.

    Fields mirror the kernel encoding: ``code``, 4-bit ``dst``/``src``
    registers, signed 16-bit ``off``, and signed 32-bit ``imm``. The
    register fields allow 0..15 so arbitrary encoded instructions can be
    decoded; the assembler and interpreter use ``r0``..``r10``.
    """

    code: int
    dst: int = 0
    src: int = 0
    off: int = 0
    imm: int = 0

    def __post_init__(self) -> None:
        if (
            isinstance(self.code, bool)
            or not isinstance(self.code, int)
            or not 0 <= self.code <= 0xFF
        ):
            raise ValueError(f"code must be a byte, got {self.code!r}")
        for name in ("dst", "src"):
            value = getattr(self, name)
            if (
                isinstance(value, bool)
                or not isinstance(value, int)
                or not 0 <= value <= 15
            ):
                raise ValueError(
                    f"{name} must be a register 0..15, got {value!r}"
                )
        if (
            isinstance(self.off, bool)
            or not isinstance(self.off, int)
            or not -(1 << 15) <= self.off <= (1 << 15) - 1
        ):
            raise ValueError(
                f"off must fit in a signed 16-bit field, got {self.off!r}"
            )
        if (
            isinstance(self.imm, bool)
            or not isinstance(self.imm, int)
            or not -(1 << 31) <= self.imm <= (1 << 31) - 1
        ):
            raise ValueError(
                f"imm must fit in a signed 32-bit field, got {self.imm!r}"
            )

    def to_dict(self) -> dict[str, int]:
        return {
            "code": self.code,
            "dst": self.dst,
            "src": self.src,
            "off": self.off,
            "imm": self.imm,
        }


def pack_instruction(insn: BpfInstruction) -> bytes:
    """Encode one instruction as its 8 little-endian bytes."""
    if not isinstance(insn, BpfInstruction):
        raise ValueError(
            f"expected BpfInstruction, got {type(insn).__name__}"
        )
    regs = ((insn.src & 0x0F) << 4) | (insn.dst & 0x0F)
    return _INSN_STRUCT.pack(insn.code, regs, insn.off, insn.imm)


def unpack_instruction(data: bytes) -> BpfInstruction:
    """Decode exactly 8 little-endian bytes into one instruction."""
    if not isinstance(data, (bytes, bytearray)):
        raise ValueError(
            f"instruction bytes must be bytes, got {type(data).__name__}"
        )
    if len(data) != BPF_INSN_SIZE:
        raise ValueError(
            f"instruction must be {BPF_INSN_SIZE} bytes, got {len(data)}"
        )
    code, regs, off, imm = _INSN_STRUCT.unpack(data)
    return BpfInstruction(
        code=code, dst=regs & 0x0F, src=regs >> 4, off=off, imm=imm
    )


def pack_program(instructions: Sequence[BpfInstruction]) -> bytes:
    """Encode an instruction sequence into raw program bytes."""
    items = list(instructions)
    if not items:
        raise ValueError("program must contain at least one instruction")
    if len(items) > BPF_MAXINSNS:
        raise ValueError(
            f"program has {len(items)} instructions, max {BPF_MAXINSNS}"
        )
    return b"".join(pack_instruction(insn) for insn in items)


def unpack_program(data: bytes) -> list[BpfInstruction]:
    """Decode raw eBPF instruction bytes into instruction objects."""
    if not isinstance(data, (bytes, bytearray)):
        raise ValueError(
            f"program bytes must be bytes, got {type(data).__name__}"
        )
    raw = bytes(data)
    if not raw:
        raise ValueError("program must contain at least one instruction")
    if len(raw) % BPF_INSN_SIZE:
        raise ValueError(
            f"program length {len(raw)} is not a multiple of "
            f"{BPF_INSN_SIZE} bytes per instruction"
        )
    count = len(raw) // BPF_INSN_SIZE
    if count > BPF_MAXINSNS:
        raise ValueError(
            f"program has {count} instructions, max {BPF_MAXINSNS}"
        )
    return [
        unpack_instruction(raw[offset:offset + BPF_INSN_SIZE])
        for offset in range(0, len(raw), BPF_INSN_SIZE)
    ]


def pack_verdict_value(entry: XdpVerdictEntry) -> bytes:
    """Encode a verdict map entry as its 16-byte map value."""
    if not isinstance(entry, XdpVerdictEntry):
        raise ValueError(
            f"expected XdpVerdictEntry, got {type(entry).__name__}"
        )
    for name in ("action", "frame", "generation", "flags"):
        value = getattr(entry, name)
        if (
            isinstance(value, bool)
            or not isinstance(value, int)
            or not 0 <= value <= MASK32
        ):
            raise ValueError(
                f"verdict {name} must fit in an unsigned 32-bit field, "
                f"got {value!r}"
            )
    return _VERDICT_STRUCT.pack(
        entry.action, entry.frame, entry.generation, entry.flags
    )


def unpack_verdict_value(data: bytes) -> XdpVerdictEntry:
    """Decode the first 16 bytes of a verdict map value."""
    if not isinstance(data, (bytes, bytearray)):
        raise ValueError(
            f"verdict value must be bytes, got {type(data).__name__}"
        )
    raw = bytes(data)
    if len(raw) < VERDICT_VALUE_SIZE:
        raise ValueError(
            f"verdict value needs at least {VERDICT_VALUE_SIZE} bytes, "
            f"got {len(raw)}"
        )
    action, frame, generation, flags = _VERDICT_STRUCT.unpack_from(raw, 0)
    return XdpVerdictEntry(
        action=action, frame=frame, generation=generation, flags=flags
    )


@dataclass(frozen=True)
class XdpMd:
    """Model ``struct xdp_md`` passed to the XDP program as ``r1``.

    In this model the ``data_meta`` field (offset 8) carries the frame key
    the verdict program reads. The other fields keep the kernel struct
    shape and are not used by the verdict program.
    """

    data: int = 0
    data_end: int = 0
    data_meta: int = 0
    ingress_ifindex: int = 0
    rx_queue_index: int = 0
    egress_ifindex: int = 0

    def __post_init__(self) -> None:
        for name in (
            "data",
            "data_end",
            "data_meta",
            "ingress_ifindex",
            "rx_queue_index",
            "egress_ifindex",
        ):
            value = getattr(self, name)
            if (
                isinstance(value, bool)
                or not isinstance(value, int)
                or not 0 <= value <= MASK32
            ):
                raise ValueError(
                    f"xdp_md {name} must fit in an unsigned 32-bit field, "
                    f"got {value!r}"
                )


def pack_xdp_md(md: XdpMd) -> bytes:
    """Encode ``struct xdp_md`` as 24 little-endian bytes."""
    if not isinstance(md, XdpMd):
        raise ValueError(f"expected XdpMd, got {type(md).__name__}")
    return _XDP_MD_STRUCT.pack(
        md.data,
        md.data_end,
        md.data_meta,
        md.ingress_ifindex,
        md.rx_queue_index,
        md.egress_ifindex,
    )


def unpack_xdp_md(data: bytes) -> XdpMd:
    """Decode at least the first 24 bytes of ``struct xdp_md``."""
    if not isinstance(data, (bytes, bytearray)):
        raise ValueError(
            f"xdp_md bytes must be bytes, got {type(data).__name__}"
        )
    raw = bytes(data)
    if len(raw) < XDP_MD_SIZE:
        raise ValueError(
            f"xdp_md needs at least {XDP_MD_SIZE} bytes, got {len(raw)}"
        )
    values = _XDP_MD_STRUCT.unpack_from(raw, 0)
    return XdpMd(*values)


# ---------------------------------------------------------------------------
# Assembler and disassembler
# ---------------------------------------------------------------------------

_LABEL_LINE_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*):\s*(.*)$")
_LABEL_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_REGISTER_RE = re.compile(r"^r(10|[0-9])$")
_MEMORY_RE = re.compile(
    r"^\[\s*r(10|[0-9])\s*"
    r"(?:([+-])\s*(0[xX][0-9a-fA-F]+|[0-9]+))?\s*\]$"
)

_ALU_MNEMONICS: dict[str, tuple[int, int]] = {}
for _alu_name, _alu_op in (
    ("add", BPF_ADD),
    ("sub", BPF_SUB),
    ("mul", BPF_MUL),
    ("div", BPF_DIV),
    ("or", BPF_OR),
    ("and", BPF_AND),
    ("lsh", BPF_LSH),
    ("rsh", BPF_RSH),
    ("mod", BPF_MOD),
    ("xor", BPF_XOR),
    ("mov", BPF_MOV),
    ("arsh", BPF_ARSH),
):
    _ALU_MNEMONICS[f"{_alu_name}64"] = (BPF_ALU64, _alu_op)
    _ALU_MNEMONICS[f"{_alu_name}32"] = (BPF_ALU, _alu_op)
_ALU_MNEMONICS["neg64"] = (BPF_ALU64, BPF_NEG)
_ALU_MNEMONICS["neg32"] = (BPF_ALU, BPF_NEG)

del _alu_name, _alu_op

_ALU_OP_NAMES = {
    BPF_ADD: "add",
    BPF_SUB: "sub",
    BPF_MUL: "mul",
    BPF_DIV: "div",
    BPF_OR: "or",
    BPF_AND: "and",
    BPF_LSH: "lsh",
    BPF_RSH: "rsh",
    BPF_MOD: "mod",
    BPF_XOR: "xor",
    BPF_MOV: "mov",
    BPF_ARSH: "arsh",
}

_JUMP_MNEMONICS = {
    "jeq": BPF_JEQ,
    "jne": BPF_JNE,
    "jgt": BPF_JGT,
    "jge": BPF_JGE,
    "jlt": BPF_JLT,
    "jle": BPF_JLE,
    "jset": BPF_JSET,
    "jsgt": BPF_JSGT,
    "jsge": BPF_JSGE,
    "jslt": BPF_JSLT,
    "jsle": BPF_JSLE,
}
_JUMP_OP_NAMES = {op: name for name, op in _JUMP_MNEMONICS.items()}

_LOAD_MNEMONICS = {
    "ldxb": BPF_B,
    "ldxh": BPF_H,
    "ldxw": BPF_W,
    "ldxdw": BPF_DW,
}
_STORE_MNEMONICS = {
    "stxb": BPF_B,
    "stxh": BPF_H,
    "stxw": BPF_W,
    "stxdw": BPF_DW,
}
_STORE_IMM_MNEMONICS = {
    "stb": BPF_B,
    "sth": BPF_H,
    "stw": BPF_W,
}
_SIZE_SUFFIX = {BPF_B: "b", BPF_H: "h", BPF_W: "w", BPF_DW: "dw"}
_SIZE_BYTES = {BPF_B: 1, BPF_H: 2, BPF_W: 4, BPF_DW: 8}


def _need_operands(
    mnemonic: str, operands: list[str], count: int, line_number: int
) -> None:
    if len(operands) != count:
        raise BpfAssemblyError(
            f"line {line_number}: {mnemonic} expects {count} operand(s), "
            f"got {len(operands)}"
        )


def _parse_register(text: str, line_number: int) -> int:
    match = _REGISTER_RE.match(text.strip())
    if not match:
        raise BpfAssemblyError(
            f"line {line_number}: invalid register {text!r}"
        )
    return int(match.group(1))


def _parse_immediate(text: str, line_number: int) -> int:
    try:
        return int(text.strip(), 0)
    except ValueError as exc:
        raise BpfAssemblyError(
            f"line {line_number}: invalid immediate {text!r}"
        ) from exc


def _parse_memory(text: str, line_number: int) -> tuple[int, int]:
    match = _MEMORY_RE.match(text.strip())
    if not match:
        raise BpfAssemblyError(
            f"line {line_number}: invalid memory operand {text!r}"
        )
    base = int(match.group(1))
    if match.group(2) is None:
        return base, 0
    magnitude = int(match.group(3), 0)
    offset = -magnitude if match.group(2) == "-" else magnitude
    return base, offset


def _checked_insn(line_number: int, **fields: int) -> BpfInstruction:
    try:
        return BpfInstruction(**fields)
    except ValueError as exc:
        raise BpfAssemblyError(f"line {line_number}: {exc}") from exc


def assemble_bpf(source: str | Sequence[str]) -> list[BpfInstruction]:
    """Assemble the small eBPF subset used by the verdict program.

    One instruction per line; ``;`` or ``#`` starts a comment. Labels are
    ``name:`` (alone or before an instruction) and conditional jumps take a
    target label, resolved to a 16-bit relative offset; ``ja`` uses the
    32-bit immediate offset like the kernel encoding. ``ld_map rD, FD``
    expands to the two-slot ``BPF_PSEUDO_MAP_FD`` ``ldimm64`` pair.
    """
    if isinstance(source, str):
        lines = source.splitlines()
    else:
        lines = []
        for item in source:
            if not isinstance(item, str):
                raise BpfAssemblyError(
                    "assembly source lines must be strings, got "
                    f"{type(item).__name__}"
                )
            lines.extend(item.splitlines())

    instructions: list[BpfInstruction] = []
    labels: dict[str, int] = {}
    fixups: list[tuple[int, str, str]] = []

    for line_number, raw_line in enumerate(lines, start=1):
        line = raw_line
        for marker in (";", "#"):
            if marker in line:
                line = line.split(marker, 1)[0]
        line = line.strip()
        if not line:
            continue
        while True:
            match = _LABEL_LINE_RE.match(line)
            if not match:
                break
            label = match.group(1)
            if label in labels:
                raise BpfAssemblyError(
                    f"line {line_number}: duplicate label {label!r}"
                )
            labels[label] = len(instructions)
            line = match.group(2).strip()
            if not line:
                break
        if not line:
            continue
        parts = line.split(None, 1)
        mnemonic = parts[0].lower()
        operand_text = parts[1].strip() if len(parts) > 1 else ""
        operands = (
            [operand.strip() for operand in operand_text.split(",")]
            if operand_text
            else []
        )

        if mnemonic in _ALU_MNEMONICS:
            alu_class, alu_op = _ALU_MNEMONICS[mnemonic]
            if alu_op == BPF_NEG:
                _need_operands(mnemonic, operands, 1, line_number)
                dst = _parse_register(operands[0], line_number)
                instructions.append(
                    _checked_insn(
                        line_number, code=alu_class | alu_op, dst=dst
                    )
                )
                continue
            _need_operands(mnemonic, operands, 2, line_number)
            dst = _parse_register(operands[0], line_number)
            second = operands[1]
            if _REGISTER_RE.match(second):
                src = _parse_register(second, line_number)
                insn = _checked_insn(
                    line_number,
                    code=alu_class | alu_op | BPF_X,
                    dst=dst,
                    src=src,
                )
            else:
                imm = _parse_immediate(second, line_number)
                insn = _checked_insn(
                    line_number,
                    code=alu_class | alu_op | BPF_K,
                    dst=dst,
                    imm=imm,
                )
            instructions.append(insn)
            continue

        if mnemonic in _JUMP_MNEMONICS:
            _need_operands(mnemonic, operands, 3, line_number)
            dst = _parse_register(operands[0], line_number)
            second = operands[1]
            if _REGISTER_RE.match(second):
                src = _parse_register(second, line_number)
                source_bits = BPF_X
                imm = 0
            else:
                src = 0
                source_bits = BPF_K
                imm = _parse_immediate(second, line_number)
            label = operands[2]
            if not _LABEL_NAME_RE.match(label):
                raise BpfAssemblyError(
                    f"line {line_number}: invalid jump label {label!r}"
                )
            pc = len(instructions)
            instructions.append(
                _checked_insn(
                    line_number,
                    code=BPF_JMP | _JUMP_MNEMONICS[mnemonic] | source_bits,
                    dst=dst,
                    src=src,
                    imm=imm,
                )
            )
            fixups.append((pc, "off", label))
            continue

        if mnemonic == "ja":
            _need_operands(mnemonic, operands, 1, line_number)
            label = operands[0]
            if not _LABEL_NAME_RE.match(label):
                raise BpfAssemblyError(
                    f"line {line_number}: invalid jump label {label!r}"
                )
            pc = len(instructions)
            instructions.append(
                _checked_insn(line_number, code=BPF_JMP | BPF_JA)
            )
            fixups.append((pc, "imm", label))
            continue

        if mnemonic == "call":
            _need_operands(mnemonic, operands, 1, line_number)
            target = operands[0]
            if target in HELPER_IDS:
                helper = HELPER_IDS[target]
            else:
                helper = _parse_immediate(target, line_number)
            instructions.append(
                _checked_insn(
                    line_number, code=BPF_JMP | BPF_CALL, imm=helper
                )
            )
            continue

        if mnemonic == "exit":
            _need_operands(mnemonic, operands, 0, line_number)
            instructions.append(
                _checked_insn(line_number, code=BPF_JMP | BPF_EXIT)
            )
            continue

        if mnemonic in _LOAD_MNEMONICS:
            _need_operands(mnemonic, operands, 2, line_number)
            dst = _parse_register(operands[0], line_number)
            base, offset = _parse_memory(operands[1], line_number)
            instructions.append(
                _checked_insn(
                    line_number,
                    code=BPF_LDX | BPF_MEM | _LOAD_MNEMONICS[mnemonic],
                    dst=dst,
                    src=base,
                    off=offset,
                )
            )
            continue

        if mnemonic in _STORE_MNEMONICS:
            _need_operands(mnemonic, operands, 2, line_number)
            base, offset = _parse_memory(operands[0], line_number)
            src = _parse_register(operands[1], line_number)
            instructions.append(
                _checked_insn(
                    line_number,
                    code=BPF_STX | BPF_MEM | _STORE_MNEMONICS[mnemonic],
                    dst=base,
                    src=src,
                    off=offset,
                )
            )
            continue

        if mnemonic in _STORE_IMM_MNEMONICS:
            _need_operands(mnemonic, operands, 2, line_number)
            base, offset = _parse_memory(operands[0], line_number)
            imm = _parse_immediate(operands[1], line_number)
            instructions.append(
                _checked_insn(
                    line_number,
                    code=BPF_ST | BPF_MEM | _STORE_IMM_MNEMONICS[mnemonic],
                    dst=base,
                    off=offset,
                    imm=imm,
                )
            )
            continue

        if mnemonic == "ld_map":
            _need_operands(mnemonic, operands, 2, line_number)
            dst = _parse_register(operands[0], line_number)
            map_fd = _parse_immediate(operands[1], line_number)
            if map_fd < 0:
                raise BpfAssemblyError(
                    f"line {line_number}: map_fd must be non-negative, "
                    f"got {map_fd}"
                )
            instructions.append(
                _checked_insn(
                    line_number,
                    code=OPCODE_LD_IMM64,
                    dst=dst,
                    src=BPF_PSEUDO_MAP_FD,
                    imm=map_fd,
                )
            )
            instructions.append(_checked_insn(line_number, code=0))
            continue

        raise BpfAssemblyError(
            f"line {line_number}: unknown mnemonic {mnemonic!r}"
        )

    if not instructions:
        raise BpfAssemblyError("program must contain at least one instruction")
    if len(instructions) > BPF_MAXINSNS:
        raise BpfAssemblyError(
            f"program has {len(instructions)} instructions, "
            f"max {BPF_MAXINSNS}"
        )
    for pc, field, label in fixups:
        if label not in labels:
            raise BpfAssemblyError(f"unknown label {label!r}")
        delta = labels[label] - (pc + 1)
        if field == "off":
            if not -(1 << 15) <= delta <= (1 << 15) - 1:
                raise BpfAssemblyError(
                    f"jump to label {label!r} is out of 16-bit range"
                )
            instructions[pc] = replace(instructions[pc], off=delta)
        else:
            if not -(1 << 31) <= delta <= (1 << 31) - 1:
                raise BpfAssemblyError(
                    f"jump to label {label!r} is out of 32-bit range"
                )
            instructions[pc] = replace(instructions[pc], imm=delta)
    return instructions


def _format_memory(base: int, offset: int) -> str:
    if offset > 0:
        return f"[r{base}+{offset}]"
    if offset < 0:
        return f"[r{base}{offset}]"
    return f"[r{base}]"


def disassemble_bpf(
    program: bytes | bytearray | Sequence[BpfInstruction],
) -> list[str]:
    """Render instructions as ``pc: mnemonic`` text lines.

    Jump targets are absolute instruction indexes in the slot numbering that
    includes both halves of a two-slot ``ld_map``/``lddw`` pair; the pair
    itself is printed on one line at its first slot.
    """
    if isinstance(program, (bytes, bytearray)):
        insns = unpack_program(bytes(program))
    else:
        insns = list(program)
        for insn in insns:
            if not isinstance(insn, BpfInstruction):
                raise ValueError(
                    "expected BpfInstruction, got "
                    f"{type(insn).__name__}"
                )
    if not insns:
        raise ValueError("program must contain at least one instruction")

    lines: list[str] = []
    count = len(insns)
    pc = 0
    while pc < count:
        insn = insns[pc]
        code = insn.code
        dst = insn.dst
        src = insn.src
        text: str | None = None
        slots = 1

        if code == OPCODE_LD_IMM64:
            slots = 2
            if pc + 1 >= count:
                text = f"unknown 0x{code:02x} (truncated ldimm64)"
            else:
                high = insns[pc + 1]
                if src == BPF_PSEUDO_MAP_FD:
                    text = f"ld_map r{dst}, {insn.imm}"
                else:
                    value = ((high.imm & MASK32) << 32) | (insn.imm & MASK32)
                    text = f"lddw r{dst}, {value}"
        else:
            cls = code & 0x07
            if cls in (BPF_ALU64, BPF_ALU):
                size_tag = "64" if cls == BPF_ALU64 else "32"
                op = code & 0xF0
                source_bits = code & 0x08
                if op == BPF_NEG:
                    text = f"neg{size_tag} r{dst}"
                else:
                    name = _ALU_OP_NAMES.get(op)
                    if name is not None:
                        operand = (
                            f"r{src}" if source_bits == BPF_X
                            else str(insn.imm)
                        )
                        text = f"{name}{size_tag} r{dst}, {operand}"
            elif cls == BPF_JMP:
                op = code & 0xF0
                source_bits = code & 0x08
                if op == BPF_EXIT:
                    text = "exit"
                elif op == BPF_CALL:
                    helper = insn.imm & MASK32
                    helper_name = HELPER_NAMES.get(helper)
                    text = (
                        f"call {helper_name}" if helper_name
                        else f"call {helper}"
                    )
                elif op == BPF_JA:
                    text = f"ja {pc + 1 + insn.imm:04d}"
                else:
                    name = _JUMP_OP_NAMES.get(op)
                    if name is not None:
                        operand = (
                            f"r{src}" if source_bits == BPF_X
                            else str(insn.imm)
                        )
                        target = pc + 1 + insn.off
                        text = f"{name} r{dst}, {operand}, {target:04d}"
            elif cls in (BPF_LDX, BPF_STX, BPF_ST):
                mode = code & 0xE0
                size = code & 0x18
                suffix = _SIZE_SUFFIX.get(size)
                if mode == BPF_MEM and suffix is not None:
                    if cls == BPF_LDX:
                        memory = _format_memory(src, insn.off)
                        text = f"ldx{suffix} r{dst}, {memory}"
                    elif cls == BPF_STX:
                        memory = _format_memory(dst, insn.off)
                        text = f"stx{suffix} {memory}, r{src}"
                    else:
                        memory = _format_memory(dst, insn.off)
                        text = f"st{suffix} {memory}, {insn.imm}"
        if text is None:
            text = (
                f"unknown 0x{code:02x} dst={dst} src={src} "
                f"off={insn.off} imm={insn.imm}"
            )
        lines.append(f"{pc:04d}: {text}")
        pc += slots
    return lines


# ---------------------------------------------------------------------------
# In-process interpreter
# ---------------------------------------------------------------------------

_CTX_BASE = 0x1000
_STACK_BASE = 0x2000
_STACK_SIZE = 512
_MAP_VALUE_BASE = 0x100000
_MAP_TOKEN_BASE = 1 << 48


def _to_signed(value: int, bits: int) -> int:
    value &= (1 << bits) - 1
    sign_bit = 1 << (bits - 1)
    if value & sign_bit:
        return value - (1 << bits)
    return value


def _apply_alu(op: int, a: int, b: int, bits: int, pc: int) -> int:
    mask = (1 << bits) - 1
    if op == BPF_ADD:
        return (a + b) & mask
    if op == BPF_SUB:
        return (a - b) & mask
    if op == BPF_MUL:
        return (a * b) & mask
    if op == BPF_OR:
        return (a | b) & mask
    if op == BPF_AND:
        return (a & b) & mask
    if op == BPF_XOR:
        return (a ^ b) & mask
    if op == BPF_LSH:
        return (a << (b & (bits - 1))) & mask
    if op == BPF_RSH:
        return (a >> (b & (bits - 1))) & mask
    if op == BPF_ARSH:
        return (_to_signed(a, bits) >> (b & (bits - 1))) & mask
    if op == BPF_DIV:
        if b == 0:
            raise BpfProgramError(f"pc {pc}: division by zero")
        return (a // b) & mask
    if op == BPF_MOD:
        if b == 0:
            raise BpfProgramError(f"pc {pc}: modulo by zero")
        return (a % b) & mask
    raise BpfProgramError(f"pc {pc}: unsupported ALU opcode 0x{op:02x}")


def _jump_taken(op: int, a: int, b: int) -> bool:
    if op == BPF_JEQ:
        return a == b
    if op == BPF_JNE:
        return a != b
    if op == BPF_JGT:
        return a > b
    if op == BPF_JGE:
        return a >= b
    if op == BPF_JLT:
        return a < b
    if op == BPF_JLE:
        return a <= b
    if op == BPF_JSET:
        return (a & b) != 0
    signed_a = _to_signed(a, 64)
    signed_b = _to_signed(b, 64)
    if op == BPF_JSGT:
        return signed_a > signed_b
    if op == BPF_JSGE:
        return signed_a >= signed_b
    if op == BPF_JSLT:
        return signed_a < signed_b
    if op == BPF_JSLE:
        return signed_a <= signed_b
    raise ValueError(f"not a conditional jump opcode: 0x{op:02x}")


class BpfInterpreter:
    """Execute the emitted eBPF verdict program in process.

    ``program`` is raw instruction bytes or a sequence of
    :class:`BpfInstruction`. ``map_lookup`` is the helper boundary:
    ``map_lookup(map_fd, key) -> bytes | None`` returns the raw map value
    for a ``bpf_map_lookup_elem`` call, or ``None`` for a missing entry.
    ``ctx`` passed to :meth:`run` is the modelled ``struct xdp_md`` bytes,
    or ``None`` to model a null metadata pointer.
    """

    def __init__(
        self,
        program: bytes | bytearray | Sequence[BpfInstruction],
        *,
        map_lookup: Callable[[int, int], bytes | None] | None = None,
        max_steps: int = 1_000_000,
    ) -> None:
        if isinstance(program, (bytes, bytearray)):
            insns = unpack_program(bytes(program))
        else:
            insns = list(program)
            for insn in insns:
                if not isinstance(insn, BpfInstruction):
                    raise ValueError(
                        "expected BpfInstruction, got "
                        f"{type(insn).__name__}"
                    )
        if not insns:
            raise ValueError("program must contain at least one instruction")
        if map_lookup is not None and not callable(map_lookup):
            raise ValueError("map_lookup must be callable or None")
        if (
            isinstance(max_steps, bool)
            or not isinstance(max_steps, int)
            or max_steps < 1
        ):
            raise ValueError(
                f"max_steps must be a positive integer, got {max_steps!r}"
            )
        self.instructions = tuple(insns)
        self.map_lookup = map_lookup
        self.max_steps = max_steps
        self.last_steps = 0

    def run(self, ctx: bytes | bytearray | None = None) -> int:
        """Run the program and return ``r0`` at ``exit``."""
        insns = self.instructions
        count = len(insns)
        regs = [0] * 11
        defined = [False] * 11
        stack = bytearray(_STACK_SIZE)
        regions: list[tuple[int, bytearray]] = [(_STACK_BASE, stack)]
        regs[10] = _STACK_BASE + _STACK_SIZE
        defined[10] = True
        if ctx is None:
            regs[1] = 0
        else:
            if not isinstance(ctx, (bytes, bytearray)):
                raise ValueError(
                    f"ctx must be bytes or None, got {type(ctx).__name__}"
                )
            regions.append((_CTX_BASE, bytearray(ctx)))
            regs[1] = _CTX_BASE
        defined[1] = True
        next_value_base = _MAP_VALUE_BASE

        def read_reg(index: int, pc: int) -> int:
            if index > 10:
                raise BpfProgramError(
                    f"pc {pc}: invalid register r{index}"
                )
            if not defined[index]:
                raise BpfProgramError(
                    f"pc {pc}: read of uninitialized register r{index}"
                )
            return regs[index]

        def write_reg(index: int, value: int, pc: int) -> None:
            if index > 10:
                raise BpfProgramError(
                    f"pc {pc}: invalid register r{index}"
                )
            if index == 10:
                raise BpfProgramError(
                    f"pc {pc}: cannot write frame pointer r10"
                )
            regs[index] = value & MASK64
            defined[index] = True

        def locate(addr: int, size: int, pc: int) -> tuple[bytearray, int]:
            for base, data in regions:
                if base <= addr and addr + size <= base + len(data):
                    return data, addr - base
            raise BpfMemoryError(
                f"pc {pc}: out-of-bounds memory access at {addr:#x} "
                f"({size} bytes)"
            )

        def load_mem(addr: int, size: int, pc: int) -> int:
            data, offset = locate(addr, size, pc)
            return int.from_bytes(
                data[offset:offset + size], "little", signed=False
            )

        def store_mem(addr: int, size: int, value: int, pc: int) -> None:
            data, offset = locate(addr, size, pc)
            mask = (1 << (8 * size)) - 1
            data[offset:offset + size] = (value & mask).to_bytes(
                size, "little"
            )

        pc = 0
        steps = 0
        while True:
            if not 0 <= pc < count:
                raise BpfProgramError(
                    f"pc {pc} out of range 0..{count - 1}"
                )
            steps += 1
            if steps > self.max_steps:
                raise BpfProgramError(
                    f"step limit {self.max_steps} exceeded"
                )
            insn = insns[pc]
            code = insn.code
            cls = code & 0x07
            dst = insn.dst
            src = insn.src
            off = insn.off
            imm = insn.imm
            next_pc = pc + 1

            if cls == BPF_LD:
                if code == OPCODE_LD_IMM64:
                    if next_pc >= count:
                        raise BpfProgramError(
                            f"pc {pc}: truncated ldimm64"
                        )
                    high = insns[next_pc]
                    if (
                        high.code != 0 or high.dst != 0
                        or high.src != 0 or high.off != 0
                    ):
                        raise BpfProgramError(
                            f"pc {pc}: missing ldimm64 continuation slot"
                        )
                    if src == BPF_PSEUDO_MAP_FD:
                        if high.imm != 0:
                            raise BpfProgramError(
                                f"pc {pc}: map ldimm64 continuation "
                                "must be zero"
                            )
                        if imm < 0:
                            raise BpfProgramError(
                                f"pc {pc}: negative map fd {imm}"
                            )
                        write_reg(dst, _MAP_TOKEN_BASE + imm, pc)
                    elif src == 0:
                        value = (
                            ((high.imm & MASK32) << 32)
                            | (imm & MASK32)
                        )
                        write_reg(dst, value, pc)
                    else:
                        raise BpfProgramError(
                            f"pc {pc}: unsupported ldimm64 source {src}"
                        )
                    next_pc = pc + 2
                else:
                    raise BpfProgramError(
                        f"pc {pc}: unsupported load opcode 0x{code:02x}"
                    )

            elif cls in (BPF_ALU64, BPF_ALU):
                is64 = cls == BPF_ALU64
                bits = 64 if is64 else 32
                mask = MASK64 if is64 else MASK32
                op = code & 0xF0
                source_bits = code & 0x08
                if op == BPF_NEG:
                    value = read_reg(dst, pc)
                    if is64:
                        result = (-value) & MASK64
                    else:
                        result = (-(value & MASK32)) & MASK32
                    write_reg(dst, result, pc)
                elif op == BPF_MOV:
                    if source_bits == BPF_X:
                        value = read_reg(src, pc)
                    else:
                        value = imm
                    write_reg(dst, value & mask, pc)
                else:
                    left = read_reg(dst, pc)
                    if source_bits == BPF_X:
                        right = read_reg(src, pc)
                    else:
                        right = imm
                    a = left & mask
                    b = right & mask
                    result = _apply_alu(op, a, b, bits, pc)
                    write_reg(dst, result & mask, pc)

            elif cls == BPF_JMP:
                op = code & 0xF0
                source_bits = code & 0x08
                if op == BPF_EXIT:
                    result = read_reg(0, pc)
                    self.last_steps = steps
                    return result
                if op == BPF_CALL:
                    helper = imm & MASK32
                    if helper != BPF_FUNC_MAP_LOOKUP_ELEM:
                        name = HELPER_NAMES.get(helper, str(helper))
                        raise BpfHelperError(
                            f"pc {pc}: unsupported helper {name}"
                        )
                    if self.map_lookup is None:
                        raise BpfHelperError(
                            f"pc {pc}: no map lookup handler for "
                            "bpf_map_lookup_elem"
                        )
                    map_token = read_reg(1, pc)
                    key_ptr = read_reg(2, pc)
                    if not (
                        _MAP_TOKEN_BASE
                        <= map_token
                        < _MAP_TOKEN_BASE + (1 << 32)
                    ):
                        raise BpfHelperError(
                            f"pc {pc}: r1 is not a map reference"
                        )
                    if key_ptr == 0:
                        raise BpfMemoryError(
                            f"pc {pc}: null map key pointer"
                        )
                    map_fd = map_token - _MAP_TOKEN_BASE
                    key = load_mem(key_ptr, 4, pc)
                    value = self.map_lookup(map_fd, key)
                    if value is None:
                        ptr = 0
                    else:
                        if not isinstance(value, (bytes, bytearray)):
                            raise BpfHelperError(
                                "map lookup handler must return bytes "
                                "or None"
                            )
                        value_bytes = bytes(value)
                        if not value_bytes:
                            raise BpfHelperError(
                                "map value must not be empty"
                            )
                        ptr = next_value_base
                        stride = ((len(value_bytes) + 4095) // 4096) * 4096
                        next_value_base += stride
                        regions.append(
                            (ptr, bytearray(value_bytes))
                        )
                    for index in range(1, 6):
                        regs[index] = 0
                        defined[index] = False
                    write_reg(0, ptr, pc)
                elif op == BPF_JA:
                    target = pc + 1 + imm
                    if not 0 <= target < count:
                        raise BpfProgramError(
                            f"pc {pc}: jump target {target} out of range"
                        )
                    next_pc = target
                elif op in _JUMP_OP_NAMES:
                    left = read_reg(dst, pc)
                    if source_bits == BPF_X:
                        right = read_reg(src, pc)
                    else:
                        right = imm & MASK64
                    if _jump_taken(op, left & MASK64, right & MASK64):
                        target = pc + 1 + off
                        if not 0 <= target < count:
                            raise BpfProgramError(
                                f"pc {pc}: jump target {target} "
                                "out of range"
                            )
                        next_pc = target
                else:
                    raise BpfProgramError(
                        f"pc {pc}: unsupported jump opcode 0x{op:02x}"
                    )

            elif cls == BPF_LDX:
                if (code & 0xE0) != BPF_MEM:
                    raise BpfProgramError(
                        f"pc {pc}: unsupported load opcode 0x{code:02x}"
                    )
                size = _SIZE_BYTES.get(code & 0x18)
                if size is None:
                    raise BpfProgramError(
                        f"pc {pc}: unsupported load opcode 0x{code:02x}"
                    )
                base = read_reg(src, pc)
                value = load_mem((base + off) & MASK64, size, pc)
                write_reg(dst, value, pc)

            elif cls == BPF_STX:
                if (code & 0xE0) != BPF_MEM:
                    raise BpfProgramError(
                        f"pc {pc}: unsupported store opcode 0x{code:02x}"
                    )
                size = _SIZE_BYTES.get(code & 0x18)
                if size is None:
                    raise BpfProgramError(
                        f"pc {pc}: unsupported store opcode 0x{code:02x}"
                    )
                base = read_reg(dst, pc)
                value = read_reg(src, pc)
                store_mem((base + off) & MASK64, size, value, pc)

            elif cls == BPF_ST:
                if (code & 0xE0) != BPF_MEM:
                    raise BpfProgramError(
                        f"pc {pc}: unsupported store opcode 0x{code:02x}"
                    )
                size = _SIZE_BYTES.get(code & 0x18)
                if size is None or size == 8:
                    raise BpfProgramError(
                        f"pc {pc}: unsupported store opcode 0x{code:02x}"
                    )
                base = read_reg(dst, pc)
                store_mem((base + off) & MASK64, size, imm, pc)

            else:
                raise BpfProgramError(
                    f"pc {pc}: unsupported opcode 0x{code:02x}"
                )

            pc = next_pc


# ---------------------------------------------------------------------------
# Verdict program and runner
# ---------------------------------------------------------------------------


def verdict_map_lookup(
    verdict_map: XdpVerdictMap,
) -> Callable[[int, int], bytes | None]:
    """Return a ``bpf_map_lookup_elem`` boundary over ``verdict_map``."""
    if not isinstance(verdict_map, XdpVerdictMap):
        raise ValueError(
            f"expected XdpVerdictMap, got {type(verdict_map).__name__}"
        )

    def lookup(map_fd: int, key: int) -> bytes | None:
        if isinstance(map_fd, bool) or not isinstance(map_fd, int) or map_fd < 0:
            raise BpfHelperError(f"invalid map fd {map_fd!r}")
        if key < 0 or key >= verdict_map.slots:
            return None
        entry = verdict_map.get(key)
        if entry is None:
            return None
        return pack_verdict_value(entry)

    return lookup


@dataclass(frozen=True)
class XdpVerdictProgram:
    """Assembled XDP verdict program plus its build parameters."""

    map_fd: int
    map_slots: int
    generation: int
    instructions: tuple[BpfInstruction, ...]
    value_size: int = VERDICT_VALUE_SIZE

    @property
    def slot_mask(self) -> int:
        return self.map_slots - 1

    @property
    def program(self) -> bytes:
        """Raw eBPF instruction bytes (8 bytes per instruction)."""
        return pack_program(self.instructions)

    @property
    def program_size(self) -> int:
        return len(self.instructions) * BPF_INSN_SIZE

    @property
    def insn_count(self) -> int:
        return len(self.instructions)

    @property
    def disassembly(self) -> list[str]:
        return disassemble_bpf(self.instructions)

    def interpreter(self, verdict_map: XdpVerdictMap) -> BpfInterpreter:
        """Build an interpreter wired to ``verdict_map``."""
        if not isinstance(verdict_map, XdpVerdictMap):
            raise ValueError(
                f"expected XdpVerdictMap, got {type(verdict_map).__name__}"
            )
        if verdict_map.slots != self.map_slots:
            raise ValueError(
                f"verdict map has {verdict_map.slots} slots, program was "
                f"built for {self.map_slots}"
            )
        return BpfInterpreter(
            self.instructions, map_lookup=verdict_map_lookup(verdict_map)
        )

    def run(self, verdict_map: XdpVerdictMap, frame_index: int) -> XdpAction:
        """Run the program for one frame and return its XDP action."""
        if (
            isinstance(frame_index, bool)
            or not isinstance(frame_index, int)
            or not 0 <= frame_index <= MASK32
        ):
            raise ValueError(
                f"frame_index must fit in an unsigned 32-bit field, "
                f"got {frame_index!r}"
            )
        ctx = pack_xdp_md(XdpMd(data_meta=frame_index))
        code = self.interpreter(verdict_map).run(ctx)
        if code == int(XdpAction.PASS):
            return XdpAction.PASS
        if code == int(XdpAction.DROP):
            return XdpAction.DROP
        raise BpfProgramError(
            f"verdict program returned unexpected XDP action {code}"
        )

    def to_dict(self) -> dict[str, Any]:
        program = self.program
        return {
            "map_fd": self.map_fd,
            "map_slots": self.map_slots,
            "slot_mask": self.slot_mask,
            "generation": self.generation,
            "value_size": self.value_size,
            "insn_count": self.insn_count,
            "program_size": len(program),
            "program_hex": program.hex(),
            "disassembly": self.disassembly,
        }


def build_verdict_program(
    *,
    map_fd: int = 0,
    map_slots: int = DEFAULT_XDP_MAP_SLOTS,
    generation: int = 0,
) -> XdpVerdictProgram:
    """Emit the XDP verdict program mirroring ``XdpActionShim``."""
    if (
        isinstance(map_fd, bool)
        or not isinstance(map_fd, int)
        or map_fd < 0
    ):
        raise ValueError(
            f"map_fd must be a non-negative integer, got {map_fd!r}"
        )
    if map_fd > (1 << 31) - 1:
        raise ValueError(
            "map_fd must fit in the signed 32-bit map-fd immediate, "
            f"got {map_fd}"
        )
    if (
        isinstance(map_slots, bool)
        or not isinstance(map_slots, int)
        or map_slots < 1
        or map_slots & (map_slots - 1)
    ):
        raise ValueError(
            f"map_slots must be a power of two, got {map_slots!r}"
        )
    if (
        isinstance(generation, bool)
        or not isinstance(generation, int)
        or generation < 0
    ):
        raise ValueError(
            f"generation must be a non-negative integer, got {generation!r}"
        )
    if generation > (1 << 31) - 1:
        raise ValueError(
            "generation must fit in the signed 32-bit mov immediate, "
            f"got {generation}"
        )
    slot_mask = map_slots - 1
    source = f"""
        ; r1 = null metadata pointer -> fail closed
        jeq r1, 0, drop
        ; frame key lives in xdp_md.data_meta (model offset 8)
        ldxw r6, [r1+{XDP_MD_DATA_META_OFFSET}]
        mov64 r7, {generation}
        ; key = frame & slot_mask, stored on the stack for the lookup
        mov64 r2, r6
        and64 r2, {slot_mask}
        stxw [r10-4], r2
        ld_map r1, {map_fd}
        mov64 r2, r10
        add64 r2, -4
        call map_lookup
        jeq r0, 0, drop
        mov64 r9, r0
        ; verify entry.frame and entry.generation
        ldxw r3, [r9+{VERDICT_FRAME_OFFSET}]
        jne r3, r6, drop
        ldxw r3, [r9+{VERDICT_GENERATION_OFFSET}]
        jne r3, r7, drop
        ; allow only XDP_PASS; XDP_DROP and everything else drop
        ldxw r3, [r9+{VERDICT_ACTION_OFFSET}]
        jeq r3, {int(XdpAction.PASS)}, pass
    drop:
        mov64 r0, {int(XdpAction.DROP)}
        exit
    pass:
        mov64 r0, {int(XdpAction.PASS)}
        exit
    """
    instructions = tuple(assemble_bpf(source))
    return XdpVerdictProgram(
        map_fd=map_fd,
        map_slots=map_slots,
        generation=generation,
        instructions=instructions,
    )
