"""Static verifier for the eBPF XDP verdict program (Phase 4).

``firebreak.xdpprogram`` emits the XDP verdict program and interprets it in
process, and ``firebreak.xdpload`` patches the real verdict-map fd into it
before ``BPF_PROG_LOAD``. A real Linux kernel runs the eBPF verifier on those
instruction bytes before loading the program, and rejects programs with
uninitialized registers, out-of-bounds or uninitialized stack reads, bad
context or map-value accesses, invalid helper arguments, unchecked
possibly-null map-value pointers, bad jump targets, or non-scalar or
unprovable return values.

``firebreak.xdpverify`` models that pre-load check over the instruction
subset in ``firebreak.xdpprogram``. :func:`verify_xdp_program` statically
explores every reachable path of a program (raw bytes, a ``BpfInstruction``
sequence, or an :class:`~firebreak.xdpprogram.XdpVerdictProgram`) with an
abstract interpreter that tracks register kinds (scalar constant or unknown,
context pointer, stack pointer, map reference, map-value pointer, or
possibly-null map value) and initialized stack bytes, and rejects the
program with :class:`XdpVerifyError` on the first violation. Programs must be
loop-free (only forward jumps), which keeps the exploration finite and
acyclic.

:func:`verify_verdict_program` adds the fail-closed contract of the emitted
verdict program: every reachable ``exit`` must provably return ``XDP_DROP``
(1) or ``XDP_PASS`` (2). :class:`XdpVerifyResult` summarises the verified
program: reachable and unreachable instruction indexes, exits with their
known return actions, helper-call sites, referenced map fds, and the most
stack bytes initialized on any path.

This is still a static model, not the Linux kernel verifier: it makes no
syscalls and only checks the instruction subset Firebreak emits. The
``firebreak xdp-verify`` CLI verifies a raw program file or the standard
verdict program emitted for given map parameters, and ``firebreak xdp-load
--verify`` runs the same check on the template and the map-fd-patched
program before ``BPF_PROG_LOAD``. See docs/xdp-verify.md.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Sequence

from .bpfabi import BPF_MAXINSNS
from .xdpaction import XdpAction
from .xdpprogram import (
    BPF_ADD,
    BPF_ALU,
    BPF_ALU64,
    BPF_AND,
    BPF_ARSH,
    BPF_CALL,
    BPF_DIV,
    BPF_EXIT,
    BPF_FUNC_MAP_LOOKUP_ELEM,
    BPF_JA,
    BPF_JEQ,
    BPF_JMP,
    BPF_JNE,
    BPF_K,
    BPF_LD,
    BPF_LDX,
    BPF_LSH,
    BPF_MEM,
    BPF_MOD,
    BPF_MOV,
    BPF_MUL,
    BPF_NEG,
    BPF_OR,
    BPF_PSEUDO_MAP_FD,
    BPF_RSH,
    BPF_ST,
    BPF_STX,
    BPF_SUB,
    BPF_X,
    BPF_XOR,
    HELPER_NAMES,
    MASK32,
    MASK64,
    OPCODE_LD_IMM64,
    VERDICT_VALUE_SIZE,
    XDP_MD_SIZE,
    BpfInstruction,
    XdpVerdictProgram,
    _JUMP_OP_NAMES,
    _SIZE_BYTES,
    _apply_alu,
    _jump_taken,
    unpack_program,
)

STACK_SIZE = 512
KEY_SIZE = 4
VERDICT_ALLOWED_RETURNS = (int(XdpAction.DROP), int(XdpAction.PASS))

_XDP_ACTION_NAMES = {
    int(XdpAction.ABORTED): "XDP_ABORTED",
    int(XdpAction.DROP): "XDP_DROP",
    int(XdpAction.PASS): "XDP_PASS",
    int(XdpAction.TX): "XDP_TX",
    int(XdpAction.REDIRECT): "XDP_REDIRECT",
}

_ACTION_ALIASES = {
    "aborted": int(XdpAction.ABORTED),
    "drop": int(XdpAction.DROP),
    "pass": int(XdpAction.PASS),
    "tx": int(XdpAction.TX),
    "redirect": int(XdpAction.REDIRECT),
}

_ALU_OPS = {
    BPF_ADD,
    BPF_SUB,
    BPF_MUL,
    BPF_DIV,
    BPF_OR,
    BPF_AND,
    BPF_LSH,
    BPF_RSH,
    BPF_NEG,
    BPF_MOD,
    BPF_XOR,
    BPF_MOV,
    BPF_ARSH,
}


def xdp_action_name(code: int) -> str:
    """Return the kernel XDP action name for ``code`` (or ``XDP_<code>``)."""
    return _XDP_ACTION_NAMES.get(code, f"XDP_{code}")


def parse_xdp_action_list(text: str) -> tuple[int, ...]:
    """Parse a comma-separated list of XDP action names or integer codes."""
    if not isinstance(text, str) or not text.strip():
        raise ValueError("XDP action list must not be empty")
    codes: list[int] = []
    for item in text.split(","):
        name = item.strip().lower()
        if not name:
            raise ValueError(f"empty XDP action in {text!r}")
        if name.startswith("xdp_"):
            name = name[4:]
        if name in _ACTION_ALIASES:
            code = _ACTION_ALIASES[name]
        else:
            try:
                code = int(name, 0)
            except ValueError:
                raise ValueError(
                    f"unknown XDP action {item.strip()!r}"
                ) from None
            if code < 0 or code > MASK32:
                raise ValueError(
                    f"XDP action code {code} must be an unsigned 32-bit "
                    "integer"
                )
        if code not in codes:
            codes.append(code)
    return tuple(codes)


class XdpVerifyError(ValueError):
    """The program failed static verification.

    ``pc`` is the instruction index of the violation (or ``None`` for
    program-wide failures) and ``reason`` is a stable machine-readable code.
    """

    def __init__(
        self,
        message: str,
        *,
        pc: int | None = None,
        reason: str = "invalid",
    ) -> None:
        if pc is not None and not message.startswith("pc "):
            message = f"pc {pc}: {message}"
        super().__init__(message)
        self.pc = pc
        self.reason = reason

    def to_dict(self) -> dict[str, Any]:
        return {"pc": self.pc, "reason": self.reason, "message": str(self)}


@dataclass(frozen=True)
class Scalar:
    """A scalar register: a known 64-bit constant, or ``None`` if unknown."""

    value: int | None


@dataclass(frozen=True)
class CtxPtr:
    """A pointer into the modelled ``struct xdp_md`` context."""

    off: int | None


@dataclass(frozen=True)
class StackPtr:
    """A pointer into the 512-byte BPF stack, offset from the frame pointer."""

    off: int | None


@dataclass(frozen=True)
class MapPtr:
    """A map reference produced by ``BPF_PSEUDO_MAP_FD`` ``ldimm64``."""

    fd: int | None


@dataclass(frozen=True)
class MapValuePtr:
    """A non-null pointer into a looked-up map value."""

    off: int | None


@dataclass(frozen=True)
class MapValueOrNull:
    """The result of ``bpf_map_lookup_elem`` before a null check."""


_RegValue = (
    Scalar
    | CtxPtr
    | StackPtr
    | MapPtr
    | MapValuePtr
    | MapValueOrNull
    | None
)


def _describe(value: _RegValue) -> str:
    if value is None:
        return "uninitialized"
    if isinstance(value, Scalar):
        return "scalar" if value.value is None else f"scalar {value.value}"
    if isinstance(value, CtxPtr):
        return "context pointer"
    if isinstance(value, StackPtr):
        return "stack pointer"
    if isinstance(value, MapPtr):
        return "map reference"
    if isinstance(value, MapValuePtr):
        return "map value pointer"
    return "possibly-null map value"


def _join_value(a: _RegValue, b: _RegValue) -> _RegValue:
    if a is None or b is None:
        return None
    if a == b:
        return a
    if isinstance(a, Scalar) and isinstance(b, Scalar):
        return Scalar(None)
    if isinstance(a, CtxPtr) and isinstance(b, CtxPtr):
        return CtxPtr(None)
    if isinstance(a, StackPtr) and isinstance(b, StackPtr):
        return StackPtr(None)
    if isinstance(a, MapPtr) and isinstance(b, MapPtr):
        return MapPtr(None)
    if isinstance(a, MapValuePtr) and isinstance(b, MapValuePtr):
        return MapValuePtr(None)
    if isinstance(a, MapValueOrNull) or isinstance(b, MapValueOrNull):
        other = b if isinstance(a, MapValueOrNull) else a
        if isinstance(other, (MapValuePtr, MapValueOrNull)):
            return MapValueOrNull()
        return Scalar(None)
    return Scalar(None)


@dataclass(frozen=True)
class _State:
    regs: tuple[_RegValue, ...]
    stack: int


def _join_state(a: _State, b: _State) -> _State:
    return _State(
        regs=tuple(
            _join_value(left, right)
            for left, right in zip(a.regs, b.regs)
        ),
        stack=a.stack & b.stack,
    )


@dataclass(frozen=True)
class XdpVerifyResult:
    """Summary of a program that passed verification."""

    insn_count: int
    reachable_insns: tuple[int, ...]
    unreachable_insns: tuple[int, ...]
    exit_pcs: tuple[int, ...]
    exit_actions: tuple[int | None, ...]
    helper_calls: tuple[int, ...]
    map_fds: tuple[int, ...]
    stack_bytes: int
    value_size: int
    max_insns: int

    @property
    def verified(self) -> bool:
        return True

    def to_dict(self) -> dict[str, Any]:
        return {
            "verified": True,
            "insn_count": self.insn_count,
            "program_size": self.insn_count * 8,
            "value_size": self.value_size,
            "max_insns": self.max_insns,
            "reachable_insn_count": len(self.reachable_insns),
            "reachable_insns": list(self.reachable_insns),
            "unreachable_insn_count": len(self.unreachable_insns),
            "unreachable_insns": list(self.unreachable_insns),
            "exit_count": len(self.exit_pcs),
            "exit_pcs": list(self.exit_pcs),
            "exit_actions": list(self.exit_actions),
            "exit_action_names": [
                None if code is None else xdp_action_name(code)
                for code in self.exit_actions
            ],
            "helper_calls": list(self.helper_calls),
            "map_fds": list(self.map_fds),
            "stack_bytes": self.stack_bytes,
        }


class _ProgramVerifier:
    def __init__(
        self,
        insns: list[BpfInstruction],
        *,
        value_size: int,
        allowed_returns: tuple[int, ...] | None,
        max_insns: int,
        expect_map_fd: int | None,
    ) -> None:
        self.insns = insns
        self.count = len(insns)
        self.value_size = value_size
        self.allowed_returns = allowed_returns
        self.max_insns = max_insns
        self.expect_map_fd = expect_map_fd
        self.exit_pcs: list[int] = []
        self.exit_actions: list[int | None] = []
        self.helper_calls: list[int] = []
        self.map_fds: list[int] = []
        self.reachable: set[int] = set()
        self.continuations: set[int] = set()

    def verify(self) -> XdpVerifyResult:
        if self.count > self.max_insns:
            raise XdpVerifyError(
                f"program has {self.count} instructions, max "
                f"{self.max_insns}",
                reason="too_many_instructions",
            )
        self._scan_continuations()
        states: dict[int, _State] = {0: self._initial_state()}
        for pc in range(self.count):
            state = states.get(pc)
            if state is None:
                continue
            if pc in self.continuations:
                raise XdpVerifyError(
                    "jump into the second slot of an ldimm64 pair",
                    pc=pc,
                    reason="bad_jump",
                )
            self.reachable.add(pc)
            if self.insns[pc].code == OPCODE_LD_IMM64:
                self.reachable.add(pc + 1)
            self._step(pc, state, states)
        if not self.exit_pcs:
            raise XdpVerifyError(
                "program has no reachable exit",
                reason="no_exit",
            )
        reachable = tuple(sorted(self.reachable))
        unreachable = tuple(
            pc for pc in range(self.count) if pc not in self.reachable
        )
        stack_bytes = max(
            (bin(state.stack).count("1") for state in states.values()),
            default=0,
        )
        return XdpVerifyResult(
            insn_count=self.count,
            reachable_insns=reachable,
            unreachable_insns=unreachable,
            exit_pcs=tuple(self.exit_pcs),
            exit_actions=tuple(self.exit_actions),
            helper_calls=tuple(self.helper_calls),
            map_fds=tuple(self.map_fds),
            stack_bytes=stack_bytes,
            value_size=self.value_size,
            max_insns=self.max_insns,
        )

    def _scan_continuations(self) -> None:
        pc = 0
        while pc < self.count:
            insn = self.insns[pc]
            if insn.code == OPCODE_LD_IMM64:
                if pc + 1 >= self.count:
                    raise XdpVerifyError(
                        "truncated ldimm64",
                        pc=pc,
                        reason="truncated_ldimm64",
                    )
                high = self.insns[pc + 1]
                if (
                    high.code != 0
                    or high.dst != 0
                    or high.src != 0
                    or high.off != 0
                ):
                    raise XdpVerifyError(
                        "missing ldimm64 continuation slot",
                        pc=pc,
                        reason="bad_ldimm64",
                    )
                if insn.src == BPF_PSEUDO_MAP_FD and high.imm != 0:
                    raise XdpVerifyError(
                        "map ldimm64 continuation must be zero",
                        pc=pc,
                        reason="bad_ldimm64",
                    )
                self.continuations.add(pc + 1)
                pc += 2
            else:
                pc += 1

    def _initial_state(self) -> _State:
        regs: list[_RegValue] = [None] * 11
        regs[1] = CtxPtr(0)
        regs[10] = StackPtr(0)
        return _State(tuple(regs), 0)

    def _read(self, regs: list[_RegValue], index: int, pc: int) -> _RegValue:
        if index > 10:
            raise XdpVerifyError(
                f"invalid register r{index}",
                pc=pc,
                reason="invalid_register",
            )
        value = regs[index]
        if value is None:
            raise XdpVerifyError(
                f"read of uninitialized register r{index}",
                pc=pc,
                reason="uninitialized_register",
            )
        return value

    def _write(
        self,
        regs: list[_RegValue],
        index: int,
        value: _RegValue,
        pc: int,
    ) -> None:
        if index > 10:
            raise XdpVerifyError(
                f"invalid register r{index}",
                pc=pc,
                reason="invalid_register",
            )
        if index == 10:
            raise XdpVerifyError(
                "cannot write frame pointer r10",
                pc=pc,
                reason="write_framepointer",
            )
        regs[index] = value

    @staticmethod
    def _add_state(
        states: dict[int, _State], target: int, state: _State
    ) -> None:
        existing = states.get(target)
        states[target] = (
            state if existing is None else _join_state(existing, state)
        )

    def _advance(
        self,
        pc: int,
        target: int,
        state: _State,
        states: dict[int, _State],
    ) -> None:
        if target >= self.count:
            raise XdpVerifyError(
                "program falls off the end without exit",
                pc=pc,
                reason="no_exit",
            )
        if target in self.continuations:
            raise XdpVerifyError(
                "falls into the second slot of an ldimm64 pair",
                pc=pc,
                reason="bad_ldimm64",
            )
        self._add_state(states, target, state)

    def _check_target(self, target: int, pc: int) -> None:
        if target <= pc:
            raise XdpVerifyError(
                f"jump target {target} is not forward; loops are not "
                "supported",
                pc=pc,
                reason="loop",
            )
        if target >= self.count:
            raise XdpVerifyError(
                f"jump target {target} out of range",
                pc=pc,
                reason="bad_jump",
            )
        if target in self.continuations:
            raise XdpVerifyError(
                f"jump target {target} is the second slot of an ldimm64 "
                "pair",
                pc=pc,
                reason="bad_jump",
            )

    def _adjust_pointer(
        self, value: _RegValue, delta: int, pc: int
    ) -> _RegValue:
        if isinstance(value, StackPtr):
            if value.off is None:
                raise XdpVerifyError(
                    "stack pointer offset differs across paths",
                    pc=pc,
                    reason="invalid_pointer",
                )
            off = value.off + delta
            if not -STACK_SIZE <= off <= 0:
                raise XdpVerifyError(
                    f"stack pointer offset {off} out of bounds",
                    pc=pc,
                    reason="invalid_pointer",
                )
            return StackPtr(off)
        if isinstance(value, CtxPtr):
            if value.off is None:
                raise XdpVerifyError(
                    "context pointer offset differs across paths",
                    pc=pc,
                    reason="invalid_pointer",
                )
            off = value.off + delta
            if not 0 <= off <= XDP_MD_SIZE:
                raise XdpVerifyError(
                    f"context pointer offset {off} out of bounds",
                    pc=pc,
                    reason="invalid_pointer",
                )
            return CtxPtr(off)
        if isinstance(value, MapValuePtr):
            if value.off is None:
                raise XdpVerifyError(
                    "map value pointer offset differs across paths",
                    pc=pc,
                    reason="invalid_pointer",
                )
            off = value.off + delta
            if not 0 <= off <= self.value_size:
                raise XdpVerifyError(
                    f"map value pointer offset {off} out of bounds",
                    pc=pc,
                    reason="invalid_pointer",
                )
            return MapValuePtr(off)
        if isinstance(value, MapValueOrNull):
            raise XdpVerifyError(
                "pointer arithmetic on a possibly-null map value; check it "
                "against 0 first",
                pc=pc,
                reason="null_pointer",
            )
        raise XdpVerifyError(
            f"pointer arithmetic on {_describe(value)} is not supported",
            pc=pc,
            reason="invalid_pointer",
        )

    def _branch_values(
        self, value: _RegValue, op: int, right: _RegValue
    ) -> tuple[_RegValue, _RegValue]:
        """Return ``(value_if_taken, value_if_fallthrough)``."""
        if (
            isinstance(right, Scalar)
            and right.value == 0
            and op in (BPF_JEQ, BPF_JNE)
        ):
            if isinstance(value, MapValueOrNull):
                ptr: _RegValue = MapValuePtr(0)
                null: _RegValue = Scalar(0)
                if op == BPF_JEQ:
                    return null, ptr
                return ptr, null
            if isinstance(value, CtxPtr):
                null = Scalar(0)
                if op == BPF_JEQ:
                    return null, value
                return value, null
        return value, value

    def _mem_read(
        self,
        value: _RegValue,
        off: int,
        size: int,
        pc: int,
        base_name: str,
        stack: int,
    ) -> _RegValue:
        if isinstance(value, StackPtr):
            if value.off is None:
                raise XdpVerifyError(
                    f"{base_name} stack pointer offset differs across paths",
                    pc=pc,
                    reason="invalid_pointer",
                )
            eff = value.off + off
            if not (-STACK_SIZE <= eff and eff + size <= 0):
                raise XdpVerifyError(
                    f"stack read at offset {eff} ({size} bytes) out of "
                    "bounds",
                    pc=pc,
                    reason="out_of_bounds_stack",
                )
            if eff % size:
                raise XdpVerifyError(
                    f"misaligned stack read at offset {eff} ({size} bytes)",
                    pc=pc,
                    reason="misaligned_access",
                )
            bits = ((1 << size) - 1) << (STACK_SIZE + eff)
            if stack & bits != bits:
                raise XdpVerifyError(
                    f"read of uninitialized stack bytes at offset {eff} "
                    f"({size} bytes)",
                    pc=pc,
                    reason="uninitialized_stack",
                )
            return Scalar(None)
        if isinstance(value, CtxPtr):
            if value.off is None:
                raise XdpVerifyError(
                    f"{base_name} context pointer offset differs across paths",
                    pc=pc,
                    reason="invalid_pointer",
                )
            eff = value.off + off
            if not (0 <= eff and eff + size <= XDP_MD_SIZE):
                raise XdpVerifyError(
                    f"context read at offset {eff} ({size} bytes) out of "
                    "bounds",
                    pc=pc,
                    reason="out_of_bounds_ctx",
                )
            if eff % size:
                raise XdpVerifyError(
                    f"misaligned context read at offset {eff} ({size} bytes)",
                    pc=pc,
                    reason="misaligned_access",
                )
            return Scalar(None)
        if isinstance(value, MapValuePtr):
            if value.off is None:
                raise XdpVerifyError(
                    f"{base_name} map value pointer offset differs across "
                    "paths",
                    pc=pc,
                    reason="invalid_pointer",
                )
            eff = value.off + off
            if not (0 <= eff and eff + size <= self.value_size):
                raise XdpVerifyError(
                    f"map value read at offset {eff} ({size} bytes) out of "
                    f"bounds (value size {self.value_size})",
                    pc=pc,
                    reason="out_of_bounds_map_value",
                )
            if eff % size:
                raise XdpVerifyError(
                    f"misaligned map value read at offset {eff} ({size} "
                    "bytes)",
                    pc=pc,
                    reason="misaligned_access",
                )
            return Scalar(None)
        if isinstance(value, MapValueOrNull):
            raise XdpVerifyError(
                "dereference of a possibly-null map value; check it against "
                "0 first",
                pc=pc,
                reason="null_pointer",
            )
        raise XdpVerifyError(
            f"invalid memory access through {base_name} ({_describe(value)})",
            pc=pc,
            reason="invalid_memory_access",
        )

    def _mem_write(
        self,
        value: _RegValue,
        off: int,
        size: int,
        pc: int,
        base_name: str,
        stack: int,
    ) -> int:
        if isinstance(value, StackPtr):
            if value.off is None:
                raise XdpVerifyError(
                    f"{base_name} stack pointer offset differs across paths",
                    pc=pc,
                    reason="invalid_pointer",
                )
            eff = value.off + off
            if not (-STACK_SIZE <= eff and eff + size <= 0):
                raise XdpVerifyError(
                    f"stack write at offset {eff} ({size} bytes) out of "
                    "bounds",
                    pc=pc,
                    reason="out_of_bounds_stack",
                )
            if eff % size:
                raise XdpVerifyError(
                    f"misaligned stack write at offset {eff} ({size} bytes)",
                    pc=pc,
                    reason="misaligned_access",
                )
            bits = ((1 << size) - 1) << (STACK_SIZE + eff)
            return stack | bits
        if isinstance(value, MapValuePtr):
            if value.off is None:
                raise XdpVerifyError(
                    f"{base_name} map value pointer offset differs across "
                    "paths",
                    pc=pc,
                    reason="invalid_pointer",
                )
            eff = value.off + off
            if not (0 <= eff and eff + size <= self.value_size):
                raise XdpVerifyError(
                    f"map value write at offset {eff} ({size} bytes) out of "
                    f"bounds (value size {self.value_size})",
                    pc=pc,
                    reason="out_of_bounds_map_value",
                )
            if eff % size:
                raise XdpVerifyError(
                    f"misaligned map value write at offset {eff} ({size} "
                    "bytes)",
                    pc=pc,
                    reason="misaligned_access",
                )
            return stack
        if isinstance(value, CtxPtr):
            raise XdpVerifyError(
                f"cannot write to the context through {base_name}",
                pc=pc,
                reason="ctx_write",
            )
        if isinstance(value, MapValueOrNull):
            raise XdpVerifyError(
                "write through a possibly-null map value; check it against "
                "0 first",
                pc=pc,
                reason="null_pointer",
            )
        raise XdpVerifyError(
            f"invalid memory write through {base_name} ({_describe(value)})",
            pc=pc,
            reason="invalid_memory_access",
        )

    def _fold_alu(
        self, op: int, left: int, right: int, is64: bool, pc: int
    ) -> int:
        mask = MASK64 if is64 else MASK32
        if op == BPF_NEG:
            value = left & mask
            if is64:
                return (-value) & MASK64
            return (-(value & MASK32)) & MASK32
        try:
            return _apply_alu(
                op, left & mask, right & mask, 64 if is64 else 32, pc
            )
        except Exception as exc:  # pragma: no cover - guarded before fold
            raise XdpVerifyError(
                str(exc), pc=pc, reason="invalid_alu"
            ) from exc

    def _step(
        self, pc: int, state: _State, states: dict[int, _State]
    ) -> None:
        insn = self.insns[pc]
        code = insn.code
        cls = code & 0x07
        regs = list(state.regs)
        stack = state.stack
        if insn.dst > 10 or insn.src > 10:
            bad = insn.dst if insn.dst > 10 else insn.src
            raise XdpVerifyError(
                f"invalid register r{bad}",
                pc=pc,
                reason="invalid_register",
            )

        if cls == BPF_LD:
            if code != OPCODE_LD_IMM64:
                raise XdpVerifyError(
                    f"unsupported load opcode 0x{code:02x}",
                    pc=pc,
                    reason="unsupported_opcode",
                )
            high = self.insns[pc + 1]
            if insn.src == BPF_PSEUDO_MAP_FD:
                if insn.imm < 0:
                    raise XdpVerifyError(
                        f"negative map fd {insn.imm}",
                        pc=pc,
                        reason="bad_map_fd",
                    )
                if (
                    self.expect_map_fd is not None
                    and insn.imm != self.expect_map_fd
                ):
                    raise XdpVerifyError(
                        f"references map fd {insn.imm}, expected "
                        f"{self.expect_map_fd}",
                        pc=pc,
                        reason="unexpected_map_fd",
                    )
                if insn.imm not in self.map_fds:
                    self.map_fds.append(insn.imm)
                self._write(regs, insn.dst, MapPtr(insn.imm), pc)
            elif insn.src == 0:
                value = ((high.imm & MASK32) << 32) | (insn.imm & MASK32)
                self._write(regs, insn.dst, Scalar(value), pc)
            else:
                raise XdpVerifyError(
                    f"unsupported ldimm64 source {insn.src}",
                    pc=pc,
                    reason="unsupported_opcode",
                )
            self._advance(
                pc, pc + 2, _State(tuple(regs), stack), states
            )
            return

        if cls in (BPF_ALU64, BPF_ALU):
            self._step_alu(pc, insn, regs)
            self._advance(pc, pc + 1, _State(tuple(regs), stack), states)
            return

        if cls in (BPF_LDX, BPF_STX, BPF_ST):
            stack = self._step_memory(pc, insn, regs, stack)
            self._advance(pc, pc + 1, _State(tuple(regs), stack), states)
            return

        if cls == BPF_JMP:
            self._step_jump(pc, insn, regs, stack, states)
            return

        raise XdpVerifyError(
            f"unsupported opcode 0x{code:02x}",
            pc=pc,
            reason="unsupported_opcode",
        )

    def _step_alu(
        self,
        pc: int,
        insn: BpfInstruction,
        regs: list[_RegValue],
    ) -> None:
        code = insn.code
        is64 = (code & 0x07) == BPF_ALU64
        op = code & 0xF0
        source_bits = code & 0x08
        if op not in _ALU_OPS:
            raise XdpVerifyError(
                f"unsupported ALU opcode 0x{op:02x}",
                pc=pc,
                reason="unsupported_opcode",
            )
        if source_bits not in (BPF_K, BPF_X):
            raise XdpVerifyError(
                f"unsupported ALU source 0x{source_bits:02x}",
                pc=pc,
                reason="unsupported_opcode",
            )
        mask = MASK64 if is64 else MASK32
        if op == BPF_NEG:
            value = self._read(regs, insn.dst, pc)
            if not isinstance(value, Scalar):
                raise XdpVerifyError(
                    f"cannot negate {_describe(value)}",
                    pc=pc,
                    reason="invalid_alu",
                )
            if value.value is None:
                result: _RegValue = Scalar(None)
            else:
                result = Scalar(
                    self._fold_alu(BPF_NEG, value.value, 0, is64, pc)
                )
            self._write(regs, insn.dst, result, pc)
            return
        if op == BPF_MOV:
            if source_bits == BPF_X:
                value = self._read(regs, insn.src, pc)
                if not is64:
                    if not isinstance(value, Scalar):
                        raise XdpVerifyError(
                            f"32-bit mov cannot copy {_describe(value)}",
                            pc=pc,
                            reason="invalid_alu",
                        )
                    result = Scalar(
                        None
                        if value.value is None
                        else value.value & MASK32
                    )
                else:
                    result = value
            else:
                result = Scalar(insn.imm & mask)
            self._write(regs, insn.dst, result, pc)
            return
        left = self._read(regs, insn.dst, pc)
        if source_bits == BPF_X:
            right = self._read(regs, insn.src, pc)
        else:
            right = Scalar(insn.imm & mask)
        if not isinstance(right, Scalar):
            raise XdpVerifyError(
                f"ALU operand must be a scalar, got {_describe(right)}",
                pc=pc,
                reason="invalid_alu",
            )
        if not isinstance(left, Scalar):
            if not is64 or op not in (BPF_ADD, BPF_SUB):
                raise XdpVerifyError(
                    f"unsupported ALU operation on {_describe(left)}",
                    pc=pc,
                    reason="invalid_alu",
                )
            if right.value is None:
                raise XdpVerifyError(
                    "pointer arithmetic with an unknown scalar is not "
                    "supported",
                    pc=pc,
                    reason="invalid_alu",
                )
            magnitude = right.value
            if magnitude >= 1 << 63:
                magnitude -= 1 << 64
            delta = magnitude if op == BPF_ADD else -magnitude
            result = self._adjust_pointer(left, delta, pc)
            self._write(regs, insn.dst, result, pc)
            return
        if op in (BPF_DIV, BPF_MOD) and (
            right.value is not None and (right.value & mask) == 0
        ):
            raise XdpVerifyError(
                "division by zero",
                pc=pc,
                reason="division_by_zero",
            )
        if left.value is None or right.value is None:
            result = Scalar(None)
        else:
            result = Scalar(
                self._fold_alu(op, left.value, right.value, is64, pc)
            )
        self._write(regs, insn.dst, result, pc)

    def _step_memory(
        self,
        pc: int,
        insn: BpfInstruction,
        regs: list[_RegValue],
        stack: int,
    ) -> int:
        code = insn.code
        cls = code & 0x07
        if (code & 0xE0) != BPF_MEM:
            raise XdpVerifyError(
                f"unsupported memory opcode 0x{code:02x}",
                pc=pc,
                reason="unsupported_opcode",
            )
        size = _SIZE_BYTES.get(code & 0x18)
        if size is None:
            raise XdpVerifyError(
                f"unsupported memory opcode 0x{code:02x}",
                pc=pc,
                reason="unsupported_opcode",
            )
        if cls == BPF_LDX:
            base = self._read(regs, insn.src, pc)
            value = self._mem_read(
                base, insn.off, size, pc, f"r{insn.src}", stack
            )
            self._write(regs, insn.dst, value, pc)
            return stack
        if cls == BPF_STX:
            base = self._read(regs, insn.dst, pc)
            self._read(regs, insn.src, pc)
            return self._mem_write(
                base, insn.off, size, pc, f"r{insn.dst}", stack
            )
        if size == 8:
            raise XdpVerifyError(
                f"unsupported memory opcode 0x{code:02x}",
                pc=pc,
                reason="unsupported_opcode",
            )
        base = self._read(regs, insn.dst, pc)
        return self._mem_write(
            base, insn.off, size, pc, f"r{insn.dst}", stack
        )

    def _step_call(
        self,
        pc: int,
        insn: BpfInstruction,
        regs: list[_RegValue],
        stack: int,
        states: dict[int, _State],
    ) -> None:
        helper = insn.imm & MASK32
        if helper != BPF_FUNC_MAP_LOOKUP_ELEM:
            name = HELPER_NAMES.get(helper, str(helper))
            raise XdpVerifyError(
                f"unsupported helper {name}",
                pc=pc,
                reason="unsupported_helper",
            )
        r1 = self._read(regs, 1, pc)
        r2 = self._read(regs, 2, pc)
        if not isinstance(r1, MapPtr):
            raise XdpVerifyError(
                "map lookup r1 must be a map reference from ld_map, got "
                f"{_describe(r1)}",
                pc=pc,
                reason="invalid_helper_arg",
            )
        if r1.fd is None:
            raise XdpVerifyError(
                "map reference fd differs across paths",
                pc=pc,
                reason="invalid_helper_arg",
            )
        if self.expect_map_fd is not None and r1.fd != self.expect_map_fd:
            raise XdpVerifyError(
                f"references map fd {r1.fd}, expected {self.expect_map_fd}",
                pc=pc,
                reason="unexpected_map_fd",
            )
        if not isinstance(r2, StackPtr):
            raise XdpVerifyError(
                "map lookup key r2 must be a stack pointer, got "
                f"{_describe(r2)}",
                pc=pc,
                reason="invalid_helper_arg",
            )
        if r2.off is None:
            raise XdpVerifyError(
                "map lookup key pointer offset differs across paths",
                pc=pc,
                reason="invalid_helper_arg",
            )
        key_off = r2.off
        if not (-STACK_SIZE <= key_off and key_off + KEY_SIZE <= 0):
            raise XdpVerifyError(
                f"map lookup key pointer offset {key_off} is out of stack "
                "bounds",
                pc=pc,
                reason="invalid_helper_arg",
            )
        if key_off % KEY_SIZE:
            raise XdpVerifyError(
                f"map lookup key pointer offset {key_off} is misaligned",
                pc=pc,
                reason="invalid_helper_arg",
            )
        bits = ((1 << KEY_SIZE) - 1) << (STACK_SIZE + key_off)
        if stack & bits != bits:
            raise XdpVerifyError(
                "map lookup key stack bytes are not initialized",
                pc=pc,
                reason="uninitialized_stack",
            )
        self.helper_calls.append(pc)
        for index in range(1, 6):
            regs[index] = None
        regs[0] = MapValueOrNull()
        self._advance(pc, pc + 1, _State(tuple(regs), stack), states)

    def _step_jump(
        self,
        pc: int,
        insn: BpfInstruction,
        regs: list[_RegValue],
        stack: int,
        states: dict[int, _State],
    ) -> None:
        code = insn.code
        op = code & 0xF0
        source_bits = code & 0x08
        if op == BPF_EXIT:
            r0 = self._read(regs, 0, pc)
            if not isinstance(r0, Scalar):
                raise XdpVerifyError(
                    f"exit value r0 must be a scalar, got {_describe(r0)}",
                    pc=pc,
                    reason="invalid_exit",
                )
            if self.allowed_returns is not None:
                if r0.value is None:
                    raise XdpVerifyError(
                        "cannot prove the exit action is one of the allowed "
                        "XDP actions",
                        pc=pc,
                        reason="unknown_return",
                    )
                if r0.value not in self.allowed_returns:
                    allowed_names = ", ".join(
                        xdp_action_name(item)
                        for item in self.allowed_returns
                    )
                    raise XdpVerifyError(
                        f"exit returns {xdp_action_name(r0.value)} "
                        f"({r0.value}), allowed: {allowed_names}",
                        pc=pc,
                        reason="disallowed_return",
                    )
            self.exit_pcs.append(pc)
            self.exit_actions.append(r0.value)
            return
        if op == BPF_CALL:
            self._step_call(pc, insn, regs, stack, states)
            return
        if op == BPF_JA:
            target = pc + 1 + insn.imm
            self._check_target(target, pc)
            self._add_state(states, target, _State(tuple(regs), stack))
            return
        if op not in _JUMP_OP_NAMES:
            raise XdpVerifyError(
                f"unsupported jump opcode 0x{op:02x}",
                pc=pc,
                reason="unsupported_opcode",
            )
        if source_bits not in (BPF_K, BPF_X):
            raise XdpVerifyError(
                f"unsupported jump source 0x{source_bits:02x}",
                pc=pc,
                reason="unsupported_opcode",
            )
        left = self._read(regs, insn.dst, pc)
        if source_bits == BPF_X:
            right = self._read(regs, insn.src, pc)
        else:
            right = Scalar(insn.imm & MASK64)
        target = pc + 1 + insn.off
        self._check_target(target, pc)
        taken: bool | None = None
        if (
            isinstance(left, Scalar)
            and left.value is not None
            and isinstance(right, Scalar)
            and right.value is not None
        ):
            taken = _jump_taken(
                op, left.value & MASK64, right.value & MASK64
            )
        taken_value, fallthrough_value = self._branch_values(
            left, op, right
        )
        if taken is not False:
            taken_regs = list(regs)
            taken_regs[insn.dst] = taken_value
            self._add_state(
                states, target, _State(tuple(taken_regs), stack)
            )
        if taken is not True:
            fall_regs = list(regs)
            fall_regs[insn.dst] = fallthrough_value
            self._advance(
                pc, pc + 1, _State(tuple(fall_regs), stack), states
            )


def _check_int(name: str, value: int, minimum: int | None = None) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an integer, got {value!r}")
    if minimum is not None and value < minimum:
        raise ValueError(
            f"{name} must be >= {minimum}, got {value!r}"
        )
    return value


def _coerce_program(
    program: bytes
    | bytearray
    | Sequence[BpfInstruction]
    | XdpVerdictProgram,
) -> list[BpfInstruction]:
    if isinstance(program, XdpVerdictProgram):
        return list(program.instructions)
    if isinstance(program, (bytes, bytearray)):
        try:
            return unpack_program(bytes(program))
        except ValueError as exc:
            raise XdpVerifyError(
                str(exc), reason="malformed_program"
            ) from exc
    if isinstance(program, (str, memoryview, dict, int)):
        raise ValueError(
            f"unsupported program type {type(program).__name__}"
        )
    try:
        items = list(program)
    except TypeError:
        raise ValueError(
            f"unsupported program type {type(program).__name__}"
        ) from None
    for index, insn in enumerate(items):
        if not isinstance(insn, BpfInstruction):
            raise ValueError(
                f"instruction {index} is not a BpfInstruction: "
                f"{type(insn).__name__}"
            )
    return items


def verify_xdp_program(
    program: bytes
    | bytearray
    | Sequence[BpfInstruction]
    | XdpVerdictProgram,
    *,
    value_size: int = VERDICT_VALUE_SIZE,
    allowed_returns: Sequence[int | XdpAction] | None = None,
    max_insns: int = BPF_MAXINSNS,
    expect_map_fd: int | None = None,
) -> XdpVerifyResult:
    """Statically verify an eBPF XDP program over the verdict subset.

    ``program`` is raw instruction bytes, a sequence of
    :class:`~firebreak.xdpprogram.BpfInstruction`, or an
    :class:`~firebreak.xdpprogram.XdpVerdictProgram`. ``value_size`` is the
    map value size used for map-value bounds checks. ``allowed_returns``,
    when given, requires every reachable ``exit`` to provably return one of
    those XDP action codes. ``expect_map_fd`` requires every ``ld_map``
    reference (and the helper call's ``r1``) to use that map fd. Raises
    :class:`XdpVerifyError` on the first violation.
    """
    _check_int("value_size", value_size, minimum=1)
    _check_int("max_insns", max_insns, minimum=1)
    if expect_map_fd is not None:
        _check_int("expect_map_fd", expect_map_fd, minimum=0)
    allowed: tuple[int, ...] | None = None
    if allowed_returns is not None:
        codes: list[int] = []
        for item in allowed_returns:
            code = int(item) if isinstance(item, XdpAction) else item
            _check_int("allowed return", code, minimum=0)
            if code > MASK32:
                raise ValueError(
                    f"allowed return {code} does not fit in an unsigned "
                    "32-bit XDP action code"
                )
            if code not in codes:
                codes.append(code)
        if not codes:
            raise ValueError("allowed_returns must not be empty")
        allowed = tuple(codes)
    insns = _coerce_program(program)
    if not insns:
        raise XdpVerifyError(
            "program must contain at least one instruction",
            reason="empty_program",
        )
    verifier = _ProgramVerifier(
        insns,
        value_size=value_size,
        allowed_returns=allowed,
        max_insns=max_insns,
        expect_map_fd=expect_map_fd,
    )
    return verifier.verify()


def verify_verdict_program(
    program: bytes
    | bytearray
    | Sequence[BpfInstruction]
    | XdpVerdictProgram,
    *,
    value_size: int = VERDICT_VALUE_SIZE,
    max_insns: int = BPF_MAXINSNS,
    expect_map_fd: int | None = None,
) -> XdpVerifyResult:
    """Verify a verdict program with the fail-closed return contract.

    Every reachable ``exit`` must provably return ``XDP_DROP`` or
    ``XDP_PASS``; anything else (including an unknown scalar) is rejected.
    """
    return verify_xdp_program(
        program,
        value_size=value_size,
        allowed_returns=VERDICT_ALLOWED_RETURNS,
        max_insns=max_insns,
        expect_map_fd=expect_map_fd,
    )
