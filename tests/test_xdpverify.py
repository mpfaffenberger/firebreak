"""Tests for the static eBPF XDP verdict program verifier."""

from __future__ import annotations

import json

import pytest

from firebreak.cli import format_xdp_verify_lines, main
from firebreak.xdpaction import XdpAction
from firebreak.xdpload import describe_xdp_program_load, load_xdp_program
from firebreak.xdpprogram import (
    BPF_ADD,
    BPF_ALU,
    BPF_ALU64,
    BPF_AND,
    BPF_ARSH,
    BPF_CALL,
    BPF_DIV,
    BPF_DW,
    BPF_EXIT,
    BPF_FUNC_MAP_LOOKUP_ELEM,
    BPF_IMM,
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
    BPF_W,
    BPF_X,
    BPF_XOR,
    VERDICT_VALUE_SIZE,
    BpfInstruction,
    build_verdict_program,
    pack_program,
)
from firebreak.xdpverify import (
    VERDICT_ALLOWED_RETURNS,
    XdpVerifyError,
    XdpVerifyResult,
    parse_xdp_action_list,
    verify_verdict_program,
    verify_xdp_program,
    xdp_action_name,
)
from tests.test_bpfexec import Closer, FakeKernel


def _insn(code, dst=0, src=0, off=0, imm=0):
    return BpfInstruction(
        code=code, dst=dst, src=src, off=off, imm=imm
    )


def _mov_imm(dst, imm, bits=64):
    cls = BPF_ALU64 if bits == 64 else BPF_ALU
    return _insn(cls | BPF_MOV | BPF_K, dst=dst, imm=imm)


def _mov_reg(dst, src, bits=64):
    cls = BPF_ALU64 if bits == 64 else BPF_ALU
    return _insn(cls | BPF_MOV | BPF_X, dst=dst, src=src)


def _alu_imm(op, dst, imm, bits=64):
    cls = BPF_ALU64 if bits == 64 else BPF_ALU
    return _insn(cls | op | BPF_K, dst=dst, imm=imm)


def _alu_reg(op, dst, src, bits=64):
    cls = BPF_ALU64 if bits == 64 else BPF_ALU
    return _insn(cls | op | BPF_X, dst=dst, src=src)


def _s32(value):
    value &= 0xFFFFFFFF
    return value - 0x100000000 if value >= 0x80000000 else value


def _ld_map(dst, fd):
    return [
        _insn(
            BPF_LD | BPF_DW | BPF_IMM,
            dst=dst,
            src=BPF_PSEUDO_MAP_FD,
            imm=fd,
        ),
        _insn(0),
    ]


def _lddw(dst, value):
    return [
        _insn(BPF_LD | BPF_DW | BPF_IMM, dst=dst, imm=_s32(value)),
        _insn(0, imm=_s32(value >> 32)),
    ]


def _ldx(size, dst, src, off):
    return _insn(BPF_LDX | size | BPF_MEM, dst=dst, src=src, off=off)


def _stx(size, dst, src, off):
    return _insn(BPF_STX | size | BPF_MEM, dst=dst, src=src, off=off)


def _stw(dst, off, imm, size=BPF_W):
    return _insn(BPF_ST | size | BPF_MEM, dst=dst, off=off, imm=imm)


def _jeq(dst, imm, off, op=BPF_JEQ):
    return _insn(BPF_JMP | op | BPF_K, dst=dst, imm=imm, off=off)


def _ja(off):
    return _insn(BPF_JMP | BPF_JA, imm=off)


def _call(helper=BPF_FUNC_MAP_LOOKUP_ELEM):
    return _insn(BPF_JMP | BPF_CALL, imm=helper)


def _exit():
    return _insn(BPF_JMP | BPF_EXIT)


def _lookup_program(map_fd, key_off=-4):
    return _ld_map(1, map_fd) + [
        _mov_reg(2, 10),
        _alu_imm(BPF_ADD, 2, key_off),
        _stw(10, -4, 0),
        _call(),
    ]


def _verify_error(program, **kwargs):
    with pytest.raises(XdpVerifyError) as excinfo:
        verify_xdp_program(program, **kwargs)
    return excinfo.value


def test_verdict_program_verifies():
    program = build_verdict_program(map_fd=7, map_slots=64, generation=9)
    result = verify_verdict_program(program)
    assert isinstance(result, XdpVerifyResult)
    assert result.verified is True
    assert result.insn_count == len(program.instructions) == 23
    assert result.exit_pcs == (20, 22)
    assert result.exit_actions == (1, 2)
    assert result.helper_calls == (10,)
    assert result.map_fds == (7,)
    assert result.stack_bytes == 4
    assert result.value_size == VERDICT_VALUE_SIZE == 16
    assert result.reachable_insns == tuple(range(23))
    assert result.unreachable_insns == ()
    document = result.to_dict()
    assert document["verified"] is True
    assert document["program_size"] == 184
    assert document["exit_action_names"] == ["XDP_DROP", "XDP_PASS"]
    assert document["reachable_insn_count"] == 23
    assert document["unreachable_insn_count"] == 0
    assert document["exit_count"] == 2
    assert document["map_fds"] == [7]
    assert document["helper_calls"] == [10]
    assert document["stack_bytes"] == 4

    assert verify_verdict_program(program.program) == result
    assert verify_verdict_program(list(program.instructions)) == result
    converted = verify_xdp_program(
        bytearray(program.program),
        allowed_returns=VERDICT_ALLOWED_RETURNS,
    )
    assert converted == result
    assert verify_verdict_program(program, expect_map_fd=7) == result

    error = _verify_error(program, expect_map_fd=8)
    assert error.reason == "unexpected_map_fd"
    assert "references map fd 7, expected 8" in str(error)
    assert VERDICT_ALLOWED_RETURNS == (1, 2)


@pytest.mark.parametrize("map_fd", [0, 1, 7, 1023])
@pytest.mark.parametrize("map_slots", [1, 2, 16, 256, 65536])
@pytest.mark.parametrize("generation", [0, 1, 7, 0x7FFFFFFF])
def test_verdict_program_verifies_for_map_parameters(
    map_fd, map_slots, generation
):
    program = build_verdict_program(
        map_fd=map_fd, map_slots=map_slots, generation=generation
    )
    result = verify_verdict_program(program)
    assert result.exit_actions == (1, 2)
    assert result.map_fds == (map_fd,)
    assert result.helper_calls == (10,)
    assert result.stack_bytes == 4


def test_accepts_minimal_and_folded_programs():
    result = verify_verdict_program([_mov_imm(0, 2), _exit()])
    assert result.insn_count == 2
    assert result.reachable_insns == (0, 1)
    assert result.unreachable_insns == ()
    assert result.exit_pcs == (1,)
    assert result.exit_actions == (2,)
    assert result.helper_calls == ()
    assert result.map_fds == ()
    assert result.stack_bytes == 0

    only_drop = verify_xdp_program(
        [_mov_imm(0, 1), _exit()], allowed_returns=[XdpAction.DROP]
    )
    assert only_drop.exit_actions == (1,)

    wide = _lddw(0, 0x1_0000_0002) + [_exit()]
    result = verify_xdp_program(wide)
    assert result.exit_actions == (0x100000002,)
    assert result.reachable_insns == (0, 1, 2)
    error = _verify_error(
        wide, allowed_returns=VERDICT_ALLOWED_RETURNS
    )
    assert error.reason == "disallowed_return"

    tx_program = [_mov_imm(0, 3), _exit()]
    error = _verify_error(tx_program, allowed_returns=VERDICT_ALLOWED_RETURNS)
    assert error.reason == "disallowed_return"
    assert error.pc == 1
    assert "XDP_TX" in str(error)
    assert verify_xdp_program(
        tx_program, allowed_returns=(3,)
    ).exit_actions == (3,)

    jump = [_ja(1), _mov_imm(0, 1), _mov_imm(0, 2), _exit()]
    result = verify_verdict_program(jump)
    assert result.unreachable_insns == (1,)
    assert result.reachable_insns == (0, 2, 3)
    assert result.exit_pcs == (3,)
    assert result.exit_actions == (2,)

    folded = [
        _mov_imm(1, 5),
        _jeq(1, 5, 1),
        _mov_imm(0, 1),
        _mov_imm(0, 2),
        _exit(),
    ]
    result = verify_verdict_program(folded)
    assert result.unreachable_insns == (2,)
    assert result.exit_actions == (2,)

    reg_branch = [
        _mov_imm(1, 5),
        _mov_imm(2, 5),
        _insn(BPF_JMP | BPF_JEQ | BPF_X, dst=1, src=2, off=1),
        _mov_imm(0, 1),
        _mov_imm(0, 2),
        _exit(),
    ]
    result = verify_verdict_program(reg_branch)
    assert result.unreachable_insns == (3,)
    assert result.exit_actions == (2,)

    unknown_branch = [
        _ldx(BPF_W, 1, 1, 8),
        _mov_imm(2, 4),
        _jeq(1, 0, 2, op=BPF_JNE),
        _mov_imm(0, 1),
        _exit(),
        _mov_imm(0, 2),
        _exit(),
    ]
    result = verify_verdict_program(unknown_branch)
    assert result.unreachable_insns == ()
    assert result.exit_pcs == (4, 6)
    assert result.exit_actions == (1, 2)


def test_folds_alu_operations():
    result = verify_verdict_program(
        [
            _mov_imm(0, 1),
            _alu_imm(BPF_ADD, 0, 2),
            _alu_imm(BPF_MUL, 0, 3),
            _alu_imm(BPF_SUB, 0, 5),
            _alu_imm(BPF_AND, 0, 7),
            _alu_imm(BPF_RSH, 0, 1),
            _exit(),
        ]
    )
    assert result.exit_actions == (2,)

    result = verify_verdict_program(
        [
            _mov_imm(0, 0x10),
            _alu_imm(BPF_OR, 0, 0x02),
            _alu_imm(BPF_XOR, 0, 0x10),
            _alu_imm(BPF_LSH, 0, 2),
            _alu_imm(BPF_DIV, 0, 2),
            _alu_imm(BPF_MOD, 0, 3),
            _alu_imm(BPF_ADD, 0, 1),
            _alu_imm(BPF_ARSH, 0, 1),
            _alu_imm(BPF_ADD, 0, 1),
            _exit(),
        ]
    )
    assert result.exit_actions == (2,)

    neg64 = [
        _mov_imm(0, -2),
        _insn(BPF_ALU64 | BPF_NEG, dst=0),
        _exit(),
    ]
    assert verify_verdict_program(neg64).exit_actions == (2,)
    neg32 = [
        _mov_imm(0, -2, bits=32),
        _insn(BPF_ALU | BPF_NEG, dst=0),
        _exit(),
    ]
    assert verify_verdict_program(neg32).exit_actions == (2,)

    move32 = [_mov_imm(0, -1, bits=32), _exit()]
    result = verify_xdp_program(move32, allowed_returns=(0xFFFFFFFF,))
    assert result.exit_actions == (0xFFFFFFFF,)

    copied = [
        _mov_imm(1, 2, bits=32),
        _mov_reg(0, 1, bits=32),
        _exit(),
    ]
    assert verify_verdict_program(copied).exit_actions == (2,)

    right_reg = [
        _mov_imm(1, 6),
        _mov_imm(2, 2),
        _alu_reg(BPF_DIV, 1, 2),
        _mov_reg(0, 1),
        _exit(),
    ]
    assert verify_xdp_program(right_reg).exit_actions == (3,)
    assert _verify_error(
        right_reg, allowed_returns=(1, 2)
    ).reason == "disallowed_return"


def test_stack_store_load_round_trip_verifies():
    insns = [
        _mov_reg(2, 10),
        _alu_imm(BPF_ADD, 2, -8),
        _mov_imm(3, 7),
        _stx(BPF_DW, 2, 3, 0),
        _ldx(BPF_DW, 4, 2, 0),
        _alu_imm(BPF_ADD, 2, 8),
        _ldx(BPF_W, 4, 2, -8),
        _mov_imm(0, 2),
        _exit(),
    ]
    result = verify_verdict_program(insns)
    assert result.exit_actions == (2,)
    assert result.stack_bytes == 8
    assert result.unreachable_insns == ()


def test_lookup_program_with_mixed_exit_values():
    insns = _lookup_program(3) + [
        _jeq(0, 0, 2),
        _ldx(BPF_W, 0, 0, 0),
        _exit(),
        _mov_imm(0, 1),
        _exit(),
    ]
    result = verify_xdp_program(insns)
    assert result.exit_pcs == (8, 10)
    assert result.exit_actions == (None, 1)
    assert result.to_dict()["exit_action_names"] == [None, "XDP_DROP"]
    assert result.helper_calls == (5,)
    assert result.map_fds == (3,)
    assert result.stack_bytes == 4
    error = _verify_error(insns, allowed_returns=VERDICT_ALLOWED_RETURNS)
    assert error.reason == "unknown_return"
    assert error.pc == 8


def test_map_value_write_after_null_check_verifies():
    insns = _lookup_program(5) + [
        _jeq(0, 0, 3),
        _stw(0, 4, 9),
        _mov_imm(0, 2),
        _exit(),
        _mov_imm(0, 1),
        _exit(),
    ]
    result = verify_verdict_program(insns)
    assert result.exit_pcs == (9, 11)
    assert result.exit_actions == (2, 1)
    assert result.helper_calls == (5,)
    assert result.map_fds == (5,)
    assert result.stack_bytes == 4


def test_rejects_structural_problems():
    error = _verify_error([])
    assert error.reason == "empty_program"
    assert error.pc is None
    error = _verify_error(b"")
    assert error.reason == "malformed_program"
    error = _verify_error(b"\x95\x00\x00")
    assert error.reason == "malformed_program"
    error = _verify_error(build_verdict_program(), max_insns=10)
    assert error.reason == "too_many_instructions"
    assert error.pc is None
    assert "23 instructions, max 10" in str(error)

    truncated = [
        _insn(BPF_LD | BPF_DW | BPF_IMM, dst=1, src=BPF_PSEUDO_MAP_FD)
    ]
    error = _verify_error(truncated)
    assert error.reason == "truncated_ldimm64"
    assert error.pc == 0

    bad_high = [
        _insn(BPF_LD | BPF_DW | BPF_IMM, dst=1, imm=5),
        _mov_imm(0, 2),
        _exit(),
    ]
    error = _verify_error(bad_high)
    assert error.reason == "bad_ldimm64"
    assert error.pc == 0

    map_high = [
        _insn(
            BPF_LD | BPF_DW | BPF_IMM,
            dst=1,
            src=BPF_PSEUDO_MAP_FD,
            imm=0,
        ),
        _insn(0, imm=5),
        _mov_imm(0, 2),
        _exit(),
    ]
    error = _verify_error(map_high)
    assert error.reason == "bad_ldimm64"

    neg_fd = [
        _insn(
            BPF_LD | BPF_DW | BPF_IMM,
            dst=1,
            src=BPF_PSEUDO_MAP_FD,
            imm=-1,
        ),
        _insn(0),
        _mov_imm(0, 2),
        _exit(),
    ]
    error = _verify_error(neg_fd)
    assert error.reason == "bad_map_fd"
    assert "negative map fd -1" in str(error)

    bad_src = [
        _insn(BPF_LD | BPF_DW | BPF_IMM, dst=1, src=2, imm=0),
        _insn(0),
        _exit(),
    ]
    error = _verify_error(bad_src)
    assert error.reason == "unsupported_opcode"

    error = _verify_error([_insn(0x06, dst=1), _exit()])
    assert error.reason == "unsupported_opcode"
    error = _verify_error([_insn(0x20), _exit()])
    assert error.reason == "unsupported_opcode"
    assert "unsupported load opcode" in str(error)
    error = _verify_error([_insn(0x21, dst=0, src=1), _exit()])
    assert error.reason == "unsupported_opcode"
    assert "unsupported memory opcode" in str(error)
    error = _verify_error([_insn(0x1A, dst=10, off=-8), _exit()])
    assert error.reason == "unsupported_opcode"
    error = _verify_error([_insn(BPF_ALU64 | 0xD0, dst=0, imm=16), _exit()])
    assert error.reason == "unsupported_opcode"
    assert "unsupported ALU opcode" in str(error)
    error = _verify_error([_insn(BPF_JMP | 0xE0, dst=1), _exit()])
    assert error.reason == "unsupported_opcode"
    assert "unsupported jump opcode" in str(error)
    error = _verify_error([_insn(BPF_ALU64 | BPF_MOV | BPF_K, dst=11, imm=1)])
    assert error.reason == "invalid_register"
    assert "r11" in str(error)


def test_rejects_register_and_stack_errors():
    error = _verify_error([_mov_reg(0, 2), _exit()])
    assert error.reason == "uninitialized_register"
    assert error.pc == 0
    assert "r2" in str(error)
    error = _verify_error([_exit()])
    assert error.reason == "uninitialized_register"
    assert error.pc == 0
    error = _verify_error([_mov_imm(10, 1), _exit()])
    assert error.reason == "write_framepointer"
    error = _verify_error(
        [_mov_imm(1, 123), _ldx(BPF_W, 0, 1, 0), _exit()]
    )
    assert error.reason == "invalid_memory_access"
    assert error.pc == 1
    error = _verify_error([_ldx(BPF_W, 0, 1, 24), _exit()])
    assert error.reason == "out_of_bounds_ctx"
    error = _verify_error([_ldx(BPF_W, 0, 1, -4), _exit()])
    assert error.reason == "out_of_bounds_ctx"
    error = _verify_error(
        [_ldx(BPF_W, 0, 1, 2), _mov_imm(0, 2), _exit()]
    )
    assert error.reason == "misaligned_access"
    assert error.pc == 0
    error = _verify_error([_stw(1, 0, 0), _mov_imm(0, 2), _exit()])
    assert error.reason == "ctx_write"
    error = _verify_error(
        [_ldx(BPF_W, 0, 10, -4), _mov_imm(0, 2), _exit()]
    )
    assert error.reason == "uninitialized_stack"
    error = _verify_error(
        [_ldx(BPF_W, 0, 10, -520), _mov_imm(0, 2), _exit()]
    )
    assert error.reason == "out_of_bounds_stack"
    error = _verify_error(
        [_ldx(BPF_W, 0, 10, 0), _mov_imm(0, 2), _exit()]
    )
    assert error.reason == "out_of_bounds_stack"
    error = _verify_error([_stw(10, -5, 1), _mov_imm(0, 2), _exit()])
    assert error.reason == "misaligned_access"
    error = _verify_error(
        [
            _stw(10, -4, 1),
            _ldx(BPF_W, 0, 10, -8),
            _mov_imm(0, 2),
            _exit(),
        ]
    )
    assert error.reason == "uninitialized_stack"
    assert error.pc == 1
    error = _verify_error(
        [_mov_reg(2, 10), _alu_imm(BPF_ADD, 2, -516), _exit()]
    )
    assert error.reason == "invalid_pointer"
    error = _verify_error(
        [_mov_reg(2, 10), _alu_imm(BPF_SUB, 2, 513), _exit()]
    )
    assert error.reason == "invalid_pointer"
    error = _verify_error(
        [
            _mov_reg(2, 10),
            _alu_imm(BPF_ADD, 2, -512),
            _alu_imm(BPF_ADD, 2, -1),
            _exit(),
        ]
    )
    assert error.reason == "invalid_pointer"
    error = _verify_error(
        [
            _mov_reg(2, 10),
            _ldx(BPF_W, 3, 1, 8),
            _alu_reg(BPF_ADD, 2, 3),
            _exit(),
        ]
    )
    assert error.reason == "invalid_alu"
    assert "unknown scalar" in str(error)
    assert error.pc == 2
    error = _verify_error([_mov_reg(0, 10), _exit()])
    assert error.reason == "invalid_exit"
    assert error.pc == 1
    error = _verify_error(
        [_mov_reg(2, 10), _mov_reg(0, 2, bits=32), _exit()]
    )
    assert error.reason == "invalid_alu"
    assert error.pc == 1
    error = _verify_error(
        [_mov_reg(2, 10), _alu_imm(BPF_MUL, 2, 2), _exit()]
    )
    assert error.reason == "invalid_alu"
    assert error.pc == 1
    error = _verify_error(
        [_mov_imm(0, 5), _alu_imm(BPF_DIV, 0, 0), _exit()]
    )
    assert error.reason == "division_by_zero"
    error = _verify_error(
        [_mov_imm(0, 5), _alu_imm(BPF_MOD, 0, 0), _exit()]
    )
    assert error.reason == "division_by_zero"
    error = _verify_error([_alu_imm(BPF_ADD, 10, -8), _exit()])
    assert error.reason == "write_framepointer"


def test_rejects_map_and_helper_errors():
    error = _verify_error(
        _lookup_program(4)
        + [_ldx(BPF_W, 3, 0, 0), _mov_imm(0, 2), _exit()],
        allowed_returns=VERDICT_ALLOWED_RETURNS,
    )
    assert error.reason == "null_pointer"
    assert error.pc == 6

    unchecked = _lookup_program(4) + [
        _stw(0, 0, 0),
        _mov_imm(0, 1),
        _exit(),
    ]
    error = _verify_error(unchecked)
    assert error.reason == "null_pointer"
    assert error.pc == 6

    checked = _lookup_program(4) + [
        _jeq(0, 0, 3),
        _ldx(BPF_W, 3, 0, 16),
        _mov_imm(0, 2),
        _exit(),
        _mov_imm(0, 1),
        _exit(),
    ]
    error = _verify_error(
        checked, allowed_returns=VERDICT_ALLOWED_RETURNS
    )
    assert error.reason == "out_of_bounds_map_value"
    assert error.pc == 7

    misaligned = _lookup_program(4) + [
        _jeq(0, 0, 3),
        _ldx(BPF_W, 3, 0, 2),
        _mov_imm(0, 2),
        _exit(),
        _mov_imm(0, 1),
        _exit(),
    ]
    error = _verify_error(
        misaligned, allowed_returns=VERDICT_ALLOWED_RETURNS
    )
    assert error.reason == "misaligned_access"
    assert error.pc == 7

    moved = _lookup_program(4) + [
        _jeq(0, 0, 3),
        _mov_reg(9, 0),
        _alu_imm(BPF_ADD, 9, 20),
        _mov_imm(0, 2),
        _exit(),
        _mov_imm(0, 1),
        _exit(),
    ]
    error = _verify_error(moved)
    assert error.reason == "invalid_pointer"
    assert error.pc == 8

    sized = _lookup_program(4) + [
        _jeq(0, 0, 3),
        _ldx(BPF_W, 3, 0, 8),
        _mov_imm(0, 2),
        _exit(),
        _mov_imm(0, 1),
        _exit(),
    ]
    assert verify_verdict_program(sized).exit_actions == (2, 1)
    error = _verify_error(
        sized, value_size=8, allowed_returns=VERDICT_ALLOWED_RETURNS
    )
    assert error.reason == "out_of_bounds_map_value"
    assert error.pc == 7

    error = _verify_error(
        _ld_map(1, 4)
        + [_ldx(BPF_W, 3, 1, 0), _mov_imm(0, 2), _exit()]
    )
    assert error.reason == "invalid_memory_access"
    assert error.pc == 2

    no_key = _ld_map(1, 4) + [
        _mov_reg(2, 10),
        _alu_imm(BPF_ADD, 2, -4),
        _call(),
        _mov_imm(0, 1),
        _exit(),
    ]
    error = _verify_error(no_key)
    assert error.reason == "uninitialized_stack"
    assert error.pc == 4

    misaligned_key = _ld_map(1, 4) + [
        _mov_reg(2, 10),
        _alu_imm(BPF_ADD, 2, -6),
        _stw(10, -8, 0),
        _stw(10, -4, 0),
        _call(),
        _mov_imm(0, 1),
        _exit(),
    ]
    error = _verify_error(misaligned_key)
    assert error.reason == "invalid_helper_arg"
    assert "misaligned" in str(error)
    assert error.pc == 6

    high_key = _ld_map(1, 4) + [
        _mov_reg(2, 10),
        _stw(10, -4, 0),
        _call(),
        _mov_imm(0, 1),
        _exit(),
    ]
    error = _verify_error(high_key)
    assert error.reason == "invalid_helper_arg"
    assert error.pc == 4

    bad_r1 = [
        _mov_imm(1, 5),
        _mov_reg(2, 10),
        _alu_imm(BPF_ADD, 2, -4),
        _stw(10, -4, 0),
        _call(),
        _mov_imm(0, 1),
        _exit(),
    ]
    error = _verify_error(bad_r1)
    assert error.reason == "invalid_helper_arg"
    assert error.pc == 4
    assert "r1 must be a map reference" in str(error)

    bad_r2 = _ld_map(1, 4) + [
        _mov_imm(2, 0),
        _call(),
        _mov_imm(0, 1),
        _exit(),
    ]
    error = _verify_error(bad_r2)
    assert error.reason == "invalid_helper_arg"
    assert error.pc == 3
    assert "r2 must be a stack pointer" in str(error)

    bad_helper = _verify_error([_call(2)])
    assert bad_helper.reason == "unsupported_helper"
    assert bad_helper.pc == 0

    clobbered = _lookup_program(4) + [
        _mov_reg(3, 1),
        _mov_imm(0, 1),
        _exit(),
    ]
    error = _verify_error(clobbered)
    assert error.reason == "uninitialized_register"
    assert error.pc == 6
    assert "r1" in str(error)


def test_rejects_control_flow_and_exit_errors():
    error = _verify_error([_ja(-1), _exit()])
    assert error.reason == "loop"
    assert error.pc == 0
    error = _verify_error([_jeq(1, 0, -1), _mov_imm(0, 2), _exit()])
    assert error.reason == "loop"
    assert "loops are not supported" in str(error)
    error = _verify_error([_ja(5), _exit()])
    assert error.reason == "bad_jump"
    assert "out of range" in str(error)
    error = _verify_error(
        [
            _ja(1),
            _insn(BPF_LD | BPF_DW | BPF_IMM, dst=0, imm=2),
            _insn(0),
            _exit(),
        ]
    )
    assert error.reason == "bad_jump"
    assert "second slot" in str(error)
    error = _verify_error([_mov_imm(0, 2)])
    assert error.reason == "no_exit"
    assert error.pc == 0
    error = _verify_error([_mov_imm(0, 2), _mov_imm(1, 1)])
    assert error.reason == "no_exit"
    assert error.pc == 1
    error = _verify_error(_ld_map(1, 4) + [_mov_reg(0, 1), _exit()])
    assert error.reason == "invalid_exit"
    assert error.pc == 3
    error = _verify_error(
        [_ldx(BPF_W, 0, 1, 8), _exit()], allowed_returns=(1, 2)
    )
    assert error.reason == "unknown_return"
    assert error.pc == 1
    assert verify_xdp_program([_ldx(BPF_W, 0, 1, 8), _exit()]).exit_actions == (
        None,
    )


def test_argument_validation_and_action_list():
    program = build_verdict_program(map_fd=1, map_slots=4)
    with pytest.raises(ValueError):
        verify_verdict_program(program, value_size=0)
    with pytest.raises(ValueError):
        verify_verdict_program(program, value_size=True)
    with pytest.raises(ValueError):
        verify_verdict_program(program, value_size="16")
    with pytest.raises(ValueError):
        verify_verdict_program(program, max_insns=0)
    with pytest.raises(ValueError):
        verify_verdict_program(program, max_insns=True)
    with pytest.raises(ValueError):
        verify_verdict_program(program, expect_map_fd=-1)
    with pytest.raises(ValueError):
        verify_xdp_program(program, allowed_returns=[])
    with pytest.raises(ValueError):
        verify_xdp_program(program, allowed_returns=(1 << 32,))
    with pytest.raises(ValueError):
        verify_xdp_program(program, allowed_returns=("drop",))
    with pytest.raises(ValueError):
        verify_xdp_program("not-a-program")
    with pytest.raises(ValueError):
        verify_xdp_program(123)
    with pytest.raises(ValueError):
        verify_xdp_program([1, 2])
    result = verify_xdp_program(
        [_mov_imm(0, 2), _exit()], allowed_returns=[XdpAction.PASS]
    )
    assert result.exit_actions == (2,)

    assert parse_xdp_action_list("pass,drop") == (2, 1)
    assert parse_xdp_action_list("XDP_TX, 4, pass, 2") == (3, 4, 2)
    assert parse_xdp_action_list("redirect") == (4,)
    assert parse_xdp_action_list("aborted") == (0,)
    assert parse_xdp_action_list("0x1") == (1,)
    for bad in ("", " ", "bogus", "pass,,drop", "-1", "pass,"):
        with pytest.raises(ValueError):
            parse_xdp_action_list(bad)
    with pytest.raises(ValueError):
        parse_xdp_action_list(2)
    assert xdp_action_name(1) == "XDP_DROP"
    assert xdp_action_name(2) == "XDP_PASS"
    assert xdp_action_name(99) == "XDP_99"
    error = _verify_error([_exit()])
    as_dict = error.to_dict()
    assert as_dict["pc"] == 0
    assert as_dict["reason"] == "uninitialized_register"
    assert str(error).startswith("pc 0:")
    assert as_dict["message"] == str(error)


def test_cli_xdp_verify_text_and_json(capsys):
    rc = main(
        [
            "xdp-verify",
            "--map-fd",
            "7",
            "--map-slots",
            "64",
            "--generation",
            "9",
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    assert (
        "XDP program verified: 23 instructions (184 bytes)" in captured.out
    )
    assert (
        "source: generated standard verdict program" in captured.out
    )
    assert "reachable instructions: 23 of 23" in captured.out
    assert "exits: 2" in captured.out
    assert "pc 0020 -> XDP_DROP (1)" in captured.out
    assert "pc 0022 -> XDP_PASS (2)" in captured.out
    assert "helper calls: map_lookup at pc 0010" in captured.out
    assert "map fds: 7" in captured.out
    assert "stack bytes initialized: 4" in captured.out

    rc = main(
        [
            "xdp-verify",
            "--map-fd",
            "7",
            "--map-slots",
            "64",
            "--generation",
            "9",
            "--json",
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    document = json.loads(captured.out)
    assert document["verified"] is True
    assert document["insn_count"] == 23
    assert document["map_fds"] == [7]
    assert document["exit_actions"] == [1, 2]
    assert document["exit_action_names"] == ["XDP_DROP", "XDP_PASS"]
    assert document["helper_calls"] == [10]
    assert document["stack_bytes"] == 4
    assert document["source"] == "generated standard verdict program"
    lines = format_xdp_verify_lines(document)
    assert lines[0].startswith("XDP program verified:")
    assert lines[1] == "  source: generated standard verdict program"


def test_cli_xdp_verify_program_file(tmp_path, capsys):
    path = tmp_path / "verdict.bin"
    assert main(["xdp-program", "--map-fd", "5", "--output", str(path)]) == 0
    capsys.readouterr()
    assert main(["xdp-verify", "--program", str(path)]) == 0
    captured = capsys.readouterr()
    assert "map fds: 5" in captured.out
    assert f"source: {path}" in captured.out
    rc = main(
        [
            "xdp-verify",
            "--program",
            str(path),
            "--expect-map-fd",
            "5",
            "--json",
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    document = json.loads(captured.out)
    assert document["map_fds"] == [5]
    assert document["source"] == str(path)
    assert document["exit_actions"] == [1, 2]
    assert main(
        ["xdp-verify", "--program", str(path), "--expect-map-fd", "6"]
    ) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "references map fd 5, expected 6" in captured.err

    tx_path = tmp_path / "tx.bin"
    tx_path.write_bytes(pack_program([_mov_imm(0, 3), _exit()]))
    assert main(["xdp-verify", "--program", str(tx_path)]) == 2
    assert "XDP_TX (3)" in capsys.readouterr().err
    assert main(
        ["xdp-verify", "--program", str(tx_path), "--allow-return", "tx"]
    ) == 0
    assert "XDP_TX (3)" in capsys.readouterr().out
    rc = main(
        [
            "xdp-verify",
            "--program",
            str(tx_path),
            "--allow-return",
            "any",
            "--json",
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert json.loads(captured.out)["exit_actions"] == [3]


def test_cli_xdp_verify_errors(tmp_path, capsys):
    missing = tmp_path / "missing.bin"
    assert main(["xdp-verify", "--program", str(missing)]) == 1
    captured = capsys.readouterr()
    assert "cannot read program file" in captured.err
    empty = tmp_path / "empty.bin"
    empty.write_bytes(b"")
    assert main(["xdp-verify", "--program", str(empty)]) == 2
    assert "error:" in capsys.readouterr().err
    truncated = tmp_path / "truncated.bin"
    truncated.write_bytes(b"\x95\x00\x00")
    assert main(["xdp-verify", "--program", str(truncated)]) == 2
    assert "error:" in capsys.readouterr().err
    assert main(["xdp-verify", "--max-insns", "8"]) == 2
    assert "23 instructions, max 8" in capsys.readouterr().err
    assert main(["xdp-verify", "--map-slots", "100"]) == 2
    assert "error:" in capsys.readouterr().err
    assert main(["xdp-verify", "--allow-return", "bogus"]) == 2
    assert "unknown XDP action" in capsys.readouterr().err
    with pytest.raises(SystemExit):
        main(["xdp-verify", "--map-fd", "-1"])
    assert "non-negative" in capsys.readouterr().err
    with pytest.raises(SystemExit):
        main(["xdp-verify", "--value-size", "0"])
    with pytest.raises(SystemExit):
        main(["xdp-verify", "--max-insns", "-1"])


def test_xdp_load_verify_option():
    plain = describe_xdp_program_load(map_slots=32, generation=4)
    assert "verification" not in plain
    assert plain["generation"] == 4

    checked = describe_xdp_program_load(
        map_slots=32, generation=4, verify=True
    )
    verification = checked["verification"]
    assert verification["verified"] is True
    assert verification["map_fds"] == [0]
    assert verification["exit_actions"] == [1, 2]
    assert verification["exit_action_names"] == ["XDP_DROP", "XDP_PASS"]
    assert verification["helper_calls"] == [10]
    assert verification["stack_bytes"] == 4
    assert checked["program"]["insn_count"] == 23

    kernel = FakeKernel()
    closer = Closer()
    session = load_xdp_program(
        ifindex=2,
        map_slots=32,
        generation=4,
        verify=True,
        syscall=kernel,
        close_fd=closer,
    )
    loaded = kernel.programs[session.prog_fd]["insns"]
    assert loaded == session.program.program
    result = verify_xdp_program(loaded, expect_map_fd=session.map_fd)
    assert result.exit_actions == (1, 2)
    assert result.map_fds == (session.map_fd,)
    assert result.helper_calls == (10,)
    assert result.stack_bytes == 4
    session.publish(0, XdpAction.PASS)
    session.publish(1, XdpAction.DROP)
    assert session.evaluate(0) == XdpAction.PASS
    assert session.evaluate(1) == XdpAction.DROP
    session.close()
    assert closer.closed == [
        session.link_fd,
        session.prog_fd,
        session.map_fd,
    ]


def test_cli_xdp_load_verify_dry_run(capsys):
    rc = main(["xdp-load", "--dry-run", "--verify", "--map-slots", "64"])
    captured = capsys.readouterr()
    assert rc == 0
    assert "Verification: passed" in captured.out
    assert "XDP program verified: 23 instructions" in captured.out
    assert "map fds: 0" in captured.out

    rc = main(
        ["xdp-load", "--dry-run", "--verify", "--json", "--generation", "3"]
    )
    captured = capsys.readouterr()
    assert rc == 0
    document = json.loads(captured.out)
    assert document["generation"] == 3
    assert document["verification"]["verified"] is True
    assert document["verification"]["exit_actions"] == [1, 2]

    rc = main(["xdp-load", "--dry-run", "--json", "--generation", "3"])
    captured = capsys.readouterr()
    assert rc == 0
    assert "verification" not in json.loads(captured.out)
