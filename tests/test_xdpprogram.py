"""Tests for the eBPF XDP verdict program model and interpreter."""

from __future__ import annotations

import json
import struct

import pytest

from firebreak import xdpprogram as xp
from firebreak.bpfabi import DEFAULT_MAP_VALUE_SIZE
from firebreak.cli import format_xdp_program_lines, main
from firebreak.xdpaction import (
    XdpAction,
    XdpActionShim,
    XdpVerdictEntry,
    XdpVerdictMap,
)
from firebreak.xdpprogram import (
    BPF_FUNC_MAP_LOOKUP_ELEM,
    BPF_PSEUDO_MAP_FD,
    VERDICT_ACTION_OFFSET,
    VERDICT_FLAGS_OFFSET,
    VERDICT_FRAME_OFFSET,
    VERDICT_GENERATION_OFFSET,
    VERDICT_VALUE_SIZE,
    XDP_MD_DATA_META_OFFSET,
    XDP_MD_SIZE,
    BpfAssemblyError,
    BpfHelperError,
    BpfInstruction,
    BpfInterpreter,
    BpfMemoryError,
    BpfProgramError,
    XdpMd,
    XdpVerdictProgram,
    assemble_bpf,
    build_verdict_program,
    disassemble_bpf,
    pack_instruction,
    pack_program,
    pack_verdict_value,
    pack_xdp_md,
    unpack_instruction,
    unpack_program,
    unpack_verdict_value,
    unpack_xdp_md,
    verdict_map_lookup,
)


def test_pack_instruction_layout_and_round_trip():
    insn = BpfInstruction(code=0xBF, dst=6, src=1, off=-4, imm=0x1234)
    raw = pack_instruction(insn)
    assert len(raw) == 8
    assert raw == struct.pack("<BBhi", 0xBF, 0x16, -4, 0x1234)
    assert unpack_instruction(raw) == insn
    neg = BpfInstruction(code=0x07, dst=2, imm=-123456)
    assert unpack_instruction(pack_instruction(neg)) == neg
    assert neg.to_dict()["imm"] == -123456


def test_instruction_validation():
    with pytest.raises(ValueError):
        BpfInstruction(code=256)
    with pytest.raises(ValueError):
        BpfInstruction(code=True)
    with pytest.raises(ValueError):
        BpfInstruction(code=0, dst=16)
    with pytest.raises(ValueError):
        BpfInstruction(code=0, src=-1)
    with pytest.raises(ValueError):
        BpfInstruction(code=0, off=1 << 15)
    with pytest.raises(ValueError):
        BpfInstruction(code=0, imm=1 << 31)
    with pytest.raises(ValueError):
        BpfInstruction(code=0, imm=-(1 << 31) - 1)
    with pytest.raises(ValueError):
        pack_instruction("not-an-instruction")
    with pytest.raises(ValueError):
        unpack_instruction(b"\x00" * 7)
    with pytest.raises(ValueError):
        unpack_instruction("not-bytes")


def test_pack_program_round_trip_and_errors():
    insns = assemble_bpf("mov64 r0, 2\nexit")
    raw = pack_program(insns)
    assert len(raw) == 16
    assert unpack_program(raw) == insns
    with pytest.raises(ValueError):
        pack_program([])
    with pytest.raises(ValueError):
        unpack_program(b"")
    with pytest.raises(ValueError):
        unpack_program(b"\x00" * 7)
    with pytest.raises(ValueError):
        unpack_program("nope")


def test_verdict_value_layout_and_round_trip():
    assert VERDICT_VALUE_SIZE == DEFAULT_MAP_VALUE_SIZE == 16
    entry = XdpVerdictEntry(
        action=int(XdpAction.PASS), frame=0x01020304, generation=9, flags=3
    )
    raw = pack_verdict_value(entry)
    assert raw == struct.pack("<IIII", 2, 0x01020304, 9, 3)
    assert struct.unpack_from("<I", raw, VERDICT_ACTION_OFFSET)[0] == 2
    assert struct.unpack_from("<I", raw, VERDICT_FRAME_OFFSET)[0] == 0x01020304
    assert (
        struct.unpack_from("<I", raw, VERDICT_GENERATION_OFFSET)[0] == 9
    )
    assert struct.unpack_from("<I", raw, VERDICT_FLAGS_OFFSET)[0] == 3
    assert unpack_verdict_value(raw) == entry
    assert unpack_verdict_value(raw + b"pad") == entry
    for action in (0, 1, 2, 3, 4, 99):
        for flags in (0, 1, 2, 3):
            item = XdpVerdictEntry(
                action=action,
                frame=0xFFFFFFFF,
                generation=0xFFFFFFFF,
                flags=flags,
            )
            assert unpack_verdict_value(pack_verdict_value(item)) == item
    with pytest.raises(ValueError):
        unpack_verdict_value(b"\x00" * 15)
    with pytest.raises(ValueError):
        pack_verdict_value("nope")
    with pytest.raises(ValueError):
        pack_verdict_value(
            XdpVerdictEntry(action=-1, frame=0, generation=0, flags=0)
        )
    with pytest.raises(ValueError):
        pack_verdict_value(
            XdpVerdictEntry(action=0, frame=1 << 32, generation=0, flags=0)
        )


def test_xdp_md_layout_and_round_trip():
    md = XdpMd(
        data=0x1000,
        data_end=0x1400,
        data_meta=0x12345678,
        ingress_ifindex=5,
        rx_queue_index=2,
        egress_ifindex=7,
    )
    raw = pack_xdp_md(md)
    assert len(raw) == XDP_MD_SIZE == 24
    assert struct.unpack_from("<I", raw, XDP_MD_DATA_META_OFFSET)[0] == (
        0x12345678
    )
    assert unpack_xdp_md(raw) == md
    assert unpack_xdp_md(raw + b"pad") == md
    with pytest.raises(ValueError):
        unpack_xdp_md(b"\x00" * 23)
    with pytest.raises(ValueError):
        pack_xdp_md({"data_meta": 1})
    with pytest.raises(ValueError):
        XdpMd(data_meta=-1)


def test_assembler_encodes_known_opcodes_and_labels():
    source = """
        ; comments and blank lines are ignored
        mov64 r1, r2        # 0xbf
        mov64 r3, 5
        and64 r2, 255
        add64 r2, -4
        ldxw r6, [r1+8]
        stxw [r10-4], r2
        stw [r10-4], 7
        ld_map r1, 3
        call map_lookup
        jeq r1, 0, done
        jne r3, r6, done
        ja done
    done: exit
    """
    insns = assemble_bpf(source)
    assert [insn.code for insn in insns] == [
        0xBF,
        0xB7,
        0x57,
        0x07,
        0x61,
        0x63,
        0x62,
        0x18,
        0x00,
        0x85,
        0x15,
        0x5D,
        0x05,
        0x95,
    ]
    assert (insns[0].dst, insns[0].src) == (1, 2)
    assert (insns[1].dst, insns[1].imm) == (3, 5)
    assert insns[2].imm == 255
    assert insns[3].imm == -4
    assert (insns[4].dst, insns[4].src, insns[4].off) == (6, 1, 8)
    assert (insns[5].dst, insns[5].src, insns[5].off) == (10, 2, -4)
    assert insns[6].code == 0x62
    assert (insns[6].dst, insns[6].imm, insns[6].off) == (10, 7, -4)
    assert insns[7].code == 0x18
    assert (insns[7].dst, insns[7].src, insns[7].imm) == (1, 1, 3)
    assert insns[7].src == BPF_PSEUDO_MAP_FD
    assert insns[8] == BpfInstruction(code=0)
    assert insns[9].code == 0x85
    assert insns[9].imm == BPF_FUNC_MAP_LOOKUP_ELEM == 1
    assert insns[10].code == 0x15
    assert insns[10].off == 2
    assert insns[11].code == 0x5D
    assert (insns[11].dst, insns[11].src, insns[11].off) == (3, 6, 1)
    assert insns[12].code == 0x05
    assert insns[12].imm == 0
    assert insns[13].code == 0x95


def test_assembler_resolves_forward_and_backward_labels():
    insns = assemble_bpf(
        [
            "start: mov64 r0, 0",
            "loop:",
            "add64 r0, 1",
            "jlt r0, 3, loop",
            "ja done",
            "mov64 r0, 99",
            "done: exit",
        ]
    )
    assert insns[2].off == -2
    assert insns[3].imm == 1
    result = BpfInterpreter(insns, max_steps=100).run()
    assert result == 3


def test_assembler_errors():
    cases = [
        ("", "at least one instruction"),
        ("bogus r0, 1", "unknown mnemonic"),
        ("mov64 r11, 1", "invalid register"),
        ("mov64 r0", "expects 2 operand"),
        ("exit r0", "expects 0 operand"),
        ("ldxw r0, [r10-]", "invalid memory operand"),
        ("ldxw r0, [r10+70000]", "off must fit"),
        ("mov64 r0, 4294967296", "imm must fit"),
        ("ld_map r1, -1", "map_fd must be non-negative"),
        ("dup: exit\ndup: exit", "duplicate label"),
        ("jeq r1, 0, nowhere\nexit", "unknown label"),
        ("ja 12", "invalid jump label"),
        ("call 99999999999", "imm must fit"),
    ]
    for source, message in cases:
        with pytest.raises(BpfAssemblyError) as exc_info:
            assemble_bpf(source)
        assert message in str(exc_info.value)
    with pytest.raises(BpfAssemblyError):
        assemble_bpf(["exit", 5])


def test_disassembler_formats_verdict_program():
    program = build_verdict_program(map_fd=5, map_slots=256, generation=7)
    lines = program.disassembly
    assert lines == disassemble_bpf(program.program)
    assert lines[0] == "0000: jeq r1, 0, 0019"
    assert lines[1] == "0001: ldxw r6, [r1+8]"
    assert lines[2] == "0002: mov64 r7, 7"
    assert lines[4] == "0004: and64 r2, 255"
    assert lines[5] == "0005: stxw [r10-4], r2"
    assert lines[6] == "0006: ld_map r1, 5"
    assert "0008: mov64 r2, r10" in lines
    assert "0009: add64 r2, -4" in lines
    assert "0010: call map_lookup" in lines
    assert "0011: jeq r0, 0, 0019" in lines
    assert "0013: ldxw r3, [r9+4]" in lines
    assert "0014: jne r3, r6, 0019" in lines
    assert "0016: jne r3, r7, 0019" in lines
    assert "0017: ldxw r3, [r9]" in lines
    assert "0018: jeq r3, 2, 0021" in lines
    assert "0019: mov64 r0, 1" in lines
    assert "0020: exit" in lines
    assert "0021: mov64 r0, 2" in lines
    assert "0022: exit" in lines
    # The two-slot ld_map pair prints on one line, so 23 slots -> 22 lines.
    assert len(lines) == program.insn_count - 1 == 22


def test_disassembler_two_slot_lddw_and_unknown():
    insns = [
        BpfInstruction(code=0x18, dst=2, imm=0x5678),
        BpfInstruction(code=0, imm=0x1234),
        BpfInstruction(code=0x06, dst=1),
    ]
    assert disassemble_bpf(insns) == [
        "0000: lddw r2, 20014547621496",
        "0002: unknown 0x06 dst=1 src=0 off=0 imm=0",
    ]
    with pytest.raises(ValueError):
        disassemble_bpf([])
    with pytest.raises(ValueError):
        disassemble_bpf(["nope"])


def test_build_verdict_program_defaults():
    program = build_verdict_program()
    assert isinstance(program, XdpVerdictProgram)
    assert program.map_fd == 0
    assert program.map_slots == 256
    assert program.slot_mask == 255
    assert program.generation == 0
    assert program.value_size == 16
    assert program.insn_count == 23
    assert program.program_size == 184
    assert len(program.program) == 184
    doc = program.to_dict()
    assert doc["map_fd"] == 0
    assert doc["map_slots"] == 256
    assert doc["slot_mask"] == 255
    assert doc["generation"] == 0
    assert doc["value_size"] == 16
    assert doc["insn_count"] == 23
    assert doc["program_size"] == 184
    assert doc["program_hex"] == program.program.hex()
    assert doc["disassembly"] == program.disassembly


def test_build_verdict_program_parameters_and_determinism():
    first = build_verdict_program(map_fd=7, map_slots=64, generation=12)
    second = build_verdict_program(map_fd=7, map_slots=64, generation=12)
    other = build_verdict_program(map_fd=8, map_slots=64, generation=12)
    assert first == second
    assert first.program == second.program
    assert first.program != other.program
    assert first.slot_mask == 63
    lines = first.disassembly
    assert "0002: mov64 r7, 12" in lines
    assert "0004: and64 r2, 63" in lines
    assert "0006: ld_map r1, 7" in lines
    insns = unpack_program(first.program)
    map_insn = insns[6]
    assert map_insn.code == 0x18
    assert map_insn.src == BPF_PSEUDO_MAP_FD
    assert map_insn.imm == 7
    assert insns[7] == BpfInstruction(code=0)
    single = build_verdict_program(map_slots=1, generation=1)
    assert single.slot_mask == 0
    assert single.insn_count == 23
    assert "0004: and64 r2, 0" in single.disassembly


def test_build_verdict_program_validation():
    for slots in (0, -1, 3, 100, True):
        with pytest.raises(ValueError, match="power of two"):
            build_verdict_program(map_slots=slots)
    for generation in (-1, 1 << 31, True):
        with pytest.raises(ValueError, match="generation"):
            build_verdict_program(generation=generation)
    for map_fd in (-1, 1 << 31, True):
        with pytest.raises(ValueError, match="map_fd"):
            build_verdict_program(map_fd=map_fd)
    assert build_verdict_program(generation=(1 << 31) - 1).generation == (
        (1 << 31) - 1
    )


def test_program_matches_shim_for_pass_drop_and_missing():
    verdict_map = XdpVerdictMap(256)
    verdict_map.put(
        XdpVerdictEntry(action=2, frame=3, generation=5, flags=1)
    )
    verdict_map.put(
        XdpVerdictEntry(action=1, frame=4, generation=5, flags=3)
    )
    program = build_verdict_program(map_fd=9, map_slots=256, generation=5)
    shim = XdpActionShim(verdict_map)
    for frame in (3, 4, 5):
        expected = shim.apply(frame, 5)
        actual = program.run(verdict_map, frame)
        assert actual == expected.action
    assert program.run(verdict_map, 3) == XdpAction.PASS
    assert program.run(verdict_map, 4) == XdpAction.DROP
    assert program.run(verdict_map, 5) == XdpAction.DROP


def test_program_fails_closed_on_mismatched_frame():
    verdict_map = XdpVerdictMap(4)
    verdict_map.put(XdpVerdictEntry(action=2, frame=1, generation=2))
    program = build_verdict_program(map_slots=4, generation=2)
    shim = XdpActionShim(verdict_map)
    assert program.run(verdict_map, 1) == XdpAction.PASS
    assert shim.apply(1, 2).action == XdpAction.PASS
    # Frame 5 shares slot 1 with frame 1's entry: the entry's frame does
    # not match, so the program must fail closed even though action is PASS.
    assert verdict_map.slot_for(5) == verdict_map.slot_for(1) == 1
    assert program.run(verdict_map, 5) == XdpAction.DROP
    assert shim.apply(5, 2).action == XdpAction.DROP
    assert shim.apply(5, 2).reason == "mismatched-verdict"


def test_program_fails_closed_on_stale_generation():
    verdict_map = XdpVerdictMap(8)
    verdict_map.put(XdpVerdictEntry(action=2, frame=7, generation=2))
    active = build_verdict_program(map_slots=8, generation=3)
    current = build_verdict_program(map_slots=8, generation=2)
    assert active.run(verdict_map, 7) == XdpAction.DROP
    assert current.run(verdict_map, 7) == XdpAction.PASS
    shim = XdpActionShim(verdict_map)
    assert shim.apply(7, 3).action == XdpAction.DROP
    assert shim.apply(7, 3).reason == "stale-verdict"


def test_program_fails_closed_on_invalid_actions():
    for action in (0, 3, 4, 7, 99, 0xFFFFFFFF):
        frame = 1
        verdict_map = XdpVerdictMap(8)
        verdict_map.put(
            XdpVerdictEntry(action=action, frame=frame, generation=1)
        )
        program = build_verdict_program(map_slots=8, generation=1)
        assert program.run(verdict_map, frame) == XdpAction.DROP
        shim = XdpActionShim(verdict_map)
        assert shim.apply(frame, 1).action == XdpAction.DROP


def test_program_fails_closed_on_null_metadata_pointer():
    verdict_map = XdpVerdictMap(16)
    verdict_map.put(XdpVerdictEntry(action=2, frame=1, generation=1))
    program = build_verdict_program(map_slots=16, generation=1)
    assert program.interpreter(verdict_map).run(None) == int(XdpAction.DROP)
    with pytest.raises(BpfMemoryError):
        program.interpreter(verdict_map).run(b"\x00" * 8)


def test_program_differential_against_shim():
    slots = 16
    generation = 7
    verdict_map = XdpVerdictMap(slots)
    shim = XdpActionShim(verdict_map)
    program = build_verdict_program(map_fd=3, map_slots=slots, generation=generation)
    action_codes = [0, 1, 2, 3, 4, 7, 99]
    for frame in range(slots):
        if frame % 3 == 0:
            action = 2
        else:
            action = action_codes[frame % len(action_codes)]
        entry_generation = generation if frame % 4 else generation - 1
        verdict_map.put(
            XdpVerdictEntry(
                action=action,
                frame=frame,
                generation=entry_generation,
                flags=frame % 4,
            )
        )
    passed = 0
    dropped = 0
    for frame in list(range(slots)) + list(range(80, 96)):
        expected = shim.apply(frame, generation)
        actual = program.run(verdict_map, frame)
        assert actual == expected.action, frame
        if actual == XdpAction.PASS:
            passed += 1
        else:
            dropped += 1
    assert passed > 0
    assert dropped > 0


def test_program_lookup_key_masking_and_full_frame_check():
    program = build_verdict_program(map_fd=11, map_slots=16, generation=4)
    calls: list[tuple[int, int]] = []

    def lookup(map_fd: int, key: int):
        calls.append((map_fd, key))
        if key == 8:
            return pack_verdict_value(
                XdpVerdictEntry(
                    action=2, frame=0x12345678, generation=4, flags=1
                )
            )
        return None

    interpreter = BpfInterpreter(program.instructions, map_lookup=lookup)
    ctx = pack_xdp_md(XdpMd(data_meta=0x12345678))
    assert interpreter.run(ctx) == int(XdpAction.PASS)
    assert calls == [(11, 0x12345678 & 15)]
    assert calls[0][1] == 8
    missing = BpfInterpreter(program.instructions, map_lookup=lambda fd, key: None)
    assert missing.run(ctx) == int(XdpAction.DROP)


def test_verdict_map_lookup_boundary():
    verdict_map = XdpVerdictMap(8)
    entry = XdpVerdictEntry(action=2, frame=3, generation=5, flags=2)
    verdict_map.put(entry)
    lookup = verdict_map_lookup(verdict_map)
    assert unpack_verdict_value(lookup(4, 3)) == entry
    assert lookup(4, 4) is None
    assert lookup(4, 8) is None
    assert lookup(4, -1) is None
    with pytest.raises(BpfHelperError):
        lookup(-1, 3)
    with pytest.raises(ValueError):
        verdict_map_lookup("nope")


def _run(source: str, ctx=None, **kwargs) -> int:
    lines = source.replace(";", "\n")
    return BpfInterpreter(assemble_bpf(lines), **kwargs).run(ctx)


def _unsigned(value: int) -> int:
    return value & xp.MASK64


def _signed(value: int) -> int:
    value &= xp.MASK64
    return value - (1 << 64) if value & (1 << 63) else value


def test_alu64_and_alu32_operations():
    assert _run("mov64 r0, 7; add64 r0, 5; sub64 r0, 2; mul64 r0, 3; exit") == 30
    assert _run("mov64 r0, 17; div64 r0, 5; exit") == 3
    assert _run("mov64 r0, 17; mod64 r0, 5; exit") == 2
    assert _run("mov64 r0, 0xF0; or64 r0, 0x0F; and64 r0, 0x5F; xor64 r0, 0x11; exit") == (
        ((0xF0 | 0x0F) & 0x5F) ^ 0x11
    )
    assert _run("mov64 r0, 3; lsh64 r0, 4; rsh64 r0, 2; exit") == 12
    assert _run("mov64 r0, -8; arsh64 r0, 1; exit") == xp.MASK64 - 3
    assert _run("mov64 r0, 5; neg64 r0; exit") == (1 << 64) - 5
    assert _run("mov64 r0, -1; exit") == xp.MASK64
    assert _run("mov32 r0, -1; exit") == xp.MASK32
    assert _run("mov32 r0, -1; add32 r0, 1; exit") == 0
    assert _run("mov32 r0, -1; add64 r0, 1; exit") == 1 << 32
    assert _run("mov64 r1, 6; mov64 r2, 7; mul64 r1, r2; mov64 r0, r1; exit") == 42
    assert _run("mov64 r1, 1; mov64 r2, 65; lsh64 r1, r2; mov64 r0, r1; exit") == 2
    assert _run("mov64 r1, 8; mov64 r2, 3; div64 r1, r2; mov64 r0, r1; exit") == 2
    assert _run("mov64 r0, 3; neg32 r0; exit") == (1 << 32) - 3


def test_conditional_jumps_register_and_immediate_forms():
    checks = {
        "jeq": lambda a, b: a == b,
        "jne": lambda a, b: a != b,
        "jgt": lambda a, b: _unsigned(a) > _unsigned(b),
        "jge": lambda a, b: _unsigned(a) >= _unsigned(b),
        "jlt": lambda a, b: _unsigned(a) < _unsigned(b),
        "jle": lambda a, b: _unsigned(a) <= _unsigned(b),
        "jset": lambda a, b: (_unsigned(a) & _unsigned(b)) != 0,
        "jsgt": lambda a, b: _signed(a) > _signed(b),
        "jsge": lambda a, b: _signed(a) >= _signed(b),
        "jslt": lambda a, b: _signed(a) < _signed(b),
        "jsle": lambda a, b: _signed(a) <= _signed(b),
    }
    pairs = [(0, 0), (1, 2), (2, 1), (-1, 0), (0, -1), (-2, -1), (5, 5)]
    for op, check in checks.items():
        for a, b in pairs:
            expected = 1 if check(a, b) else 0
            reg_source = (
                f"mov64 r1, {a}; mov64 r2, {b}; {op} r1, r2, yes; "
                "mov64 r0, 0; exit; yes: mov64 r0, 1; exit"
            )
            assert _run(reg_source) == expected, (op, a, b, "reg")
            imm_source = (
                f"mov64 r1, {a}; {op} r1, {b}, yes; "
                "mov64 r0, 0; exit; yes: mov64 r0, 1; exit"
            )
            assert _run(imm_source) == expected, (op, a, b, "imm")


def test_jump_and_imm64_details():
    assert _run(
        "ja done; mov64 r0, 5; done: mov64 r0, 6; exit"
    ) == 6
    insns = [
        BpfInstruction(code=0x18, dst=0, imm=0x5678),
        BpfInstruction(code=0, imm=0x1234),
        BpfInstruction(code=0x95),
    ]
    assert BpfInterpreter(insns).run() == 0x123400005678
    with pytest.raises(BpfProgramError, match="jump target"):
        BpfInterpreter([BpfInstruction(code=0x05, imm=100)]).run()
    with pytest.raises(BpfProgramError, match="jump target"):
        BpfInterpreter(
            [
                BpfInstruction(code=0xB7, dst=0, imm=0),
                BpfInstruction(code=0x15, dst=0, imm=0, off=50),
            ]
        ).run()


def test_stack_load_store_sizes_and_endianness():
    for suffix, expected in (
        ("b", 0x78),
        ("h", 0x5678),
        ("w", 0x12345678),
        ("dw", 0x12345678),
    ):
        source = (
            f"mov64 r1, 0x12345678; stx{suffix} [r10-16], r1; "
            f"ldx{suffix} r0, [r10-16]; exit"
        )
        assert _run(source) == expected
    assert _run("stw [r10-8], 0x12345678; ldxw r0, [r10-8]; exit") == 0x12345678
    assert _run("stb [r10-8], 0x1FF; ldxb r0, [r10-8]; exit") == 0xFF
    assert _run("sth [r10-8], -1; ldxh r0, [r10-8]; exit") == 0xFFFF
    assert _run(
        "mov64 r1, 0x11223344; stxdw [r10-16], r1; "
        "ldxb r0, [r10-16]; exit"
    ) == 0x44


def test_interpreter_context_and_memory_safety():
    ctx_program = assemble_bpf("ldxw r0, [r1+8]\nexit")
    md = pack_xdp_md(XdpMd(data_meta=77))
    assert BpfInterpreter(ctx_program).run(md) == 77
    with pytest.raises(BpfMemoryError, match="out-of-bounds"):
        BpfInterpreter(ctx_program).run(None)
    with pytest.raises(BpfMemoryError, match="out-of-bounds"):
        _run("ldxw r0, [r10-516]; exit")
    with pytest.raises(BpfMemoryError, match="out-of-bounds"):
        _run("ldxw r0, [r10]; exit")
    with pytest.raises(ValueError):
        BpfInterpreter(ctx_program).run("not-bytes")


def test_helper_errors():
    with pytest.raises(BpfHelperError, match="unsupported helper 2"):
        _run("mov64 r0, 0; call 2; exit")
    lookup_source = (
        "ld_map r1, 1; mov64 r2, r10; add64 r2, -4; "
        "call map_lookup; exit"
    )
    with pytest.raises(BpfHelperError, match="no map lookup handler"):
        _run(lookup_source)
    with pytest.raises(BpfHelperError, match="not a map reference"):
        _run(
            "mov64 r1, 0; mov64 r2, r10; add64 r2, -4; "
            "call map_lookup; exit",
            map_lookup=lambda fd, key: None,
        )
    with pytest.raises(BpfMemoryError, match="null map key pointer"):
        _run(
            "ld_map r1, 1; mov64 r2, 0; call map_lookup; exit",
            map_lookup=lambda fd, key: None,
        )
    with pytest.raises(BpfMemoryError, match="out-of-bounds"):
        _run(
            "ld_map r1, 1; mov64 r2, r10; call map_lookup; exit",
            map_lookup=lambda fd, key: None,
        )
    with pytest.raises(BpfHelperError, match="must return bytes or None"):
        _run(lookup_source, map_lookup=lambda fd, key: 5)
    with pytest.raises(BpfHelperError, match="must not be empty"):
        _run(lookup_source, map_lookup=lambda fd, key: b"")
    value_program = assemble_bpf(
        "ld_map r1, 1\nmov64 r2, r10\nadd64 r2, -4\n"
        "call map_lookup\nldxw r0, [r0+16]\nexit"
    )
    with pytest.raises(BpfMemoryError, match="out-of-bounds"):
        BpfInterpreter(
            value_program, map_lookup=lambda fd, key: b"\x00" * 16
        ).run()


def test_interpreter_register_and_opcode_safety():
    with pytest.raises(BpfProgramError, match="cannot write frame pointer"):
        _run("mov64 r10, 5; exit")
    with pytest.raises(BpfProgramError, match="uninitialized register r5"):
        _run("mov64 r0, 0; add64 r5, 1; exit")
    with pytest.raises(BpfProgramError, match="uninitialized register r0"):
        _run("mov64 r1, 0; exit")
    with pytest.raises(BpfProgramError, match="invalid register r11"):
        BpfInterpreter(
            [
                BpfInstruction(code=0xB7, dst=0, imm=0),
                BpfInstruction(code=0xBF, dst=11, src=0),
                BpfInstruction(code=0x95),
            ]
        ).run()
    with pytest.raises(BpfProgramError, match="invalid register r12"):
        BpfInterpreter([BpfInstruction(code=0xBF, dst=0, src=12)]).run()
    clobber = (
        "ld_map r1, 1; mov64 r2, r10; add64 r2, -4; call map_lookup; "
        "mov64 r0, r1; exit"
    )
    with pytest.raises(BpfProgramError, match="uninitialized register r1"):
        _run(clobber, map_lookup=lambda fd, key: None)
    with pytest.raises(BpfProgramError, match="division by zero"):
        _run("mov64 r0, 1; mov64 r2, 0; div64 r0, r2; exit")
    with pytest.raises(BpfProgramError, match="modulo by zero"):
        _run("mov64 r0, 1; mov64 r2, 0; mod64 r0, r2; exit")
    with pytest.raises(BpfProgramError, match="step limit 50 exceeded"):
        _run("loop: ja loop", max_steps=50)
    with pytest.raises(BpfProgramError, match="truncated ldimm64"):
        BpfInterpreter(
            [BpfInstruction(code=0x18, dst=1, src=1, imm=1)]
        ).run()
    with pytest.raises(BpfProgramError, match="missing ldimm64"):
        BpfInterpreter(
            [
                BpfInstruction(code=0x18, dst=1, src=1, imm=1),
                BpfInstruction(code=0xB7, dst=0, imm=0),
                BpfInstruction(code=0x95),
            ]
        ).run()
    with pytest.raises(BpfProgramError, match="continuation must be zero"):
        BpfInterpreter(
            [
                BpfInstruction(code=0x18, dst=1, src=1, imm=1),
                BpfInstruction(code=0, imm=5),
                BpfInstruction(code=0x95),
            ]
        ).run()
    with pytest.raises(BpfProgramError, match="unsupported ldimm64"):
        BpfInterpreter(
            [
                BpfInstruction(code=0x18, dst=1, src=2, imm=1),
                BpfInstruction(code=0, imm=0),
                BpfInstruction(code=0x95),
            ]
        ).run()
    with pytest.raises(BpfProgramError, match="unsupported load opcode"):
        BpfInterpreter([BpfInstruction(code=0x20)]).run()
    with pytest.raises(BpfProgramError, match="unsupported opcode 0x06"):
        BpfInterpreter([BpfInstruction(code=0x06)]).run()
    with pytest.raises(BpfProgramError, match="unsupported jump opcode"):
        BpfInterpreter([BpfInstruction(code=0x05 | 0xF0)]).run()
    with pytest.raises(BpfProgramError, match="unsupported ALU opcode"):
        BpfInterpreter(
            [
                BpfInstruction(code=0xB7, dst=0, imm=1),
                BpfInstruction(code=0xD4, dst=0),
                BpfInstruction(code=0x95),
            ]
        ).run()


def test_interpreter_validation():
    with pytest.raises(ValueError):
        BpfInterpreter([])
    with pytest.raises(ValueError):
        BpfInterpreter(["nope"])
    with pytest.raises(ValueError):
        BpfInterpreter(assemble_bpf("exit"), map_lookup=5)
    with pytest.raises(ValueError):
        BpfInterpreter(assemble_bpf("exit"), max_steps=0)


def test_program_instance_validation_and_unexpected_action():
    program = build_verdict_program(map_slots=64, generation=0)
    with pytest.raises(ValueError, match="verdict map has 256 slots"):
        program.interpreter(XdpVerdictMap(256))
    with pytest.raises(ValueError):
        program.interpreter("nope")
    verdict_map = XdpVerdictMap(64)
    for bad in (-1, True, 1 << 32):
        with pytest.raises(ValueError):
            program.run(verdict_map, bad)
    assert program.run(verdict_map, xp.MASK32) == XdpAction.DROP
    high = XdpVerdictMap(64)
    high.put(
        XdpVerdictEntry(action=2, frame=xp.MASK32, generation=0, flags=1)
    )
    assert program.run(high, xp.MASK32) == XdpAction.PASS
    custom = XdpVerdictProgram(
        map_fd=0,
        map_slots=16,
        generation=0,
        instructions=tuple(assemble_bpf("mov64 r0, 3\nexit")),
    )
    with pytest.raises(BpfProgramError, match="unexpected XDP action 3"):
        custom.run(XdpVerdictMap(16), 0)


def test_cli_xdp_program_text(capsys):
    rc = main(
        [
            "xdp-program",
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
    assert "XDP verdict program: 23 instructions, 184 bytes" in captured.out
    assert "map_fd: 7" in captured.out
    assert "map_slots: 64 (slot mask 0x3f)" in captured.out
    assert "generation: 9" in captured.out
    assert "value_size: 16 bytes" in captured.out
    assert "0000: jeq r1, 0, 0019" in captured.out
    assert "0006: ld_map r1, 7" in captured.out
    assert "0010: call map_lookup" in captured.out
    document = build_verdict_program(
        map_fd=7, map_slots=64, generation=9
    ).to_dict()
    assert captured.out.splitlines() == format_xdp_program_lines(document)


def test_cli_xdp_program_json_and_output(tmp_path, capsys):
    output = tmp_path / "verdict.bpf"
    rc = main(
        [
            "xdp-program",
            "--json",
            "--map-fd",
            "5",
            "--output",
            str(output),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    doc = json.loads(captured.out)
    assert doc["map_fd"] == 5
    assert doc["map_slots"] == 256
    assert doc["slot_mask"] == 255
    assert doc["generation"] == 0
    assert doc["value_size"] == 16
    assert doc["insn_count"] == 23
    assert doc["program_size"] == 184
    assert len(doc["disassembly"]) == 22
    assert doc["output"] == str(output)
    raw = output.read_bytes()
    assert raw == bytes.fromhex(doc["program_hex"])
    assert len(raw) == 184
    assert len(unpack_program(raw)) == 23
    program = build_verdict_program(map_fd=5)
    assert raw == program.program

    rc = main(["bpf-plan", "--json", "--program", str(output)])
    captured = capsys.readouterr()
    assert rc == 0
    plan = json.loads(captured.out)
    assert plan["program"]["insn_count"] == 23
    assert plan["program"]["program_size"] == 184
    assert plan["map"]["value_size"] == 16


def test_cli_xdp_program_text_reports_output(tmp_path, capsys):
    output = tmp_path / "verdict.bpf"
    rc = main(["xdp-program", "--output", str(output), "--map-fd", "2"])
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    assert f"Program written to {output} (184 bytes)" in captured.out
    assert output.read_bytes() == build_verdict_program(map_fd=2).program


def test_cli_xdp_program_errors(tmp_path, capsys):
    assert main(["xdp-program", "--map-slots", "100"]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "error:" in captured.err
    assert "power of two" in captured.err
    assert main(["xdp-program", "--map-slots", "1"]) == 0
    capsys.readouterr()
    assert main(["xdp-program", "--generation", str(1 << 31)]) == 2
    assert "generation" in capsys.readouterr().err
    assert main(["xdp-program", "--map-fd", str(1 << 31)]) == 2
    assert "map_fd" in capsys.readouterr().err
    with pytest.raises(SystemExit) as exc_info:
        main(["xdp-program", "--generation", "-1"])
    assert exc_info.value.code == 2
    assert "non-negative" in capsys.readouterr().err
    missing_dir = tmp_path / "missing" / "verdict.bpf"
    assert main(["xdp-program", "--output", str(missing_dir)]) == 1
    assert "cannot write program file" in capsys.readouterr().err
