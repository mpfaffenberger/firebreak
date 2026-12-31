"""Tests for the end-to-end XDP verdict program loader."""

from __future__ import annotations

import errno
import json
import struct

import pytest

from firebreak import bpfabi
from firebreak.bpfexec import BpfExecError, BpfSyscallError
from firebreak.cli import main
from firebreak.xdpaction import XdpAction, XdpVerdictEntry
from firebreak.xdpload import (
    XdpProgramLoad,
    XdpProgramSession,
    build_program_load,
    describe_xdp_program_load,
    load_xdp_program,
    program_with_map_fd,
)
from firebreak.xdpprogram import (
    BPF_PSEUDO_MAP_FD,
    VERDICT_VALUE_SIZE,
    build_verdict_program,
    disassemble_bpf,
    unpack_program,
)
from tests.test_bpfexec import Closer, FakeKernel


def _map_ref_imm(program_bytes):
    instructions = unpack_program(program_bytes)
    refs = [
        insn.imm
        for insn in instructions
        if insn.code == 0x18 and insn.src == BPF_PSEUDO_MAP_FD
    ]
    assert len(refs) == 1
    return refs[0]


def test_build_program_load_and_program_with_map_fd():
    load = build_program_load(
        ifindex=3,
        map_slots=64,
        generation=5,
        map_name="fb_map",
        prog_name="fb_prog",
        license="Dual BSD/GPL",
    )
    assert isinstance(load, XdpProgramLoad)
    assert load.program.map_fd == 0
    assert load.program.map_slots == 64
    assert load.program.generation == 5
    assert load.plan.program == load.program.program
    assert load.plan.ifindex == 3
    assert load.plan.map_slots == 64
    assert load.plan.value_size == VERDICT_VALUE_SIZE == 16
    assert load.plan.insn_count == load.program.insn_count == 23
    assert load.plan.map_name == "fb_map"
    assert load.plan.prog_name == "fb_prog"
    assert load.plan.license == "Dual BSD/GPL"
    assert _map_ref_imm(load.plan.program) == 0

    patched = program_with_map_fd(load.program, 7)
    assert patched.map_fd == 7
    assert patched.map_slots == 64
    assert patched.generation == 5
    assert _map_ref_imm(patched.program) == 7
    assert load.program.map_fd == 0
    assert _map_ref_imm(load.program.program) == 0
    assert patched.insn_count == load.program.insn_count
    assert "ld_map r1, 7" in "\n".join(patched.disassembly)
    assert "ld_map r1, 0" in "\n".join(load.program.disassembly)

    with pytest.raises(ValueError):
        program_with_map_fd(load.program, -1)
    with pytest.raises(ValueError):
        program_with_map_fd(load.program, True)
    with pytest.raises(ValueError):
        program_with_map_fd(load.program, 1 << 31)
    with pytest.raises(ValueError):
        program_with_map_fd("not-a-program", 3)
    with pytest.raises(ValueError):
        build_program_load(map_slots=3)
    with pytest.raises(ValueError):
        build_program_load(ifindex=0)
    with pytest.raises(ValueError):
        build_program_load(generation=-1)


def test_program_load_validation():
    load = build_program_load(map_slots=16)
    other = build_program_load(map_slots=32)
    with pytest.raises(ValueError):
        XdpProgramLoad(program=load.program, plan=other.plan)
    assert XdpProgramLoad(program=load.program, plan=load.plan)
    with pytest.raises(ValueError):
        XdpProgramLoad(program="nope", plan=load.plan)
    with pytest.raises(ValueError):
        XdpProgramLoad(program=load.program, plan="nope")


def test_load_xdp_program_patches_real_map_fd():
    kernel = FakeKernel()
    closer = Closer()
    session = load_xdp_program(
        ifindex=4,
        map_slots=64,
        generation=3,
        syscall=kernel,
        close_fd=closer,
    )
    assert isinstance(session, XdpProgramSession)
    assert session.ifindex == 4
    assert session.map_slots == 64
    assert session.slot_mask == 63
    assert session.generation == 3
    assert session.fds == {
        "map": session.map_fd,
        "prog": session.prog_fd,
        "link": session.link_fd,
    }
    assert session.map_fd in kernel.maps
    assert session.prog_fd in kernel.programs
    assert session.link_fd in kernel.links
    assert kernel.links[session.link_fd].target_ifindex == 4
    assert kernel.links[session.link_fd].prog_fd == session.prog_fd

    loaded_bytes = kernel.programs[session.prog_fd]["insns"]
    assert loaded_bytes == session.program.program
    assert _map_ref_imm(loaded_bytes) == session.map_fd
    assert _map_ref_imm(session.program.program) == session.map_fd
    assert session.program.map_fd == session.map_fd
    assert session.program.generation == 3
    assert f"ld_map r1, {session.map_fd}" in "\n".join(
        disassemble_bpf(loaded_bytes)
    )
    program_plan = kernel.programs[session.prog_fd]["attr"]
    assert program_plan.insn_cnt == 23
    assert kernel.programs[session.prog_fd]["license"] == b"GPL"

    closed = session.close()
    assert closed == [session.link_fd, session.prog_fd, session.map_fd]
    assert session.closed is True


def test_session_publish_lookup_evaluate():
    kernel = FakeKernel()
    closer = Closer()
    session = load_xdp_program(
        ifindex=1,
        map_slots=8,
        generation=5,
        syscall=kernel,
        close_fd=closer,
    )
    assert session.slot_for(0) == 0
    assert session.slot_for(11) == 3
    assert session.slot_for(0xFFFFFFFF) == 7
    assert session.evaluate(3) == XdpAction.DROP
    assert session.lookup(3) is None

    call = session.publish(3, XdpAction.PASS)
    assert call.name == "BPF_MAP_UPDATE_ELEM"
    assert session.evaluate(3) == XdpAction.PASS
    assert session.lookup(3) == XdpVerdictEntry(
        action=2, frame=3, generation=5, flags=0
    )
    values = kernel.maps[session.map_fd]["values"]
    assert struct.pack("<I", 3) in values
    assert values[struct.pack("<I", 3)] == struct.pack("<IIII", 2, 3, 5, 0)

    session.publish(3, int(XdpAction.DROP), flags=3)
    assert session.evaluate(3) == XdpAction.DROP
    assert session.lookup(3) == XdpVerdictEntry(
        action=1, frame=3, generation=5, flags=3
    )

    session.publish(4, XdpAction.PASS, generation=4)
    assert session.evaluate(4) == XdpAction.DROP
    assert session.lookup(4) == XdpVerdictEntry(
        action=2, frame=4, generation=4, flags=0
    )

    session.publish(9, XdpAction.PASS, generation=5)
    session.publish(17, XdpAction.DROP, generation=5)
    assert session.evaluate(1) == XdpAction.DROP
    assert session.evaluate(9) == XdpAction.DROP
    assert session.evaluate(17) == XdpAction.DROP
    assert session.lookup(9) is None
    assert session.lookup(17) is not None

    session.publish(8, 3)
    assert session.evaluate(8) == XdpAction.DROP
    assert session.lookup(8).action == 3

    session.clear(17)
    assert session.evaluate(17) == XdpAction.DROP
    assert session.lookup(17) is None
    assert kernel.maps[session.map_fd]["values"][struct.pack("<I", 1)] == (
        b"\x00" * 16
    )

    with pytest.raises(ValueError):
        session.publish(-1, XdpAction.PASS)
    with pytest.raises(ValueError):
        session.publish(1 << 32, XdpAction.PASS)
    with pytest.raises(ValueError):
        session.publish(1, -1)
    with pytest.raises(ValueError):
        session.publish(1, True)
    with pytest.raises(ValueError):
        session.publish(1, XdpAction.PASS, generation=-1)
    with pytest.raises(ValueError):
        session.publish(1, XdpAction.PASS, flags=1 << 32)
    with pytest.raises(ValueError):
        session.lookup(-1)
    with pytest.raises(ValueError):
        session.clear(1 << 32)
    with pytest.raises(ValueError):
        session.evaluate("frame")
    session.close()


def test_session_lookup_absent_and_error_paths():
    kernel = FakeKernel(missing_error=True)
    closer = Closer()
    session = load_xdp_program(
        map_slots=8, syscall=kernel, close_fd=closer
    )
    assert session.lookup(2) is None
    session.publish(2, XdpAction.PASS)
    assert session.lookup(2).action == 2
    kernel.fail_on[bpfabi.BPF_MAP_LOOKUP_ELEM] = errno.EIO
    with pytest.raises(BpfSyscallError) as exc_info:
        session.lookup(2)
    assert exc_info.value.errno == errno.EIO
    with pytest.raises(BpfSyscallError):
        session.evaluate(2)
    session.close()


def test_load_rolls_back_on_failures():
    kernel = FakeKernel(fail_on={bpfabi.BPF_PROG_LOAD: errno.EACCES})
    closer = Closer()
    with pytest.raises(BpfSyscallError) as exc_info:
        load_xdp_program(
            map_slots=8, syscall=kernel, close_fd=closer
        )
    assert exc_info.value.errno == errno.EACCES
    assert list(kernel.maps) == [100]
    assert closer.closed == [100]
    assert kernel.programs == {}

    kernel = FakeKernel(fail_on={bpfabi.BPF_LINK_CREATE: errno.ENODEV})
    closer = Closer()
    with pytest.raises(BpfSyscallError) as exc_info:
        load_xdp_program(
            map_slots=8, syscall=kernel, close_fd=closer
        )
    assert exc_info.value.errno == errno.ENODEV
    assert list(kernel.maps) == [100]
    assert list(kernel.programs) == [101]
    assert closer.closed == [101, 100]
    assert kernel.links == {}

    kernel = FakeKernel()
    with pytest.raises(ValueError):
        load_xdp_program(map_slots=3, syscall=kernel, close_fd=Closer())
    with pytest.raises(ValueError):
        load_xdp_program(ifindex=0, syscall=kernel, close_fd=Closer())
    assert kernel.calls == []


def test_session_validation_to_dict_and_close_errors():
    kernel = FakeKernel()
    closer = Closer()
    session = load_xdp_program(
        ifindex=2,
        map_slots=16,
        generation=7,
        syscall=kernel,
        close_fd=closer,
    )
    other = build_verdict_program(map_fd=99, map_slots=16, generation=7)
    with pytest.raises(ValueError):
        XdpProgramSession(other, session.load)
    with pytest.raises(ValueError):
        XdpProgramSession("nope", session.load)
    with pytest.raises(ValueError):
        XdpProgramSession(session.program, "nope")

    document = session.to_dict()
    assert document["ifindex"] == 2
    assert document["generation"] == 7
    assert document["map_fd"] == session.map_fd
    assert document["prog_fd"] == session.prog_fd
    assert document["link_fd"] == session.link_fd
    assert document["closed"] is False
    assert document["program"]["map_fd"] == session.map_fd
    assert document["program"]["insn_count"] == 23
    assert document["load"]["map_fd"] == session.map_fd
    assert [call["name"] for call in document["load"]["calls"]] == [
        "BPF_MAP_CREATE",
        "BPF_PROG_LOAD",
        "BPF_LINK_CREATE",
    ]

    failing = Closer(failing={session.link_fd})
    session.load._close_fd = failing
    with pytest.raises(BpfExecError) as exc_info:
        session.close()
    assert f"link fd {session.link_fd}" in str(exc_info.value)
    assert failing.closed == [
        session.link_fd,
        session.prog_fd,
        session.map_fd,
    ]
    assert session.closed is True
    assert session.close() == []
    assert failing.closed == [
        session.link_fd,
        session.prog_fd,
        session.map_fd,
    ]
    with pytest.raises(BpfExecError):
        session.publish(1, XdpAction.PASS)
    with pytest.raises(BpfExecError):
        session.lookup(1)

    kernel = FakeKernel()
    closer = Closer()
    with load_xdp_program(map_slots=8, syscall=kernel, close_fd=closer) as ctx:
        assert ctx.map_fd == 100
    assert closer.closed == [102, 101, 100]

    empty = Closer()
    with pytest.raises(ValueError):
        load_xdp_program(map_slots=3, syscall=kernel, close_fd=empty)


def test_describe_xdp_program_load():
    document = describe_xdp_program_load(
        ifindex=5,
        map_slots=16,
        generation=4,
        map_name="fb_desc",
        prog_name="fb_p",
        license="GPL",
        map_flags=1,
        prog_flags=1,
    )
    assert document["ifindex"] == 5
    assert document["generation"] == 4
    assert document["map"]["slots"] == 16
    assert document["map"]["slot_mask"] == 15
    assert document["map"]["value_size"] == 16
    assert document["map"]["name"] == "fb_desc"
    assert document["program"]["name"] == "fb_p"
    assert document["program"]["insn_count"] == 23
    assert document["program"]["program_size"] == 184
    assert document["program"]["map_fd_placeholder"] == 0
    assert "ld_map r1, 0" in "\n".join(
        document["program"]["disassembly"]
    )
    assert document["map_fd_patch"] == {
        "mnemonic": "ld_map",
        "encoding": "BPF_PSEUDO_MAP_FD ldimm64",
        "placeholder": 0,
        "source": "BPF_MAP_CREATE -> map_fd",
    }
    assert document["fd_flow"] == [
        "BPF_MAP_CREATE -> map_fd",
        "patch map_fd into BPF_PSEUDO_MAP_FD instruction(s)",
        "BPF_PROG_LOAD(insns, license) -> prog_fd",
        "BPF_LINK_CREATE(prog_fd, ifindex) -> link_fd",
    ]
    assert [call["name"] for call in document["syscalls"]] == [
        "BPF_MAP_CREATE",
        "BPF_PROG_LOAD",
        "BPF_LINK_CREATE",
    ]
    with pytest.raises(ValueError):
        describe_xdp_program_load(map_slots=3)


def test_cli_xdp_load_dry_run_text(capsys):
    rc = main(
        [
            "xdp-load",
            "--dry-run",
            "--ifindex",
            "2",
            "--map-slots",
            "64",
            "--generation",
            "9",
            "--map-flags",
            "no-prealloc",
            "--prog-flags",
            "strict-alignment",
        ]
    )
    assert rc == 0
    out = capsys.readouterr().out
    assert "XDP load (dry run): ifindex 2" in out
    assert "generation 9" in out
    assert "map slots 64" in out
    assert "Map fd patch: BPF_PSEUDO_MAP_FD ldimm64 ld_map immediate 0" in out
    assert "patch map_fd into BPF_PSEUDO_MAP_FD instruction(s)" in out
    assert "1. BPF_MAP_CREATE" in out
    assert "ld_map r1, 0" in out


def test_cli_xdp_load_dry_run_json(capsys):
    rc = main(
        [
            "xdp-load",
            "--dry-run",
            "--json",
            "--ifindex",
            "3",
            "--map-slots",
            "32",
            "--generation",
            "7",
        ]
    )
    assert rc == 0
    document = json.loads(capsys.readouterr().out)
    assert document["ifindex"] == 3
    assert document["generation"] == 7
    assert document["map"]["slots"] == 32
    assert document["program"]["insn_count"] == 23
    assert document["map_fd_patch"]["mnemonic"] == "ld_map"
    assert document["fd_flow"][1].startswith("patch map_fd")
    assert [call["name"] for call in document["syscalls"]] == [
        "BPF_MAP_CREATE",
        "BPF_PROG_LOAD",
        "BPF_LINK_CREATE",
    ]


def test_cli_xdp_load_errors_and_linux_requirement(capsys, monkeypatch):
    rc = main(["xdp-load", "--dry-run", "--map-slots", "3"])
    assert rc == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "power of two" in captured.err

    monkeypatch.setattr("sys.platform", "win32")
    rc = main(["xdp-load", "--ifindex", "2"])
    assert rc == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "require Linux" in captured.err or "requires Linux" in captured.err
