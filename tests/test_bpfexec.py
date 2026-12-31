import ctypes
import errno
import json
import sys

import pytest

from firebreak import bpfabi, bpfexec
from firebreak.cli import main


class FakeLibc:
    """Minimal libc stand-in whose ``syscall`` records bpf() calls."""

    def __init__(self, result=7, errno_value=0):
        self.calls = []
        self.result = result
        self.errno_value = errno_value

        def syscall(number, command, attr, size):
            payload = ctypes.string_at(attr, size)
            self.calls.append((number, command, payload, size))
            if self.result < 0:
                ctypes.set_errno(self.errno_value)
            return self.result

        self.syscall = syscall


class FakeKernel:
    """Simulated Linux ``bpf()`` kernel over the encoded payloads.

    Decodes ``union bpf_attr`` from each payload and, for map elements and
    program loads, reads the userspace buffers through the pointers carried
    in the payload, so pointer patching is verified in-process.
    """

    def __init__(self, *, fail_on=None, missing_error=False):
        self.fail_on = dict(fail_on or {})
        self.missing_error = missing_error
        self.next_fd = 100
        self.calls = []
        self.maps = {}
        self.programs = {}
        self.links = {}
        self.closed = []

    def _fd(self):
        fd = self.next_fd
        self.next_fd += 1
        return fd

    def __call__(self, command, payload):
        self.calls.append((command, bytes(payload)))
        if command in self.fail_on:
            raise bpfexec.BpfSyscallError(command, self.fail_on[command])
        if command == bpfabi.BPF_MAP_CREATE:
            attr = bpfabi.unpack_map_create(payload)
            fd = self._fd()
            self.maps[fd] = {"attr": attr, "values": {}}
            return fd
        if command == bpfabi.BPF_PROG_LOAD:
            attr = bpfabi.unpack_prog_load(payload)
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
            attr = bpfabi.unpack_link_create(payload)
            assert attr.prog_fd in self.programs
            fd = self._fd()
            self.links[fd] = attr
            return fd
        if command in (
            bpfabi.BPF_MAP_UPDATE_ELEM,
            bpfabi.BPF_MAP_LOOKUP_ELEM,
            bpfabi.BPF_MAP_DELETE_ELEM,
        ):
            attr = bpfabi.unpack_map_elem(payload)
            entry = self.maps.get(attr.map_fd)
            if entry is None:
                raise bpfexec.BpfSyscallError(command, errno.EBADF)
            key = ctypes.string_at(attr.key, 4)
            values = entry["values"]
            size = entry["attr"].value_size
            if command == bpfabi.BPF_MAP_UPDATE_ELEM:
                values[key] = ctypes.string_at(attr.value, size)
                return 0
            if command == bpfabi.BPF_MAP_LOOKUP_ELEM:
                if key not in values and self.missing_error:
                    raise bpfexec.BpfSyscallError(command, errno.ENOENT)
                ctypes.memmove(
                    attr.value, values.get(key, b"\x00" * size), size
                )
                return 0
            if key not in values and self.missing_error:
                raise bpfexec.BpfSyscallError(command, errno.ENOENT)
            values.pop(key, None)
            return 0
        raise AssertionError(f"unexpected bpf command {command}")


class Closer:
    def __init__(self, failing=()):
        self.closed = []
        self.failing = set(failing)

    def __call__(self, fd):
        self.closed.append(fd)
        if fd in self.failing:
            raise OSError(errno.EBADF, f"bad fd {fd}")


def make_program(instructions):
    return bytes(
        (index * 7 + 1) & 0xFF for index in range(instructions * 8)
    )


def make_plan(**overrides):
    options = {
        "map_slots": 64,
        "value_size": 16,
        "map_flags": 0,
        "map_name": "fb_verdict",
        "program": make_program(2),
        "license": "GPL",
        "prog_name": "fb_xdp",
        "prog_flags": 0,
        "ifindex": 7,
    }
    options.update(overrides)
    return bpfabi.BpfXdpLoadPlan(**options)


def test_plan_keeps_raw_program_bytes():
    program = make_program(3)
    plan = make_plan(program=program)
    assert plan.program == program
    assert plan.program_size == 24
    assert make_plan(program=None, insn_count=4).program is None


def test_bpf_syscall_number_per_machine():
    assert bpfexec.bpf_syscall_number("x86_64") == 321
    assert bpfexec.bpf_syscall_number("AMD64") == 321
    assert bpfexec.bpf_syscall_number("aarch64") == 280
    assert bpfexec.bpf_syscall_number("arm64") == 280
    with pytest.raises(bpfexec.BpfPlatformError) as exc_info:
        bpfexec.bpf_syscall_number("sparc64")
    assert "unsupported machine" in str(exc_info.value)


def test_linux_syscall_requires_linux():
    with pytest.raises(bpfexec.BpfPlatformError) as exc_info:
        bpfexec.LinuxBpfSyscall(platform_name="win32", machine="x86_64")
    assert "require Linux" in str(exc_info.value)


def test_linux_syscall_issues_libc_syscall():
    libc = FakeLibc(result=11)
    call = bpfexec.LinuxBpfSyscall(
        platform_name="linux", machine="x86_64", libc=libc
    )
    payload = b"abcd"
    assert call(bpfabi.BPF_PROG_LOAD, payload) == 11
    number, command, sent, size = libc.calls[0]
    assert number == 321
    assert command == bpfabi.BPF_PROG_LOAD
    assert sent == payload
    assert size == 4


def test_linux_syscall_raises_with_errno():
    libc = FakeLibc(result=-1, errno_value=errno.EPERM)
    call = bpfexec.LinuxBpfSyscall(
        platform_name="linux", machine="aarch64", libc=libc
    )
    with pytest.raises(bpfexec.BpfSyscallError) as exc_info:
        call(bpfabi.BPF_MAP_CREATE, b"x" * 72)
    error = exc_info.value
    assert error.command == bpfabi.BPF_MAP_CREATE
    assert error.command_name == "BPF_MAP_CREATE"
    assert error.errno == errno.EPERM
    assert error.errno_name == "EPERM"
    assert "BPF_MAP_CREATE failed" in str(error)
    assert libc.calls[0][0] == 280


def test_linux_syscall_validates_command_and_payload():
    libc = FakeLibc(result=1)
    call = bpfexec.LinuxBpfSyscall(
        platform_name="linux", machine="x86_64", libc=libc
    )
    with pytest.raises(ValueError):
        call(9999, b"x")
    with pytest.raises(ValueError):
        call(bpfabi.BPF_PROG_LOAD, "not-bytes")
    with pytest.raises(ValueError):
        call(bpfabi.BPF_PROG_LOAD, b"")
    assert libc.calls == []


def test_execute_bpf_load_runs_plan_and_patches_pointers():
    plan = make_plan(map_slots=32, value_size=24, ifindex=9, license="Dual BSD/GPL")
    kernel = FakeKernel()
    closer = Closer()
    session = bpfexec.execute_bpf_load(
        plan, syscall=kernel, close_fd=closer
    )
    assert (session.map_fd, session.prog_fd, session.link_fd) == (100, 101, 102)
    assert session.fds == {"map": 100, "prog": 101, "link": 102}
    assert [command for command, _ in kernel.calls] == [
        bpfabi.BPF_MAP_CREATE,
        bpfabi.BPF_PROG_LOAD,
        bpfabi.BPF_LINK_CREATE,
    ]
    assert [len(payload) for _, payload in kernel.calls] == [72, 72, 16]
    map_attr = kernel.maps[100]["attr"]
    assert map_attr.map_type == bpfabi.BPF_MAP_TYPE_ARRAY
    assert map_attr.key_size == 4
    assert map_attr.value_size == 24
    assert map_attr.max_entries == 32
    assert map_attr.map_name == "fb_verdict"
    program = kernel.programs[101]
    assert program["insns"] == plan.program
    assert program["license"] == b"Dual BSD/GPL"
    assert ctypes.string_at(program["attr"].license, 13) == (
        b"Dual BSD/GPL\x00"
    )
    assert program["attr"].insn_cnt == 2
    assert program["attr"].prog_type == bpfabi.BPF_PROG_TYPE_XDP
    assert program["attr"].expected_attach_type == bpfabi.BPF_XDP
    assert program["attr"].prog_name == "fb_xdp"
    assert program["attr"].insns == session.insns_addr
    assert program["attr"].license == session.license_addr
    assert session.insns_addr != 0 and session.license_addr != 0
    assert session.insns_size == 16
    assert session.license_size == len("Dual BSD/GPL") + 1
    link_attr = kernel.links[102]
    assert link_attr.prog_fd == 101
    assert link_attr.target_ifindex == 9
    assert link_attr.attach_type == bpfabi.BPF_XDP
    assert [call.name for call in session.calls] == [
        "BPF_MAP_CREATE",
        "BPF_PROG_LOAD",
        "BPF_LINK_CREATE",
    ]
    # the session keeps the buffers alive for the kernel's lifetime
    assert ctypes.string_at(session.insns_addr, 16) == plan.program
    assert ctypes.string_at(session.license_addr) == b"Dual BSD/GPL"
    assert closer.closed == []


def test_execute_bpf_load_requires_program_bytes():
    plan = make_plan(program=None, insn_count=4)
    kernel = FakeKernel()
    with pytest.raises(bpfexec.BpfExecError) as exc_info:
        bpfexec.execute_bpf_load(plan, syscall=kernel)
    assert "no instruction bytes" in str(exc_info.value)
    assert kernel.calls == []
    # passing the bytes explicitly works for an insn_count-only plan
    session = bpfexec.execute_bpf_load(
        plan, program=make_program(4), syscall=kernel
    )
    assert kernel.programs[session.prog_fd]["insns"] == make_program(4)


def test_execute_bpf_load_rejects_program_size_mismatch():
    plan = make_plan()
    kernel = FakeKernel()
    with pytest.raises(bpfexec.BpfExecError) as exc_info:
        bpfexec.execute_bpf_load(
            plan, program=make_program(1), syscall=kernel
        )
    assert "the plan expects 16 bytes" in str(exc_info.value)
    assert kernel.calls == []
    with pytest.raises(ValueError):
        bpfexec.execute_bpf_load(plan, program="nope", syscall=kernel)
    with pytest.raises(ValueError):
        bpfexec.execute_bpf_load("not a plan", syscall=kernel)


@pytest.mark.skipif(
    sys.platform == "linux", reason="needs a host without bpf()"
)
def test_execute_bpf_load_needs_linux_without_syscall():
    with pytest.raises(bpfexec.BpfPlatformError) as exc_info:
        bpfexec.execute_bpf_load(make_plan())
    assert "require Linux" in str(exc_info.value)


def test_execute_bpf_load_rolls_back_map_on_prog_failure():
    kernel = FakeKernel(
        fail_on={bpfabi.BPF_PROG_LOAD: errno.EPERM}
    )
    closer = Closer()
    with pytest.raises(bpfexec.BpfSyscallError) as exc_info:
        bpfexec.execute_bpf_load(make_plan(), syscall=kernel, close_fd=closer)
    assert exc_info.value.command_name == "BPF_PROG_LOAD"
    assert exc_info.value.errno_name == "EPERM"
    assert closer.closed == [100]
    assert [command for command, _ in kernel.calls] == [
        bpfabi.BPF_MAP_CREATE,
        bpfabi.BPF_PROG_LOAD,
    ]


def test_execute_bpf_load_rolls_back_in_reverse_on_link_failure():
    kernel = FakeKernel(fail_on={bpfabi.BPF_LINK_CREATE: errno.ENODEV})
    closer = Closer()
    with pytest.raises(bpfexec.BpfSyscallError) as exc_info:
        bpfexec.execute_bpf_load(make_plan(), syscall=kernel, close_fd=closer)
    assert exc_info.value.command_name == "BPF_LINK_CREATE"
    assert exc_info.value.errno_name == "ENODEV"
    assert closer.closed == [101, 100]


def test_execute_bpf_load_rollback_tolerates_close_errors():
    kernel = FakeKernel(fail_on={bpfabi.BPF_LINK_CREATE: errno.ENODEV})
    closer = Closer(failing=(101, 100))
    with pytest.raises(bpfexec.BpfSyscallError):
        bpfexec.execute_bpf_load(make_plan(), syscall=kernel, close_fd=closer)
    assert closer.closed == [101, 100]


def test_execute_bpf_load_rejects_bad_results():
    kernel = FakeKernel(fail_on={bpfabi.BPF_MAP_CREATE: errno.EPERM})
    with pytest.raises(bpfexec.BpfSyscallError):
        bpfexec.execute_bpf_load(make_plan(), syscall=kernel)

    def negative(command, payload):
        if command == bpfabi.BPF_MAP_CREATE:
            return 100
        return -errno.ENOMEM

    closer = Closer()
    with pytest.raises(bpfexec.BpfSyscallError) as exc_info:
        bpfexec.execute_bpf_load(
            make_plan(), syscall=negative, close_fd=closer
        )
    assert exc_info.value.errno_name == "ENOMEM"
    assert closer.closed == [100]

    def not_an_fd(command, payload):
        return "nope"

    with pytest.raises(bpfexec.BpfExecError) as exc_info:
        bpfexec.execute_bpf_load(make_plan(), syscall=not_an_fd)
    assert "expected a file descriptor" in str(exc_info.value)


def test_session_close_reverse_order_and_idempotent():
    kernel = FakeKernel()
    closer = Closer()
    session = bpfexec.execute_bpf_load(
        make_plan(), syscall=kernel, close_fd=closer
    )
    assert session.close() == [102, 101, 100]
    assert closer.closed == [102, 101, 100]
    assert session.closed is True
    assert session.closed_fds == [102, 101, 100]
    assert session.close() == []
    assert closer.closed == [102, 101, 100]


def test_session_context_manager_closes():
    kernel = FakeKernel()
    closer = Closer()
    with bpfexec.execute_bpf_load(
        make_plan(), syscall=kernel, close_fd=closer
    ) as session:
        assert session.closed is False
        session.update_slot(1, b"x" * 16)
    assert session.closed is True
    assert closer.closed == [102, 101, 100]


def test_session_close_reports_errors_but_attempts_all():
    kernel = FakeKernel()
    closer = Closer(failing=(101,))
    session = bpfexec.execute_bpf_load(
        make_plan(), syscall=kernel, close_fd=closer
    )
    with pytest.raises(bpfexec.BpfExecError) as exc_info:
        session.close()
    assert "failed to close bpf fd(s)" in str(exc_info.value)
    assert "prog fd 101" in str(exc_info.value)
    assert closer.closed == [102, 101, 100]
    assert session.closed is True
    assert session.closed_fds == [102, 100]


def test_session_map_slot_round_trip():
    kernel = FakeKernel()
    closer = Closer()
    value = bytes(range(16))
    with bpfexec.execute_bpf_load(
        make_plan(), syscall=kernel, close_fd=closer
    ) as session:
        assert session.lookup_slot(3) == b"\x00" * 16
        update_call = session.update_slot(3, value)
        assert update_call.name == "BPF_MAP_UPDATE_ELEM"
        assert session.lookup_slot(3) == value
        assert kernel.maps[100]["values"][b"\x03\x00\x00\x00"] == value
        update_call = session.update_slot(
            5, b"y" * 16, flags=bpfabi.BPF_ANY | bpfabi.BPF_EXIST
        )
        elem = bpfabi.unpack_map_elem(update_call.payload)
        assert elem.map_fd == 100
        assert elem.flags == bpfabi.BPF_EXIST
        assert session.lookup_slot(63) == b"\x00" * 16
        session.delete_slot(3)
        assert session.lookup_slot(3) == b"\x00" * 16
        assert [call.name for call in session.calls] == [
            "BPF_MAP_CREATE",
            "BPF_PROG_LOAD",
            "BPF_LINK_CREATE",
            "BPF_MAP_LOOKUP_ELEM",
            "BPF_MAP_UPDATE_ELEM",
            "BPF_MAP_LOOKUP_ELEM",
            "BPF_MAP_UPDATE_ELEM",
            "BPF_MAP_LOOKUP_ELEM",
            "BPF_MAP_DELETE_ELEM",
            "BPF_MAP_LOOKUP_ELEM",
        ]
        delete_call = session.calls[-2]
        assert len(delete_call.payload) == 32
        assert bpfabi.unpack_map_elem(delete_call.payload).value == 0


def test_session_map_errors_propagate():
    kernel = FakeKernel(missing_error=True)
    closer = Closer()
    with bpfexec.execute_bpf_load(
        make_plan(), syscall=kernel, close_fd=closer
    ) as session:
        with pytest.raises(bpfexec.BpfSyscallError) as exc_info:
            session.lookup_slot(2)
        assert exc_info.value.command_name == "BPF_MAP_LOOKUP_ELEM"
        assert exc_info.value.errno_name == "ENOENT"
        with pytest.raises(bpfexec.BpfSyscallError):
            session.delete_slot(2)
        session.update_slot(2, b"z" * 16)
        assert session.lookup_slot(2) == b"z" * 16
        session.delete_slot(2)


def test_session_rejects_bad_slots_and_values():
    kernel = FakeKernel()
    closer = Closer()
    with bpfexec.execute_bpf_load(
        make_plan(), syscall=kernel, close_fd=closer
    ) as session:
        for slot in (-1, 64, 100, True, "2", 1.0):
            with pytest.raises(ValueError):
                session.lookup_slot(slot)
            with pytest.raises(ValueError):
                session.update_slot(slot, b"x" * 16)
            with pytest.raises(ValueError):
                session.delete_slot(slot)
        with pytest.raises(ValueError) as exc_info:
            session.update_slot(0, b"short")
        assert "exactly 16 bytes" in str(exc_info.value)
        with pytest.raises(ValueError):
            session.update_slot(0, "text")
        with pytest.raises(ValueError):
            session.update_slot(0, b"x" * 16, flags=0x40)
        assert len(session.calls) == 3


def test_session_refuses_operations_after_close():
    kernel = FakeKernel()
    closer = Closer()
    session = bpfexec.execute_bpf_load(
        make_plan(), syscall=kernel, close_fd=closer
    )
    session.close()
    for call in (
        lambda: session.lookup_slot(0),
        lambda: session.update_slot(0, b"x" * 16),
        lambda: session.delete_slot(0),
    ):
        with pytest.raises(bpfexec.BpfExecError) as exc_info:
            call()
        assert "session is closed" in str(exc_info.value)


def test_session_to_dict():
    kernel = FakeKernel()
    closer = Closer()
    session = bpfexec.execute_bpf_load(
        make_plan(map_slots=128, value_size=8),
        syscall=kernel,
        close_fd=closer,
    )
    session.update_slot(4, b"abcd1234")
    document = session.to_dict()
    json.dumps(document)
    assert document["ifindex"] == 7
    assert document["map_fd"] == 100
    assert document["prog_fd"] == 101
    assert document["link_fd"] == 102
    assert document["closed"] is False
    assert document["map"] == {
        "name": "fb_verdict",
        "slots": 128,
        "slot_mask": 127,
        "key_size": 4,
        "value_size": 8,
    }
    assert document["program"]["insn_count"] == 2
    assert document["buffers"]["insns_size"] == 16
    assert document["buffers"]["license_size"] == 4
    assert len(document["calls"]) == 4
    assert document["calls"][3]["name"] == "BPF_MAP_UPDATE_ELEM"
    assert bytes.fromhex(document["calls"][0]["payload_hex"])[:4] == (
        b"\x02\x00\x00\x00"
    )


def test_describe_bpf_load():
    plan = make_plan(map_slots=32, value_size=24, ifindex=2)
    document = bpfexec.describe_bpf_load(plan)
    json.dumps(document)
    assert document["ifindex"] == 2
    assert document["map"]["slots"] == 32
    assert document["map"]["slot_mask"] == 31
    assert document["map"]["attr_size"] == 72
    assert document["program"]["insn_count"] == 2
    assert document["program"]["program_size"] == 16
    assert document["program"]["license_size"] == 4
    assert document["program"]["attr_size"] == 72
    assert document["link"]["target_ifindex"] == 2
    assert document["link"]["attach_type_name"] == "BPF_XDP"
    assert document["link"]["attr_size"] == 16
    assert document["buffers"] == {"insns_size": 16, "license_size": 4}
    assert [call["name"] for call in document["syscalls"]] == [
        "BPF_MAP_CREATE",
        "BPF_PROG_LOAD",
        "BPF_LINK_CREATE",
    ]
    assert [call["result"] for call in document["syscalls"]] == [
        "map_fd",
        "prog_fd",
        "link_fd",
    ]
    assert [call["length"] for call in document["syscalls"]] == [72, 72, 16]
    assert len(document["fd_flow"]) == 3


def test_describe_bpf_load_requires_program():
    plan = make_plan(program=None, insn_count=2)
    with pytest.raises(bpfexec.BpfExecError) as exc_info:
        bpfexec.describe_bpf_load(plan)
    assert "no instruction bytes" in str(exc_info.value)
    with pytest.raises(ValueError):
        bpfexec.describe_bpf_load("plan")


def test_cli_bpf_exec_dry_run_text(capsys, tmp_path):
    path = tmp_path / "prog.bin"
    path.write_bytes(make_program(2))
    rc = main(
        [
            "bpf-exec",
            "--dry-run",
            "--program",
            str(path),
            "--ifindex",
            "2",
            "--map-slots",
            "64",
            "--value-size",
            "24",
        ]
    )
    assert rc == 0
    out = capsys.readouterr().out
    lines = out.strip().splitlines()
    assert lines[0] == (
        "BPF exec (dry run): ifindex 2, map slots 64 (slot mask 0x3f), "
        "key size 4, value size 24"
    )
    assert lines[1] == (
        "Map: firebreak_vmap, type BPF_MAP_TYPE_ARRAY (2), max entries 64, "
        "bpf_attr 72 bytes"
    )
    assert "2 instructions (16 bytes)" in lines[2]
    assert "bpf_attr 72 bytes" in lines[2]
    assert lines[3] == (
        "Link: ifindex 2, attach type BPF_XDP (37), bpf_attr 16 bytes"
    )
    assert lines[4] == (
        "Buffers: instructions 16 bytes, license 4 bytes (NUL-terminated)"
    )
    assert lines[5] == "Syscalls:"
    assert lines[6] == "  1. BPF_MAP_CREATE (0): 72 bytes -> map_fd"
    assert lines[7] == "  2. BPF_PROG_LOAD (5): 72 bytes -> prog_fd"
    assert lines[8] == "  3. BPF_LINK_CREATE (28): 16 bytes -> link_fd"


def test_cli_bpf_exec_dry_run_json(capsys, tmp_path):
    path = tmp_path / "prog.bin"
    path.write_bytes(make_program(3))
    rc = main(
        ["bpf-exec", "--dry-run", "--json", "--program", str(path)]
    )
    assert rc == 0
    document = json.loads(capsys.readouterr().out)
    assert document["ifindex"] == 1
    assert document["map"]["slots"] == 256
    assert document["program"]["insn_count"] == 3
    assert document["program"]["program_size"] == 24
    assert [call["name"] for call in document["syscalls"]] == [
        "BPF_MAP_CREATE",
        "BPF_PROG_LOAD",
        "BPF_LINK_CREATE",
    ]


def test_cli_bpf_exec_errors(capsys, tmp_path):
    assert main(["bpf-exec"]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "requires --program FILE" in captured.err
    assert main(["bpf-exec", "--program", str(tmp_path / "nope")]) == 1
    assert "cannot read program file" in capsys.readouterr().err
    bad = tmp_path / "bad.bin"
    bad.write_bytes(b"\x00" * 7)
    assert main(["bpf-exec", "--dry-run", "--program", str(bad)]) == 2
    assert "multiple of 8" in capsys.readouterr().err
    good = tmp_path / "good.bin"
    good.write_bytes(make_program(1))
    assert main(
        ["bpf-exec", "--dry-run", "--map-slots", "3", "--program", str(good)]
    ) == 2
    assert "power of two" in capsys.readouterr().err
    with pytest.raises(SystemExit) as exc_info:
        main(
            [
                "bpf-exec",
                "--dry-run",
                "--map-flags",
                "bogus",
                "--program",
                str(good),
            ]
        )
    assert exc_info.value.code == 2
    assert "unknown map flag" in capsys.readouterr().err


@pytest.mark.skipif(
    sys.platform == "linux", reason="needs a host without bpf()"
)
def test_cli_bpf_exec_requires_linux(capsys, tmp_path):
    path = tmp_path / "prog.bin"
    path.write_bytes(make_program(1))
    rc = main(["bpf-exec", "--program", str(path)])
    assert rc == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "requires Linux" in captured.err or "require Linux" in captured.err


def test_execute_bpf_load_program_for_map_fd_patches_instructions():
    kernel = FakeKernel()
    plan = make_plan(program=make_program(2))
    patched = bytes([0xAA] * 8 + [0xBB] * 8)
    seen = []

    def patch(map_fd):
        seen.append(map_fd)
        return patched

    session = bpfexec.execute_bpf_load(
        plan, program_for_map_fd=patch, syscall=kernel, close_fd=Closer()
    )
    assert seen == [session.map_fd]
    program = kernel.programs[session.prog_fd]
    assert program["insns"] == patched
    assert session.program == patched
    assert session.insns_size == len(patched)
    session.close()


def test_execute_bpf_load_program_for_map_fd_errors_roll_back():
    kernel = FakeKernel()
    closer = Closer()
    plan = make_plan(program=make_program(2))
    with pytest.raises(ValueError) as exc_info:
        bpfexec.execute_bpf_load(
            plan,
            program_for_map_fd=lambda map_fd: b"short",
            syscall=kernel,
            close_fd=closer,
        )
    assert "patched program" in str(exc_info.value)
    assert len(kernel.maps) == 1
    assert closer.closed == list(kernel.maps)
    assert kernel.programs == {}
    with pytest.raises(ValueError):
        bpfexec.execute_bpf_load(
            plan,
            program_for_map_fd="not-callable",
            syscall=kernel,
            close_fd=closer,
        )
    assert len(kernel.maps) == 1
    with pytest.raises(ValueError):
        bpfexec.execute_bpf_load(
            plan,
            program_for_map_fd=lambda map_fd: "text",
            syscall=kernel,
            close_fd=closer,
        )
    assert len(kernel.maps) == 2
    assert len(closer.closed) == 2
    assert kernel.programs == {}
