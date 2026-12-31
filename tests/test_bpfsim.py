"""Tests for the reusable simulated bpf() kernel (CPU)."""

from __future__ import annotations

import ctypes
import errno

import pytest

from firebreak import bpfabi
from firebreak.bpfexec import BpfExecError, BpfSyscallError
from firebreak.bpfsim import SimulatedBpfKernel
from firebreak.xdpaction import XdpAction
from firebreak.xdpload import load_xdp_program


def test_simulated_bpf_kernel_load_lifecycle():
    kernel = SimulatedBpfKernel()
    assert kernel.stats() == {
        "calls": 0,
        "failed_calls": 0,
        "maps": 0,
        "programs": 0,
        "links": 0,
        "closed_fds": 0,
        "open_fds": 0,
    }
    session = load_xdp_program(
        ifindex=4,
        map_slots=16,
        generation=2,
        syscall=kernel,
        close_fd=kernel.close_fd,
    )
    assert session.map_fd == 100
    assert session.prog_fd == 101
    assert session.link_fd == 102
    assert session.map_fd in kernel.maps
    assert session.prog_fd in kernel.programs
    assert session.link_fd in kernel.links
    program = kernel.programs[session.prog_fd]
    assert len(program["insns"]) == program["attr"].insn_cnt * 8
    assert program["license"].startswith(b"GPL") or program[
        "license"
    ].startswith(b"Dual")
    stats = kernel.stats()
    assert stats["calls"] == 3
    assert stats["maps"] == 1
    assert stats["programs"] == 1
    assert stats["links"] == 1
    assert stats["open_fds"] == 3
    assert stats["closed_fds"] == 0
    names = kernel.to_dict()["call_names"]
    assert names == [
        "BPF_MAP_CREATE",
        "BPF_PROG_LOAD",
        "BPF_LINK_CREATE",
    ]

    session.publish(5, XdpAction.PASS, generation=2, flags=1)
    entry = session.lookup(5)
    assert entry is not None
    assert entry.frame == 5
    assert entry.action == int(XdpAction.PASS)
    assert entry.generation == 2
    assert entry.flags == 1
    values = kernel.map_values(session.map_fd)
    assert len(values) == 1
    assert list(values)[0] == (5).to_bytes(4, "little")
    assert len(next(iter(values.values()))) == 16
    assert kernel.stats()["calls"] == 5
    assert kernel.to_dict()["call_names"][-2:] == [
        "BPF_MAP_UPDATE_ELEM",
        "BPF_MAP_LOOKUP_ELEM",
    ]

    with pytest.raises(KeyError):
        kernel.map_values(9999)

    closed = session.close()
    assert closed == [102, 101, 100]
    stats = kernel.stats()
    assert stats["closed_fds"] == 3
    assert stats["open_fds"] == 0
    document = kernel.to_dict()
    assert document["closed"] == [102, 101, 100]
    assert document["fds"] == {
        "map": [100],
        "program": [101],
        "link": [102],
    }
    assert document["failed"] == []
    with pytest.raises(OSError) as excinfo:
        kernel.close_fd(100)
    assert excinfo.value.errno == errno.EBADF
    with pytest.raises(OSError) as excinfo:
        kernel.close_fd(555)
    assert excinfo.value.errno == errno.EBADF


def test_simulated_bpf_kernel_map_elem_ops():
    kernel = SimulatedBpfKernel()
    session = load_xdp_program(
        map_slots=16, syscall=kernel, close_fd=kernel.close_fd
    )
    key = ctypes.c_uint32(7)
    source = ctypes.create_string_buffer(b"0123456789abcdef", 16)
    dest = ctypes.create_string_buffer(16)
    update = bpfabi.map_update_call(
        session.map_fd, ctypes.addressof(key), ctypes.addressof(source)
    )
    assert kernel(update.command, update.payload) == 0
    assert kernel.map_values(session.map_fd) == {
        (7).to_bytes(4, "little"): b"0123456789abcdef"
    }
    lookup = bpfabi.map_lookup_call(
        session.map_fd, ctypes.addressof(key), ctypes.addressof(dest)
    )
    assert kernel(lookup.command, lookup.payload) == 0
    assert dest.raw == b"0123456789abcdef"
    delete = bpfabi.map_delete_call(session.map_fd, ctypes.addressof(key))
    assert kernel(delete.command, delete.payload) == 0
    assert kernel.map_values(session.map_fd) == {}
    # an absent lookup on a zero-fill kernel reads as an empty value
    dest2 = ctypes.create_string_buffer(b"x" * 16, 16)
    lookup2 = bpfabi.map_lookup_call(
        session.map_fd, ctypes.addressof(key), ctypes.addressof(dest2)
    )
    assert kernel(lookup2.command, lookup2.payload) == 0
    assert dest2.raw == b"\x00" * 16
    session.close()


def test_simulated_bpf_kernel_missing_error_and_bad_fd():
    kernel = SimulatedBpfKernel(missing_error=True)
    session = load_xdp_program(
        map_slots=8, syscall=kernel, close_fd=kernel.close_fd
    )
    assert session.lookup(3) is None
    session.publish(3, XdpAction.PASS)
    assert session.lookup(3) is not None
    key = ctypes.c_uint32(7)
    bogus = bpfabi.map_lookup_call(
        session.map_fd, ctypes.addressof(key), ctypes.addressof(
            ctypes.create_string_buffer(16)
        )
    )
    kernel.missing_error = False
    session.close()
    with pytest.raises(BpfSyscallError) as excinfo:
        kernel(
            bpfabi.BPF_MAP_LOOKUP_ELEM,
            bpfabi.map_lookup_call(
                9999, ctypes.addressof(key), ctypes.addressof(
                    ctypes.create_string_buffer(16)
                )
            ).payload,
        )
    assert excinfo.value.errno == errno.EBADF
    assert bogus.command == bpfabi.BPF_MAP_LOOKUP_ELEM
    with pytest.raises(BpfSyscallError) as excinfo:
        kernel(12345, b"\x00" * 4)
    assert excinfo.value.errno == errno.EINVAL


def test_simulated_bpf_kernel_fail_on_rolls_back_load():
    kernel = SimulatedBpfKernel(
        fail_on={bpfabi.BPF_PROG_LOAD: errno.EPERM}
    )
    with pytest.raises(BpfExecError):
        load_xdp_program(
            map_slots=8, syscall=kernel, close_fd=kernel.close_fd
        )
    assert kernel.closed == [100]
    stats = kernel.stats()
    assert stats["failed_calls"] == 1
    assert stats["maps"] == 1
    assert stats["programs"] == 0
    assert stats["links"] == 0
    assert stats["open_fds"] == 0
    failed = kernel.to_dict()["failed"]
    assert failed == [
        {
            "command": bpfabi.BPF_PROG_LOAD,
            "command_name": "BPF_PROG_LOAD",
            "errno": errno.EPERM,
            "errno_name": "EPERM",
        }
    ]
    with pytest.raises(ValueError):
        SimulatedBpfKernel(first_fd=-1)
    with pytest.raises(ValueError):
        SimulatedBpfKernel(first_fd=True)
