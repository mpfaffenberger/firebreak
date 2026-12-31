"""Real RTX 3090 tests for verifying GPU-published XDP verdict programs."""

from __future__ import annotations

import dataclasses

import pytest

np = pytest.importorskip("numpy")

from firebreak.gpu import gpu_available  # noqa: E402
from firebreak.livepath import (  # noqa: E402
    CpuBatchClassifier,
    GpuBatchClassifier,
    LivePath,
    run_live,
)
from firebreak.pcap import RawFrame  # noqa: E402
from firebreak.rules import parse_rules_text  # noqa: E402
from firebreak.xdpaction import XdpAction  # noqa: E402
from firebreak.xdpload import load_xdp_program  # noqa: E402
from firebreak.xdpprogram import (  # noqa: E402
    BPF_ALU64,
    BPF_K,
    BPF_MOV,
    BPF_PSEUDO_MAP_FD,
    pack_program,
    unpack_program,
)
from firebreak.xdpverify import (  # noqa: E402
    VERDICT_ALLOWED_RETURNS,
    XdpVerifyError,
    verify_verdict_program,
    verify_xdp_program,
)
from tests import pcapgen  # noqa: E402
from tests.test_bpfexec import Closer, FakeKernel  # noqa: E402

GPU_REASON = "CUDA GPU or Numba CUDA toolchain unavailable"
requires_gpu = pytest.mark.skipif(not gpu_available(), reason=GPU_REASON)

RULES = """
version: 1
default_action: drop
rules:
  - name: allow-web
    action: accept
    protocol: tcp
    dst_port: 80
  - name: dns-mark
    action: mark
    protocol: udp
    dst_port: 53
  - name: log-icmp
    action: log
    protocol: icmp
"""


def _raw_frame(data: bytes, index: int) -> RawFrame:
    return RawFrame(
        index=index,
        ts_sec=1700000000,
        ts_frac=index + 1,
        ts_resolution=1_000_000,
        orig_len=len(data),
        data=data,
    )


def _frames(count: int = 1) -> list[RawFrame]:
    base = [
        pcapgen.ethernet(
            pcapgen.ipv4("10.0.0.1", "10.0.0.2", 6, pcapgen.tcp(40000, 80))
        ),
        pcapgen.ethernet(
            pcapgen.ipv4("10.0.0.1", "10.0.0.2", 6, pcapgen.tcp(40000, 23))
        ),
        pcapgen.ethernet(
            pcapgen.ipv4("10.0.0.1", "10.0.0.2", 17, pcapgen.udp(5353, 53))
        ),
        pcapgen.ethernet(
            pcapgen.ipv4("10.0.0.1", "10.0.0.2", 1, pcapgen.icmp())
        ),
        pcapgen.ethernet(b"\x00" * 28, ethertype=0x0806),
    ]
    data = base * count
    return [_raw_frame(frame, index) for index, frame in enumerate(data)]


def _gpu_decisions(ruleset, frames, batch_size):
    path = LivePath(
        GpuBatchClassifier(ruleset, threads_per_block=256),
        max_inflight_batches=2,
    )
    decisions = []
    for start in range(0, len(frames), batch_size):
        decisions.extend(path.process_batch(frames[start:start + batch_size]))
    return decisions


def _map_ref_imm(program_bytes):
    refs = [
        insn.imm
        for insn in unpack_program(program_bytes)
        if insn.code == 0x18 and insn.src == BPF_PSEUDO_MAP_FD
    ]
    assert len(refs) == 1
    return refs[0]


def _expected(decisions):
    return [
        XdpAction.PASS if decision.passed else XdpAction.DROP
        for decision in decisions
    ]


def _tamper_exit_action(program_bytes):
    insns = unpack_program(program_bytes)
    tampered = []
    changed = False
    for insn in insns:
        if (
            not changed
            and insn.code == BPF_ALU64 | BPF_MOV | BPF_K
            and insn.dst == 0
            and insn.imm == 1
        ):
            tampered.append(dataclasses.replace(insn, imm=3))
            changed = True
        else:
            tampered.append(insn)
    assert changed
    return pack_program(tampered)


@requires_gpu
def test_gpu_xdp_verify_accepts_gpu_published_verdict_program():
    ruleset = parse_rules_text(RULES)
    frames = _frames(count=2)
    decisions = _gpu_decisions(ruleset, frames, batch_size=3)
    assert len(decisions) == 10
    kernel = FakeKernel()
    closer = Closer()
    session = load_xdp_program(
        ifindex=2,
        map_slots=16,
        generation=0,
        verify=True,
        syscall=kernel,
        close_fd=closer,
    )
    loaded = kernel.programs[session.prog_fd]["insns"]
    assert loaded == session.program.program
    assert _map_ref_imm(loaded) == session.map_fd
    result = verify_verdict_program(loaded, expect_map_fd=session.map_fd)
    assert result.insn_count == 23
    assert result.exit_actions == (1, 2)
    assert result.exit_pcs == (20, 22)
    assert result.helper_calls == (10,)
    assert result.map_fds == (session.map_fd,)
    assert result.stack_bytes == 4
    assert result.unreachable_insns == ()
    assert verify_xdp_program(
        loaded,
        expect_map_fd=session.map_fd,
        allowed_returns=VERDICT_ALLOWED_RETURNS,
    ) == result

    for decision in decisions:
        session.publish(
            decision.index,
            XdpAction.PASS if decision.passed else XdpAction.DROP,
        )
    evaluated = [session.evaluate(decision.index) for decision in decisions]
    expected = _expected(decisions)
    assert evaluated == expected
    assert evaluated.count(XdpAction.PASS) == 6
    assert evaluated.count(XdpAction.DROP) == 4
    cpu_ref = run_live(
        LivePath(CpuBatchClassifier(ruleset)), frames, batch_size=3
    )
    assert evaluated == [
        XdpAction.PASS if decision.passed else XdpAction.DROP
        for decision in cpu_ref
    ]

    tampered = _tamper_exit_action(loaded)
    with pytest.raises(XdpVerifyError) as excinfo:
        verify_verdict_program(tampered, expect_map_fd=session.map_fd)
    assert excinfo.value.reason == "disallowed_return"
    assert "XDP_TX" in str(excinfo.value)
    session.close()
    assert closer.closed == [session.link_fd, session.prog_fd, session.map_fd]


@requires_gpu
def test_gpu_xdp_verify_large_batch_under_verified_program():
    ruleset = parse_rules_text(RULES)
    frames = _frames(count=8)
    decisions = _gpu_decisions(ruleset, frames, batch_size=7)
    assert len(decisions) == 40
    kernel = FakeKernel()
    closer = Closer()
    session = load_xdp_program(
        ifindex=3,
        map_slots=64,
        generation=5,
        verify=True,
        syscall=kernel,
        close_fd=closer,
    )
    loaded = kernel.programs[session.prog_fd]["insns"]
    result = verify_verdict_program(loaded, expect_map_fd=session.map_fd)
    assert result.exit_actions == (1, 2)
    assert result.map_fds == (session.map_fd,)
    assert result.helper_calls == (10,)
    assert result.stack_bytes == 4
    for decision in decisions:
        session.publish(
            decision.index,
            XdpAction.PASS if decision.passed else XdpAction.DROP,
        )
    evaluated = [session.evaluate(decision.index) for decision in decisions]
    assert evaluated == _expected(decisions)
    assert evaluated.count(XdpAction.PASS) == 24
    assert evaluated.count(XdpAction.DROP) == 16
    cpu_ref = run_live(
        LivePath(CpuBatchClassifier(ruleset)), frames, batch_size=7
    )
    assert evaluated == [
        XdpAction.PASS if decision.passed else XdpAction.DROP
        for decision in cpu_ref
    ]
    session.close()
    assert closer.closed == [session.link_fd, session.prog_fd, session.map_fd]
