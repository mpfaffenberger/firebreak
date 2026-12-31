"""Real RTX 3090 tests for the end-to-end XDP verdict program loader."""

from __future__ import annotations

import pytest

np = pytest.importorskip("numpy")

from firebreak.gpu import gpu_available  # noqa: E402
from firebreak.livepath import (  # noqa: E402
    GpuBatchClassifier,
    LivePath,
    run_live,
    CpuBatchClassifier,
)
from firebreak.pcap import RawFrame  # noqa: E402
from firebreak.rules import parse_rules_text  # noqa: E402
from firebreak.xdpaction import XdpAction  # noqa: E402
from firebreak.xdpload import load_xdp_program  # noqa: E402
from firebreak.xdpprogram import (  # noqa: E402
    BPF_PSEUDO_MAP_FD,
    unpack_program,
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


@requires_gpu
def test_gpu_xdp_load_publishes_gpu_decisions_into_patched_program():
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
        syscall=kernel,
        close_fd=closer,
    )
    loaded = kernel.programs[session.prog_fd]["insns"]
    assert loaded == session.program.program
    assert _map_ref_imm(loaded) == session.map_fd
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
    session.close()
    assert closer.closed == [session.link_fd, session.prog_fd, session.map_fd]


@requires_gpu
def test_gpu_xdp_load_stale_generation_fails_closed():
    ruleset = parse_rules_text(RULES)
    frames = _frames()
    decisions = _gpu_decisions(ruleset, frames, batch_size=5)
    kernel = FakeKernel()
    closer = Closer()
    session = load_xdp_program(
        map_slots=16,
        generation=1,
        syscall=kernel,
        close_fd=closer,
    )
    expected = _expected(decisions)
    for decision in decisions:
        session.publish(
            decision.index,
            XdpAction.PASS if decision.passed else XdpAction.DROP,
            generation=0,
        )
    assert [session.evaluate(d.index) for d in decisions] == [
        XdpAction.DROP
    ] * len(decisions)
    for decision in decisions:
        session.publish(
            decision.index,
            XdpAction.PASS if decision.passed else XdpAction.DROP,
        )
    assert [session.evaluate(d.index) for d in decisions] == expected
    assert expected.count(XdpAction.PASS) == 3
    session.close()


@requires_gpu
def test_gpu_xdp_load_slot_collisions_fail_closed():
    ruleset = parse_rules_text(RULES)
    frames = _frames()
    decisions = _gpu_decisions(ruleset, frames, batch_size=5)
    assert decisions[0].passed is True
    verdict = XdpAction.PASS if decisions[0].passed else XdpAction.DROP
    kernel = FakeKernel()
    closer = Closer()
    session = load_xdp_program(
        map_slots=2,
        generation=0,
        syscall=kernel,
        close_fd=closer,
    )
    for decision in decisions:
        session.publish(
            decision.index,
            XdpAction.PASS if decision.passed else XdpAction.DROP,
        )
    assert verdict == XdpAction.PASS
    assert session.evaluate(0) == XdpAction.DROP
    assert session.lookup(0) is None
    for index in (1, 2):
        assert session.evaluate(index) == XdpAction.DROP
    for index in (3, 4):
        assert session.evaluate(index) == _expected(
            [decisions[index]]
        )[0]
    assert session.lookup(4).frame == 4
    session.close()
