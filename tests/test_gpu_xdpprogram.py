"""Real RTX 3090 tests for the eBPF XDP verdict program interpreter."""

from __future__ import annotations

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
from firebreak.xdpaction import (  # noqa: E402
    REASON_MISMATCHED_VERDICT,
    VerdictMapSink,
    XdpAction,
    XdpActionShim,
    XdpVerdictMap,
)
from firebreak.xdpprogram import build_verdict_program  # noqa: E402
from tests import pcapgen  # noqa: E402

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


def _run_program_pipeline(
    classifier,
    frames,
    *,
    batch_size: int,
    slots: int,
    generation_offset: int = 0,
):
    """Replay frames, emitting each batch into the map and running the program."""
    path = LivePath(classifier, max_inflight_batches=2)
    verdict_map = XdpVerdictMap(slots)
    sink = VerdictMapSink(verdict_map)
    shim = XdpActionShim(verdict_map)
    results = []
    for start in range(0, len(frames), batch_size):
        batch = frames[start:start + batch_size]
        decisions = path.process_batch(batch)
        active = path.metrics().get("policy_generation", 0)
        if not isinstance(active, int):
            active = 0
        sink.generation = active
        for decision in decisions:
            sink.emit(decision)
        shim_results = shim.apply_batch(
            [frame.index for frame in batch], active
        )
        program = build_verdict_program(
            map_fd=7,
            map_slots=slots,
            generation=active + generation_offset,
        )
        for shim_result in shim_results:
            action = program.run(verdict_map, shim_result.index)
            results.append((shim_result, action))
    return results, verdict_map


@requires_gpu
def test_gpu_verdict_program_matches_shim_and_live_decisions():
    ruleset = parse_rules_text(RULES)
    frames = _frames(count=2)
    results, verdict_map = _run_program_pipeline(
        GpuBatchClassifier(ruleset, threads_per_block=256),
        frames,
        batch_size=3,
        slots=16,
    )
    assert len(results) == 10
    assert all(
        action == shim_result.action
        for shim_result, action in results
    )
    actions = [action for _, action in results]
    assert actions.count(XdpAction.PASS) == 6
    assert actions.count(XdpAction.DROP) == 4
    live_ref = run_live(
        LivePath(CpuBatchClassifier(ruleset)), frames, batch_size=3
    )
    expected = [
        XdpAction.PASS if decision.passed else XdpAction.DROP
        for decision in live_ref
    ]
    assert actions == expected


@requires_gpu
def test_gpu_verdict_program_small_map_fails_closed():
    ruleset = parse_rules_text(RULES)
    frames = _frames()
    results, _ = _run_program_pipeline(
        GpuBatchClassifier(ruleset, threads_per_block=256),
        frames,
        batch_size=5,
        slots=2,
    )
    assert len(results) == 5
    assert all(
        action == shim_result.action
        for shim_result, action in results
    )
    for index in (0, 1, 2):
        shim_result, action = results[index]
        assert shim_result.reason == REASON_MISMATCHED_VERDICT
        assert shim_result.action == XdpAction.DROP
        assert action == XdpAction.DROP
    assert results[3][1] == XdpAction.PASS
    assert results[4][1] == XdpAction.DROP


@requires_gpu
def test_gpu_verdict_program_stale_generation_fails_closed():
    ruleset = parse_rules_text(RULES)
    frames = _frames(count=2)
    results, _ = _run_program_pipeline(
        GpuBatchClassifier(ruleset, threads_per_block=256),
        frames,
        batch_size=3,
        slots=16,
        generation_offset=1,
    )
    assert len(results) == 10
    assert any(
        shim_result.action == XdpAction.PASS
        for shim_result, _ in results
    )
    assert all(
        action == XdpAction.DROP for _, action in results
    )
