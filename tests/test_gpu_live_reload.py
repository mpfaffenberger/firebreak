"""Real RTX 3090 tests for live rule reload and rollback."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

np = pytest.importorskip("numpy")

from firebreak.cli import main  # noqa: E402
from firebreak.gpu import gpu_available  # noqa: E402
from firebreak.livepath import (  # noqa: E402
    DROP,
    PASS,
    CpuBatchClassifier,
    GpuBatchClassifier,
    LivePath,
    run_live,
)
from firebreak.pcap import RawFrame  # noqa: E402
from firebreak.rules import parse_rules_text  # noqa: E402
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

RELOAD_RULES = """
version: 1
default_action: accept
rules:
  - name: drop-telnet-b
    action: drop
    protocol: tcp
    dst_port: 23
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


def _frames() -> list[RawFrame]:
    frames = [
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
    return [_raw_frame(data, index) for index, data in enumerate(frames)]


@requires_gpu
def test_gpu_live_reload_matches_cpu():
    ruleset = parse_rules_text(RULES)
    strict = parse_rules_text(RELOAD_RULES)
    frames = _frames()
    cpu_path = LivePath(CpuBatchClassifier(ruleset), max_inflight_batches=2)
    gpu_path = LivePath(GpuBatchClassifier(ruleset), max_inflight_batches=2)
    reloads = [(3, strict, "strict.yaml")]
    cpu_decisions = run_live(cpu_path, frames, batch_size=2, reloads=reloads)
    gpu_decisions = run_live(gpu_path, frames, batch_size=2, reloads=reloads)
    assert [d.to_dict() for d in gpu_decisions] == [
        d.to_dict() for d in cpu_decisions
    ]
    assert [d.generation for d in gpu_decisions] == [1, 1, 2, 2, 2]
    assert [d.action for d in gpu_decisions] == [
        PASS, DROP, PASS, PASS, DROP
    ]
    cpu_metrics = cpu_path.metrics()
    gpu_metrics = gpu_path.metrics()
    for key in (
        "batches",
        "packets",
        "passed",
        "dropped",
        "logged",
        "marked",
        "unparsed_frames",
        "fault_batches",
        "backpressure_events",
        "policy_generation",
        "policy_reloads",
        "policy_rollbacks",
        "staged_policy",
        "reloads",
    ):
        assert gpu_metrics[key] == cpu_metrics[key], key
    assert gpu_path.classifier.generation == 2
    assert gpu_path.classifier.buffers.generation == 2
    assert gpu_path.classifier.reloads[-1].source == "strict.yaml"


@requires_gpu
def test_gpu_live_staged_reload_leaves_active_table_until_activate():
    ruleset = parse_rules_text(RULES)
    strict = parse_rules_text(RELOAD_RULES)
    frames = _frames()
    gpu_path = LivePath(GpuBatchClassifier(ruleset))
    first = gpu_path.process_batch(frames[:2])
    assert [d.generation for d in first] == [1, 1]

    staged = gpu_path.stage(strict, source="strict.yaml")
    assert staged.generation == 2
    metrics = gpu_path.metrics()
    assert metrics["policy_generation"] == 1
    assert metrics["staged_policy"] == 1
    still = gpu_path.process_batch(frames[:2])
    assert [d.generation for d in still] == [1, 1]
    assert still[0].rule == "allow-web"
    assert still[1].rule is None

    activated = gpu_path.activate()
    assert activated is not None
    assert activated.generation == 2
    reloaded = gpu_path.process_batch(frames[:2])
    assert [d.generation for d in reloaded] == [2, 2]
    assert reloaded[0].action == PASS
    assert reloaded[0].rule is None
    assert reloaded[1].rule == "drop-telnet-b"
    assert gpu_path.metrics()["staged_policy"] == 0


@requires_gpu
def test_gpu_live_rollback_matches_cpu():
    ruleset = parse_rules_text(RULES)
    strict = parse_rules_text(RELOAD_RULES)
    frames = _frames()
    cpu_path = LivePath(CpuBatchClassifier(ruleset))
    gpu_path = LivePath(GpuBatchClassifier(ruleset))
    cpu_path.reload(strict, source="strict.yaml")
    gpu_path.reload(strict, source="strict.yaml")
    cpu_first = cpu_path.process_batch(frames[:3])
    gpu_first = gpu_path.process_batch(frames[:3])
    assert [d.to_dict() for d in gpu_first] == [
        d.to_dict() for d in cpu_first
    ]
    assert all(d.generation == 2 for d in gpu_first)

    gpu_rolled = gpu_path.rollback()
    cpu_rolled = cpu_path.rollback()
    assert gpu_rolled is not None
    assert gpu_rolled.generation == cpu_rolled.generation == 3
    assert gpu_rolled.ruleset is ruleset
    cpu_after = cpu_path.process_batch(frames[:2])
    gpu_after = gpu_path.process_batch(frames[:2])
    assert [d.to_dict() for d in gpu_after] == [d.to_dict() for d in cpu_after]
    assert gpu_after[0].rule == "allow-web"
    assert all(d.generation == 3 for d in gpu_after)
    assert gpu_path.metrics()["policy_rollbacks"] == 1


def _write_cli_fixtures(tmp_path: Path):
    rules_path = tmp_path / "rules.yaml"
    rules_path.write_text(RULES, encoding="utf-8")
    strict_path = tmp_path / "strict.yaml"
    strict_path.write_text(RELOAD_RULES, encoding="utf-8")
    frames = _frames()
    pcap_path = tmp_path / "sample.pcap"
    pcap_path.write_bytes(
        pcapgen.pcap([(f.ts_sec, f.ts_frac, f.data) for f in frames])
    )
    return rules_path, strict_path, pcap_path


@requires_gpu
def test_gpu_live_reload_large_stream_matches_cpu():
    ruleset = parse_rules_text(RULES)
    strict = parse_rules_text(RELOAD_RULES)
    base = _frames()
    frames = [
        _raw_frame(frame.data, index)
        for index, frame in enumerate(base * 16)
    ]
    cpu_path = LivePath(CpuBatchClassifier(ruleset), max_inflight_batches=2)
    gpu_path = LivePath(
        GpuBatchClassifier(ruleset, threads_per_block=64),
        max_inflight_batches=2,
    )
    reloads = [(21, strict, "strict.yaml"), (63, ruleset, "rules.yaml")]
    cpu_decisions = run_live(cpu_path, frames, batch_size=16, reloads=reloads)
    gpu_decisions = run_live(gpu_path, frames, batch_size=16, reloads=reloads)
    assert len(gpu_decisions) == 80
    assert [d.to_dict() for d in gpu_decisions] == [
        d.to_dict() for d in cpu_decisions
    ]
    assert gpu_path.metrics()["policy_generation"] == 3
    assert gpu_path.metrics()["policy_reloads"] == 2
    assert gpu_path.metrics()["packets"] == 80
    assert [event["generation"] for event in gpu_path.metrics()["reloads"]] == [
        2,
        3,
    ]


@requires_gpu
def test_gpu_live_apply_cli_reload_matches_cpu(tmp_path, capsys):
    rules_path, strict_path, pcap_path = _write_cli_fixtures(tmp_path)
    common = [
        "live-apply",
        "--rules",
        str(rules_path),
        "--batch-size",
        "2",
        "--reload",
        f"3={strict_path}",
        "--json",
    ]
    assert main(common + [str(pcap_path)]) == 0
    cpu_doc = json.loads(capsys.readouterr().out)
    assert main(common + ["--engine", "gpu", str(pcap_path)]) == 0
    gpu_doc = json.loads(capsys.readouterr().out)
    assert gpu_doc["engine"] == "gpu-live"
    assert gpu_doc["gpu"] and "RTX 3090" in gpu_doc["gpu"]
    assert gpu_doc["decisions"] == cpu_doc["decisions"]
    assert [d["generation"] for d in gpu_doc["decisions"]] == [1, 1, 2, 2, 2]
    for key in (
        "policy_generation",
        "policy_reloads",
        "policy_rollbacks",
        "staged_policy",
        "reloads",
    ):
        assert gpu_doc[key] == cpu_doc[key], key
