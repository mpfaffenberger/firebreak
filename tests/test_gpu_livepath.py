"""Real RTX 3090 tests for the fail-closed live path with GPU classification."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

np = pytest.importorskip("numpy")

import firebreak.gpu as gpu_module  # noqa: E402
from firebreak.cli import main  # noqa: E402
from firebreak.gpu import GpuUnavailableError, gpu_available  # noqa: E402
from firebreak.livepath import (  # noqa: E402
    DROP,
    PASS,
    REASON_FAULT,
    REASON_QUARANTINE,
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

ACCEPT_DEFAULT_RULES = """
version: 1
default_action: accept
rules:
  - name: drop-telnet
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


def _decisions_without_generation(decisions):
    return [
        {k: v for k, v in decision.to_dict().items() if k != "generation"}
        for decision in decisions
    ]


@requires_gpu
def test_gpu_live_decisions_match_cpu_reference():
    ruleset = parse_rules_text(RULES)
    frames = _frames()
    cpu_path = LivePath(CpuBatchClassifier(ruleset), max_inflight_batches=2)
    gpu_path = LivePath(GpuBatchClassifier(ruleset), max_inflight_batches=2)
    cpu_decisions = run_live(cpu_path, frames, batch_size=2)
    gpu_decisions = run_live(gpu_path, frames, batch_size=2)
    assert _decisions_without_generation(gpu_decisions) == (
        _decisions_without_generation(cpu_decisions)
    )
    assert all(decision.generation == 1 for decision in gpu_decisions)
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
        "invalid_action_packets",
        "missing_verdict_packets",
        "mismatched_verdict_packets",
        "backpressure_events",
        "fault_batches",
        "fault_packets",
        "recovered_batches",
    ):
        assert gpu_metrics[key] == cpu_metrics[key], key
    assert gpu_metrics["fault_batches"] == 0


@requires_gpu
def test_gpu_live_accept_default_still_drops_unparsed():
    ruleset = parse_rules_text(ACCEPT_DEFAULT_RULES)
    frames = _frames()
    cpu_path = LivePath(CpuBatchClassifier(ruleset))
    gpu_path = LivePath(GpuBatchClassifier(ruleset))
    cpu_decisions = cpu_path.process_batch(frames)
    gpu_decisions = gpu_path.process_batch(frames)
    assert _decisions_without_generation(gpu_decisions) == (
        _decisions_without_generation(cpu_decisions)
    )
    assert gpu_decisions[4].action == DROP
    assert gpu_decisions[4].reason == "unparsed-frame"
    assert gpu_decisions[0].action == PASS
    assert gpu_path.metrics()["unparsed_frames"] == 1


@requires_gpu
def test_gpu_live_large_batch_matches_cpu():
    ruleset = parse_rules_text(RULES)
    base = _frames()
    frames = [
        _raw_frame(frame.data, index)
        for index, frame in enumerate(base * 24)
    ]
    cpu_path = LivePath(CpuBatchClassifier(ruleset))
    gpu_path = LivePath(GpuBatchClassifier(ruleset, threads_per_block=64))
    cpu_decisions = run_live(cpu_path, frames, batch_size=64)
    gpu_decisions = run_live(gpu_path, frames, batch_size=64)
    assert len(gpu_decisions) == len(frames)
    assert _decisions_without_generation(gpu_decisions) == (
        _decisions_without_generation(cpu_decisions)
    )
    assert gpu_path.metrics()["passed"] == cpu_path.metrics()["passed"]
    assert gpu_path.metrics()["dropped"] == cpu_path.metrics()["dropped"]
    assert gpu_path.metrics()["packets"] == 120
    assert gpu_path.metrics()["batches"] == 2


@requires_gpu
def test_gpu_live_fault_fails_closed_and_recovers():
    ruleset = parse_rules_text(RULES)
    real = GpuBatchClassifier(ruleset)

    class _FlakyGpu:
        def __init__(self) -> None:
            self.calls = 0

        def classify_batch(self, frames):
            self.calls += 1
            if self.calls == 1:
                raise RuntimeError("simulated CUDA launch failure")
            return real.classify_batch(frames)

    frames = _frames()
    path = LivePath(_FlakyGpu())
    failed = path.process_batch(frames[:2])
    assert [(d.action, d.reason) for d in failed] == [
        (DROP, REASON_FAULT),
        (DROP, REASON_FAULT),
    ]
    after = path.process_batch(frames[2:])
    assert [d.action for d in after] == [PASS, PASS, DROP]
    assert after[2].reason == "unparsed-frame"
    metrics = path.metrics()
    assert metrics["fault_batches"] == 1
    assert metrics["fault_packets"] == 2
    assert metrics["recovered_batches"] == 1
    assert metrics["faults"][0]["error"] == "RuntimeError"


def _write_fixtures(tmp_path: Path):
    rules_path = tmp_path / "rules.yaml"
    rules_path.write_text(RULES, encoding="utf-8")
    frames = _frames()
    pcap_path = tmp_path / "sample.pcap"
    pcap_path.write_bytes(
        pcapgen.pcap([(f.ts_sec, f.ts_frac, f.data) for f in frames])
    )
    return rules_path, pcap_path


@requires_gpu
def test_live_apply_cli_gpu_engine_matches_cpu(tmp_path, capsys):
    rules_path, pcap_path = _write_fixtures(tmp_path)
    rc = main(["live-apply", "--rules", str(rules_path), "--json", str(pcap_path)])
    cpu_doc = json.loads(capsys.readouterr().out)
    assert rc == 0

    rc = main(
        [
            "live-apply",
            "--engine",
            "gpu",
            "--batch-size",
            "2",
            "--rules",
            str(rules_path),
            "--json",
            str(pcap_path),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    gpu_doc = json.loads(captured.out)
    assert gpu_doc["engine"] == "gpu-live"
    assert gpu_doc["gpu"] and "RTX 3090" in gpu_doc["gpu"]
    assert gpu_doc["batch_size"] == 2
    for doc in (cpu_doc, gpu_doc):
        for decision in doc["decisions"]:
            decision.pop("generation", None)
    assert gpu_doc["decisions"] == cpu_doc["decisions"]
    assert gpu_doc["passed"] == cpu_doc["passed"]
    assert gpu_doc["dropped"] == cpu_doc["dropped"]
    assert gpu_doc["fault_batches"] == 0


@requires_gpu
def test_live_apply_cli_gpu_text(tmp_path, capsys):
    rules_path, pcap_path = _write_fixtures(tmp_path)
    rc = main(
        [
            "live-apply",
            "--engine",
            "gpu",
            "--rules",
            str(rules_path),
            str(pcap_path),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    lines = captured.out.splitlines()
    assert lines[0] == "0 pass accept allow-web"
    assert "2 pass mark dns-mark mark" in lines
    assert any(line.startswith("GPU: ") for line in lines)


def test_live_apply_cli_gpu_unavailable(tmp_path, capsys, monkeypatch):
    rules_path, pcap_path = _write_fixtures(tmp_path)
    monkeypatch.setattr(gpu_module, "gpu_available", lambda: False)
    rc = main(
        [
            "live-apply",
            "--engine",
            "gpu",
            "--rules",
            str(rules_path),
            str(pcap_path),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 2
    assert "error:" in captured.err


def test_gpu_batch_classifier_requires_cuda(monkeypatch):
    ruleset = parse_rules_text(RULES)
    monkeypatch.setattr(gpu_module, "gpu_available", lambda: False)
    with pytest.raises(GpuUnavailableError):
        GpuBatchClassifier(ruleset)
    with pytest.raises(ValueError):
        GpuBatchClassifier(ruleset, threads_per_block=0)


@requires_gpu
def test_live_apply_cli_gpu_prometheus_export(tmp_path, capsys):
    rules_path, pcap_path = _write_fixtures(tmp_path)
    prometheus_path = tmp_path / "gpu.prom"
    rc = main(
        [
            "live-apply",
            "--engine",
            "gpu",
            "--rules",
            str(rules_path),
            "--prometheus",
            str(prometheus_path),
            str(pcap_path),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    text = prometheus_path.read_text(encoding="utf-8")
    assert 'firebreak_live_packets_total{engine="gpu-live"} 5' in text
    assert 'firebreak_live_passed_total{engine="gpu-live"} 3' in text
    assert 'firebreak_live_dropped_total{engine="gpu-live"} 2' in text
    assert 'firebreak_live_unparsed_frames_total{engine="gpu-live"} 1' in text
    assert 'firebreak_live_gpu_info{engine="gpu-live",gpu="' in text
    assert "RTX 3090" in text
    assert 'firebreak_build_info{version="' in text


@requires_gpu
def test_gpu_live_quarantine_latches_and_resumes_after_reset():
    ruleset = parse_rules_text(RULES)
    frames = _frames()[:2]
    gpu_classifier = GpuBatchClassifier(ruleset, threads_per_block=64)
    calls = []

    class _FlakyGpu:
        def classify_batch(self, batch):
            calls.append(len(batch))
            if len(calls) <= 2:
                raise RuntimeError("simulated CUDA failure")
            return gpu_classifier.classify_batch(batch)

    path = LivePath(_FlakyGpu(), max_consecutive_faults=2)
    for _ in range(2):
        decisions = path.process_batch(frames)
        assert [d.reason for d in decisions] == [
            REASON_FAULT,
            REASON_FAULT,
        ]
    assert path.quarantined is True
    assert len(calls) == 2

    quarantined = path.process_batch(frames)
    assert [(d.action, d.reason) for d in quarantined] == [
        (DROP, REASON_QUARANTINE),
        (DROP, REASON_QUARANTINE),
    ]
    assert all(d.log for d in quarantined)
    assert len(calls) == 2
    metrics = path.metrics()
    assert metrics["quarantine_batches"] == 1
    assert metrics["quarantine_packets"] == 2

    assert path.reset() is True
    resumed = path.process_batch(frames)
    assert [(d.action, d.rule, d.generation) for d in resumed] == [
        (PASS, "allow-web", 1),
        (DROP, None, 1),
    ]
    assert len(calls) == 3
    metrics = path.metrics()
    assert metrics["quarantined"] == 0
    assert metrics["quarantine_resets"] == 1
    assert metrics["recovered_batches"] == 1
    assert metrics["fault_batches"] == 2
    assert metrics["quarantine_batches"] == 1
