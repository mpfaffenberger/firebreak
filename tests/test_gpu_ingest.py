"""Real RTX 3090 tests for ingress ring + live path with GPU classification."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

np = pytest.importorskip("numpy")

import firebreak.gpu as gpu_module  # noqa: E402
from firebreak.cli import main  # noqa: E402
from firebreak.gpu import gpu_available  # noqa: E402
from firebreak.ingest import IngestLoop, ListSource  # noqa: E402
from firebreak.livepath import (  # noqa: E402
    CpuBatchClassifier,
    GpuBatchClassifier,
    LivePath,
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


def _decisions_without_generation(decisions):
    return [
        {k: v for k, v in decision.to_dict().items() if k != "generation"}
        for decision in decisions
    ]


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
def test_gpu_ingest_loop_matches_cpu_reference():
    ruleset = parse_rules_text(RULES)
    frames = _frames(count=2)
    cpu_path = LivePath(CpuBatchClassifier(ruleset), max_inflight_batches=2)
    gpu_path = LivePath(GpuBatchClassifier(ruleset), max_inflight_batches=2)
    cpu_loop = IngestLoop(
        ListSource(frames), cpu_path, ring_capacity=4, batch_size=3
    )
    gpu_loop = IngestLoop(
        ListSource(frames), gpu_path, ring_capacity=4, batch_size=3
    )
    cpu_decisions = cpu_loop.run()
    gpu_decisions = gpu_loop.run()
    assert _decisions_without_generation(gpu_decisions) == (
        _decisions_without_generation(cpu_decisions)
    )
    assert all(decision.generation == 1 for decision in gpu_decisions)
    for key in (
        "packets",
        "passed",
        "dropped",
        "logged",
        "marked",
        "unparsed_frames",
        "fault_batches",
    ):
        assert gpu_path.metrics()[key] == cpu_path.metrics()[key], key
    assert gpu_loop.metrics() == cpu_loop.metrics()
    assert gpu_loop.metrics()["ring_enqueued"] == len(frames)


@requires_gpu
def test_gpu_ingest_cli_matches_cpu(tmp_path, capsys):
    rules_path, pcap_path = _write_fixtures(tmp_path)
    rc = main(
        [
            "ingest",
            "--rules",
            str(rules_path),
            "--batch-size",
            "2",
            "--ring-capacity",
            "3",
            "--json",
            str(pcap_path),
        ]
    )
    assert rc == 0
    cpu_doc = json.loads(capsys.readouterr().out)

    rc = main(
        [
            "ingest",
            "--engine",
            "gpu",
            "--rules",
            str(rules_path),
            "--batch-size",
            "2",
            "--ring-capacity",
            "3",
            "--json",
            str(pcap_path),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    gpu_doc = json.loads(captured.out)
    assert gpu_doc["engine"] == "gpu-live"
    assert gpu_doc["gpu"] and "RTX 3090" in gpu_doc["gpu"]
    for doc in (cpu_doc, gpu_doc):
        for decision in doc["decisions"]:
            decision.pop("generation", None)
    assert gpu_doc["decisions"] == cpu_doc["decisions"]
    for key in (
        "ring_capacity",
        "ring_enqueued",
        "ring_dequeued",
        "ring_peak_occupancy",
        "ring_full_events",
        "source_frames",
        "batches_submitted",
        "frames_submitted",
        "live_backpressure_retries",
        "packets",
        "passed",
        "dropped",
        "fault_batches",
    ):
        assert gpu_doc[key] == cpu_doc[key], key


@requires_gpu
def test_gpu_ingest_cli_text(tmp_path, capsys):
    rules_path, pcap_path = _write_fixtures(tmp_path)
    rc = main(
        [
            "ingest",
            "--engine",
            "gpu",
            "--rules",
            str(rules_path),
            "--ring-capacity",
            "4",
            str(pcap_path),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    lines = captured.out.splitlines()
    assert lines[0] == "0 pass accept allow-web"
    assert any(line.startswith("GPU: ") for line in lines)
    assert any(line.startswith("Ring: capacity 4, 5 enqueued") for line in lines)
    assert "RTX 3090" in captured.out


def test_ingest_cli_gpu_unavailable(tmp_path, capsys, monkeypatch):
    rules_path, pcap_path = _write_fixtures(tmp_path)
    monkeypatch.setattr(gpu_module, "gpu_available", lambda: False)
    rc = main(
        [
            "ingest",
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
