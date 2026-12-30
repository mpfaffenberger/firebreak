"""CPU reference replay benchmark harness tests."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from firebreak.benchmark import (
    benchmark_cpu_replay,
    collect_environment,
    detect_gpu,
    result_to_dict,
    run_cpu_replay,
)
from firebreak.classifier import Classifier
from firebreak.pcap import parse_pcap_bytes
from firebreak.rules import parse_rules_text
from tests import pcapgen

RULES_TEXT = """
default_action: drop
rules:
  - name: allow-web
    action: accept
    protocol: tcp
    dst_port: 80
  - name: log-icmp
    action: log
    protocol: icmp
"""


def _write_fixture(tmp_path: Path) -> tuple[Path, Path]:
    rules_path = tmp_path / "rules.yaml"
    rules_path.write_text(RULES_TEXT, encoding="utf-8")
    frames = [
        (
            1700000000,
            1,
            pcapgen.ethernet(
                pcapgen.ipv4("10.0.0.1", "10.0.0.2", 6, pcapgen.tcp(1234, 80))
            ),
        ),
        (
            1700000000,
            2,
            pcapgen.ethernet(
                pcapgen.ipv4("10.0.0.1", "10.0.0.2", 17, pcapgen.udp(5353, 53))
            ),
        ),
        (
            1700000000,
            3,
            pcapgen.ethernet(pcapgen.ipv4("10.0.0.1", "10.0.0.2", 1, pcapgen.icmp())),
        ),
        (1700000000, 4, pcapgen.ethernet(b"\x00" * 28, ethertype=0x0806)),
    ]
    pcap_path = tmp_path / "sample.pcap"
    pcap_path.write_bytes(pcapgen.pcap(frames))
    return rules_path, pcap_path


def _expected_summary(ruleset, data: bytes) -> dict:
    classifier = Classifier(ruleset)
    list(classifier.classify(parse_pcap_bytes(data)))
    return classifier.summary()


def test_run_cpu_replay_matches_reference_classifier(tmp_path):
    _, pcap_path = _write_fixture(tmp_path)
    ruleset = parse_rules_text(RULES_TEXT)
    run = run_cpu_replay(ruleset, pcap_path)
    assert run.packets == 4
    assert run.summary == _expected_summary(ruleset, pcap_path.read_bytes())
    assert run.parse_seconds >= 0
    assert run.classify_seconds >= 0
    assert run.total_seconds == pytest.approx(run.parse_seconds + run.classify_seconds)


def test_benchmark_cpu_replay_aggregates_runs(tmp_path):
    rules_path, pcap_path = _write_fixture(tmp_path)
    ruleset = parse_rules_text(RULES_TEXT)
    result = benchmark_cpu_replay(
        ruleset,
        pcap_path,
        repeats=3,
        warmup=1,
        rules_path=rules_path,
    )
    assert result.repeats == 3
    assert result.warmup == 1
    assert len(result.runs) == 3
    assert result.packets == 4
    assert result.rules_count == 2
    assert result.default_action == "drop"
    assert result.pcap_bytes == pcap_path.stat().st_size
    assert result.rules_path == str(rules_path)
    assert result.summary == _expected_summary(ruleset, pcap_path.read_bytes())

    total = result.timing_stats("total_seconds")
    assert 0 <= total["min"] <= total["mean"] <= total["max"]
    throughput = result.throughput()
    assert throughput["packets_per_second"] > 0
    assert throughput["nanoseconds_per_packet"] == pytest.approx(
        1e9 / throughput["packets_per_second"]
    )
    assert throughput["pcap_bytes_per_second"] == pytest.approx(
        result.pcap_bytes / total["mean"]
    )


def test_benchmark_result_to_dict_is_json_serializable(tmp_path):
    _, pcap_path = _write_fixture(tmp_path)
    ruleset = parse_rules_text(RULES_TEXT)
    result = benchmark_cpu_replay(ruleset, pcap_path, repeats=2, warmup=0)
    document = result_to_dict(result)
    encoded = json.dumps(document)
    decoded = json.loads(encoded)
    assert decoded["engine"] == "cpu-reference"
    assert decoded["packets"] == 4
    assert decoded["rules_count"] == 2
    assert decoded["rules"] is None
    assert decoded["default_action"] == "drop"
    assert decoded["repeats"] == 2
    assert decoded["warmup"] == 0
    assert len(decoded["runs"]) == 2
    assert set(decoded["timings_seconds"]) == {"parse", "classify", "total"}
    for stage_stats in decoded["timings_seconds"].values():
        assert set(stage_stats) == {"mean", "min", "max"}
        assert stage_stats["min"] <= stage_stats["mean"] <= stage_stats["max"]
    assert set(decoded["throughput"]) == {
        "packets_per_second",
        "nanoseconds_per_packet",
        "pcap_bytes_per_second",
    }
    assert decoded["counters"]["packets"] == 4
    assert decoded["counters"]["default_hits"] == 2
    assert decoded["environment"]["python_version"]
    assert decoded["environment"]["firebreak_version"] == "0.1.0"


def test_benchmark_parameter_validation(tmp_path):
    _, pcap_path = _write_fixture(tmp_path)
    ruleset = parse_rules_text(RULES_TEXT)
    with pytest.raises(ValueError, match="repeats must be at least 1"):
        benchmark_cpu_replay(ruleset, pcap_path, repeats=0)
    with pytest.raises(ValueError, match="warmup must be zero or more"):
        benchmark_cpu_replay(ruleset, pcap_path, warmup=-1)


def test_empty_pcap_reports_zero_throughput(tmp_path):
    ruleset = parse_rules_text(RULES_TEXT)
    pcap_path = tmp_path / "empty.pcap"
    pcap_path.write_bytes(pcapgen.pcap([]))
    result = benchmark_cpu_replay(ruleset, pcap_path, repeats=1, warmup=0)
    assert result.packets == 0
    assert result.summary["packets"] == 0
    throughput = result.throughput()
    assert throughput["packets_per_second"] == 0.0
    assert throughput["nanoseconds_per_packet"] == 0.0
    assert throughput["pcap_bytes_per_second"] >= 0.0


def test_collect_environment_fields():
    environment = collect_environment()
    assert environment["firebreak_version"] == "0.1.0"
    assert isinstance(environment["python_version"], str) and environment["python_version"]
    assert isinstance(environment["platform"], str) and environment["platform"]
    assert "gpu" in environment
    gpu = environment["gpu"]
    if gpu is not None:
        assert set(gpu) == {"name", "driver_version", "compute_capability"}
        assert all(isinstance(value, str) and value for value in gpu.values())


def test_detect_gpu_handles_missing_or_bad_nvidia_smi(monkeypatch):
    def missing(*args, **kwargs):
        raise FileNotFoundError("nvidia-smi")

    monkeypatch.setattr(subprocess, "run", missing)
    assert detect_gpu() is None

    def bad_output(*args, **kwargs):
        return subprocess.CompletedProcess(args[0], 0, stdout="garbage\n", stderr="")

    monkeypatch.setattr(subprocess, "run", bad_output)
    assert detect_gpu() is None

    def failed(*args, **kwargs):
        return subprocess.CompletedProcess(args[0], 9, stdout="", stderr="nope")

    monkeypatch.setattr(subprocess, "run", failed)
    assert detect_gpu() is None
