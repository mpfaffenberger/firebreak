"""Benchmark suite regression threshold tests."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from firebreak.benchmark import benchmark_cpu_replay, result_to_dict
from firebreak.benchsuite import (
    BenchSuiteError,
    evaluate_check,
    evaluate_suite,
    load_report_file,
    load_suite_file,
    parse_report_document,
    suite_result_to_dict,
)
from firebreak.cli import main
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

COUNTERS = {
    "packets": 4,
    "default_action": "drop",
    "default_hits": 2,
    "rules": [
        {"name": "allow-web", "action": "accept", "hits": 1},
        {"name": "log-icmp", "action": "log", "hits": 1},
    ],
}


def _cpu_report(*, pps=1000.0, latency=0.01, counters=None, packets=4):
    return {
        "engine": "cpu-reference",
        "pcap": "trace.pcap",
        "rules": "rules.yaml",
        "packets": packets,
        "rules_count": 2,
        "default_action": "drop",
        "throughput": {
            "packets_per_second": pps,
            "nanoseconds_per_packet": (1e9 / pps) if pps else 0.0,
            "pcap_bytes_per_second": 0.0,
        },
        "timings_seconds": {
            "total": {"mean": latency, "min": latency, "max": latency}
        },
        "counters": COUNTERS if counters is None else counters,
    }


def _gpu_report(*, sweeps, best_batch_size=None, counters=None, packets=4):
    return {
        "engine": "gpu-classifier",
        "pcap": "trace.pcap",
        "rules": "rules.yaml",
        "packets": packets,
        "rules_count": 2,
        "gpu": "NVIDIA GeForce RTX 3090",
        "best_batch_size": best_batch_size,
        "sweeps": [
            {
                "batch_size": size,
                "throughput": {
                    "packets_per_second": pps,
                    "nanoseconds_per_packet": (1e9 / pps) if pps else 0.0,
                    "pcap_bytes_per_second": 0.0,
                },
                "timings_seconds": {
                    "total": {"mean": latency, "min": latency, "max": latency}
                },
            }
            for size, pps, latency in sweeps
        ],
        "counters": COUNTERS if counters is None else counters,
    }


def _write_json(path: Path, document) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def _write_suite(tmp_path: Path, document, *, name="suite.yaml") -> Path:
    path = tmp_path / name
    path.write_text(yaml.safe_dump(document), encoding="utf-8")
    return path


def _simple_suite(tmp_path, base_doc, cand_doc, *, thresholds=None):
    _write_json(tmp_path / "base.json", base_doc)
    _write_json(tmp_path / "cand.json", cand_doc)
    check = {
        "name": "cpu-replay",
        "baseline": "base.json",
        "candidate": "cand.json",
    }
    if thresholds:
        check.update(thresholds)
    return _write_suite(
        tmp_path,
        {"version": 1, "name": "smoke", "checks": [check]},
    )


def test_load_suite_file_defaults_and_overrides(tmp_path):
    reports = tmp_path / "reports"
    _write_json(reports / "base.json", _cpu_report())
    _write_json(reports / "cand.json", _cpu_report())
    suite_path = _write_suite(
        reports,
        {
            "version": 1,
            "name": "firebreak-smoke",
            "description": "smoke suite",
            "defaults": {
                "max_throughput_regression": 0.2,
                "max_latency_regression": 0.25,
            },
            "checks": [
                {"name": "defaults", "baseline": "base.json", "candidate": "cand.json"},
                {
                    "name": "override",
                    "baseline": "base.json",
                    "candidate": "cand.json",
                    "max_throughput_regression": 0.05,
                    "min_packets_per_second": 250,
                    "batch_size": 1024,
                },
            ],
        },
    )
    suite = load_suite_file(suite_path)
    assert suite.name == "firebreak-smoke"
    assert suite.description == "smoke suite"
    assert len(suite.checks) == 2
    first, second = suite.checks
    assert first.baseline == reports / "base.json"
    assert first.candidate == reports / "cand.json"
    assert first.batch_size is None
    assert first.thresholds.max_throughput_regression == pytest.approx(0.2)
    assert first.thresholds.max_latency_regression == pytest.approx(0.25)
    assert first.thresholds.min_packets_per_second == 0.0
    assert second.thresholds.max_throughput_regression == pytest.approx(0.05)
    assert second.thresholds.max_latency_regression == pytest.approx(0.25)
    assert second.thresholds.min_packets_per_second == pytest.approx(250.0)
    assert second.batch_size == 1024


def test_evaluate_check_passes_within_thresholds(tmp_path):
    _write_json(tmp_path / "base.json", _cpu_report(pps=1000.0, latency=0.01))
    _write_json(tmp_path / "cand.json", _cpu_report(pps=950.0, latency=0.0104))
    suite_path = _write_suite(
        tmp_path,
        {
            "version": 1,
            "name": "smoke",
            "checks": [
                {"name": "cpu", "baseline": "base.json", "candidate": "cand.json"},
            ],
        },
    )
    result = evaluate_suite(load_suite_file(suite_path))
    assert result.passed
    check = result.results[0]
    assert check.counters_match
    assert check.throughput_change_fraction == pytest.approx(-0.05)
    assert check.latency_change_fraction == pytest.approx(0.04)
    assert check.failures == ()


def test_throughput_regression_fails(tmp_path):
    suite = load_suite_file(
        _simple_suite(tmp_path, _cpu_report(pps=1000.0), _cpu_report(pps=800.0))
    )
    result = evaluate_check(suite.checks[0])
    assert not result.passed
    assert result.throughput_change_fraction == pytest.approx(-0.2)
    assert result.failures == (
        "throughput regression 20.0% exceeds limit 10.0%",
    )


def test_latency_regression_fails(tmp_path):
    suite = load_suite_file(
        _simple_suite(
            tmp_path,
            _cpu_report(pps=1000.0, latency=0.01),
            _cpu_report(pps=1000.0, latency=0.012),
        )
    )
    result = evaluate_check(suite.checks[0])
    assert not result.passed
    assert result.latency_change_fraction == pytest.approx(0.2)
    assert result.failures == (
        "mean latency regression 20.0% exceeds limit 10.0%",
    )


def test_counters_mismatch_fails(tmp_path):
    changed = dict(COUNTERS)
    changed["default_hits"] = 3
    suite = load_suite_file(
        _simple_suite(tmp_path, _cpu_report(), _cpu_report(counters=changed))
    )
    result = evaluate_check(suite.checks[0])
    assert not result.passed
    assert not result.counters_match
    assert result.failures == (
        "classification counters differ from the baseline",
    )


def test_min_packets_per_second_floor(tmp_path):
    suite = load_suite_file(
        _simple_suite(
            tmp_path,
            _cpu_report(pps=400.0),
            _cpu_report(pps=500.0),
            thresholds={"min_packets_per_second": 1000},
        )
    )
    result = evaluate_check(suite.checks[0])
    assert not result.passed
    assert result.failures == (
        "throughput 500.0 packets/s is below minimum 1000",
    )
    ok_suite = load_suite_file(
        _simple_suite(
            tmp_path,
            _cpu_report(pps=400.0),
            _cpu_report(pps=1500.0),
            thresholds={"min_packets_per_second": 1000},
        )
    )
    assert evaluate_check(ok_suite.checks[0]).passed


def test_zero_baseline_throughput_skips_relative_check(tmp_path):
    suite = load_suite_file(
        _simple_suite(tmp_path, _cpu_report(pps=0.0), _cpu_report(pps=0.0))
    )
    result = evaluate_check(suite.checks[0])
    assert result.passed
    assert result.throughput_change_fraction is None


def test_gpu_report_selects_best_batch_size_by_default(tmp_path):
    base = _gpu_report(
        sweeps=[(256, 1000.0, 0.02), (1024, 5000.0, 0.004)],
        best_batch_size=1024,
    )
    cand = _gpu_report(
        sweeps=[(256, 900.0, 0.02), (1024, 4800.0, 0.0042)],
        best_batch_size=1024,
    )
    suite = load_suite_file(_simple_suite(tmp_path, base, cand))
    result = evaluate_check(suite.checks[0])
    assert result.passed
    assert result.baseline.engine == "gpu-classifier"
    assert result.baseline.batch_size == 1024
    assert result.candidate.batch_size == 1024
    assert result.candidate.gpu == "NVIDIA GeForce RTX 3090"
    assert result.baseline.packets_per_second == pytest.approx(5000.0)


def test_gpu_report_explicit_batch_size_and_fallback(tmp_path):
    base = _gpu_report(sweeps=[(256, 1000.0, 0.02), (1024, 5000.0, 0.004)])
    cand = _gpu_report(sweeps=[(256, 990.0, 0.0202), (1024, 4000.0, 0.0041)])
    _write_json(tmp_path / "base.json", base)
    _write_json(tmp_path / "cand.json", cand)
    suite_path = _write_suite(
        tmp_path,
        {
            "version": 1,
            "name": "gpu",
            "checks": [
                {
                    "name": "batch-256",
                    "baseline": "base.json",
                    "candidate": "cand.json",
                    "batch_size": 256,
                },
                {
                    "name": "best",
                    "baseline": "base.json",
                    "candidate": "cand.json",
                },
            ],
        },
    )
    result = evaluate_suite(load_suite_file(suite_path))
    first, second = result.results
    assert first.passed
    assert first.baseline.batch_size == 256
    assert not second.passed
    assert second.baseline.batch_size == 1024
    assert second.failures == (
        "throughput regression 20.0% exceeds limit 10.0%",
    )


def test_gpu_batch_size_selection_errors_and_mismatch(tmp_path):
    base = _gpu_report(sweeps=[(256, 1000.0, 0.02)], best_batch_size=256)
    cand = _gpu_report(sweeps=[(1024, 2000.0, 0.01)], best_batch_size=1024)
    _write_json(tmp_path / "base.json", base)
    _write_json(tmp_path / "cand.json", cand)
    suite_path = _write_suite(
        tmp_path,
        {
            "version": 1,
            "name": "gpu",
            "checks": [
                {
                    "name": "changed",
                    "baseline": "base.json",
                    "candidate": "cand.json",
                },
                {
                    "name": "missing",
                    "baseline": "base.json",
                    "candidate": "cand.json",
                    "batch_size": 4096,
                },
            ],
        },
    )
    suite = load_suite_file(suite_path)
    changed = evaluate_check(suite.checks[0])
    assert not changed.passed
    assert "batch size changed from 256 to 1024" in changed.failures
    with pytest.raises(BenchSuiteError, match="batch_size 4096 not present"):
        evaluate_check(suite.checks[1])


def test_gpu_report_falls_back_to_highest_throughput_sweep():
    report = parse_report_document(
        _gpu_report(sweeps=[(4096, 2000.0, 0.01), (256, 3000.0, 0.005)]),
        "report",
    )
    assert report.batch_size == 256
    assert report.packets_per_second == pytest.approx(3000.0)


@pytest.mark.parametrize(
    "document, message",
    [
        ({"version": 2, "name": "x", "checks": []}, "unsupported suite version"),
        ({"name": "x", "checks": []}, "checks must be a non-empty list"),
        ({"version": 1, "checks": []}, "name must be a non-empty string"),
        (
            {"version": 1, "name": "x", "extra": 1, "checks": []},
            "unknown top-level key",
        ),
        (
            {"version": 1, "name": "x", "defaults": {"bogus": 1}, "checks": []},
            "defaults: unknown key",
        ),
        (
            {
                "version": 1,
                "name": "x",
                "checks": [{"name": "a", "baseline": "b.json"}],
            },
            "candidate must be a non-empty path string",
        ),
        (
            {
                "version": 1,
                "name": "x",
                "checks": [
                    {"name": "a", "baseline": "b.json", "candidate": "c.json"},
                    {"name": "a", "baseline": "b.json", "candidate": "c.json"},
                ],
            },
            "duplicate check name",
        ),
        (
            {
                "version": 1,
                "name": "x",
                "checks": [
                    {
                        "name": "a",
                        "baseline": "b.json",
                        "candidate": "c.json",
                        "max_latency_regression": -0.1,
                    },
                ],
            },
            "must be a finite non-negative number",
        ),
        (
            {
                "version": 1,
                "name": "x",
                "checks": [
                    {
                        "name": "a",
                        "baseline": "b.json",
                        "candidate": "c.json",
                        "batch_size": 0,
                    },
                ],
            },
            "batch_size must be a positive integer",
        ),
        (
            {
                "version": 1,
                "name": "x",
                "checks": [
                    {
                        "name": "a",
                        "baseline": "b.json",
                        "candidate": "c.json",
                        "other": True,
                    },
                ],
            },
            "unknown key",
        ),
    ],
)
def test_suite_manifest_validation_errors(tmp_path, document, message):
    suite_path = _write_suite(tmp_path, document)
    with pytest.raises(BenchSuiteError, match=message):
        load_suite_file(suite_path)


def test_report_validation_errors(tmp_path):
    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not json", encoding="utf-8")
    with pytest.raises(BenchSuiteError, match="invalid JSON"):
        load_report_file(bad_json)

    with pytest.raises(BenchSuiteError, match="unsupported engine"):
        parse_report_document(
            {"engine": "other", "packets": 1, "counters": {}}, "r"
        )

    with pytest.raises(BenchSuiteError, match="counters must be a mapping"):
        parse_report_document(
            {"engine": "cpu-reference", "packets": 1},
            "r",
        )

    with pytest.raises(BenchSuiteError, match="packets must be a non-negative integer"):
        parse_report_document(
            {"engine": "cpu-reference", "packets": -1, "counters": {}},
            "r",
        )

    bad_gpu = _gpu_report(sweeps=[(256, 1000.0, 0.01)])
    bad_gpu["sweeps"] = []
    with pytest.raises(BenchSuiteError, match="sweeps must be a non-empty list"):
        parse_report_document(bad_gpu, "r")

    bad_pps = _cpu_report(pps=1000.0)
    bad_pps["throughput"]["packets_per_second"] = float("nan")
    with pytest.raises(BenchSuiteError, match="finite non-negative number"):
        parse_report_document(bad_pps, "r")


def test_cli_bench_suite_exit_codes_and_output(tmp_path, capsys):
    suite_path = _simple_suite(
        tmp_path, _cpu_report(pps=1000.0), _cpu_report(pps=950.0, latency=0.0102)
    )
    rc = main(["bench-suite", "--suite", str(suite_path)])
    captured = capsys.readouterr()
    assert rc == 0
    assert "PASS cpu-replay (cpu-reference)" in captured.out
    assert "Suite passed: 1/1 checks passed" in captured.out
    assert captured.err == ""

    rc = main(["bench-suite", "--suite", str(suite_path), "--json"])
    captured = capsys.readouterr()
    assert rc == 0
    doc = json.loads(captured.out)
    assert doc["suite"] == "smoke"
    assert doc["passed"] is True
    assert doc["checks"] == 1
    assert doc["failed"] == 0
    result = doc["results"][0]
    assert result["name"] == "cpu-replay"
    assert result["passed"] is True
    assert result["counters_match"] is True
    assert result["throughput_change_fraction"] == pytest.approx(-0.05)
    assert result["latency_change_fraction"] == pytest.approx(0.02)
    assert result["baseline"]["packets_per_second"] == pytest.approx(1000.0)
    assert result["thresholds"]["max_throughput_regression"] == pytest.approx(0.1)
    assert result["failures"] == []

    fail_path = _simple_suite(
        tmp_path, _cpu_report(pps=1000.0), _cpu_report(pps=500.0)
    )
    rc = main(["bench-suite", "--suite", str(fail_path)])
    captured = capsys.readouterr()
    assert rc == 1
    assert "FAIL cpu-replay (cpu-reference)" in captured.out
    assert "  - throughput regression 50.0% exceeds limit 10.0%" in captured.out
    assert "Suite failed: 0/1 checks passed" in captured.out


def test_cli_bench_suite_invalid_inputs(tmp_path, capsys):
    bad = tmp_path / "bad.yaml"
    bad.write_text("name: x\nchecks: []\n", encoding="utf-8")
    rc = main(["bench-suite", "--suite", str(bad)])
    captured = capsys.readouterr()
    assert rc == 2
    assert captured.out == ""
    assert "checks must be a non-empty list" in captured.err

    rc = main(["bench-suite", "--suite", str(tmp_path / "missing.yaml")])
    captured = capsys.readouterr()
    assert rc == 2
    assert captured.out == ""
    assert "cannot read benchmark suite" in captured.err


def _write_cpu_fixture(tmp_path: Path) -> tuple[Path, Path]:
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


def test_cli_bench_suite_end_to_end_with_cpu_reports(tmp_path, capsys):
    rules_path, pcap_path = _write_cpu_fixture(tmp_path)
    ruleset = parse_rules_text(RULES_TEXT)
    result = benchmark_cpu_replay(
        ruleset,
        pcap_path,
        repeats=1,
        warmup=0,
        rules_path=rules_path,
    )
    _write_json(tmp_path / "base.json", result_to_dict(result))
    _write_json(tmp_path / "cand.json", result_to_dict(result))
    suite_path = _write_suite(
        tmp_path,
        {
            "version": 1,
            "name": "cpu-e2e",
            "checks": [
                {
                    "name": "replay",
                    "baseline": "base.json",
                    "candidate": "cand.json",
                    "max_throughput_regression": 0.0,
                    "max_latency_regression": 0.0,
                },
            ],
        },
    )
    rc = main(["bench-suite", "--suite", str(suite_path)])
    captured = capsys.readouterr()
    assert rc == 0
    assert "PASS replay (cpu-reference)" in captured.out

    tampered = result_to_dict(result)
    tampered["counters"] = dict(tampered["counters"])
    tampered["counters"]["default_hits"] += 1
    _write_json(tmp_path / "cand.json", tampered)
    rc = main(["bench-suite", "--suite", str(suite_path)])
    captured = capsys.readouterr()
    assert rc == 1
    assert "counters differ" in captured.out
    assert "classification counters differ from the baseline" in captured.out


def test_cli_bench_suite_end_to_end_with_gpu_report_on_rtx_3090(tmp_path, capsys):
    pytest.importorskip("numpy")
    from firebreak.gpu import gpu_available

    if not gpu_available():
        pytest.skip("CUDA GPU or Numba CUDA toolchain unavailable")
    from firebreak.gpubench import (
        benchmark_gpu_classify,
        result_to_dict as gpu_result_to_dict,
    )

    rules_path, pcap_path = _write_cpu_fixture(tmp_path)
    ruleset = parse_rules_text(RULES_TEXT)
    result = benchmark_gpu_classify(
        ruleset,
        pcap_path,
        batch_sizes=(256,),
        repeats=1,
        warmup=0,
        threads_per_block=64,
        rules_path=rules_path,
    )
    document = gpu_result_to_dict(result)
    _write_json(tmp_path / "gpu-base.json", document)
    _write_json(tmp_path / "gpu-cand.json", document)
    suite_path = _write_suite(
        tmp_path,
        {
            "version": 1,
            "name": "gpu-e2e",
            "checks": [
                {
                    "name": "classify-256",
                    "baseline": "gpu-base.json",
                    "candidate": "gpu-cand.json",
                    "batch_size": 256,
                },
            ],
        },
    )
    rc = main(["bench-suite", "--suite", str(suite_path), "--json"])
    captured = capsys.readouterr()
    assert rc == 0
    doc = json.loads(captured.out)
    check = doc["results"][0]
    assert check["passed"] is True
    assert check["counters_match"] is True
    assert check["baseline"]["engine"] == "gpu-classifier"
    assert check["baseline"]["batch_size"] == 256
    assert check["baseline"]["gpu"]
    assert check["baseline"]["packets_per_second"] > 0
    suite_result = evaluate_suite(load_suite_file(suite_path))
    assert suite_result_to_dict(suite_result)["passed"]
