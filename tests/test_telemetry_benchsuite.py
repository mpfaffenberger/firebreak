"""Benchmark-suite metric family and export flag tests."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from firebreak import __version__
from firebreak.benchsuite import (
    evaluate_suite,
    load_suite_file,
    suite_result_to_dict,
)
from firebreak.cli import main
from firebreak.telemetry import (
    BENCH_SUITE_CHECK_COUNTERS_MATCH_NAME,
    BENCH_SUITE_CHECK_FAILURES_NAME,
    BENCH_SUITE_CHECK_LATENCY_CHANGE_NAME,
    BENCH_SUITE_CHECK_PASSED_NAME,
    BENCH_SUITE_CHECK_THROUGHPUT_CHANGE_NAME,
    BENCH_SUITE_CHECK_VALUE_SPECS,
    BENCH_SUITE_METRIC_SPECS,
    BUILD_INFO_NAME,
    DEFAULT_BENCH_SUITE_ENGINE,
    GAUGE,
    bench_suite_metrics,
    render_prometheus,
)

COUNTERS = {
    "packets": 4,
    "default_action": "drop",
    "default_hits": 2,
    "rules": [
        {"name": "allow-web", "action": "accept", "hits": 1},
        {"name": "log-icmp", "action": "log", "hits": 1},
    ],
}


def _cpu_report(*, pps=1000.0, latency=0.01, counters=None):
    return {
        "engine": "cpu-reference",
        "pcap": "trace.pcap",
        "rules": "rules.yaml",
        "packets": 4,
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


def _gpu_report(*, sweeps, counters=None):
    return {
        "engine": "gpu-classifier",
        "pcap": "trace.pcap",
        "rules": "rules.yaml",
        "packets": 4,
        "rules_count": 2,
        "gpu": "NVIDIA GeForce RTX 3090",
        "best_batch_size": None,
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
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def _write_suite(tmp_path: Path, checks, *, name="smoke") -> Path:
    path = tmp_path / "suite.yaml"
    path.write_text(
        yaml.safe_dump({"version": 1, "name": name, "checks": checks}),
        encoding="utf-8",
    )
    return path


def _evaluate(tmp_path: Path, checks, *, name="smoke"):
    suite = load_suite_file(_write_suite(tmp_path, checks, name=name))
    return evaluate_suite(suite)


def _by_name(samples):
    grouped = {}
    for sample in samples:
        grouped.setdefault(sample.name, []).append(sample)
    return grouped


def _single_check(tmp_path: Path, **report_kwargs):
    _write_json(tmp_path / "base.json", _cpu_report())
    _write_json(tmp_path / "cand.json", _cpu_report(**report_kwargs))
    return _evaluate(
        tmp_path,
        [
            {
                "name": "cpu-replay",
                "baseline": "base.json",
                "candidate": "cand.json",
            }
        ],
    )


def test_bench_suite_metric_specs_names_and_kinds():
    names = [spec[1] for spec in BENCH_SUITE_METRIC_SPECS]
    names += [spec[1] for spec in BENCH_SUITE_CHECK_VALUE_SPECS]
    names += [
        BENCH_SUITE_CHECK_PASSED_NAME,
        BENCH_SUITE_CHECK_FAILURES_NAME,
        BENCH_SUITE_CHECK_COUNTERS_MATCH_NAME,
        BENCH_SUITE_CHECK_THROUGHPUT_CHANGE_NAME,
        BENCH_SUITE_CHECK_LATENCY_CHANGE_NAME,
    ]
    assert len(names) == len(set(names))
    for name in names:
        assert name.startswith("firebreak_bench_suite")
    for key, name, kind, help_text in BENCH_SUITE_METRIC_SPECS:
        assert key
        assert name
        assert kind == GAUGE
        assert help_text
    for key, name, help_text in BENCH_SUITE_CHECK_VALUE_SPECS:
        assert key and name and help_text
    assert DEFAULT_BENCH_SUITE_ENGINE == "bench-suite"


def test_bench_suite_metrics_passing_suite(tmp_path):
    result = _single_check(tmp_path, pps=1100.0, latency=0.009)
    samples = bench_suite_metrics(result, version="1.2.3")
    assert render_prometheus(samples)
    grouped = _by_name(samples)

    passed = grouped["firebreak_bench_suite_passed"]
    assert len(passed) == 1
    assert passed[0].value == 1
    assert passed[0].kind == GAUGE
    assert passed[0].labels == (
        ("engine", "bench-suite"),
        ("suite", "smoke"),
    )
    assert grouped["firebreak_bench_suite_checks"][0].value == 1
    assert grouped["firebreak_bench_suite_failed"][0].value == 0

    labels = (
        ("engine", "bench-suite"),
        ("suite", "smoke"),
        ("check", "cpu-replay"),
        ("benchmark_engine", "cpu-reference"),
    )
    for name in (
        BENCH_SUITE_CHECK_PASSED_NAME,
        BENCH_SUITE_CHECK_FAILURES_NAME,
        BENCH_SUITE_CHECK_COUNTERS_MATCH_NAME,
        BENCH_SUITE_CHECK_THROUGHPUT_CHANGE_NAME,
        BENCH_SUITE_CHECK_LATENCY_CHANGE_NAME,
    ):
        assert grouped[name][0].labels == labels
    assert grouped[BENCH_SUITE_CHECK_PASSED_NAME][0].value == 1
    assert grouped[BENCH_SUITE_CHECK_FAILURES_NAME][0].value == 0
    assert grouped[BENCH_SUITE_CHECK_COUNTERS_MATCH_NAME][0].value == 1

    values = {
        sample.name: sample.value for sample in samples if sample.labels == labels
    }
    assert (
        values["firebreak_bench_suite_check_baseline_packets_per_second"]
        == 1000.0
    )
    assert (
        values["firebreak_bench_suite_check_candidate_packets_per_second"]
        == 1100.0
    )
    assert (
        values["firebreak_bench_suite_check_baseline_mean_total_seconds"]
        == 0.01
    )
    assert (
        values["firebreak_bench_suite_check_candidate_mean_total_seconds"]
        == 0.009
    )
    assert values[BENCH_SUITE_CHECK_THROUGHPUT_CHANGE_NAME] == pytest.approx(0.1)
    assert values[BENCH_SUITE_CHECK_LATENCY_CHANGE_NAME] == pytest.approx(-0.1)

    assert grouped[BUILD_INFO_NAME][0].labels == (("version", "1.2.3"),)

    without_info = bench_suite_metrics(result, include_build_info=False)
    assert BUILD_INFO_NAME not in _by_name(without_info)
    expected = (
        len(BENCH_SUITE_METRIC_SPECS)
        + len(BENCH_SUITE_CHECK_VALUE_SPECS)
        + 5
    )
    assert len(without_info) == expected


def test_bench_suite_metrics_failing_suite_omits_null_changes(tmp_path):
    other = dict(COUNTERS)
    other["default_hits"] = 3
    _write_json(tmp_path / "base.json", _cpu_report(pps=0.0, latency=0.0))
    _write_json(
        tmp_path / "cand.json",
        _cpu_report(pps=0.0, latency=0.01, counters=other),
    )
    result = _evaluate(
        tmp_path,
        [
            {
                "name": "cpu-replay",
                "baseline": "base.json",
                "candidate": "cand.json",
            }
        ],
    )
    samples = bench_suite_metrics(result)
    grouped = _by_name(samples)
    assert grouped["firebreak_bench_suite_passed"][0].value == 0
    assert grouped["firebreak_bench_suite_failed"][0].value == 1
    assert grouped[BENCH_SUITE_CHECK_PASSED_NAME][0].value == 0
    assert grouped[BENCH_SUITE_CHECK_FAILURES_NAME][0].value == 1
    assert grouped[BENCH_SUITE_CHECK_COUNTERS_MATCH_NAME][0].value == 0
    assert BENCH_SUITE_CHECK_THROUGHPUT_CHANGE_NAME not in grouped
    assert BENCH_SUITE_CHECK_LATENCY_CHANGE_NAME not in grouped
    text = render_prometheus(samples)
    assert "firebreak_bench_suite_passed" in text
    assert BENCH_SUITE_CHECK_THROUGHPUT_CHANGE_NAME not in text
    assert grouped[BUILD_INFO_NAME][0].labels == (("version", __version__),)


def test_bench_suite_metrics_multi_check_labels(tmp_path):
    _write_json(tmp_path / "cpu-base.json", _cpu_report())
    _write_json(tmp_path / "cpu-cand.json", _cpu_report())
    _write_json(
        tmp_path / "gpu-base.json",
        _gpu_report(sweeps=[(256, 100000.0, 0.001), (1024, 120000.0, 0.0008)]),
    )
    _write_json(
        tmp_path / "gpu-cand.json",
        _gpu_report(sweeps=[(256, 110000.0, 0.001), (1024, 100000.0, 0.001)]),
    )
    result = _evaluate(
        tmp_path,
        [
            {
                "name": "cpu-replay",
                "baseline": "cpu-base.json",
                "candidate": "cpu-cand.json",
            },
            {
                "name": "gpu-1024",
                "baseline": "gpu-base.json",
                "candidate": "gpu-cand.json",
                "batch_size": 1024,
            },
        ],
    )
    samples = bench_suite_metrics(result)
    grouped = _by_name(samples)
    assert grouped["firebreak_bench_suite_checks"][0].value == 2
    assert grouped["firebreak_bench_suite_failed"][0].value == 1
    assert grouped["firebreak_bench_suite_passed"][0].value == 0

    passed = grouped[BENCH_SUITE_CHECK_PASSED_NAME]
    assert [sample.label_dict()["check"] for sample in passed] == [
        "cpu-replay",
        "gpu-1024",
    ]
    assert [sample.value for sample in passed] == [1, 0]

    gpu_pps = None
    for sample in grouped[
        "firebreak_bench_suite_check_candidate_packets_per_second"
    ]:
        labels = sample.label_dict()
        if labels["check"] == "gpu-1024":
            gpu_pps = labels
            assert sample.value == 100000.0
    assert gpu_pps == {
        "engine": "bench-suite",
        "suite": "smoke",
        "check": "gpu-1024",
        "benchmark_engine": "gpu-classifier",
    }

    changes = {
        sample.label_dict()["check"]: sample.value
        for sample in grouped[BENCH_SUITE_CHECK_THROUGHPUT_CHANGE_NAME]
    }
    assert changes["cpu-replay"] == pytest.approx(0.0)
    assert changes["gpu-1024"] == pytest.approx(-1.0 / 6.0)


def test_bench_suite_metrics_accepts_mapping_and_validates(tmp_path):
    result = _single_check(tmp_path, pps=1100.0)
    document = suite_result_to_dict(result)
    assert bench_suite_metrics(document, include_build_info=False) == (
        bench_suite_metrics(result, include_build_info=False)
    )

    with pytest.raises(ValueError, match="SuiteResult or a mapping"):
        bench_suite_metrics(["not", "a", "result"])

    missing = dict(document)
    del missing["failed"]
    with pytest.raises(ValueError, match="missing bench-suite metrics: failed"):
        bench_suite_metrics(missing)

    bad_name = dict(document)
    bad_name["suite"] = ""
    with pytest.raises(ValueError, match="suite name must be a non-empty string"):
        bench_suite_metrics(bad_name)

    bad_flag = dict(document)
    bad_flag["passed"] = "yes"
    with pytest.raises(ValueError, match="must be a boolean"):
        bench_suite_metrics(bad_flag)

    bad_count = dict(document)
    bad_count["checks"] = "2"
    with pytest.raises(ValueError, match="must be a number"):
        bench_suite_metrics(bad_count)

    bad_results = dict(document)
    bad_results["results"] = "none"
    with pytest.raises(ValueError, match="results must be a list"):
        bench_suite_metrics(bad_results)

    entry = dict(document["results"][0])

    bad_entry = dict(document)
    bad_entry["results"] = ["x"]
    with pytest.raises(ValueError, match="must be a mapping"):
        bench_suite_metrics(bad_entry)

    missing_field = dict(entry)
    del missing_field["failures"]
    bad = dict(document)
    bad["results"] = [missing_field]
    with pytest.raises(ValueError, match="missing 'failures'"):
        bench_suite_metrics(bad)

    no_name = dict(entry)
    no_name["name"] = ""
    bad = dict(document)
    bad["results"] = [no_name]
    with pytest.raises(ValueError, match="name must be a non-empty string"):
        bench_suite_metrics(bad)

    bad_failures = dict(entry)
    bad_failures["failures"] = "boom"
    bad = dict(document)
    bad["results"] = [bad_failures]
    with pytest.raises(ValueError, match="failures must be a list"):
        bench_suite_metrics(bad)

    bad_baseline = dict(entry)
    bad_baseline["baseline"] = []
    bad = dict(document)
    bad["results"] = [bad_baseline]
    with pytest.raises(ValueError, match="baseline must be a mapping"):
        bench_suite_metrics(bad)

    no_engine = dict(entry)
    no_engine["candidate"] = dict(entry["candidate"])
    del no_engine["candidate"]["engine"]
    bad = dict(document)
    bad["results"] = [no_engine]
    with pytest.raises(ValueError, match="candidate is missing an engine"):
        bench_suite_metrics(bad)

    no_pps = dict(entry)
    no_pps["baseline"] = dict(entry["baseline"])
    del no_pps["baseline"]["packets_per_second"]
    bad = dict(document)
    bad["results"] = [no_pps]
    with pytest.raises(ValueError, match="missing 'baseline.packets_per_second'"):
        bench_suite_metrics(bad)

    bad_value = dict(entry)
    bad_value["candidate"] = dict(entry["candidate"])
    bad_value["candidate"]["packets_per_second"] = "fast"
    bad = dict(document)
    bad["results"] = [bad_value]
    with pytest.raises(ValueError, match="must be a number"):
        bench_suite_metrics(bad)

    bad_change = dict(entry)
    bad_change["throughput_change_fraction"] = "big"
    bad = dict(document)
    bad["results"] = [bad_change]
    with pytest.raises(ValueError, match="must be a number"):
        bench_suite_metrics(bad)


def _cli_reports(tmp_path: Path, *, candidate_pps=1100.0, counters=None):
    _write_json(tmp_path / "base.json", _cpu_report(pps=1000.0))
    _write_json(
        tmp_path / "cand.json",
        _cpu_report(pps=candidate_pps, counters=counters),
    )
    return _write_suite(
        tmp_path,
        [
            {
                "name": "cpu-replay",
                "baseline": "base.json",
                "candidate": "cand.json",
            }
        ],
    )


def test_bench_suite_cli_exports(tmp_path, capsys):
    suite = _cli_reports(tmp_path)
    prom = tmp_path / "bench.prom"
    dashboard = tmp_path / "bench.html"
    otlp = tmp_path / "bench.otlp.json"
    rc = main(
        [
            "bench-suite",
            "--suite",
            str(suite),
            "--json",
            "--prometheus",
            str(prom),
            "--dashboard",
            str(dashboard),
            "--otlp-file",
            str(otlp),
        ]
    )
    assert rc == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    document = json.loads(captured.out)
    assert document["suite"] == "smoke"
    assert document["passed"] is True

    text = prom.read_text(encoding="utf-8")
    assert (
        'firebreak_bench_suite_passed{engine="bench-suite",suite="smoke"} 1'
        in text
    )
    assert (
        "firebreak_bench_suite_check_candidate_packets_per_second"
        '{engine="bench-suite",suite="smoke",check="cpu-replay",'
        'benchmark_engine="cpu-reference"} 1100'
    ) in text
    assert 'firebreak_build_info{version="' in text
    page = dashboard.read_text(encoding="utf-8")
    assert "<html" in page
    assert "firebreak_bench_suite_passed" in page
    body = json.loads(otlp.read_text(encoding="utf-8"))
    scope = body["resourceMetrics"][0]["scopeMetrics"][0]
    names = {metric["name"] for metric in scope["metrics"]}
    assert "firebreak_bench_suite_passed" in names
    assert "firebreak_bench_suite_check_candidate_packets_per_second" in names


def test_bench_suite_cli_failing_suite_still_exports(tmp_path, capsys):
    suite = _cli_reports(tmp_path, candidate_pps=800.0)
    prom = tmp_path / "bench.prom"
    rc = main(
        ["bench-suite", "--suite", str(suite), "--prometheus", str(prom)]
    )
    assert rc == 1
    captured = capsys.readouterr()
    assert captured.err == ""
    assert "Suite failed: 0/1 checks passed" in captured.out
    text = prom.read_text(encoding="utf-8")
    assert (
        'firebreak_bench_suite_passed{engine="bench-suite",suite="smoke"} 0'
        in text
    )
    assert (
        'firebreak_bench_suite_failed{engine="bench-suite",suite="smoke"} 1'
        in text
    )
    assert (
        'firebreak_bench_suite_check_passed{engine="bench-suite",suite="smoke",'
        'check="cpu-replay",benchmark_engine="cpu-reference"} 0'
    ) in text
    assert "firebreak_bench_suite_check_failures" in text
    assert (
        "firebreak_bench_suite_check_throughput_change_fraction"
        '{engine="bench-suite",suite="smoke",check="cpu-replay",'
        'benchmark_engine="cpu-reference"} -0.2'
    ) in text


@pytest.mark.parametrize(
    "flag, filename, message",
    (
        ("--prometheus", "m.prom", "error: cannot write metrics file"),
        ("--dashboard", "d.html", "error: cannot write dashboard file"),
        ("--otlp-file", "o.json", "error: cannot write OTLP file"),
    ),
)
def test_bench_suite_cli_export_errors(
    tmp_path, capsys, flag, filename, message
):
    suite = _cli_reports(tmp_path)
    missing_dir = tmp_path / "missing"
    rc = main(
        [
            "bench-suite",
            "--suite",
            str(suite),
            flag,
            str(missing_dir / filename),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 1
    assert captured.out == ""
    assert message in captured.err
