"""Benchmark-suite telemetry export with real GPU benchmark reports."""

from __future__ import annotations

import json

import pytest
import yaml

np = pytest.importorskip("numpy")

from firebreak.benchsuite import evaluate_suite, load_suite_file  # noqa: E402
from firebreak.cli import main  # noqa: E402
from firebreak.gpu import gpu_available  # noqa: E402
from firebreak.telemetry import (  # noqa: E402
    bench_suite_metrics,
    format_metric_value,
)
from tests import pcapgen  # noqa: E402

GPU_REASON = "CUDA GPU or Numba CUDA toolchain unavailable"
requires_gpu = pytest.mark.skipif(not gpu_available(), reason=GPU_REASON)

RULES = """
version: 1
default_action: drop
rules:
  - name: allow-web
    action: accept
    src: 10.0.0.0/8
    protocol: tcp
    dst_port: 80
  - name: dns-udp
    action: accept
    protocol: udp
    dst_port: 53
"""


def _write_fixture(tmp_path):
    frames = [
        pcapgen.ethernet(
            pcapgen.ipv4("10.0.0.1", "10.0.0.2", 6, pcapgen.tcp(1234, 80))
        ),
        pcapgen.ethernet(
            pcapgen.ipv4("10.0.0.1", "10.0.0.2", 17, pcapgen.udp(5353, 53))
        ),
        pcapgen.ethernet(
            pcapgen.ipv4("10.0.0.5", "10.0.0.6", 6, pcapgen.tcp(40000, 443))
        ),
        pcapgen.ethernet(
            pcapgen.ipv4("10.0.0.5", "10.0.0.6", 17, pcapgen.udp(1000, 53))
        ),
    ]
    records = [
        (1700000000, index + 1, frame) for index, frame in enumerate(frames)
    ]
    pcap_path = tmp_path / "trace.pcap"
    pcap_path.write_bytes(pcapgen.pcap(records))
    rules_path = tmp_path / "rules.yaml"
    rules_path.write_text(RULES, encoding="utf-8")
    return pcap_path, rules_path


@requires_gpu
def test_gpu_bench_suite_export_uses_real_gpu_report(tmp_path, capsys):
    pcap_path, rules_path = _write_fixture(tmp_path)
    rc = main(
        [
            "gpu-bench",
            "--rules",
            str(rules_path),
            "--batch-sizes",
            "256",
            "--repeat",
            "1",
            "--warmup",
            "1",
            "--json",
            str(pcap_path),
        ]
    )
    assert rc == 0
    report = json.loads(capsys.readouterr().out)
    assert report["engine"] == "gpu-classifier"
    assert report["gpu"] == "NVIDIA GeForce RTX 3090"
    sweep = report["sweeps"][0]
    assert sweep["batch_size"] == 256
    pps = sweep["throughput"]["packets_per_second"]
    assert pps > 0

    base = tmp_path / "gpu-base.json"
    cand = tmp_path / "gpu-cand.json"
    base.write_text(json.dumps(report), encoding="utf-8")
    cand.write_text(json.dumps(report), encoding="utf-8")
    suite_path = tmp_path / "suite.yaml"
    suite_path.write_text(
        yaml.safe_dump(
            {
                "version": 1,
                "name": "gpu-smoke",
                "checks": [
                    {
                        "name": "gpu-classify-256",
                        "baseline": "gpu-base.json",
                        "candidate": "gpu-cand.json",
                        "batch_size": 256,
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    result = evaluate_suite(load_suite_file(suite_path))
    assert result.passed
    samples = bench_suite_metrics(result)
    check_samples = {
        sample.name: sample
        for sample in samples
        if sample.labels
        == (
            ("engine", "bench-suite"),
            ("suite", "gpu-smoke"),
            ("check", "gpu-classify-256"),
            ("benchmark_engine", "gpu-classifier"),
        )
    }
    assert (
        check_samples[
            "firebreak_bench_suite_check_candidate_packets_per_second"
        ].value
        == pps
    )
    assert check_samples["firebreak_bench_suite_check_passed"].value == 1
    assert (
        check_samples["firebreak_bench_suite_check_counters_match"].value == 1
    )

    prom = tmp_path / "gpu-bench.prom"
    otlp = tmp_path / "gpu-bench.otlp.json"
    rc = main(
        [
            "bench-suite",
            "--suite",
            str(suite_path),
            "--prometheus",
            str(prom),
            "--otlp-file",
            str(otlp),
        ]
    )
    assert rc == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    assert "PASS gpu-classify-256" in captured.out
    text = prom.read_text(encoding="utf-8")
    assert (
        'firebreak_bench_suite_passed{engine="bench-suite",suite="gpu-smoke"} 1'
        in text
    )
    assert (
        "firebreak_bench_suite_check_candidate_packets_per_second"
        '{engine="bench-suite",suite="gpu-smoke",check="gpu-classify-256",'
        'benchmark_engine="gpu-classifier"} '
        + format_metric_value(pps)
    ) in text
    body = json.loads(otlp.read_text(encoding="utf-8"))
    scope = body["resourceMetrics"][0]["scopeMetrics"][0]
    names = {metric["name"] for metric in scope["metrics"]}
    assert "firebreak_bench_suite_check_candidate_packets_per_second" in names
