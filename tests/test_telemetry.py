"""Tests for live-path telemetry exporters (firebreak.telemetry)."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from firebreak import __version__
from firebreak.cli import main
from firebreak.livepath import CpuBatchClassifier, LivePath, run_live
from firebreak.pcap import RawFrame
from firebreak.rules import parse_rules_text
from firebreak.telemetry import (
    BUILD_INFO_NAME,
    COUNTER,
    GAUGE,
    GPU_INFO_NAME,
    LIVE_PATH_METRIC_KEYS,
    LIVE_PATH_METRIC_SPECS,
    Metric,
    escape_help_text,
    escape_label_value,
    format_metric_value,
    live_path_metrics,
    render_dashboard,
    render_prometheus,
    write_dashboard,
    write_prometheus,
)
from tests import pcapgen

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


def _live_metrics() -> dict[str, object]:
    ruleset = parse_rules_text(RULES)
    path = LivePath(CpuBatchClassifier(ruleset))
    run_live(path, _frames(), batch_size=2)
    return path.metrics()


def test_metric_specs_cover_live_path_metrics():
    metrics = _live_metrics()
    assert set(LIVE_PATH_METRIC_KEYS) == set(metrics) - {
        "faults",
        "reloads",
    }
    assert len(LIVE_PATH_METRIC_KEYS) == len(set(LIVE_PATH_METRIC_KEYS))
    names = [spec[1] for spec in LIVE_PATH_METRIC_SPECS]
    assert len(names) == len(set(names))
    for key, name, kind, help_text in LIVE_PATH_METRIC_SPECS:
        assert name.startswith("firebreak_live_")
        assert kind in (COUNTER, GAUGE)
        assert (kind == COUNTER) == name.endswith("_total")
        assert help_text
        assert key in metrics


def test_live_path_metrics_labels_values_and_info():
    metrics = _live_metrics()
    samples = live_path_metrics(metrics, engine="cpu-live")
    assert len(samples) == len(LIVE_PATH_METRIC_SPECS) + 1
    by_name = {sample.name: sample for sample in samples}
    packets = by_name["firebreak_live_packets_total"]
    assert packets.value == 5
    assert packets.kind == COUNTER
    assert packets.labels == (("engine", "cpu-live"),)
    assert by_name["firebreak_live_max_inflight_batches"].value == 4
    assert by_name["firebreak_live_max_inflight_batches"].kind == GAUGE
    assert by_name[BUILD_INFO_NAME].labels == (("version", __version__),)
    assert by_name[BUILD_INFO_NAME].value == 1
    assert GPU_INFO_NAME not in by_name

    gpu_samples = live_path_metrics(
        metrics, engine="gpu-live", gpu="NVIDIA GeForce RTX 3090"
    )
    gpu_info = {sample.name: sample for sample in gpu_samples}[GPU_INFO_NAME]
    assert gpu_info.value == 1
    assert gpu_info.kind == GAUGE
    assert gpu_info.labels == (
        ("engine", "gpu-live"),
        ("gpu", "NVIDIA GeForce RTX 3090"),
    )
    assert {sample.name: sample for sample in gpu_samples}[
        "firebreak_live_packets_total"
    ].labels == (("engine", "gpu-live"),)


def test_live_path_metrics_rejects_missing_keys():
    metrics = dict(_live_metrics())
    del metrics["dropped"]
    del metrics["packets"]
    with pytest.raises(ValueError, match="missing live-path metrics: packets, dropped"):
        live_path_metrics(metrics)


def test_render_prometheus_structure():
    metrics = _live_metrics()
    samples = live_path_metrics(metrics, engine="cpu-live")
    text = render_prometheus(samples)
    assert text.endswith("\n")
    lines = text.splitlines()
    assert lines[0] == (
        "# HELP firebreak_live_batches_total Batches processed by the live path."
    )
    assert lines[1] == "# TYPE firebreak_live_batches_total counter"
    assert lines[2] == 'firebreak_live_batches_total{engine="cpu-live"} 3'
    help_lines = [line for line in lines if line.startswith("# HELP ")]
    type_lines = [line for line in lines if line.startswith("# TYPE ")]
    assert len(help_lines) == len(samples)
    assert len(type_lines) == len(samples)
    assert 'firebreak_live_packets_total{engine="cpu-live"} 5' in lines
    assert 'firebreak_live_passed_total{engine="cpu-live"} 3' in lines
    assert 'firebreak_live_dropped_total{engine="cpu-live"} 2' in lines
    assert 'firebreak_live_unparsed_frames_total{engine="cpu-live"} 1' in lines
    assert 'firebreak_live_max_inflight_batches{engine="cpu-live"} 4' in lines
    assert f'firebreak_build_info{{version="{__version__}"}} 1' in lines
    sample_lines = [line for line in lines if line and not line.startswith("#")]
    assert len(sample_lines) == len(samples)


def test_render_prometheus_multiple_samples_and_timestamp():
    samples = [
        Metric(
            "firebreak_test_total",
            2,
            COUNTER,
            "Test counter.",
            (("engine", "cpu"),),
        ),
        Metric(
            "firebreak_test_total",
            3.5,
            COUNTER,
            "Test counter.",
            (("engine", "gpu"),),
        ),
        Metric("firebreak_test_gauge", 1, GAUGE, "Plain gauge."),
    ]
    text = render_prometheus(samples, timestamp_ms=1700000000000)
    assert text.splitlines() == [
        "# HELP firebreak_test_total Test counter.",
        "# TYPE firebreak_test_total counter",
        'firebreak_test_total{engine="cpu"} 2 1700000000000',
        'firebreak_test_total{engine="gpu"} 3.5 1700000000000',
        "# HELP firebreak_test_gauge Plain gauge.",
        "# TYPE firebreak_test_gauge gauge",
        "firebreak_test_gauge 1 1700000000000",
    ]


def test_render_prometheus_escapes_labels_and_help():
    assert escape_label_value('a"b\\c\nd') == 'a\\"b\\\\c\\nd'
    assert escape_help_text("line1\nline2\\x") == "line1\\nline2\\\\x"
    samples = [
        Metric(
            "firebreak_x",
            1,
            GAUGE,
            "help\nwith \\ slash",
            (("gpu", 'NVIDIA "3090"\n'),),
        )
    ]
    lines = render_prometheus(samples).splitlines()
    assert lines[0] == "# HELP firebreak_x help\\nwith \\\\ slash"
    assert lines[2] == 'firebreak_x{gpu="NVIDIA \\"3090\\"\\n"} 1'


def test_format_metric_value():
    assert format_metric_value(5) == "5"
    assert format_metric_value(0) == "0"
    assert format_metric_value(2.0) == "2"
    assert format_metric_value(1.5) == "1.5"
    with pytest.raises(ValueError):
        format_metric_value(True)
    with pytest.raises(ValueError):
        format_metric_value(float("nan"))
    with pytest.raises(ValueError):
        format_metric_value(float("inf"))


def test_render_prometheus_validation():
    assert render_prometheus([]) == ""
    with pytest.raises(ValueError, match="mixes kinds"):
        render_prometheus(
            [
                Metric("firebreak_x", 1, COUNTER, "X."),
                Metric("firebreak_x", 1, GAUGE, "X."),
            ]
        )
    with pytest.raises(ValueError, match="mixes help texts"):
        render_prometheus(
            [
                Metric("firebreak_x", 1, COUNTER, "X."),
                Metric("firebreak_x", 2, COUNTER, "Y."),
            ]
        )
    with pytest.raises(ValueError, match="invalid metric name"):
        render_prometheus([Metric("9bad", 1, GAUGE, "X.")])
    with pytest.raises(ValueError, match="unknown metric kind"):
        render_prometheus([Metric("firebreak_x", 1, "histogram", "X.")])
    with pytest.raises(ValueError, match="duplicate label"):
        render_prometheus(
            [
                Metric(
                    "firebreak_x",
                    1,
                    GAUGE,
                    "X.",
                    (("engine", "a"), ("engine", "b")),
                )
            ]
        )
    with pytest.raises(ValueError, match="invalid label name"):
        render_prometheus(
            [Metric("firebreak_x", 1, GAUGE, "X.", (("bad-name", "a"),))]
        )
    with pytest.raises(ValueError, match="must not be negative"):
        render_prometheus([], timestamp_ms=-1)
    with pytest.raises(ValueError, match="integer or None"):
        render_prometheus([], timestamp_ms=1.5)


def test_render_dashboard_escapes_and_shows_values():
    samples = [
        Metric(
            "firebreak_live_passed_total",
            3,
            COUNTER,
            "Passed <frames>.",
            (("engine", "cpu-live"),),
        ),
        Metric(
            "firebreak_live_dropped_total",
            1,
            COUNTER,
            "Dropped.",
            (("engine", "cpu-live"),),
        ),
        Metric(
            GPU_INFO_NAME,
            1,
            GAUGE,
            "GPU device backing the live path.",
            (("engine", "gpu-live"), ("gpu", "<script>alert(1)</script>")),
        ),
    ]
    page = render_dashboard(
        samples,
        title="Live <test>",
        generated_at=datetime(2026, 12, 30, 22, 15, 0, tzinfo=timezone.utc),
    )
    assert page.startswith("<!DOCTYPE html>")
    assert page.endswith("</html>\n")
    assert "<script" not in page
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page
    assert "<h1>Live &lt;test&gt;</h1>" in page
    assert "Passed &lt;frames&gt;." in page
    assert "2026-12-30 22:15:00 UTC" in page
    assert f"Generated by firebreak {__version__} at " in page
    assert "width: 100.0%" in page
    assert "width: 33.3%" in page
    assert "firebreak_live_passed_total" in page
    assert "counter" in page and "gauge" in page


def test_render_dashboard_handles_empty_and_naive_timestamps():
    page = render_dashboard([])
    assert page.startswith("<!DOCTYPE html>")
    assert '<div class="bar">' not in page
    assert "Generated by firebreak" in page
    assert " at " not in page.split("<p class=\"meta\">")[1].split("</p>")[0]
    naive = render_dashboard(
        [Metric("firebreak_x", 0, GAUGE, "Zero.")],
        generated_at=datetime(2026, 1, 2, 3, 4, 5),
    )
    assert "2026-01-02 03:04:05 UTC" in naive
    assert "width: 0.0%" in naive


def test_write_prometheus_and_dashboard_files(tmp_path: Path):
    samples = [
        Metric(
            "firebreak_x_total",
            7,
            COUNTER,
            "X.",
            (("engine", "cpu-live"),),
        )
    ]
    prometheus_path = tmp_path / "metrics.prom"
    assert write_prometheus(prometheus_path, samples) == 1
    raw = prometheus_path.read_bytes()
    assert b"\r\n" not in raw
    assert prometheus_path.read_text(encoding="utf-8") == render_prometheus(samples)

    dashboard_path = tmp_path / "dashboard.html"
    assert write_dashboard(dashboard_path, samples) == 1
    assert dashboard_path.read_text(encoding="utf-8") == render_dashboard(samples)


def _write_cli_fixtures(tmp_path: Path):
    rules_path = tmp_path / "rules.yaml"
    rules_path.write_text(RULES, encoding="utf-8")
    frames = _frames()
    pcap_path = tmp_path / "sample.pcap"
    pcap_path.write_bytes(
        pcapgen.pcap([(f.ts_sec, f.ts_frac, f.data) for f in frames])
    )
    return rules_path, pcap_path


def test_live_apply_cli_writes_prometheus_and_dashboard(tmp_path, capsys):
    rules_path, pcap_path = _write_cli_fixtures(tmp_path)
    prometheus_path = tmp_path / "live.prom"
    dashboard_path = tmp_path / "live.html"
    rc = main(
        [
            "live-apply",
            "--rules",
            str(rules_path),
            "--batch-size",
            "2",
            "--max-inflight",
            "1",
            "--prometheus",
            str(prometheus_path),
            "--dashboard",
            str(dashboard_path),
            str(pcap_path),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    assert captured.out.splitlines()[0] == "0 pass accept allow-web"

    text = prometheus_path.read_text(encoding="utf-8")
    lines = text.splitlines()
    assert "# TYPE firebreak_live_packets_total counter" in lines
    assert 'firebreak_live_batches_total{engine="cpu-live"} 3' in lines
    assert 'firebreak_live_packets_total{engine="cpu-live"} 5' in lines
    assert 'firebreak_live_passed_total{engine="cpu-live"} 3' in lines
    assert 'firebreak_live_dropped_total{engine="cpu-live"} 2' in lines
    assert 'firebreak_live_unparsed_frames_total{engine="cpu-live"} 1' in lines
    assert 'firebreak_live_backpressure_events_total{engine="cpu-live"} 2' in lines
    assert f'firebreak_build_info{{version="{__version__}"}} 1' in lines
    assert GPU_INFO_NAME not in text

    page = dashboard_path.read_text(encoding="utf-8")
    assert page.startswith("<!DOCTYPE html>")
    assert "firebreak_live_passed_total" in page
    assert "UTC" in page


def test_live_apply_cli_exports_with_json_output(tmp_path, capsys):
    rules_path, pcap_path = _write_cli_fixtures(tmp_path)
    prometheus_path = tmp_path / "live.prom"
    rc = main(
        [
            "live-apply",
            "--rules",
            str(rules_path),
            "--json",
            "--prometheus",
            str(prometheus_path),
            str(pcap_path),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    document = json.loads(captured.out)
    assert document["engine"] == "cpu-live"
    assert document["packets"] == 5
    assert prometheus_path.read_text(encoding="utf-8").startswith(
        "# HELP firebreak_live_batches_total "
    )


def test_live_apply_cli_export_write_errors(tmp_path, capsys):
    rules_path, pcap_path = _write_cli_fixtures(tmp_path)
    missing = tmp_path / "missing" / "metrics.prom"
    rc = main(
        [
            "live-apply",
            "--rules",
            str(rules_path),
            "--prometheus",
            str(missing),
            str(pcap_path),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 1
    assert captured.out == ""
    assert "cannot write metrics file" in captured.err

    dashboard_missing = tmp_path / "missing" / "dashboard.html"
    rc = main(
        [
            "live-apply",
            "--rules",
            str(rules_path),
            "--dashboard",
            str(dashboard_missing),
            str(pcap_path),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 1
    assert captured.out == ""
    assert "cannot write dashboard file" in captured.err


def test_quarantine_metrics_are_exported():
    class _AlwaysFault:
        def classify_batch(self, frames):
            raise RuntimeError("cuda error")

    path = LivePath(_AlwaysFault(), max_consecutive_faults=1)
    frames = _frames()[:2]
    path.process_batch(frames)
    path.process_batch(frames)
    assert path.quarantined is True
    samples = live_path_metrics(path.metrics(), engine="cpu-live")
    text = render_prometheus(samples)
    assert 'firebreak_live_quarantined{engine="cpu-live"} 1' in text
    assert 'firebreak_live_quarantine_events_total{engine="cpu-live"} 1' in text
    assert 'firebreak_live_quarantine_batches_total{engine="cpu-live"} 1' in text
    assert 'firebreak_live_quarantine_packets_total{engine="cpu-live"} 2' in text
    assert 'firebreak_live_quarantine_resets_total{engine="cpu-live"} 0' in text
    assert 'firebreak_live_consecutive_faults{engine="cpu-live"} 1' in text
    assert 'firebreak_live_max_consecutive_faults{engine="cpu-live"} 1' in text
