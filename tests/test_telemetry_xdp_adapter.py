"""Tests for AF_XDP pump adapter metric exports and CLI serving."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from firebreak.cli import main
from firebreak.livepath import CpuBatchClassifier, LivePath
from firebreak.rules import parse_rules_text
from firebreak.telemetry import (
    BUILD_INFO_NAME,
    COUNTER,
    GAUGE,
    XDP_ADAPTER_METRIC_SPECS,
    render_dashboard,
    render_otlp_json,
    render_prometheus,
    xdp_adapter_metrics,
)
from firebreak.xdpaction import VerdictShimPath
from firebreak.xdpadapter import run_xdp_adapter
from tests import pcapgen
from tests.test_xdpadapter import make_adapter
from tests.test_xdppump import RULES, sample_payloads


def _by_name(samples):
    grouped = {}
    for sample in samples:
        grouped.setdefault(sample.name, []).append(sample)
    return grouped


def _adapter_stats():
    payloads = sample_payloads()
    ruleset = parse_rules_text(RULES)
    source, sink, pump, kernel, session = make_adapter(
        payloads, verdict_path=VerdictShimPath(slots=16)
    )
    path = LivePath(CpuBatchClassifier(ruleset), max_inflight_batches=2)
    run_xdp_adapter(source, sink, path, batch_size=4, max_polls=50)
    session.close()
    return source.stats(), sink.metrics(), pump.stats(), kernel.to_dict()


def test_xdp_adapter_metric_spec_names_and_kinds():
    keys = [spec[0] for spec in XDP_ADAPTER_METRIC_SPECS]
    assert len(keys) == len(set(keys))
    names = [spec[1] for spec in XDP_ADAPTER_METRIC_SPECS]
    assert len(names) == len(set(names))
    for key, name, kind, help_text in XDP_ADAPTER_METRIC_SPECS:
        assert key
        assert help_text
        assert kind in (COUNTER, GAUGE)
        assert (kind == COUNTER) == name.endswith("_total")
        assert name.startswith("firebreak_xdp_adapter_")


def test_xdp_adapter_metrics_from_adapter_stats():
    source, sink, pump, kernel = _adapter_stats()
    samples = xdp_adapter_metrics(
        source, sink, pump, kernel, engine="gpu-live", version="4.0.0"
    )
    assert render_prometheus(samples)
    grouped = _by_name(samples)
    assert set(grouped) == {
        spec[1] for spec in XDP_ADAPTER_METRIC_SPECS
    } | {BUILD_INFO_NAME}

    assert grouped["firebreak_xdp_adapter_chunk_size"][0].value == 2048
    assert grouped["firebreak_xdp_adapter_chunk_size"][0].kind == GAUGE
    assert (
        grouped["firebreak_xdp_adapter_frames_received_total"][0].value == 5
    )
    assert (
        grouped["firebreak_xdp_adapter_transmitted_total"][0].value == 3
    )
    assert (
        grouped["firebreak_xdp_adapter_dropped_freed_total"][0].value == 2
    )
    assert (
        grouped["firebreak_xdp_adapter_source_exhausted"][0].value == 1
    )
    assert grouped["firebreak_xdp_adapter_source_closed"][0].value == 1
    assert grouped["firebreak_xdp_adapter_kernel_closed"][0].value == 1
    assert (
        grouped["firebreak_xdp_adapter_kernel_delivered_total"][0].value == 5
    )
    assert (
        grouped["firebreak_xdp_adapter_pump_rx_consumed_total"][0].value
        == pump["rx_consumed"]
    )
    assert (
        grouped["firebreak_xdp_adapter_verdict_map_slots"][0].value == 16
    )
    assert (
        grouped["firebreak_xdp_adapter_verdict_published_total"][0].value
        == sink["adapter_verdict_published"]
    )
    for _key, name, kind, _help in XDP_ADAPTER_METRIC_SPECS:
        sample = grouped[name][0]
        assert sample.kind == kind
        assert sample.labels == (("engine", "gpu-live"),)
    assert grouped[BUILD_INFO_NAME][0].labels == (("version", "4.0.0"),)

    no_info = _by_name(
        xdp_adapter_metrics(
            source, sink, pump, kernel, include_build_info=False
        )
    )
    assert BUILD_INFO_NAME not in no_info
    assert no_info["firebreak_xdp_adapter_chunk_count"][0].labels == (
        ("engine", "cpu-live"),
    )


def test_xdp_adapter_metrics_renderers():
    source, sink, pump, kernel = _adapter_stats()
    samples = xdp_adapter_metrics(
        source, sink, pump, kernel, engine="cpu-live"
    )
    page = render_dashboard(samples, title="AF_XDP adapter")
    assert "firebreak_xdp_adapter_frames_received_total" in page
    assert "firebreak_xdp_adapter_kernel_delivered_total" in page
    body = json.loads(render_otlp_json(samples))
    scope = body["resourceMetrics"][0]["scopeMetrics"][0]
    names = {metric["name"] for metric in scope["metrics"]}
    assert "firebreak_xdp_adapter_frames_received_total" in names
    assert "firebreak_xdp_adapter_verdict_published_total" in names


def test_xdp_adapter_metrics_validation():
    source, sink, pump, kernel = _adapter_stats()

    broken = dict(source)
    del broken["frames_received"]
    with pytest.raises(ValueError, match="missing xdp-adapter metrics"):
        xdp_adapter_metrics(broken, sink, pump, kernel)

    bad_number = dict(pump)
    bad_number["chunk_size"] = "2048"
    with pytest.raises(ValueError, match="must be a number"):
        xdp_adapter_metrics(source, sink, bad_number, kernel)

    bad_bool = dict(source)
    bad_bool["exhausted"] = "yes"
    with pytest.raises(ValueError, match="must be a boolean"):
        xdp_adapter_metrics(bad_bool, sink, pump, kernel)

    with pytest.raises(ValueError, match="must be a mapping"):
        xdp_adapter_metrics([], sink, pump, kernel)


RULES_CLI = """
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


def _frames() -> list[bytes]:
    return [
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


def _cli_fixtures(tmp_path: Path) -> tuple[Path, Path]:
    rules = tmp_path / "rules.yaml"
    rules.write_text(RULES_CLI, encoding="utf-8")
    pcap_path = tmp_path / "trace.pcap"
    frames = _frames()
    pcap_path.write_bytes(
        pcapgen.pcap(
            [
                (1700000000, index + 1, data)
                for index, data in enumerate(frames)
            ]
        )
    )
    return rules, pcap_path


def _otlp_metric_names(path: Path) -> set[str]:
    body = json.loads(path.read_text(encoding="utf-8"))
    scope = body["resourceMetrics"][0]["scopeMetrics"][0]
    return {metric["name"] for metric in scope["metrics"]}


def test_cli_xdp_adapter_exports(tmp_path, capsys):
    rules, pcap_path = _cli_fixtures(tmp_path)
    prom = tmp_path / "adapter.prom"
    dashboard = tmp_path / "adapter.html"
    otlp = tmp_path / "adapter.otlp.json"
    rc = main(
        [
            "xdp-adapter",
            "--rules",
            str(rules),
            "--batch-size",
            "2",
            "--verdict-map-slots",
            "16",
            "--json",
            "--prometheus",
            str(prom),
            "--dashboard",
            str(dashboard),
            "--otlp-file",
            str(otlp),
            str(pcap_path),
        ]
    )
    assert rc == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    document = json.loads(captured.out)
    assert document["engine"] == "cpu-live"
    assert document["source"]["frames_received"] == 5
    assert document["sink"]["adapter_transmitted"] == 3

    text = prom.read_text(encoding="utf-8")
    assert 'firebreak_live_packets_total{engine="cpu-live"} 5' in text
    assert (
        'firebreak_xdp_adapter_frames_received_total{engine="cpu-live"} 5'
        in text
    )
    assert 'firebreak_xdp_adapter_chunk_size{engine="cpu-live"} 2048' in text
    assert (
        'firebreak_xdp_adapter_kernel_delivered_total{engine="cpu-live"} 5'
        in text
    )
    assert (
        'firebreak_xdp_adapter_kernel_closed{engine="cpu-live"} 1' in text
    )
    assert (
        'firebreak_xdp_adapter_verdict_map_slots{engine="cpu-live"} 16'
        in text
    )
    assert (
        'firebreak_xdp_adapter_verdict_published_total{engine="cpu-live"} 5'
        in text
    )
    assert text.count("# HELP firebreak_build_info ") == 1

    page = dashboard.read_text(encoding="utf-8")
    assert "<html" in page
    assert "firebreak_xdp_adapter_transmitted_total" in page
    assert "firebreak_xdp_adapter_pump_rx_consumed_total" in page

    names = _otlp_metric_names(otlp)
    assert "firebreak_xdp_adapter_frames_received_total" in names
    assert "firebreak_xdp_adapter_verdict_published_total" in names
    assert "firebreak_live_packets_total" in names


def test_cli_xdp_adapter_export_errors(tmp_path, capsys):
    rules, pcap_path = _cli_fixtures(tmp_path)
    missing = tmp_path / "missing" / "out"
    cases = (
        ("--prometheus", "error: cannot write metrics file"),
        ("--dashboard", "error: cannot write dashboard file"),
        ("--otlp-file", "error: cannot write OTLP file"),
    )
    for flag, message in cases:
        rc = main(
            [
                "xdp-adapter",
                "--rules",
                str(rules),
                flag,
                str(missing),
                str(pcap_path),
            ]
        )
        assert rc == 1
        captured = capsys.readouterr()
        assert captured.out == ""
        assert message in captured.err
