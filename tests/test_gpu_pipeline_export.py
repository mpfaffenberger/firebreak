"""Real RTX 3090 tests for pipeline telemetry exports from the CLI."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

np = pytest.importorskip("numpy")

from firebreak.cli import main  # noqa: E402
from firebreak.gpu import gpu_available  # noqa: E402
from firebreak.telemetry import DPDK_QUEUE_METRIC_SPECS  # noqa: E402
from tests import pcapgen  # noqa: E402

GPU_REASON = "CUDA GPU or Numba CUDA toolchain unavailable"
requires_gpu = pytest.mark.skipif(
    not gpu_available(), reason=GPU_REASON
)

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


def _frames() -> list[bytes]:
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
    return base


def _cli_fixtures(tmp_path: Path) -> tuple[Path, Path]:
    rules = tmp_path / "rules.yaml"
    rules.write_text(RULES, encoding="utf-8")
    pcap_path = tmp_path / "trace.pcap"
    frames = _frames()
    pcap_path.write_bytes(
        pcapgen.pcap(
            [(1700000000, index + 1, data) for index, data in enumerate(frames)]
        )
    )
    return rules, pcap_path


def _otlp_metric_names(path: Path) -> set[str]:
    body = json.loads(path.read_text(encoding="utf-8"))
    scope = body["resourceMetrics"][0]["scopeMetrics"][0]
    return {metric["name"] for metric in scope["metrics"]}


def _run_pair(command_builder, tmp_path, capsys):
    cpu_prom = tmp_path / "cpu.prom"
    gpu_prom = tmp_path / "gpu.prom"
    gpu_dash = tmp_path / "gpu.html"
    gpu_otlp = tmp_path / "gpu.otlp.json"
    cpu_rc = main(command_builder("cpu", cpu_prom, None, None))
    assert cpu_rc == 0
    cpu_doc = json.loads(capsys.readouterr().out)
    gpu_rc = main(
        command_builder("gpu", gpu_prom, gpu_dash, gpu_otlp)
    )
    assert gpu_rc == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    gpu_doc = json.loads(captured.out)
    assert gpu_doc["engine"] == "gpu-live"
    gpu_name = gpu_doc["gpu"]
    assert gpu_name and "RTX 3090" in gpu_name
    assert cpu_doc["decisions"] == gpu_doc["decisions"]
    return cpu_doc, gpu_doc, gpu_name, gpu_prom, gpu_dash, gpu_otlp


@requires_gpu
def test_gpu_ingest_threaded_exports(tmp_path, capsys):
    rules, pcap_path = _cli_fixtures(tmp_path)

    def builder(engine, prom, dash, otlp):
        argv = [
            "ingest",
            "--rules",
            str(rules),
            "--engine",
            engine,
            "--pipeline",
            "threaded",
            "--batch-size",
            "2",
            "--ring-capacity",
            "4",
            "--json",
            "--prometheus",
            str(prom),
        ]
        if dash:
            argv += ["--dashboard", str(dash)]
        if otlp:
            argv += ["--otlp-file", str(otlp)]
        return argv + [str(pcap_path)]

    cpu_doc, gpu_doc, gpu_name, prom, dash, otlp = _run_pair(
        builder, tmp_path, capsys
    )
    assert gpu_doc["frames_submitted"] == cpu_doc["frames_submitted"] == 5
    assert gpu_doc["batches_submitted"] == cpu_doc["batches_submitted"]
    assert gpu_doc["threaded"] is True

    text = prom.read_text(encoding="utf-8")
    assert (
        'firebreak_ingest_frames_submitted_total{engine="gpu-live"} 5'
        in text
    )
    assert (
        'firebreak_ingest_stopped_early{engine="gpu-live"} 0' in text
    )
    assert (
        f'firebreak_live_gpu_info{{engine="gpu-live",gpu="{gpu_name}"}} 1'
        in text
    )
    assert 'firebreak_live_batches_total{engine="gpu-live"}' in text
    page = dash.read_text(encoding="utf-8")
    assert "firebreak_ingest_ring_capacity" in page
    names = _otlp_metric_names(otlp)
    assert "firebreak_ingest_batches_submitted_total" in names
    assert "firebreak_ingest_producer_waits_total" in names


@requires_gpu
def test_gpu_xdp_replay_exports(tmp_path, capsys):
    rules, pcap_path = _cli_fixtures(tmp_path)

    def builder(engine, prom, dash, otlp):
        argv = [
            "xdp-replay",
            "--rules",
            str(rules),
            "--engine",
            engine,
            "--batch-size",
            "2",
            "--json",
            "--prometheus",
            str(prom),
        ]
        if dash:
            argv += ["--dashboard", str(dash)]
        if otlp:
            argv += ["--otlp-file", str(otlp)]
        return argv + [str(pcap_path)]

    cpu_doc, gpu_doc, gpu_name, prom, dash, otlp = _run_pair(
        builder, tmp_path, capsys
    )
    assert gpu_doc["xdp_frames_received"] == cpu_doc["xdp_frames_received"] == 5
    text = prom.read_text(encoding="utf-8")
    assert (
        'firebreak_xdp_frames_received_total{engine="gpu-live"} 5' in text
    )
    assert (
        f'firebreak_live_gpu_info{{engine="gpu-live",gpu="{gpu_name}"}} 1'
        in text
    )
    assert (
        'firebreak_ingest_source_frames_total{engine="gpu-live"} 5' in text
    )
    assert "firebreak_xdp_enforced_passed_total" in _otlp_metric_names(otlp)
    assert "firebreak_xdp_chunk_size" in dash.read_text(encoding="utf-8")


@requires_gpu
def test_gpu_dpdk_replay_exports(tmp_path, capsys):
    rules, pcap_path = _cli_fixtures(tmp_path)

    def builder(engine, prom, dash, otlp):
        argv = [
            "dpdk-replay",
            "--rules",
            str(rules),
            "--engine",
            engine,
            "--batch-size",
            "2",
            "--json",
            "--prometheus",
            str(prom),
        ]
        if dash:
            argv += ["--dashboard", str(dash)]
        if otlp:
            argv += ["--otlp-file", str(otlp)]
        return argv + [str(pcap_path)]

    cpu_doc, gpu_doc, gpu_name, prom, dash, otlp = _run_pair(
        builder, tmp_path, capsys
    )
    assert (
        gpu_doc["dpdk_frames_received"] == cpu_doc["dpdk_frames_received"] == 5
    )
    text = prom.read_text(encoding="utf-8")
    assert (
        'firebreak_dpdk_frames_received_total{engine="gpu-live"} 5'
        in text
    )
    assert (
        f'firebreak_live_gpu_info{{engine="gpu-live",gpu="{gpu_name}"}} 1'
        in text
    )
    assert "firebreak_dpdk_pool_size" in _otlp_metric_names(otlp)
    assert "firebreak_dpdk_enforced_passed_total" in dash.read_text(
        encoding="utf-8"
    )


@requires_gpu
def test_gpu_xdp_adapter_exports(tmp_path, capsys):
    rules, pcap_path = _cli_fixtures(tmp_path)

    def builder(engine, prom, dash, otlp):
        argv = [
            "xdp-adapter",
            "--rules",
            str(rules),
            "--engine",
            engine,
            "--batch-size",
            "2",
            "--verdict-map-slots",
            "16",
            "--json",
            "--prometheus",
            str(prom),
        ]
        if dash:
            argv += ["--dashboard", str(dash)]
        if otlp:
            argv += ["--otlp-file", str(otlp)]
        return argv + [str(pcap_path)]

    cpu_doc, gpu_doc, gpu_name, prom, dash, otlp = _run_pair(
        builder, tmp_path, capsys
    )
    assert gpu_doc["source"]["frames_received"] == 5
    assert (
        gpu_doc["source"]["frames_received"]
        == cpu_doc["source"]["frames_received"]
    )
    assert gpu_doc["sink"] == cpu_doc["sink"]
    assert (
        gpu_doc["kernel"]["captured_tx_bytes"]
        == cpu_doc["kernel"]["captured_tx_bytes"]
    )
    text = prom.read_text(encoding="utf-8")
    assert (
        'firebreak_xdp_adapter_frames_received_total{engine="gpu-live"} 5'
        in text
    )
    assert (
        'firebreak_xdp_adapter_kernel_delivered_total{engine="gpu-live"} 5'
        in text
    )
    assert (
        'firebreak_xdp_adapter_verdict_published_total{engine="gpu-live"} 5'
        in text
    )
    assert (
        f'firebreak_live_gpu_info{{engine="gpu-live",gpu="{gpu_name}"}} 1'
        in text
    )
    page = dash.read_text(encoding="utf-8")
    assert "firebreak_xdp_adapter_chunk_size" in page
    assert "firebreak_xdp_adapter_pump_rx_consumed_total" in page
    names = _otlp_metric_names(otlp)
    assert "firebreak_xdp_adapter_frames_received_total" in names
    assert "firebreak_xdp_adapter_verdict_published_total" in names


@requires_gpu
def test_gpu_dpdk_mq_replay_exports(tmp_path, capsys):
    rules, pcap_path = _cli_fixtures(tmp_path)

    def builder(engine, prom, dash, otlp):
        argv = [
            "dpdk-mq-replay",
            "--rules",
            str(rules),
            "--engine",
            engine,
            "--batch-size",
            "2",
            "--json",
            "--prometheus",
            str(prom),
        ]
        if dash:
            argv += ["--dashboard", str(dash)]
        if otlp:
            argv += ["--otlp-file", str(otlp)]
        return argv + [str(pcap_path)]

    cpu_doc, gpu_doc, gpu_name, prom, dash, otlp = _run_pair(
        builder, tmp_path, capsys
    )
    assert gpu_doc["dpdk_mq_frames_received"] == 5
    mq_keys = [key for key in cpu_doc if key.startswith("dpdk_mq")]
    assert len(mq_keys) == len(DPDK_QUEUE_METRIC_SPECS)
    for key in mq_keys:
        assert gpu_doc[key] == cpu_doc[key], key
    assert gpu_doc["queues"] == cpu_doc["queues"]
    text = prom.read_text(encoding="utf-8")
    assert (
        'firebreak_dpdk_mq_frames_received_total{engine="gpu-live"} 5'
        in text
    )
    assert (
        'firebreak_dpdk_mq_rss_steered_total{engine="gpu-live"} 4'
        in text
    )
    assert (
        f'firebreak_live_gpu_info{{engine="gpu-live",gpu="{gpu_name}"}} 1'
        in text
    )
    assert text.count("# HELP firebreak_build_info ") == 1
    names = _otlp_metric_names(otlp)
    assert "firebreak_dpdk_mq_mbuf_size" in names
    assert "firebreak_dpdk_mq_tx_full_drops_total" in names
    assert "firebreak_dpdk_mq_rss_fallbacks_total" in names
    assert "firebreak_dpdk_mq_rss_steered_total" in dash.read_text(
        encoding="utf-8"
    )
