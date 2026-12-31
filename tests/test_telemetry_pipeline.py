"""Tests for Phase 4 pipeline metric families in firebreak.telemetry."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from firebreak.cli import main
from firebreak.dpdk import (
    DpdkPeer,
    DpdkPort,
    DpdkSource,
    DpdkVerdictSink,
    dpdk_metrics,
    pump_dpdk,
)
from firebreak.dpdkqueue import (
    DpdkQueuePeer,
    DpdkQueuePort,
    DpdkQueueSource,
    DpdkQueueVerdictSink,
    dpdk_queue_metrics,
    pump_dpdk_queues,
)
from firebreak.ingest import IngestLoop, ListSource
from firebreak.livepath import CpuBatchClassifier, LivePath
from firebreak.pcap import RawFrame
from firebreak.rules import parse_rules_text
from firebreak.telemetry import (
    BUILD_INFO_NAME,
    COUNTER,
    DPDK_METRIC_SPECS,
    DPDK_QUEUE_METRIC_SPECS,
    GAUGE,
    INGEST_METRIC_SPECS,
    THREADED_INGEST_METRIC_SPECS,
    XDP_ADAPTER_METRIC_SPECS,
    XDP_METRIC_SPECS,
    dpdk_model_metrics,
    dpdk_queue_model_metrics,
    ingest_metrics,
    render_prometheus,
    xdp_model_metrics,
)
from firebreak.threaded import ThreadedIngest
from firebreak.xdp import (
    XdpPeer,
    XdpSocket,
    XdpSource,
    XdpVerdictSink,
    pump_xdp,
    xdp_metrics,
)
from firebreak.xdpaction import VerdictShimPath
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


def _by_name(samples):
    grouped = {}
    for sample in samples:
        grouped.setdefault(sample.name, []).append(sample)
    return grouped


def _cli_fixtures(tmp_path: Path) -> tuple[Path, Path]:
    rules = tmp_path / "rules.yaml"
    rules.write_text(RULES, encoding="utf-8")
    pcap_path = tmp_path / "trace.pcap"
    pcap_path.write_bytes(
        pcapgen.pcap([(f.ts_sec, f.ts_frac, f.data) for f in _frames()])
    )
    return rules, pcap_path


def _otlp_metric_names(path: Path) -> set[str]:
    body = json.loads(path.read_text(encoding="utf-8"))
    scope = body["resourceMetrics"][0]["scopeMetrics"][0]
    return {metric["name"] for metric in scope["metrics"]}


def test_pipeline_metric_specs_names_and_kinds():
    seen_names = set()
    for specs in (
        INGEST_METRIC_SPECS,
        THREADED_INGEST_METRIC_SPECS,
        XDP_METRIC_SPECS,
        XDP_ADAPTER_METRIC_SPECS,
        DPDK_METRIC_SPECS,
        DPDK_QUEUE_METRIC_SPECS,
    ):
        keys = [spec[0] for spec in specs]
        assert len(keys) == len(set(keys))
        for key, name, kind, help_text in specs:
            assert name not in seen_names
            seen_names.add(name)
            assert kind in (COUNTER, GAUGE)
            assert (kind == COUNTER) == name.endswith("_total")
            assert help_text
            assert key
            assert name.startswith("firebreak_")


def test_ingest_metrics_from_loop():
    path = LivePath(CpuBatchClassifier(parse_rules_text(RULES)))
    loop = IngestLoop(ListSource(_frames()), path, ring_capacity=3, batch_size=2)
    loop.run()
    samples = ingest_metrics(loop.metrics(), engine="gpu-live", version="9.9.9")
    assert render_prometheus(samples)
    grouped = _by_name(samples)
    assert set(grouped) == {
        spec[1] for spec in INGEST_METRIC_SPECS
    } | {BUILD_INFO_NAME}

    capacity = grouped["firebreak_ingest_ring_capacity"][0]
    assert capacity.value == 3
    assert capacity.kind == GAUGE
    assert capacity.labels == (("engine", "gpu-live"),)
    peak = grouped["firebreak_ingest_ring_peak_occupancy"][0]
    assert peak.value == 3
    assert grouped["firebreak_ingest_ring_enqueued_total"][0].value == 5
    assert grouped["firebreak_ingest_ring_dequeued_total"][0].value == 5
    assert grouped["firebreak_ingest_ring_occupancy"][0].value == 0
    assert grouped["firebreak_ingest_source_frames_total"][0].value == 5
    assert grouped["firebreak_ingest_batches_submitted_total"][0].value == 3
    assert grouped["firebreak_ingest_frames_submitted_total"][0].value == 5
    assert (
        grouped["firebreak_ingest_frames_submitted_total"][0].kind == COUNTER
    )
    assert grouped[BUILD_INFO_NAME][0].labels == (("version", "9.9.9"),)

    no_info = _by_name(ingest_metrics(loop.metrics(), include_build_info=False))
    assert BUILD_INFO_NAME not in no_info
    assert no_info["firebreak_ingest_ring_capacity"][0].labels == (
        ("engine", "cpu-live"),
    )


def test_ingest_metrics_threaded():
    path = LivePath(CpuBatchClassifier(parse_rules_text(RULES)))
    pipeline = ThreadedIngest(
        ListSource(_frames()), path, ring_capacity=4, batch_size=2
    )
    pipeline.run()
    summary = pipeline.metrics()
    assert summary["threaded"] is True
    samples = ingest_metrics(summary, engine="cpu-live")
    grouped = _by_name(samples)
    expected = {
        spec[1]
        for spec in INGEST_METRIC_SPECS + THREADED_INGEST_METRIC_SPECS
    } | {BUILD_INFO_NAME}
    assert set(grouped) == expected
    assert (
        grouped["firebreak_ingest_producer_waits_total"][0].value
        == summary["producer_waits"]
    )
    assert grouped["firebreak_ingest_producer_waits_total"][0].kind == COUNTER
    assert (
        grouped["firebreak_ingest_consumer_waits_total"][0].value
        == summary["consumer_waits"]
    )
    assert (
        grouped["firebreak_ingest_idle_polls_total"][0].value
        == summary["idle_polls"]
    )
    stopped = grouped["firebreak_ingest_stopped_early"][0]
    assert stopped.kind == GAUGE
    assert stopped.value == 0
    assert stopped.labels == (("engine", "cpu-live"),)
    assert (
        grouped["firebreak_ingest_remaining_ring"][0].value
        == summary["remaining_ring"]
    )


def test_ingest_metrics_validation():
    path = LivePath(CpuBatchClassifier(parse_rules_text(RULES)))
    loop = IngestLoop(ListSource(_frames()), path)
    loop.run()
    summary = loop.metrics()

    broken = dict(summary)
    del broken["ring_capacity"]
    with pytest.raises(ValueError, match="missing ingest metrics"):
        ingest_metrics(broken)

    bad = dict(summary)
    bad["ring_capacity"] = "3"
    with pytest.raises(ValueError, match="must be a number"):
        ingest_metrics(bad)

    threaded = dict(summary)
    threaded["threaded"] = True
    with pytest.raises(ValueError, match="missing threaded ingest metrics"):
        ingest_metrics(threaded)

    full = dict(summary)
    full["threaded"] = True
    full.update(
        {
            "producer_waits": 0,
            "consumer_waits": 0,
            "idle_polls": 0,
            "stopped_early": "yes",
            "remaining_ring": 0,
        }
    )
    with pytest.raises(ValueError, match="stopped_early"):
        ingest_metrics(full)
    full["stopped_early"] = True
    stopped = _by_name(ingest_metrics(full))["firebreak_ingest_stopped_early"]
    assert stopped[0].value == 1


def _xdp_summary():
    socket = XdpSocket()
    frames = _frames()
    peer = XdpPeer(socket, frames)
    source = XdpSource(socket, peer)
    sink = XdpVerdictSink(source)
    path = LivePath(CpuBatchClassifier(parse_rules_text(RULES)))
    loop = IngestLoop(source, path, batch_size=2, sink=sink)
    pump_xdp(loop, source)
    return xdp_metrics(socket, peer, source, sink), len(frames)


def _dpdk_summary():
    port = DpdkPort()
    frames = _frames()
    peer = DpdkPeer(port, frames)
    source = DpdkSource(port, peer)
    sink = DpdkVerdictSink(source)
    path = LivePath(CpuBatchClassifier(parse_rules_text(RULES)))
    loop = IngestLoop(source, path, batch_size=2, sink=sink)
    pump_dpdk(loop, source)
    return dpdk_metrics(port, peer, source, sink), len(frames)


def test_xdp_model_metrics_from_summary():
    summary, frame_count = _xdp_summary()
    samples = xdp_model_metrics(summary, engine="gpu-live", version="4.0.0")
    assert render_prometheus(samples)
    grouped = _by_name(samples)
    assert set(grouped) == {
        spec[1] for spec in XDP_METRIC_SPECS
    } | {BUILD_INFO_NAME}

    assert (
        grouped["firebreak_xdp_chunk_size"][0].value
        == summary["xdp_chunk_size"]
    )
    assert grouped["firebreak_xdp_chunk_size"][0].kind == GAUGE
    received = grouped["firebreak_xdp_frames_received_total"][0]
    assert received.value == frame_count
    assert received.kind == COUNTER
    assert received.labels == (("engine", "gpu-live"),)
    for key, name, _kind, _help in XDP_METRIC_SPECS:
        assert grouped[name][0].value == summary[key]
    assert grouped[BUILD_INFO_NAME][0].labels == (("version", "4.0.0"),)
    no_info = _by_name(xdp_model_metrics(summary, include_build_info=False))
    assert BUILD_INFO_NAME not in no_info


def test_dpdk_model_metrics_from_summary():
    summary, frame_count = _dpdk_summary()
    samples = dpdk_model_metrics(summary, engine="gpu-live", version="4.0.1")
    assert render_prometheus(samples)
    grouped = _by_name(samples)
    assert set(grouped) == {
        spec[1] for spec in DPDK_METRIC_SPECS
    } | {BUILD_INFO_NAME}

    assert (
        grouped["firebreak_dpdk_mbuf_size"][0].value
        == summary["dpdk_mbuf_size"]
    )
    assert grouped["firebreak_dpdk_mbuf_size"][0].kind == GAUGE
    received = grouped["firebreak_dpdk_frames_received_total"][0]
    assert received.value == frame_count
    assert received.kind == COUNTER
    assert received.labels == (("engine", "gpu-live"),)
    for key, name, _kind, _help in DPDK_METRIC_SPECS:
        assert grouped[name][0].value == summary[key]
    assert grouped[BUILD_INFO_NAME][0].labels == (("version", "4.0.1"),)
    no_info = _by_name(dpdk_model_metrics(summary, include_build_info=False))
    assert BUILD_INFO_NAME not in no_info


def _dpdk_queue_summary():
    port = DpdkQueuePort(
        mbuf_size=256,
        pool_size=16,
        rx_queues=2,
        tx_queues=2,
        rx_desc_size=4,
        tx_desc_size=4,
    )
    frames = _frames()
    peer = DpdkQueuePeer(port, frames)
    source = DpdkQueueSource(port, peer)
    sink = DpdkQueueVerdictSink(source)
    path = LivePath(CpuBatchClassifier(parse_rules_text(RULES)))
    loop = IngestLoop(source, path, batch_size=2, sink=sink)
    pump_dpdk_queues(loop, source)
    return dpdk_queue_metrics(port, peer, source, sink), len(frames)


def test_dpdk_queue_model_metrics_from_summary():
    summary, frame_count = _dpdk_queue_summary()
    samples = dpdk_queue_model_metrics(
        summary, engine="gpu-live", version="4.0.2"
    )
    assert render_prometheus(samples)
    grouped = _by_name(samples)
    assert set(grouped) == {
        spec[1] for spec in DPDK_QUEUE_METRIC_SPECS
    } | {BUILD_INFO_NAME}

    assert (
        grouped["firebreak_dpdk_mq_mbuf_size"][0].value
        == summary["dpdk_mq_mbuf_size"]
    )
    assert grouped["firebreak_dpdk_mq_mbuf_size"][0].kind == GAUGE
    assert grouped["firebreak_dpdk_mq_peer_pending"][0].kind == GAUGE
    received = grouped["firebreak_dpdk_mq_frames_received_total"][0]
    assert received.value == frame_count
    assert received.kind == COUNTER
    assert received.labels == (("engine", "gpu-live"),)
    steered = grouped["firebreak_dpdk_mq_rss_steered_total"][0]
    assert steered.value == summary["dpdk_mq_rss_steered"]
    assert steered.value == frame_count - 1
    assert (
        grouped["firebreak_dpdk_mq_rss_fallbacks_total"][0].value == 1
    )
    assert (
        grouped["firebreak_dpdk_mq_tx_full_drops_total"][0].value == 0
    )
    for key, name, _kind, _help in DPDK_QUEUE_METRIC_SPECS:
        assert grouped[name][0].value == summary[key]
    assert grouped[BUILD_INFO_NAME][0].labels == (("version", "4.0.2"),)
    no_info = _by_name(
        dpdk_queue_model_metrics(summary, include_build_info=False)
    )
    assert BUILD_INFO_NAME not in no_info
    assert no_info["firebreak_dpdk_mq_reta_size"][0].labels == (
        ("engine", "cpu-live"),
    )


def test_dpdk_queue_metrics_validation():
    summary, _ = _dpdk_queue_summary()
    missing = dict(summary)
    del missing["dpdk_mq_tx_full_drops"]
    with pytest.raises(ValueError, match="missing DPDK multi-queue metrics"):
        dpdk_queue_model_metrics(missing)
    bad = dict(summary)
    bad["dpdk_mq_mbufs_in_use"] = None
    with pytest.raises(ValueError, match="must be a number"):
        dpdk_queue_model_metrics(bad)


def test_xdp_and_dpdk_metrics_validation():
    xdp_summary, _ = _xdp_summary()
    broken = dict(xdp_summary)
    del broken["xdp_peer_offered"]
    with pytest.raises(ValueError, match="missing AF_XDP metrics"):
        xdp_model_metrics(broken)
    bad = dict(xdp_summary)
    bad["xdp_frames_received"] = None
    with pytest.raises(ValueError, match="must be a number"):
        xdp_model_metrics(bad)

    dpdk_summary, _ = _dpdk_summary()
    broken = dict(dpdk_summary)
    del broken["dpdk_mbufs_allocated"]
    with pytest.raises(ValueError, match="missing DPDK metrics"):
        dpdk_model_metrics(broken)
    bad = dict(dpdk_summary)
    bad["dpdk_pool_size"] = "256"
    with pytest.raises(ValueError, match="must be a number"):
        dpdk_model_metrics(bad)


def test_cli_ingest_exports(tmp_path, capsys):
    rules, pcap_path = _cli_fixtures(tmp_path)
    prom = tmp_path / "ingest.prom"
    dashboard = tmp_path / "ingest.html"
    otlp = tmp_path / "ingest.otlp.json"
    rc = main(
        [
            "ingest",
            "--rules",
            str(rules),
            "--pipeline",
            "threaded",
            "--batch-size",
            "2",
            "--ring-capacity",
            "4",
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
    assert document["threaded"] is True
    assert document["frames_submitted"] == 5

    text = prom.read_text(encoding="utf-8")
    assert 'firebreak_live_batches_total{engine="cpu-live"}' in text
    assert (
        'firebreak_ingest_ring_occupancy{engine="cpu-live"} 0' in text
    )
    assert (
        'firebreak_ingest_frames_submitted_total{engine="cpu-live"} 5'
        in text
    )
    assert (
        'firebreak_ingest_stopped_early{engine="cpu-live"} 0' in text
    )
    assert text.count("# HELP firebreak_build_info ") == 1
    page = dashboard.read_text(encoding="utf-8")
    assert "<html" in page
    assert "firebreak_ingest_ring_capacity" in page
    names = _otlp_metric_names(otlp)
    assert "firebreak_ingest_batches_submitted_total" in names
    assert "firebreak_live_batches_total" in names


def test_cli_xdp_replay_exports(tmp_path, capsys):
    rules, pcap_path = _cli_fixtures(tmp_path)
    prom = tmp_path / "xdp.prom"
    otlp = tmp_path / "xdp.otlp.json"
    rc = main(
        [
            "xdp-replay",
            "--rules",
            str(rules),
            "--batch-size",
            "2",
            "--prometheus",
            str(prom),
            "--otlp-file",
            str(otlp),
            str(pcap_path),
        ]
    )
    assert rc == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    assert "XDP:" in captured.out
    text = prom.read_text(encoding="utf-8")
    assert 'firebreak_live_batches_total{engine="cpu-live"}' in text
    assert (
        'firebreak_xdp_frames_received_total{engine="cpu-live"} 5' in text
    )
    assert (
        'firebreak_ingest_source_frames_total{engine="cpu-live"} 5' in text
    )
    assert text.count("# HELP firebreak_build_info ") == 1
    names = _otlp_metric_names(otlp)
    assert "firebreak_xdp_enforced_passed_total" in names
    assert "firebreak_ingest_ring_capacity" in names


def test_cli_dpdk_replay_exports(tmp_path, capsys):
    rules, pcap_path = _cli_fixtures(tmp_path)
    prom = tmp_path / "dpdk.prom"
    dashboard = tmp_path / "dpdk.html"
    rc = main(
        [
            "dpdk-replay",
            "--rules",
            str(rules),
            "--batch-size",
            "2",
            "--prometheus",
            str(prom),
            "--dashboard",
            str(dashboard),
            str(pcap_path),
        ]
    )
    assert rc == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    assert "DPDK:" in captured.out
    text = prom.read_text(encoding="utf-8")
    assert (
        'firebreak_dpdk_frames_received_total{engine="cpu-live"} 5' in text
    )
    assert (
        'firebreak_dpdk_pool_size{engine="cpu-live"} 256' in text
    )
    assert text.count("# HELP firebreak_build_info ") == 1
    page = dashboard.read_text(encoding="utf-8")
    assert "firebreak_dpdk_mbuf_size" in page


def test_cli_dpdk_mq_replay_exports(tmp_path, capsys):
    rules, pcap_path = _cli_fixtures(tmp_path)
    prom = tmp_path / "dpdk-mq.prom"
    dashboard = tmp_path / "dpdk-mq.html"
    otlp = tmp_path / "dpdk-mq.otlp.json"
    rc = main(
        [
            "dpdk-mq-replay",
            "--rules",
            str(rules),
            "--batch-size",
            "2",
            "--pool-size",
            "16",
            "--mbuf-size",
            "256",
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
    assert document["dpdk_mq_frames_received"] == 5
    assert len(document["queues"]["rx"]) == 2
    assert len(document["queues"]["tx"]) == 2

    text = prom.read_text(encoding="utf-8")
    assert 'firebreak_live_batches_total{engine="cpu-live"}' in text
    assert (
        'firebreak_dpdk_mq_frames_received_total{engine="cpu-live"} 5'
        in text
    )
    assert (
        'firebreak_dpdk_mq_pool_size{engine="cpu-live"} 16' in text
    )
    assert (
        'firebreak_dpdk_mq_rss_steered_total{engine="cpu-live"} 4' in text
    )
    assert (
        'firebreak_dpdk_mq_rss_fallbacks_total{engine="cpu-live"} 1' in text
    )
    assert (
        'firebreak_dpdk_mq_enforced_passed_total{engine="cpu-live"} 3'
        in text
    )
    assert text.count("# HELP firebreak_build_info ") == 1
    page = dashboard.read_text(encoding="utf-8")
    assert "<html" in page
    assert "firebreak_dpdk_mq_mbuf_size" in page
    assert "firebreak_dpdk_mq_tx_full_drops_total" in page
    names = _otlp_metric_names(otlp)
    assert "firebreak_dpdk_mq_frames_received_total" in names
    assert "firebreak_dpdk_mq_rss_fallbacks_total" in names
    assert "firebreak_ingest_ring_capacity" in names


def test_cli_pipeline_export_errors(tmp_path, capsys):
    rules, pcap_path = _cli_fixtures(tmp_path)
    missing = tmp_path / "missing" / "out.prom"
    base_args = {
        "ingest": ["ingest", "--rules", str(rules)],
        "xdp-replay": ["xdp-replay", "--rules", str(rules)],
        "dpdk-replay": ["dpdk-replay", "--rules", str(rules)],
        "dpdk-mq-replay": ["dpdk-mq-replay", "--rules", str(rules)],
    }
    for command, argv in base_args.items():
        rc = main(argv + ["--prometheus", str(missing), str(pcap_path)])
        assert rc == 1
        captured = capsys.readouterr()
        assert captured.out == ""
        assert "error: cannot write metrics file" in captured.err


def test_cli_ingest_dashboard_and_otlp_errors(tmp_path, capsys):
    rules, pcap_path = _cli_fixtures(tmp_path)
    cases = (
        ("--dashboard", "error: cannot write dashboard file"),
        ("--otlp-file", "error: cannot write OTLP file"),
    )
    for flag, message in cases:
        missing = tmp_path / "missing" / "out"
        rc = main(
            [
                "ingest",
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


def test_xdp_and_dpdk_verdict_shim_metrics_exported():
    ruleset = parse_rules_text(RULES)
    frames = _frames()
    socket = XdpSocket(
        chunk_size=256, chunk_count=8, rx_ring_size=4, tx_ring_size=4
    )
    peer = XdpPeer(socket, frames)
    source = XdpSource(socket, peer)
    sink = XdpVerdictSink(source, verdict_path=VerdictShimPath(slots=16))
    path = LivePath(CpuBatchClassifier(ruleset))
    loop = IngestLoop(source, path, batch_size=2, sink=sink)
    pump_xdp(loop, source)
    grouped = _by_name(
        xdp_model_metrics(
            xdp_metrics(socket, peer, source, sink), engine="cpu-live"
        )
    )
    assert grouped["firebreak_xdp_verdict_map_slots"][0].value == 16
    assert grouped["firebreak_xdp_verdict_published_total"][0].value == 5
    assert (
        grouped["firebreak_xdp_verdict_fail_closed_drops_total"][0].value
        == 0
    )

    port = DpdkPort()
    peer = DpdkPeer(port, frames)
    source = DpdkSource(port, peer)
    sink = DpdkVerdictSink(source, verdict_path=VerdictShimPath(slots=16))
    path = LivePath(CpuBatchClassifier(ruleset))
    loop = IngestLoop(source, path, batch_size=2, sink=sink)
    pump_dpdk(loop, source)
    grouped = _by_name(
        dpdk_model_metrics(
            dpdk_metrics(port, peer, source, sink), engine="cpu-live"
        )
    )
    assert grouped["firebreak_dpdk_verdict_map_slots"][0].value == 16
    assert grouped["firebreak_dpdk_verdict_published_total"][0].value == 5
    assert (
        grouped["firebreak_dpdk_verdict_fail_closed_drops_total"][0].value
        == 0
    )


def test_cli_xdp_and_dpdk_replay_export_verdict_shim(tmp_path, capsys):
    rules, pcap_path = _cli_fixtures(tmp_path)
    xdp_prom = tmp_path / "xdp-shim.prom"
    rc = main(
        [
            "xdp-replay",
            "--rules",
            str(rules),
            "--batch-size",
            "2",
            "--verdict-map-slots",
            "4",
            "--prometheus",
            str(xdp_prom),
            str(pcap_path),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    assert "Verdict shim: 4 slots, 5 published" in captured.out
    text = xdp_prom.read_text(encoding="utf-8")
    assert 'firebreak_xdp_verdict_map_slots{engine="cpu-live"} 4' in text
    assert 'firebreak_xdp_verdict_published_total{engine="cpu-live"} 5' in text

    dpdk_prom = tmp_path / "dpdk-shim.prom"
    rc = main(
        [
            "dpdk-replay",
            "--rules",
            str(rules),
            "--batch-size",
            "2",
            "--verdict-map-slots",
            "4",
            "--prometheus",
            str(dpdk_prom),
            str(pcap_path),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    assert "Verdict shim: 4 slots, 5 published" in captured.out
    text = dpdk_prom.read_text(encoding="utf-8")
    assert 'firebreak_dpdk_verdict_map_slots{engine="cpu-live"} 4' in text
    assert 'firebreak_dpdk_verdict_published_total{engine="cpu-live"} 5' in text
