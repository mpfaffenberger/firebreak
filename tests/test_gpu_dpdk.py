"""Real RTX 3090 tests for the DPDK model with GPU classification."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

np = pytest.importorskip("numpy")

import firebreak.gpu as gpu_module  # noqa: E402
from firebreak.cli import main  # noqa: E402
from firebreak.dpdk import (  # noqa: E402
    DpdkPeer,
    DpdkPort,
    DpdkSource,
    DpdkVerdictSink,
    dpdk_metrics,
    pump_dpdk,
)
from firebreak.gpu import gpu_available  # noqa: E402
from firebreak.ingest import IngestLoop  # noqa: E402
from firebreak.livepath import (  # noqa: E402
    CpuBatchClassifier,
    GpuBatchClassifier,
    LivePath,
)
from firebreak.pcap import RawFrame  # noqa: E402
from firebreak.rules import parse_rules_text  # noqa: E402
from firebreak.xdpaction import VerdictShimPath  # noqa: E402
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
    pcap_path = tmp_path / "sample.pcap"
    pcap_path.write_bytes(
        pcapgen.pcap(
            [(frame.ts_sec, frame.ts_frac, frame.data) for frame in _frames()]
        )
    )
    return rules_path, pcap_path


def _run_dpdk(
    classifier,
    frames,
    *,
    verdict_path=None,
    mbuf_size=256,
    pool_size=8,
    rx_desc_size=4,
    tx_desc_size=4,
    max_segments=1,
):
    port = DpdkPort(
        mbuf_size=mbuf_size,
        pool_size=pool_size,
        rx_desc_size=rx_desc_size,
        tx_desc_size=tx_desc_size,
        max_segments=max_segments,
    )
    peer = DpdkPeer(port, frames, capture_tx=True)
    source = DpdkSource(port, peer)
    sink = DpdkVerdictSink(source, verdict_path=verdict_path)
    path = LivePath(classifier, max_inflight_batches=2)
    loop = IngestLoop(
        source, path, ring_capacity=8, batch_size=3, sink=sink
    )
    decisions = pump_dpdk(loop, source)
    return (
        decisions,
        path,
        sink,
        dpdk_metrics(port, peer, source, sink),
        peer,
        port,
    )


@requires_gpu
def test_gpu_dpdk_pipeline_matches_cpu_reference():
    ruleset = parse_rules_text(RULES)
    frames = _frames(count=2)
    cpu = _run_dpdk(CpuBatchClassifier(ruleset), frames)
    gpu = _run_dpdk(GpuBatchClassifier(ruleset), frames)
    assert _decisions_without_generation(gpu[0]) == _decisions_without_generation(
        cpu[0]
    )
    assert all(decision.generation == 1 for decision in gpu[0])
    assert gpu[4].captured_tx == cpu[4].captured_tx
    for key in (
        "packets",
        "passed",
        "dropped",
        "logged",
        "marked",
        "unparsed_frames",
        "fault_batches",
    ):
        assert gpu[1].metrics()[key] == cpu[1].metrics()[key], key
    for key in (
        "dpdk_frames_received",
        "dpdk_enforced_passed",
        "dpdk_enforced_dropped",
        "dpdk_tx_full_drops",
        "dpdk_unmatched_decisions",
        "dpdk_frames_in_flight",
        "dpdk_peer_delivered",
        "dpdk_peer_tx_consumed",
        "dpdk_rx_consumed",
        "dpdk_mbufs_in_use",
        "dpdk_mbufs_allocated",
        "dpdk_mbufs_freed",
    ):
        assert gpu[3][key] == cpu[3][key], key
    assert gpu[3]["dpdk_frames_in_flight"] == 0
    assert gpu[3]["dpdk_tx_full_drops"] == 0
    assert gpu[3]["dpdk_enforced_passed"] == gpu[1].metrics()["passed"]
    assert gpu[5].pool.in_use == 0
    assert gpu[5].pool.allocated == gpu[5].pool.freed


@requires_gpu
def test_gpu_dpdk_cli_matches_cpu(tmp_path, capsys):
    rules_path, pcap_path = _write_fixtures(tmp_path)
    common = [
        "--rules",
        str(rules_path),
        "--batch-size",
        "2",
        "--ring-capacity",
        "3",
        "--mbuf-size",
        "256",
        "--pool-size",
        "8",
        "--rx-desc-size",
        "4",
        "--tx-desc-size",
        "4",
        "--json",
        str(pcap_path),
    ]
    rc = main(["dpdk-replay", *common])
    cpu_doc = json.loads(capsys.readouterr().out)
    assert rc == 0

    rc = main(["dpdk-replay", "--engine", "gpu", *common])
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
        "batch_size",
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
        "dpdk_mbuf_size",
        "dpdk_pool_size",
        "dpdk_rx_desc_size",
        "dpdk_tx_desc_size",
        "dpdk_frames_received",
        "dpdk_enforced_passed",
        "dpdk_enforced_dropped",
        "dpdk_tx_full_drops",
        "dpdk_unmatched_decisions",
        "dpdk_frames_in_flight",
        "dpdk_peer_delivered",
        "dpdk_peer_tx_consumed",
        "dpdk_rx_consumed",
        "dpdk_mbufs_in_use",
        "dpdk_mbufs_allocated",
        "dpdk_mbufs_freed",
    ):
        assert gpu_doc[key] == cpu_doc[key], key


@requires_gpu
def test_gpu_dpdk_cli_text(tmp_path, capsys):
    rules_path, pcap_path = _write_fixtures(tmp_path)
    rc = main(
        [
            "dpdk-replay",
            "--engine",
            "gpu",
            "--rules",
            str(rules_path),
            "--ring-capacity",
            "4",
            "--mbuf-size",
            "256",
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
    assert any(line.startswith("DPDK: 5 received, 3 transmitted") for line in lines)
    assert "RTX 3090" in captured.out


def test_dpdk_cli_gpu_unavailable(tmp_path, capsys, monkeypatch):
    rules_path, pcap_path = _write_fixtures(tmp_path)
    monkeypatch.setattr(gpu_module, "gpu_available", lambda: False)
    rc = main(
        [
            "dpdk-replay",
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


def _jumbo_frame(dport: int, payload: bytes, protocol: int = 6) -> bytes:
    if protocol == 6:
        transport = pcapgen.tcp(40000, dport, payload=payload)
    else:
        transport = pcapgen.udp(5353, dport, payload=payload)
    return pcapgen.ethernet(
        pcapgen.ipv4("10.0.0.1", "10.0.0.2", protocol, transport)
    )


def _multi_segment_frames():
    data = [
        _jumbo_frame(80, b"P" * 600),
        _jumbo_frame(53, b"M" * 300, protocol=17),
        _jumbo_frame(23, b"D" * 600),
        _frames(1)[0].data,
        _frames(1)[4].data,
    ]
    return [_raw_frame(frame, index) for index, frame in enumerate(data)]


@requires_gpu
def test_gpu_dpdk_multi_segment_pipeline_matches_cpu():
    ruleset = parse_rules_text(RULES)
    frames = _multi_segment_frames()
    kwargs = {
        "mbuf_size": 256,
        "pool_size": 16,
        "rx_desc_size": 4,
        "tx_desc_size": 4,
        "max_segments": 3,
    }
    cpu = _run_dpdk(CpuBatchClassifier(ruleset), frames, **kwargs)
    gpu = _run_dpdk(GpuBatchClassifier(ruleset), frames, **kwargs)
    assert _decisions_without_generation(gpu[0]) == _decisions_without_generation(
        cpu[0]
    )
    assert all(decision.generation == 1 for decision in gpu[0])
    assert gpu[4].captured_tx == cpu[4].captured_tx
    expected_tx = [
        frame.data
        for frame, decision in zip(frames, gpu[0])
        if decision.passed
    ]
    assert gpu[4].captured_tx == expected_tx
    assert len(expected_tx) == 3
    for key in (
        "packets",
        "passed",
        "dropped",
        "logged",
        "marked",
        "unparsed_frames",
        "fault_batches",
    ):
        assert gpu[1].metrics()[key] == cpu[1].metrics()[key], key
    for key in (
        "dpdk_frames_received",
        "dpdk_enforced_passed",
        "dpdk_enforced_dropped",
        "dpdk_tx_full_drops",
        "dpdk_unmatched_decisions",
        "dpdk_frames_in_flight",
        "dpdk_peer_delivered",
        "dpdk_peer_tx_consumed",
        "dpdk_rx_consumed",
        "dpdk_mbufs_in_use",
        "dpdk_mbufs_allocated",
        "dpdk_mbufs_freed",
        "dpdk_mbuf_segments",
        "dpdk_segmented_frames",
    ):
        assert gpu[3][key] == cpu[3][key], key
    assert gpu[3]["dpdk_mbuf_segments"] == 3
    assert gpu[3]["dpdk_segmented_frames"] == 3
    assert gpu[3]["dpdk_frames_in_flight"] == 0
    assert gpu[5].pool.in_use == 0
    assert gpu[5].pool.allocated == gpu[5].pool.freed


@requires_gpu
def test_gpu_dpdk_cli_mbuf_segments_matches_cpu(tmp_path, capsys):
    rules_path = tmp_path / "rules.yaml"
    rules_path.write_text(RULES, encoding="utf-8")
    frames = _multi_segment_frames()
    pcap_path = tmp_path / "jumbo.pcap"
    pcap_path.write_bytes(
        pcapgen.pcap(
            [(frame.ts_sec, frame.ts_frac, frame.data) for frame in frames]
        )
    )
    common = [
        "--rules",
        str(rules_path),
        "--batch-size",
        "2",
        "--mbuf-size",
        "256",
        "--mbuf-segments",
        "3",
        "--pool-size",
        "16",
        "--rx-desc-size",
        "4",
        "--tx-desc-size",
        "4",
        "--json",
        str(pcap_path),
    ]
    rc = main(["dpdk-replay", *common])
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    cpu_doc = json.loads(captured.out)

    rc = main(["dpdk-replay", "--engine", "gpu", *common])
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
        "batch_size",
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
        "dpdk_mbuf_size",
        "dpdk_mbuf_segments",
        "dpdk_segmented_frames",
        "dpdk_pool_size",
        "dpdk_rx_desc_size",
        "dpdk_tx_desc_size",
        "dpdk_frames_received",
        "dpdk_enforced_passed",
        "dpdk_enforced_dropped",
        "dpdk_tx_full_drops",
        "dpdk_unmatched_decisions",
        "dpdk_frames_in_flight",
        "dpdk_peer_delivered",
        "dpdk_peer_tx_consumed",
        "dpdk_rx_consumed",
        "dpdk_mbufs_in_use",
        "dpdk_mbufs_allocated",
        "dpdk_mbufs_freed",
    ):
        assert gpu_doc[key] == cpu_doc[key], key
    assert gpu_doc["dpdk_segmented_frames"] == 3


@requires_gpu
def test_gpu_dpdk_verdict_path_matches_cpu():
    ruleset = parse_rules_text(RULES)
    frames = _frames(count=2)
    cpu = _run_dpdk(
        CpuBatchClassifier(ruleset),
        frames,
        verdict_path=VerdictShimPath(slots=8),
    )
    gpu = _run_dpdk(
        GpuBatchClassifier(ruleset),
        frames,
        verdict_path=VerdictShimPath(slots=8),
    )
    assert _decisions_without_generation(gpu[0]) == _decisions_without_generation(
        cpu[0]
    )
    assert gpu[4].captured_tx == cpu[4].captured_tx
    for key in (
        "dpdk_frames_received",
        "dpdk_enforced_passed",
        "dpdk_enforced_dropped",
        "dpdk_tx_full_drops",
        "dpdk_unmatched_decisions",
        "dpdk_frames_in_flight",
        "dpdk_mbufs_in_use",
        "dpdk_logged",
        "dpdk_marked",
        "dpdk_verdict_map_slots",
        "dpdk_verdict_published",
        "dpdk_verdict_map_overwrites",
        "dpdk_verdict_invalid_decisions",
        "dpdk_verdict_fail_closed_drops",
        "dpdk_verdict_missing_verdicts",
        "dpdk_verdict_stale_verdicts",
        "dpdk_verdict_mismatched_verdicts",
        "dpdk_verdict_invalid_actions",
    ):
        assert gpu[3][key] == cpu[3][key], key
    assert gpu[3]["dpdk_verdict_map_slots"] == 8
    assert gpu[3]["dpdk_verdict_published"] == 10
    assert gpu[3]["dpdk_verdict_map_overwrites"] == 2
    assert gpu[3]["dpdk_verdict_fail_closed_drops"] == 0
    assert gpu[3]["dpdk_frames_in_flight"] == 0
    assert gpu[5].pool.in_use == 0
    assert gpu[5].pool.allocated == gpu[5].pool.freed


@requires_gpu
def test_gpu_dpdk_cli_verdict_map_slots_matches_cpu(tmp_path, capsys):
    rules_path, pcap_path = _write_fixtures(tmp_path)
    common = [
        "--rules",
        str(rules_path),
        "--batch-size",
        "2",
        "--ring-capacity",
        "3",
        "--mbuf-size",
        "256",
        "--pool-size",
        "8",
        "--rx-desc-size",
        "4",
        "--tx-desc-size",
        "4",
        "--verdict-map-slots",
        "2",
        "--json",
        str(pcap_path),
    ]
    rc = main(["dpdk-replay", *common])
    cpu_doc = json.loads(capsys.readouterr().out)
    assert rc == 0

    rc = main(["dpdk-replay", "--engine", "gpu", *common])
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
        "dpdk_enforced_passed",
        "dpdk_enforced_dropped",
        "dpdk_tx_full_drops",
        "dpdk_verdict_map_slots",
        "dpdk_verdict_published",
        "dpdk_verdict_map_overwrites",
        "dpdk_verdict_fail_closed_drops",
    ):
        assert gpu_doc[key] == cpu_doc[key], key
    assert gpu_doc["dpdk_verdict_map_slots"] == 2
    assert gpu_doc["dpdk_verdict_published"] == 5
    assert gpu_doc["dpdk_verdict_map_overwrites"] == 3
    assert gpu_doc["dpdk_verdict_fail_closed_drops"] == 0
