"""Real RTX 3090 tests for the multi-queue DPDK model with GPU."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

np = pytest.importorskip("numpy")

import firebreak.gpu as gpu_module  # noqa: E402
from firebreak.cli import main  # noqa: E402
from firebreak.dpdkqueue import (  # noqa: E402
    DpdkQueuePeer,
    DpdkQueuePort,
    DpdkQueueSource,
    DpdkQueueVerdictSink,
    dpdk_queue_metrics,
    pump_dpdk_queues,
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
from firebreak.xdpaction import (  # noqa: E402
    ShardedActionShim,
    ShardedVerdictMap,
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


def _run_dpdkqueue(classifier, frames):
    port = DpdkQueuePort(
        mbuf_size=256,
        pool_size=8,
        rx_queues=2,
        rx_desc_size=4,
        tx_queues=2,
        tx_desc_size=4,
    )
    peer = DpdkQueuePeer(port, frames, capture_tx=True)
    source = DpdkQueueSource(port, peer)
    sink = DpdkQueueVerdictSink(source)
    path = LivePath(classifier, max_inflight_batches=2)
    loop = IngestLoop(
        source, path, ring_capacity=8, batch_size=3, sink=sink
    )
    decisions = pump_dpdk_queues(loop, source)
    return (
        decisions,
        path,
        sink,
        dpdk_queue_metrics(port, peer, source, sink),
        peer,
        port,
    )


@requires_gpu
def test_gpu_dpdk_queue_pipeline_matches_cpu_reference():
    ruleset = parse_rules_text(RULES)
    frames = _frames(count=2)
    cpu = _run_dpdkqueue(CpuBatchClassifier(ruleset), frames)
    gpu = _run_dpdkqueue(GpuBatchClassifier(ruleset), frames)
    assert _decisions_without_generation(
        gpu[0]
    ) == _decisions_without_generation(cpu[0])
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
        "dpdk_mq_frames_received",
        "dpdk_mq_enforced_passed",
        "dpdk_mq_enforced_dropped",
        "dpdk_mq_tx_full_drops",
        "dpdk_mq_unmatched_decisions",
        "dpdk_mq_frames_in_flight",
        "dpdk_mq_peer_delivered",
        "dpdk_mq_peer_tx_consumed",
        "dpdk_mq_rx_consumed",
        "dpdk_mq_rss_steered",
        "dpdk_mq_rss_fallbacks",
        "dpdk_mq_mbufs_in_use",
        "dpdk_mq_mbufs_allocated",
        "dpdk_mq_mbufs_freed",
    ):
        assert gpu[3][key] == cpu[3][key], key
    assert gpu[3]["dpdk_mq_frames_in_flight"] == 0
    assert gpu[3]["dpdk_mq_tx_full_drops"] == 0
    assert gpu[3]["dpdk_mq_enforced_passed"] == gpu[1].metrics()["passed"]
    assert gpu[5].pool.in_use == 0
    assert gpu[5].pool.allocated == gpu[5].pool.freed


@requires_gpu
def test_gpu_dpdk_queue_cli_matches_cpu(tmp_path, capsys):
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
        "--rx-queues",
        "2",
        "--tx-queues",
        "2",
        "--rx-desc-size",
        "4",
        "--tx-desc-size",
        "4",
        "--json",
        str(pcap_path),
    ]
    rc = main(["dpdk-mq-replay", *common])
    cpu_doc = json.loads(capsys.readouterr().out)
    assert rc == 0

    rc = main(["dpdk-mq-replay", "--engine", "gpu", *common])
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
    assert gpu_doc["queues"] == cpu_doc["queues"]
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
        "dpdk_mq_mbuf_size",
        "dpdk_mq_pool_size",
        "dpdk_mq_rx_queues",
        "dpdk_mq_tx_queues",
        "dpdk_mq_rx_desc_size",
        "dpdk_mq_tx_desc_size",
        "dpdk_mq_reta_size",
        "dpdk_mq_frames_received",
        "dpdk_mq_enforced_passed",
        "dpdk_mq_enforced_dropped",
        "dpdk_mq_tx_full_drops",
        "dpdk_mq_unmatched_decisions",
        "dpdk_mq_frames_in_flight",
        "dpdk_mq_peer_delivered",
        "dpdk_mq_peer_tx_consumed",
        "dpdk_mq_rx_consumed",
        "dpdk_mq_rss_steered",
        "dpdk_mq_rss_fallbacks",
        "dpdk_mq_mbufs_in_use",
        "dpdk_mq_mbufs_allocated",
        "dpdk_mq_mbufs_freed",
    ):
        assert gpu_doc[key] == cpu_doc[key], key


@requires_gpu
def test_gpu_dpdk_queue_cli_text(tmp_path, capsys):
    rules_path, pcap_path = _write_fixtures(tmp_path)
    rc = main(
        [
            "dpdk-mq-replay",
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
    assert "0 pass accept allow-web" in lines
    assert any(line.startswith("GPU: ") for line in lines)
    assert any(
        line.startswith("Ring: capacity 4, 5 enqueued") for line in lines
    )
    assert any(
        line.startswith("DPDK-MQ: 5 received, 3 transmitted") for line in lines
    )
    assert "RTX 3090" in captured.out


def test_dpdk_queue_cli_gpu_unavailable(tmp_path, capsys, monkeypatch):
    rules_path, pcap_path = _write_fixtures(tmp_path)
    monkeypatch.setattr(gpu_module, "gpu_available", lambda: False)
    rc = main(
        [
            "dpdk-mq-replay",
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


def _run_dpdkqueue_segmented(classifier, frames):
    port = DpdkQueuePort(
        mbuf_size=64,
        pool_size=24,
        rx_queues=2,
        rx_desc_size=4,
        tx_queues=2,
        tx_desc_size=4,
        max_segments=3,
    )
    peer = DpdkQueuePeer(port, frames, capture_tx=True)
    source = DpdkQueueSource(port, peer)
    sink = DpdkQueueVerdictSink(source)
    path = LivePath(classifier, max_inflight_batches=2)
    loop = IngestLoop(
        source, path, ring_capacity=8, batch_size=2, sink=sink
    )
    decisions = pump_dpdk_queues(loop, source)
    return (
        decisions,
        path,
        sink,
        dpdk_queue_metrics(port, peer, source, sink),
        peer,
        port,
    )


@requires_gpu
def test_gpu_dpdk_queue_multi_segment_pipeline_matches_cpu():
    ruleset = parse_rules_text(RULES)
    frames = [
        _raw_frame(_jumbo_frame(80, b"P" * 100), 0),
        _raw_frame(_jumbo_frame(53, b"M" * 90, protocol=17), 1),
        _raw_frame(_jumbo_frame(23, b"D" * 100), 2),
        _raw_frame(_frames(1)[0].data, 3),
    ]
    cpu = _run_dpdkqueue_segmented(CpuBatchClassifier(ruleset), frames)
    gpu = _run_dpdkqueue_segmented(GpuBatchClassifier(ruleset), frames)
    assert sorted(
        _decisions_without_generation(gpu[0]), key=lambda d: d["index"]
    ) == sorted(
        _decisions_without_generation(cpu[0]), key=lambda d: d["index"]
    )
    assert sorted(gpu[4].captured_tx) == sorted(cpu[4].captured_tx)
    for key in (
        "dpdk_mq_mbuf_segments",
        "dpdk_mq_segmented_frames",
        "dpdk_mq_peer_delivered",
        "dpdk_mq_peer_tx_consumed",
        "dpdk_mq_frames_received",
        "dpdk_mq_enforced_passed",
        "dpdk_mq_enforced_dropped",
        "dpdk_mq_tx_full_drops",
        "dpdk_mq_unmatched_decisions",
        "dpdk_mq_frames_in_flight",
        "dpdk_mq_rss_steered",
        "dpdk_mq_rss_fallbacks",
        "dpdk_mq_mbufs_in_use",
        "dpdk_mq_mbufs_allocated",
        "dpdk_mq_mbufs_freed",
    ):
        assert gpu[3][key] == cpu[3][key], key
    assert gpu[3]["dpdk_mq_mbuf_segments"] == 3
    assert gpu[3]["dpdk_mq_segmented_frames"] == 3
    assert gpu[3]["dpdk_mq_frames_in_flight"] == 0
    assert gpu[4].segmented_frames == 3
    assert gpu[5].pool.in_use == 0
    assert gpu[5].pool.allocated == gpu[5].pool.freed


@requires_gpu
def test_gpu_dpdk_queue_cli_multi_segment_matches_cpu(tmp_path, capsys):
    rules_path = tmp_path / "rules.yaml"
    rules_path.write_text(RULES, encoding="utf-8")
    frames = [
        _raw_frame(_jumbo_frame(80, b"P" * 100), 0),
        _raw_frame(_jumbo_frame(23, b"D" * 100), 1),
    ]
    pcap_path = tmp_path / "jumbo.pcap"
    pcap_path.write_bytes(
        pcapgen.pcap(
            [(frame.ts_sec, frame.ts_frac, frame.data) for frame in frames]
        )
    )
    common = [
        "--rules",
        str(rules_path),
        "--mbuf-size",
        "64",
        "--mbuf-segments",
        "3",
        "--pool-size",
        "12",
        "--batch-size",
        "2",
        "--json",
        str(pcap_path),
    ]
    rc = main(["dpdk-mq-replay", *common])
    cpu_doc = json.loads(capsys.readouterr().out)
    assert rc == 0
    rc = main(["dpdk-mq-replay", "--engine", "gpu", *common])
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
    assert gpu_doc["queues"] == cpu_doc["queues"]
    for key in (
        "dpdk_mq_mbuf_segments",
        "dpdk_mq_segmented_frames",
        "dpdk_mq_peer_delivered",
        "dpdk_mq_peer_tx_consumed",
        "dpdk_mq_frames_received",
        "dpdk_mq_enforced_passed",
        "dpdk_mq_enforced_dropped",
        "dpdk_mq_tx_full_drops",
        "dpdk_mq_unmatched_decisions",
        "dpdk_mq_frames_in_flight",
        "dpdk_mq_rss_steered",
        "dpdk_mq_rss_fallbacks",
        "dpdk_mq_mbufs_in_use",
        "dpdk_mq_mbufs_allocated",
        "dpdk_mq_mbufs_freed",
    ):
        assert gpu_doc[key] == cpu_doc[key], key
    assert gpu_doc["dpdk_mq_mbuf_segments"] == 3
    assert gpu_doc["dpdk_mq_segmented_frames"] == 2

    text_args = [
        "--engine",
        "gpu",
        "--rules",
        str(rules_path),
        "--mbuf-size",
        "64",
        "--mbuf-segments",
        "3",
        "--pool-size",
        "12",
        "--batch-size",
        "2",
        str(pcap_path),
    ]
    rc = main(["dpdk-mq-replay", *text_args])
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    dpdk_line = next(
        line
        for line in captured.out.splitlines()
        if line.startswith("DPDK-MQ: ")
    )
    assert dpdk_line.endswith(", 2 segmented")


def _run_dpdkqueue_sharded(
    classifier, frames, *, slots, verdict_map=None, shim=None, generation=0
):
    port = DpdkQueuePort(
        mbuf_size=256,
        pool_size=8,
        rx_queues=2,
        rx_desc_size=4,
        tx_queues=2,
        tx_desc_size=4,
    )
    peer = DpdkQueuePeer(port, frames, capture_tx=True)
    source = DpdkQueueSource(port, peer)
    if verdict_map is None and shim is None:
        verdict_map = ShardedVerdictMap(port.rx_queues, slots)
    if verdict_map is not None and shim is None:
        shim = ShardedActionShim(verdict_map)
    sink = DpdkQueueVerdictSink(
        source,
        verdict_map=verdict_map,
        shim=shim,
        generation=generation,
    )
    path = LivePath(classifier, max_inflight_batches=2)
    loop = IngestLoop(
        source, path, ring_capacity=8, batch_size=3, sink=sink
    )
    decisions = pump_dpdk_queues(loop, source)
    return (
        decisions,
        path,
        sink,
        dpdk_queue_metrics(port, peer, source, sink),
        peer,
        port,
    )


@requires_gpu
def test_gpu_dpdk_queue_sharded_verdict_maps_match_cpu():
    ruleset = parse_rules_text(RULES)
    frames = _frames(count=2)
    cpu = _run_dpdkqueue_sharded(
        CpuBatchClassifier(ruleset), frames, slots=16
    )
    gpu = _run_dpdkqueue_sharded(
        GpuBatchClassifier(ruleset), frames, slots=16
    )
    assert sorted(
        _decisions_without_generation(gpu[0]),
        key=lambda entry: entry["index"],
    ) == sorted(
        _decisions_without_generation(cpu[0]),
        key=lambda entry: entry["index"],
    )
    assert sorted(gpu[4].captured_tx) == sorted(cpu[4].captured_tx)
    for key in (
        "dpdk_mq_frames_received",
        "dpdk_mq_enforced_passed",
        "dpdk_mq_enforced_dropped",
        "dpdk_mq_tx_full_drops",
        "dpdk_mq_unmatched_decisions",
        "dpdk_mq_logged",
        "dpdk_mq_marked",
        "dpdk_mq_peer_tx_consumed",
        "dpdk_mq_mbufs_in_use",
        "dpdk_mq_mbufs_allocated",
        "dpdk_mq_mbufs_freed",
        "dpdk_mq_verdict_shards",
        "dpdk_mq_verdict_slots_per_shard",
        "dpdk_mq_verdict_map_slots",
        "dpdk_mq_verdict_published",
        "dpdk_mq_verdict_map_overwrites",
        "dpdk_mq_verdict_invalid_decisions",
        "dpdk_mq_verdict_fail_closed_drops",
        "dpdk_mq_verdict_missing_verdicts",
        "dpdk_mq_verdict_stale_verdicts",
        "dpdk_mq_verdict_mismatched_verdicts",
        "dpdk_mq_verdict_invalid_actions",
        "dpdk_mq_verdict_missing_shards",
    ):
        assert gpu[3][key] == cpu[3][key], key
    assert gpu[3]["dpdk_mq_verdict_published"] == 10
    assert gpu[3]["dpdk_mq_verdict_map_overwrites"] == 0
    assert gpu[3]["dpdk_mq_verdict_fail_closed_drops"] == 0
    assert gpu[3]["dpdk_mq_enforced_passed"] == 6
    assert gpu[3]["dpdk_mq_enforced_dropped"] == 4
    assert gpu[5].pool.in_use == 0

    cpu_missing = _run_dpdkqueue_sharded(
        CpuBatchClassifier(ruleset),
        frames,
        slots=16,
        verdict_map=ShardedVerdictMap(2, slots=16),
        shim=ShardedActionShim(ShardedVerdictMap(2, slots=16)),
    )
    gpu_missing = _run_dpdkqueue_sharded(
        GpuBatchClassifier(ruleset),
        frames,
        slots=16,
        verdict_map=ShardedVerdictMap(2, slots=16),
        shim=ShardedActionShim(ShardedVerdictMap(2, slots=16)),
    )
    for key in (
        "dpdk_mq_enforced_passed",
        "dpdk_mq_enforced_dropped",
        "dpdk_mq_verdict_published",
        "dpdk_mq_verdict_fail_closed_drops",
        "dpdk_mq_verdict_missing_verdicts",
        "dpdk_mq_logged",
        "dpdk_mq_marked",
    ):
        assert gpu_missing[3][key] == cpu_missing[3][key], key
    assert gpu_missing[3]["dpdk_mq_verdict_missing_verdicts"] == 10
    assert gpu_missing[3]["dpdk_mq_verdict_fail_closed_drops"] == 10
    assert gpu_missing[3]["dpdk_mq_enforced_dropped"] == 10
    assert gpu_missing[4].captured_tx == []
    assert gpu_missing[5].pool.in_use == 0


@requires_gpu
def test_gpu_dpdk_queue_cli_sharded_verdict_map(tmp_path, capsys):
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
        "--rx-queues",
        "2",
        "--tx-queues",
        "2",
        "--rx-desc-size",
        "4",
        "--tx-desc-size",
        "4",
        "--verdict-map-slots",
        "4",
        "--json",
        str(pcap_path),
    ]
    rc = main(["dpdk-mq-replay", *common])
    cpu_doc = json.loads(capsys.readouterr().out)
    assert rc == 0
    rc = main(["dpdk-mq-replay", "--engine", "gpu", *common])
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
    assert gpu_doc["queues"] == cpu_doc["queues"]
    for key in (
        "dpdk_mq_enforced_passed",
        "dpdk_mq_enforced_dropped",
        "dpdk_mq_tx_full_drops",
        "dpdk_mq_unmatched_decisions",
        "dpdk_mq_logged",
        "dpdk_mq_marked",
        "dpdk_mq_frames_received",
        "dpdk_mq_verdict_shards",
        "dpdk_mq_verdict_slots_per_shard",
        "dpdk_mq_verdict_map_slots",
        "dpdk_mq_verdict_published",
        "dpdk_mq_verdict_map_overwrites",
        "dpdk_mq_verdict_invalid_decisions",
        "dpdk_mq_verdict_fail_closed_drops",
        "dpdk_mq_verdict_missing_verdicts",
        "dpdk_mq_verdict_stale_verdicts",
        "dpdk_mq_verdict_mismatched_verdicts",
        "dpdk_mq_verdict_invalid_actions",
        "dpdk_mq_verdict_missing_shards",
    ):
        assert gpu_doc[key] == cpu_doc[key], key
    assert gpu_doc["dpdk_mq_verdict_shards"] == 2
    assert gpu_doc["dpdk_mq_verdict_slots_per_shard"] == 4
    assert gpu_doc["dpdk_mq_verdict_map_slots"] == 8
    assert gpu_doc["dpdk_mq_verdict_published"] == 5
    assert gpu_doc["dpdk_mq_verdict_fail_closed_drops"] == 0

    text_args = [arg for arg in common if arg != "--json"]
    rc = main(["dpdk-mq-replay", "--engine", "gpu", *text_args])
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    lines = captured.out.splitlines()
    assert any(
        line.startswith(
            "Sharded verdict map: 2 shards x 4 slots, 5 published, "
        )
        for line in lines
    )
    assert "RTX 3090" in captured.out
