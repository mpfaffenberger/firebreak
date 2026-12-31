"""Real RTX 3090 tests for the multi-queue DPDK RSS model with GPU."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

np = pytest.importorskip("numpy")

import firebreak.gpu as gpu_module  # noqa: E402
from firebreak.cli import main  # noqa: E402
from firebreak.dpdk import pump_dpdk  # noqa: E402
from firebreak.dpdkqueue import (  # noqa: E402
    DpdkQueuePeer,
    DpdkQueuePort,
    DpdkQueueSource,
    DpdkQueueVerdictSink,
    dpdk_mq_metrics,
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


def _run_mq(classifier, frames):
    port = DpdkQueuePort(
        num_queues=2,
        mbuf_size=256,
        pool_size=16,
        rx_desc_size=4,
        tx_desc_size=4,
        reta_size=4,
        reta=[0, 1, 0, 1],
    )
    peer = DpdkQueuePeer(port, frames, capture_tx=True)
    source = DpdkQueueSource(port, peer)
    sink = DpdkQueueVerdictSink(source)
    path = LivePath(classifier, max_inflight_batches=2)
    loop = IngestLoop(
        source, path, ring_capacity=8, batch_size=3, sink=sink
    )
    decisions = pump_dpdk(loop, source)
    return (
        decisions,
        path,
        sink,
        dpdk_mq_metrics(port, peer, source, sink),
        peer,
        port,
    )


@requires_gpu
def test_gpu_dpdk_mq_pipeline_matches_cpu_reference():
    ruleset = parse_rules_text(RULES)
    frames = _frames(count=2)
    cpu = _run_mq(CpuBatchClassifier(ruleset), frames)
    gpu = _run_mq(GpuBatchClassifier(ruleset), frames)
    gpu_decisions = {d.index: d for d in gpu[0]}
    cpu_decisions = {d.index: d for d in cpu[0]}
    assert set(gpu_decisions) == set(cpu_decisions) == set(range(len(frames)))
    assert _decisions_without_generation(
        [gpu_decisions[i] for i in sorted(gpu_decisions)]
    ) == _decisions_without_generation(
        [cpu_decisions[i] for i in sorted(cpu_decisions)]
    )
    assert all(decision.generation == 1 for decision in gpu[0])
    assert gpu[4].captured_tx_by_queue == cpu[4].captured_tx_by_queue
    assert sorted(gpu[4].captured_tx) == sorted(cpu[4].captured_tx)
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
        "dpdk_mq_mbufs_in_use",
        "dpdk_mq_mbufs_allocated",
        "dpdk_mq_mbufs_freed",
        "dpdk_mq_rss_fallbacks",
        "dpdk_mq_per_queue",
    ):
        assert gpu[3][key] == cpu[3][key], key
    assert gpu[3]["dpdk_mq_frames_in_flight"] == 0
    assert gpu[3]["dpdk_mq_tx_full_drops"] == 0
    assert gpu[3]["dpdk_mq_enforced_passed"] == gpu[1].metrics()["passed"]
    assert gpu[3]["dpdk_mq_rss_fallbacks"] == 2
    assert gpu[5].pool.in_use == 0
    assert gpu[5].pool.allocated == gpu[5].pool.freed
    per_queue = gpu[3]["dpdk_mq_per_queue"]
    assert [entry["queue"] for entry in per_queue] == [0, 1]
    assert sum(entry["received"] for entry in per_queue) == len(frames)
    assert sum(entry["transmitted"] for entry in per_queue) == gpu[1].metrics()[
        "passed"
    ]


@requires_gpu
def test_gpu_dpdk_mq_cli_matches_cpu(tmp_path, capsys):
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
        "16",
        "--num-queues",
        "2",
        "--reta-size",
        "4",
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
    assert sorted(
        gpu_doc["decisions"], key=lambda d: d["index"]
    ) == sorted(cpu_doc["decisions"], key=lambda d: d["index"])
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
        "dpdk_mq_num_queues",
        "dpdk_mq_mbuf_size",
        "dpdk_mq_pool_size",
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
        "dpdk_mq_mbufs_in_use",
        "dpdk_mq_mbufs_allocated",
        "dpdk_mq_mbufs_freed",
        "dpdk_mq_rss_fallbacks",
        "dpdk_mq_per_queue",
    ):
        assert gpu_doc[key] == cpu_doc[key], key


@requires_gpu
def test_gpu_dpdk_mq_cli_text(tmp_path, capsys):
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
            "--num-queues",
            "2",
            "--reta-size",
            "4",
            str(pcap_path),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    lines = captured.out.splitlines()
    assert "0 pass accept allow-web" in lines
    assert sum(1 for line in lines if line[:1].isdigit()) == 5
    assert any(line.startswith("GPU: ") for line in lines)
    assert any(line.startswith("Ring: capacity 4, 5 enqueued") for line in lines)
    assert any(
        line.startswith("DPDK-MQ: 5 received, 3 transmitted")
        for line in lines
    )
    assert any(line.startswith("DPDK-MQ queue 0 -> tx 0:") for line in lines)
    assert any(line.startswith("DPDK-MQ queue 1 -> tx 1:") for line in lines)
    assert "RTX 3090" in captured.out


def test_dpdk_mq_cli_gpu_unavailable(tmp_path, capsys, monkeypatch):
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
