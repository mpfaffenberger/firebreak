"""Real RTX 3090 tests for the DPDK runtime burst path with GPU."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

np = pytest.importorskip("numpy")

import firebreak.gpu as gpu_module  # noqa: E402
from firebreak.cli import main  # noqa: E402
from firebreak.dpdkburst import (  # noqa: E402
    DpdkBurstSource,
    DpdkBurstVerdictSink,
    dpdk_burst_metrics,
    pump_dpdk_burst,
)
from firebreak.dpdkexec import (  # noqa: E402
    SimulatedDpdkRuntime,
    execute_dpdk_plan,
)
from firebreak.dpdkinit import (  # noqa: E402
    RSS_HASH_NAMES,
    DpdkEalConfig,
    DpdkInitPlan,
    DpdkMempoolConfig,
    DpdkPortConfig,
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


def _base_frames() -> list[bytes]:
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


def _frames(count: int = 1) -> list[RawFrame]:
    return [
        _raw_frame(frame, index)
        for index, frame in enumerate(_base_frames() * count)
    ]


def _plan(*, mbufs: int = 64) -> DpdkInitPlan:
    flags = RSS_HASH_NAMES["tcp-ipv4"] | RSS_HASH_NAMES["udp-ipv4"]
    return DpdkInitPlan(
        eal=DpdkEalConfig(),
        mempools=[
            DpdkMempoolConfig(
                name="fb",
                num_mbufs=mbufs,
                cache_size=0,
                data_room_size=2304,
            )
        ],
        ports=[
            DpdkPortConfig(
                mempool="fb",
                rx_queues=2,
                tx_queues=2,
                rx_desc=64,
                tx_desc=64,
                rss=True,
                rss_hash_flags=flags,
            )
        ],
    )


def _decisions_without_generation(decisions):
    return [
        {k: v for k, v in decision.to_dict().items() if k != "generation"}
        for decision in decisions
    ]


def _run_burst(classifier, frames, *, max_segments: int = 1):
    runtime = SimulatedDpdkRuntime(nb_ports=2, max_segments=max_segments)
    session = execute_dpdk_plan(_plan(), runtime=runtime)
    try:
        for frame in frames:
            runtime.offer_rx_frame(0, frame)
        source = DpdkBurstSource(runtime, 0, rx_queues=2)
        sink = DpdkBurstVerdictSink(source, tx_queues=2)
        path = LivePath(classifier, max_inflight_batches=2)
        loop = IngestLoop(
            source, path, ring_capacity=8, batch_size=3, sink=sink
        )
        decisions = pump_dpdk_burst(loop, source)
        metrics = dpdk_burst_metrics(runtime, source, sink)
        peer = runtime.burst_ports[0].peer
        return decisions, path, sink, metrics, peer
    finally:
        session.close()


@requires_gpu
def test_gpu_dpdk_burst_pipeline_matches_cpu_reference():
    ruleset = parse_rules_text(RULES)
    frames = _frames(count=2)
    cpu = _run_burst(CpuBatchClassifier(ruleset), frames)
    gpu = _run_burst(GpuBatchClassifier(ruleset), frames)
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
        "dpdk_burst_port_id",
        "dpdk_burst_mbuf_size",
        "dpdk_burst_pool_size",
        "dpdk_burst_rx_queues",
        "dpdk_burst_tx_queues",
        "dpdk_burst_rx_desc_size",
        "dpdk_burst_tx_desc_size",
        "dpdk_burst_rss_steered",
        "dpdk_burst_rss_fallbacks",
        "dpdk_burst_peer_offered",
        "dpdk_burst_peer_delivered",
        "dpdk_burst_peer_tx_consumed",
        "dpdk_burst_peer_tx_bytes",
        "dpdk_burst_rx_burst_packets",
        "dpdk_burst_tx_burst_accepted",
        "dpdk_burst_enforced_passed",
        "dpdk_burst_enforced_dropped",
        "dpdk_burst_tx_full_drops",
        "dpdk_burst_unmatched_decisions",
        "dpdk_burst_frames_in_flight",
        "dpdk_burst_handles_in_flight",
        "dpdk_burst_pool_in_use",
        "dpdk_burst_stale_handles",
    ):
        assert gpu[3][key] == cpu[3][key], key
    assert gpu[3]["dpdk_burst_frames_in_flight"] == 0
    assert gpu[3]["dpdk_burst_handles_in_flight"] == 0
    assert gpu[3]["dpdk_burst_tx_full_drops"] == 0
    assert gpu[3]["dpdk_burst_enforced_passed"] == 6
    assert gpu[3]["dpdk_burst_enforced_dropped"] == 4
    assert gpu[3]["dpdk_burst_pool_in_use"] == 0
    assert len(gpu[4].captured_tx) == 6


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


@requires_gpu
def test_gpu_dpdk_burst_cli_matches_cpu(tmp_path, capsys):
    rules_path, pcap_path = _write_fixtures(tmp_path)
    common = [
        "--rules",
        str(rules_path),
        "--rx-queues",
        "2",
        "--tx-queues",
        "2",
        "--rx-desc",
        "64",
        "--tx-desc",
        "64",
        "--mbufs",
        "32",
        "--mbuf-cache",
        "0",
        "--rss",
        "--rss-hash",
        "tcp-ipv4,udp-ipv4",
        "--batch-size",
        "2",
        "--ring-capacity",
        "3",
        "--json",
        str(pcap_path),
    ]
    rc = main(["dpdk-burst", *common])
    cpu_doc = json.loads(capsys.readouterr().out)
    assert rc == 0

    rc = main(["dpdk-burst", "--engine", "gpu", *common])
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
        "dpdk_burst_port_id",
        "dpdk_burst_mbuf_size",
        "dpdk_burst_pool_size",
        "dpdk_burst_rx_queues",
        "dpdk_burst_tx_queues",
        "dpdk_burst_rx_desc_size",
        "dpdk_burst_tx_desc_size",
        "dpdk_burst_reta_size",
        "dpdk_burst_rss_steered",
        "dpdk_burst_rss_fallbacks",
        "dpdk_burst_peer_offered",
        "dpdk_burst_peer_delivered",
        "dpdk_burst_peer_tx_consumed",
        "dpdk_burst_peer_tx_bytes",
        "dpdk_burst_rx_burst_packets",
        "dpdk_burst_tx_burst_accepted",
        "dpdk_burst_enforced_passed",
        "dpdk_burst_enforced_dropped",
        "dpdk_burst_tx_full_drops",
        "dpdk_burst_unmatched_decisions",
        "dpdk_burst_frames_in_flight",
        "dpdk_burst_handles_in_flight",
        "dpdk_burst_pool_in_use",
        "dpdk_burst_pool_allocated",
        "dpdk_burst_pool_freed",
    ):
        assert gpu_doc[key] == cpu_doc[key], key


@requires_gpu
def test_gpu_dpdk_burst_cli_text_and_segments(tmp_path, capsys):
    rules_path, pcap_path = _write_fixtures(tmp_path)
    rc = main(
        [
            "dpdk-burst",
            "--engine",
            "gpu",
            "--rules",
            str(rules_path),
            "--ring-capacity",
            "4",
            "--mbufs",
            "32",
            "--mbuf-cache",
            "0",
            "--rx-desc",
            "64",
            "--tx-desc",
            "64",
            "--rss",
            "--rss-hash",
            "tcp-ipv4,udp-ipv4",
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
        line.startswith("DPDK-BURST: port 0: 5 received, 3 transmitted")
        for line in lines
    )
    assert "RTX 3090" in captured.out
    jumbo = _raw_frame(b"j" * 3000, 0)
    jumbo_pcap = tmp_path / "jumbo.pcap"
    jumbo_pcap.write_bytes(
        pcapgen.pcap([(jumbo.ts_sec, jumbo.ts_frac, jumbo.data)])
    )
    rc = main(
        [
            "dpdk-burst",
            "--engine",
            "gpu",
            "--rules",
            str(rules_path),
            "--mbufs",
            "32",
            "--mbuf-cache",
            "0",
            "--rx-desc",
            "64",
            "--tx-desc",
            "64",
            "--mbuf-segments",
            "2",
            "--json",
            str(jumbo_pcap),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    doc = json.loads(captured.out)
    assert doc["dpdk_burst_segmented_frames"] == 1
    assert doc["dpdk_burst_mbuf_segments"] == 2
    assert doc["dpdk_burst_frames_received"] == 1
    assert doc["dpdk_burst_pool_in_use"] == 0
    assert doc["dpdk_burst_enforced_passed"] == 0
    assert doc["dpdk_burst_enforced_dropped"] == 1


def test_dpdk_burst_cli_gpu_unavailable(tmp_path, capsys, monkeypatch):
    rules_path, pcap_path = _write_fixtures(tmp_path)
    monkeypatch.setattr(gpu_module, "gpu_available", lambda: False)
    rc = main(
        [
            "dpdk-burst",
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


@requires_gpu
def test_gpu_dpdk_burst_multi_segment_pipeline_matches_cpu():
    ruleset = parse_rules_text(RULES)
    frames = [
        _raw_frame(
            pcapgen.ethernet(
                pcapgen.ipv4(
                    "10.0.0.1",
                    "10.0.0.2",
                    6,
                    pcapgen.tcp(40000, 80, payload=b"P" * 3000),
                )
            ),
            0,
        ),
        _raw_frame(
            pcapgen.ethernet(
                pcapgen.ipv4(
                    "10.0.0.1",
                    "10.0.0.2",
                    17,
                    pcapgen.udp(5353, 53, payload=b"M" * 2800),
                )
            ),
            1,
        ),
        _frames(1)[2],
    ]
    cpu = _run_burst(CpuBatchClassifier(ruleset), frames, max_segments=2)
    gpu = _run_burst(GpuBatchClassifier(ruleset), frames, max_segments=2)
    assert _decisions_without_generation(
        gpu[0]
    ) == _decisions_without_generation(cpu[0])
    assert gpu[4].captured_tx == cpu[4].captured_tx
    for key in (
        "dpdk_burst_segmented_frames",
        "dpdk_burst_mbuf_segments",
        "dpdk_burst_peer_tx_bytes",
        "dpdk_burst_enforced_passed",
        "dpdk_burst_enforced_dropped",
        "dpdk_burst_pool_in_use",
        "dpdk_burst_handles_in_flight",
    ):
        assert gpu[3][key] == cpu[3][key], key
    assert gpu[3]["dpdk_burst_segmented_frames"] == 2
    assert gpu[3]["dpdk_burst_pool_in_use"] == 0
