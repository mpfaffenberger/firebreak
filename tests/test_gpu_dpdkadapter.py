"""Real RTX 3090 tests for the multi-queue DPDK pump adapter."""

from __future__ import annotations

import json

import pytest

np = pytest.importorskip("numpy")

from firebreak.cli import main  # noqa: E402
from firebreak.dpdkadapter import DpdkPumpAdapter  # noqa: E402
from firebreak.dpdkqueue import (  # noqa: E402
    DpdkQueuePeer,
    DpdkQueuePort,
    DpdkQueueSource,
    DpdkQueueVerdictSink,
)
from firebreak.gpu import gpu_available, gpu_device_name  # noqa: E402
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

RELOAD_RULES = """
version: 1
default_action: accept
rules:
  - name: block-telnet
    action: drop
    protocol: tcp
    dst_port: 23
  - name: allow-icmp
    action: accept
    protocol: icmp
"""


def _payloads() -> list[bytes]:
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


def _frames() -> list[RawFrame]:
    return [
        RawFrame(
            index=index,
            ts_sec=1700000000,
            ts_frac=index + 1,
            ts_resolution=1_000_000,
            orig_len=len(payload),
            data=payload,
        )
        for index, payload in enumerate(_payloads())
    ]


def _run_adapter(classifier, first_rules, reload_rules):
    port = DpdkQueuePort(
        mbuf_size=256,
        pool_size=8,
        rx_queues=1,
        rx_desc_size=4,
        tx_queues=1,
        tx_desc_size=4,
    )
    peer = DpdkQueuePeer(port, _frames(), capture_tx=True)
    source = DpdkQueueSource(port, peer)
    sink = DpdkQueueVerdictSink(source)
    path = LivePath(classifier, max_inflight_batches=2)
    adapter = DpdkPumpAdapter(
        source,
        sink,
        path,
        batch_size=2,
        reloads=[(2, reload_rules, "reload.yaml")],
    )
    decisions = adapter.run()
    return decisions, sink, peer, path, source, port, adapter


@requires_gpu
def test_gpu_dpdk_adapter_reload_matches_cpu_reference():
    device = gpu_device_name()
    assert device
    assert "RTX 3090" in device
    first_rules = parse_rules_text(RULES)
    reload_rules = parse_rules_text(RELOAD_RULES)
    cpu = _run_adapter(
        CpuBatchClassifier(first_rules), first_rules, reload_rules
    )
    gpu = _run_adapter(
        GpuBatchClassifier(first_rules), first_rules, reload_rules
    )
    cpu_decisions, cpu_sink, cpu_peer, cpu_path, _, cpu_port, cpu_adapter = (
        cpu
    )
    gpu_decisions, gpu_sink, gpu_peer, gpu_path, gpu_source, gpu_port, (
        gpu_adapter
    ) = gpu

    assert [d.to_dict() for d in gpu_decisions] == [
        d.to_dict() for d in cpu_decisions
    ]
    assert [d.generation for d in gpu_decisions] == [1, 1, 2, 2, 2]
    assert [d.action for d in gpu_decisions] == [
        "pass",
        "drop",
        "pass",
        "pass",
        "drop",
    ]
    assert gpu_peer.captured_tx == cpu_peer.captured_tx
    assert gpu_peer.captured_tx == [
        payload
        for payload, decision in zip(_payloads(), cpu_decisions)
        if decision.action == "pass"
    ]
    assert gpu_sink.metrics() == cpu_sink.metrics()
    assert gpu_sink.transmitted == 3
    assert gpu_sink.dropped_freed == 2
    assert gpu_sink.logged == 1
    assert gpu_sink.marked == 0
    assert gpu_source.in_flight == 0
    assert gpu_source.exhausted is True
    assert gpu_adapter.stats() == cpu_adapter.stats()
    assert gpu_adapter.stats()["dpdk_adapter_frames_received"] == 5
    assert gpu_adapter.stats()["dpdk_adapter_batches"] == 3
    assert gpu_adapter.stats()["dpdk_adapter_reloads_applied"] == 1
    assert gpu_adapter.stats()["dpdk_adapter_mbufs_in_use"] == 0
    assert gpu_adapter.to_dict()["dpdk_adapter_applied_reload_indexes"] == [2]
    cpu_metrics = cpu_path.metrics()
    gpu_metrics = gpu_path.metrics()
    assert gpu_metrics["policy_generation"] == 2
    assert cpu_metrics["policy_generation"] == 2
    assert gpu_metrics["policy_reloads"] == 1
    assert cpu_metrics["policy_reloads"] == 1
    assert gpu_metrics["reloads"] == cpu_metrics["reloads"]
    assert gpu_port.pool.in_use == 0
    assert cpu_port.pool.in_use == 0


@requires_gpu
def test_gpu_dpdk_adapter_cli_reload_matches_cpu_reference(tmp_path, capsys):
    device = gpu_device_name()
    assert device
    assert "RTX 3090" in device
    rules_path = tmp_path / "rules.yaml"
    rules_path.write_text(RULES, encoding="utf-8")
    reload_path = tmp_path / "reload.yaml"
    reload_path.write_text(RELOAD_RULES, encoding="utf-8")
    pcap_path = tmp_path / "sample.pcap"
    pcap_path.write_bytes(
        pcapgen.pcap(
            [
                (1700000000, index + 1, payload)
                for index, payload in enumerate(_payloads())
            ]
        )
    )
    common = [
        "--rules",
        str(rules_path),
        "--reload",
        f"2={reload_path}",
        "--batch-size",
        "2",
        "--rx-queues",
        "1",
        "--tx-queues",
        "1",
        "--mbuf-size",
        "256",
        "--pool-size",
        "8",
        "--rx-desc-size",
        "4",
        "--tx-desc-size",
        "4",
        "--verdict-map-slots",
        "8",
        "--json",
        str(pcap_path),
    ]
    rc = main(["dpdk-adapter", "--engine", "cpu", *common])
    cpu_captured = capsys.readouterr()
    assert rc == 0
    assert cpu_captured.err == ""
    cpu_doc = json.loads(cpu_captured.out)
    rc = main(["dpdk-adapter", "--engine", "gpu", *common])
    gpu_captured = capsys.readouterr()
    assert rc == 0
    assert gpu_captured.err == ""
    gpu_doc = json.loads(gpu_captured.out)
    assert gpu_doc["engine"] == "gpu-live"
    assert gpu_doc["gpu"] == device
    assert gpu_doc["decisions"] == cpu_doc["decisions"]
    assert [d["generation"] for d in gpu_doc["decisions"]] == [
        1,
        1,
        2,
        2,
        2,
    ]
    assert gpu_doc["adapter"] == cpu_doc["adapter"]
    assert gpu_doc["adapter"]["dpdk_adapter_reloads_applied"] == 1
    assert gpu_doc["adapter"]["dpdk_adapter_stopped_by"] == "exhausted"
    assert gpu_doc["adapter"]["dpdk_adapter_mbufs_in_use"] == 0
    for key in (
        "packets",
        "passed",
        "dropped",
        "logged",
        "marked",
        "policy_generation",
        "policy_reloads",
        "dpdk_mq_frames_received",
        "dpdk_mq_enforced_passed",
        "dpdk_mq_enforced_dropped",
        "dpdk_mq_mbufs_in_use",
        "dpdk_mq_verdict_published",
        "dpdk_mq_verdict_fail_closed_drops",
    ):
        assert gpu_doc[key] == cpu_doc[key], key
    assert gpu_doc["queues"] == cpu_doc["queues"]
