"""Tests for TX free-threshold headroom draining in the DPDK sinks."""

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
)
from firebreak.dpdkqueue import (
    DpdkQueuePeer,
    DpdkQueuePort,
    DpdkQueueSource,
    DpdkQueueVerdictSink,
    dpdk_queue_metrics,
)
from firebreak.livepath import LiveDecision
from firebreak.pcap import RawFrame
from firebreak.xdpaction import ShardedActionShim, ShardedVerdictMap
from tests import pcapgen

RULES = """
version: 1
default_action: drop
rules:
  - name: allow-web
    action: accept
    protocol: tcp
    dst_port: 80
"""


def _tcp_frame(index: int, dst_port: int = 80) -> RawFrame:
    data = pcapgen.ethernet(
        pcapgen.ipv4(
            "10.0.0.1", "10.0.0.2", 6, pcapgen.tcp(40000, dst_port)
        )
    )
    return RawFrame(
        index=index,
        ts_sec=1700000000,
        ts_frac=index + 1,
        ts_resolution=1_000_000,
        orig_len=len(data),
        data=data,
    )


def _decision(index: int, action: str) -> LiveDecision:
    return LiveDecision(index=index, action=action, reason="rule")


def _single_model(
    count: int = 4, tx_desc_size: int = 2, pool_size: int = 8
):
    frames = [_tcp_frame(index) for index in range(count)]
    port = DpdkPort(
        mbuf_size=256,
        pool_size=pool_size,
        rx_desc_size=4,
        tx_desc_size=tx_desc_size,
    )
    peer = DpdkPeer(port, frames, capture_tx=True)
    return port, peer, DpdkSource(port, peer), frames


def _queue_model(
    count: int = 8,
    tx_desc_size: int = 2,
    pool_size: int = 24,
    rx_queues: int = 2,
    tx_queues: int = 2,
):
    frames = [_tcp_frame(index) for index in range(count)]
    port = DpdkQueuePort(
        mbuf_size=256,
        pool_size=pool_size,
        rx_queues=rx_queues,
        rx_desc_size=8,
        tx_queues=tx_queues,
        tx_desc_size=tx_desc_size,
    )
    peer = DpdkQueuePeer(port, frames, capture_tx=True)
    return port, peer, DpdkQueueSource(port, peer), frames


def test_single_sink_tx_free_thresh_drains_headroom():
    port, peer, source, frames = _single_model()
    sink = DpdkVerdictSink(source, tx_free_thresh=1)
    assert len(source.receive(8)) == 4
    for index in range(4):
        sink.emit(_decision(index, "pass"))
    assert sink.transmitted == 4
    assert sink.tx_headroom_drains == 3
    assert sink.tx_full_drops == 0
    assert port.tx.full_events == 0
    assert port.tx.short_bursts == 0
    assert peer.tx_consumed == 3
    assert dpdk_metrics(port, peer, source, sink)[
        "dpdk_tx_headroom_drains"
    ] == 3
    peer.poll_tx()
    assert peer.captured_tx == [frame.data for frame in frames]
    assert port.pool.in_use == 0


def test_single_sink_without_thresh_hits_full_ring():
    port, peer, source, _ = _single_model()
    sink = DpdkVerdictSink(source)
    assert len(source.receive(8)) == 4
    for index in range(4):
        sink.emit(_decision(index, "pass"))
    assert sink.transmitted == 4
    assert sink.tx_headroom_drains == 0
    assert sink.tx_full_drops == 0
    assert port.tx.full_events >= 1
    assert dpdk_metrics(port, peer, source, sink)[
        "dpdk_tx_headroom_drains"
    ] == 0
    peer.poll_tx()
    assert port.pool.in_use == 0


@pytest.mark.parametrize("value", [-1, True, 2, 5])
def test_single_sink_tx_free_thresh_validation(value):
    _, _, source, _ = _single_model()
    with pytest.raises(ValueError, match="tx_free_thresh"):
        DpdkVerdictSink(source, tx_free_thresh=value)


def test_single_sink_tx_free_thresh_zero_is_disabled():
    _, _, source, _ = _single_model()
    assert DpdkVerdictSink(source, tx_free_thresh=0).tx_free_thresh == 0
    assert DpdkVerdictSink(source, tx_free_thresh=1).tx_free_thresh == 1


def test_queue_sink_tx_free_thresh_drains_headroom():
    port, peer, source, frames = _queue_model()
    sharded_map = ShardedVerdictMap(port.rx_queues, 16)
    sink = DpdkQueueVerdictSink(
        source,
        verdict_map=sharded_map,
        shim=ShardedActionShim(sharded_map),
        tx_free_thresh=1,
    )
    received = source.receive(16)
    assert len(received) == 8
    for index in range(8):
        sink.emit(_decision(index, "pass"))
    assert sink.transmitted == 8
    assert sink.tx_full_drops == 0
    active_queues = sum(
        1 for count in sink.transmitted_by_queue if count
    )
    assert sink.tx_headroom_drains == 8 - active_queues
    assert sink.tx_headroom_drains >= 6
    for ring in port.tx_rings:
        assert ring.full_events == 0
        assert ring.short_bursts == 0
    metrics = dpdk_queue_metrics(port, peer, source, sink)
    assert metrics["dpdk_mq_tx_headroom_drains"] == (
        sink.tx_headroom_drains
    )
    peer.poll_tx()
    assert sorted(peer.captured_tx) == sorted(
        frame.data for frame in frames
    )
    assert port.pool.in_use == 0


def test_queue_sink_without_thresh_hits_full_ring():
    port, peer, source, _ = _queue_model()
    sink = DpdkQueueVerdictSink(source)
    assert len(source.receive(16)) == 8
    for index in range(8):
        sink.emit(_decision(index, "pass"))
    assert sink.transmitted == 8
    assert sink.tx_headroom_drains == 0
    assert sum(ring.full_events for ring in port.tx_rings) >= 1
    assert dpdk_queue_metrics(port, peer, source, sink)[
        "dpdk_mq_tx_headroom_drains"
    ] == 0
    peer.poll_tx()
    assert port.pool.in_use == 0


@pytest.mark.parametrize("value", [-1, True, 2, 5])
def test_queue_sink_tx_free_thresh_validation(value):
    _, _, source, _ = _queue_model()
    with pytest.raises(ValueError, match="tx_free_thresh"):
        DpdkQueueVerdictSink(source, tx_free_thresh=value)


def _write_fixtures(tmp_path: Path):
    rules_path = tmp_path / "rules.yaml"
    rules_path.write_text(RULES, encoding="utf-8")
    pcap_path = tmp_path / "sample.pcap"
    frames = [_tcp_frame(index) for index in range(4)]
    pcap_path.write_bytes(
        pcapgen.pcap(
            [(frame.ts_sec, frame.ts_frac, frame.data) for frame in frames]
        )
    )
    return rules_path, pcap_path, frames


def test_dpdk_cli_tx_free_thresh(tmp_path, capsys):
    rules_path, pcap_path, frames = _write_fixtures(tmp_path)
    prom_path = tmp_path / "dpdk.prom"
    common = [
        "--rules",
        str(rules_path),
        "--tx-desc-size",
        "2",
        "--tx-free-thresh",
        "1",
    ]
    rc = main(
        [
            "dpdk-replay",
            *common,
            "--prometheus",
            str(prom_path),
            "--json",
            str(pcap_path),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    document = json.loads(captured.out)
    assert document["dpdk_enforced_passed"] == 4
    assert document["dpdk_tx_full_drops"] == 0
    assert document["dpdk_tx_headroom_drains"] == 3
    assert "firebreak_dpdk_tx_headroom_drains_total" in prom_path.read_text(
        encoding="utf-8"
    )

    rc = main(["dpdk-replay", *common, str(pcap_path)])
    captured = capsys.readouterr()
    assert rc == 0
    assert any(
        "3 tx headroom drains" in line
        for line in captured.out.splitlines()
    )

    rc = main(
        [
            "dpdk-replay",
            "--rules",
            str(rules_path),
            "--tx-desc-size",
            "2",
            "--tx-free-thresh",
            "2",
            str(pcap_path),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 2
    assert "tx_free_thresh" in captured.err

    with pytest.raises(SystemExit):
        main(
            [
                "dpdk-replay",
                "--rules",
                str(rules_path),
                "--tx-free-thresh",
                "-1",
                str(pcap_path),
            ]
        )


def test_dpdk_mq_cli_tx_free_thresh(tmp_path, capsys):
    rules_path, pcap_path, _ = _write_fixtures(tmp_path)
    prom_path = tmp_path / "dpdk_mq.prom"
    common = [
        "--rules",
        str(rules_path),
        "--tx-desc-size",
        "2",
        "--tx-free-thresh",
        "1",
    ]
    rc = main(
        [
            "dpdk-mq-replay",
            *common,
            "--prometheus",
            str(prom_path),
            "--json",
            str(pcap_path),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    document = json.loads(captured.out)
    assert document["dpdk_mq_enforced_passed"] == 4
    assert document["dpdk_mq_tx_full_drops"] == 0
    assert document["dpdk_mq_tx_headroom_drains"] >= 2
    assert "firebreak_dpdk_mq_tx_headroom_drains_total" in (
        prom_path.read_text(encoding="utf-8")
    )

    rc = main(["dpdk-mq-replay", *common, str(pcap_path)])
    captured = capsys.readouterr()
    assert rc == 0
    assert any(
        "tx headroom drains" in line
        for line in captured.out.splitlines()
    )

    rc = main(
        [
            "dpdk-mq-replay",
            "--rules",
            str(rules_path),
            "--tx-desc-size",
            "2",
            "--tx-free-thresh",
            "2",
            str(pcap_path),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 2
    assert "tx_free_thresh" in captured.err
