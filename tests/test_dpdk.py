"""Tests for the DPDK mempool and RX/TX burst port model (firebreak.dpdk)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from firebreak.cli import main
from firebreak.dpdk import (
    DEFAULT_MAX_SEGMENTS,
    DEFAULT_MBUF_SIZE,
    DEFAULT_POOL_SIZE,
    DEFAULT_RX_DESC_SIZE,
    DEFAULT_TX_DESC_SIZE,
    DpdkDescriptor,
    DpdkPeer,
    DpdkPort,
    DpdkRxRing,
    DpdkSource,
    DpdkTxRing,
    DpdkVerdictSink,
    MbufPool,
    dpdk_metrics,
    pump_dpdk,
)
from firebreak.ingest import IngestLoop
from firebreak.livepath import (
    CpuBatchClassifier,
    LiveDecision,
    LivePath,
    run_live,
)
from firebreak.pcap import RawFrame
from firebreak.rules import parse_rules_text
from firebreak.xdpaction import (
    VerdictShimPath,
    XdpAction,
    XdpActionShim,
    XdpVerdictEntry,
    XdpVerdictMap,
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


def _write_pcap(tmp_path: Path, frames: list[RawFrame]) -> Path:
    pcap_path = tmp_path / "sample.pcap"
    pcap_path.write_bytes(
        pcapgen.pcap([(f.ts_sec, f.ts_frac, f.data) for f in frames])
    )
    return pcap_path


def _write_cli_fixtures(tmp_path: Path):
    rules_path = tmp_path / "rules.yaml"
    rules_path.write_text(RULES, encoding="utf-8")
    pcap_path = _write_pcap(tmp_path, _frames())
    return rules_path, pcap_path


def _decision(index: int, action: str, rule: str | None) -> LiveDecision:
    return LiveDecision(index=index, action=action, rule=rule, reason="rule")


def _alloc_payload(port: DpdkPort, payload: bytes) -> DpdkDescriptor:
    mbuf = port.pool.alloc()
    assert mbuf is not None
    length = port.pool.write(mbuf, payload)
    return DpdkDescriptor(mbuf, length)


def test_defaults():
    assert DEFAULT_MAX_SEGMENTS == 1
    assert DEFAULT_MBUF_SIZE == 2048
    assert DEFAULT_POOL_SIZE == 256
    assert DEFAULT_RX_DESC_SIZE == 64
    assert DEFAULT_TX_DESC_SIZE == 64


def test_mbuf_pool_alloc_free_write_read():
    pool = MbufPool(mbuf_size=8, pool_size=2)
    assert pool.total_bytes == 16
    assert pool.free_mbufs == 2
    assert pool.addr(0) == 0
    assert pool.addr(1) == 8
    assert pool.index_of(8) == 1
    first = pool.alloc()
    second = pool.alloc()
    assert (first, second) == (0, 1)
    assert pool.in_use == 2
    assert pool.free_mbufs == 0
    assert pool.allocated == 2
    assert pool.alloc() is None
    assert pool.alloc_failures == 1
    assert pool.is_allocated(first)
    assert pool.write(first, b"abcdefgh") == 8
    assert pool.read(first, 4) == b"abcd"
    assert pool.read(first, 0) == b""
    pool.free(first)
    assert not pool.is_allocated(first)
    assert pool.freed == 1
    assert pool.in_use == 1
    assert pool.free_mbufs == 1
    assert pool.stats() == {
        "mbuf_size": 8,
        "pool_size": 2,
        "in_use": 1,
        "free_mbufs": 1,
        "allocated": 2,
        "freed": 1,
        "alloc_failures": 1,
    }


def test_mbuf_pool_validation():
    with pytest.raises(ValueError):
        MbufPool(mbuf_size=0, pool_size=1)
    with pytest.raises(ValueError):
        MbufPool(mbuf_size=8, pool_size=0)
    pool = MbufPool(mbuf_size=8, pool_size=2)
    with pytest.raises(IndexError):
        pool.addr(2)
    with pytest.raises(ValueError):
        pool.index_of(3)
    with pytest.raises(ValueError):
        pool.index_of(16)
    with pytest.raises(ValueError):
        pool.free(0)
    with pytest.raises(ValueError):
        pool.write(0, b"x")
    with pytest.raises(ValueError):
        pool.read(0, 0)
    mbuf = pool.alloc()
    with pytest.raises(ValueError):
        pool.write(mbuf, b"123456789")
    with pytest.raises(ValueError):
        pool.read(mbuf, -1)
    with pytest.raises(ValueError):
        pool.read(mbuf, 9)
    pool.free(mbuf)
    with pytest.raises(ValueError):
        pool.free(mbuf)


def test_rx_ring_refill_mark_ready_consume_wraparound():
    ring = DpdkRxRing(4, "rx")
    assert ring.available == 0
    assert ring.free == 4
    assert ring.ready == 0
    assert ring.empty == 0
    assert ring.next_empty_mbuf() is None
    assert ring.mark_ready(10) is None
    assert ring.refill([0, 1, 2]) == 3
    assert ring.available == 3
    assert ring.free == 1
    assert ring.empty == 3
    assert ring.next_empty_mbuf() == 0
    assert ring.mark_ready(10) == 0
    assert ring.mark_ready(20) == 1
    assert ring.ready == 2
    assert ring.empty == 1
    consumed = ring.consume(1)
    assert consumed == [DpdkDescriptor(0, 10)]
    assert ring.ready == 1
    assert ring.available == 2
    assert ring.free == 2
    assert ring.next_empty_mbuf() == 2
    assert ring.mark_ready(30) == 2
    assert ring.refill([3, 4]) == 2
    assert ring.consume(10) == [
        DpdkDescriptor(1, 20),
        DpdkDescriptor(2, 30),
    ]
    assert ring.ready == 0
    assert ring.next_empty_mbuf() == 3
    assert ring.mark_ready(40) == 3
    assert ring.mark_ready(50) == 4
    assert ring.consume(5) == [
        DpdkDescriptor(3, 40),
        DpdkDescriptor(4, 50),
    ]
    for _ in range(10):
        assert ring.refill([5, 6]) == 2
        assert ring.mark_ready(40) == 5
        assert ring.mark_ready(50) == 6
        assert ring.consume(5) == [
            DpdkDescriptor(5, 40),
            DpdkDescriptor(6, 50),
        ]
    assert ring.head == 25
    assert ring.tail == 25
    assert ring.ready == 0
    assert ring.refilled == 25
    assert ring.marked == 25
    assert ring.consumed == 25
    assert ring.stats()["size"] == 4


def test_rx_ring_validation():
    with pytest.raises(ValueError):
        DpdkRxRing(0)
    with pytest.raises(ValueError):
        DpdkRxRing(3)
    ring = DpdkRxRing(2)
    with pytest.raises(ValueError):
        ring.consume(0)
    with pytest.raises(ValueError):
        ring.mark_ready(-1)
    assert ring.refill([0, 1, 2]) == 2
    assert ring.refill([3]) == 0


def test_tx_ring_enqueue_partial_dequeue_wraparound():
    ring = DpdkTxRing(4, "tx")
    assert ring.available == 0
    assert ring.free == 4
    assert ring.enqueue([DpdkDescriptor(0, 1), DpdkDescriptor(1, 2),
                         DpdkDescriptor(2, 3)]) == 3
    assert ring.available == 3
    assert ring.free == 1
    assert ring.short_bursts == 0
    assert ring.full_events == 0
    more = [DpdkDescriptor(10, 11), DpdkDescriptor(12, 13)]
    assert ring.enqueue(more) == 1
    assert ring.short_bursts == 1
    assert ring.full_events == 0
    assert ring.dequeue(2) == [DpdkDescriptor(0, 1), DpdkDescriptor(1, 2)]
    assert ring.dequeue(10) == [DpdkDescriptor(2, 3), DpdkDescriptor(10, 11)]
    assert ring.dequeue(1) == []
    assert ring.enqueue([]) == 0
    wrapped = [DpdkDescriptor(20 + i, 21 + i) for i in range(4)]
    assert ring.enqueue(wrapped) == 4
    assert ring.enqueue([DpdkDescriptor(30, 31)]) == 0
    assert ring.full_events == 1
    assert ring.short_bursts == 2
    assert ring.dequeue(4) == wrapped
    assert ring.enqueue([DpdkDescriptor(30, 31)]) == 1
    assert ring.dequeue(1) == [DpdkDescriptor(30, 31)]
    assert ring.head == 9
    assert ring.tail == 9
    assert ring.enqueued == 9
    assert ring.dequeued == 9
    assert ring.stats() == {
        "name": "tx",
        "size": 4,
        "head": 9,
        "tail": 9,
        "available": 0,
        "free": 4,
        "enqueued": 9,
        "dequeued": 9,
        "short_bursts": 2,
        "full_events": 1,
    }


def test_tx_ring_validation_and_full_event():
    with pytest.raises(ValueError):
        DpdkTxRing(0)
    with pytest.raises(ValueError):
        DpdkTxRing(3)
    ring = DpdkTxRing(2)
    with pytest.raises(ValueError):
        ring.dequeue(0)
    assert ring.enqueue([DpdkDescriptor(0, 1), DpdkDescriptor(1, 2)]) == 2
    assert ring.enqueue([DpdkDescriptor(2, 3)]) == 0
    assert ring.full_events == 1
    assert ring.short_bursts == 1


def test_port_refill_rx_and_bursts():
    port = DpdkPort(
        mbuf_size=16,
        pool_size=2,
        rx_desc_size=2,
        tx_desc_size=2,
    )
    assert port.rings() == (port.rx, port.tx)
    assert port.refill_rx(2) == 2
    assert port.refill_shortfalls == 0
    assert port.rx.available == 2
    assert port.pool.in_use == 2
    assert port.refill_rx(1) == 0
    assert port.refill_shortfalls == 0
    assert port.pool.alloc() is None
    first = port.rx.next_empty_mbuf()
    assert first is not None
    assert port.rx.mark_ready(4) == first
    port.pool.write(first, b"test")
    second = port.rx.next_empty_mbuf()
    assert second is not None
    assert port.rx.mark_ready(4) == second
    port.pool.write(second, b"next")
    consumed = port.rx_burst(1)
    assert consumed == [DpdkDescriptor(first, 4)]
    assert port.refill_rx(1) == 0
    assert port.refill_shortfalls == 1
    assert port.rx_burst_packets == 1
    assert port.rx_burst(10) == [DpdkDescriptor(second, 4)]
    assert port.rx_burst_packets == 2
    port.pool.free(first)
    port.pool.free(second)
    port = DpdkPort(mbuf_size=16, pool_size=2, rx_desc_size=2, tx_desc_size=2)
    descriptor = _alloc_payload(port, b"hello")
    assert port.tx_burst([descriptor]) == 1
    with pytest.raises(IndexError):
        port.tx_burst([DpdkDescriptor(2, 1)])
    with pytest.raises(ValueError):
        port.tx_burst([DpdkDescriptor(descriptor.mbuf, 17)])
    port2 = DpdkPort(mbuf_size=16, pool_size=2, rx_desc_size=2, tx_desc_size=2)
    descriptors = [
        _alloc_payload(port2, b"a"),
        _alloc_payload(port2, b"bb"),
    ]
    assert port2.tx_burst(descriptors) == 2
    assert port2.tx_burst_packets == 2
    with pytest.raises(ValueError):
        DpdkPort(rx_desc_size=3)
    with pytest.raises(ValueError):
        DpdkPort(tx_desc_size=3)


def test_peer_deliver_metadata_and_poll_tx():
    port = DpdkPort(
        mbuf_size=256, pool_size=4, rx_desc_size=2, tx_desc_size=2
    )
    frames = _frames(1)[:2]
    peer = DpdkPeer(port, frames, capture_tx=True)
    assert peer.offered == 2
    assert peer.frames_pending == 2
    assert peer.deliver(1) == 1
    assert peer.delivered == 1
    assert peer.frames_pending == 1
    descriptors = port.rx_burst(1)
    assert len(descriptors) == 1
    first = descriptors[0]
    assert port.pool.read(first.mbuf, first.length) == frames[0].data
    meta = peer.take_rx_metadata(first.mbuf)
    assert meta is frames[0]
    assert peer.take_rx_metadata(first.mbuf) is None
    assert port.tx_burst([first]) == 1
    assert peer.poll_tx() == 1
    assert peer.poll_tx() == 0
    assert peer.captured_tx == [frames[0].data]
    assert peer.tx_consumed == 1
    assert peer.transmitted_bytes == len(frames[0].data)
    assert port.pool.in_use == 0
    assert peer.deliver() == 1
    descriptors = port.rx_burst(2)
    assert len(descriptors) == 1
    second = descriptors[0]
    assert port.pool.read(second.mbuf, second.length) == frames[1].data
    assert peer.take_rx_metadata(second.mbuf) is frames[1]
    port.pool.free(second.mbuf)
    assert port.pool.free_mbufs == 4


def test_peer_offer_rejects_oversized_frame():
    port = DpdkPort(mbuf_size=16, pool_size=1, rx_desc_size=1, tx_desc_size=1)
    peer = DpdkPeer(port)
    with pytest.raises(ValueError):
        peer.offer(_raw_frame(b"x" * 17, 0))
    assert peer.frames_pending == 0


def test_peer_rx_missed_and_rx_nombuf():
    port = DpdkPort(mbuf_size=256, pool_size=2, rx_desc_size=1, tx_desc_size=1)
    frames = _frames(1)[:2]
    peer = DpdkPeer(port, frames)
    assert peer.deliver() == 1
    assert peer.rx_missed == 1
    assert peer.frames_pending == 1
    descriptors = port.rx_burst(1)
    assert len(descriptors) == 1
    port.pool.free(descriptors[0].mbuf)
    assert peer.deliver() == 1
    assert peer.delivered == 2
    descriptors = port.rx_burst(1)
    assert len(descriptors) == 1
    port.pool.free(descriptors[0].mbuf)

    port = DpdkPort(mbuf_size=256, pool_size=1, rx_desc_size=2, tx_desc_size=1)
    peer = DpdkPeer(port, _frames(1)[:2])
    assert peer.deliver() == 1
    assert peer.rx_nombuf == 1
    assert port.refill_shortfalls == 1
    assert peer.frames_pending == 1
    descriptors = port.rx_burst(1)
    assert len(descriptors) == 1
    port.pool.free(descriptors[0].mbuf)
    assert peer.deliver() == 1
    assert peer.delivered == 2
    descriptors = port.rx_burst(1)
    port.pool.free(descriptors[0].mbuf)
    assert port.pool.in_use == 0


def test_source_receive_metadata_synthetic_and_validation():
    port = DpdkPort(
        mbuf_size=256, pool_size=4, rx_desc_size=2, tx_desc_size=2
    )
    frames = _frames(1)[:2]
    peer = DpdkPeer(port, frames)
    source = DpdkSource(port, peer)
    assert not source.exhausted
    received = source.receive(8)
    assert [f.index for f in received] == [0, 1]
    assert [f.data for f in received] == [f.data for f in frames]
    assert [f.ts_sec for f in received] == [f.ts_sec for f in frames]
    assert source.frames_received == 2
    assert source.in_flight == 2
    assert source.exhausted
    entry = source.take_in_flight(0)
    assert entry is not None
    port.pool.free(entry[0])
    entry = source.take_in_flight(1)
    assert entry is not None
    port.pool.free(entry[0])
    assert source.take_in_flight(1) is None
    assert source.receive(1) == []
    with pytest.raises(ValueError):
        source.receive(0)

    port = DpdkPort(
        mbuf_size=256, pool_size=2, rx_desc_size=1, tx_desc_size=1
    )
    assert port.refill_rx(1) == 1
    mbuf = port.rx.next_empty_mbuf()
    assert mbuf is not None
    port.pool.write(mbuf, b"synthetic")
    assert port.rx.mark_ready(len(b"synthetic")) == mbuf
    peer = DpdkPeer(port)
    source = DpdkSource(port, peer)
    received = source.receive(1)
    assert len(received) == 1
    assert received[0].index == 0
    assert received[0].ts_sec == 0
    assert received[0].data == b"synthetic"
    assert source.synthetic_metadata == 1
    entry = source.take_in_flight(0)
    assert entry is not None
    port.pool.free(entry[0])

    frames = _frames(1)[:2]
    duplicate = [
        _raw_frame(frames[0].data, 0),
        _raw_frame(frames[1].data, 0),
    ]
    port = DpdkPort(
        mbuf_size=256, pool_size=4, rx_desc_size=2, tx_desc_size=2
    )
    peer = DpdkPeer(port, duplicate)
    source = DpdkSource(port, peer)
    with pytest.raises(ValueError):
        source.receive(2)


def test_sink_applies_verdicts_and_frees_ownership():
    port = DpdkPort(
        mbuf_size=256, pool_size=4, rx_desc_size=2, tx_desc_size=2
    )
    frames = _frames(1)[:2]
    peer = DpdkPeer(port, frames, capture_tx=True)
    source = DpdkSource(port, peer)
    sink = DpdkVerdictSink(source)
    received = source.receive(2)
    assert len(received) == 2
    sink.emit(_decision(0, "pass", "allow"))
    sink.emit(_decision(1, "drop", None))
    sink.emit(
        LiveDecision(
            index=99,
            action="pass",
            rule="x",
            log=True,
            mark=True,
        )
    )
    assert sink.transmitted == 1
    assert sink.dropped_freed == 1
    assert sink.tx_full_drops == 0
    assert sink.unmatched_decisions == 1
    assert sink.logged == 0
    assert sink.marked == 0
    peer.poll_tx()
    assert peer.captured_tx == [frames[0].data]
    assert port.pool.in_use == 0
    assert port.pool.free_mbufs == 4
    assert sink.metrics()["dpdk_enforced_passed"] == 1


def test_sink_log_mark_counters():
    port = DpdkPort(
        mbuf_size=256, pool_size=2, rx_desc_size=2, tx_desc_size=1
    )
    frames = _frames(1)[:2]
    peer = DpdkPeer(port, frames)
    source = DpdkSource(port, peer)
    sink = DpdkVerdictSink(source)
    received = source.receive(8)
    assert len(received) == 2
    sink.emit(
        LiveDecision(index=0, action="pass", log=True, mark=True)
    )
    sink.emit(_decision(1, "drop", None))
    assert sink.transmitted == 1
    assert sink.logged == 1
    assert sink.marked == 1
    assert sink.unmatched_decisions == 0
    peer.poll_tx()
    assert port.pool.in_use == 0


def test_sink_tx_full_drains_and_retries():
    port = DpdkPort(
        mbuf_size=256, pool_size=2, rx_desc_size=2, tx_desc_size=1
    )
    frames = _frames(1)[:2]
    peer = DpdkPeer(port, frames, capture_tx=True)
    source = DpdkSource(port, peer)
    sink = DpdkVerdictSink(source)
    assert len(source.receive(8)) == 2
    sink.emit(_decision(0, "pass", "allow"))
    sink.emit(_decision(1, "pass", "allow"))
    assert sink.transmitted == 2
    assert sink.tx_full_drops == 0
    assert port.tx.short_bursts >= 1
    assert peer.tx_consumed >= 1
    peer.poll_tx()
    assert peer.captured_tx == [frames[0].data, frames[1].data]
    assert port.pool.in_use == 0


def test_sink_tx_full_fails_closed_and_frees_mbuf(monkeypatch):
    port = DpdkPort(
        mbuf_size=256, pool_size=2, rx_desc_size=2, tx_desc_size=1
    )
    frames = _frames(1)[:2]
    peer = DpdkPeer(port, frames, capture_tx=True)
    source = DpdkSource(port, peer)
    sink = DpdkVerdictSink(source)
    assert len(source.receive(8)) == 2
    sink.emit(_decision(0, "pass", "allow"))
    monkeypatch.setattr(peer, "poll_tx", lambda max_frames=None: 0)
    sink.emit(_decision(1, "pass", "allow"))
    assert sink.transmitted == 1
    assert sink.tx_full_drops == 1
    assert port.pool.in_use == 1
    assert port.tx.available == 1
    assert sink.metrics()["dpdk_tx_full_drops"] == 1


@pytest.mark.parametrize(
    "pool_size,rx_desc_size,tx_desc_size,ring_capacity,batch_size",
    [
        (64, 64, 64, 4, 2),
        (8, 4, 4, 16, 3),
        (4, 4, 4, 4, 2),
        (2, 2, 2, 8, 1),
        (3, 2, 2, 3, 2),
        (2, 4, 2, 2, 4),
    ],
)
def test_dpdk_pipeline_matches_ingest_reference(
    pool_size, rx_desc_size, tx_desc_size, ring_capacity, batch_size
):
    ruleset = parse_rules_text(RULES)
    frames = _frames(count=2)
    ref_path = LivePath(CpuBatchClassifier(ruleset))
    reference = run_live(ref_path, frames, batch_size=batch_size)

    port = DpdkPort(
        mbuf_size=256,
        pool_size=pool_size,
        rx_desc_size=rx_desc_size,
        tx_desc_size=tx_desc_size,
    )
    peer = DpdkPeer(port, frames, capture_tx=True)
    source = DpdkSource(port, peer)
    sink = DpdkVerdictSink(source)
    path = LivePath(CpuBatchClassifier(ruleset))
    loop = IngestLoop(
        source,
        path,
        ring_capacity=ring_capacity,
        batch_size=batch_size,
        sink=sink,
    )
    decisions = pump_dpdk(loop, source)

    assert [d.to_dict() for d in decisions] == [
        d.to_dict() for d in reference
    ]
    assert [d.index for d in decisions] == list(range(len(frames)))
    passed_payloads = [
        frame.data
        for frame, decision in zip(frames, decisions)
        if decision.passed
    ]
    assert peer.captured_tx == passed_payloads

    metrics = dpdk_metrics(port, peer, source, sink)
    assert metrics["dpdk_frames_received"] == len(frames)
    assert metrics["dpdk_frames_in_flight"] == 0
    assert metrics["dpdk_unmatched_decisions"] == 0
    assert metrics["dpdk_tx_full_drops"] == 0
    assert metrics["dpdk_peer_pending"] == 0
    assert metrics["dpdk_peer_delivered"] == len(frames)
    assert metrics["dpdk_enforced_passed"] == path.metrics()["passed"]
    assert metrics["dpdk_enforced_dropped"] == path.metrics()["dropped"]
    assert metrics["dpdk_peer_tx_consumed"] == path.metrics()["passed"]
    assert metrics["dpdk_rx_consumed"] == len(frames)
    assert port.tx.available == 0
    assert port.rx.available == 0
    assert port.rx.ready == 0
    assert port.pool.in_use == 0
    assert port.pool.free_mbufs == pool_size
    assert port.pool.allocated == port.pool.freed
    assert metrics["dpdk_mbuf_size"] == 256
    assert metrics["dpdk_pool_size"] == pool_size
    assert metrics["dpdk_rx_desc_size"] == rx_desc_size
    assert metrics["dpdk_tx_desc_size"] == tx_desc_size


def test_dpdk_pipeline_empty_pcap():
    ruleset = parse_rules_text(RULES)
    port = DpdkPort(
        mbuf_size=256, pool_size=4, rx_desc_size=2, tx_desc_size=2
    )
    peer = DpdkPeer(port, [])
    source = DpdkSource(port, peer)
    sink = DpdkVerdictSink(source)
    path = LivePath(CpuBatchClassifier(ruleset))
    loop = IngestLoop(
        source, path, ring_capacity=4, batch_size=2, sink=sink
    )
    assert source.exhausted
    assert pump_dpdk(loop, source) == []
    metrics = dpdk_metrics(port, peer, source, sink)
    assert metrics["dpdk_frames_received"] == 0
    assert metrics["dpdk_mbufs_in_use"] == 0
    assert path.metrics()["batches"] == 0


def test_dpdk_cli_text(tmp_path, capsys):
    rules_path, pcap_path = _write_cli_fixtures(tmp_path)
    rc = main(
        [
            "dpdk-replay",
            "--rules",
            str(rules_path),
            "--batch-size",
            "2",
            "--ring-capacity",
            "4",
            "--mbuf-size",
            "256",
            "--pool-size",
            "8",
            "--rx-desc-size",
            "4",
            "--tx-desc-size",
            "4",
            str(pcap_path),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    lines = captured.out.splitlines()
    assert lines[0] == "0 pass accept allow-web"
    assert "4 drop drop - log reason=unparsed-frame" in lines
    assert any(
        line.startswith("Packets: 5 (3 passed, 2 dropped") for line in lines
    )
    assert (
        "Ring: capacity 4, 5 enqueued, 5 dequeued, peak occupancy 4, "
        "full events 0, live backpressure retries 0"
    ) in lines
    assert any(
        line.startswith(
            "DPDK: 5 received, 3 transmitted, 2 dropped, 0 tx-full drops, "
            "0 of 8 x 256-byte mbufs in use"
        )
        for line in lines
    )


def test_dpdk_cli_json_matches_ingest_cli(tmp_path, capsys):
    rules_path, pcap_path = _write_cli_fixtures(tmp_path)
    common = [
        "--rules",
        str(rules_path),
        "--batch-size",
        "2",
        "--ring-capacity",
        "3",
        "--json",
    ]
    rc = main(["dpdk-replay", *common, str(pcap_path)])
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    dpdk_doc = json.loads(captured.out)
    assert dpdk_doc["engine"] == "cpu-live"
    assert dpdk_doc["batch_size"] == 2
    assert dpdk_doc["ring_capacity"] == 3
    assert dpdk_doc["ring_enqueued"] == 5
    assert dpdk_doc["source_frames"] == 5
    assert dpdk_doc["packets"] == 5
    assert dpdk_doc["passed"] == 3
    assert dpdk_doc["dropped"] == 2
    assert dpdk_doc["dpdk_frames_received"] == 5
    assert dpdk_doc["dpdk_enforced_passed"] == 3
    assert dpdk_doc["dpdk_enforced_dropped"] == 2
    assert dpdk_doc["dpdk_tx_full_drops"] == 0
    assert dpdk_doc["dpdk_unmatched_decisions"] == 0
    assert dpdk_doc["dpdk_frames_in_flight"] == 0
    assert dpdk_doc["dpdk_peer_tx_consumed"] == 3
    assert dpdk_doc["dpdk_rx_consumed"] == 5
    assert dpdk_doc["dpdk_mbufs_in_use"] == 0
    assert dpdk_doc["dpdk_mbuf_size"] == 2048
    assert dpdk_doc["dpdk_pool_size"] == 256
    assert dpdk_doc["dpdk_rx_desc_size"] == 64
    assert dpdk_doc["dpdk_tx_desc_size"] == 64

    rc = main(["ingest", *common, str(pcap_path)])
    ingest_doc = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert dpdk_doc["decisions"] == ingest_doc["decisions"]


def test_dpdk_cli_errors(tmp_path, capsys):
    rules_path, pcap_path = _write_cli_fixtures(tmp_path)
    bad_rules = tmp_path / "bad.yaml"
    bad_rules.write_text("version: 1\n", encoding="utf-8")
    rc = main(["dpdk-replay", "--rules", str(bad_rules), str(pcap_path)])
    assert rc == 2
    assert "error:" in capsys.readouterr().err

    rc = main(
        ["dpdk-replay", "--rules", str(rules_path), str(tmp_path / "nope.pcap")]
    )
    assert rc == 1
    assert "error:" in capsys.readouterr().err

    bad_pcap = tmp_path / "bad.pcap"
    bad_pcap.write_bytes(b"not a pcap")
    rc = main(["dpdk-replay", "--rules", str(rules_path), str(bad_pcap)])
    assert rc == 2
    assert "error:" in capsys.readouterr().err

    rc = main(
        [
            "dpdk-replay",
            "--rules",
            str(rules_path),
            "--rx-desc-size",
            "3",
            str(pcap_path),
        ]
    )
    assert rc == 2
    assert "power of two" in capsys.readouterr().err

    rc = main(
        [
            "dpdk-replay",
            "--rules",
            str(rules_path),
            "--mbuf-size",
            "16",
            str(pcap_path),
        ]
    )
    assert rc == 2
    assert "mbuf" in capsys.readouterr().err

    with pytest.raises(SystemExit):
        main(
            [
                "dpdk-replay",
                "--rules",
                str(rules_path),
                "--pool-size",
                "0",
                str(pcap_path),
            ]
        )


def _jumbo_frame(dport: int, payload: bytes, protocol: int = 6) -> bytes:
    if protocol == 6:
        transport = pcapgen.tcp(40000, dport, payload=payload)
    else:
        transport = pcapgen.udp(5353, dport, payload=payload)
    return pcapgen.ethernet(
        pcapgen.ipv4("10.0.0.1", "10.0.0.2", protocol, transport)
    )


def test_mbuf_pool_chains_allocate_write_read_free():
    pool = MbufPool(mbuf_size=4, pool_size=5)
    head = pool.alloc_chain(3)
    assert head is not None
    assert pool.in_use == 3
    assert pool.free_mbufs == 2
    chain = pool.chain(head)
    assert chain[0] == head
    assert pool.chain_length(head) == 3
    assert pool.capacity(head) == 12
    payload = b"abcdefghij"
    assert pool.write_chain(head, payload) == 10
    assert pool.read_chain(head, 10) == payload
    assert pool.read_chain(head, 4) == b"abcd"
    assert pool.read_chain(head, 0) == b""
    assert pool.read(chain[0], 4) == b"abcd"
    assert pool.read(chain[1], 4) == b"efgh"
    assert pool.read(chain[2], 2) == b"ij"
    with pytest.raises(ValueError):
        pool.free(head)
    with pytest.raises(ValueError):
        pool.write_chain(head, b"x" * 13)
    with pytest.raises(ValueError):
        pool.read_chain(head, 13)
    with pytest.raises(ValueError):
        pool.read_chain(head, -1)
    pool.free_chain(head)
    assert pool.in_use == 0
    assert pool.free_mbufs == 5
    assert pool.allocated == 3
    assert pool.freed == 3


def test_mbuf_pool_alloc_chain_atomic_failure_and_validation():
    pool = MbufPool(mbuf_size=8, pool_size=3)
    one = pool.alloc()
    assert one is not None
    assert pool.alloc_chain(3) is None
    assert pool.in_use == 1
    assert pool.free_mbufs == 2
    assert pool.alloc_failures == 1
    head = pool.alloc_chain(2)
    assert head is not None
    assert pool.in_use == 3
    assert pool.free_mbufs == 0
    pool.free_chain(head)
    pool.free(one)
    assert pool.in_use == 0
    with pytest.raises(ValueError):
        pool.alloc_chain(0)
    with pytest.raises(IndexError):
        pool.chain(7)
    unallocated = pool.alloc()
    assert unallocated is not None
    pool.free(unallocated)
    with pytest.raises(ValueError):
        pool.chain(unallocated)


def test_mbuf_pool_link_validation():
    pool = MbufPool(mbuf_size=8, pool_size=3)
    a, b, c = pool.alloc(), pool.alloc(), pool.alloc()
    assert a is not None and b is not None and c is not None
    with pytest.raises(ValueError):
        pool.link(a, a)
    with pytest.raises(IndexError):
        pool.link(a, 9)
    pool.link(a, b)
    with pytest.raises(ValueError):
        pool.link(a, c)
    with pytest.raises(ValueError):
        pool.link(b, a)
    pool.link(b, c)
    assert pool.chain(a) == (a, b, c)
    assert pool.capacity(a) == 24
    with pytest.raises(ValueError):
        pool.link(c, c)
    pool.free_chain(a)
    assert pool.in_use == 0


def test_peer_multi_segment_delivery_source_and_tx():
    port = DpdkPort(
        mbuf_size=16,
        pool_size=10,
        rx_desc_size=4,
        tx_desc_size=4,
        max_segments=3,
    )
    assert port.max_frame_bytes == 48
    frames = [
        _raw_frame(b"A" * 40, 0),
        _raw_frame(b"B" * 16, 1),
        _raw_frame(b"C" * 17, 2),
    ]
    peer = DpdkPeer(port, frames, capture_tx=True)
    source = DpdkSource(port, peer)
    sink = DpdkVerdictSink(source)
    received = source.receive(8)
    assert [f.index for f in received] == [0, 1, 2]
    assert [f.data for f in received] == [f.data for f in frames]
    assert peer.segmented_frames == 2
    metrics = dpdk_metrics(port, peer, source, sink)
    assert metrics["dpdk_mbuf_segments"] == 3
    assert metrics["dpdk_segmented_frames"] == 2
    assert metrics["dpdk_mbufs_in_use"] == 6
    sink.emit(_decision(0, "pass", "allow"))
    sink.emit(_decision(1, "drop", None))
    sink.emit(_decision(2, "pass", "allow"))
    peer.poll_tx()
    assert peer.captured_tx == [frames[0].data, frames[2].data]
    assert sink.transmitted == 2
    assert sink.dropped_freed == 1
    assert port.pool.in_use == 0
    assert port.pool.free_mbufs == 10
    assert port.pool.allocated == port.pool.freed


def test_peer_multi_segment_limit_and_dry_pool():
    port = DpdkPort(
        mbuf_size=16,
        pool_size=3,
        rx_desc_size=2,
        tx_desc_size=1,
        max_segments=2,
    )
    assert port.max_frame_bytes == 32
    peer = DpdkPeer(port)
    with pytest.raises(ValueError):
        peer.offer(_raw_frame(b"x" * 33, 0))
    assert peer.frames_pending == 0

    port = DpdkPort(
        mbuf_size=16,
        pool_size=1,
        rx_desc_size=1,
        tx_desc_size=1,
        max_segments=2,
    )
    peer = DpdkPeer(port, [_raw_frame(b"y" * 20, 0)])
    assert peer.deliver() == 0
    assert peer.rx_nombuf == 1
    assert peer.frames_pending == 1
    assert peer.segmented_frames == 0
    assert port.pool.in_use == 1
    assert port.pool.alloc_failures == 1


def test_sink_frees_whole_chain_on_drop_and_tx_full(monkeypatch):
    port = DpdkPort(
        mbuf_size=16,
        pool_size=8,
        rx_desc_size=2,
        tx_desc_size=1,
        max_segments=3,
    )
    frames = [_raw_frame(b"D" * 40, 0), _raw_frame(b"E" * 40, 1)]
    peer = DpdkPeer(port, frames, capture_tx=True)
    source = DpdkSource(port, peer)
    sink = DpdkVerdictSink(source)
    assert len(source.receive(8)) == 2
    assert port.pool.in_use == 6
    sink.emit(_decision(0, "pass", "allow"))
    original_poll_tx = peer.poll_tx
    monkeypatch.setattr(peer, "poll_tx", lambda max_frames=None: 0)
    sink.emit(_decision(1, "pass", "allow"))
    assert sink.transmitted == 1
    assert sink.tx_full_drops == 1
    assert port.pool.in_use == 3
    monkeypatch.setattr(peer, "poll_tx", original_poll_tx)
    peer.poll_tx()
    assert peer.captured_tx == [frames[0].data]
    assert port.pool.in_use == 0
    assert port.pool.allocated == port.pool.freed

    port = DpdkPort(
        mbuf_size=16,
        pool_size=4,
        rx_desc_size=1,
        tx_desc_size=1,
        max_segments=3,
    )
    peer = DpdkPeer(port, [_raw_frame(b"F" * 40, 0)])
    source = DpdkSource(port, peer)
    sink = DpdkVerdictSink(source)
    assert len(source.receive(4)) == 1
    assert port.pool.in_use == 3
    sink.emit(_decision(0, "drop", None))
    assert port.pool.in_use == 0
    assert port.pool.allocated == port.pool.freed


def test_dpdk_pipeline_multi_segment_matches_reference():
    ruleset = parse_rules_text(RULES)
    frames = [
        _raw_frame(_jumbo_frame(80, b"P" * 100), 0),
        _raw_frame(_jumbo_frame(53, b"M" * 90, protocol=17), 1),
        _raw_frame(_jumbo_frame(23, b"D" * 100), 2),
        _raw_frame(_frames(1)[0].data, 3),
    ]
    reference = run_live(
        LivePath(CpuBatchClassifier(ruleset)), frames, batch_size=2
    )
    port = DpdkPort(
        mbuf_size=64,
        pool_size=16,
        rx_desc_size=4,
        tx_desc_size=4,
        max_segments=3,
    )
    peer = DpdkPeer(port, frames, capture_tx=True)
    source = DpdkSource(port, peer)
    sink = DpdkVerdictSink(source)
    path = LivePath(CpuBatchClassifier(ruleset))
    loop = IngestLoop(
        source, path, ring_capacity=8, batch_size=2, sink=sink
    )
    decisions = pump_dpdk(loop, source)
    assert [d.to_dict() for d in decisions] == [
        d.to_dict() for d in reference
    ]
    passed_payloads = [
        frame.data
        for frame, decision in zip(frames, decisions)
        if decision.passed
    ]
    assert peer.captured_tx == passed_payloads
    metrics = dpdk_metrics(port, peer, source, sink)
    assert metrics["dpdk_mbuf_segments"] == 3
    assert metrics["dpdk_segmented_frames"] == 3
    assert metrics["dpdk_frames_received"] == 4
    assert metrics["dpdk_peer_rx_nombuf"] == 0
    assert metrics["dpdk_frames_in_flight"] == 0
    assert port.pool.in_use == 0
    assert port.pool.allocated == port.pool.freed
    assert source.exhausted


def test_dpdk_cli_mbuf_segments(tmp_path, capsys):
    rules_path = tmp_path / "rules.yaml"
    rules_path.write_text(RULES, encoding="utf-8")
    frames = [
        _raw_frame(_jumbo_frame(80, b"P" * 100), 0),
        _raw_frame(_jumbo_frame(23, b"D" * 100), 1),
    ]
    pcap_path = _write_pcap(tmp_path, frames)
    common = [
        "--rules",
        str(rules_path),
        "--mbuf-size",
        "64",
        "--pool-size",
        "12",
    ]
    rc = main(
        [
            "dpdk-replay",
            *common,
            "--mbuf-segments",
            "3",
            "--json",
            str(pcap_path),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    document = json.loads(captured.out)
    assert document["dpdk_mbuf_size"] == 64
    assert document["dpdk_mbuf_segments"] == 3
    assert document["dpdk_segmented_frames"] == 2
    assert document["dpdk_frames_received"] == 2
    assert document["dpdk_enforced_passed"] == 1
    assert document["dpdk_enforced_dropped"] == 1
    assert document["dpdk_mbufs_in_use"] == 0

    rc = main(
        ["dpdk-replay", *common, "--mbuf-segments", "3", str(pcap_path)]
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    assert any(line.endswith(", 2 segmented") for line in captured.out.splitlines())

    rc = main(["dpdk-replay", *common, str(pcap_path)])
    captured = capsys.readouterr()
    assert rc == 2
    assert "mbuf" in captured.err

    with pytest.raises(SystemExit):
        main(
            [
                "dpdk-replay",
                *common,
                "--mbuf-segments",
                "0",
                str(pcap_path),
            ]
        )


def _dpdk_pipeline_verdict_metrics(frames, *, verdict_path=None):
    ruleset = parse_rules_text(RULES)
    port = DpdkPort(
        mbuf_size=256, pool_size=8, rx_desc_size=4, tx_desc_size=4
    )
    peer = DpdkPeer(port, frames, capture_tx=True)
    source = DpdkSource(port, peer)
    sink = DpdkVerdictSink(source, verdict_path=verdict_path)
    path = LivePath(CpuBatchClassifier(ruleset), max_inflight_batches=2)
    loop = IngestLoop(
        source, path, ring_capacity=8, batch_size=3, sink=sink
    )
    decisions = pump_dpdk(loop, source)
    return (
        decisions,
        dpdk_metrics(port, peer, source, sink),
        peer,
        sink,
        port,
    )


def test_sink_verdict_path_matches_direct_enforcement():
    frames = _frames(count=1)
    direct = _dpdk_pipeline_verdict_metrics(frames)
    shimmed = _dpdk_pipeline_verdict_metrics(
        frames, verdict_path=VerdictShimPath(slots=64)
    )
    assert [d.to_dict() for d in shimmed[0]] == [
        d.to_dict() for d in direct[0]
    ]
    assert shimmed[2].captured_tx == direct[2].captured_tx
    direct_metrics, shim_metrics = direct[1], shimmed[1]
    for key in (
        "dpdk_enforced_passed",
        "dpdk_enforced_dropped",
        "dpdk_tx_full_drops",
        "dpdk_unmatched_decisions",
        "dpdk_logged",
        "dpdk_marked",
        "dpdk_mbufs_in_use",
        "dpdk_peer_tx_consumed",
    ):
        assert shim_metrics[key] == direct_metrics[key], key
    assert direct_metrics["dpdk_verdict_map_slots"] == 0
    assert direct_metrics["dpdk_verdict_published"] == 0
    assert shim_metrics["dpdk_verdict_map_slots"] == 64
    assert shim_metrics["dpdk_verdict_published"] == 5
    assert shim_metrics["dpdk_verdict_map_overwrites"] == 0
    assert shim_metrics["dpdk_verdict_invalid_decisions"] == 0
    assert shim_metrics["dpdk_verdict_fail_closed_drops"] == 0
    assert shimmed[3].verdict_path.stats()["published"] == 5
    assert shimmed[4].pool.in_use == 0
    assert shimmed[4].pool.allocated == shimmed[4].pool.freed


def test_sink_verdict_path_small_map_overwrites_are_harmless():
    frames = _frames(count=1)
    direct = _dpdk_pipeline_verdict_metrics(frames)
    shimmed = _dpdk_pipeline_verdict_metrics(
        frames, verdict_path=VerdictShimPath(slots=2)
    )
    metrics = shimmed[1]
    assert shimmed[2].captured_tx == direct[2].captured_tx
    assert metrics["dpdk_enforced_passed"] == direct[1]["dpdk_enforced_passed"]
    assert metrics["dpdk_enforced_dropped"] == direct[1]["dpdk_enforced_dropped"]
    assert metrics["dpdk_verdict_map_slots"] == 2
    assert metrics["dpdk_verdict_published"] == 5
    assert metrics["dpdk_verdict_map_overwrites"] == 3
    assert metrics["dpdk_verdict_mismatched_verdicts"] == 0
    assert metrics["dpdk_verdict_fail_closed_drops"] == 0
    assert shimmed[4].pool.in_use == 0


@pytest.mark.parametrize(
    "entry,expected_key",
    [
        (None, "dpdk_verdict_missing_verdicts"),
        (
            XdpVerdictEntry(action=int(XdpAction.PASS), frame=0, generation=9),
            "dpdk_verdict_stale_verdicts",
        ),
        (
            XdpVerdictEntry(action=int(XdpAction.PASS), frame=4, generation=0),
            "dpdk_verdict_mismatched_verdicts",
        ),
        (
            XdpVerdictEntry(action=int(XdpAction.TX), frame=0, generation=0),
            "dpdk_verdict_invalid_actions",
        ),
    ],
)
def test_sink_verdict_path_fails_closed_on_shim_result(entry, expected_key):
    port = DpdkPort(
        mbuf_size=256, pool_size=2, rx_desc_size=2, tx_desc_size=2
    )
    frames = _frames(count=1)[:1]
    peer = DpdkPeer(port, frames, capture_tx=True)
    source = DpdkSource(port, peer)
    assert len(source.receive(2)) == 1
    assert port.pool.in_use == 1
    publish_map = XdpVerdictMap(4)
    shim_map = XdpVerdictMap(4)
    if entry is not None:
        shim_map.put(entry)
    path = VerdictShimPath(
        verdict_map=publish_map, shim=XdpActionShim(shim_map)
    )
    sink = DpdkVerdictSink(source, verdict_path=path)
    sink.emit(_decision(0, "pass", "allow-web"))
    metrics = sink.metrics()
    assert sink.transmitted == 0
    assert sink.dropped_freed == 1
    assert sink.logged == 1
    assert sink.marked == 0
    assert metrics["dpdk_verdict_fail_closed_drops"] == 1
    assert metrics[expected_key] == 1
    assert metrics["dpdk_verdict_published"] == 1
    assert source.in_flight == 0
    assert port.pool.in_use == 0
    assert peer.captured_tx == []


def test_sink_verdict_path_invalid_decision_is_published_fail_closed():
    port = DpdkPort(
        mbuf_size=256, pool_size=2, rx_desc_size=2, tx_desc_size=2
    )
    frames = _frames(count=1)[:1]
    peer = DpdkPeer(port, frames, capture_tx=True)
    source = DpdkSource(port, peer)
    assert len(source.receive(2)) == 1
    sink = DpdkVerdictSink(source, verdict_path=VerdictShimPath(slots=4))
    sink.emit(_decision(0, "allow", None))
    metrics = sink.metrics()
    assert sink.transmitted == 0
    assert sink.dropped_freed == 1
    assert sink.logged == 1
    assert sink.marked == 0
    assert metrics["dpdk_verdict_invalid_decisions"] == 1
    assert metrics["dpdk_verdict_published"] == 1
    assert metrics["dpdk_verdict_fail_closed_drops"] == 0
    assert source.in_flight == 0
    assert port.pool.in_use == 0


def test_sink_verdict_path_chain_frees_on_fail_closed():
    port = DpdkPort(
        mbuf_size=16,
        pool_size=4,
        rx_desc_size=1,
        tx_desc_size=1,
        max_segments=3,
    )
    peer = DpdkPeer(port, [_raw_frame(b"F" * 40, 0)])
    source = DpdkSource(port, peer)
    assert len(source.receive(4)) == 1
    assert port.pool.in_use == 3
    path = VerdictShimPath(
        verdict_map=XdpVerdictMap(4),
        shim=XdpActionShim(XdpVerdictMap(4)),
    )
    sink = DpdkVerdictSink(source, verdict_path=path)
    sink.emit(_decision(0, "pass", "allow-web"))
    assert sink.transmitted == 0
    assert sink.dropped_freed == 1
    assert sink.metrics()["dpdk_verdict_missing_verdicts"] == 1
    assert port.pool.in_use == 0
    assert port.pool.allocated == port.pool.freed


def test_sink_verdict_path_unmatched_decision_not_published():
    port = DpdkPort(
        mbuf_size=256, pool_size=1, rx_desc_size=1, tx_desc_size=1
    )
    peer = DpdkPeer(port)
    source = DpdkSource(port, peer)
    sink = DpdkVerdictSink(source, verdict_path=VerdictShimPath(slots=8))
    sink.emit(_decision(7, "drop", None))
    metrics = sink.metrics()
    assert sink.unmatched_decisions == 1
    assert metrics["dpdk_verdict_map_slots"] == 8
    assert metrics["dpdk_verdict_published"] == 0
    assert sink.verdict_path.shim.applied == 0


def test_dpdk_cli_verdict_map_slots(tmp_path, capsys):
    rules_path, pcap_path = _write_cli_fixtures(tmp_path)
    common = [
        "--rules",
        str(rules_path),
        "--batch-size",
        "2",
        "--ring-capacity",
        "4",
        "--mbuf-size",
        "256",
        "--pool-size",
        "8",
        "--rx-desc-size",
        "4",
        "--tx-desc-size",
        "4",
    ]
    rc = main(["dpdk-replay", *common, str(pcap_path)])
    assert rc == 0
    plain = capsys.readouterr().out
    assert "Verdict shim:" not in plain

    rc = main(
        [
            "dpdk-replay",
            *common,
            "--verdict-map-slots",
            "2",
            str(pcap_path),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    lines = captured.out.splitlines()
    assert any(
        line.startswith(
            "DPDK: 5 received, 3 transmitted, 2 dropped, 0 tx-full drops, "
            "0 of 8 x 256-byte mbufs in use"
        )
        for line in lines
    )
    shim_line = lines[-1]
    assert shim_line.startswith(
        "Verdict shim: 2 slots, 5 published, 3 overwrites, 0 invalid "
        "decisions, 0 fail-closed drops"
    )
    assert "(0 missing, 0 stale, 0 mismatched, 0 invalid actions)" in shim_line


def test_dpdk_cli_verdict_map_slots_json_matches_ingest_cli(
    tmp_path, capsys
):
    rules_path, pcap_path = _write_cli_fixtures(tmp_path)
    common = [
        "--rules",
        str(rules_path),
        "--batch-size",
        "2",
        "--ring-capacity",
        "3",
        "--json",
    ]
    rc = main(
        [
            "dpdk-replay",
            *common,
            "--verdict-map-slots",
            "64",
            str(pcap_path),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    dpdk_doc = json.loads(captured.out)
    assert dpdk_doc["dpdk_enforced_passed"] == 3
    assert dpdk_doc["dpdk_enforced_dropped"] == 2
    assert dpdk_doc["dpdk_verdict_map_slots"] == 64
    assert dpdk_doc["dpdk_verdict_published"] == 5
    assert dpdk_doc["dpdk_verdict_map_overwrites"] == 0
    assert dpdk_doc["dpdk_verdict_invalid_decisions"] == 0
    assert dpdk_doc["dpdk_verdict_fail_closed_drops"] == 0
    assert dpdk_doc["dpdk_verdict_missing_verdicts"] == 0
    assert dpdk_doc["dpdk_mbufs_in_use"] == 0

    rc = main(["ingest", *common, str(pcap_path)])
    ingest_doc = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert dpdk_doc["decisions"] == ingest_doc["decisions"]


def test_dpdk_cli_verdict_map_slots_validation(tmp_path, capsys):
    rules_path, pcap_path = _write_cli_fixtures(tmp_path)
    with pytest.raises(SystemExit):
        main(
            [
                "dpdk-replay",
                "--rules",
                str(rules_path),
                "--verdict-map-slots",
                "0",
                str(pcap_path),
            ]
        )
    assert "error:" in capsys.readouterr().err
