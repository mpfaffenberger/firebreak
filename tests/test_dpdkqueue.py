"""Tests for the multi-queue DPDK RSS port model (firebreak.dpdkqueue)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from firebreak.cli import main
from firebreak.dpdkqueue import (
    DEFAULT_RSS_KEY,
    DEFAULT_RETA_SIZE,
    DpdkQueuePeer,
    DpdkQueuePort,
    DpdkQueueSource,
    DpdkQueueVerdictSink,
    DpdkRss,
    dpdk_queue_metrics,
    pump_dpdk_queues,
    queue_metrics,
    rss_input_from_packet,
    toeplitz_hash,
)
from firebreak.ingest import IngestLoop
from firebreak.livepath import (
    CpuBatchClassifier,
    LiveDecision,
    LivePath,
    run_live,
)
from firebreak.pcap import RawFrame, parse_frame
from firebreak.rules import parse_rules_text
from firebreak.xdpaction import (
    VERDICT_FLAG_LOG,
    ShardedActionShim,
    ShardedVerdictMap,
    XdpAction,
    XdpVerdictEntry,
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


def _tcp_frame(index: int, dst_port: int) -> RawFrame:
    data = pcapgen.ethernet(
        pcapgen.ipv4(
            "10.0.0.1", "10.0.0.2", 6, pcapgen.tcp(40000, dst_port)
        )
    )
    return _raw_frame(data, index)


def _frame_for_queue(
    rss: DpdkRss, queue: int, index: int
) -> RawFrame:
    for port in range(40000, 41000):
        frame = _tcp_frame(index, port)
        hash_value = rss.hash_frame(frame)
        assert hash_value is not None
        if rss.queue_for_hash(hash_value) == queue:
            return frame
    raise AssertionError(f"no frame found for RX queue {queue}")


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


def _write_cli_fixtures(tmp_path: Path):
    rules_path = tmp_path / "rules.yaml"
    rules_path.write_text(RULES, encoding="utf-8")
    pcap_path = tmp_path / "sample.pcap"
    pcap_path.write_bytes(
        pcapgen.pcap(
            [(frame.ts_sec, frame.ts_frac, frame.data) for frame in _frames()]
        )
    )
    return rules_path, pcap_path


def _decision(index: int, action: str) -> LiveDecision:
    return LiveDecision(index=index, action=action, reason="rule")


def test_toeplitz_hash_and_rss_input():
    assert DEFAULT_RETA_SIZE == 128
    assert DEFAULT_RSS_KEY == bytes.fromhex("6d5a" * 20)
    assert toeplitz_hash(DEFAULT_RSS_KEY, bytes(13)) == 0
    assert toeplitz_hash(bytes(40), bytes.fromhex("0a0000010a0000029c40005006")) == 0
    assert (
        toeplitz_hash(
            DEFAULT_RSS_KEY, bytes.fromhex("0a0000010a0000029c40005006")
        )
        == 0xFA25FA25
    )
    with pytest.raises(ValueError):
        toeplitz_hash(b"short", bytes(13))
    with pytest.raises(ValueError):
        toeplitz_hash(DEFAULT_RSS_KEY, bytes(37))
    with pytest.raises(ValueError):
        toeplitz_hash(DEFAULT_RSS_KEY, "not-bytes")  # type: ignore[arg-type]
    frame = _tcp_frame(0, 80)
    packet = parse_frame(frame.data)
    assert rss_input_from_packet(packet) == bytes.fromhex(
        "0a0000010a0000029c40005006"
    )


def test_rss_reta_selection_and_fallback():
    rss = DpdkRss(2, reta=[0, 1])
    assert rss.reta_size == 2
    assert rss.queue_for_hash(0) == 0
    assert rss.queue_for_hash(1) == 1
    assert rss.queue_for_hash(2) == 0
    assert rss.queue_for_hash(0xFFFFFFFF) == 1
    with pytest.raises(ValueError):
        rss.queue_for_hash(-1)
    frame = _tcp_frame(0, 80)
    hash_value = rss.hash_frame(frame)
    assert hash_value is not None
    expected = rss.queue_for_hash(hash_value)
    assert rss.queue_for_frame(frame) == expected
    assert rss.steered == 1
    assert rss.fallbacks == 0
    arp = _raw_frame(
        pcapgen.ethernet(b"\x00" * 28, ethertype=0x0806), 1
    )
    assert rss.hash_frame(arp) is None
    assert rss.queue_for_frame(arp) == 0
    assert rss.metrics() == {
        "dpdk_mq_rss_steered": 1,
        "dpdk_mq_rss_fallbacks": 1,
    }
    with pytest.raises(ValueError):
        DpdkRss(0)
    with pytest.raises(ValueError):
        DpdkRss(2, key=b"short")
    with pytest.raises(ValueError):
        DpdkRss(2, reta=[])
    with pytest.raises(ValueError):
        DpdkRss(2, reta=[0, 1, 0])
    with pytest.raises(ValueError):
        DpdkRss(2, reta=[0, 2])
    with pytest.raises(ValueError):
        DpdkRss(2, reta=[True, 0])
    default = DpdkRss(2)
    assert default.reta_size == 128
    assert default.reta[:4] == (0, 1, 0, 1)


def test_queue_port_shared_pool_and_validation():
    port = DpdkQueuePort(
        mbuf_size=8,
        pool_size=4,
        rx_queues=2,
        rx_desc_size=2,
        tx_queues=2,
        tx_desc_size=2,
    )
    assert len(port.rx_rings) == 2
    assert len(port.tx_rings) == 2
    assert port.rx_ring(0).name == "rx-0"
    assert port.tx_ring(1).name == "tx-1"
    assert port.tx_queue_for_rx(0) == 0
    assert port.tx_queue_for_rx(1) == 1
    mapped = DpdkQueuePort(
        rx_queues=4, tx_queues=2, rx_desc_size=2, tx_desc_size=2
    )
    assert [mapped.tx_queue_for_rx(q) for q in range(4)] == [0, 1, 0, 1]
    with pytest.raises(ValueError):
        DpdkQueuePort(rx_queues=0)
    with pytest.raises(ValueError):
        DpdkQueuePort(tx_queues=0)
    with pytest.raises(ValueError):
        DpdkQueuePort(rx_desc_size=3)
    with pytest.raises(IndexError):
        port.rx_ring(2)
    with pytest.raises(IndexError):
        port.tx_ring(2)
    with pytest.raises(IndexError):
        port.refill_rx(2, 1)
    with pytest.raises(IndexError):
        port.rx_burst(2, 1)
    with pytest.raises(IndexError):
        port.tx_burst(2, [])
    assert port.refill_rx(0, 2) == 2
    assert port.refill_rx(1, 2) == 2
    assert port.pool.in_use == 4
    assert port.refill_rx(0, 1) == 0
    ring = port.rx_ring(0)
    assert ring.mark_ready(3) == 0
    consumed = port.rx_burst(0, 1)
    assert len(consumed) == 1
    assert port.rx_burst_packets[0] == 1
    from firebreak.dpdk import DpdkDescriptor

    mbuf = consumed[0].mbuf
    assert port.pool.write(mbuf, b"abc") == 3
    assert port.tx_burst(0, [DpdkDescriptor(mbuf, 3)]) == 1
    assert port.tx_burst_packets[0] == 1
    assert port.tx_ring(0).dequeue(1)[0].mbuf == mbuf
    # Pool shortfall accounting.
    small = DpdkQueuePort(
        pool_size=1, rx_queues=1, rx_desc_size=2, tx_queues=1, tx_desc_size=2
    )
    assert small.refill_rx(0, 2) == 1
    assert small.refill_shortfalls == [1]
    assert small.refill_rx(0, 1) == 0
    assert small.refill_shortfalls == [2]


def test_peer_rss_steering_and_stalls():
    rss = DpdkRss(2, reta=[0, 1])
    port = DpdkQueuePort(
        mbuf_size=64,
        pool_size=8,
        rx_queues=2,
        rx_desc_size=2,
        tx_queues=2,
        tx_desc_size=2,
    )
    first = _frame_for_queue(rss, 0, 0)
    second = _frame_for_queue(rss, 1, 1)
    peer = DpdkQueuePeer(port, [first, second], rss=rss, capture_tx=True)
    assert peer.deliver() == 2
    assert peer.delivered_by_queue == [1, 1]
    assert port.rx_ring(0).ready == 1
    assert port.rx_ring(1).ready == 1
    third = _frame_for_queue(rss, 0, 2)
    fourth = _frame_for_queue(rss, 0, 3)
    peer.offer(third)
    peer.offer(fourth)
    assert peer.deliver() == 1
    assert peer.frames_pending == 1
    assert peer.rx_missed == [1, 0]
    assert peer.delivered_by_queue == [2, 1]
    big = _raw_frame(b"x" * 65, 9)
    with pytest.raises(ValueError):
        peer.offer(big)
    with pytest.raises(ValueError):
        DpdkQueuePeer(port, [], rss=DpdkRss(3))
    # Dry pool stall.
    tiny = DpdkQueuePort(
        mbuf_size=64,
        pool_size=1,
        rx_queues=2,
        rx_desc_size=2,
        tx_queues=2,
        tx_desc_size=2,
    )
    tiny_rss = DpdkRss(2, reta=[0, 1])
    one = _frame_for_queue(tiny_rss, 0, 0)
    two = _frame_for_queue(tiny_rss, 0, 1)
    tiny_peer = DpdkQueuePeer(tiny, [one, two], rss=tiny_rss)
    assert tiny_peer.deliver() == 1
    assert tiny_peer.rx_nombuf == [1, 0]
    assert tiny_peer.frames_pending == 1


def test_source_round_robin_and_synthetic_metadata():
    rss = DpdkRss(2, reta=[0, 1])
    rss_frames = [
        _frame_for_queue(rss, 0, 0),
        _frame_for_queue(rss, 0, 1),
        _frame_for_queue(rss, 1, 2),
        _frame_for_queue(rss, 1, 3),
    ]
    port = DpdkQueuePort(
        mbuf_size=64,
        pool_size=8,
        rx_queues=2,
        rx_desc_size=4,
        tx_queues=2,
        tx_desc_size=4,
    )
    peer = DpdkQueuePeer(port, rss_frames, rss=rss)
    source = DpdkQueueSource(port, peer)
    assert not source.exhausted
    received = []
    while not source.exhausted:
        batch = source.receive(10)
        received.extend(batch)
    assert sorted(frame.index for frame in received) == [0, 1, 2, 3]
    assert source.frames_by_queue == [2, 2]
    assert source.frames_received == 4
    assert source.in_flight == 4
    assert source.receive(1) == []
    entry = source.take_in_flight(0)
    assert entry is not None
    queue, mbuf, length = entry
    assert queue == 0
    assert length == len(rss_frames[0].data)
    assert port.pool.is_allocated(mbuf)
    assert source.take_in_flight(0) is None
    with pytest.raises(ValueError):
        source.receive(0)

    synthetic_port = DpdkQueuePort(
        mbuf_size=64,
        pool_size=2,
        rx_queues=1,
        rx_desc_size=2,
        tx_queues=1,
        tx_desc_size=2,
    )
    synthetic_peer = DpdkQueuePeer(synthetic_port, [], rss=DpdkRss(1))
    synthetic_source = DpdkQueueSource(synthetic_port, synthetic_peer)
    assert synthetic_port.refill_rx(0, 1) == 1
    ring = synthetic_port.rx_ring(0)
    mbuf = ring.next_empty_mbuf()
    assert mbuf is not None
    synthetic_port.pool.write(mbuf, b"\x00" * 20)
    assert ring.mark_ready(20) == mbuf
    frames = synthetic_source.receive(1)
    assert len(frames) == 1
    assert frames[0].index == 0
    assert frames[0].data == b"\x00" * 20
    assert synthetic_source.synthetic_metadata == 1


def test_sink_queue_affinity_retry_and_fail_closed(monkeypatch):
    rss = DpdkRss(2, reta=[0, 1])
    port = DpdkQueuePort(
        mbuf_size=64,
        pool_size=16,
        rx_queues=2,
        rx_desc_size=4,
        tx_queues=2,
        tx_desc_size=4,
    )
    frames = [
        _frame_for_queue(rss, 0, 0),
        _frame_for_queue(rss, 1, 1),
        _frame_for_queue(rss, 0, 2),
        _frame_for_queue(rss, 1, 3),
    ]
    peer = DpdkQueuePeer(port, frames, rss=rss, capture_tx=True)
    source = DpdkQueueSource(port, peer)
    sink = DpdkQueueVerdictSink(source)
    received = source.receive(10)
    assert len(received) == 4
    by_index = {frame.index: frame for frame in received}
    for index in (0, 1):
        sink.emit(_decision(index, "pass"))
    for index in (2, 3):
        sink.emit(_decision(index, "drop"))
    sink.emit(_decision(999, "pass"))
    assert sink.transmitted == 2
    assert sink.transmitted_by_queue == [1, 1]
    assert sink.dropped_freed == 2
    assert sink.dropped_by_rx_queue == [1, 1]
    assert sink.unmatched_decisions == 1
    assert source.in_flight == 0
    peer.poll_tx()
    assert sorted(peer.captured_tx) == sorted(
        by_index[index].data for index in (0, 1)
    )
    assert port.pool.in_use == 0

    # TX queue full: one drain/retry succeeds when the peer drains.
    retry_port = DpdkQueuePort(
        mbuf_size=64,
        pool_size=8,
        rx_queues=1,
        rx_desc_size=4,
        tx_queues=1,
        tx_desc_size=1,
    )
    retry_rss = DpdkRss(1, reta=[0])
    retry_frames = [
        _frame_for_queue(retry_rss, 0, 0),
        _frame_for_queue(retry_rss, 0, 1),
    ]
    retry_peer = DpdkQueuePeer(retry_port, retry_frames, rss=retry_rss)
    retry_source = DpdkQueueSource(retry_port, retry_peer)
    retry_sink = DpdkQueueVerdictSink(retry_source)
    got = retry_source.receive(4)
    assert len(got) == 2
    retry_sink.emit(_decision(got[0].index, "pass"))
    retry_sink.emit(_decision(got[1].index, "pass"))
    assert retry_sink.transmitted == 2
    assert retry_sink.tx_full_drops == 0
    assert retry_peer.tx_consumed == 1
    while retry_peer.poll_tx():
        pass
    assert retry_port.pool.in_use == 0

    # TX queue full with a stalled peer: fail closed and free the mbuf.
    fail_port = DpdkQueuePort(
        mbuf_size=64,
        pool_size=8,
        rx_queues=1,
        rx_desc_size=4,
        tx_queues=1,
        tx_desc_size=1,
    )
    fail_rss = DpdkRss(1, reta=[0])
    fail_frames = [
        _frame_for_queue(fail_rss, 0, 0),
        _frame_for_queue(fail_rss, 0, 1),
    ]
    fail_peer = DpdkQueuePeer(fail_port, fail_frames, rss=fail_rss)
    fail_source = DpdkQueueSource(fail_port, fail_peer)
    fail_sink = DpdkQueueVerdictSink(fail_source)
    got = fail_source.receive(4)
    assert len(got) == 2
    monkeypatch.setattr(fail_peer, "poll_tx", lambda max_frames=None: 0)
    fail_sink.emit(_decision(got[0].index, "pass"))
    fail_sink.emit(_decision(got[1].index, "pass"))
    assert fail_sink.transmitted == 1
    assert fail_sink.tx_full_drops == 1
    assert fail_source.in_flight == 0
    assert fail_port.pool.in_use == 1


def test_pump_dpdk_queues_matches_live_reference():
    ruleset = parse_rules_text(RULES)
    configs = [
        (16, 4, 4, 16, 2),
        (8, 2, 2, 8, 1),
        (4, 4, 4, 4, 2),
        (2, 2, 2, 8, 1),
        (3, 2, 2, 3, 2),
    ]
    for pool_size, rx_desc, tx_desc, ring_cap, batch_size in configs:
        frames = _frames(count=2)
        reference = run_live(
            LivePath(CpuBatchClassifier(ruleset)),
            frames,
            batch_size=batch_size,
        )
        port = DpdkQueuePort(
            mbuf_size=256,
            pool_size=pool_size,
            rx_queues=2,
            rx_desc_size=rx_desc,
            tx_queues=2,
            tx_desc_size=tx_desc,
        )
        peer = DpdkQueuePeer(port, frames, capture_tx=True)
        source = DpdkQueueSource(port, peer)
        sink = DpdkQueueVerdictSink(source)
        path = LivePath(CpuBatchClassifier(ruleset))
        loop = IngestLoop(
            source,
            path,
            ring_capacity=ring_cap,
            batch_size=batch_size,
            sink=sink,
        )
        decisions = pump_dpdk_queues(loop, source)
        assert len(decisions) == len(frames)
        assert [
            decision.to_dict()
            for decision in sorted(decisions, key=lambda d: d.index)
        ] == [decision.to_dict() for decision in reference]
        passed = {d.index for d in decisions if d.passed}
        assert sorted(peer.captured_tx) == sorted(
            frame.data for frame in frames if frame.index in passed
        )
        metrics = dpdk_queue_metrics(port, peer, source, sink)
        assert metrics["dpdk_mq_frames_received"] == len(frames)
        assert metrics["dpdk_mq_rx_queues"] == 2
        assert metrics["dpdk_mq_tx_queues"] == 2
        assert metrics["dpdk_mq_mbuf_size"] == 256
        assert metrics["dpdk_mq_pool_size"] == pool_size
        assert metrics["dpdk_mq_rx_desc_size"] == rx_desc
        assert metrics["dpdk_mq_tx_desc_size"] == tx_desc
        assert metrics["dpdk_mq_rss_fallbacks"] == 2
        assert metrics["dpdk_mq_rss_steered"] == 8
        assert metrics["dpdk_mq_enforced_passed"] == path.metrics()["passed"]
        assert metrics["dpdk_mq_enforced_dropped"] == path.metrics()["dropped"]
        assert metrics["dpdk_mq_tx_full_drops"] == 0
        assert metrics["dpdk_mq_unmatched_decisions"] == 0
        assert metrics["dpdk_mq_frames_in_flight"] == 0
        assert metrics["dpdk_mq_peer_tx_consumed"] == path.metrics()["passed"]
        assert metrics["dpdk_mq_mbufs_in_use"] == 0
        assert metrics["dpdk_mq_mbufs_free"] == pool_size
        assert metrics["dpdk_mq_mbufs_allocated"] == metrics["dpdk_mq_mbufs_freed"]
        for queue in range(2):
            assert port.rx_rings[queue].ready == 0
            assert port.rx_rings[queue].available == 0
            assert port.tx_rings[queue].available == 0
        queue_doc = queue_metrics(port, peer, source)
        assert len(queue_doc["rx"]) == 2
        assert len(queue_doc["tx"]) == 2
        assert sum(q["delivered"] for q in queue_doc["rx"]) == len(frames)
        assert sum(q["frames_received"] for q in queue_doc["rx"]) == len(frames)
        assert sum(q["peer_consumed"] for q in queue_doc["tx"]) == len(passed)


def test_dpdk_mq_pipeline_empty_pcap():
    ruleset = parse_rules_text(RULES)
    port = DpdkQueuePort(
        mbuf_size=256, pool_size=4, rx_desc_size=2, tx_desc_size=2
    )
    peer = DpdkQueuePeer(port, [])
    source = DpdkQueueSource(port, peer)
    sink = DpdkQueueVerdictSink(source)
    path = LivePath(CpuBatchClassifier(ruleset))
    loop = IngestLoop(
        source, path, ring_capacity=4, batch_size=2, sink=sink
    )
    assert source.exhausted
    assert pump_dpdk_queues(loop, source) == []
    metrics = dpdk_queue_metrics(port, peer, source, sink)
    assert metrics["dpdk_mq_frames_received"] == 0
    assert metrics["dpdk_mq_mbufs_in_use"] == 0
    assert path.metrics()["batches"] == 0


def test_dpdk_mq_cli_text(tmp_path, capsys):
    rules_path, pcap_path = _write_cli_fixtures(tmp_path)
    rc = main(
        [
            "dpdk-mq-replay",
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
            "--rx-queues",
            "2",
            "--tx-queues",
            "2",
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
    decision_lines = [
        line for line in lines if line and line.split()[0].isdigit()
    ]
    assert {
        (int(line.split()[0]), line.split()[1])
        for line in decision_lines
    } == {
        (0, "pass"),
        (1, "drop"),
        (2, "pass"),
        (3, "pass"),
        (4, "drop"),
    }
    assert any(
        line.startswith("Packets: 5 (3 passed, 2 dropped") for line in lines
    )
    assert any(
        line.startswith("Ring: capacity 4, 5 enqueued") for line in lines
    )
    assert any(
        line.startswith(
            "DPDK-MQ: 5 received, 3 transmitted, 2 dropped, "
            "0 tx-full drops, 0 of 8 x 256-byte mbufs in use, "
            "2 RX / 2 TX queues, 1 RSS fallbacks"
        )
        for line in lines
    )


def test_dpdk_mq_cli_json_matches_ingest_cli(tmp_path, capsys):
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
    rc = main(["dpdk-mq-replay", *common, str(pcap_path)])
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    doc = json.loads(captured.out)
    assert doc["engine"] == "cpu-live"
    assert doc["batch_size"] == 2
    assert doc["ring_capacity"] == 3
    assert doc["ring_enqueued"] == 5
    assert doc["source_frames"] == 5
    assert doc["packets"] == 5
    assert doc["passed"] == 3
    assert doc["dropped"] == 2
    assert doc["dpdk_mq_frames_received"] == 5
    assert doc["dpdk_mq_enforced_passed"] == 3
    assert doc["dpdk_mq_enforced_dropped"] == 2
    assert doc["dpdk_mq_tx_full_drops"] == 0
    assert doc["dpdk_mq_unmatched_decisions"] == 0
    assert doc["dpdk_mq_frames_in_flight"] == 0
    assert doc["dpdk_mq_peer_tx_consumed"] == 3
    assert doc["dpdk_mq_rx_consumed"] == 5
    assert doc["dpdk_mq_rss_steered"] == 4
    assert doc["dpdk_mq_rss_fallbacks"] == 1
    assert doc["dpdk_mq_mbufs_in_use"] == 0
    assert doc["dpdk_mq_mbuf_size"] == 2048
    assert doc["dpdk_mq_pool_size"] == 256
    assert doc["dpdk_mq_rx_queues"] == 2
    assert doc["dpdk_mq_tx_queues"] == 2
    assert doc["dpdk_mq_rx_desc_size"] == 64
    assert doc["dpdk_mq_tx_desc_size"] == 64
    assert doc["dpdk_mq_reta_size"] == 128
    assert len(doc["queues"]["rx"]) == 2
    assert len(doc["queues"]["tx"]) == 2
    assert sum(
        entry["frames_received"] for entry in doc["queues"]["rx"]
    ) == 5
    assert sum(
        entry["peer_consumed"] for entry in doc["queues"]["tx"]
    ) == 3
    assert len(doc["decisions"]) == 5

    rc = main(["ingest", *common, str(pcap_path)])
    ingest_doc = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert sorted(doc["decisions"], key=lambda d: d["index"]) == sorted(
        ingest_doc["decisions"], key=lambda d: d["index"]
    )


def test_dpdk_mq_cli_errors(tmp_path, capsys):
    rules_path, pcap_path = _write_cli_fixtures(tmp_path)
    bad_rules = tmp_path / "bad.yaml"
    bad_rules.write_text("version: 1\n", encoding="utf-8")
    rc = main(
        ["dpdk-mq-replay", "--rules", str(bad_rules), str(pcap_path)]
    )
    assert rc == 2
    assert "error:" in capsys.readouterr().err
    rc = main(
        [
            "dpdk-mq-replay",
            "--rules",
            str(rules_path),
            str(tmp_path / "nope.pcap"),
        ]
    )
    assert rc == 1
    assert "error:" in capsys.readouterr().err
    bad_pcap = tmp_path / "bad.pcap"
    bad_pcap.write_bytes(b"not a pcap")
    rc = main(
        ["dpdk-mq-replay", "--rules", str(rules_path), str(bad_pcap)]
    )
    assert rc == 2
    assert "error:" in capsys.readouterr().err
    rc = main(
        [
            "dpdk-mq-replay",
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
            "dpdk-mq-replay",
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
                "dpdk-mq-replay",
                "--rules",
                str(rules_path),
                "--rx-queues",
                "0",
                str(pcap_path),
            ]
        )


def _jumbo_frame(index: int, dst_port: int, payload: bytes) -> RawFrame:
    data = pcapgen.ethernet(
        pcapgen.ipv4(
            "10.0.0.1",
            "10.0.0.2",
            6,
            pcapgen.tcp(40000, dst_port, payload=payload),
        )
    )
    return _raw_frame(data, index)


def test_queue_port_multi_segment_validation_and_tx():
    port = DpdkQueuePort(
        mbuf_size=16,
        pool_size=8,
        rx_queues=1,
        rx_desc_size=2,
        tx_queues=1,
        tx_desc_size=2,
        max_segments=3,
    )
    assert port.max_segments == 3
    assert port.max_frame_bytes == 48
    with pytest.raises(ValueError):
        DpdkQueuePort(max_segments=0)
    from firebreak.dpdk import DpdkDescriptor

    head = port.pool.alloc()
    assert head is not None
    extra = port.pool.alloc_chain(1)
    assert extra is not None
    port.pool.link(head, extra)
    assert port.pool.write_chain(head, b"x" * 20) == 20
    assert port.tx_burst(0, [DpdkDescriptor(head, 20)]) == 1
    # Descriptor length must fit the whole chain, not just the head mbuf.
    second = port.pool.alloc()
    assert second is not None
    two_seg = port.pool.alloc_chain(1)
    assert two_seg is not None
    port.pool.link(second, two_seg)
    with pytest.raises(ValueError, match="mbuf chain capacity"):
        port.tx_burst(0, [DpdkDescriptor(second, 33)])
    # A chain longer than max_segments is rejected.
    long_head = port.pool.alloc()
    assert long_head is not None
    long_chain = port.pool.alloc_chain(3)
    assert long_chain is not None
    port.pool.link(long_head, long_chain)
    with pytest.raises(ValueError, match="max_segments"):
        port.tx_burst(0, [DpdkDescriptor(long_head, 16)])
    assert port.tx_ring(0).dequeue(1)[0].mbuf == head
    assert port.pool.in_use == 8


def test_peer_multi_segment_delivery_source_and_chain_tx():
    port = DpdkQueuePort(
        mbuf_size=16,
        pool_size=16,
        rx_queues=2,
        rx_desc_size=4,
        tx_queues=2,
        tx_desc_size=4,
        max_segments=3,
    )
    payloads = [b"A" * 40, b"B" * 16, b"C" * 17, b"D" * 48]
    frames = [
        _raw_frame(data, index) for index, data in enumerate(payloads)
    ]
    peer = DpdkQueuePeer(port, frames, capture_tx=True)
    with pytest.raises(ValueError, match="mbuf capacity"):
        peer.offer(_raw_frame(b"E" * 49, 9))
    source = DpdkQueueSource(port, peer)
    sink = DpdkQueueVerdictSink(source)
    assert peer.deliver() == 4
    assert peer.segmented_frames == 3
    assert sum(peer.segmented_frames_by_queue) == 3
    assert port.pool.in_use == 3 + 1 + 2 + 3
    received = source.receive(10)
    assert sorted(frame.data for frame in received) == sorted(payloads)
    for frame in received:
        sink.emit(_decision(frame.index, "pass"))
    peer.poll_tx()
    assert sorted(peer.captured_tx) == sorted(payloads)
    assert port.pool.in_use == 0
    assert port.pool.allocated == port.pool.freed
    metrics = dpdk_queue_metrics(port, peer, source, sink)
    assert metrics["dpdk_mq_mbuf_segments"] == 3
    assert metrics["dpdk_mq_segmented_frames"] == 3
    assert metrics["dpdk_mq_mbufs_in_use"] == 0
    queue_doc = queue_metrics(port, peer, source)
    assert sum(q["segmented"] for q in queue_doc["rx"]) == 3


def test_peer_multi_segment_pool_exhaustion_mid_chain():
    port = DpdkQueuePort(
        mbuf_size=16,
        pool_size=1,
        rx_queues=1,
        rx_desc_size=2,
        tx_queues=1,
        tx_desc_size=2,
        max_segments=3,
    )
    frame = _raw_frame(b"J" * 32, 0)
    peer = DpdkQueuePeer(port, [frame], rss=DpdkRss(1))
    assert peer.deliver() == 0
    assert peer.rx_nombuf == [1]
    assert peer.frames_pending == 1
    assert peer.segmented_frames == 0
    assert port.pool.in_use == 1
    assert port.pool.alloc_failures == 1


def test_sink_frees_whole_chain_on_drop_and_tx_full(monkeypatch):
    rss = DpdkRss(1, reta=[0])
    port = DpdkQueuePort(
        mbuf_size=16,
        pool_size=8,
        rx_queues=1,
        rx_desc_size=4,
        tx_queues=1,
        tx_desc_size=1,
        max_segments=3,
    )
    frames = [_raw_frame(b"P" * 40, 0), _raw_frame(b"Q" * 40, 1)]
    peer = DpdkQueuePeer(port, frames, rss=rss, capture_tx=True)
    source = DpdkQueueSource(port, peer)
    sink = DpdkQueueVerdictSink(source)
    got = source.receive(4)
    assert len(got) == 2
    assert port.pool.in_use == 6
    stalled = [True]
    original_poll_tx = peer.poll_tx

    def maybe_poll(max_frames=None):
        if stalled[0]:
            return 0
        return original_poll_tx(max_frames=max_frames)

    monkeypatch.setattr(peer, "poll_tx", maybe_poll)
    sink.emit(_decision(got[0].index, "pass"))
    assert sink.transmitted == 1
    sink.emit(_decision(got[1].index, "pass"))
    assert sink.tx_full_drops == 1
    assert port.pool.in_use == 3
    assert source.in_flight == 0
    stalled[0] = False
    peer.poll_tx()
    assert peer.captured_tx == [frames[0].data]
    assert port.pool.in_use == 0
    assert port.pool.allocated == port.pool.freed

    drop_port = DpdkQueuePort(
        mbuf_size=16,
        pool_size=4,
        rx_queues=1,
        rx_desc_size=2,
        tx_queues=1,
        tx_desc_size=2,
        max_segments=3,
    )
    drop_peer = DpdkQueuePeer(
        drop_port, [_raw_frame(b"D" * 40, 0)], rss=DpdkRss(1)
    )
    drop_source = DpdkQueueSource(drop_port, drop_peer)
    drop_sink = DpdkQueueVerdictSink(drop_source)
    drop_got = drop_source.receive(1)
    assert len(drop_got) == 1
    assert drop_port.pool.in_use == 3
    drop_sink.emit(_decision(drop_got[0].index, "drop"))
    assert drop_sink.dropped_freed == 1
    assert drop_port.pool.in_use == 0


def test_pump_dpdk_queues_multi_segment_matches_live_reference():
    ruleset = parse_rules_text(RULES)
    ports = [80, 23, 53, 80]
    payloads = [b"GET /" + b"A" * 96, b"B" * 120, b"C" * 40, b"D" * 60]
    frames = [
        _jumbo_frame(index, port, payload)
        for index, (port, payload) in enumerate(zip(ports, payloads))
    ]
    reference = run_live(
        LivePath(CpuBatchClassifier(ruleset)), frames, batch_size=2
    )
    port = DpdkQueuePort(
        mbuf_size=64,
        pool_size=24,
        rx_queues=2,
        rx_desc_size=4,
        tx_queues=2,
        tx_desc_size=4,
        max_segments=3,
    )
    assert all(len(frame.data) <= port.max_frame_bytes for frame in frames)
    assert sum(
        (len(frame.data) + 63) // 64 for frame in frames
    ) > len(frames)
    peer = DpdkQueuePeer(port, frames, capture_tx=True)
    source = DpdkQueueSource(port, peer)
    sink = DpdkQueueVerdictSink(source)
    path = LivePath(CpuBatchClassifier(ruleset))
    loop = IngestLoop(
        source, path, ring_capacity=8, batch_size=2, sink=sink
    )
    decisions = pump_dpdk_queues(loop, source)
    assert len(decisions) == len(frames)
    assert [
        decision.to_dict()
        for decision in sorted(decisions, key=lambda d: d.index)
    ] == [decision.to_dict() for decision in reference]
    passed = {d.index for d in decisions if d.passed}
    assert sorted(peer.captured_tx) == sorted(
        frame.data for frame in frames if frame.index in passed
    )
    metrics = dpdk_queue_metrics(port, peer, source, sink)
    assert metrics["dpdk_mq_mbuf_segments"] == 3
    assert metrics["dpdk_mq_segmented_frames"] == len(frames)
    assert metrics["dpdk_mq_frames_received"] == len(frames)
    assert metrics["dpdk_mq_frames_in_flight"] == 0
    assert metrics["dpdk_mq_mbufs_in_use"] == 0
    assert metrics["dpdk_mq_mbufs_allocated"] == metrics["dpdk_mq_mbufs_freed"]
    assert peer.segmented_frames == len(frames)
    assert source.exhausted


def test_dpdk_mq_cli_mbuf_segments(tmp_path, capsys):
    rules_path = tmp_path / "rules.yaml"
    rules_path.write_text(RULES, encoding="utf-8")
    frames = [
        _jumbo_frame(0, 80, b"P" * 100),
        _jumbo_frame(1, 23, b"D" * 100),
    ]
    pcap_path = tmp_path / "jumbo.pcap"
    pcap_path.write_bytes(
        pcapgen.pcap(
            [(frame.ts_sec, frame.ts_frac, frame.data) for frame in frames]
        )
    )
    json_args = [
        "dpdk-mq-replay",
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
    ]
    rc = main([*json_args, "--json", str(pcap_path)])
    doc = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert doc["dpdk_mq_mbuf_size"] == 64
    assert doc["dpdk_mq_mbuf_segments"] == 3
    assert doc["dpdk_mq_segmented_frames"] == 2
    assert doc["dpdk_mq_frames_received"] == 2
    assert doc["dpdk_mq_enforced_passed"] == 1
    assert doc["dpdk_mq_enforced_dropped"] == 1
    assert doc["dpdk_mq_mbufs_in_use"] == 0
    assert sum(q["segmented"] for q in doc["queues"]["rx"]) == 2

    rc = main([*json_args, str(pcap_path)])
    captured = capsys.readouterr()
    assert rc == 0
    dpdk_line = next(
        line
        for line in captured.out.splitlines()
        if line.startswith("DPDK-MQ: ")
    )
    assert dpdk_line.endswith(", 2 segmented")

    # Default single-segment mbufs reject jumbo frames with a clear error.
    rc = main(
        [
            "dpdk-mq-replay",
            "--rules",
            str(rules_path),
            "--mbuf-size",
            "64",
            str(pcap_path),
        ]
    )
    assert rc == 2
    assert "mbuf capacity" in capsys.readouterr().err
    with pytest.raises(SystemExit):
        main(
            [
                "dpdk-mq-replay",
                "--rules",
                str(rules_path),
                "--mbuf-segments",
                "0",
                str(pcap_path),
            ]
        )


def _run_dpdkqueue_plain(classifier, frames):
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


def _run_dpdkqueue_sharded(
    classifier,
    frames,
    *,
    slots=8,
    verdict_map=None,
    shim=None,
    generation=0,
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


def _prepopulate_shards(rss, frames, sharded_map, *, action, generation):
    for frame in frames:
        queue = rss.queue_for_frame(frame)
        sharded_map.put(
            queue,
            XdpVerdictEntry(
                action=int(action),
                frame=frame.index,
                generation=generation,
            ),
        )


def test_sharded_sink_matches_plain_sink_reference():
    ruleset = parse_rules_text(RULES)
    frames = _frames(count=2)
    plain = _run_dpdkqueue_plain(CpuBatchClassifier(ruleset), frames)
    sharded = _run_dpdkqueue_sharded(
        CpuBatchClassifier(ruleset), frames, slots=16
    )
    assert sorted(
        (decision.to_dict() for decision in sharded[0]),
        key=lambda entry: entry["index"],
    ) == sorted(
        (decision.to_dict() for decision in plain[0]),
        key=lambda entry: entry["index"],
    )
    assert sorted(sharded[4].captured_tx) == sorted(plain[4].captured_tx)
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
    ):
        assert sharded[3][key] == plain[3][key], key
    metrics = sharded[3]
    assert metrics["dpdk_mq_verdict_shards"] == 2
    assert metrics["dpdk_mq_verdict_slots_per_shard"] == 16
    assert metrics["dpdk_mq_verdict_map_slots"] == 32
    assert metrics["dpdk_mq_verdict_published"] == 10
    assert metrics["dpdk_mq_verdict_map_overwrites"] == 0
    assert metrics["dpdk_mq_verdict_invalid_decisions"] == 0
    assert metrics["dpdk_mq_verdict_fail_closed_drops"] == 0
    assert metrics["dpdk_mq_verdict_missing_verdicts"] == 0
    assert metrics["dpdk_mq_verdict_stale_verdicts"] == 0
    assert metrics["dpdk_mq_verdict_mismatched_verdicts"] == 0
    assert metrics["dpdk_mq_verdict_invalid_actions"] == 0
    assert metrics["dpdk_mq_verdict_missing_shards"] == 0
    assert sharded[5].pool.in_use == 0
    for key, value in plain[3].items():
        if key.startswith("dpdk_mq_verdict_"):
            assert value == 0, key


def test_sharded_sink_small_slots_count_overwrites_without_drops():
    ruleset = parse_rules_text(RULES)
    frames = _frames()
    sharded = _run_dpdkqueue_sharded(
        CpuBatchClassifier(ruleset), frames, slots=1
    )
    metrics = sharded[3]
    assert metrics["dpdk_mq_verdict_slots_per_shard"] == 1
    assert metrics["dpdk_mq_verdict_published"] == 5
    assert metrics["dpdk_mq_verdict_map_overwrites"] >= 3
    assert metrics["dpdk_mq_verdict_fail_closed_drops"] == 0
    assert metrics["dpdk_mq_verdict_mismatched_verdicts"] == 0
    assert metrics["dpdk_mq_enforced_passed"] == 3
    assert metrics["dpdk_mq_enforced_dropped"] == 2
    assert sharded[5].pool.in_use == 0


def test_sharded_sink_enforces_shim_fail_closed_results():
    ruleset = parse_rules_text(RULES)
    frames = _frames()
    rss = DpdkRss(2)

    # Shim over an unrelated map: every lookup is missing -> fail closed.
    publish_map = ShardedVerdictMap(2, slots=16)
    shim_map = ShardedVerdictMap(2, slots=16)
    run = _run_dpdkqueue_sharded(
        CpuBatchClassifier(ruleset),
        frames,
        verdict_map=publish_map,
        shim=ShardedActionShim(shim_map),
    )
    metrics = run[3]
    assert metrics["dpdk_mq_enforced_passed"] == 0
    assert metrics["dpdk_mq_enforced_dropped"] == 5
    assert metrics["dpdk_mq_verdict_published"] == 5
    assert metrics["dpdk_mq_verdict_fail_closed_drops"] == 5
    assert metrics["dpdk_mq_verdict_missing_verdicts"] == 5
    assert metrics["dpdk_mq_logged"] == 5
    assert metrics["dpdk_mq_marked"] == 0
    assert run[4].captured_tx == []
    assert run[5].pool.in_use == 0

    # Entries from an older generation are stale under the sink's generation.
    stale_map = ShardedVerdictMap(2, slots=16)
    _prepopulate_shards(
        rss, frames, stale_map, action=XdpAction.PASS, generation=0
    )
    stale = _run_dpdkqueue_sharded(
        CpuBatchClassifier(ruleset),
        frames,
        verdict_map=ShardedVerdictMap(2, slots=16),
        shim=ShardedActionShim(stale_map),
        generation=1,
    )
    assert stale[3]["dpdk_mq_enforced_passed"] == 0
    assert stale[3]["dpdk_mq_enforced_dropped"] == 5
    assert stale[3]["dpdk_mq_verdict_stale_verdicts"] == 5
    assert stale[3]["dpdk_mq_verdict_fail_closed_drops"] == 5
    assert stale[3]["dpdk_mq_logged"] == 5

    # Unsupported action codes fail closed instead of being enforced.
    invalid_map = ShardedVerdictMap(2, slots=16)
    _prepopulate_shards(
        rss, frames, invalid_map, action=XdpAction.TX, generation=1
    )
    invalid = _run_dpdkqueue_sharded(
        CpuBatchClassifier(ruleset),
        frames,
        verdict_map=ShardedVerdictMap(2, slots=16),
        shim=ShardedActionShim(invalid_map),
        generation=1,
    )
    assert invalid[3]["dpdk_mq_enforced_passed"] == 0
    assert invalid[3]["dpdk_mq_enforced_dropped"] == 5
    assert invalid[3]["dpdk_mq_verdict_invalid_actions"] == 5
    assert invalid[3]["dpdk_mq_verdict_fail_closed_drops"] == 5
    assert invalid[4].captured_tx == []
    assert invalid[5].pool.in_use == 0


def test_sharded_sink_invalid_decisions_and_unmatched():
    rss = DpdkRss(2, reta=[0, 1])
    port = DpdkQueuePort(
        mbuf_size=64,
        pool_size=8,
        rx_queues=2,
        rx_desc_size=4,
        tx_queues=2,
        tx_desc_size=4,
    )
    frames = [
        _frame_for_queue(rss, 0, 0),
        _frame_for_queue(rss, 1, 1),
    ]
    peer = DpdkQueuePeer(port, frames, rss=rss, capture_tx=True)
    source = DpdkQueueSource(port, peer)
    sharded_map = ShardedVerdictMap(2, slots=4)
    sink = DpdkQueueVerdictSink(source, verdict_map=sharded_map)
    got = source.receive(4)
    assert len(got) == 2
    sink.emit(
        LiveDecision(
            index=got[0].index,
            action="allow",
            log=False,
            mark=True,
            reason="rule",
        )
    )
    sink.emit(_decision(got[1].index, "pass"))
    sink.emit(_decision(999, "pass"))
    assert sink.invalid_decisions == 1
    assert sink.unmatched_decisions == 1
    assert sink.transmitted == 1
    assert sink.dropped_freed == 1
    assert sink.logged == 1
    assert sink.marked == 0
    metrics = sink.metrics()
    assert metrics["dpdk_mq_verdict_published"] == 2
    assert metrics["dpdk_mq_verdict_invalid_decisions"] == 1
    assert metrics["dpdk_mq_verdict_fail_closed_drops"] == 0
    entry = sharded_map.get(0, got[0].index)
    assert entry.action == int(XdpAction.DROP)
    assert entry.flags == VERDICT_FLAG_LOG
    while peer.poll_tx():
        pass
    assert port.pool.in_use == 0


def test_sharded_sink_validation():
    port = DpdkQueuePort(
        mbuf_size=64,
        pool_size=4,
        rx_queues=2,
        rx_desc_size=2,
        tx_queues=2,
        tx_desc_size=2,
    )
    peer = DpdkQueuePeer(port, [])
    source = DpdkQueueSource(port, peer)
    with pytest.raises(ValueError):
        DpdkQueueVerdictSink(source, generation=-1)
    with pytest.raises(ValueError):
        DpdkQueueVerdictSink(source, generation=True)
    with pytest.raises(ValueError):
        DpdkQueueVerdictSink(
            source, verdict_map=ShardedVerdictMap(3, slots=4)
        )
    good = ShardedVerdictMap(2, slots=4)
    with pytest.raises(ValueError):
        DpdkQueueVerdictSink(source, shim=ShardedActionShim(good))
    sink = DpdkQueueVerdictSink(source, verdict_map=good)
    assert sink.shim is not None
    assert sink.shim.verdict_map is good
    assert sink.generation == 0


def test_dpdk_mq_cli_sharded_verdict_map(tmp_path, capsys):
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
        "--rx-queues",
        "2",
        "--tx-queues",
        "2",
        "--rx-desc-size",
        "4",
        "--tx-desc-size",
        "4",
        "--verdict-map-slots",
        "8",
    ]
    rc = main(["dpdk-mq-replay", *common, "--json", str(pcap_path)])
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    doc = json.loads(captured.out)
    assert doc["dpdk_mq_verdict_shards"] == 2
    assert doc["dpdk_mq_verdict_slots_per_shard"] == 8
    assert doc["dpdk_mq_verdict_map_slots"] == 16
    assert doc["dpdk_mq_verdict_published"] == 5
    assert doc["dpdk_mq_verdict_map_overwrites"] == 0
    assert doc["dpdk_mq_verdict_invalid_decisions"] == 0
    assert doc["dpdk_mq_verdict_fail_closed_drops"] == 0
    assert doc["dpdk_mq_verdict_missing_verdicts"] == 0
    assert doc["dpdk_mq_verdict_stale_verdicts"] == 0
    assert doc["dpdk_mq_verdict_mismatched_verdicts"] == 0
    assert doc["dpdk_mq_verdict_invalid_actions"] == 0
    assert doc["dpdk_mq_verdict_missing_shards"] == 0
    assert doc["dpdk_mq_enforced_passed"] == 3
    assert doc["dpdk_mq_enforced_dropped"] == 2

    rc = main(
        [
            "dpdk-mq-replay",
            "--rules",
            str(rules_path),
            "--json",
            str(pcap_path),
        ]
    )
    off = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert off["dpdk_mq_enforced_passed"] == 3
    assert off["dpdk_mq_enforced_dropped"] == 2
    for key, value in off.items():
        if key.startswith("dpdk_mq_verdict_"):
            assert value == 0, key

    rc = main(["dpdk-mq-replay", *common, str(pcap_path)])
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    lines = captured.out.splitlines()
    mq_index = next(
        index
        for index, line in enumerate(lines)
        if line.startswith("DPDK-MQ: ")
    )
    assert lines[mq_index + 1] == (
        "Sharded verdict map: 2 shards x 8 slots, 5 published, "
        "0 overwrites, 0 invalid decisions, 0 fail-closed drops "
        "(0 missing, 0 stale, 0 mismatched, 0 invalid actions, "
        "0 missing shards)"
    )

    prometheus = tmp_path / "sharded.prom"
    rc = main(
        [
            "dpdk-mq-replay",
            *common,
            "--prometheus",
            str(prometheus),
            str(pcap_path),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    prom_text = prometheus.read_text(encoding="utf-8")
    assert (
        'firebreak_dpdk_mq_verdict_shards{engine="cpu-live"} 2'
        in prom_text
    )
    assert (
        'firebreak_dpdk_mq_verdict_published_total{engine="cpu-live"} 5'
        in prom_text
    )
    assert (
        'firebreak_dpdk_mq_verdict_missing_shards_total'
        '{engine="cpu-live"} 0' in prom_text
    )

    with pytest.raises(SystemExit):
        main(
            [
                "dpdk-mq-replay",
                "--rules",
                str(rules_path),
                "--verdict-map-slots",
                "0",
                str(pcap_path),
            ]
        )
