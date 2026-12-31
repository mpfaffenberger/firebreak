"""Tests for the multi-queue DPDK RSS port model (firebreak.dpdkqueue)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from firebreak.cli import main
from firebreak.dpdkqueue import (
    DEFAULT_NUM_QUEUES,
    DEFAULT_RETA_SIZE,
    DEFAULT_RSS_KEY,
    RSS_KEY_LENGTH,
    DpdkQueuePeer,
    DpdkQueuePort,
    DpdkQueueSource,
    DpdkQueueVerdictSink,
    RssConfig,
    dpdk_mq_metrics,
    dpdk_mq_queue_stats,
    toeplitz_hash,
)
from firebreak.dpdk import DpdkDescriptor, pump_dpdk
from firebreak.ingest import IngestLoop
from firebreak.livepath import (
    CpuBatchClassifier,
    LiveDecision,
    LivePath,
    run_live,
)
from firebreak.pcap import RawFrame
from firebreak.rules import parse_rules_text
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


def _web_frame(dport: int = 80, sport: int = 40000) -> bytes:
    return pcapgen.ethernet(
        pcapgen.ipv4("10.0.0.1", "10.0.0.2", 6, pcapgen.tcp(sport, dport))
    )


def _frames(count: int = 1) -> list[RawFrame]:
    base = [
        _web_frame(80, 40000),
        _web_frame(23, 40000),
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


def _steered_frames(
    port: DpdkQueuePort, per_queue: int
) -> list[tuple[int, bytes]]:
    """Build ``(expected_queue, data)`` frames covering every RX queue."""
    selected: list[list[bytes]] = [[] for _ in range(port.num_queues)]
    port_number = 1
    while any(len(bucket) < per_queue for bucket in selected):
        if port_number > 10000:
            raise AssertionError("could not find frames for every queue")
        data = _web_frame(port_number)
        queue, hashed = port.rss.queue_for_frame(data)
        assert hashed
        if len(selected[queue]) < per_queue:
            selected[queue].append(data)
        port_number += 1
    frames: list[tuple[int, bytes]] = []
    for offset in range(per_queue):
        for queue in range(port.num_queues):
            frames.append((queue, selected[queue][offset]))
    return frames


def _decision(index: int, action: str, rule: str | None = None) -> LiveDecision:
    return LiveDecision(index=index, action=action, rule=rule, reason="rule")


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


def test_defaults():
    assert DEFAULT_NUM_QUEUES == 2
    assert DEFAULT_RETA_SIZE == 64
    assert RSS_KEY_LENGTH == 40
    assert len(DEFAULT_RSS_KEY) == 40


def test_toeplitz_hash_vectors_and_validation():
    zero_key = bytes(40)
    assert toeplitz_hash(zero_key, bytes(13)) == 0
    msb_key = b"\x80" + bytes(39)
    assert toeplitz_hash(msb_key, b"\x80" + bytes(12)) == 0x80000000
    # Only key bit 0 is set, so any later data bit has an all-zero window.
    assert toeplitz_hash(msb_key, b"\x40" + bytes(12)) == 0
    assert toeplitz_hash(b"\x40" + bytes(39), b"\x40" + bytes(12)) == 0x80000000
    late_key = bytes((0, 0x80)) + bytes(38)
    assert toeplitz_hash(late_key, bytes((0, 0x80)) + bytes(11)) == 0x80000000
    # XOR of two set data bits is the XOR of their key windows: key bits 0
    # and 1 set, data bits 0 and 1 set -> 0xC0000000 ^ 0x80000000.
    both_key = b"\xC0" + bytes(39)
    assert toeplitz_hash(both_key, b"\xC0" + bytes(12)) == 0x40000000
    tuple_bytes = bytes.fromhex("0a0000010a0000029c40005006")
    assert toeplitz_hash(DEFAULT_RSS_KEY, tuple_bytes) == 0xB03D1C15
    with pytest.raises(ValueError):
        toeplitz_hash(bytes(39), tuple_bytes)
    assert toeplitz_hash(DEFAULT_RSS_KEY, bytes(36)) == 0
    with pytest.raises(ValueError):
        toeplitz_hash(DEFAULT_RSS_KEY, bytes(37))


def test_rss_config_flow_hash_and_reta():
    rss = RssConfig(num_queues=4, reta=[3, 2, 1, 0], reta_size=4)
    assert rss.queue_for_hash(0) == 3
    assert rss.queue_for_hash(1) == 2
    assert rss.queue_for_hash(5) == 2
    assert rss.queue_for_hash(7) == 0

    default = RssConfig(num_queues=2, reta_size=8)
    assert default.reta == (0, 1, 0, 1, 0, 1, 0, 1)

    a = default.flow_hash(0x0A000001, 0x0A000002, 40000, 80, 6)
    b = default.flow_hash(0x0A000001, 0x0A000002, 40000, 81, 6)
    assert a != b
    assert a == default.flow_hash(0x0A000001, 0x0A000002, 40000, 80, 6)
    # Absent ports hash as 0.
    assert default.flow_hash(
        0x0A000001, 0x0A000002, None, None, 1
    ) == default.flow_hash(0x0A000001, 0x0A000002, 0, 0, 1)

    with pytest.raises(ValueError):
        RssConfig(num_queues=2, key=bytes(39))
    with pytest.raises(ValueError):
        RssConfig(num_queues=2, reta_size=3)
    with pytest.raises(ValueError):
        RssConfig(num_queues=2, reta=[0, 1, 2, 0], reta_size=4)
    with pytest.raises(ValueError):
        RssConfig(num_queues=2, reta=[0, 1], reta_size=4)
    with pytest.raises(ValueError):
        RssConfig(num_queues=0)


def test_queue_for_frame_hashes_ipv4_and_falls_back():
    rss = RssConfig(num_queues=2, reta=[1, 1, 1, 1], reta_size=4)
    data = _web_frame(80)
    queue, hashed = rss.queue_for_frame(data)
    assert hashed
    assert queue == 1
    icmp = pcapgen.ethernet(
        pcapgen.ipv4("10.0.0.1", "10.0.0.2", 1, pcapgen.icmp())
    )
    assert rss.queue_for_frame(icmp)[1]
    arp = pcapgen.ethernet(b"\x00" * 28, ethertype=0x0806)
    assert rss.queue_for_frame(arp) == (0, False)
    assert rss.queue_for_frame(b"\x00" * 8) == (0, False)
    # The fallback queue is always 0, even when RETA never maps to queue 0.
    rss_one = RssConfig(
        num_queues=2, reta=[1, 1, 1, 1], reta_size=4
    )
    assert rss_one.queue_for_frame(arp) == (0, False)


def test_port_validation_and_rings():
    port = DpdkQueuePort(
        num_queues=2,
        mbuf_size=256,
        pool_size=8,
        rx_desc_size=4,
        tx_desc_size=4,
    )
    assert port.num_queues == 2
    assert [rx.name for rx in port.rx_queues] == ["rx0", "rx1"]
    assert [tx.name for tx in port.tx_queues] == ["tx0", "tx1"]
    assert port.tx_queue_map == (0, 1)
    assert port.tx_queue_for(0) == 0
    assert port.tx_queue_for(1) == 1
    assert port.rx_ring(1) is port.rx_queues[1]
    assert port.tx_ring(0) is port.tx_queues[0]

    swapped = DpdkQueuePort(
        num_queues=2, pool_size=8, tx_queue_map=(1, 0)
    )
    assert swapped.tx_queue_for(0) == 1
    assert swapped.tx_queue_for(1) == 0

    with pytest.raises(ValueError):
        DpdkQueuePort(num_queues=2, tx_queue_map=(0, 0, 1))
    with pytest.raises(ValueError):
        DpdkQueuePort(num_queues=2, tx_queue_map=(0, 2))
    with pytest.raises(ValueError):
        DpdkQueuePort(num_queues=2, rx_desc_size=3)
    with pytest.raises(ValueError):
        DpdkQueuePort(num_queues=2, reta_size=3)
    with pytest.raises(ValueError):
        DpdkQueuePort(num_queues=2, reta=[0, 1, 2, 0], reta_size=4)
    with pytest.raises(IndexError):
        port.rx_ring(2)
    with pytest.raises(IndexError):
        port.rx_burst(1, 2)
    with pytest.raises(IndexError):
        port.tx_burst([], -1)

    # Refill draws from the shared pool into one queue's ring only.
    assert port.refill_rx(3, 1) == 3
    assert port.rx_queues[1].free == 1
    assert port.rx_queues[0].free == 4
    assert port.pool.in_use == 3
    assert port.refill_rx(4, 0) == 4
    assert port.pool.in_use == 7
    assert port.refill_shortfalls == 0

    short_port = DpdkQueuePort(
        num_queues=2, mbuf_size=256, pool_size=2, rx_desc_size=4
    )
    assert short_port.refill_rx(4, 1) == 2
    assert short_port.refill_shortfalls == 2
    assert short_port.rx_queues[1].free == 2
    assert short_port.rx_queues[0].free == 4
    assert short_port.refill_rx(1, 0) == 0
    assert short_port.refill_shortfalls == 3

    tx_port = DpdkQueuePort(num_queues=2, mbuf_size=256, pool_size=4)
    mbuf = tx_port.pool.alloc()
    assert mbuf == 0
    length = tx_port.pool.write(mbuf, b"hello")
    descriptor = DpdkDescriptor(mbuf, length)
    assert tx_port.tx_burst([descriptor], 1) == 1
    assert tx_port.tx_queues[1].dequeue(1) == [descriptor]
    with pytest.raises(ValueError):
        tx_port.tx_burst([DpdkDescriptor(1, 5)], 0)
    with pytest.raises(IndexError):
        tx_port.tx_burst([DpdkDescriptor(99, 5)], 0)


def test_peer_steers_and_delivers_per_queue():
    port = DpdkQueuePort(
        num_queues=2,
        mbuf_size=256,
        pool_size=16,
        rx_desc_size=8,
        tx_desc_size=8,
        reta=[0, 1, 0, 1],
        reta_size=4,
    )
    steered_frames = _steered_frames(port, per_queue=2)
    frames = [
        _raw_frame(data, index)
        for index, (_, data) in enumerate(steered_frames)
    ]
    expected = [queue for queue, _ in steered_frames]
    expected_counts = [expected.count(0), expected.count(1)]
    peer = DpdkQueuePeer(port, frames)
    assert peer.steered == expected_counts
    assert peer.frames_pending == len(frames)
    assert peer.pending_for_queue(0) == expected_counts[0]
    assert peer.rss_fallbacks == 0
    delivered = peer.deliver()
    assert delivered == len(frames)
    assert peer.delivered_by_queue == expected_counts
    assert peer.frames_pending == 0
    source = DpdkQueueSource(port, peer)
    received = source.receive(16)
    assert len(received) == len(frames)
    assert source.received_by_queue == expected_counts
    assert {frame.index for frame in received} == set(range(len(frames)))
    assert source.exhausted


def test_peer_counts_rss_fallback_frames():
    port = DpdkQueuePort(
        num_queues=2,
        mbuf_size=256,
        pool_size=8,
        rx_desc_size=4,
        tx_desc_size=4,
        reta=[1, 1, 1, 1],
        reta_size=4,
    )
    arp = pcapgen.ethernet(b"\x00" * 28, ethertype=0x0806)
    frames = [
        _raw_frame(arp, 0),
        _raw_frame(_web_frame(80), 1),
        _raw_frame(b"\x00" * 4, 2),
    ]
    peer = DpdkQueuePeer(port, frames)
    assert peer.rss_fallbacks == 2
    assert peer.steered == [2, 1]
    source = DpdkQueueSource(port, peer)
    sink = DpdkQueueVerdictSink(source)
    metrics = dpdk_mq_metrics(port, peer, source, sink)
    assert metrics["dpdk_mq_rss_fallbacks"] == 2


def test_peer_offer_rejects_oversized_frame():
    port = DpdkQueuePort(num_queues=2, mbuf_size=32, pool_size=4)
    peer = DpdkQueuePeer(port)
    with pytest.raises(ValueError):
        peer.offer(_raw_frame(b"x" * 64, 0))


def test_source_round_robin_across_queues():
    port = DpdkQueuePort(
        num_queues=2,
        mbuf_size=256,
        pool_size=32,
        rx_desc_size=8,
        tx_desc_size=8,
    )
    steered_frames = _steered_frames(port, per_queue=3)
    frames = [
        _raw_frame(data, index)
        for index, (_, data) in enumerate(steered_frames)
    ]
    # Arrival order alternates queues; round-robin pulls preserve that order.
    expected_queues = [queue for queue, _ in steered_frames]
    peer = DpdkQueuePeer(port, frames)
    source = DpdkQueueSource(port, peer)
    first = source.receive(4)
    assert len(first) == 4
    assert source.received_by_queue == [2, 2]
    second = source.receive(16)
    assert len(second) == 2
    assert source.received_by_queue == [3, 3]
    assert [f.index for f in first + second] == list(range(len(frames)))
    in_flight_queues = [
        source.take_in_flight(index)[2] for index in range(len(frames))
    ]
    assert in_flight_queues == expected_queues
    assert source.exhausted


def test_peer_rx_stall_is_per_queue():
    port = DpdkQueuePort(
        num_queues=2,
        mbuf_size=256,
        pool_size=16,
        rx_desc_size=2,
        tx_desc_size=4,
    )
    steered_frames = _steered_frames(port, per_queue=3)
    q0_frames = [data for queue, data in steered_frames if queue == 0]
    q1_frames = [data for queue, data in steered_frames if queue == 1][:2]
    ordered = [(0, data) for data in q0_frames] + [
        (1, data) for data in q1_frames
    ]
    frames = [
        _raw_frame(data, index)
        for index, (_, data) in enumerate(ordered)
    ]
    peer = DpdkQueuePeer(port, frames)
    delivered = peer.deliver()
    # Queue 0's 2-slot RX ring fills and its third frame is missed while
    # queue 1 still fills both of its slots in the same deliver pass.
    assert delivered == 4
    assert peer.delivered_by_queue == [2, 2]
    assert peer.rx_missed == 1
    assert peer.rx_missed_by_queue == [1, 0]
    assert peer.pending_for_queue(0) == 1
    assert peer.pending_for_queue(1) == 0
    # Consuming queue 0's ready descriptors frees ring slots, so the stalled
    # queue accepts its remaining frame without involving queue 1.
    descriptors = port.rx_burst(2, 0)
    assert len(descriptors) == 2
    for descriptor in descriptors:
        peer.take_rx_metadata(descriptor.mbuf)
        port.pool.free(descriptor.mbuf)
    assert peer.deliver() == 1
    assert peer.delivered_by_queue == [3, 2]
    assert peer.frames_pending == 0
    assert peer.rx_missed_by_queue == [1, 0]


def test_shared_pool_exhaustion_recovers():
    port = DpdkQueuePort(
        num_queues=2,
        mbuf_size=256,
        pool_size=2,
        rx_desc_size=2,
        tx_desc_size=2,
    )
    steered_frames = _steered_frames(port, per_queue=2)
    frames = [
        _raw_frame(data, index)
        for index, (_, data) in enumerate(steered_frames)
    ]
    peer = DpdkQueuePeer(port, frames)
    delivered = peer.deliver()
    assert delivered == 2
    assert peer.delivered_by_queue == [1, 1]
    assert peer.frames_pending == 2
    assert port.pool.free_mbufs == 0
    assert peer.rx_nombuf == 1
    assert port.refill_shortfalls >= 1
    # Draining one in-flight mbuf back to the pool lets delivery continue.
    descriptors = port.rx_burst(1, 0)
    peer.take_rx_metadata(descriptors[0].mbuf)
    port.pool.free(descriptors[0].mbuf)
    assert peer.deliver() == 1
    assert peer.frames_pending == 1
    descriptors = port.rx_burst(1, 1)
    peer.take_rx_metadata(descriptors[0].mbuf)
    port.pool.free(descriptors[0].mbuf)
    assert peer.deliver() == 1
    assert peer.frames_pending == 0
    assert peer.delivered_by_queue == [2, 2]


def test_source_synthetic_metadata_and_duplicate_index():
    port = DpdkQueuePort(
        num_queues=2,
        mbuf_size=256,
        pool_size=8,
        rx_desc_size=4,
        tx_desc_size=4,
    )
    peer = DpdkQueuePeer(port, _frames()[:2])
    source = DpdkQueueSource(port, peer)
    peer.deliver()
    peer._rx_meta.clear()
    received = source.receive(8)
    assert len(received) == 2
    assert source.synthetic_metadata == 2
    assert [frame.index for frame in received] == [0, 1]

    duplicate_port = DpdkQueuePort(
        num_queues=2, mbuf_size=256, pool_size=8, rx_desc_size=4
    )
    frame = _raw_frame(_web_frame(80), 0)
    duplicate_peer = DpdkQueuePeer(duplicate_port, [frame, frame])
    duplicate_source = DpdkQueueSource(duplicate_port, duplicate_peer)
    with pytest.raises(ValueError):
        duplicate_source.receive(4)


def test_sink_queue_affine_tx_and_ownership():
    port = DpdkQueuePort(
        num_queues=2,
        mbuf_size=256,
        pool_size=16,
        rx_desc_size=8,
        tx_desc_size=8,
        tx_queue_map=(1, 0),
    )
    steered_frames = _steered_frames(port, per_queue=2)
    frames = [
        _raw_frame(data, index)
        for index, (_, data) in enumerate(steered_frames)
    ]
    rx_queue_by_index = {
        index: queue for index, (queue, _) in enumerate(steered_frames)
    }
    peer = DpdkQueuePeer(port, frames, capture_tx=True)
    source = DpdkQueueSource(port, peer)
    sink = DpdkQueueVerdictSink(source)
    received = source.receive(16)
    assert len(received) == len(frames)
    actions = {
        0: "pass",
        1: "drop",
        2: "pass",
        3: "pass",
    }
    for frame in received:
        decision = _decision(frame.index, actions[frame.index], "rule")
        sink.emit(decision)
    sink.emit(LiveDecision(index=99, action="pass", rule="x", log=True, mark=True))

    assert sink.transmitted == 3
    assert sink.dropped_freed == 1
    assert sink.tx_full_drops == 0
    assert sink.unmatched_decisions == 1
    assert sink.logged == 0
    assert sink.marked == 0
    assert sink.transmitted_by_queue[0] + sink.transmitted_by_queue[1] == 3
    expected_tx = {0: [], 1: []}
    for frame in frames:
        if actions[frame.index] != "pass":
            continue
        tx_queue = port.tx_queue_for(rx_queue_by_index[frame.index])
        expected_tx[tx_queue].append(frame.data)
    peer.poll_tx()
    assert peer.captured_tx_by_queue[0] == expected_tx[0]
    assert peer.captured_tx_by_queue[1] == expected_tx[1]
    assert sorted(peer.captured_tx) == sorted(
        frame.data for frame in frames if actions[frame.index] == "pass"
    )
    assert port.pool.in_use == 0
    assert port.pool.free_mbufs == 16
    stats = dpdk_mq_queue_stats(port, peer, source, sink)
    assert sum(entry["received"] for entry in stats) == len(frames)
    assert sum(entry["transmitted"] for entry in stats) == 3
    assert sum(entry["dropped"] for entry in stats) == 1
    assert [entry["tx_queue"] for entry in stats] == [1, 0]


def test_sink_log_mark_and_unmatched_counters():
    port = DpdkQueuePort(
        num_queues=2, mbuf_size=256, pool_size=4, rx_desc_size=2, tx_desc_size=1
    )
    frames = _frames()[:2]
    peer = DpdkQueuePeer(port, frames)
    source = DpdkQueueSource(port, peer)
    sink = DpdkQueueVerdictSink(source)
    received = source.receive(8)
    assert len(received) == 2
    sink.emit(LiveDecision(index=0, action="pass", log=True, mark=True))
    sink.emit(_decision(1, "drop"))
    assert sink.transmitted == 1
    assert sink.logged == 1
    assert sink.marked == 1
    assert sink.unmatched_decisions == 0
    peer.poll_tx()
    assert port.pool.in_use == 0


def test_sink_tx_full_drains_and_retries():
    port = DpdkQueuePort(
        num_queues=2,
        mbuf_size=256,
        pool_size=4,
        rx_desc_size=2,
        tx_desc_size=1,
        reta=[0, 0, 0, 0],
        reta_size=4,
    )
    frames = _frames()[:2]
    peer = DpdkQueuePeer(port, frames, capture_tx=True)
    source = DpdkQueueSource(port, peer)
    sink = DpdkQueueVerdictSink(source)
    received = source.receive(8)
    assert len(received) == 2
    sink.emit(_decision(0, "pass", "allow"))
    sink.emit(_decision(1, "pass", "allow"))
    assert sink.transmitted == 2
    assert sink.tx_full_drops == 0
    assert any(tx.short_bursts >= 1 for tx in port.tx_queues)
    assert peer.tx_consumed >= 1
    peer.poll_tx()
    assert sorted(peer.captured_tx) == sorted(
        frame.data for frame in frames
    )
    assert port.pool.in_use == 0


def test_sink_tx_full_fails_closed_and_frees_mbuf(monkeypatch):
    port = DpdkQueuePort(
        num_queues=2, mbuf_size=256, pool_size=4, rx_desc_size=2, tx_desc_size=1
    )
    steered_frames = _steered_frames(port, per_queue=2)
    frames = [
        _raw_frame(data, index)
        for index, (_, data) in enumerate(steered_frames)
    ]
    peer = DpdkQueuePeer(port, frames, capture_tx=True)
    source = DpdkQueueSource(port, peer)
    sink = DpdkQueueVerdictSink(source)
    received = source.receive(8)
    assert len(received) == 4
    # Keep all queue-0 frames and fill its mapped TX queue 0 (size 1).
    first = next(frame for frame in received if frame.index == 0)
    second = next(frame for frame in received if frame.index == 2)
    third = next(frame for frame in received if frame.index == 1)
    sink.emit(_decision(first.index, "pass", "allow"))
    monkeypatch.setattr(peer, "poll_tx", lambda max_frames=None: 0)
    sink.emit(_decision(second.index, "pass", "allow"))
    assert sink.transmitted == 1
    assert sink.tx_full_drops == 1
    assert sink.tx_full_drops_by_queue[0] == 1
    assert port.tx_queues[0].available == 1
    assert sink.metrics()["dpdk_mq_tx_full_drops"] == 1
    # A frame from queue 1 uses TX queue 1, which is empty: it transmits even
    # though TX queue 0 is full.
    sink.emit(_decision(third.index, "pass", "allow"))
    assert sink.transmitted == 2
    assert sink.tx_full_drops == 1
    assert port.tx_queues[1].available == 1
    assert port.tx_queues[0].available == 1


def test_sink_tx_full_is_queue_affine():
    port = DpdkQueuePort(
        num_queues=2,
        mbuf_size=256,
        pool_size=8,
        rx_desc_size=4,
        tx_desc_size=1,
        tx_queue_map=(0, 1),
    )
    steered_frames = _steered_frames(port, per_queue=2)
    frames = [
        _raw_frame(data, index)
        for index, (_, data) in enumerate(steered_frames)
    ]
    peer = DpdkQueuePeer(port, frames, capture_tx=True)
    source = DpdkQueueSource(port, peer)
    sink = DpdkQueueVerdictSink(source)
    received = source.receive(8)
    assert len(received) == 4
    # Fill TX queue 1 (mapped from RX queue 1) without draining the peer.
    rx1_frame = next(
        frame for frame in received if frame.index == 1
    )
    rx0_frame = next(
        frame for frame in received if frame.index == 0
    )
    sink.emit(_decision(rx1_frame.index, "pass"))
    assert port.tx_queues[1].available == 1
    assert port.tx_queues[0].available == 0
    # The queue-0 pass frame goes to TX queue 0 and does not disturb TX 1.
    sink.emit(_decision(rx0_frame.index, "pass"))
    assert sink.transmitted == 2
    assert sink.tx_full_drops == 0
    assert port.tx_queues[0].available == 1
    assert port.tx_queues[1].available == 1
    # Draining only TX queue 1 leaves TX queue 0 queued.
    assert peer.poll_tx(queue=1) == 1
    assert port.tx_queues[0].available == 1
    assert port.tx_queues[1].available == 0
    assert peer.poll_tx(queue=0) == 1
    assert port.tx_queues[0].available == 0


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
def test_dpdk_mq_pipeline_matches_live_reference(
    pool_size, rx_desc_size, tx_desc_size, ring_capacity, batch_size
):
    ruleset = parse_rules_text(RULES)
    frames = _frames(count=2)
    ref_path = LivePath(CpuBatchClassifier(ruleset))
    reference = run_live(ref_path, frames, batch_size=batch_size)

    port = DpdkQueuePort(
        num_queues=2,
        mbuf_size=256,
        pool_size=pool_size,
        rx_desc_size=rx_desc_size,
        tx_desc_size=tx_desc_size,
        reta_size=4,
        reta=[0, 1, 0, 1],
    )
    peer = DpdkQueuePeer(port, frames, capture_tx=True)
    source = DpdkQueueSource(port, peer)
    sink = DpdkQueueVerdictSink(source)
    path = LivePath(CpuBatchClassifier(ruleset))
    loop = IngestLoop(
        source,
        path,
        ring_capacity=ring_capacity,
        batch_size=batch_size,
        sink=sink,
    )
    decisions = pump_dpdk(loop, source)

    assert sorted(d.index for d in decisions) == list(range(len(frames)))
    assert {d.index: d.to_dict() for d in decisions} == {
        d.index: d.to_dict() for d in reference
    }

    passed = {d.index for d in reference if d.passed}
    rx_queue_by_index = {
        frame.index: port.rss.queue_for_frame(frame.data)[0]
        for frame in frames
    }
    expected_tx: dict[int, list[bytes]] = {0: [], 1: []}
    expected_fallbacks = 0
    for frame in frames:
        queue, hashed = port.rss.queue_for_frame(frame.data)
        if not hashed:
            expected_fallbacks += 1
        if frame.index not in passed:
            continue
        tx_queue = port.tx_queue_for(queue)
        expected_tx[tx_queue].append(frame.data)
    assert peer.captured_tx_by_queue[0] == expected_tx[0]
    assert peer.captured_tx_by_queue[1] == expected_tx[1]
    assert len(peer.captured_tx) == len(passed)

    metrics = dpdk_mq_metrics(port, peer, source, sink)
    assert metrics["dpdk_mq_num_queues"] == 2
    assert metrics["dpdk_mq_frames_received"] == len(frames)
    assert metrics["dpdk_mq_frames_in_flight"] == 0
    assert metrics["dpdk_mq_unmatched_decisions"] == 0
    assert metrics["dpdk_mq_tx_full_drops"] == 0
    assert metrics["dpdk_mq_peer_pending"] == 0
    assert metrics["dpdk_mq_peer_delivered"] == len(frames)
    assert metrics["dpdk_mq_rss_fallbacks"] == expected_fallbacks
    assert metrics["dpdk_mq_enforced_passed"] == path.metrics()["passed"]
    assert metrics["dpdk_mq_enforced_dropped"] == path.metrics()["dropped"]
    assert metrics["dpdk_mq_peer_tx_consumed"] == path.metrics()["passed"]
    assert metrics["dpdk_mq_mbufs_in_use"] == 0
    assert metrics["dpdk_mq_mbufs_free"] == pool_size
    assert metrics["dpdk_mq_mbufs_allocated"] == metrics["dpdk_mq_mbufs_freed"]
    for rx in port.rx_queues:
        assert rx.available == 0
        assert rx.ready == 0
    for tx in port.tx_queues:
        assert tx.available == 0
    per_queue = metrics["dpdk_mq_per_queue"]
    assert [entry["queue"] for entry in per_queue] == [0, 1]
    assert sum(entry["steered"] for entry in per_queue) == len(frames)
    assert sum(entry["received"] for entry in per_queue) == len(frames)
    assert sum(entry["transmitted"] for entry in per_queue) == len(passed)
    assert (
        sum(entry["transmitted"] for entry in per_queue)
        == metrics["dpdk_mq_enforced_passed"]
    )
    assert (
        sum(entry["dropped"] for entry in per_queue)
        == metrics["dpdk_mq_enforced_dropped"]
    )
    assert sum(entry["tx_full_drops"] for entry in per_queue) == 0
    expected_steered = [0, 0]
    for frame in frames:
        queue, _ = port.rss.queue_for_frame(frame.data)
        expected_steered[queue] += 1
    assert [entry["steered"] for entry in per_queue] == expected_steered
    assert rx_queue_by_index.keys() == {frame.index for frame in frames}


def test_dpdk_mq_pipeline_queue_affine_tx_map_swap():
    ruleset = parse_rules_text(RULES)
    frames = _frames(count=2)
    port = DpdkQueuePort(
        num_queues=2,
        mbuf_size=256,
        pool_size=32,
        rx_desc_size=8,
        tx_desc_size=8,
        reta_size=4,
        reta=[0, 1, 0, 1],
        tx_queue_map=(1, 0),
    )
    peer = DpdkQueuePeer(port, frames, capture_tx=True)
    source = DpdkQueueSource(port, peer)
    sink = DpdkQueueVerdictSink(source)
    path = LivePath(CpuBatchClassifier(ruleset))
    loop = IngestLoop(
        source, path, ring_capacity=8, batch_size=3, sink=sink
    )
    decisions = pump_dpdk(loop, source)
    passed = {d.index for d in decisions if d.passed}
    expected_tx: dict[int, list[bytes]] = {0: [], 1: []}
    for frame in frames:
        if frame.index not in passed:
            continue
        queue, _ = port.rss.queue_for_frame(frame.data)
        expected_tx[port.tx_queue_for(queue)].append(frame.data)
    assert peer.captured_tx_by_queue[0] == expected_tx[0]
    assert peer.captured_tx_by_queue[1] == expected_tx[1]
    per_queue = dpdk_mq_metrics(port, peer, source, sink)[
        "dpdk_mq_per_queue"
    ]
    assert [entry["tx_queue"] for entry in per_queue] == [1, 0]
    assert port.pool.in_use == 0
    assert port.pool.allocated == port.pool.freed


def test_dpdk_mq_pipeline_empty_pcap():
    ruleset = parse_rules_text(RULES)
    port = DpdkQueuePort(
        num_queues=2, mbuf_size=256, pool_size=4, rx_desc_size=2, tx_desc_size=2
    )
    peer = DpdkQueuePeer(port, [])
    source = DpdkQueueSource(port, peer)
    sink = DpdkQueueVerdictSink(source)
    path = LivePath(CpuBatchClassifier(ruleset))
    loop = IngestLoop(source, path, ring_capacity=4, batch_size=2, sink=sink)
    assert source.exhausted
    assert pump_dpdk(loop, source) == []
    metrics = dpdk_mq_metrics(port, peer, source, sink)
    assert metrics["dpdk_mq_frames_received"] == 0
    assert metrics["dpdk_mq_mbufs_in_use"] == 0
    assert metrics["dpdk_mq_rss_fallbacks"] == 0
    assert len(metrics["dpdk_mq_per_queue"]) == 2
    assert path.metrics()["batches"] == 0


def test_dpdk_mq_cli_text(tmp_path, capsys):
    rules_path, pcap_path = _write_cli_fixtures(tmp_path)
    rc = main(
        [
            "dpdk-mq-replay",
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
    assert len([line for line in lines if line[:1].isdigit()]) == 5
    assert any(line.startswith("Ring: capacity 4, 5 enqueued") for line in lines)
    assert any(
        line.startswith("DPDK-MQ: 5 received, 3 transmitted, 2 dropped")
        for line in lines
    )
    assert any(line.startswith("DPDK-MQ queue 0 -> tx 0:") for line in lines)
    assert any(line.startswith("DPDK-MQ queue 1 -> tx 1:") for line in lines)
    assert "1 RSS fallbacks" in captured.out
    assert "0 of 256 x 256-byte mbufs in use" in captured.out


def test_dpdk_mq_cli_json(tmp_path, capsys):
    rules_path, pcap_path = _write_cli_fixtures(tmp_path)
    rc = main(
        [
            "dpdk-mq-replay",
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
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    doc = json.loads(captured.out)
    assert doc["engine"] == "cpu-live"
    assert doc["gpu"] is None
    assert doc["num_queues"] == 2
    assert doc["dpdk_mq_num_queues"] == 2
    assert doc["dpdk_mq_reta_size"] == 4
    assert doc["dpdk_mq_frames_received"] == 5
    assert doc["dpdk_mq_enforced_passed"] == 3
    assert doc["dpdk_mq_enforced_dropped"] == 2
    assert doc["dpdk_mq_tx_full_drops"] == 0
    assert doc["dpdk_mq_rss_fallbacks"] == 1
    assert doc["dpdk_mq_mbufs_in_use"] == 0
    assert doc["dpdk_mq_mbufs_allocated"] == doc["dpdk_mq_mbufs_freed"]
    assert doc["ring_enqueued"] == 5
    assert doc["packets"] == 5
    assert len(doc["decisions"]) == 5
    per_queue = doc["dpdk_mq_per_queue"]
    assert len(per_queue) == 2
    assert sum(entry["received"] for entry in per_queue) == 5
    assert sum(entry["steered"] for entry in per_queue) == 5
    assert sum(entry["transmitted"] for entry in per_queue) == 3
    assert sum(entry["dropped"] for entry in per_queue) == 2
    for entry in per_queue:
        for key in (
            "queue",
            "tx_queue",
            "steered",
            "received",
            "transmitted",
            "dropped",
            "tx_full_drops",
            "rx_ready",
            "rx_refilled",
            "rx_consumed",
            "rx_burst_packets",
            "peer_delivered",
            "rx_missed",
            "tx_enqueued",
            "tx_dequeued",
            "tx_short_bursts",
            "tx_full_events",
            "tx_burst_packets",
            "peer_tx_consumed",
        ):
            assert key in entry
        assert entry["rx_ready"] == 0
        assert entry["peer_delivered"] == entry["received"]


def test_dpdk_mq_cli_errors(tmp_path, capsys):
    rules_path, pcap_path = _write_cli_fixtures(tmp_path)
    bad_rules = tmp_path / "bad.yaml"
    bad_rules.write_text("version: 1\n", encoding="utf-8")
    rc = main(["dpdk-mq-replay", "--rules", str(bad_rules), str(pcap_path)])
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
            "--reta-size",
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
                "--num-queues",
                "0",
                str(pcap_path),
            ]
        )
