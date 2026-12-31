"""Tests for the AF_XDP UMEM and descriptor ring model (firebreak.xdp)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from firebreak.cli import main
from firebreak.ingest import IngestLoop
from firebreak.livepath import (
    CpuBatchClassifier,
    LiveDecision,
    LivePath,
    run_live,
)
from firebreak.pcap import RawFrame
from firebreak.rules import parse_rules_text
from firebreak.xdp import (
    DEFAULT_CHUNK_COUNT,
    DEFAULT_CHUNK_SIZE,
    DEFAULT_RX_RING_SIZE,
    DEFAULT_TX_RING_SIZE,
    Umem,
    XdpDescriptor,
    XdpPeer,
    XdpRing,
    XdpSocket,
    XdpSource,
    XdpVerdictSink,
    pump_xdp,
    xdp_metrics,
)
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


def test_defaults():
    assert DEFAULT_CHUNK_SIZE == 2048
    assert DEFAULT_CHUNK_COUNT == 256
    assert DEFAULT_RX_RING_SIZE == 64
    assert DEFAULT_TX_RING_SIZE == 64


def test_ring_reserve_write_submit_peek_read_release():
    ring = XdpRing(4, "test")
    assert ring.free == 4
    assert ring.available == 0
    start = ring.reserve(2)
    assert start == 0
    assert ring.free == 2
    assert ring.available == 0
    ring.write(start, [10, 11])
    ring.submit(2)
    assert ring.producer == 2
    assert ring.available == 2
    assert ring.entries_produced == 2
    peek_start, count = ring.peek(5)
    assert (peek_start, count) == (0, 2)
    assert ring.available == 0
    assert ring.read(peek_start, count) == [10, 11]
    ring.release(count)
    assert ring.consumer == 2
    assert ring.free == 4
    assert ring.entries_consumed == 2
    assert ring.stats() == {
        "name": "test",
        "size": 4,
        "producer": 2,
        "consumer": 2,
        "available": 0,
        "free": 4,
        "reserve_failures": 0,
        "entries_produced": 2,
        "entries_consumed": 2,
    }


def test_ring_push_pop_and_wraparound():
    ring = XdpRing(4)
    assert ring.push(["a", "b"]) is True
    assert ring.pop(1) == ["a"]
    assert ring.pop(10) == ["b"]
    assert ring.pop(1) == []
    assert ring.push([]) is True

    produced = 0
    consumed = []
    for _ in range(12):
        batch = [("e", produced + i) for i in range(3)]
        assert ring.push(batch) is True
        produced += 3
        consumed.extend(ring.pop(2))
        consumed.extend(ring.pop(1))
    assert [entry[1] for entry in consumed] == list(range(produced))
    assert ring.producer == produced + 2
    assert ring.consumer == produced + 2
    assert ring.free == 4
    assert ring.reserve_failures == 0


def test_ring_reserve_failure_when_full():
    ring = XdpRing(2)
    assert ring.push([1, 2]) is True
    assert ring.reserve(1) is None
    assert ring.reserve_failures == 1
    assert ring.push([3]) is False
    assert ring.reserve_failures == 2
    assert ring.available == 2
    assert ring.pop(2) == [1, 2]
    assert ring.push([3]) is True
    assert ring.pop(1) == [3]


def test_ring_validation():
    with pytest.raises(ValueError):
        XdpRing(0)
    with pytest.raises(ValueError):
        XdpRing(3)
    ring = XdpRing(4)
    with pytest.raises(ValueError):
        ring.reserve(0)
    with pytest.raises(ValueError):
        ring.submit(1)
    start = ring.reserve(2)
    with pytest.raises(ValueError):
        ring.reserve(1)
    with pytest.raises(ValueError):
        ring.write(1, [1, 2])
    with pytest.raises(ValueError):
        ring.write(start, [1])
    ring.write(start, [1, 2])
    with pytest.raises(ValueError):
        ring.submit(1)
    ring.submit(2)
    with pytest.raises(ValueError):
        ring.peek(0)
    with pytest.raises(ValueError):
        ring.read(0, 1)
    with pytest.raises(ValueError):
        ring.read(0, -1)
    assert ring.peek(2) == (0, 2)
    with pytest.raises(ValueError):
        ring.release(3)
    with pytest.raises(ValueError):
        ring.release(-1)
    ring.release(2)
    assert ring.available == 0


def test_umem_alloc_free_write_read():
    umem = Umem(chunk_size=8, chunk_count=2)
    assert umem.total_bytes == 16
    assert umem.addr(1) == 8
    with pytest.raises(IndexError):
        umem.addr(2)
    a0 = umem.alloc()
    a1 = umem.alloc()
    assert (a0, a1) == (0, 8)
    assert umem.in_use == 2
    assert umem.free_chunks == 0
    assert umem.alloc() is None
    assert umem.alloc_failures == 1
    assert umem.write(a0, b"abcd") == 4
    assert umem.read(a0, 4) == b"abcd"
    assert umem.read(a1, 8) == b"\x00" * 8
    with pytest.raises(ValueError):
        umem.write(a0, b"123456789")
    umem.free(a1)
    assert umem.in_use == 1
    assert umem.freed == 1
    assert umem.alloc() == a1
    umem.free(a0)
    umem.free(a1)
    with pytest.raises(ValueError):
        umem.free(a0)
    with pytest.raises(ValueError):
        umem.chunk_of(3)
    with pytest.raises(ValueError):
        umem.write(a0, b"x")
    with pytest.raises(ValueError):
        umem.read(a0, 9)
    assert umem.stats() == {
        "chunk_size": 8,
        "chunk_count": 2,
        "in_use": 0,
        "free_chunks": 2,
        "allocated": 3,
        "freed": 3,
        "alloc_failures": 1,
    }


def test_socket_fill_rx_tx_completion_roundtrip():
    socket = XdpSocket(
        chunk_size=64, chunk_count=3, rx_ring_size=2, tx_ring_size=2
    )
    assert socket.rings() == (
        socket.fill,
        socket.rx,
        socket.tx,
        socket.completion,
    )
    assert socket.fill.size == socket.rx.size == 2
    assert socket.tx.size == socket.completion.size == 2
    assert socket.provide_fill(10) == 2
    assert socket.fill.available == 2
    assert socket.umem.in_use == 2
    assert socket.provide_fill(10) == 0
    addresses = socket.kernel_take_fill(2)
    assert len(addresses) == 2
    for addr in addresses:
        assert socket.umem.write(addr, b"hello") == 5
        assert socket.kernel_push_rx(addr, 5) is True
    descriptors = socket.consume_rx(10)
    assert descriptors == [
        XdpDescriptor(addr=addresses[0], length=5),
        XdpDescriptor(addr=addresses[1], length=5),
    ]
    assert socket.rx.available == 0
    assert socket.transmit(addresses[0], 5) is True
    assert socket.transmit(addresses[1], 5) is True
    assert socket.transmit(addresses[0], 5) is False
    assert socket.tx.reserve_failures == 1
    assert len(socket.kernel_take_tx(10)) == 2
    assert socket.kernel_push_completion(addresses[0]) is True
    assert socket.kernel_push_completion(addresses[1]) is True
    assert socket.kernel_push_completion(addresses[0]) is False
    assert socket.completion.reserve_failures == 1
    assert socket.recycle_completions() == 2
    assert socket.umem.in_use == 0
    assert socket.fill_posted == 2
    assert socket.rx_consumed == 2
    assert socket.tx_submitted == 2
    assert socket.completions_recycled == 2
    with pytest.raises(ValueError):
        socket.transmit(addresses[0], 0)
    with pytest.raises(ValueError):
        socket.transmit(3, 1)
    with pytest.raises(ValueError):
        socket.provide_fill(0)


def test_peer_source_sink_roundtrip_and_metadata():
    frames = _frames(count=1)
    socket = XdpSocket(
        chunk_size=256, chunk_count=8, rx_ring_size=4, tx_ring_size=4
    )
    peer = XdpPeer(socket, frames, capture_tx=True)
    source = XdpSource(socket, peer)
    assert not source.exhausted

    received = source.receive(2)
    assert [frame.index for frame in received] == [0, 1]
    assert [frame.data for frame in received] == [
        frames[0].data,
        frames[1].data,
    ]
    assert [frame.timestamp_text for frame in received] == [
        frames[0].timestamp_text,
        frames[1].timestamp_text,
    ]
    assert source.frames_received == 2
    assert source.in_flight == 2
    assert not source.exhausted

    sink = XdpVerdictSink(source)
    sink.emit(_decision(0, "pass", "allow-web"))
    sink.emit(_decision(1, "drop", None))
    assert sink.transmitted == 1
    assert sink.dropped_freed == 1
    assert sink.tx_full_drops == 0
    assert source.in_flight == 0
    assert socket.tx.available == 1
    assert peer.poll_tx() == 1
    assert peer.captured_tx == [frames[0].data]
    assert socket.recycle_completions() == 1

    received = source.receive(10)
    assert [frame.index for frame in received] == [2, 3, 4]
    assert source.exhausted
    assert source.receive(1) == []
    assert source.exhausted


def test_sink_tx_full_backpressure_drains_and_retries():
    frames = _frames()[:2]
    socket = XdpSocket(
        chunk_size=256, chunk_count=2, rx_ring_size=2, tx_ring_size=1
    )
    peer = XdpPeer(socket, frames, capture_tx=True)
    source = XdpSource(socket, peer)
    received = source.receive(2)
    assert [frame.index for frame in received] == [0, 1]
    assert socket.umem.in_use == 2
    sink = XdpVerdictSink(source)
    sink.emit(_decision(0, "pass", "allow-web"))
    assert sink.transmitted == 1
    assert socket.tx.available == 1
    sink.emit(_decision(1, "pass", "allow-web"))
    assert sink.transmitted == 2
    assert sink.tx_full_drops == 0
    assert peer.captured_tx == [frames[0].data]
    assert socket.umem.in_use == 1
    assert peer.poll_tx() == 1
    assert socket.recycle_completions() == 1
    assert socket.completions_recycled == 2
    assert socket.umem.in_use == 0
    assert peer.captured_tx == [frames[0].data, frames[1].data]
    assert sink.metrics()["xdp_tx_full_drops"] == 0


def test_sink_tx_full_fails_closed_when_no_space_can_be_freed(monkeypatch):
    frames = _frames()[:2]
    socket = XdpSocket(
        chunk_size=256, chunk_count=2, rx_ring_size=2, tx_ring_size=1
    )
    peer = XdpPeer(socket, frames)
    source = XdpSource(socket, peer)
    source.receive(2)
    sink = XdpVerdictSink(source)
    monkeypatch.setattr(peer, "poll_tx", lambda *args, **kwargs: 0)
    monkeypatch.setattr(socket, "recycle_completions", lambda: 0)
    sink.emit(_decision(0, "pass", "allow-web"))
    assert sink.transmitted == 1
    assert socket.umem.in_use == 2
    sink.emit(_decision(1, "pass", "allow-web"))
    assert sink.transmitted == 1
    assert sink.tx_full_drops == 1
    assert sink.metrics()["xdp_tx_full_drops"] == 1
    assert socket.umem.in_use == 1
    assert socket.tx.available == 1


def test_sink_unmatched_decision_is_counted():
    socket = XdpSocket(
        chunk_size=64, chunk_count=1, rx_ring_size=1, tx_ring_size=1
    )
    peer = XdpPeer(socket)
    source = XdpSource(socket, peer)
    sink = XdpVerdictSink(source)
    sink.emit(_decision(7, "drop", None))
    assert sink.unmatched_decisions == 1
    assert sink.metrics()["xdp_unmatched_decisions"] == 1
    assert source.in_flight == 0


def test_peer_offer_rejects_oversized_frames_and_respects_rings():
    socket = XdpSocket(
        chunk_size=16, chunk_count=4, rx_ring_size=2, tx_ring_size=1
    )
    peer = XdpPeer(socket)
    with pytest.raises(ValueError):
        peer.offer(_raw_frame(b"\x00" * 33, 0))
    assert peer.frames_pending == 0
    assert peer.offered == 0
    for index in range(4):
        peer.offer(_raw_frame(b"data", index))
    assert peer.frames_pending == 4
    assert peer.offered == 4
    assert peer.deliver() == 0
    assert socket.provide_fill(10) == 2
    assert peer.deliver() == 2
    assert peer.frames_pending == 2
    assert peer.delivered == 2
    assert socket.rx.available == 2
    with pytest.raises(ValueError):
        peer.deliver(0)


def test_source_synthetic_metadata_without_peer_frames():
    socket = XdpSocket(
        chunk_size=64, chunk_count=1, rx_ring_size=1, tx_ring_size=1
    )
    peer = XdpPeer(socket)
    source = XdpSource(socket, peer)
    assert socket.provide_fill(1) == 1
    addr = socket.kernel_take_fill(1)[0]
    assert socket.umem.write(addr, b"payload") == 7
    assert socket.kernel_push_rx(addr, 7) is True
    frames = source.receive(1)
    assert len(frames) == 1
    frame = frames[0]
    assert frame.index == 0
    assert frame.ts_sec == 0
    assert frame.ts_frac == 0
    assert frame.orig_len == 7
    assert frame.data == b"payload"
    assert source.synthetic_metadata == 1
    assert source.in_flight == 1


def test_source_rejects_duplicate_in_flight_index():
    data = _frames()[0].data
    socket = XdpSocket(
        chunk_size=256, chunk_count=2, rx_ring_size=2, tx_ring_size=2
    )
    peer = XdpPeer(
        socket,
        [
            _raw_frame(data, 5),
            RawFrame(5, 1, 1, 1_000_000, len(data), data),
        ],
    )
    source = XdpSource(socket, peer)
    with pytest.raises(ValueError):
        source.receive(2)
    assert source.in_flight == 1


@pytest.mark.parametrize(
    "chunk_count,rx_ring_size,tx_ring_size,ring_capacity,batch_size",
    [
        (256, 64, 64, 4, 2),
        (8, 4, 4, 16, 3),
        (4, 4, 4, 4, 2),
        (2, 2, 2, 8, 1),
        (3, 2, 2, 3, 2),
        (2, 4, 2, 2, 4),
    ],
)
def test_xdp_pipeline_matches_ingest_reference(
    chunk_count, rx_ring_size, tx_ring_size, ring_capacity, batch_size
):
    ruleset = parse_rules_text(RULES)
    frames = _frames(count=2)
    ref_path = LivePath(CpuBatchClassifier(ruleset))
    reference = run_live(ref_path, frames, batch_size=batch_size)

    socket = XdpSocket(
        chunk_size=256,
        chunk_count=chunk_count,
        rx_ring_size=rx_ring_size,
        tx_ring_size=tx_ring_size,
    )
    peer = XdpPeer(socket, frames, capture_tx=True)
    source = XdpSource(socket, peer)
    sink = XdpVerdictSink(source)
    path = LivePath(CpuBatchClassifier(ruleset))
    loop = IngestLoop(
        source,
        path,
        ring_capacity=ring_capacity,
        batch_size=batch_size,
        sink=sink,
    )
    decisions = pump_xdp(loop, source)

    assert [d.to_dict() for d in decisions] == [d.to_dict() for d in reference]
    assert [d.index for d in decisions] == list(range(len(frames)))
    passed_payloads = [
        frame.data
        for frame, decision in zip(frames, decisions)
        if decision.passed
    ]
    assert peer.captured_tx == passed_payloads

    metrics = xdp_metrics(socket, peer, source, sink)
    assert metrics["xdp_frames_received"] == len(frames)
    assert metrics["xdp_frames_in_flight"] == 0
    assert metrics["xdp_unmatched_decisions"] == 0
    assert metrics["xdp_tx_full_drops"] == 0
    assert metrics["xdp_peer_pending"] == 0
    assert metrics["xdp_peer_delivered"] == len(frames)
    assert metrics["xdp_enforced_passed"] == path.metrics()["passed"]
    assert metrics["xdp_enforced_dropped"] == path.metrics()["dropped"]
    assert metrics["xdp_peer_tx_consumed"] == path.metrics()["passed"]
    assert metrics["xdp_completions_recycled"] == path.metrics()["passed"]
    assert metrics["xdp_rx_consumed"] == len(frames)
    assert socket.tx.available == 0
    assert socket.completion.available == 0
    assert socket.rx.available == 0
    assert socket.umem.in_use == socket.fill.available
    assert socket.umem.in_use + socket.umem.free_chunks == chunk_count
    assert metrics["xdp_chunk_size"] == 256
    assert metrics["xdp_chunk_count"] == chunk_count
    assert metrics["xdp_rx_ring_size"] == rx_ring_size
    assert metrics["xdp_tx_ring_size"] == tx_ring_size
    assert metrics["xdp_fill_ring_size"] == rx_ring_size
    assert metrics["xdp_completion_ring_size"] == tx_ring_size


def test_xdp_pipeline_reuses_small_chunk_pool():
    ruleset = parse_rules_text(RULES)
    frames = _frames(count=2)
    socket = XdpSocket(
        chunk_size=256, chunk_count=2, rx_ring_size=2, tx_ring_size=2
    )
    peer = XdpPeer(socket, frames)
    source = XdpSource(socket, peer)
    sink = XdpVerdictSink(source)
    path = LivePath(CpuBatchClassifier(ruleset), max_inflight_batches=2)
    loop = IngestLoop(
        source, path, ring_capacity=16, batch_size=2, sink=sink
    )
    decisions = pump_xdp(loop, source)
    assert [d.index for d in decisions] == list(range(len(frames)))
    metrics = xdp_metrics(socket, peer, source, sink)
    assert metrics["xdp_umem_alloc_failures"] == 0
    assert metrics["xdp_umem_allocated"] > 2
    assert metrics["xdp_peer_delivered"] == len(frames)
    assert metrics["xdp_frames_in_flight"] == 0
    assert metrics["xdp_enforced_passed"] == path.metrics()["passed"]
    assert metrics["xdp_enforced_dropped"] == path.metrics()["dropped"]


def test_xdp_pipeline_empty_pcap():
    ruleset = parse_rules_text(RULES)
    socket = XdpSocket(
        chunk_size=256, chunk_count=4, rx_ring_size=2, tx_ring_size=2
    )
    peer = XdpPeer(socket, [])
    source = XdpSource(socket, peer)
    sink = XdpVerdictSink(source)
    path = LivePath(CpuBatchClassifier(ruleset))
    loop = IngestLoop(
        source, path, ring_capacity=4, batch_size=2, sink=sink
    )
    assert source.exhausted
    assert pump_xdp(loop, source) == []
    metrics = xdp_metrics(socket, peer, source, sink)
    assert metrics["xdp_frames_received"] == 0
    assert metrics["xdp_umem_chunks_in_use"] == 0
    assert path.metrics()["batches"] == 0


def test_xdp_cli_text(tmp_path, capsys):
    rules_path, pcap_path = _write_cli_fixtures(tmp_path)
    rc = main(
        [
            "xdp-replay",
            "--rules",
            str(rules_path),
            "--batch-size",
            "2",
            "--ring-capacity",
            "4",
            "--chunk-size",
            "256",
            "--chunks",
            "8",
            "--rx-ring-size",
            "4",
            "--tx-ring-size",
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
            "XDP: 5 received, 3 transmitted, 2 dropped, 0 tx-full drops, "
            "3 completions recycled"
        )
        for line in lines
    )


def test_xdp_cli_json_matches_ingest_cli(tmp_path, capsys):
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
    rc = main(["xdp-replay", *common, str(pcap_path)])
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    xdp_doc = json.loads(captured.out)
    assert xdp_doc["engine"] == "cpu-live"
    assert xdp_doc["batch_size"] == 2
    assert xdp_doc["ring_capacity"] == 3
    assert xdp_doc["ring_enqueued"] == 5
    assert xdp_doc["source_frames"] == 5
    assert xdp_doc["packets"] == 5
    assert xdp_doc["passed"] == 3
    assert xdp_doc["dropped"] == 2
    assert xdp_doc["xdp_frames_received"] == 5
    assert xdp_doc["xdp_enforced_passed"] == 3
    assert xdp_doc["xdp_enforced_dropped"] == 2
    assert xdp_doc["xdp_tx_full_drops"] == 0
    assert xdp_doc["xdp_unmatched_decisions"] == 0
    assert xdp_doc["xdp_frames_in_flight"] == 0
    assert xdp_doc["xdp_peer_tx_consumed"] == 3
    assert xdp_doc["xdp_completions_recycled"] == 3
    assert xdp_doc["xdp_rx_consumed"] == 5
    assert xdp_doc["xdp_chunk_size"] == 2048
    assert xdp_doc["xdp_chunk_count"] == 256

    rc = main(["ingest", *common, str(pcap_path)])
    ingest_doc = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert xdp_doc["decisions"] == ingest_doc["decisions"]


def test_xdp_cli_errors(tmp_path, capsys):
    rules_path, pcap_path = _write_cli_fixtures(tmp_path)
    bad_rules = tmp_path / "bad.yaml"
    bad_rules.write_text("version: 1\n", encoding="utf-8")
    rc = main(["xdp-replay", "--rules", str(bad_rules), str(pcap_path)])
    assert rc == 2
    assert "error:" in capsys.readouterr().err

    rc = main(
        ["xdp-replay", "--rules", str(rules_path), str(tmp_path / "nope.pcap")]
    )
    assert rc == 1
    assert "error:" in capsys.readouterr().err

    bad_pcap = tmp_path / "bad.pcap"
    bad_pcap.write_bytes(b"not a pcap")
    rc = main(
        ["xdp-replay", "--rules", str(rules_path), str(bad_pcap)]
    )
    assert rc == 2
    assert "error:" in capsys.readouterr().err

    rc = main(
        [
            "xdp-replay",
            "--rules",
            str(rules_path),
            "--rx-ring-size",
            "3",
            str(pcap_path),
        ]
    )
    assert rc == 2
    assert "power of two" in capsys.readouterr().err

    rc = main(
        [
            "xdp-replay",
            "--rules",
            str(rules_path),
            "--chunk-size",
            "16",
            str(pcap_path),
        ]
    )
    assert rc == 2
    assert "UMEM chunk" in capsys.readouterr().err

    with pytest.raises(SystemExit):
        main(
            [
                "xdp-replay",
                "--rules",
                str(rules_path),
                "--chunks",
                "0",
                str(pcap_path),
            ]
        )


def _pipeline_verdict_metrics(frames, *, verdict_path=None):
    ruleset = parse_rules_text(RULES)
    socket = XdpSocket(
        chunk_size=256, chunk_count=8, rx_ring_size=4, tx_ring_size=4
    )
    peer = XdpPeer(socket, frames, capture_tx=True)
    source = XdpSource(socket, peer)
    sink = XdpVerdictSink(source, verdict_path=verdict_path)
    path = LivePath(CpuBatchClassifier(ruleset), max_inflight_batches=2)
    loop = IngestLoop(
        source, path, ring_capacity=8, batch_size=3, sink=sink
    )
    decisions = pump_xdp(loop, source)
    return (
        decisions,
        xdp_metrics(socket, peer, source, sink),
        peer,
        sink,
        socket,
    )


def test_sink_verdict_path_matches_direct_enforcement():
    frames = _frames()
    direct = _pipeline_verdict_metrics(frames)
    shimmed = _pipeline_verdict_metrics(
        frames, verdict_path=VerdictShimPath(slots=64)
    )
    assert [d.to_dict() for d in shimmed[0]] == [
        d.to_dict() for d in direct[0]
    ]
    assert shimmed[2].captured_tx == direct[2].captured_tx
    direct_metrics, shim_metrics = direct[1], shimmed[1]
    for key in (
        "xdp_enforced_passed",
        "xdp_enforced_dropped",
        "xdp_tx_full_drops",
        "xdp_unmatched_decisions",
        "xdp_logged",
        "xdp_marked",
        "xdp_umem_chunks_in_use",
        "xdp_completions_recycled",
    ):
        assert shim_metrics[key] == direct_metrics[key], key
    assert direct_metrics["xdp_verdict_map_slots"] == 0
    assert direct_metrics["xdp_verdict_published"] == 0
    assert shim_metrics["xdp_verdict_map_slots"] == 64
    assert shim_metrics["xdp_verdict_published"] == 5
    assert shim_metrics["xdp_verdict_map_overwrites"] == 0
    assert shim_metrics["xdp_verdict_invalid_decisions"] == 0
    assert shim_metrics["xdp_verdict_fail_closed_drops"] == 0
    assert shimmed[3].verdict_path.stats()["published"] == 5
    assert shimmed[4].umem.in_use == shimmed[4].fill.available


def test_sink_verdict_path_small_map_overwrites_are_harmless():
    frames = _frames()
    direct = _pipeline_verdict_metrics(frames)
    shimmed = _pipeline_verdict_metrics(
        frames, verdict_path=VerdictShimPath(slots=2)
    )
    metrics = shimmed[1]
    assert shimmed[2].captured_tx == direct[2].captured_tx
    assert metrics["xdp_enforced_passed"] == direct[1]["xdp_enforced_passed"]
    assert metrics["xdp_enforced_dropped"] == direct[1]["xdp_enforced_dropped"]
    assert metrics["xdp_verdict_map_slots"] == 2
    assert metrics["xdp_verdict_published"] == 5
    assert metrics["xdp_verdict_map_overwrites"] == 3
    assert metrics["xdp_verdict_mismatched_verdicts"] == 0
    assert metrics["xdp_verdict_fail_closed_drops"] == 0


@pytest.mark.parametrize(
    "entry,expected_key",
    [
        (None, "xdp_verdict_missing_verdicts"),
        (
            XdpVerdictEntry(action=int(XdpAction.PASS), frame=0, generation=9),
            "xdp_verdict_stale_verdicts",
        ),
        (
            XdpVerdictEntry(action=int(XdpAction.PASS), frame=4, generation=0),
            "xdp_verdict_mismatched_verdicts",
        ),
        (
            XdpVerdictEntry(action=int(XdpAction.TX), frame=0, generation=0),
            "xdp_verdict_invalid_actions",
        ),
    ],
)
def test_sink_verdict_path_fails_closed_on_shim_result(entry, expected_key):
    socket = XdpSocket(
        chunk_size=256, chunk_count=2, rx_ring_size=2, tx_ring_size=2
    )
    peer = XdpPeer(socket, _frames(count=1)[:1], capture_tx=True)
    source = XdpSource(socket, peer)
    assert len(source.receive(1)) == 1
    publish_map = XdpVerdictMap(4)
    shim_map = XdpVerdictMap(4)
    if entry is not None:
        shim_map.put(entry)
    path = VerdictShimPath(
        verdict_map=publish_map, shim=XdpActionShim(shim_map)
    )
    sink = XdpVerdictSink(source, verdict_path=path)
    sink.emit(_decision(0, "pass", "allow-web"))
    metrics = sink.metrics()
    assert sink.transmitted == 0
    assert sink.dropped_freed == 1
    assert sink.logged == 1
    assert sink.marked == 0
    assert metrics["xdp_verdict_fail_closed_drops"] == 1
    assert metrics[expected_key] == 1
    assert metrics["xdp_verdict_published"] == 1
    assert source.in_flight == 0
    assert socket.umem.in_use == socket.fill.available
    assert peer.captured_tx == []


def test_sink_verdict_path_invalid_decision_is_published_fail_closed():
    socket = XdpSocket(
        chunk_size=256, chunk_count=2, rx_ring_size=2, tx_ring_size=2
    )
    peer = XdpPeer(socket, _frames(count=1)[:1], capture_tx=True)
    source = XdpSource(socket, peer)
    assert len(source.receive(1)) == 1
    sink = XdpVerdictSink(source, verdict_path=VerdictShimPath(slots=4))
    sink.emit(_decision(0, "allow", None))
    metrics = sink.metrics()
    assert sink.transmitted == 0
    assert sink.dropped_freed == 1
    assert sink.logged == 1
    assert sink.marked == 0
    assert metrics["xdp_verdict_invalid_decisions"] == 1
    assert metrics["xdp_verdict_published"] == 1
    assert metrics["xdp_verdict_fail_closed_drops"] == 0
    assert source.in_flight == 0
    assert socket.umem.in_use == socket.fill.available


def test_sink_verdict_path_unmatched_decision_not_published():
    socket = XdpSocket(
        chunk_size=64, chunk_count=1, rx_ring_size=1, tx_ring_size=1
    )
    peer = XdpPeer(socket)
    source = XdpSource(socket, peer)
    sink = XdpVerdictSink(source, verdict_path=VerdictShimPath(slots=8))
    sink.emit(_decision(7, "drop", None))
    metrics = sink.metrics()
    assert sink.unmatched_decisions == 1
    assert metrics["xdp_verdict_map_slots"] == 8
    assert metrics["xdp_verdict_published"] == 0
    assert sink.verdict_path.shim.applied == 0


def test_xdp_cli_verdict_map_slots(tmp_path, capsys):
    rules_path, pcap_path = _write_cli_fixtures(tmp_path)
    common = [
        "--rules",
        str(rules_path),
        "--batch-size",
        "2",
        "--ring-capacity",
        "4",
        "--chunk-size",
        "256",
        "--chunks",
        "8",
        "--rx-ring-size",
        "4",
        "--tx-ring-size",
        "4",
    ]
    rc = main(["xdp-replay", *common, str(pcap_path)])
    assert rc == 0
    plain = capsys.readouterr().out
    assert "Verdict shim:" not in plain

    rc = main(
        [
            "xdp-replay",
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
            "XDP: 5 received, 3 transmitted, 2 dropped, 0 tx-full drops, "
            "3 completions recycled"
        )
        for line in lines
    )
    shim_line = lines[-1]
    assert shim_line.startswith(
        "Verdict shim: 2 slots, 5 published, 3 overwrites, 0 invalid "
        "decisions, 0 fail-closed drops"
    )
    assert "(0 missing, 0 stale, 0 mismatched, 0 invalid actions)" in shim_line


def test_xdp_cli_verdict_map_slots_json_matches_ingest_cli(tmp_path, capsys):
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
            "xdp-replay",
            *common,
            "--verdict-map-slots",
            "64",
            str(pcap_path),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    xdp_doc = json.loads(captured.out)
    assert xdp_doc["xdp_enforced_passed"] == 3
    assert xdp_doc["xdp_enforced_dropped"] == 2
    assert xdp_doc["xdp_verdict_map_slots"] == 64
    assert xdp_doc["xdp_verdict_published"] == 5
    assert xdp_doc["xdp_verdict_map_overwrites"] == 0
    assert xdp_doc["xdp_verdict_invalid_decisions"] == 0
    assert xdp_doc["xdp_verdict_fail_closed_drops"] == 0
    assert xdp_doc["xdp_verdict_missing_verdicts"] == 0

    rc = main(["ingest", *common, str(pcap_path)])
    ingest_doc = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert xdp_doc["decisions"] == ingest_doc["decisions"]


def test_xdp_cli_verdict_map_slots_validation(tmp_path, capsys):
    rules_path, pcap_path = _write_cli_fixtures(tmp_path)
    with pytest.raises(SystemExit):
        main(
            [
                "xdp-replay",
                "--rules",
                str(rules_path),
                "--verdict-map-slots",
                "0",
                str(pcap_path),
            ]
        )
    assert "error:" in capsys.readouterr().err
