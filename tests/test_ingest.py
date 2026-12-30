"""Tests for the bounded ingress ring and pcap source (firebreak.ingest)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from firebreak.cli import main
from firebreak.ingest import (
    DEFAULT_RING_CAPACITY,
    IngestLoop,
    IngestRing,
    ListSource,
    PcapSource,
    RecordingSink,
    run_ingest,
)
from firebreak.livepath import (
    DROP,
    PASS,
    REASON_FAULT,
    REASON_UNPARSED,
    CpuBatchClassifier,
    LivePath,
    run_live,
)
from firebreak.pcap import PcapError, RawFrame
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


def _decisions(decisions):
    return [decision.to_dict() for decision in decisions]


def test_ring_push_pop_fifo_and_counters():
    ring = IngestRing(capacity=3)
    assert ring.capacity == 3
    assert ring.occupancy == 0
    assert not ring.full
    frames = _frames()[:3]
    assert ring.push_many(frames) == 3
    assert ring.occupancy == 3
    assert ring.full
    assert ring.peak_occupancy == 3
    assert ring.enqueued == 3
    extra = _raw_frame(b"late", 99)
    assert ring.push(extra) is False
    assert ring.full_events == 1
    assert ring.occupancy == 3
    batch = ring.pop_batch(2)
    assert [frame.index for frame in batch] == [0, 1]
    assert ring.dequeued == 2
    assert ring.occupancy == 1
    assert not ring.full
    assert ring.push(extra) is True
    rest = ring.pop_batch(10)
    assert [frame.index for frame in rest] == [2, 99]
    assert ring.occupancy == 0
    assert ring.dequeued == 4
    assert ring.stats() == {
        "capacity": 3,
        "occupancy": 0,
        "peak_occupancy": 3,
        "enqueued": 4,
        "dequeued": 4,
        "full_events": 1,
    }


def test_ring_clear_and_validation():
    ring = IngestRing(capacity=2)
    ring.push_many(_frames()[:2])
    ring.clear()
    assert ring.occupancy == 0
    assert ring.pop_batch(4) == []
    with pytest.raises(ValueError):
        IngestRing(capacity=0)
    with pytest.raises(ValueError):
        ring.pop_batch(0)
    assert DEFAULT_RING_CAPACITY == 1024


def test_list_source_pulls_at_most_requested_and_exhausts():
    frames = _frames()
    source = ListSource(frames)
    assert not source.exhausted
    assert [f.index for f in source.receive(2)] == [0, 1]
    assert [f.index for f in source.receive(10)] == [2, 3, 4]
    assert source.exhausted
    assert source.receive(4) == []
    assert source.pulled == 5
    with pytest.raises(ValueError):
        source.receive(0)


def test_pcap_source_reads_lazily_in_bounded_chunks(tmp_path):
    frames = _frames(count=4)
    pcap_path = _write_pcap(tmp_path, frames)
    source = PcapSource(pcap_path)
    assert not source.exhausted
    first = source.receive(3)
    assert [f.index for f in first] == [0, 1, 2]
    assert not source.exhausted
    rest = source.receive(DEFAULT_RING_CAPACITY)
    assert len(rest) == 17
    assert [f.index for f in rest] == list(range(3, 20))
    assert source.exhausted
    assert source.receive(1) == []
    assert source.pulled == 20
    with pytest.raises(ValueError):
        source.receive(0)


def test_pcap_source_propagates_errors(tmp_path):
    bad = tmp_path / "bad.pcap"
    bad.write_bytes(b"not a pcap")
    with pytest.raises(PcapError):
        PcapSource(bad).receive(1)
    with pytest.raises(OSError):
        PcapSource(tmp_path / "missing.pcap").receive(1)


def test_ingest_loop_matches_run_live_decisions():
    ruleset = parse_rules_text(RULES)
    frames = _frames(count=3)
    path = LivePath(CpuBatchClassifier(ruleset))
    expected = run_live(path, frames, batch_size=2)
    ingest_path = LivePath(CpuBatchClassifier(ruleset))
    sink = RecordingSink()
    decisions = run_ingest(
        ListSource(frames),
        ingest_path,
        ring_capacity=4,
        batch_size=2,
        sink=sink,
    )
    assert _decisions(decisions) == _decisions(expected)
    assert _decisions(sink.decisions) == _decisions(expected)
    assert ingest_path.metrics()["packets"] == len(frames)
    assert ingest_path.metrics()["passed"] == path.metrics()["passed"]
    assert ingest_path.metrics()["dropped"] == path.metrics()["dropped"]


@pytest.mark.parametrize(
    "ring_capacity,batch_size",
    [(1, 4), (4, 4), (8, 2), (1024, 64), (3, 256)],
)
def test_ingest_loop_preserves_order_across_shapes(ring_capacity, batch_size):
    ruleset = parse_rules_text(RULES)
    frames = _frames(count=2)
    path = LivePath(CpuBatchClassifier(ruleset))
    loop = IngestLoop(
        ListSource(frames),
        path,
        ring_capacity=ring_capacity,
        batch_size=batch_size,
    )
    decisions = loop.run()
    assert [d.index for d in decisions] == list(range(len(frames)))
    metrics = loop.metrics()
    assert metrics["ring_capacity"] == ring_capacity
    assert metrics["ring_enqueued"] == len(frames)
    assert metrics["ring_dequeued"] == len(frames)
    assert metrics["ring_occupancy"] == 0
    assert metrics["source_frames"] == len(frames)
    assert metrics["batches_submitted"] == path.metrics()["batches"]
    assert metrics["frames_submitted"] == len(frames)
    assert metrics["ring_peak_occupancy"] <= ring_capacity
    assert metrics["ring_peak_occupancy"] >= 1


def test_ingest_loop_batches_by_batch_size_or_partial_flush():
    ruleset = parse_rules_text(RULES)
    frames = _frames()  # 5 frames
    path = LivePath(CpuBatchClassifier(ruleset))
    loop = IngestLoop(
        ListSource(frames), path, ring_capacity=16, batch_size=2
    )
    loop.run()
    assert path.metrics()["batches"] == 3
    assert loop.metrics()["batches_submitted"] == 3

    small_ring_path = LivePath(CpuBatchClassifier(ruleset))
    small_ring = IngestLoop(
        ListSource(frames), small_ring_path, ring_capacity=3, batch_size=4
    )
    small_ring.run()
    # The ring holds 3 frames, so when the ring is smaller than the batch
    # size it flushes a partial batch: 3 + 2 frames.
    assert small_ring_path.metrics()["batches"] == 2
    assert small_ring_path.metrics()["packets"] == 5
    assert small_ring_path.metrics()["passed"] == 3
    assert small_ring_path.metrics()["dropped"] == 2


def test_ingest_loop_honors_live_path_backpressure():
    ruleset = parse_rules_text(RULES)
    frames = _frames(count=4)
    path = LivePath(CpuBatchClassifier(ruleset), max_inflight_batches=1)
    loop = IngestLoop(
        ListSource(frames), path, ring_capacity=16, batch_size=1
    )
    decisions = loop.run()
    assert [d.index for d in decisions] == list(range(len(frames)))
    metrics = loop.metrics()
    assert metrics["live_backpressure_retries"] >= 1
    assert path.metrics()["backpressure_events"] >= 1
    # Every retry is followed by a drain, so nothing is dropped or reordered.
    assert path.metrics()["packets"] == len(frames)
    assert path.metrics()["pending_batches"] == 0


def test_ingest_loop_requests_only_free_ring_slots():
    ruleset = parse_rules_text(RULES)
    frames = _frames()

    class _WatchingSource(ListSource):
        def __init__(self, items):
            super().__init__(items)
            self.requests: list[int] = []

        def receive(self, max_frames):
            self.requests.append(max_frames)
            return super().receive(max_frames)

    source = _WatchingSource(frames)
    path = LivePath(CpuBatchClassifier(ruleset))
    loop = IngestLoop(source, path, ring_capacity=2, batch_size=2)
    loop.run()
    assert source.requests
    assert max(source.requests) <= 2
    assert loop.metrics()["ring_full_events"] == 0


def test_ingest_loop_handles_transient_empty_source():
    ruleset = parse_rules_text(RULES)
    frames = _frames()[:3]

    class _BurstySource:
        def __init__(self) -> None:
            self.batches = [frames[:2], [], frames[2:]]

        @property
        def exhausted(self) -> bool:
            return False

        def receive(self, max_frames):
            if self.batches:
                return self.batches.pop(0)
            return []

    path = LivePath(CpuBatchClassifier(ruleset))
    decisions = run_ingest(_BurstySource(), path, ring_capacity=8, batch_size=4)
    assert [d.index for d in decisions] == [0, 1, 2]
    assert path.metrics()["packets"] == 3
    assert path.metrics()["batches"] == 1


def test_ingest_loop_rejects_source_overfill():
    ruleset = parse_rules_text(RULES)
    frames = _frames()[:3]

    class _GreedySource:
        @property
        def exhausted(self) -> bool:
            return False

        def receive(self, max_frames):
            return list(frames)

    path = LivePath(CpuBatchClassifier(ruleset))
    loop = IngestLoop(_GreedySource(), path, ring_capacity=2, batch_size=2)
    with pytest.raises(ValueError):
        loop.run()


def test_ingest_loop_empty_source():
    ruleset = parse_rules_text(RULES)
    path = LivePath(CpuBatchClassifier(ruleset))
    loop = IngestLoop(ListSource([]), path, ring_capacity=4, batch_size=2)
    assert loop.run() == []
    assert path.metrics()["batches"] == 0
    assert loop.metrics()["ring_enqueued"] == 0
    with pytest.raises(ValueError):
        IngestLoop(ListSource([]), path, batch_size=0)


def test_ingest_loop_classifier_faults_fail_closed_and_recover():
    ruleset = parse_rules_text(RULES)
    frames = _frames()  # 5 frames; index 4 is an unparsed ARP frame
    real = CpuBatchClassifier(ruleset)

    class _Flaky:
        def __init__(self) -> None:
            self.calls = 0

        def classify_batch(self, batch):
            self.calls += 1
            if self.calls == 1:
                raise RuntimeError("boom")
            return real.classify_batch(batch)

    path = LivePath(_Flaky())
    decisions = run_ingest(
        ListSource(frames), path, ring_capacity=16, batch_size=2
    )
    assert [d.index for d in decisions] == [0, 1, 2, 3, 4]
    assert [d.action for d in decisions[:2]] == [DROP, DROP]
    assert all(d.reason == REASON_FAULT for d in decisions[:2])
    assert decisions[2].action == PASS
    assert decisions[3].action == PASS
    assert decisions[4].action == DROP
    assert decisions[4].reason == REASON_UNPARSED
    metrics = path.metrics()
    assert metrics["fault_batches"] == 1
    assert metrics["recovered_batches"] == 2


def test_ingest_loop_pcap_source_end_to_end(tmp_path):
    ruleset = parse_rules_text(RULES)
    frames = _frames()
    pcap_path = _write_pcap(tmp_path, frames)
    path = LivePath(CpuBatchClassifier(ruleset))
    loop = IngestLoop(
        PcapSource(pcap_path), path, ring_capacity=4, batch_size=2
    )
    decisions = loop.run()
    assert [d.index for d in decisions] == [0, 1, 2, 3, 4]
    assert decisions[4].reason == REASON_UNPARSED
    assert loop.metrics()["source_frames"] == 5


def _write_cli_fixtures(tmp_path: Path):
    rules_path = tmp_path / "rules.yaml"
    rules_path.write_text(RULES, encoding="utf-8")
    pcap_path = _write_pcap(tmp_path, _frames())
    return rules_path, pcap_path


def test_ingest_cli_text(tmp_path, capsys):
    rules_path, pcap_path = _write_cli_fixtures(tmp_path)
    rc = main(
        [
            "ingest",
            "--rules",
            str(rules_path),
            "--batch-size",
            "2",
            "--ring-capacity",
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
    assert any(line.startswith("Packets: 5 (3 passed, 2 dropped") for line in lines)
    assert (
        "Ring: capacity 4, 5 enqueued, 5 dequeued, peak occupancy 4, "
        "full events 0, live backpressure retries 0"
    ) in lines


def test_ingest_cli_json_matches_live_apply_decisions(tmp_path, capsys):
    rules_path, pcap_path = _write_cli_fixtures(tmp_path)
    rc = main(
        [
            "ingest",
            "--rules",
            str(rules_path),
            "--batch-size",
            "2",
            "--ring-capacity",
            "3",
            "--json",
            str(pcap_path),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    ingest_doc = json.loads(captured.out)
    assert ingest_doc["engine"] == "cpu-live"
    assert ingest_doc["batch_size"] == 2
    assert ingest_doc["ring_capacity"] == 3
    assert ingest_doc["ring_enqueued"] == 5
    assert ingest_doc["ring_dequeued"] == 5
    assert ingest_doc["ring_peak_occupancy"] == 3
    assert ingest_doc["ring_full_events"] == 0
    assert ingest_doc["source_frames"] == 5
    assert ingest_doc["batches_submitted"] == 3
    assert ingest_doc["frames_submitted"] == 5
    assert ingest_doc["packets"] == 5
    assert ingest_doc["passed"] == 3
    assert ingest_doc["dropped"] == 2

    rc = main(
        [
            "live-apply",
            "--rules",
            str(rules_path),
            "--batch-size",
            "2",
            "--json",
            str(pcap_path),
        ]
    )
    assert rc == 0
    live_doc = json.loads(capsys.readouterr().out)
    assert ingest_doc["decisions"] == live_doc["decisions"]


def test_ingest_cli_errors(tmp_path, capsys):
    rules_path, pcap_path = _write_cli_fixtures(tmp_path)
    bad_rules = tmp_path / "bad.yaml"
    bad_rules.write_text("version: 1\n", encoding="utf-8")
    rc = main(["ingest", "--rules", str(bad_rules), str(pcap_path)])
    assert rc == 2
    assert "error:" in capsys.readouterr().err

    rc = main(["ingest", "--rules", str(rules_path), str(tmp_path / "nope.pcap")])
    assert rc == 1
    assert "error:" in capsys.readouterr().err

    bad_pcap = tmp_path / "bad.pcap"
    bad_pcap.write_bytes(b"not a pcap")
    rc = main(["ingest", "--rules", str(rules_path), str(bad_pcap)])
    assert rc == 2
    assert "error:" in capsys.readouterr().err

    with pytest.raises(SystemExit):
        main(
            [
                "ingest",
                "--rules",
                str(rules_path),
                "--ring-capacity",
                "0",
                str(pcap_path),
            ]
        )
