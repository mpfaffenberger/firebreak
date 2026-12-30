"""Tests for the threaded producer/consumer ingestion pipeline."""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path

import pytest

from firebreak.cli import main
from firebreak.ingest import IngestLoop, ListSource, PcapSource, RecordingSink
from firebreak.livepath import (
    CpuBatchClassifier,
    LivePath,
    run_live,
)
from firebreak.pcap import PcapError, RawFrame
from firebreak.rules import parse_rules_text
from firebreak.threaded import (
    DEFAULT_POLL_INTERVAL,
    ThreadedIngest,
    run_threaded_ingest,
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


def _decisions(decisions):
    return [decision.to_dict() for decision in decisions]


def _wait_until(predicate, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.005)
    raise AssertionError("condition was not met before timeout")


def test_threaded_defaults_and_validation():
    assert DEFAULT_POLL_INTERVAL > 0
    ruleset = parse_rules_text(RULES)
    path = LivePath(CpuBatchClassifier(ruleset))
    with pytest.raises(ValueError):
        ThreadedIngest(ListSource([]), path, batch_size=0)
    with pytest.raises(ValueError):
        ThreadedIngest(ListSource([]), path, poll_interval=0)
    with pytest.raises(ValueError):
        ThreadedIngest(ListSource([]), path, poll_interval=-1.0)
    pipeline = ThreadedIngest(ListSource([]), path)
    assert pipeline.run() == []
    with pytest.raises(RuntimeError):
        pipeline.run()


def test_threaded_empty_source():
    ruleset = parse_rules_text(RULES)
    path = LivePath(CpuBatchClassifier(ruleset))
    pipeline = ThreadedIngest(
        ListSource([]), path, ring_capacity=4, batch_size=2
    )
    assert pipeline.run() == []
    assert path.metrics()["batches"] == 0
    metrics = pipeline.metrics()
    assert metrics["threaded"] is True
    assert metrics["ring_enqueued"] == 0
    assert metrics["source_frames"] == 0
    assert metrics["remaining_ring"] == 0
    assert metrics["stopped_early"] is False


@pytest.mark.parametrize(
    "ring_capacity,batch_size",
    [(1, 4), (4, 4), (8, 2), (1024, 64), (3, 256), (16, 1)],
)
def test_threaded_matches_serial_decisions_across_shapes(
    ring_capacity, batch_size
):
    ruleset = parse_rules_text(RULES)
    frames = _frames(count=2)
    serial_path = LivePath(CpuBatchClassifier(ruleset))
    serial = IngestLoop(
        ListSource(frames),
        serial_path,
        ring_capacity=ring_capacity,
        batch_size=batch_size,
    ).run()
    threaded_path = LivePath(CpuBatchClassifier(ruleset))
    sink = RecordingSink()
    pipeline = ThreadedIngest(
        ListSource(frames),
        threaded_path,
        ring_capacity=ring_capacity,
        batch_size=batch_size,
        sink=sink,
    )
    decisions = pipeline.run()
    assert _decisions(decisions) == _decisions(serial)
    assert _decisions(sink.decisions) == _decisions(serial)
    assert [d.index for d in decisions] == list(range(len(frames)))
    metrics = pipeline.metrics()
    assert metrics["ring_capacity"] == ring_capacity
    assert metrics["ring_enqueued"] == len(frames)
    assert metrics["ring_dequeued"] == len(frames)
    assert metrics["source_frames"] == len(frames)
    assert metrics["batches_submitted"] == threaded_path.metrics()["batches"]
    assert metrics["frames_submitted"] == len(frames)
    assert metrics["ring_occupancy"] == 0
    assert metrics["ring_peak_occupancy"] <= ring_capacity
    assert metrics["ring_full_events"] == 0
    assert metrics["remaining_ring"] == 0
    assert metrics["stopped_early"] is False
    assert threaded_path.metrics()["packets"] == serial_path.metrics()["packets"]
    assert threaded_path.metrics()["passed"] == serial_path.metrics()["passed"]
    assert threaded_path.metrics()["dropped"] == serial_path.metrics()["dropped"]


def test_threaded_matches_run_live_and_requests_only_free_slots():
    ruleset = parse_rules_text(RULES)
    frames = _frames()

    class _WatchingSource(ListSource):
        def __init__(self, items):
            super().__init__(items)
            self.requests: list[int] = []

        def receive(self, max_frames):
            self.requests.append(max_frames)
            return super().receive(max_frames)

    expected = run_live(
        LivePath(CpuBatchClassifier(ruleset)), frames, batch_size=2
    )
    source = _WatchingSource(frames)
    path = LivePath(CpuBatchClassifier(ruleset))
    decisions = run_threaded_ingest(
        source, path, ring_capacity=2, batch_size=2
    )
    assert _decisions(decisions) == _decisions(expected)
    assert source.requests
    assert max(source.requests) <= 2


def test_threaded_honors_live_path_backpressure_retry():
    ruleset = parse_rules_text(RULES)
    frames = _frames(count=2)

    class _DenyOncePath(LivePath):
        def __init__(self, classifier):
            super().__init__(classifier, max_inflight_batches=2)
            self.denials = 0

        def submit(self, batch):
            if self.denials == 0:
                self.denials += 1
                self._backpressure_events += 1
                return False
            return super().submit(batch)

    path = _DenyOncePath(CpuBatchClassifier(ruleset))
    pipeline = ThreadedIngest(
        ListSource(frames), path, ring_capacity=16, batch_size=2
    )
    decisions = pipeline.run()
    assert [d.index for d in decisions] == list(range(len(frames)))
    assert pipeline.metrics()["live_backpressure_retries"] == 1
    assert path.metrics()["backpressure_events"] == 1
    assert path.metrics()["packets"] == len(frames)
    assert path.metrics()["pending_batches"] == 0


def test_threaded_producer_waits_when_ring_is_full():
    ruleset = parse_rules_text(RULES)
    frames = _frames(count=2)  # 10 frames
    started = threading.Event()
    release = threading.Event()
    real = CpuBatchClassifier(ruleset)

    class _BlockingClassifier:
        def __init__(self) -> None:
            self.calls = 0

        def classify_batch(self, batch):
            self.calls += 1
            if self.calls == 1:
                started.set()
                assert release.wait(timeout=5.0)
            return real.classify_batch(batch)

    path = LivePath(_BlockingClassifier(), max_inflight_batches=1)
    pipeline = ThreadedIngest(
        ListSource(frames),
        path,
        ring_capacity=2,
        batch_size=1,
        poll_interval=0.01,
    )
    result: dict[str, object] = {}

    def _run() -> None:
        result["decisions"] = pipeline.run()

    runner = threading.Thread(target=_run)
    runner.start()
    try:
        assert started.wait(timeout=5.0)
        _wait_until(lambda: pipeline.metrics()["producer_waits"] >= 1)
        assert pipeline.metrics()["ring_peak_occupancy"] == 2
    finally:
        release.set()
        runner.join(timeout=5.0)
    assert not runner.is_alive()
    decisions = result["decisions"]
    assert [d.index for d in decisions] == list(range(len(frames)))
    assert pipeline.metrics()["producer_waits"] >= 1
    assert pipeline.metrics()["remaining_ring"] == 0


def test_threaded_transient_empty_source_flushes_and_finishes():
    ruleset = parse_rules_text(RULES)
    frames = _frames()[:3]

    class _BurstySource:
        def __init__(self) -> None:
            self.batches = [frames[:2], [], frames[2:]]
            self.done = False

        @property
        def exhausted(self) -> bool:
            return self.done

        def receive(self, max_frames):
            if self.batches:
                batch = self.batches.pop(0)
                if not self.batches:
                    self.done = True
                return batch
            self.done = True
            return []

    path = LivePath(CpuBatchClassifier(ruleset))
    pipeline = ThreadedIngest(
        _BurstySource(),
        path,
        ring_capacity=8,
        batch_size=4,
        poll_interval=0.01,
    )
    decisions = pipeline.run()
    assert [d.index for d in decisions] == [0, 1, 2]
    assert path.metrics()["packets"] == 3
    metrics = pipeline.metrics()
    assert metrics["source_frames"] == 3
    assert metrics["idle_polls"] >= 1
    assert metrics["ring_dequeued"] == 3


def test_threaded_rejects_source_overfill():
    ruleset = parse_rules_text(RULES)
    frames = _frames()[:3]

    class _GreedySource:
        @property
        def exhausted(self) -> bool:
            return False

        def receive(self, max_frames):
            return list(frames)

    path = LivePath(CpuBatchClassifier(ruleset))
    pipeline = ThreadedIngest(
        _GreedySource(), path, ring_capacity=2, batch_size=2
    )
    with pytest.raises(ValueError):
        pipeline.run()


def test_threaded_pcap_source_errors_propagate(tmp_path):
    ruleset = parse_rules_text(RULES)
    path = LivePath(CpuBatchClassifier(ruleset))
    bad = tmp_path / "bad.pcap"
    bad.write_bytes(b"not a pcap")
    pipeline = ThreadedIngest(PcapSource(bad), path, ring_capacity=4)
    with pytest.raises(PcapError):
        pipeline.run()
    missing = ThreadedIngest(
        PcapSource(tmp_path / "missing.pcap"), path, ring_capacity=4
    )
    with pytest.raises(OSError):
        missing.run()


def test_threaded_stop_drains_ring_and_marks_stopped_early():
    ruleset = parse_rules_text(RULES)
    frames = _frames(count=10)  # 50 frames
    path = LivePath(CpuBatchClassifier(ruleset))
    sink = RecordingSink()
    pipeline = ThreadedIngest(
        ListSource(frames),
        path,
        ring_capacity=8,
        batch_size=2,
        sink=sink,
        poll_interval=0.01,
    )

    class _StoppingSink:
        def emit(self, decision):
            sink.emit(decision)
            pipeline.stop()

    pipeline.sink = _StoppingSink()
    decisions = pipeline.run()
    metrics = pipeline.metrics()
    assert metrics["stopped_early"] is True
    assert metrics["remaining_ring"] == 0
    assert 2 <= len(decisions) < len(frames)
    assert [d.index for d in decisions] == list(range(len(decisions)))
    assert _decisions(sink.decisions) == _decisions(decisions)
    assert metrics["ring_enqueued"] == len(decisions)
    assert metrics["ring_dequeued"] == len(decisions)
    assert path.metrics()["packets"] == len(decisions)


def test_threaded_sink_error_stops_pipeline_and_raises():
    ruleset = parse_rules_text(RULES)
    frames = _frames(count=10)
    path = LivePath(CpuBatchClassifier(ruleset))

    class _BrokenSink:
        def __init__(self) -> None:
            self.count = 0

        def emit(self, decision):
            self.count += 1
            if self.count == 1:
                raise RuntimeError("sink failed")

    pipeline = ThreadedIngest(
        ListSource(frames),
        path,
        ring_capacity=8,
        batch_size=2,
        sink=_BrokenSink(),
        poll_interval=0.01,
    )
    with pytest.raises(RuntimeError, match="sink failed"):
        pipeline.run()
    assert not any(
        thread.name in ("firebreak-producer", "firebreak-consumer")
        and thread.is_alive()
        for thread in threading.enumerate()
    )


def test_threaded_pcap_source_end_to_end(tmp_path):
    ruleset = parse_rules_text(RULES)
    frames = _frames()
    pcap_path = _write_pcap(tmp_path, frames)
    path = LivePath(CpuBatchClassifier(ruleset))
    pipeline = ThreadedIngest(
        PcapSource(pcap_path), path, ring_capacity=4, batch_size=2
    )
    decisions = pipeline.run()
    assert [d.index for d in decisions] == [0, 1, 2, 3, 4]
    assert decisions[4].reason == "unparsed-frame"
    assert pipeline.metrics()["source_frames"] == 5


def _write_cli_fixtures(tmp_path: Path):
    rules_path = tmp_path / "rules.yaml"
    rules_path.write_text(RULES, encoding="utf-8")
    pcap_path = _write_pcap(tmp_path, _frames())
    return rules_path, pcap_path


def test_threaded_cli_text(tmp_path, capsys):
    rules_path, pcap_path = _write_cli_fixtures(tmp_path)
    rc = main(
        [
            "ingest",
            "--rules",
            str(rules_path),
            "--pipeline",
            "threaded",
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
    assert any(line.startswith("Threaded: producer waited ") for line in lines)
    assert any(line.endswith("frames left in ring 0") for line in lines)


def test_threaded_cli_json_matches_serial(tmp_path, capsys):
    rules_path, pcap_path = _write_cli_fixtures(tmp_path)
    base_args = [
        "ingest",
        "--rules",
        str(rules_path),
        "--batch-size",
        "2",
        "--ring-capacity",
        "3",
        "--json",
    ]
    rc = main(base_args + [str(pcap_path)])
    assert rc == 0
    serial_doc = json.loads(capsys.readouterr().out)
    assert serial_doc["pipeline"] == "serial"
    assert "threaded" not in serial_doc

    rc = main(base_args + ["--pipeline", "threaded", str(pcap_path)])
    assert rc == 0
    threaded_doc = json.loads(capsys.readouterr().out)
    assert threaded_doc["pipeline"] == "threaded"
    assert threaded_doc["threaded"] is True
    assert threaded_doc["decisions"] == serial_doc["decisions"]
    for key in (
        "engine",
        "batch_size",
        "ring_capacity",
        "ring_enqueued",
        "ring_dequeued",
        "ring_full_events",
        "source_frames",
        "batches_submitted",
        "frames_submitted",
        "live_backpressure_retries",
        "packets",
        "passed",
        "dropped",
    ):
        assert threaded_doc[key] == serial_doc[key], key
    assert threaded_doc["producer_waits"] >= 0
    assert threaded_doc["consumer_waits"] >= 0
    assert threaded_doc["idle_polls"] >= 0
    assert threaded_doc["stopped_early"] is False
    assert threaded_doc["remaining_ring"] == 0


def test_threaded_cli_errors(tmp_path, capsys):
    rules_path, pcap_path = _write_cli_fixtures(tmp_path)
    rc = main(
        [
            "ingest",
            "--pipeline",
            "threaded",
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
        [
            "ingest",
            "--pipeline",
            "threaded",
            "--rules",
            str(rules_path),
            str(bad_pcap),
        ]
    )
    assert rc == 2
    assert "error:" in capsys.readouterr().err
    with pytest.raises(SystemExit):
        main(
            [
                "ingest",
                "--pipeline",
                "bogus",
                "--rules",
                str(rules_path),
                str(pcap_path),
            ]
        )
