"""Tests for fail-closed live verdict application (firebreak.livepath)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from firebreak.classifier import Classifier
from firebreak.cli import main
from firebreak.livepath import (
    ACTION_ENFORCEMENT,
    DROP,
    PASS,
    REASON_DEFAULT,
    REASON_FAULT,
    REASON_INVALID_ACTION,
    REASON_MISMATCHED_VERDICT,
    REASON_MISSING_VERDICT,
    REASON_QUARANTINE,
    REASON_RULE,
    REASON_UNPARSED,
    CpuBatchClassifier,
    EngineVerdict,
    LivePath,
    decide_verdict,
    run_live,
)
from firebreak.pcap import RawFrame, parse_frame
from firebreak.rules import VALID_ACTIONS, parse_rules_text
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

ACCEPT_DEFAULT_RULES = """
version: 1
default_action: accept
rules:
  - name: drop-telnet
    action: drop
    protocol: tcp
    dst_port: 23
"""


class _StubClassifier:
    """Classifier stub that returns fixed verdicts or raises."""

    def __init__(self, result: object) -> None:
        self.result = result

    def classify_batch(self, frames):
        if isinstance(self.result, Exception):
            raise self.result
        if callable(self.result):
            return self.result(frames)
        return self.result


def _raw_frame(data: bytes, index: int) -> RawFrame:
    return RawFrame(
        index=index,
        ts_sec=1700000000,
        ts_frac=index + 1,
        ts_resolution=1_000_000,
        orig_len=len(data),
        data=data,
    )


def _fixture_frames() -> list[RawFrame]:
    frames = [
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
    return [_raw_frame(data, index) for index, data in enumerate(frames)]


def test_action_mapping_applies_rule_decisions():
    ruleset = parse_rules_text(RULES)
    path = LivePath(CpuBatchClassifier(ruleset))
    decisions = path.process_batch(_fixture_frames())
    assert [
        (d.index, d.action, d.verdict_action, d.rule, d.reason)
        for d in decisions
    ] == [
        (0, PASS, "accept", "allow-web", REASON_RULE),
        (1, DROP, "drop", None, REASON_DEFAULT),
        (2, PASS, "mark", "dns-mark", REASON_RULE),
        (3, PASS, "log", "log-icmp", REASON_RULE),
        (4, DROP, "drop", None, REASON_UNPARSED),
    ]
    assert decisions[2].mark is True and decisions[2].log is False
    assert decisions[3].log is True and decisions[3].mark is False
    assert decisions[4].log is True and decisions[4].mark is False
    metrics = path.metrics()
    assert metrics["batches"] == 1
    assert metrics["packets"] == 5
    assert metrics["passed"] == 3
    assert metrics["dropped"] == 2
    assert metrics["logged"] == 2
    assert metrics["marked"] == 1
    assert metrics["unparsed_frames"] == 1
    assert metrics["fault_batches"] == 0
    assert metrics["faults"] == []


def test_action_table_covers_every_rule_action():
    assert set(ACTION_ENFORCEMENT) == set(VALID_ACTIONS)
    assert ACTION_ENFORCEMENT == {
        "accept": (PASS, False, False),
        "drop": (DROP, False, False),
        "mark": (PASS, False, True),
        "log": (PASS, True, False),
    }


@pytest.mark.parametrize("action", [None, "", "allow", "ACCEPT", "pass"])
def test_unknown_actions_fail_closed(action):
    decision = decide_verdict(EngineVerdict(index=7, action=action, rule="r"))
    assert decision.action == DROP
    assert decision.reason == REASON_INVALID_ACTION
    assert decision.log is True
    assert decision.index == 7
    assert decision.verdict_action == action


def test_unparsed_frames_drop_even_with_accept_default():
    ruleset = parse_rules_text(ACCEPT_DEFAULT_RULES)
    frames = _fixture_frames()
    offline = Classifier(ruleset)
    raw = [
        offline.classify_packet(parse_frame(frame.data, index=frame.index))
        for frame in frames
    ]
    assert raw[4].action == "accept"
    path = LivePath(CpuBatchClassifier(ruleset))
    decisions = path.process_batch(frames)
    assert decisions[4].action == DROP
    assert decisions[4].reason == REASON_UNPARSED
    assert decisions[4].log is True
    assert decisions[1].action == DROP
    assert decisions[1].rule == "drop-telnet"
    assert decisions[1].reason == REASON_RULE
    assert decisions[0].action == PASS
    assert decisions[0].reason == REASON_DEFAULT
    assert path.metrics()["unparsed_frames"] == 1


def test_missing_mismatched_and_extra_verdicts_fail_closed():
    frames = _fixture_frames()[:3]
    verdicts = [
        EngineVerdict(index=0, action="accept", rule="ok"),
        EngineVerdict(index=99, action="accept", rule="late"),
        EngineVerdict(index=2, action="accept", rule="ok"),
        EngineVerdict(index=3, action="accept", rule="extra"),
    ]
    path = LivePath(_StubClassifier(verdicts))
    decisions = path.process_batch(frames)
    assert decisions[0].action == PASS
    assert decisions[0].reason == REASON_RULE
    assert decisions[1].action == DROP
    assert decisions[1].reason == REASON_MISMATCHED_VERDICT
    assert decisions[1].log is True
    assert decisions[2].action == PASS
    metrics = path.metrics()
    assert metrics["mismatched_verdict_packets"] == 1
    assert metrics["missing_verdict_packets"] == 0
    assert metrics["extra_verdicts"] == 1


def test_missing_verdicts_drop_remaining_frames():
    frames = _fixture_frames()[:3]
    path = LivePath(
        _StubClassifier([EngineVerdict(index=0, action="accept", rule="ok")])
    )
    decisions = path.process_batch(frames)
    assert decisions[0].action == PASS
    assert [d.reason for d in decisions[1:]] == [
        REASON_MISSING_VERDICT,
        REASON_MISSING_VERDICT,
    ]
    assert all(d.action == DROP and d.log for d in decisions[1:])
    assert path.metrics()["missing_verdict_packets"] == 2


def test_invalid_action_verdict_is_counted():
    frames = _fixture_frames()[:2]
    verdicts = [
        EngineVerdict(index=0, action="allow", rule="weird"),
        EngineVerdict(index=1, action="accept", rule="ok"),
    ]
    path = LivePath(_StubClassifier(verdicts))
    decisions = path.process_batch(frames)
    assert decisions[0].action == DROP
    assert decisions[0].reason == REASON_INVALID_ACTION
    assert decisions[0].verdict_action == "allow"
    assert decisions[1].action == PASS
    assert path.metrics()["invalid_action_packets"] == 1


def test_classifier_fault_drops_batch_then_recovers():
    ruleset = parse_rules_text(RULES)
    real = CpuBatchClassifier(ruleset)

    class _Flaky:
        def __init__(self) -> None:
            self.calls = 0

        def classify_batch(self, frames):
            self.calls += 1
            if self.calls == 1:
                raise RuntimeError("cuda error")
            return real.classify_batch(frames)

    frames = _fixture_frames()
    path = LivePath(_Flaky())
    batch1 = path.process_batch(frames[:2])
    assert [(d.index, d.action, d.reason) for d in batch1] == [
        (0, DROP, REASON_FAULT),
        (1, DROP, REASON_FAULT),
    ]
    assert all(d.log for d in batch1)
    assert all(d.verdict_action is None for d in batch1)
    metrics = path.metrics()
    assert metrics["fault_batches"] == 1
    assert metrics["fault_packets"] == 2
    assert metrics["recovered_batches"] == 0
    assert metrics["faults"] == [
        {"batch": 0, "error": "RuntimeError", "message": "cuda error"}
    ]

    batch2 = path.process_batch(frames[2:])
    assert [d.action for d in batch2] == [PASS, PASS, DROP]
    assert batch2[2].reason == REASON_UNPARSED
    metrics = path.metrics()
    assert metrics["batches"] == 2
    assert metrics["packets"] == 5
    assert metrics["passed"] == 2
    assert metrics["dropped"] == 3
    assert metrics["fault_batches"] == 1
    assert metrics["fault_packets"] == 2
    assert metrics["recovered_batches"] == 1


def test_bounded_queue_applies_backpressure():
    ruleset = parse_rules_text(RULES)
    frames = _fixture_frames()
    path = LivePath(CpuBatchClassifier(ruleset), max_inflight_batches=2)
    assert path.submit(frames[:1]) is True
    assert path.submit(frames[1:2]) is True
    assert path.pending_batches == 2
    assert path.submit(frames[2:3]) is False
    assert path.metrics()["backpressure_events"] == 1
    assert path.pending_batches == 2
    decisions = path.drain()
    assert [d.index for d in decisions] == [0, 1]
    assert path.pending_batches == 0
    assert path.metrics()["batches"] == 2
    assert path.submit(frames[2:3]) is True
    assert [d.index for d in path.drain()] == [2]
    with pytest.raises(ValueError):
        LivePath(CpuBatchClassifier(ruleset), max_inflight_batches=0)


def test_run_live_chunks_batches_and_honors_backpressure():
    ruleset = parse_rules_text(RULES)
    frames = _fixture_frames()
    path = LivePath(CpuBatchClassifier(ruleset), max_inflight_batches=1)
    decisions = run_live(path, frames, batch_size=2)
    assert [d.index for d in decisions] == list(range(5))
    metrics = path.metrics()
    assert metrics["batches"] == 3
    assert metrics["backpressure_events"] == 2
    assert metrics["pending_batches"] == 0
    assert metrics["packets"] == 5
    assert run_live(path, [], batch_size=2) == []
    assert path.metrics()["batches"] == 3
    with pytest.raises(ValueError):
        run_live(path, frames, batch_size=0)


def test_empty_batch_is_ignored():
    path = LivePath(CpuBatchClassifier(parse_rules_text(RULES)))
    assert path.process_batch([]) == []
    assert path.metrics()["batches"] == 0
    assert path.metrics()["packets"] == 0


def _write_cli_fixtures(tmp_path: Path, rules: str = RULES):
    rules_path = tmp_path / "rules.yaml"
    rules_path.write_text(rules, encoding="utf-8")
    frames = _fixture_frames()
    pcap_path = tmp_path / "sample.pcap"
    pcap_path.write_bytes(
        pcapgen.pcap([(f.ts_sec, f.ts_frac, f.data) for f in frames])
    )
    return rules_path, pcap_path


def test_live_apply_cli_text(tmp_path, capsys):
    rules_path, pcap_path = _write_cli_fixtures(tmp_path)
    rc = main(
        [
            "live-apply",
            "--rules",
            str(rules_path),
            "--batch-size",
            "2",
            "--max-inflight",
            "1",
            str(pcap_path),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    lines = captured.out.splitlines()
    assert lines[0] == "0 pass accept allow-web"
    assert lines[1] == "1 drop drop -"
    assert lines[2] == "2 pass mark dns-mark mark"
    assert lines[3] == "3 pass log log-icmp log"
    assert lines[4] == "4 drop drop - log reason=unparsed-frame"
    assert "Packets: 5 (3 passed, 2 dropped; 2 logged, 1 marked)" in lines
    assert "Batches: 3 (queue limit 1, backpressure events 2)" in lines
    assert (
        "Faults: 0 batches, 0 packets dropped "
        "(0 batches processed after faults)" in lines
    )
    assert (
        "Fail-closed: 0 invalid actions, 1 unparsed frames, "
        "0 missing verdicts, 0 mismatched verdicts" in lines
    )


def test_live_apply_cli_json(tmp_path, capsys):
    rules_path, pcap_path = _write_cli_fixtures(tmp_path)
    rc = main(["live-apply", "--rules", str(rules_path), "--json", str(pcap_path)])
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    document = json.loads(captured.out)
    assert document["engine"] == "cpu-live"
    assert document["gpu"] is None
    assert document["batch_size"] == 256
    assert document["packets"] == 5
    assert document["passed"] == 3
    assert document["dropped"] == 2
    assert document["logged"] == 2
    assert document["marked"] == 1
    assert document["fault_batches"] == 0
    assert document["backpressure_events"] == 0
    assert document["unparsed_frames"] == 1
    assert [d["index"] for d in document["decisions"]] == [0, 1, 2, 3, 4]
    assert document["decisions"][4] == {
        "index": 4,
        "action": "drop",
        "verdict_action": "drop",
        "rule": None,
        "generation": None,
        "log": True,
        "mark": False,
        "reason": "unparsed-frame",
    }


def test_live_apply_cli_accept_default_still_drops_unparsed(tmp_path, capsys):
    rules_path, pcap_path = _write_cli_fixtures(tmp_path, ACCEPT_DEFAULT_RULES)
    rc = main(["live-apply", "--rules", str(rules_path), str(pcap_path)])
    captured = capsys.readouterr()
    assert rc == 0
    lines = captured.out.splitlines()
    assert lines[0] == "0 pass accept -"
    assert lines[1] == "1 drop drop drop-telnet"
    assert lines[4] == "4 drop accept - log reason=unparsed-frame"
    assert "Packets: 5 (3 passed, 2 dropped; 1 logged, 0 marked)" in lines


def test_live_apply_cli_rejects_bad_rules(tmp_path, capsys):
    rules_path, pcap_path = _write_cli_fixtures(
        tmp_path, "default_action: nope\nrules: []\n"
    )
    rc = main(["live-apply", "--rules", str(rules_path), str(pcap_path)])
    captured = capsys.readouterr()
    assert rc == 2
    assert "error:" in captured.err


def test_live_apply_cli_rejects_bad_pcap(tmp_path, capsys):
    rules_path, _ = _write_cli_fixtures(tmp_path)
    bad = tmp_path / "bad.pcap"
    bad.write_bytes(b"not a pcap")
    rc = main(["live-apply", "--rules", str(rules_path), str(bad)])
    captured = capsys.readouterr()
    assert rc == 2
    assert "error:" in captured.err


def test_live_apply_cli_missing_pcap(tmp_path, capsys):
    rules_path, _ = _write_cli_fixtures(tmp_path)
    rc = main(
        [
            "live-apply",
            "--rules",
            str(rules_path),
            str(tmp_path / "missing.pcap"),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 1
    assert "cannot read pcap file" in captured.err


def test_consecutive_faults_latch_quarantine_until_reset():
    ruleset = parse_rules_text(RULES)
    real = CpuBatchClassifier(ruleset)

    class _Flaky:
        def __init__(self) -> None:
            self.calls = 0

        def classify_batch(self, frames):
            self.calls += 1
            if self.calls <= 2:
                raise RuntimeError(f"fault {self.calls}")
            return real.classify_batch(frames)

    classifier = _Flaky()
    frames = _fixture_frames()
    path = LivePath(classifier, max_consecutive_faults=2)
    first = path.process_batch(frames[:2])
    assert [(d.action, d.reason, d.log) for d in first] == [
        (DROP, REASON_FAULT, True),
        (DROP, REASON_FAULT, True),
    ]
    assert path.quarantined is False
    assert path.consecutive_faults == 1
    metrics = path.metrics()
    assert metrics["quarantined"] == 0
    assert metrics["quarantine_events"] == 0

    second = path.process_batch(frames[2:4])
    assert [d.reason for d in second] == [REASON_FAULT, REASON_FAULT]
    assert path.quarantined is True
    assert path.consecutive_faults == 2
    metrics = path.metrics()
    assert metrics["quarantined"] == 1
    assert metrics["max_consecutive_faults"] == 2
    assert metrics["quarantine_events"] == 1
    assert classifier.calls == 2

    third = path.process_batch(frames[4:])
    assert [
        (d.index, d.action, d.reason, d.verdict_action, d.log)
        for d in third
    ] == [(4, DROP, REASON_QUARANTINE, None, True)]
    assert classifier.calls == 2
    metrics = path.metrics()
    assert metrics["batches"] == 3
    assert metrics["packets"] == 5
    assert metrics["fault_batches"] == 2
    assert metrics["fault_packets"] == 4
    assert metrics["recovered_batches"] == 0
    assert metrics["quarantine_batches"] == 1
    assert metrics["quarantine_packets"] == 1
    assert metrics["quarantine_events"] == 1

    assert path.reset() is True
    assert path.quarantined is False
    assert path.consecutive_faults == 0
    assert path.reset() is False
    metrics = path.metrics()
    assert metrics["quarantine_resets"] == 1
    assert metrics["quarantined"] == 0

    recovered = path.process_batch(frames[:3])
    assert [d.action for d in recovered] == [PASS, DROP, PASS]
    assert classifier.calls == 3
    metrics = path.metrics()
    assert metrics["recovered_batches"] == 1
    assert metrics["quarantine_batches"] == 1


def test_success_resets_consecutive_fault_streak():
    ruleset = parse_rules_text(RULES)
    real = CpuBatchClassifier(ruleset)
    outcomes = ["fault", "ok", "fault", "fault"]

    class _Scripted:
        def __init__(self) -> None:
            self.calls = 0

        def classify_batch(self, frames):
            outcome = outcomes[self.calls]
            self.calls += 1
            if outcome == "fault":
                raise RuntimeError("boom")
            return real.classify_batch(frames)

    frames = _fixture_frames()[:2]
    path = LivePath(_Scripted(), max_consecutive_faults=2)
    assert path.process_batch(frames)[0].reason == REASON_FAULT
    assert path.consecutive_faults == 1
    assert path.quarantined is False
    assert path.process_batch(frames)[0].action == PASS
    assert path.consecutive_faults == 0
    assert path.quarantined is False
    assert path.process_batch(frames)[0].reason == REASON_FAULT
    assert path.consecutive_faults == 1
    assert path.quarantined is False
    assert path.process_batch(frames)[0].reason == REASON_FAULT
    assert path.quarantined is True
    assert path.metrics()["quarantine_events"] == 1


def test_quarantine_is_opt_in_and_validates_threshold():
    ruleset = parse_rules_text(RULES)
    frames = _fixture_frames()[:1]

    class _AlwaysFault:
        def classify_batch(self, frames):
            raise RuntimeError("always failing")

    path = LivePath(_AlwaysFault())
    for _ in range(3):
        assert path.process_batch(frames)[0].reason == REASON_FAULT
    assert path.quarantined is False
    assert path.metrics()["quarantined"] == 0
    assert path.metrics()["max_consecutive_faults"] == 0

    with pytest.raises(ValueError):
        LivePath(CpuBatchClassifier(ruleset), max_consecutive_faults=0)
    with pytest.raises(ValueError):
        LivePath(CpuBatchClassifier(ruleset), max_consecutive_faults=-1)


def test_live_apply_cli_quarantine_flag_and_metrics(tmp_path, capsys):
    rules_path, pcap_path = _write_cli_fixtures(tmp_path)
    rc = main(
        [
            "live-apply",
            "--rules",
            str(rules_path),
            "--quarantine-after",
            "2",
            "--json",
            str(pcap_path),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    document = json.loads(captured.out)
    assert document["quarantine_after"] == 2
    assert document["max_consecutive_faults"] == 2
    assert document["quarantined"] == 0
    assert document["consecutive_faults"] == 0
    assert document["quarantine_events"] == 0

    rc = main(
        [
            "live-apply",
            "--rules",
            str(rules_path),
            "--quarantine-after",
            "2",
            str(pcap_path),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    lines = captured.out.splitlines()
    assert any(
        line.startswith("Quarantine: clear (threshold 2, ") for line in lines
    )
