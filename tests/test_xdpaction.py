"""Tests for the XDP verdict map and action shim model (firebreak.xdpaction)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from firebreak.cli import main
from firebreak.livepath import (
    CpuBatchClassifier,
    LiveDecision,
    LivePath,
    run_live,
)
from firebreak.pcap import RawFrame
from firebreak.rules import parse_rules_text
from firebreak.xdpaction import (
    DEFAULT_MAP_SLOTS,
    REASON_DROP,
    REASON_INVALID_ACTION,
    REASON_MISMATCHED_VERDICT,
    REASON_MISSING_SHARD,
    REASON_MISSING_VERDICT,
    REASON_PASS,
    REASON_STALE_VERDICT,
    VERDICT_FLAG_LOG,
    VERDICT_FLAG_MARK,
    ShardedActionShim,
    ShardedVerdictMap,
    VerdictMapSink,
    VerdictShimPath,
    XdpAction,
    XdpActionResult,
    XdpActionShim,
    XdpVerdictEntry,
    XdpVerdictMap,
    entry_from_decision,
    run_xdp_actions,
    sharded_verdict_metrics,
    verdict_shim_metrics,
    xdp_action_metrics,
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


def test_action_codes_match_linux_uapi():
    assert int(XdpAction.ABORTED) == 0
    assert int(XdpAction.DROP) == 1
    assert int(XdpAction.PASS) == 2
    assert int(XdpAction.TX) == 3
    assert int(XdpAction.REDIRECT) == 4
    assert XdpAction.PASS.label == "XDP_PASS"
    assert XdpAction.DROP.label == "XDP_DROP"
    assert XdpAction.TX.label == "XDP_TX"
    assert DEFAULT_MAP_SLOTS == 256


def test_entry_from_decision_maps_actions_and_flags():
    pass_entry = entry_from_decision(_decision(0, "pass", "allow-web"), 3)
    assert pass_entry == XdpVerdictEntry(
        action=int(XdpAction.PASS), frame=0, generation=3, flags=0
    )
    assert not pass_entry.log and not pass_entry.mark

    log_entry = entry_from_decision(
        LiveDecision(index=1, action="pass", log=True, reason="rule"), 2
    )
    assert log_entry.action == int(XdpAction.PASS)
    assert log_entry.flags == VERDICT_FLAG_LOG
    assert log_entry.log and not log_entry.mark

    mark_entry = entry_from_decision(
        LiveDecision(index=2, action="pass", mark=True, reason="rule"), 2
    )
    assert mark_entry.flags == VERDICT_FLAG_MARK
    assert mark_entry.mark and not mark_entry.log

    drop_entry = entry_from_decision(
        LiveDecision(index=3, action="drop", log=True, reason="quarantined"),
        1,
    )
    assert drop_entry.action == int(XdpAction.DROP)
    assert drop_entry.flags == VERDICT_FLAG_LOG


def test_entry_from_decision_unknown_action_fails_closed():
    decision = LiveDecision(
        index=3, action="allow", log=False, mark=True, reason="rule"
    )
    entry = entry_from_decision(decision, 1)
    assert entry.action == int(XdpAction.DROP)
    assert entry.generation == 1
    assert entry.flags == VERDICT_FLAG_LOG
    assert entry.log and not entry.mark

    with pytest.raises(ValueError):
        entry_from_decision(decision, -1)
    with pytest.raises(ValueError):
        entry_from_decision(LiveDecision(index=-1, action="pass"))


def test_verdict_map_slots_overwrites_and_validation():
    verdict_map = XdpVerdictMap(4)
    assert verdict_map.slots == 4
    assert verdict_map.occupied == 0
    assert verdict_map.slot_for(5) == 1

    entry0 = XdpVerdictEntry(int(XdpAction.PASS), frame=0, generation=1)
    assert verdict_map.put(entry0) == 0
    assert verdict_map.get(0) == entry0
    assert verdict_map.get(4) == entry0
    assert verdict_map.occupied == 1
    assert verdict_map.published == 1
    assert verdict_map.overwrites == 0

    entry4 = XdpVerdictEntry(
        int(XdpAction.DROP), frame=4, generation=1, flags=VERDICT_FLAG_LOG
    )
    assert verdict_map.put(entry4) == 0
    assert verdict_map.get(0) == entry4
    assert verdict_map.occupied == 1
    assert verdict_map.published == 2
    assert verdict_map.overwrites == 1
    assert verdict_map.stats() == {
        "slots": 4,
        "occupied": 1,
        "published": 2,
        "overwrites": 1,
    }

    verdict_map.reset()
    assert verdict_map.occupied == 0
    assert verdict_map.get(4) is None
    assert verdict_map.published == 2

    with pytest.raises(ValueError):
        XdpVerdictMap(0)
    with pytest.raises(ValueError):
        verdict_map.slot_for(-1)
    with pytest.raises(ValueError):
        verdict_map.get(-1)
    with pytest.raises(ValueError):
        verdict_map.put(XdpVerdictEntry(True, 0))
    with pytest.raises(ValueError):
        verdict_map.put(XdpVerdictEntry(2, -1))
    with pytest.raises(ValueError):
        verdict_map.put(XdpVerdictEntry(2, 0, generation=-1))
    with pytest.raises(ValueError):
        verdict_map.put(XdpVerdictEntry(2, 0, flags=4))
    with pytest.raises(ValueError):
        verdict_map.put(XdpVerdictEntry(2, 0, flags=True))


def test_shim_applies_pass_drop_and_flags():
    verdict_map = XdpVerdictMap(8)
    verdict_map.put(XdpVerdictEntry(int(XdpAction.PASS), 0, 1, 0))
    verdict_map.put(
        XdpVerdictEntry(int(XdpAction.PASS), 1, 1, VERDICT_FLAG_LOG)
    )
    verdict_map.put(
        XdpVerdictEntry(int(XdpAction.PASS), 2, 1, VERDICT_FLAG_MARK)
    )
    verdict_map.put(
        XdpVerdictEntry(int(XdpAction.DROP), 3, 1, VERDICT_FLAG_LOG)
    )
    verdict_map.put(
        XdpVerdictEntry(int(XdpAction.DROP), 4, 1, VERDICT_FLAG_MARK)
    )
    shim = XdpActionShim(verdict_map)

    r0 = shim.apply(0, 1)
    assert r0 == XdpActionResult(
        index=0, action=XdpAction.PASS, flags=0, reason=REASON_PASS
    )
    assert r0.passed and not r0.dropped and not r0.log and not r0.mark
    r1 = shim.apply(1, 1)
    assert r1.passed and r1.log and not r1.mark
    r2 = shim.apply(2, 1)
    assert r2.passed and r2.mark and not r2.log
    r3 = shim.apply(3, 1)
    assert r3.dropped and r3.log and not r3.mark
    assert r3.reason == REASON_DROP
    r4 = shim.apply(4, 1)
    assert r4.dropped and not r4.log and not r4.mark
    assert r4.reason == REASON_DROP

    metrics = shim.metrics()
    assert metrics["xdp_action_applied"] == 5
    assert metrics["xdp_action_passed"] == 3
    assert metrics["xdp_action_dropped"] == 2
    assert metrics["xdp_action_verdict_drops"] == 2
    assert metrics["xdp_action_fail_closed_drops"] == 0
    assert metrics["xdp_action_logged"] == 2
    assert metrics["xdp_action_marked"] == 1
    assert metrics["xdp_action_mark_ignored"] == 1
    assert r0.to_dict() == {
        "index": 0,
        "action": "XDP_PASS",
        "action_code": 2,
        "log": False,
        "mark": False,
        "reason": "pass",
    }
    assert r3.to_dict()["action"] == "XDP_DROP"
    assert r3.to_dict()["action_code"] == 1


def test_shim_fail_closed_missing_mismatched_stale_invalid():
    verdict_map = XdpVerdictMap(4)
    shim = XdpActionShim(verdict_map)

    missing = shim.apply(0, 1)
    assert missing.dropped and missing.log and not missing.mark
    assert missing.reason == REASON_MISSING_VERDICT

    verdict_map.put(XdpVerdictEntry(int(XdpAction.PASS), frame=5, generation=1))
    mismatched = shim.apply(1, 1)
    assert mismatched.dropped and mismatched.log and not mismatched.mark
    assert mismatched.reason == REASON_MISMATCHED_VERDICT

    verdict_map.put(XdpVerdictEntry(int(XdpAction.PASS), frame=2, generation=1))
    stale = shim.apply(2, 2)
    assert stale.dropped and stale.log and not stale.mark
    assert stale.reason == REASON_STALE_VERDICT

    invalid_codes = (
        int(XdpAction.TX),
        int(XdpAction.REDIRECT),
        int(XdpAction.ABORTED),
        99,
        -1,
    )
    for code in invalid_codes:
        verdict_map.put(
            XdpVerdictEntry(code, frame=3, generation=1, flags=VERDICT_FLAG_MARK)
        )
        result = shim.apply(3, 1)
        assert result.action is XdpAction.DROP
        assert result.reason == REASON_INVALID_ACTION
        assert result.log and not result.mark

    metrics = shim.metrics()
    assert metrics["xdp_action_applied"] == 8
    assert metrics["xdp_action_passed"] == 0
    assert metrics["xdp_action_dropped"] == 8
    assert metrics["xdp_action_verdict_drops"] == 0
    assert metrics["xdp_action_fail_closed_drops"] == 8
    assert metrics["xdp_action_missing_verdicts"] == 1
    assert metrics["xdp_action_mismatched_verdicts"] == 1
    assert metrics["xdp_action_stale_verdicts"] == 1
    assert metrics["xdp_action_invalid_actions"] == 5
    assert metrics["xdp_action_logged"] == 8
    assert metrics["xdp_action_marked"] == 0


def test_shim_apply_validation_and_batch_order():
    shim = XdpActionShim(XdpVerdictMap(2))
    with pytest.raises(ValueError):
        shim.apply(-1, 1)
    with pytest.raises(ValueError):
        shim.apply(0, -1)

    verdict_map = XdpVerdictMap(4)
    for index in range(4):
        action = XdpAction.PASS if index % 2 == 0 else XdpAction.DROP
        verdict_map.put(XdpVerdictEntry(int(action), index, 1))
    batch_shim = XdpActionShim(verdict_map)
    results = batch_shim.apply_batch([3, 0, 2, 1], 1)
    assert [r.index for r in results] == [3, 0, 2, 1]
    assert [r.action for r in results] == [
        XdpAction.DROP,
        XdpAction.PASS,
        XdpAction.PASS,
        XdpAction.DROP,
    ]


def test_verdict_map_sink_publishes_and_flags_invalid_decisions():
    verdict_map = XdpVerdictMap(8)
    sink = VerdictMapSink(verdict_map, generation=4)
    sink.emit(_decision(0, "pass", "allow-web"))
    sink.emit(LiveDecision(index=1, action="drop", log=True, reason="rule"))
    sink.emit(
        LiveDecision(index=2, action="allow", log=False, mark=True, reason="rule")
    )
    assert sink.invalid_decisions == 1
    assert verdict_map.get(0) == XdpVerdictEntry(int(XdpAction.PASS), 0, 4, 0)
    assert verdict_map.get(1) == XdpVerdictEntry(
        int(XdpAction.DROP), 1, 4, VERDICT_FLAG_LOG
    )
    assert verdict_map.get(2) == XdpVerdictEntry(
        int(XdpAction.DROP), 2, 4, VERDICT_FLAG_LOG
    )

    sink.generation = 5
    sink.emit(_decision(3, "pass", "allow-web"))
    assert verdict_map.get(3).generation == 5
    assert sink.metrics() == {"xdp_action_invalid_decisions": 1}

    with pytest.raises(ValueError):
        VerdictMapSink(verdict_map, generation=-1)


def test_run_xdp_actions_end_to_end():
    ruleset = parse_rules_text(RULES)
    frames = _frames(count=2)
    classifier = CpuBatchClassifier(ruleset)
    path = LivePath(classifier, max_inflight_batches=2)
    verdict_map = XdpVerdictMap(16)
    sink = VerdictMapSink(verdict_map)
    shim = XdpActionShim(verdict_map)

    results = run_xdp_actions(
        path,
        frames,
        batch_size=3,
        verdict_map=verdict_map,
        sink=sink,
        shim=shim,
    )
    live_ref = run_live(
        LivePath(CpuBatchClassifier(ruleset)), frames, batch_size=3
    )

    assert [r.index for r in results] == [f.index for f in frames]
    assert [r.passed for r in results] == [d.passed for d in live_ref]
    assert [(r.log, r.mark) for r in results] == [
        (d.log, d.mark) for d in live_ref
    ]
    assert results[4].reason == REASON_DROP and results[4].log
    assert results[0].action is XdpAction.PASS
    assert results[2].mark and results[2].passed
    assert results[3].log and results[3].passed

    metrics = xdp_action_metrics(verdict_map, sink, shim)
    assert metrics["xdp_action_applied"] == 10
    assert metrics["xdp_action_passed"] == 6
    assert metrics["xdp_action_dropped"] == 4
    assert metrics["xdp_action_verdict_drops"] == 4
    assert metrics["xdp_action_fail_closed_drops"] == 0
    assert metrics["xdp_action_logged"] == 4
    assert metrics["xdp_action_marked"] == 2
    assert metrics["xdp_action_mark_ignored"] == 0
    assert metrics["xdp_action_map_slots"] == 16
    assert metrics["xdp_action_map_occupied"] == 10
    assert metrics["xdp_action_map_published"] == 10
    assert metrics["xdp_action_map_overwrites"] == 0
    assert metrics["xdp_action_invalid_decisions"] == 0
    assert path.metrics()["packets"] == 10


def test_run_xdp_actions_applies_each_batch_before_slots_are_reused():
    ruleset = parse_rules_text(RULES)
    frames = _frames()
    path = LivePath(CpuBatchClassifier(ruleset))
    verdict_map = XdpVerdictMap(2)
    sink = VerdictMapSink(verdict_map)
    shim = XdpActionShim(verdict_map)

    results = run_xdp_actions(
        path,
        frames,
        batch_size=2,
        verdict_map=verdict_map,
        sink=sink,
        shim=shim,
    )
    live_ref = run_live(
        LivePath(CpuBatchClassifier(ruleset)), frames, batch_size=2
    )

    assert [r.action for r in results] == [
        XdpAction.PASS if d.passed else XdpAction.DROP for d in live_ref
    ]
    metrics = xdp_action_metrics(verdict_map, sink, shim)
    assert metrics["xdp_action_fail_closed_drops"] == 0
    assert metrics["xdp_action_passed"] == 3
    assert metrics["xdp_action_dropped"] == 2
    assert metrics["xdp_action_map_overwrites"] == 3


def test_run_xdp_actions_small_map_fails_closed_on_collisions():
    ruleset = parse_rules_text(RULES)
    frames = _frames()
    path = LivePath(CpuBatchClassifier(ruleset))
    verdict_map = XdpVerdictMap(2)
    sink = VerdictMapSink(verdict_map)
    shim = XdpActionShim(verdict_map)

    results = run_xdp_actions(
        path,
        frames,
        batch_size=5,
        verdict_map=verdict_map,
        sink=sink,
        shim=shim,
    )
    mismatched = [
        r.index for r in results if r.reason == REASON_MISMATCHED_VERDICT
    ]
    assert mismatched == [0, 1, 2]
    for result in results[:3]:
        assert result.dropped and result.log and not result.mark
    assert results[3].action is XdpAction.PASS and results[3].log
    assert results[4].action is XdpAction.DROP and results[4].log

    metrics = xdp_action_metrics(verdict_map, sink, shim)
    assert metrics["xdp_action_applied"] == 5
    assert metrics["xdp_action_passed"] == 1
    assert metrics["xdp_action_dropped"] == 4
    assert metrics["xdp_action_verdict_drops"] == 1
    assert metrics["xdp_action_fail_closed_drops"] == 3
    assert metrics["xdp_action_mismatched_verdicts"] == 3
    assert metrics["xdp_action_map_overwrites"] == 3


def test_run_xdp_actions_reload_generation_fails_closed_when_not_republished():
    ruleset = parse_rules_text(RULES)
    frames = _frames()
    path = LivePath(CpuBatchClassifier(ruleset))
    verdict_map = XdpVerdictMap(8)
    shim = XdpActionShim(verdict_map)
    results = run_xdp_actions(
        path, frames, batch_size=5, verdict_map=verdict_map, shim=shim
    )
    assert all(r.reason != REASON_STALE_VERDICT for r in results)
    generation = path.metrics()["policy_generation"]
    assert generation >= 1
    assert verdict_map.get(0).generation == generation

    stale = shim.apply_batch([f.index for f in frames], generation + 1)
    assert [r.reason for r in stale] == [REASON_STALE_VERDICT] * 5
    assert all(r.dropped and r.log and not r.mark for r in stale)


def test_run_xdp_actions_generation_override_stamps_entries():
    ruleset = parse_rules_text(RULES)
    frames = _frames()
    path = LivePath(CpuBatchClassifier(ruleset))
    verdict_map = XdpVerdictMap(8)
    results = run_xdp_actions(
        path,
        frames,
        batch_size=5,
        verdict_map=verdict_map,
        generation=7,
    )
    assert all(r.reason != REASON_STALE_VERDICT for r in results)
    assert all(
        verdict_map.get(frame.index).generation == 7 for frame in frames
    )
    with pytest.raises(ValueError):
        run_xdp_actions(path, frames, batch_size=5, generation=-1)
    with pytest.raises(ValueError):
        run_xdp_actions(path, frames, batch_size=0)


def test_run_xdp_actions_propagates_classifier_fault_fail_closed():
    class BrokenClassifier:
        generation = 1

        def classify_batch(self, frames):
            raise RuntimeError("boom")

    frames = _frames(count=2)
    path = LivePath(BrokenClassifier(), max_consecutive_faults=1)
    verdict_map = XdpVerdictMap(8)
    results = run_xdp_actions(
        path, frames, batch_size=5, verdict_map=verdict_map
    )
    assert len(results) == 10
    assert all(r.action is XdpAction.DROP for r in results)
    assert all(r.log and not r.mark for r in results)
    assert all(r.reason == REASON_DROP for r in results)
    assert all(
        verdict_map.get(frame.index).generation == 1 for frame in frames
    )
    live_metrics = path.metrics()
    assert live_metrics["fault_packets"] == 5
    assert live_metrics["quarantine_packets"] == 5
    assert live_metrics["quarantine_events"] == 1


def test_xdp_apply_cli_text(tmp_path, capsys):
    rules_path, pcap_path = _write_cli_fixtures(tmp_path)
    rc = main(
        [
            "xdp-apply",
            "--rules",
            str(rules_path),
            "--batch-size",
            "2",
            "--map-slots",
            "8",
            str(pcap_path),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    lines = captured.out.splitlines()
    assert lines[0] == "0 XDP_PASS pass"
    assert "1 XDP_DROP drop" in lines
    assert "2 XDP_PASS pass mark" in lines
    assert "3 XDP_PASS pass log" in lines
    assert "4 XDP_DROP drop log" in lines
    assert (
        "XDP actions: 5 applied (3 passed, 2 dropped: 2 verdict, 0 "
        "fail-closed; 2 logged, 1 marked, 0 mark ignored on drop)"
    ) in lines
    assert (
        "XDP fail-closed: 0 missing, 0 stale, 0 mismatched, 0 invalid actions"
    ) in lines
    assert (
        "Verdict map: 8 slots, 5 occupied, 5 published, 0 overwrites, "
        "0 invalid decisions"
    ) in lines
    assert any(
        line.startswith("Packets: 5 (3 passed, 2 dropped") for line in lines
    )


def test_xdp_apply_cli_small_map_fails_closed(tmp_path, capsys):
    rules_path, pcap_path = _write_cli_fixtures(tmp_path)
    rc = main(
        [
            "xdp-apply",
            "--rules",
            str(rules_path),
            "--batch-size",
            "5",
            "--map-slots",
            "2",
            str(pcap_path),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    lines = captured.out.splitlines()
    assert "0 XDP_DROP mismatched-verdict log" in lines
    assert "1 XDP_DROP mismatched-verdict log" in lines
    assert "2 XDP_DROP mismatched-verdict log" in lines
    assert "3 XDP_PASS pass log" in lines
    assert "4 XDP_DROP drop log" in lines
    assert (
        "XDP actions: 5 applied (1 passed, 4 dropped: 1 verdict, 3 "
        "fail-closed; 5 logged, 0 marked, 0 mark ignored on drop)"
    ) in lines
    assert (
        "XDP fail-closed: 0 missing, 0 stale, 3 mismatched, 0 invalid actions"
    ) in lines
    assert (
        "Verdict map: 2 slots, 2 occupied, 5 published, 3 overwrites, "
        "0 invalid decisions"
    ) in lines


def test_xdp_apply_cli_json_matches_live_apply(tmp_path, capsys):
    rules_path, pcap_path = _write_cli_fixtures(tmp_path)
    common = ["--rules", str(rules_path), "--batch-size", "2", "--json"]
    rc = main(["xdp-apply", *common, str(pcap_path)])
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    doc = json.loads(captured.out)
    assert doc["engine"] == "cpu-live"
    assert doc["gpu"] is None
    assert doc["batch_size"] == 2
    assert doc["xdp_action_applied"] == 5
    assert doc["xdp_action_passed"] == 3
    assert doc["xdp_action_dropped"] == 2
    assert doc["xdp_action_fail_closed_drops"] == 0
    assert doc["xdp_action_map_slots"] == 256
    assert doc["xdp_action_map_occupied"] == 5
    assert doc["xdp_action_map_published"] == 5
    assert doc["xdp_action_map_overwrites"] == 0
    assert doc["xdp_action_invalid_decisions"] == 0
    assert doc["packets"] == 5
    assert doc["passed"] == 3
    assert doc["dropped"] == 2
    assert doc["actions"] == [
        {
            "index": 0,
            "action": "XDP_PASS",
            "action_code": 2,
            "log": False,
            "mark": False,
            "reason": "pass",
        },
        {
            "index": 1,
            "action": "XDP_DROP",
            "action_code": 1,
            "log": False,
            "mark": False,
            "reason": "drop",
        },
        {
            "index": 2,
            "action": "XDP_PASS",
            "action_code": 2,
            "log": False,
            "mark": True,
            "reason": "pass",
        },
        {
            "index": 3,
            "action": "XDP_PASS",
            "action_code": 2,
            "log": True,
            "mark": False,
            "reason": "pass",
        },
        {
            "index": 4,
            "action": "XDP_DROP",
            "action_code": 1,
            "log": True,
            "mark": False,
            "reason": "drop",
        },
    ]

    rc = main(["live-apply", *common, str(pcap_path)])
    live_doc = json.loads(capsys.readouterr().out)
    assert rc == 0
    expected = [
        "XDP_PASS" if d["action"] == "pass" else "XDP_DROP"
        for d in live_doc["decisions"]
    ]
    assert [a["action"] for a in doc["actions"]] == expected
    assert [a["log"] for a in doc["actions"]] == [
        d["log"] for d in live_doc["decisions"]
    ]
    assert [a["mark"] for a in doc["actions"]] == [
        d["mark"] for d in live_doc["decisions"]
    ]


def test_xdp_apply_cli_exports(tmp_path, capsys):
    rules_path, pcap_path = _write_cli_fixtures(tmp_path)
    prometheus = tmp_path / "actions.prom"
    dashboard = tmp_path / "actions.html"
    otlp = tmp_path / "actions.otlp"
    rc = main(
        [
            "xdp-apply",
            "--rules",
            str(rules_path),
            "--prometheus",
            str(prometheus),
            "--dashboard",
            str(dashboard),
            "--otlp-file",
            str(otlp),
            str(pcap_path),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    prom_text = prometheus.read_text(encoding="utf-8")
    assert (
        'firebreak_xdp_action_map_slots{engine="cpu-live"} 256' in prom_text
    )
    assert "firebreak_xdp_action_map_published_total" in prom_text
    assert (
        'firebreak_xdp_action_applied_total{engine="cpu-live"} 5'
        in prom_text
    )
    assert (
        'firebreak_xdp_action_passed_total{engine="cpu-live"} 3'
        in prom_text
    )
    assert (
        'firebreak_xdp_action_marked_total{engine="cpu-live"} 1'
        in prom_text
    )
    assert "firebreak_live_packets_total" in prom_text
    assert "firebreak_xdp_action_applied" in dashboard.read_text(
        encoding="utf-8"
    )
    assert "firebreak_xdp_action_applied" in otlp.read_text(encoding="utf-8")


def test_xdp_apply_cli_errors(tmp_path, capsys):
    rules_path, pcap_path = _write_cli_fixtures(tmp_path)
    bad_rules = tmp_path / "bad.yaml"
    bad_rules.write_text("version: 1\n", encoding="utf-8")
    rc = main(["xdp-apply", "--rules", str(bad_rules), str(pcap_path)])
    assert rc == 2
    assert "error:" in capsys.readouterr().err

    rc = main(
        [
            "xdp-apply",
            "--rules",
            str(rules_path),
            str(tmp_path / "nope.pcap"),
        ]
    )
    assert rc == 1
    assert "error:" in capsys.readouterr().err

    bad_pcap = tmp_path / "bad.pcap"
    bad_pcap.write_bytes(b"not a pcap")
    rc = main(["xdp-apply", "--rules", str(rules_path), str(bad_pcap)])
    assert rc == 2
    assert "error:" in capsys.readouterr().err

    with pytest.raises(SystemExit):
        main(
            [
                "xdp-apply",
                "--rules",
                str(rules_path),
                "--map-slots",
                "0",
                str(pcap_path),
            ]
        )


def test_xdp_apply_cli_gpu_unavailable(tmp_path, capsys, monkeypatch):
    pytest.importorskip("numpy")
    import firebreak.gpu as gpu_module

    monkeypatch.setattr(gpu_module, "gpu_available", lambda: False)
    rules_path, pcap_path = _write_cli_fixtures(tmp_path)
    rc = main(
        [
            "xdp-apply",
            "--rules",
            str(rules_path),
            "--engine",
            "gpu",
            str(pcap_path),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 2
    assert "error:" in captured.err


def test_verdict_shim_path_publishes_and_applies_one_decision():
    path = VerdictShimPath(slots=4, generation=2)
    result = path.apply(_decision(3, "pass", "allow-web"))
    assert result.passed
    assert result.reason == REASON_PASS
    assert path.verdict_map.get(3).generation == 2
    assert path.verdict_map.get(3).frame == 3
    stats = path.stats()
    assert stats["map_slots"] == 4
    assert stats["published"] == 1
    assert stats["map_overwrites"] == 0
    assert stats["fail_closed_drops"] == 0
    metrics = verdict_shim_metrics("xdp", path)
    assert metrics["xdp_verdict_map_slots"] == 4
    assert metrics["xdp_verdict_published"] == 1
    assert metrics["xdp_verdict_fail_closed_drops"] == 0
    disabled = verdict_shim_metrics("dpdk", None)
    assert set(disabled.values()) == {0}
    assert disabled["dpdk_verdict_map_slots"] == 0


def test_verdict_shim_path_slot_reuse_is_safe_and_counts_overwrites():
    path = VerdictShimPath(slots=1)
    first = path.apply(_decision(0, "pass", "allow-web"))
    second = path.apply(_decision(1, "drop", None))
    assert first.passed
    assert second.dropped
    assert second.reason == REASON_DROP
    stats = path.stats()
    assert stats["published"] == 2
    assert stats["map_overwrites"] == 1
    assert stats["fail_closed_drops"] == 0
    assert path.verdict_map.get(0).frame == 1


def test_verdict_shim_path_fail_closed_reasons_and_validation():
    publish_map = XdpVerdictMap(4)
    shim_map = XdpVerdictMap(4)
    path = VerdictShimPath(
        verdict_map=publish_map, shim=XdpActionShim(shim_map)
    )
    result = path.apply(_decision(0, "pass", "allow-web"))
    assert result.dropped
    assert result.reason == REASON_MISSING_VERDICT
    assert path.stats()["missing_verdicts"] == 1
    assert path.stats()["fail_closed_drops"] == 1
    assert publish_map.get(0).action == int(XdpAction.PASS)

    shim_map.put(
        XdpVerdictEntry(action=int(XdpAction.PASS), frame=0, generation=9)
    )
    stale = path.apply(_decision(0, "pass", "allow-web"))
    assert stale.dropped
    assert stale.reason == REASON_STALE_VERDICT

    shim_map.put(
        XdpVerdictEntry(action=int(XdpAction.PASS), frame=4, generation=0)
    )
    mismatched = path.apply(_decision(0, "pass", "allow-web"))
    assert mismatched.dropped
    assert mismatched.reason == REASON_MISMATCHED_VERDICT

    shim_map.put(
        XdpVerdictEntry(action=int(XdpAction.TX), frame=0, generation=0)
    )
    invalid = path.apply(_decision(0, "pass", "allow-web"))
    assert invalid.dropped
    assert invalid.reason == REASON_INVALID_ACTION

    stats = path.stats()
    assert stats["stale_verdicts"] == 1
    assert stats["mismatched_verdicts"] == 1
    assert stats["invalid_actions"] == 1
    assert stats["fail_closed_drops"] == 4

    with pytest.raises(ValueError):
        VerdictShimPath(slots=0)
    with pytest.raises(ValueError):
        VerdictShimPath(generation=-1)
    with pytest.raises(ValueError):
        VerdictShimPath(verdict_map=shim_map, slots=4)


def test_sharded_verdict_map_isolates_queues_and_aggregates_stats():
    sharded = ShardedVerdictMap(2, slots=4)
    assert sharded.shards == 2
    assert sharded.slots == 4
    first = XdpVerdictEntry(int(XdpAction.PASS), 0, 0, 0)
    second = XdpVerdictEntry(int(XdpAction.DROP), 0, 0, VERDICT_FLAG_LOG)
    assert sharded.put(0, first) == 0
    assert sharded.put(1, second) == 0
    assert sharded.get(0, 0) == first
    assert sharded.get(1, 0) == second
    # Frame 4 shares slot 0 in queue 0's shard without touching queue 1.
    sharded.put(0, XdpVerdictEntry(int(XdpAction.PASS), 4, 1, 0))
    assert sharded.get(1, 0) == second
    assert sharded.get(0, 4) == XdpVerdictEntry(
        int(XdpAction.PASS), 4, 1, 0
    )
    stats = sharded.stats()
    assert stats["shards"] == 2
    assert stats["slots_per_shard"] == 4
    assert stats["map_slots"] == 8
    assert stats["occupied"] == 2
    assert stats["published"] == 3
    assert stats["overwrites"] == 1
    assert len(stats["per_shard"]) == 2
    assert stats["per_shard"][0]["shard"] == 0
    assert stats["per_shard"][0]["slots"] == 4
    assert stats["per_shard"][0]["published"] == 2
    assert stats["per_shard"][0]["overwrites"] == 1
    assert stats["per_shard"][1]["shard"] == 1
    assert stats["per_shard"][1]["published"] == 1
    assert stats["per_shard"][1]["overwrites"] == 0
    sharded.reset()
    assert sharded.occupied == 0
    assert sharded.get(0, 0) is None
    assert sharded.get(1, 0) is None
    assert sharded.published == 3
    assert sharded.overwrites == 1
    assert sharded.maps[0].slots == 4


def test_sharded_verdict_map_validation():
    with pytest.raises(ValueError):
        ShardedVerdictMap(0, slots=4)
    with pytest.raises(ValueError):
        ShardedVerdictMap(2, slots=0)
    sharded = ShardedVerdictMap(2, slots=4)
    entry = XdpVerdictEntry(int(XdpAction.PASS), 0)
    for bad in (-1, 2, True, "0", 1.0):
        with pytest.raises(IndexError):
            sharded.put(bad, entry)
        with pytest.raises(IndexError):
            sharded.get(bad, 0)
        with pytest.raises(IndexError):
            sharded.map_for(bad)
    with pytest.raises(ValueError):
        sharded.put(0, XdpVerdictEntry(int(XdpAction.PASS), -1))


def test_sharded_action_shim_enforces_per_queue_and_missing_shard():
    sharded = ShardedVerdictMap(2, slots=4)
    shim = ShardedActionShim(sharded)
    sharded.put(0, XdpVerdictEntry(int(XdpAction.PASS), 0, 1, 0))
    sharded.put(
        1, XdpVerdictEntry(int(XdpAction.DROP), 0, 1, VERDICT_FLAG_LOG)
    )
    passed = shim.apply(0, 0, 1)
    assert passed.passed
    assert passed.reason == REASON_PASS
    dropped = shim.apply(1, 0, 1)
    assert dropped.dropped
    assert dropped.reason == REASON_DROP
    assert dropped.log
    assert not dropped.mark
    missing = shim.apply(0, 1, 1)
    assert missing.dropped
    assert missing.reason == REASON_MISSING_VERDICT
    assert missing.log and not missing.mark
    for bad_queue in (-1, 2, True, "0"):
        result = shim.apply(bad_queue, 0, 1)
        assert result.dropped
        assert result.reason == REASON_MISSING_SHARD
        assert result.action is XdpAction.DROP
        assert result.log and not result.mark
    batch = shim.apply_batch(0, [0, 2], 1)
    assert [result.action for result in batch] == [
        XdpAction.PASS,
        XdpAction.DROP,
    ]
    assert batch[1].reason == REASON_MISSING_VERDICT
    stats = shim.stats()
    assert stats["missing_shards"] == 4
    assert stats["missing_verdicts"] == 2
    assert stats["fail_closed_drops"] == 6
    assert stats["verdict_drops"] == 1
    assert stats["passed"] == 2
    assert stats["dropped"] == 7
    assert stats["applied"] == 9
    assert stats["logged"] == 7
    assert stats["marked"] == 0
    metrics = shim.metrics()
    assert metrics["xdp_action_missing_shards"] == 4
    assert metrics["xdp_action_fail_closed_drops"] == 6
    assert metrics["xdp_action_passed"] == 2
    with pytest.raises(ValueError):
        shim.apply(0, -1, 0)
    with pytest.raises(ValueError):
        shim.apply(0, 0, -1)


def test_sharded_action_shim_stale_invalid_and_small_slot_drops():
    sharded = ShardedVerdictMap(2, slots=1)
    shim = ShardedActionShim(sharded)
    sharded.put(0, XdpVerdictEntry(int(XdpAction.PASS), 0, 5, 0))
    sharded.put(0, XdpVerdictEntry(int(XdpAction.DROP), 1, 5, 0))
    mismatched = shim.apply(0, 0, 5)
    assert mismatched.dropped
    assert mismatched.reason == REASON_MISMATCHED_VERDICT
    assert mismatched.log and not mismatched.mark
    dropped = shim.apply(0, 1, 5)
    assert dropped.dropped
    assert dropped.reason == REASON_DROP
    stale = shim.apply(0, 1, 6)
    assert stale.dropped
    assert stale.reason == REASON_STALE_VERDICT
    assert stale.log and not stale.mark
    for action in (XdpAction.TX, XdpAction.REDIRECT, XdpAction.ABORTED, 99):
        sharded.put(1, XdpVerdictEntry(int(action), 3, 5, 0))
        result = shim.apply(1, 3, 5)
        assert result.dropped
        assert result.reason == REASON_INVALID_ACTION
        assert result.log and not result.mark
    # Shard 1 slot reuse never clobbers shard 0's entry for frame 1.
    assert sharded.get(0, 1).action == int(XdpAction.DROP)
    stats = shim.stats()
    assert stats["mismatched_verdicts"] == 1
    assert stats["stale_verdicts"] == 1
    assert stats["invalid_actions"] == 4
    assert stats["missing_shards"] == 0
    assert stats["fail_closed_drops"] == 6
    assert stats["verdict_drops"] == 1
    assert stats["logged"] == 6
    metrics = shim.metrics()
    assert metrics["xdp_action_fail_closed_drops"] == 6
    assert metrics["xdp_action_missing_shards"] == 0
    assert sharded.stats()["published"] == 6
    assert sharded.stats()["overwrites"] == 4


def test_sharded_verdict_metrics_prefix_and_disabled():
    sharded = ShardedVerdictMap(2, slots=8)
    shim = ShardedActionShim(sharded)
    sharded.put(0, XdpVerdictEntry(int(XdpAction.PASS), 0, 0, 0))
    assert shim.apply(0, 0, 0).passed
    assert shim.apply(5, 0, 0).reason == REASON_MISSING_SHARD
    metrics = sharded_verdict_metrics(
        "dpdk_mq", sharded, shim, invalid_decisions=2
    )
    assert metrics["dpdk_mq_verdict_shards"] == 2
    assert metrics["dpdk_mq_verdict_slots_per_shard"] == 8
    assert metrics["dpdk_mq_verdict_map_slots"] == 16
    assert metrics["dpdk_mq_verdict_published"] == 1
    assert metrics["dpdk_mq_verdict_map_overwrites"] == 0
    assert metrics["dpdk_mq_verdict_invalid_decisions"] == 2
    assert metrics["dpdk_mq_verdict_fail_closed_drops"] == 1
    assert metrics["dpdk_mq_verdict_missing_shards"] == 1
    disabled = sharded_verdict_metrics("dpdk_mq", None, None)
    assert set(disabled.values()) == {0}
    assert set(disabled) == set(metrics)
    assert disabled["dpdk_mq_verdict_shards"] == 0
    assert disabled["dpdk_mq_verdict_missing_shards"] == 0
