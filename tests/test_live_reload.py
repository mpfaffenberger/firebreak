"""Tests for live-path double-buffered rule reload (firebreak.livepath)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from firebreak.cli import main
from firebreak.livepath import (
    DROP,
    PASS,
    REASON_DEFAULT,
    REASON_RULE,
    CpuBatchClassifier,
    LivePath,
    run_live,
)
from firebreak.pcap import RawFrame
from firebreak.rules import parse_rules_text
from firebreak.telemetry import live_path_metrics, render_prometheus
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

RELOAD_RULES = """
version: 1
default_action: accept
rules:
  - name: drop-telnet-b
    action: drop
    protocol: tcp
    dst_port: 23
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


def _frames() -> list[RawFrame]:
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


def test_cpu_batch_classifier_stage_activate_and_rollback():
    base = parse_rules_text(RULES)
    strict = parse_rules_text(RELOAD_RULES)
    classifier = CpuBatchClassifier(base, source="base.yaml")
    frames = _frames()
    assert classifier.generation == 1
    first = classifier.classify_batch(frames[:2])
    assert [verdict.generation for verdict in first] == [1, 1]
    assert [verdict.action for verdict in first] == ["accept", "drop"]

    staged = classifier.stage(strict, source="strict.yaml")
    assert staged.generation == 2
    assert classifier.generation == 1
    assert classifier.classify_batch(frames[:2])[0].action == "accept"

    activated = classifier.activate(at=1)
    assert activated is not None
    assert activated.generation == 2
    assert classifier.generation == 2
    reloaded = classifier.classify_batch(frames[:2])
    assert [verdict.generation for verdict in reloaded] == [2, 2]
    assert [verdict.action for verdict in reloaded] == ["accept", "drop"]
    assert reloaded[1].rule == "drop-telnet-b"

    rolled = classifier.rollback(at=2)
    assert rolled is not None
    assert rolled.generation == 3
    assert rolled.ruleset is base
    assert classifier.generation == 3
    restored = classifier.classify_batch(frames[:2])
    assert [verdict.generation for verdict in restored] == [3, 3]
    assert restored[0].rule == "allow-web"

    assert classifier.reload(strict).generation == 4
    assert [event.generation for event in classifier.reloads] == [2, 3, 4]
    assert classifier.classify_batch([]) == []


def test_live_path_stage_activate_reloads_at_batch_boundary():
    base = parse_rules_text(RULES)
    strict = parse_rules_text(RELOAD_RULES)
    classifier = CpuBatchClassifier(base, source="base.yaml")
    path = LivePath(classifier)
    frames = _frames()

    first = path.process_batch(frames[:2])
    assert [decision.action for decision in first] == [PASS, DROP]
    assert all(decision.generation == 1 for decision in first)
    assert path.metrics()["policy_generation"] == 1

    staged = path.stage(strict, source="strict.yaml")
    assert staged.generation == 2
    assert path.metrics()["policy_generation"] == 1
    assert path.metrics()["staged_policy"] == 1
    still = path.process_batch(frames[:1])
    assert (still[0].action, still[0].rule) == (PASS, "allow-web")
    assert still[0].generation == 1

    activated = path.activate()
    assert activated is not None
    assert activated.generation == 2
    metrics = path.metrics()
    assert metrics["policy_generation"] == 2
    assert metrics["policy_reloads"] == 1
    assert metrics["policy_rollbacks"] == 0
    assert metrics["staged_policy"] == 0

    second = path.process_batch(frames[1:4])
    assert [
        (d.index, d.action, d.rule, d.generation, d.reason) for d in second
    ] == [
        (1, DROP, "drop-telnet-b", 2, REASON_RULE),
        (2, PASS, None, 2, REASON_DEFAULT),
        (3, PASS, None, 2, REASON_DEFAULT),
    ]
    assert path.metrics()["reloads"] == [
        {
            "generation": 2,
            "previous_generation": 1,
            "rule_count": 1,
            "default_action": "accept",
            "source": "strict.yaml",
            "activated_at": 2,
        }
    ]


def test_live_path_activate_without_staged_is_noop_and_reload_helper():
    base = parse_rules_text(RULES)
    strict = parse_rules_text(RELOAD_RULES)
    path = LivePath(CpuBatchClassifier(base))
    assert path.activate() is None
    assert path.metrics()["policy_reloads"] == 0
    assert path.metrics()["policy_generation"] == 1

    snapshot = path.reload(strict, source="strict.yaml")
    assert snapshot.generation == 2
    metrics = path.metrics()
    assert metrics["policy_generation"] == 2
    assert metrics["policy_reloads"] == 1
    assert metrics["policy_rollbacks"] == 0
    assert metrics["staged_policy"] == 0
    assert len(metrics["reloads"]) == 1


def test_live_path_rollback_restores_previous_generation():
    base = parse_rules_text(RULES)
    strict = parse_rules_text(RELOAD_RULES)
    path = LivePath(CpuBatchClassifier(base, source="base.yaml"))
    assert path.rollback() is None
    path.reload(strict, source="strict.yaml")
    rolled = path.rollback()
    assert rolled is not None
    assert rolled.generation == 3
    assert rolled.source == "base.yaml"
    assert rolled.ruleset is base
    metrics = path.metrics()
    assert metrics["policy_generation"] == 3
    assert metrics["policy_reloads"] == 1
    assert metrics["policy_rollbacks"] == 1
    decisions = path.process_batch(_frames()[:2])
    assert [decision.action for decision in decisions] == [PASS, DROP]
    assert decisions[0].rule == "allow-web"
    assert all(decision.generation == 3 for decision in decisions)
    assert [event["generation"] for event in metrics["reloads"]] == [2, 3]
    assert metrics["reloads"][1]["previous_generation"] == 2


def test_live_path_reload_requires_reloadable_classifier():
    class _Plain:
        def classify_batch(self, frames):
            return []

    path = LivePath(_Plain())
    rules = parse_rules_text(RULES)
    with pytest.raises(TypeError, match="does not support live rule reload"):
        path.stage(rules)
    with pytest.raises(TypeError, match="does not support live rule reload"):
        path.activate()
    with pytest.raises(TypeError, match="does not support live rule reload"):
        path.rollback()
    with pytest.raises(TypeError, match="does not support live rule reload"):
        path.reload(rules)
    metrics = path.metrics()
    assert metrics["policy_generation"] == 0
    assert metrics["policy_reloads"] == 0
    assert metrics["policy_rollbacks"] == 0
    assert metrics["staged_policy"] == 0
    assert metrics["reloads"] == []


def test_run_live_applies_reloads_at_containing_batch_boundary():
    base = parse_rules_text(RULES)
    strict = parse_rules_text(RELOAD_RULES)
    frames = _frames()
    path = LivePath(CpuBatchClassifier(base), max_inflight_batches=2)
    decisions = run_live(
        path,
        frames,
        batch_size=2,
        reloads=[(3, strict, "strict.yaml")],
    )
    # batch boundaries at 0, 2, 4: index 3 falls in the batch of frames 2..3
    assert [decision.generation for decision in decisions] == [1, 1, 2, 2, 2]
    assert [decision.action for decision in decisions] == [
        PASS, DROP, PASS, PASS, DROP
    ]
    assert decisions[0].rule == "allow-web"
    assert decisions[1].rule is None
    assert decisions[3].generation == 2
    metrics = path.metrics()
    assert metrics["policy_generation"] == 2
    assert metrics["policy_reloads"] == 1
    assert metrics["reloads"][0]["activated_at"] == 1


def test_run_live_applies_multiple_reloads_in_order():
    base = parse_rules_text(RULES)
    strict = parse_rules_text(RELOAD_RULES)
    frames = _frames()
    path = LivePath(CpuBatchClassifier(base))
    decisions = run_live(
        path,
        frames,
        batch_size=2,
        reloads=[(2, strict, "strict.yaml"), (4, base, "base.yaml")],
    )
    assert [decision.generation for decision in decisions] == [1, 1, 2, 2, 3]
    assert [decision.action for decision in decisions] == [
        PASS, DROP, PASS, PASS, DROP
    ]
    assert decisions[0].rule == "allow-web"
    assert path.metrics()["policy_reloads"] == 2
    assert [event["source"] for event in path.metrics()["reloads"]] == [
        "strict.yaml",
        "base.yaml",
    ]
    assert path.metrics()["policy_generation"] == 3


def test_run_live_multiple_reloads_in_same_batch_apply_in_order():
    base = parse_rules_text(RULES)
    strict = parse_rules_text(RELOAD_RULES)
    frames = _frames()
    path = LivePath(CpuBatchClassifier(base))
    decisions = run_live(
        path,
        frames,
        batch_size=4,
        reloads=[(1, strict, "strict.yaml"), (2, base, "base.yaml")],
    )
    assert [decision.generation for decision in decisions] == [3, 3, 3, 3, 3]
    assert [decision.action for decision in decisions] == [
        PASS, DROP, PASS, PASS, DROP
    ]
    assert [event["generation"] for event in path.metrics()["reloads"]] == [
        2,
        3,
    ]


def test_run_live_reload_validation():
    base = parse_rules_text(RULES)
    frames = _frames()
    path = LivePath(CpuBatchClassifier(base))
    with pytest.raises(ValueError, match="out of range"):
        run_live(path, frames, batch_size=2, reloads=[(5, base, "x.yaml")])
    with pytest.raises(ValueError, match="out of range"):
        run_live(path, frames, batch_size=2, reloads=[(-1, base, "x.yaml")])
    with pytest.raises(ValueError, match="empty sequence"):
        run_live(path, [], batch_size=2, reloads=[(0, base, "x.yaml")])


def test_policy_metrics_are_exported_to_prometheus():
    base = parse_rules_text(RULES)
    strict = parse_rules_text(RELOAD_RULES)
    path = LivePath(CpuBatchClassifier(base), max_inflight_batches=2)
    run_live(
        path,
        _frames(),
        batch_size=2,
        reloads=[(3, strict, "strict.yaml")],
    )
    samples = live_path_metrics(path.metrics(), engine="cpu-live")
    text = render_prometheus(samples)
    assert 'firebreak_live_policy_generation{engine="cpu-live"} 2' in text
    assert 'firebreak_live_policy_reloads_total{engine="cpu-live"} 1' in text
    assert (
        'firebreak_live_policy_rollbacks_total{engine="cpu-live"} 0' in text
    )
    assert 'firebreak_live_staged_policy{engine="cpu-live"} 0' in text


def _write_cli_fixtures(tmp_path: Path):
    rules_path = tmp_path / "rules.yaml"
    rules_path.write_text(RULES, encoding="utf-8")
    strict_path = tmp_path / "strict.yaml"
    strict_path.write_text(RELOAD_RULES, encoding="utf-8")
    frames = _frames()
    pcap_path = tmp_path / "sample.pcap"
    pcap_path.write_bytes(
        pcapgen.pcap([(f.ts_sec, f.ts_frac, f.data) for f in frames])
    )
    return rules_path, strict_path, pcap_path


def test_live_apply_cli_reload_text_output(tmp_path, capsys):
    rules_path, strict_path, pcap_path = _write_cli_fixtures(tmp_path)
    rc = main(
        [
            "live-apply",
            "--rules",
            str(rules_path),
            "--batch-size",
            "2",
            "--reload",
            f"3={strict_path}",
            str(pcap_path),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    lines = captured.out.splitlines()
    assert lines[0] == "0 pass accept allow-web generation=1"
    assert lines[1] == "1 drop drop - generation=1"
    assert lines[2] == "2 pass accept - generation=2"
    assert lines[3] == "3 pass accept - generation=2"
    assert lines[4] == (
        "4 drop accept - log reason=unparsed-frame generation=2"
    )
    assert "Policy: generation 2 (reloads 1, rollbacks 0, staged no)" in lines


def test_live_apply_cli_reload_json_output(tmp_path, capsys):
    rules_path, strict_path, pcap_path = _write_cli_fixtures(tmp_path)
    rc = main(
        [
            "live-apply",
            "--rules",
            str(rules_path),
            "--batch-size",
            "2",
            "--reload",
            f"3={strict_path}",
            "--json",
            str(pcap_path),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    doc = json.loads(captured.out)
    assert doc["policy_generation"] == 2
    assert doc["policy_reloads"] == 1
    assert doc["policy_rollbacks"] == 0
    assert doc["staged_policy"] == 0
    assert doc["reloads"] == [
        {
            "generation": 2,
            "previous_generation": 1,
            "rule_count": 1,
            "default_action": "accept",
            "source": str(strict_path),
            "activated_at": 1,
        }
    ]
    assert [item["generation"] for item in doc["decisions"]] == [
        1,
        1,
        2,
        2,
        2,
    ]
    assert [item["action"] for item in doc["decisions"]] == [
        "pass",
        "drop",
        "pass",
        "pass",
        "drop",
    ]


def test_live_apply_cli_without_reload_keeps_plain_output(tmp_path, capsys):
    rules_path, _, pcap_path = _write_cli_fixtures(tmp_path)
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
    captured = capsys.readouterr()
    assert rc == 0
    doc = json.loads(captured.out)
    assert doc["policy_generation"] == 1
    assert doc["policy_reloads"] == 0
    assert doc["staged_policy"] == 0
    assert doc["reloads"] == []
    assert all(item["generation"] == 1 for item in doc["decisions"])


def test_live_apply_cli_reload_rejects_bad_inputs(tmp_path, capsys):
    rules_path, strict_path, pcap_path = _write_cli_fixtures(tmp_path)
    with pytest.raises(SystemExit) as excinfo:
        main(
            [
                "live-apply",
                "--rules",
                str(rules_path),
                "--reload",
                "bad",
                str(pcap_path),
            ]
        )
    assert excinfo.value.code == 2
    assert "expected INDEX=FILE" in capsys.readouterr().err

    bad_rules = tmp_path / "bad.yaml"
    bad_rules.write_text("default_action: nope\n", encoding="utf-8")
    rc = main(
        [
            "live-apply",
            "--rules",
            str(rules_path),
            "--reload",
            f"1={bad_rules}",
            str(pcap_path),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 2
    assert captured.out == ""
    assert "default_action must be one of" in captured.err

    rc = main(
        [
            "live-apply",
            "--rules",
            str(rules_path),
            "--reload",
            f"1={tmp_path / 'missing.yaml'}",
            str(pcap_path),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 1
    assert captured.out == ""
    assert "cannot read rules file" in captured.err

    rc = main(
        [
            "live-apply",
            "--rules",
            str(rules_path),
            "--reload",
            f"9={strict_path}",
            str(pcap_path),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 2
    assert captured.out == ""
    assert "out of range for 5 packets" in captured.err
