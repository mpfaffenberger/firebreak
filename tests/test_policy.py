"""CPU reference double-buffered rule reload tests."""

from __future__ import annotations

import ipaddress
import json
import threading
from pathlib import Path

import pytest

from firebreak.cli import main
from firebreak.packet import Packet
from firebreak.policy import (
    DoubleBufferedPolicy,
    ReloadableClassifier,
)
from firebreak.rules import parse_rules_text
from tests import pcapgen

RULES_A = """
default_action: drop
rules:
  - name: allow-web-a
    action: accept
    protocol: tcp
    dst_port: 80
"""

RULES_B = """
default_action: log
rules:
  - name: allow-web-b
    action: accept
    protocol: tcp
    dst_port: 80
  - name: allow-udp-b
    action: mark
    protocol: udp
"""


def _ip(value: str) -> int:
    return int(ipaddress.IPv4Address(value))


def pkt(
    src: str = "10.0.0.1",
    dst: str = "10.0.0.2",
    *,
    protocol: int = 6,
    sport: int | None = 40000,
    dport: int | None = 80,
    flags: int | None = 0x02,
    index: int = 0,
) -> Packet:
    return Packet(
        index=index,
        ts_sec=index,
        ts_frac=0,
        ts_resolution=1_000_000,
        parsed=True,
        orig_len=60,
        src_ip=_ip(src),
        dst_ip=_ip(dst),
        protocol=protocol,
        src_port=sport,
        dst_port=dport,
        tcp_flags=flags if protocol == 6 else None,
    )


def test_stage_leaves_active_and_activate_swaps_buffers():
    rules_a = parse_rules_text(RULES_A)
    rules_b = parse_rules_text(RULES_B)
    policy = DoubleBufferedPolicy(rules_a, source="a.yaml")

    assert policy.generation == 1
    assert policy.active_buffer == 0
    assert policy.active.source == "a.yaml"
    assert policy.active_payload is None
    assert policy.staged is None
    assert policy.activate() is None
    assert policy.reload_count == 0

    staged = policy.stage(rules_b, source="b.yaml")
    assert staged.generation == 2
    assert staged.ruleset is rules_b
    assert policy.staged is staged
    assert policy.generation == 1
    assert policy.active.ruleset is rules_a
    assert policy.active_buffer == 0
    assert policy.staged_payload is None

    activated = policy.activate(at=7)
    assert activated == staged
    assert policy.generation == 2
    assert policy.active_buffer == 1
    assert policy.active.ruleset is rules_b
    assert policy.staged is None
    assert policy.reload_count == 1
    assert [snap.generation for snap in policy.history] == [1, 2]

    event = policy.reloads[0]
    assert event.generation == 2
    assert event.previous_generation == 1
    assert event.rule_count == 2
    assert event.default_action == "log"
    assert event.source == "b.yaml"
    assert event.activated_at == 7
    summary = policy.summary()
    assert summary["generation"] == 2
    assert summary["active_buffer"] == 1
    assert summary["staged"] is None
    assert summary["reload_count"] == 1
    assert summary["reloads"] == [event.to_dict()]


def test_staging_twice_replaces_pending():
    rules_a = parse_rules_text(RULES_A)
    rules_b = parse_rules_text(RULES_B)
    policy = DoubleBufferedPolicy(rules_a)
    first = policy.stage(rules_b, source="b.yaml")
    second = policy.stage(rules_a, source="a2.yaml")

    assert first.generation == second.generation == 2
    assert policy.generation == 1
    assert policy.discarded_pending == 1
    assert policy.staged is second
    assert policy.activate() == second
    assert policy.active.source == "a2.yaml"
    assert policy.generation == 2


def test_reload_alternates_buffers_and_generations():
    rules_a = parse_rules_text(RULES_A)
    rules_b = parse_rules_text(RULES_B)
    policy = DoubleBufferedPolicy(rules_a)
    for generation, ruleset in ((2, rules_b), (3, rules_a), (4, rules_b)):
        snapshot = policy.reload(
            ruleset, source=f"g{generation}.yaml", at=generation
        )
        assert snapshot.generation == generation
        assert policy.generation == generation
        assert policy.active_buffer == (generation - 1) % 2
    assert [snap.generation for snap in policy.history] == [1, 2, 3, 4]
    assert policy.reload_count == 3
    assert [event.activated_at for event in policy.reloads] == [2, 3, 4]


def test_prepare_failure_leaves_active_and_pending_unchanged():
    rules_a = parse_rules_text(RULES_A)
    rules_b = parse_rules_text(RULES_B)

    def prepare(ruleset):
        if ruleset is rules_b:
            raise RuntimeError("compile failed")
        return f"payload-{len(ruleset.rules)}"

    policy = DoubleBufferedPolicy(rules_a, prepare=prepare)
    assert policy.active_payload == "payload-1"
    pending = policy.stage(rules_a, source="pending.yaml")
    assert policy.staged is pending

    with pytest.raises(RuntimeError, match="compile failed"):
        policy.stage(rules_b, source="bad.yaml")
    assert policy.generation == 1
    assert policy.staged is pending
    assert policy.discarded_pending == 0

    with pytest.raises(RuntimeError, match="compile failed"):
        policy.reload(rules_b, source="bad.yaml")
    assert policy.generation == 1
    assert policy.staged is pending

    activated = policy.activate(at=3)
    assert activated == pending
    assert policy.generation == 2
    assert policy.active_payload == "payload-1"


def test_rollback_without_history_is_noop():
    rules_a = parse_rules_text(RULES_A)
    policy = DoubleBufferedPolicy(rules_a)
    assert policy.rollback() is None
    assert policy.generation == 1
    assert policy.reload_count == 0
    assert policy.reloads == ()


def test_rollback_reactivates_previous_ruleset_as_new_generation():
    rules_a = parse_rules_text(RULES_A)
    rules_b = parse_rules_text(RULES_B)
    policy = DoubleBufferedPolicy(rules_a, source="a.yaml")
    policy.reload(rules_b, source="b.yaml", at=1)
    assert policy.generation == 2

    rolled = policy.rollback(at=4)
    assert rolled is not None
    assert rolled.generation == 3
    assert rolled.ruleset is rules_a
    assert rolled.source == "a.yaml"
    assert rolled.default_action == "drop"
    assert policy.active.ruleset is rules_a
    assert policy.generation == 3
    assert policy.reload_count == 2
    assert [snap.generation for snap in policy.history] == [1, 2, 3]
    event = policy.reloads[-1]
    assert event.generation == 3
    assert event.previous_generation == 2
    assert event.source == "a.yaml"
    assert event.activated_at == 4

    again = policy.rollback()
    assert again is not None
    assert again.ruleset is rules_b
    assert again.generation == 4


def test_rollback_prepare_failure_leaves_active_and_pending_unchanged():
    rules_a = parse_rules_text(RULES_A)
    rules_b = parse_rules_text(RULES_B)
    calls = []

    def prepare(ruleset):
        calls.append(ruleset)
        if ruleset is rules_a and len(calls) > 1:
            raise RuntimeError("boom")
        return "payload"

    policy = DoubleBufferedPolicy(rules_a, prepare=prepare)
    policy.reload(rules_b)
    pending = policy.stage(rules_b)
    with pytest.raises(RuntimeError, match="boom"):
        policy.rollback()
    assert policy.generation == 2
    assert policy.active.ruleset is rules_b
    assert policy.staged == pending


def test_reloadable_classifier_keeps_counters_per_generation():
    rules_a = parse_rules_text(RULES_A)
    rules_b = parse_rules_text(RULES_B)
    policy = DoubleBufferedPolicy(rules_a, source="a.yaml")
    classifier = ReloadableClassifier(policy)

    verdict = classifier.classify_packet(pkt(dport=80, index=0))
    assert verdict.action == "accept"
    assert verdict.rule == "allow-web-a"
    assert verdict.generation == 1

    policy.reload(rules_b, source="b.yaml", at=1)
    verdict = classifier.classify_packet(
        pkt(protocol=17, sport=5000, dport=53, index=1)
    )
    assert verdict.action == "mark"
    assert verdict.rule == "allow-udp-b"
    assert verdict.generation == 2

    verdict = classifier.classify_packet(pkt(dport=443, index=2))
    assert verdict.action == "log"
    assert verdict.rule is None
    assert verdict.generation == 2

    summaries = classifier.all_summaries()
    assert [item["generation"] for item in summaries] == [1, 2]
    assert summaries[0]["packets"] == 1
    assert summaries[0]["default_hits"] == 0
    assert summaries[0]["rules"] == [
        {"name": "allow-web-a", "action": "accept", "hits": 1}
    ]
    assert summaries[1]["packets"] == 2
    assert summaries[1]["default_hits"] == 1
    assert summaries[1]["default_action"] == "log"
    assert summaries[1]["rules"] == [
        {"name": "allow-web-b", "action": "accept", "hits": 0},
        {"name": "allow-udp-b", "action": "mark", "hits": 1},
    ]
    assert classifier.summary()["generation"] == 2
    assert classifier.total == 3
    assert classifier.policy is policy


def test_generation_summary_for_unused_generation():
    rules_a = parse_rules_text(RULES_A)
    rules_b = parse_rules_text(RULES_B)
    policy = DoubleBufferedPolicy(rules_a)
    classifier = ReloadableClassifier(policy)
    policy.reload(rules_b, source="b.yaml")

    summary = classifier.summary()
    assert summary["generation"] == 2
    assert summary["packets"] == 0
    assert summary["default_action"] == "log"
    assert [item["generation"] for item in classifier.all_summaries()] == [
        1,
        2,
    ]
    with pytest.raises(KeyError):
        classifier.generation_summary(99)


def test_concurrent_reload_never_tears_a_verdict():
    rules_a = parse_rules_text(
        """
default_action: drop
rules:
  - name: only-a
    action: accept
"""
    )
    rules_b = parse_rules_text(
        """
default_action: drop
rules:
  - name: only-b
    action: log
"""
    )
    policy = DoubleBufferedPolicy(rules_a)
    classifier = ReloadableClassifier(policy)
    stop = threading.Event()
    started = threading.Event()
    errors: list[BaseException] = []
    verdicts = []

    def worker() -> None:
        try:
            index = 0
            while not stop.is_set():
                verdicts.append(
                    classifier.classify_packet(pkt(index=index))
                )
                index += 1
                if index == 1:
                    started.set()
        except BaseException as exc:  # pragma: no cover
            errors.append(exc)

    thread = threading.Thread(target=worker)
    thread.start()
    assert started.wait(timeout=5)
    try:
        for index in range(200):
            policy.reload(
                rules_b if index % 2 == 0 else rules_a,
                source=f"reload-{index}",
                at=index,
            )
    finally:
        stop.set()
        thread.join(timeout=5)

    assert not thread.is_alive()
    assert not errors
    assert verdicts
    for verdict in verdicts:
        assert verdict.generation is not None
        if verdict.generation % 2 == 1:
            assert verdict.rule == "only-a"
            assert verdict.action == "accept"
        else:
            assert verdict.rule == "only-b"
            assert verdict.action == "log"


def _write_cli_fixtures(tmp_path: Path) -> tuple[Path, Path, Path]:
    rules_a = tmp_path / "rules_a.yaml"
    rules_a.write_text(RULES_A, encoding="utf-8")
    rules_b = tmp_path / "rules_b.yaml"
    rules_b.write_text(
        """
default_action: log
rules:
  - name: allow-dns-b
    action: accept
    protocol: udp
    dst_port: 53
""",
        encoding="utf-8",
    )
    frames = [
        (
            1700000000,
            1,
            pcapgen.ethernet(
                pcapgen.ipv4("10.0.0.1", "10.0.0.2", 6, pcapgen.tcp(1234, 80))
            ),
        ),
        (
            1700000000,
            2,
            pcapgen.ethernet(
                pcapgen.ipv4("10.0.0.1", "10.0.0.2", 17, pcapgen.udp(5353, 53))
            ),
        ),
        (
            1700000000,
            3,
            pcapgen.ethernet(
                pcapgen.ipv4("10.0.0.1", "10.0.0.2", 17, pcapgen.udp(5353, 53))
            ),
        ),
        (
            1700000000,
            4,
            pcapgen.ethernet(
                pcapgen.ipv4("10.0.0.1", "10.0.0.2", 6, pcapgen.tcp(1234, 80))
            ),
        ),
    ]
    pcap_path = tmp_path / "sample.pcap"
    pcap_path.write_bytes(pcapgen.pcap(frames))
    return rules_a, rules_b, pcap_path


def test_cli_pcap_reload_text_output(tmp_path, capsys):
    rules_a, rules_b, pcap_path = _write_cli_fixtures(tmp_path)
    rc = main(
        [
            "pcap",
            "--rules",
            str(rules_a),
            "--reload",
            f"2={rules_b}",
            str(pcap_path),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    lines = captured.out.splitlines()
    assert lines[0] == (
        "0 1700000000.000001 tcp 10.0.0.1:1234 -> 10.0.0.2:80 "
        "accept allow-web-a generation=1"
    )
    assert lines[1] == (
        "1 1700000000.000002 udp 10.0.0.1:5353 -> 10.0.0.2:53 "
        "drop default generation=1"
    )
    assert lines[2] == (
        "2 1700000000.000003 udp 10.0.0.1:5353 -> 10.0.0.2:53 "
        "accept allow-dns-b generation=2"
    )
    assert lines[3] == (
        "3 1700000000.000004 tcp 10.0.0.1:1234 -> 10.0.0.2:80 "
        "log default generation=2"
    )
    assert "Packets: 4" in lines
    assert (
        f"Generation 1 (1 rule, default drop, {rules_a}): "
        "2 packets, default (drop) 1"
    ) in lines
    assert "  Rule allow-web-a (accept): 1" in lines
    assert (
        f"Generation 2 (1 rule, default log, {rules_b}): "
        "2 packets, default (log) 1"
    ) in lines
    assert "  Rule allow-dns-b (accept): 1" in lines


def test_cli_pcap_reload_json_output(tmp_path, capsys):
    rules_a, rules_b, pcap_path = _write_cli_fixtures(tmp_path)
    rc = main(
        [
            "pcap",
            "--rules",
            str(rules_a),
            "--reload",
            f"2={rules_b}",
            "--json",
            str(pcap_path),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    doc = json.loads(captured.out)
    assert doc["packets"] == 4
    assert doc["generation"] == 2
    assert doc["default_action"] == "log"
    assert doc["default_hits"] == 1
    assert doc["rules"] == [
        {"name": "allow-dns-b", "action": "accept", "hits": 1}
    ]
    assert [item["generation"] for item in doc["generations"]] == [1, 2]
    assert doc["generations"][0]["packets"] == 2
    assert doc["generations"][0]["source"] == str(rules_a)
    assert doc["generations"][1]["packets"] == 2
    assert doc["generations"][1]["source"] == str(rules_b)
    assert doc["reloads"] == [
        {
            "generation": 2,
            "previous_generation": 1,
            "rule_count": 1,
            "default_action": "log",
            "source": str(rules_b),
            "activated_at": 2,
        }
    ]
    verdicts = doc["verdicts"]
    assert [item["generation"] for item in verdicts] == [1, 1, 2, 2]
    assert verdicts[0]["rule"] == "allow-web-a"
    assert verdicts[1]["action"] == "drop"
    assert verdicts[2]["rule"] == "allow-dns-b"
    assert verdicts[3]["action"] == "log"


def test_cli_pcap_reload_at_zero_keeps_empty_first_generation(
    tmp_path, capsys
):
    rules_a, rules_b, pcap_path = _write_cli_fixtures(tmp_path)
    rc = main(
        [
            "pcap",
            "--rules",
            str(rules_a),
            "--reload",
            f"0={rules_b}",
            "--json",
            str(pcap_path),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    doc = json.loads(captured.out)
    assert doc["generation"] == 2
    assert [item["packets"] for item in doc["generations"]] == [0, 4]
    assert doc["reloads"][0]["activated_at"] == 0
    assert all(item["generation"] == 2 for item in doc["verdicts"])


def test_cli_pcap_reload_rejects_bad_spec_and_bad_file(
    tmp_path, capsys
):
    rules_a, _, pcap_path = _write_cli_fixtures(tmp_path)
    with pytest.raises(SystemExit) as excinfo:
        main(["pcap", "--rules", str(rules_a), "--reload", "bad", str(pcap_path)])
    assert excinfo.value.code == 2
    assert "expected INDEX=FILE" in capsys.readouterr().err

    with pytest.raises(SystemExit) as excinfo:
        main(
            [
                "pcap",
                "--rules",
                str(rules_a),
                "--reload",
                "x=other.yaml",
                str(pcap_path),
            ]
        )
    assert excinfo.value.code == 2
    assert "expected a non-negative packet index" in capsys.readouterr().err

    bad_rules = tmp_path / "bad.yaml"
    bad_rules.write_text("default_action: nope\n", encoding="utf-8")
    rc = main(
        [
            "pcap",
            "--rules",
            str(rules_a),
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
            "pcap",
            "--rules",
            str(rules_a),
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
            "pcap",
            "--rules",
            str(rules_a),
            "--reload",
            f"9={bad_rules}",
            str(pcap_path),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 2
    assert "default_action must be one of" in captured.err

    good_rules = tmp_path / "good.yaml"
    good_rules.write_text(RULES_B, encoding="utf-8")
    rc = main(
        [
            "pcap",
            "--rules",
            str(rules_a),
            "--reload",
            f"9={good_rules}",
            str(pcap_path),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 2
    assert "out of range for 4 packets" in captured.err
