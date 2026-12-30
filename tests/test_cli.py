"""CLI tests for `firebreak pcap`."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from firebreak.cli import main
from tests import pcapgen

REPO_ROOT = Path(__file__).resolve().parents[1]

RULES = """
default_action: drop
rules:
  - name: allow-web
    action: accept
    protocol: tcp
    dst_port: 80
  - name: log-icmp
    action: log
    protocol: icmp
"""


def _write_fixtures(tmp_path: Path) -> tuple[Path, Path]:
    rules_path = tmp_path / "rules.yaml"
    rules_path.write_text(RULES, encoding="utf-8")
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
                pcapgen.ipv4("10.0.0.1", "10.0.0.2", 1, pcapgen.icmp())
            ),
        ),
        (1700000000, 4, pcapgen.ethernet(b"\x00" * 28, ethertype=0x0806)),
    ]
    pcap_path = tmp_path / "sample.pcap"
    pcap_path.write_bytes(pcapgen.pcap(frames))
    return rules_path, pcap_path


def test_pcap_text_output(tmp_path, capsys):
    rules_path, pcap_path = _write_fixtures(tmp_path)
    rc = main(["pcap", "--rules", str(rules_path), str(pcap_path)])
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    lines = captured.out.splitlines()
    assert lines[0] == (
        "0 1700000000.000001 tcp 10.0.0.1:1234 -> 10.0.0.2:80 accept allow-web"
    )
    assert lines[1] == (
        "1 1700000000.000002 udp 10.0.0.1:5353 -> 10.0.0.2:53 drop default"
    )
    assert lines[2] == (
        "2 1700000000.000003 icmp 10.0.0.1 -> 10.0.0.2 log log-icmp"
    )
    assert lines[3] == "3 1700000000.000004 unparsed - -> - drop default"
    assert "Packets: 4" in lines
    assert "Default (drop): 2" in lines
    assert "Rule allow-web (accept): 1" in lines
    assert "Rule log-icmp (log): 1" in lines


def test_pcap_json_output(tmp_path, capsys):
    rules_path, pcap_path = _write_fixtures(tmp_path)
    rc = main(["pcap", "--rules", str(rules_path), "--json", str(pcap_path)])
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    doc = json.loads(captured.out)
    assert doc["packets"] == 4
    assert doc["default_action"] == "drop"
    assert doc["default_hits"] == 2
    assert doc["rules"] == [
        {"name": "allow-web", "action": "accept", "hits": 1},
        {"name": "log-icmp", "action": "log", "hits": 1},
    ]
    verdicts = doc["verdicts"]
    assert len(verdicts) == 4
    assert verdicts[0] == {
        "index": 0,
        "timestamp": "1700000000.000001",
        "parsed": True,
        "protocol": "tcp",
        "src": "10.0.0.1",
        "src_port": 1234,
        "dst": "10.0.0.2",
        "dst_port": 80,
        "tcp_flags": pcapgen.TCP_SYN,
        "action": "accept",
        "rule": "allow-web",
    }
    assert verdicts[1]["action"] == "drop"
    assert verdicts[1]["rule"] is None
    assert verdicts[2]["protocol"] == "icmp"
    assert verdicts[2]["src_port"] is None
    assert verdicts[3] == {
        "index": 3,
        "timestamp": "1700000000.000004",
        "parsed": False,
        "protocol": "unparsed",
        "src": None,
        "src_port": None,
        "dst": None,
        "dst_port": None,
        "tcp_flags": None,
        "action": "drop",
        "rule": None,
    }


def test_invalid_rules_file(tmp_path, capsys):
    rules_path = tmp_path / "bad.yaml"
    rules_path.write_text("default_action: nope\n", encoding="utf-8")
    _, pcap_path = _write_fixtures(tmp_path)
    rc = main(["pcap", "--rules", str(rules_path), str(pcap_path)])
    captured = capsys.readouterr()
    assert rc == 2
    assert captured.out == ""
    assert "default_action must be one of" in captured.err


def test_missing_rules_file(tmp_path, capsys):
    _, pcap_path = _write_fixtures(tmp_path)
    rc = main(["pcap", "--rules", str(tmp_path / "missing.yaml"), str(pcap_path)])
    captured = capsys.readouterr()
    assert rc == 1
    assert "cannot read rules file" in captured.err


def test_bad_pcap_file(tmp_path, capsys):
    rules_path, _ = _write_fixtures(tmp_path)
    bad_path = tmp_path / "bad.pcap"
    bad_path.write_bytes(b"\x0a\x0d\x0d\x0a" + b"\x00" * 24)
    rc = main(["pcap", "--rules", str(rules_path), str(bad_path)])
    captured = capsys.readouterr()
    assert rc == 2
    assert "not a classic pcap file" in captured.err


def test_missing_pcap_file(tmp_path, capsys):
    rules_path, _ = _write_fixtures(tmp_path)
    rc = main(["pcap", "--rules", str(rules_path), str(tmp_path / "missing.pcap")])
    captured = capsys.readouterr()
    assert rc == 1
    assert "cannot read pcap file" in captured.err


def test_module_entrypoint(tmp_path):
    rules_path, pcap_path = _write_fixtures(tmp_path)
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "firebreak",
            "pcap",
            "--rules",
            str(rules_path),
            "--json",
            str(pcap_path),
        ],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    doc = json.loads(result.stdout)
    assert doc["packets"] == 4


def test_cli_version():
    result = subprocess.run(
        [sys.executable, "-m", "firebreak", "--version"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0
    assert result.stdout.strip() == "firebreak 0.1.0"
