"""Tests for signature severity metadata and alert output."""

from __future__ import annotations

import json

from firebreak.alerts import AlertLog, alert_to_dict, write_alerts_jsonl
from firebreak.cli import main
from firebreak.packet import Packet
from firebreak.pcap import parse_frame
from firebreak.signatures import (
    SignatureScanner,
    parse_signatures_text,
)
from tests import pcapgen

PSH_ACK = pcapgen.TCP_PSH | pcapgen.TCP_ACK

SIGNATURES = """
version: 1
signatures:
  - name: http-get
    content: "GET /"
    protocol: tcp
    dst_port: 80
    severity: high
    description: HTTP request line
  - name: ssh-banner
    regex: '^SSH-2\\.0-'
    protocol: tcp
    dst_port: 22
  - name: magic-bytes
    hex: "de ad be ef"
    severity: low
"""


def _tcp_frame(payload: bytes, *, sport: int = 1234, dport: int = 80) -> bytes:
    return pcapgen.ethernet(
        pcapgen.ipv4(
            "10.0.0.1",
            "10.0.0.2",
            6,
            pcapgen.tcp(sport, dport, flags=PSH_ACK, payload=payload),
        )
    )


def _udp_frame(payload: bytes) -> bytes:
    return pcapgen.ethernet(
        pcapgen.ipv4(
            "10.0.0.1",
            "10.0.0.2",
            17,
            pcapgen.udp(5353, 9999, payload),
        )
    )


def _packet(frame: bytes, index: int = 0) -> Packet:
    return parse_frame(frame, index=index, ts_sec=1000, ts_frac=0)


def test_parse_signature_severity_and_description():
    sigset = parse_signatures_text(
        "signatures:\n"
        "  - name: a\n"
        "    content: x\n"
        "    severity: critical\n"
        '    description: "SQL injection attempt"\n'
        "  - name: b\n"
        "    content: y\n"
    )
    assert sigset.signatures[0].severity == "critical"
    assert sigset.signatures[0].description == "SQL injection attempt"
    assert sigset.signatures[1].severity == "medium"
    assert sigset.signatures[1].description == ""


def test_alert_log_records_sequential_ids_and_severity_counts():
    sigset = parse_signatures_text(SIGNATURES)
    scanner = SignatureScanner(sigset)
    alert_log = AlertLog(sigset)
    alerts = alert_log.record_all(
        scanner.scan_packet(
            _packet(_tcp_frame(b"xx GET / HTTP/1.1"), index=0)
        )
    )
    alerts += alert_log.record_all(
        scanner.scan_packet(
            _packet(_tcp_frame(b"SSH-2.0-OpenSSH", dport=22), index=1)
        )
    )
    alerts += alert_log.record_all(
        scanner.scan_packet(
            _packet(_udp_frame(b"\x00\xde\xad\xbe\xef"), index=2)
        )
    )
    assert [alert.alert_id for alert in alerts] == [1, 2, 3]
    assert [alert.signature for alert in alerts] == [
        "http-get",
        "ssh-banner",
        "magic-bytes",
    ]
    assert [alert.severity for alert in alerts] == ["high", "medium", "low"]
    assert alerts[0].description == "HTTP request line"
    assert alerts[0].pattern == "GET /"
    assert alerts[1].description == ""
    assert alert_log.severity_counts == {
        "info": 0,
        "low": 1,
        "medium": 1,
        "high": 1,
        "critical": 0,
    }
    assert alert_log.summary() == {
        "alerts": 3,
        "severities": {
            "info": 0,
            "low": 1,
            "medium": 1,
            "high": 1,
            "critical": 0,
        },
    }


def test_alert_to_dict_includes_metadata():
    sigset = parse_signatures_text(SIGNATURES)
    scanner = SignatureScanner(sigset)
    match = scanner.scan_packet(
        _packet(_tcp_frame(b"xx GET / HTTP/1.1"), index=7)
    )[0]
    alert = AlertLog(sigset).record(match)
    assert alert_to_dict(alert) == {
        "alert_id": 1,
        "index": 7,
        "timestamp": "1000.000000",
        "protocol": "tcp",
        "src": "10.0.0.1",
        "src_port": 1234,
        "dst": "10.0.0.2",
        "dst_port": 80,
        "signature": "http-get",
        "severity": "high",
        "description": "HTTP request line",
        "kind": "content",
        "pattern": "GET /",
        "offset": 3,
        "length": 5,
    }


def test_write_alerts_jsonl(tmp_path):
    sigset = parse_signatures_text(SIGNATURES)
    scanner = SignatureScanner(sigset)
    alert_log = AlertLog(sigset)
    alert_log.record_all(
        scanner.scan_packet(
            _packet(_tcp_frame(b"xx GET / HTTP/1.1"), index=0)
        )
    )
    alert_log.record_all(
        scanner.scan_packet(
            _packet(_udp_frame(b"\x00\xde\xad\xbe\xef"), index=2)
        )
    )
    path = tmp_path / "alerts.jsonl"
    assert write_alerts_jsonl(path, alert_log.alerts) == 2
    raw = path.read_text(encoding="utf-8")
    assert raw.endswith("\n")
    lines = raw.splitlines()
    assert len(lines) == 2
    first = json.loads(lines[0])
    second = json.loads(lines[1])
    assert first["alert_id"] == 1
    assert first["signature"] == "http-get"
    assert first["severity"] == "high"
    assert second["alert_id"] == 2
    assert second["signature"] == "magic-bytes"
    assert second["severity"] == "low"


def _write_cli_fixtures(tmp_path):
    sig_path = tmp_path / "signatures.yaml"
    sig_path.write_text(SIGNATURES, encoding="utf-8")
    frames = [
        (1700000000, 1, _tcp_frame(b"xx GET / HTTP/1.1\r\n", dport=80)),
        (1700000000, 2, _tcp_frame(b"SSH-2.0-OpenSSH_9.6\r\n", dport=22)),
        (1700000000, 3, _udp_frame(b"\x00\xde\xad\xbe\xef\x00")),
    ]
    pcap_path = tmp_path / "scan.pcap"
    pcap_path.write_bytes(pcapgen.pcap(frames))
    return sig_path, pcap_path


def test_cli_scan_alerts_jsonl(tmp_path, capsys):
    sig_path, pcap_path = _write_cli_fixtures(tmp_path)
    alerts_path = tmp_path / "alerts.jsonl"
    rc = main(
        [
            "scan",
            "--signatures",
            str(sig_path),
            "--alerts",
            str(alerts_path),
            str(pcap_path),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    lines = alerts_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 3
    records = [json.loads(line) for line in lines]
    assert [record["alert_id"] for record in records] == [1, 2, 3]
    assert [record["signature"] for record in records] == [
        "http-get",
        "ssh-banner",
        "magic-bytes",
    ]
    assert [record["severity"] for record in records] == [
        "high",
        "medium",
        "low",
    ]
    assert records[0]["description"] == "HTTP request line"
    assert records[0]["pattern"] == "GET /"
    assert records[0]["index"] == 0
    assert records[2]["offset"] == 1


def test_cli_scan_alerts_write_error(tmp_path, capsys):
    sig_path, pcap_path = _write_cli_fixtures(tmp_path)
    bad_path = tmp_path / "missing-dir" / "alerts.jsonl"
    rc = main(
        [
            "scan",
            "--signatures",
            str(sig_path),
            "--alerts",
            str(bad_path),
            str(pcap_path),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 1
    assert captured.out == ""
    assert "cannot write alerts file" in captured.err
