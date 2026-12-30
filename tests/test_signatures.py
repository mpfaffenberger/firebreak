"""Tests for the CPU reference payload signature matcher."""

from __future__ import annotations

import json

import pytest

from firebreak.cli import main
from firebreak.packet import Packet
from firebreak.pcap import parse_frame
from firebreak.signatures import (
    SignatureError,
    SignatureScanner,
    load_signatures_file,
    parse_signatures_text,
    signature_match_to_dict,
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
  - name: ssh-banner
    regex: '^SSH-2\\.0-'
    protocol: tcp
    dst_port: 22
  - name: magic-bytes
    hex: "de ad be ef"
  - name: host-header
    content: "Host:"
    nocase: true
    protocol: tcp
    dst_port: 8000-8080
"""

CLI_SIGNATURES = """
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


def _tcp_frame(
    payload: bytes,
    *,
    src: str = "10.0.0.1",
    dst: str = "10.0.0.2",
    sport: int = 1234,
    dport: int = 80,
    flags: int = PSH_ACK,
) -> bytes:
    return pcapgen.ethernet(
        pcapgen.ipv4(
            src,
            dst,
            6,
            pcapgen.tcp(sport, dport, flags=flags, payload=payload),
        )
    )


def _udp_frame(
    payload: bytes,
    *,
    src: str = "10.0.0.1",
    dst: str = "10.0.0.2",
    sport: int = 5353,
    dport: int = 9999,
) -> bytes:
    return pcapgen.ethernet(
        pcapgen.ipv4(src, dst, 17, pcapgen.udp(sport, dport, payload))
    )


def _packet(frame: bytes, index: int = 0) -> Packet:
    return parse_frame(frame, index=index, ts_sec=1000, ts_frac=0)


def _tcp_packet(payload: bytes, *, index: int = 0, **kwargs) -> Packet:
    return _packet(_tcp_frame(payload, **kwargs), index)


def _udp_packet(payload: bytes, *, index: int = 0, **kwargs) -> Packet:
    return _packet(_udp_frame(payload, **kwargs), index)


def test_parse_signatures_valid():
    sigset = parse_signatures_text(SIGNATURES)
    assert sigset.version == 1
    assert sigset.signature_names() == (
        "http-get",
        "ssh-banner",
        "magic-bytes",
        "host-header",
    )
    http_get = sigset.signatures[0]
    assert http_get.kind == "content"
    assert http_get.literal == b"GET /"
    assert http_get.literal_lower is None
    assert http_get.pattern_text == "GET /"
    assert http_get.severity == "medium"
    assert http_get.description == ""
    assert http_get.predicate.protocol == 6
    assert http_get.predicate.dst_port is not None
    assert (http_get.predicate.dst_port.start, http_get.predicate.dst_port.end) == (
        80,
        80,
    )
    ssh = sigset.signatures[1]
    assert ssh.kind == "regex"
    assert ssh.regex is not None
    assert ssh.pattern_text == "^SSH-2\\.0-"
    magic = sigset.signatures[2]
    assert magic.kind == "hex"
    assert magic.literal == b"\xde\xad\xbe\xef"
    host = sigset.signatures[3]
    assert host.kind == "content"
    assert host.literal == b"Host:"
    assert host.literal_lower == b"host:"
    assert host.predicate.dst_port is not None
    assert (host.predicate.dst_port.start, host.predicate.dst_port.end) == (
        8000,
        8080,
    )


def test_parse_signatures_hex_is_case_insensitive():
    sigset = parse_signatures_text(
        "signatures:\n  - name: a\n    hex: 'deAD'\n"
    )
    assert sigset.signatures[0].literal == b"\xde\xad"


def test_parse_signatures_empty_document():
    sigset = parse_signatures_text("version: 1\n")
    assert sigset.signatures == ()


@pytest.mark.parametrize(
    "text, message",
    [
        ("[]", "top level must be a mapping"),
        ("version: 2\nsignatures: []\n", "unsupported signature format"),
        ("version: true\n", "unsupported signature format"),
        ("bogus: 1\n", "unknown top-level key"),
        ("signatures: {}\n", "'signatures' must be a list"),
        ("signatures:\n  - 1\n", "must be a mapping"),
        (
            "signatures:\n  - name: a\n    content: x\n    extra: 1\n",
            "unknown key",
        ),
        ("signatures:\n  - content: x\n", "non-empty string 'name'"),
        ("signatures:\n  - name: '  '\n    content: x\n", "non-empty string 'name'"),
        ("signatures:\n  - name: a\n", "must define one of"),
        (
            "signatures:\n  - name: a\n    content: x\n    hex: '00'\n",
            "defines multiple patterns",
        ),
        ("signatures:\n  - name: a\n    content: ''\n", "'content' must not be empty"),
        ("signatures:\n  - name: a\n    content: 5\n", "'content' must be a string"),
        ("signatures:\n  - name: a\n    hex: ''\n", "'hex' must not be empty"),
        ("signatures:\n  - name: a\n    hex: 'abc'\n", "whole bytes"),
        ("signatures:\n  - name: a\n    hex: 'zz'\n", "invalid 'hex'"),
        ("signatures:\n  - name: a\n    hex: 12\n", "'hex' must be a string"),
        ("signatures:\n  - name: a\n    regex: ''\n", "'regex' must not be empty"),
        ("signatures:\n  - name: a\n    regex: '('\n", "invalid 'regex'"),
        ("signatures:\n  - name: a\n    regex: 5\n", "'regex' must be a string"),
        (
            "signatures:\n  - name: a\n    content: x\n    nocase: 'yes'\n",
            "'nocase' must be a boolean",
        ),
        (
            "signatures:\n  - name: a\n    hex: '00'\n    nocase: true\n",
            "cannot be combined with 'hex'",
        ),
        (
            "signatures:\n  - name: a\n    content: x\n"
            "  - name: a\n    content: y\n",
            "duplicate signature name",
        ),
        (
            "signatures:\n  - name: a\n    content: x\n    protocol: nope\n",
            "protocol must be",
        ),
        (
            "signatures:\n  - name: a\n    content: x\n    src: 10.0.0.0/33\n",
            "invalid src CIDR",
        ),
        (
            "signatures:\n  - name: a\n    content: x\n    dst_port: 70000\n",
            "out of range",
        ),
        (
            "signatures:\n  - name: a\n    content: x\n    tcp_flags: xyz\n",
            "unknown TCP flag",
        ),
        (
            "signatures:\n  - name: a\n    content: x\n    severity: urgent\n",
            "'severity' must be one of",
        ),
        (
            "signatures:\n  - name: a\n    content: x\n    severity: HIGH\n",
            "'severity' must be one of",
        ),
        (
            "signatures:\n  - name: a\n    content: x\n    severity: 1\n",
            "'severity' must be one of",
        ),
        (
            "signatures:\n  - name: a\n    content: x\n    description: 5\n",
            "'description' must be a string",
        ),
        ("signatures: [", "invalid YAML"),
    ],
)
def test_parse_signature_errors(text, message):
    with pytest.raises(SignatureError) as excinfo:
        parse_signatures_text(text)
    assert message in str(excinfo.value)


def test_load_signatures_file(tmp_path):
    path = tmp_path / "signatures.yaml"
    path.write_text(SIGNATURES, encoding="utf-8")
    sigset = load_signatures_file(path)
    assert sigset.signature_names() == (
        "http-get",
        "ssh-banner",
        "magic-bytes",
        "host-header",
    )


def test_tcp_payload_skips_header_and_options():
    frame = pcapgen.ethernet(
        pcapgen.ipv4(
            "10.0.0.1",
            "10.0.0.2",
            6,
            pcapgen.tcp(
                1234,
                80,
                flags=PSH_ACK,
                data_offset=6,
                options=b"\x01\x01\x01\x01",
                payload=b"GET / HTTP/1.1",
            ),
        )
    )
    packet = _packet(frame)
    assert packet.parsed
    assert packet.payload == b"GET / HTTP/1.1"


def test_udp_payload_follows_eight_byte_header():
    frame = _udp_frame(b"abcd")
    assert _packet(frame).payload == b"abcd"


def test_icmp_payload_is_the_ip_payload():
    icmp = pcapgen.icmp(8, 0, payload=b"ping-data")
    frame = pcapgen.ethernet(pcapgen.ipv4("10.0.0.1", "10.0.0.2", 1, icmp))
    assert _packet(frame).payload == icmp


def test_ethernet_padding_is_trimmed_from_payload():
    ip = pcapgen.ipv4("10.0.0.1", "10.0.0.2", 17, pcapgen.udp(1, 2, b"hi"))
    frame = pcapgen.ethernet(ip + b"\x00" * 10)
    packet = _packet(frame)
    assert packet.parsed
    assert packet.payload == b"hi"


def test_tcp_without_payload_has_empty_payload():
    frame = _tcp_frame(b"", flags=pcapgen.TCP_SYN)
    assert _packet(frame).payload == b""


def test_non_first_fragment_payload_is_fragment_data():
    l4 = b"\xde\xad\xbe\xef"
    frame = pcapgen.ethernet(
        pcapgen.ipv4("10.0.0.1", "10.0.0.2", 6, l4, flags_fragment=0x0008)
    )
    packet = _packet(frame)
    assert packet.parsed
    assert packet.src_port is None
    assert packet.payload == l4


def test_truncated_capture_keeps_available_payload():
    frame = _udp_frame(b"hello")
    packet = _packet(frame[:-2])
    assert packet.parsed
    assert packet.payload == b"hel"


def test_unparsed_packet_payload_is_empty():
    frame = pcapgen.ethernet(b"\x00" * 28, ethertype=0x0806)
    packet = _packet(frame)
    assert not packet.parsed
    assert packet.payload == b""


def test_content_literal_matches_earliest_offset():
    sigset = parse_signatures_text(
        "signatures:\n  - name: get\n    content: \"GET /\"\n"
    )
    scanner = SignatureScanner(sigset)
    packet = _tcp_packet(b"xx GET /one GET /two")
    matches = scanner.scan_packet(packet)
    assert len(matches) == 1
    assert (matches[0].signature, matches[0].kind) == ("get", "content")
    assert (matches[0].offset, matches[0].length) == (3, 5)


def test_content_is_case_sensitive_by_default():
    sigset = parse_signatures_text(
        "signatures:\n  - name: host\n    content: \"Host:\"\n"
    )
    scanner = SignatureScanner(sigset)
    assert scanner.scan_packet(_tcp_packet(b"host: example")) == []


def test_content_nocase_is_ascii_case_insensitive():
    sigset = parse_signatures_text(
        "signatures:\n  - name: host\n    content: \"Host:\"\n    nocase: true\n"
    )
    scanner = SignatureScanner(sigset)
    matches = scanner.scan_packet(_tcp_packet(b"hOsT: example"))
    assert [(m.signature, m.offset, m.length) for m in matches] == [
        ("host", 0, 5)
    ]


def test_content_is_utf8_encoded():
    sigset = parse_signatures_text(
        "signatures:\n  - name: cafe\n    content: \"caf\u00e9\"\n"
    )
    scanner = SignatureScanner(sigset)
    matches = scanner.scan_packet(_tcp_packet(b"le caf\xc3\xa9 menu"))
    assert [(m.offset, m.length) for m in matches] == [(3, 5)]


def test_hex_pattern_matches_binary_bytes():
    sigset = parse_signatures_text(
        "signatures:\n  - name: magic\n    hex: \"de ad be ef\"\n"
    )
    scanner = SignatureScanner(sigset)
    matches = scanner.scan_packet(
        _udp_packet(b"\x00\xde\xad\xbe\xef\x00")
    )
    assert [(m.kind, m.offset, m.length) for m in matches] == [
        ("hex", 1, 4)
    ]


def test_regex_search_reports_first_match():
    sigset = parse_signatures_text(
        "signatures:\n  - name: url\n    regex: 'GET /[a-z]+'\n"
    )
    scanner = SignatureScanner(sigset)
    matches = scanner.scan_packet(_tcp_packet(b"xx GET /index HTTP"))
    assert len(matches) == 1
    assert matches[0].kind == "regex"
    assert (matches[0].offset, matches[0].length) == (3, len(b"GET /index"))


def test_regex_nocase():
    sigset = parse_signatures_text(
        "signatures:\n  - name: ssh\n    regex: '^SSH-2\\.0-'\n    nocase: true\n"
    )
    scanner = SignatureScanner(sigset)
    matches = scanner.scan_packet(_tcp_packet(b"ssh-2.0-open"))
    assert [(m.offset, m.length) for m in matches] == [(0, 8)]


def test_regex_zero_length_matches_are_skipped():
    sigset = parse_signatures_text(
        "signatures:\n  - name: lazy\n    regex: 'a*'\n"
    )
    scanner = SignatureScanner(sigset)
    matches = scanner.scan_packet(_tcp_packet(b"bba"))
    assert [(m.offset, m.length) for m in matches] == [(2, 1)]
    assert scanner.scan_packet(_tcp_packet(b"bbb", index=1)) == []


def test_every_signature_is_evaluated_and_first_match_reported():
    sigset = parse_signatures_text(
        "signatures:\n"
        "  - name: alpha\n    content: \"GET\"\n"
        "  - name: beta\n    content: \"HTTP\"\n"
        "  - name: gamma\n    content: \"GET\"\n"
    )
    scanner = SignatureScanner(sigset)
    packet = _tcp_packet(b"GET / HTTP/1.1")
    matches = scanner.scan_packet(packet)
    assert [m.signature for m in matches] == ["alpha", "beta", "gamma"]
    assert [(m.offset, m.length) for m in matches] == [(0, 3), (6, 4), (0, 3)]


def test_signature_header_predicates_match_like_rules():
    sigset = parse_signatures_text(
        "signatures:\n"
        "  - name: web-get\n"
        "    content: \"GET /\"\n"
        "    protocol: tcp\n"
        "    src: 10.0.0.0/24\n"
        "    dst: 192.0.2.0/24\n"
        "    src_port: 1024-65535\n"
        "    dst_port: 80\n"
        "    tcp_flags: psh+ack\n"
        "  - name: syn-only\n"
        "    content: \"GET /\"\n"
        "    protocol: tcp\n"
        "    tcp_flags: syn\n"
    )
    scanner = SignatureScanner(sigset)
    good = _tcp_packet(
        b"GET / HTTP",
        src="10.0.0.5",
        dst="192.0.2.9",
        sport=40000,
        dport=80,
        flags=PSH_ACK,
    )
    assert [m.signature for m in scanner.scan_packet(good)] == ["web-get"]
    wrong_port = _tcp_packet(
        b"GET / HTTP",
        src="10.0.0.5",
        dst="192.0.2.9",
        sport=40000,
        dport=81,
        flags=PSH_ACK,
    )
    assert scanner.scan_packet(wrong_port) == []
    wrong_src = _tcp_packet(
        b"GET / HTTP",
        src="10.0.1.5",
        dst="192.0.2.9",
        sport=40000,
        dport=80,
        flags=PSH_ACK,
    )
    assert scanner.scan_packet(wrong_src) == []
    wrong_flags = _tcp_packet(
        b"GET / HTTP",
        src="10.0.0.5",
        dst="192.0.2.9",
        sport=40000,
        dport=80,
        flags=pcapgen.TCP_ACK,
    )
    assert scanner.scan_packet(wrong_flags) == []
    syn = _tcp_packet(
        b"GET / HTTP",
        src="10.0.0.5",
        dst="192.0.2.9",
        sport=40000,
        dport=80,
        flags=pcapgen.TCP_SYN,
    )
    assert [m.signature for m in scanner.scan_packet(syn)] == ["syn-only"]
    udp = _udp_packet(b"GET / HTTP", sport=40000, dport=80)
    assert scanner.scan_packet(udp) == []


def test_no_payload_and_unparsed_packets_never_match():
    sigset = parse_signatures_text(
        "signatures:\n"
        "  - name: anystar\n    regex: 'a*'\n"
        "  - name: marker\n    content: \"x\"\n"
    )
    scanner = SignatureScanner(sigset)
    empty_tcp = _tcp_packet(b"", flags=pcapgen.TCP_SYN)
    assert scanner.scan_packet(empty_tcp) == []
    arp = parse_frame(
        pcapgen.ethernet(b"\x00" * 28, ethertype=0x0806), index=1
    )
    assert scanner.scan_packet(arp) == []
    summary = scanner.summary()
    assert summary["packets"] == 2
    assert summary["unparsed"] == 1
    assert summary["packets_with_matches"] == 0
    assert summary["total_matches"] == 0


def test_empty_signature_set_scans_nothing():
    sigset = parse_signatures_text("version: 1\n")
    scanner = SignatureScanner(sigset)
    assert scanner.scan_packet(_tcp_packet(b"GET /")) == []
    assert scanner.summary()["total_matches"] == 0
    assert scanner.summary()["signatures"] == []


def test_scanner_summary_and_scan_iterator():
    sigset = parse_signatures_text(SIGNATURES)
    scanner = SignatureScanner(sigset)
    packets = [
        _tcp_packet(b"xx GET / HTTP/1.1", index=0, dport=80),
        _tcp_packet(b"SSH-2.0-OpenSSH", index=1, dport=22),
        _udp_packet(b"\x00\xde\xad\xbe\xef", index=2),
        _tcp_packet(b"", index=3, dport=80, flags=pcapgen.TCP_SYN),
        parse_frame(
            pcapgen.ethernet(b"\x00" * 28, ethertype=0x0806), index=4
        ),
    ]
    matches = list(scanner.scan(packets))
    assert [(m.packet.index, m.signature) for m in matches] == [
        (0, "http-get"),
        (1, "ssh-banner"),
        (2, "magic-bytes"),
    ]
    assert scanner.summary() == {
        "packets": 5,
        "unparsed": 1,
        "packets_with_matches": 3,
        "total_matches": 3,
        "signatures": [
            {
                "name": "http-get",
                "kind": "content",
                "pattern": "GET /",
                "severity": "medium",
                "description": "",
                "matches": 1,
            },
            {
                "name": "ssh-banner",
                "kind": "regex",
                "pattern": "^SSH-2\\.0-",
                "severity": "medium",
                "description": "",
                "matches": 1,
            },
            {
                "name": "magic-bytes",
                "kind": "hex",
                "pattern": "de ad be ef",
                "severity": "medium",
                "description": "",
                "matches": 1,
            },
            {
                "name": "host-header",
                "kind": "content",
                "pattern": "Host:",
                "severity": "medium",
                "description": "",
                "matches": 0,
            },
        ],
    }


def test_signature_match_to_dict():
    sigset = parse_signatures_text(SIGNATURES)
    scanner = SignatureScanner(sigset)
    packet = _tcp_packet(b"xx GET / HTTP/1.1", index=7, dport=80)
    match = scanner.scan_packet(packet)[0]
    assert signature_match_to_dict(match) == {
        "index": 7,
        "timestamp": "1000.000000",
        "protocol": "tcp",
        "src": "10.0.0.1",
        "src_port": 1234,
        "dst": "10.0.0.2",
        "dst_port": 80,
        "signature": "http-get",
        "kind": "content",
        "offset": 3,
        "length": 5,
    }


def _write_cli_fixtures(tmp_path):
    sig_path = tmp_path / "signatures.yaml"
    sig_path.write_text(CLI_SIGNATURES, encoding="utf-8")
    frames = [
        (
            1700000000,
            1,
            _tcp_frame(b"xx GET / HTTP/1.1\r\n", dport=80),
        ),
        (
            1700000000,
            2,
            _tcp_frame(b"SSH-2.0-OpenSSH_9.6\r\n", dport=22),
        ),
        (
            1700000000,
            3,
            _udp_frame(b"\x00\xde\xad\xbe\xef\x00"),
        ),
        (
            1700000000,
            4,
            _tcp_frame(b"", dport=80, flags=pcapgen.TCP_SYN),
        ),
        (1700000000, 5, pcapgen.ethernet(b"\x00" * 28, ethertype=0x0806)),
    ]
    pcap_path = tmp_path / "scan.pcap"
    pcap_path.write_bytes(pcapgen.pcap(frames))
    return sig_path, pcap_path


def test_cli_scan_text(tmp_path, capsys):
    sig_path, pcap_path = _write_cli_fixtures(tmp_path)
    rc = main(["scan", "--signatures", str(sig_path), str(pcap_path)])
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    lines = captured.out.splitlines()
    assert lines[0] == (
        "0 1700000000.000001 tcp 10.0.0.1:1234 -> 10.0.0.2:80 "
        "http-get content offset=3 len=5 severity=high"
    )
    assert lines[1] == (
        "1 1700000000.000002 tcp 10.0.0.1:1234 -> 10.0.0.2:22 "
        "ssh-banner regex offset=0 len=8 severity=medium"
    )
    assert lines[2] == (
        "2 1700000000.000003 udp 10.0.0.1:5353 -> 10.0.0.2:9999 "
        "magic-bytes hex offset=1 len=4 severity=low"
    )
    assert lines[3] == ""
    assert lines[4] == "Packets: 5 (3 with matches, 1 unparsed)"
    assert lines[5] == "Matches: 3"
    assert lines[6] == (
        "Alerts: 3 (info 0, low 1, medium 1, high 1, critical 0)"
    )
    assert lines[7] == (
        "Signature http-get (content, severity=high): 1 matches"
    )
    assert lines[8] == (
        "Signature ssh-banner (regex, severity=medium): 1 matches"
    )
    assert lines[9] == (
        "Signature magic-bytes (hex, severity=low): 1 matches"
    )


def test_cli_scan_json(tmp_path, capsys):
    sig_path, pcap_path = _write_cli_fixtures(tmp_path)
    rc = main(["scan", "--signatures", str(sig_path), "--json", str(pcap_path)])
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    doc = json.loads(captured.out)
    assert doc["engine"] == "cpu-signatures"
    assert doc["pcap"] == str(pcap_path)
    assert doc["signature_file"] == str(sig_path)
    assert doc["packets"] == 5
    assert doc["unparsed"] == 1
    assert doc["packets_with_matches"] == 3
    assert doc["total_matches"] == 3
    assert doc["total_alerts"] == 3
    assert doc["severity_counts"] == {
        "info": 0,
        "low": 1,
        "medium": 1,
        "high": 1,
        "critical": 0,
    }
    assert doc["signatures"] == [
        {
            "name": "http-get",
            "kind": "content",
            "pattern": "GET /",
            "severity": "high",
            "description": "HTTP request line",
            "matches": 1,
        },
        {
            "name": "ssh-banner",
            "kind": "regex",
            "pattern": "^SSH-2\\.0-",
            "severity": "medium",
            "description": "",
            "matches": 1,
        },
        {
            "name": "magic-bytes",
            "kind": "hex",
            "pattern": "de ad be ef",
            "severity": "low",
            "description": "",
            "matches": 1,
        },
    ]
    assert len(doc["matches"]) == 3
    assert doc["matches"][0] == {
        "index": 0,
        "timestamp": "1700000000.000001",
        "protocol": "tcp",
        "src": "10.0.0.1",
        "src_port": 1234,
        "dst": "10.0.0.2",
        "dst_port": 80,
        "signature": "http-get",
        "kind": "content",
        "offset": 3,
        "length": 5,
    }
    assert doc["matches"][1]["signature"] == "ssh-banner"
    assert doc["matches"][1]["kind"] == "regex"
    assert doc["matches"][2]["signature"] == "magic-bytes"
    assert doc["matches"][2]["offset"] == 1
    assert len(doc["alerts"]) == 3
    assert doc["alerts"][0] == {
        "alert_id": 1,
        "index": 0,
        "timestamp": "1700000000.000001",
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
    assert doc["alerts"][1]["alert_id"] == 2
    assert doc["alerts"][1]["severity"] == "medium"
    assert doc["alerts"][2]["alert_id"] == 3
    assert doc["alerts"][2]["severity"] == "low"


def test_cli_scan_errors(tmp_path, capsys):
    sig_path, pcap_path = _write_cli_fixtures(tmp_path)
    bad_sig = tmp_path / "bad.yaml"
    bad_sig.write_text("signatures:\n  - name: a\n", encoding="utf-8")
    assert main(["scan", "--signatures", str(bad_sig), str(pcap_path)]) == 2
    assert "must define one of" in capsys.readouterr().err
    missing_sig = tmp_path / "missing.yaml"
    assert main(["scan", "--signatures", str(missing_sig), str(pcap_path)]) == 1
    assert "cannot read signatures file" in capsys.readouterr().err
    missing_pcap = tmp_path / "missing.pcap"
    assert main(["scan", "--signatures", str(sig_path), str(missing_pcap)]) == 1
    assert "cannot read pcap file" in capsys.readouterr().err
    bad_pcap = tmp_path / "bad.pcap"
    bad_pcap.write_bytes(b"not a pcap")
    assert main(["scan", "--signatures", str(sig_path), str(bad_pcap)]) == 2
    assert "error:" in capsys.readouterr().err
