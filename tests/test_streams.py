"""Tests for CPU reference TCP stream reassembly and stream scanning."""

from __future__ import annotations

import json

from firebreak.cli import main
from firebreak.packet import Packet
from firebreak.pcap import parse_frame
from firebreak.signatures import parse_signatures_text
from firebreak.streams import (
    StreamKey,
    StreamScanner,
    TcpReassembler,
    stream_match_to_dict,
)
from tests import pcapgen

SYN = pcapgen.TCP_SYN
SYN_ACK = pcapgen.TCP_SYN | pcapgen.TCP_ACK
ACK = pcapgen.TCP_ACK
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
  - name: split-marker
    content: "hello world"
    protocol: tcp
    dst_port: 80
  - name: ssh-banner
    regex: '^SSH-2\\.0-'
    protocol: tcp
    dst_port: 22
    severity: low
  - name: magic
    hex: "de ad be ef"
"""


def _tcp_frame(
    payload: bytes = b"",
    *,
    src: str = "10.0.0.1",
    dst: str = "10.0.0.2",
    sport: int = 1234,
    dport: int = 80,
    flags: int = PSH_ACK,
    seq: int = 0,
    ack: int = 0,
) -> bytes:
    return pcapgen.ethernet(
        pcapgen.ipv4(
            src,
            dst,
            6,
            pcapgen.tcp(
                sport,
                dport,
                flags=flags,
                seq=seq,
                ack=ack,
                payload=payload,
            ),
        )
    )


def _tcp_packet(
    payload: bytes = b"",
    *,
    index: int = 0,
    ts_sec: int = 1000,
    ts_frac: int = 0,
    **kwargs,
) -> Packet:
    return parse_frame(
        _tcp_frame(payload, **kwargs),
        index=index,
        ts_sec=ts_sec,
        ts_frac=ts_frac,
    )


def _udp_packet(payload: bytes = b"", *, index: int = 0) -> Packet:
    frame = pcapgen.ethernet(
        pcapgen.ipv4("10.0.0.1", "10.0.0.2", 17, pcapgen.udp(5353, 9999, payload))
    )
    return parse_frame(frame, index=index, ts_sec=1000, ts_frac=0)


def test_tcp_sequence_number_is_parsed():
    packet = _tcp_packet(b"x", seq=0x12345678)
    assert packet.parsed
    assert packet.protocol == 6
    assert packet.tcp_seq == 0x12345678
    assert packet.tcp_flags == PSH_ACK
    assert packet.payload == b"x"


def test_non_tcp_and_fragment_packets_have_no_tcp_seq():
    assert _udp_packet(b"x").tcp_seq is None
    l4 = b"\x00" * 20
    frag = pcapgen.ethernet(
        pcapgen.ipv4("10.0.0.1", "10.0.0.2", 6, l4, flags_fragment=0x0008)
    )
    packet = parse_frame(frag)
    assert packet.parsed
    assert packet.tcp_seq is None
    arp = parse_frame(pcapgen.ethernet(b"\x00" * 28, ethertype=0x0806))
    assert arp.tcp_seq is None


def test_stream_key_from_packet_and_reverse():
    packet = _tcp_packet(b"x", seq=10)
    key = StreamKey.from_packet(packet)
    assert key is not None
    assert key.text() == "10.0.0.1:1234 -> 10.0.0.2:80"
    assert key.reverse().text() == "10.0.0.2:80 -> 10.0.0.1:1234"
    assert key.reverse().reverse() == key
    assert StreamKey.from_packet(_udp_packet(b"x")) is None
    untracked = Packet(
        index=0,
        ts_sec=0,
        ts_frac=0,
        ts_resolution=1_000_000,
        parsed=True,
        src_ip=1,
        dst_ip=2,
        protocol=6,
        src_port=1,
        dst_port=2,
        tcp_flags=ACK,
    )
    assert StreamKey.from_packet(untracked) is None


def test_reassembles_in_order_segments_after_syn():
    reassembler = TcpReassembler()
    syn = _tcp_packet(b"", index=0, flags=SYN, seq=100)
    first = _tcp_packet(b"GET ", index=1, flags=PSH_ACK, seq=101)
    second = _tcp_packet(b"/ HTTP/1.1", index=2, flags=PSH_ACK, seq=105)
    stream = reassembler.add_packet(syn)
    assert stream is not None
    assert stream.base_seq == 101
    assert stream.syn_seen
    assert reassembler.add_packet(first) is stream
    reassembler.add_packet(second)
    assert bytes(stream.data) == b"GET / HTTP/1.1"
    assert stream.next_offset == 14
    assert stream.packets == 3
    assert stream.payload_packets == 2
    assert stream.out_of_order_segments == 0
    assert stream.retransmitted_segments == 0
    assert not stream.has_gap
    key = StreamKey.from_packet(syn)
    assert key is not None
    assert reassembler.stream_bytes(key) == b"GET / HTTP/1.1"


def test_out_of_order_segment_is_buffered_until_gap_fills():
    reassembler = TcpReassembler()
    syn = _tcp_packet(b"", index=0, flags=SYN, seq=999)
    stream = reassembler.add_packet(syn)
    assert stream is not None
    reassembler.add_packet(_tcp_packet(b"abc", index=1, seq=1000))
    reassembler.add_packet(_tcp_packet(b"ghi", index=2, seq=1006))
    assert bytes(stream.data) == b"abc"
    assert stream.next_offset == 3
    assert list(stream.pending) == [6]
    assert stream.buffered_bytes == 3
    assert stream.has_gap
    assert stream.out_of_order_segments == 1
    filler = _tcp_packet(b"def", index=3, seq=1003)
    reassembler.add_packet(filler)
    assert bytes(stream.data) == b"abcdefghi"
    assert stream.next_offset == 9
    assert stream.pending == {}
    assert stream.out_of_order_segments == 1
    assert stream.packet_for_offset(0).index == 1
    assert stream.packet_for_offset(4).index == 3
    assert stream.packet_for_offset(6).index == 2


def test_retransmissions_and_overlaps_keep_first_seen_bytes():
    reassembler = TcpReassembler()
    syn = _tcp_packet(b"", index=0, flags=SYN, seq=100)
    stream = reassembler.add_packet(syn)
    assert stream is not None
    reassembler.add_packet(_tcp_packet(b"hello", index=1, seq=101))
    reassembler.add_packet(_tcp_packet(b"world", index=2, seq=101))
    assert bytes(stream.data) == b"hello"
    assert stream.retransmitted_segments == 1
    assert stream.duplicate_bytes == 5
    reassembler.add_packet(_tcp_packet(b"lloT", index=3, seq=103))
    assert bytes(stream.data) == b"helloT"
    assert stream.overlap_bytes == 3
    assert stream.retransmitted_segments == 1


def test_overlapping_out_of_order_segments_are_trimmed_on_drain():
    reassembler = TcpReassembler()
    syn = _tcp_packet(b"", index=0, flags=SYN, seq=0)
    stream = reassembler.add_packet(syn)
    assert stream is not None
    reassembler.add_packet(_tcp_packet(b"abc", index=1, seq=1))
    reassembler.add_packet(_tcp_packet(b"efghij", index=2, seq=5))
    assert bytes(stream.data) == b"abc"
    assert stream.out_of_order_segments == 1
    reassembler.add_packet(_tcp_packet(b"efgh", index=3, seq=5))
    assert stream.retransmitted_segments == 1
    assert stream.duplicate_bytes == 4
    # Packet 4 fills the gap with "dX"; the pending segment overlaps byte 4,
    # so its overlapping "e" is dropped and first-delivered "X" wins.
    reassembler.add_packet(_tcp_packet(b"dX", index=4, seq=4))
    assert bytes(stream.data) == b"abcdXfghij"
    assert stream.next_offset == 10
    assert stream.overlap_bytes == 1
    assert stream.out_of_order_segments == 1


def test_mid_stream_capture_anchors_at_first_segment():
    reassembler = TcpReassembler()
    stream = reassembler.add_packet(_tcp_packet(b"abc", index=0, seq=500))
    assert stream is not None
    assert stream.base_seq == 500
    assert not stream.syn_seen
    reassembler.add_packet(_tcp_packet(b"def", index=1, seq=503))
    assert bytes(stream.data) == b"abcdef"


def test_sequence_number_wraps_across_2_pow_32():
    reassembler = TcpReassembler()
    syn = _tcp_packet(b"", index=0, flags=SYN, seq=0xFFFFFFFE)
    stream = reassembler.add_packet(syn)
    assert stream is not None
    assert stream.base_seq == 0xFFFFFFFF
    reassembler.add_packet(_tcp_packet(b"AB", index=1, seq=0xFFFFFFFF))
    reassembler.add_packet(_tcp_packet(b"CD", index=2, seq=1))
    assert bytes(stream.data) == b"ABCD"
    assert stream.next_offset == 4


def test_data_before_base_is_treated_as_retransmission():
    reassembler = TcpReassembler()
    syn = _tcp_packet(b"", index=0, flags=SYN, seq=1000)
    stream = reassembler.add_packet(syn)
    assert stream is not None
    reassembler.add_packet(_tcp_packet(b"old", index=1, seq=500))
    assert stream.data == bytearray()
    assert stream.retransmitted_segments == 1
    assert stream.duplicate_bytes == 3


def test_segment_starting_before_base_is_trimmed():
    reassembler = TcpReassembler()
    syn = _tcp_packet(b"", index=0, flags=SYN, seq=1000)
    stream = reassembler.add_packet(syn)
    assert stream is not None
    reassembler.add_packet(_tcp_packet(b"xxxx", index=1, seq=999))
    assert bytes(stream.data) == b"xx"
    assert stream.overlap_bytes == 2


def test_syn_with_payload_starts_at_offset_zero():
    reassembler = TcpReassembler()
    syn_data = _tcp_packet(b"hi", index=0, flags=SYN, seq=100)
    stream = reassembler.add_packet(syn_data)
    assert stream is not None
    assert stream.base_seq == 101
    assert bytes(stream.data) == b"hi"


def test_directions_are_independent_streams():
    reassembler = TcpReassembler()
    request = _tcp_packet(b"GET /", index=0, seq=100)
    reply = _tcp_packet(
        b"HTTP/1.1 200\r\n",
        index=1,
        src="10.0.0.2",
        dst="10.0.0.1",
        sport=80,
        dport=1234,
        seq=900,
    )
    request_stream = reassembler.add_packet(request)
    reply_stream = reassembler.add_packet(reply)
    assert request_stream is not None and reply_stream is not None
    assert request_stream is not reply_stream
    assert bytes(request_stream.data) == b"GET /"
    assert bytes(reply_stream.data) == b"HTTP/1.1 200\r\n"
    streams = reassembler.all_streams()
    assert [stream.key.text() for stream in streams] == [
        "10.0.0.1:1234 -> 10.0.0.2:80",
        "10.0.0.2:80 -> 10.0.0.1:1234",
    ]
    assert reassembler.summary() == {
        "streams": 2,
        "packets": 2,
        "payload_packets": 2,
        "out_of_order_segments": 0,
        "retransmitted_segments": 0,
        "overlap_bytes": 0,
        "duplicate_bytes": 0,
        "reassembled_bytes": 19,
        "buffered_bytes": 0,
        "buffered_segments": 0,
        "streams_with_gaps": 0,
    }


def test_reassembler_ignores_non_tcp_and_unparsed_packets():
    reassembler = TcpReassembler()
    assert reassembler.add_packet(_udp_packet(b"data")) is None
    arp = parse_frame(pcapgen.ethernet(b"\x00" * 28, ethertype=0x0806))
    assert reassembler.add_packet(arp) is None
    assert reassembler.all_streams() == []
    assert reassembler.tracked_packets == 0
    assert reassembler.stream_bytes(StreamKey(1, 1, 2, 2)) == b""


def test_stream_scanner_finds_split_signature_across_segments():
    sigset = parse_signatures_text(SIGNATURES)
    scanner = StreamScanner(sigset)
    packets = [
        _tcp_packet(b"", index=0, flags=SYN, seq=100),
        _tcp_packet(b"x GET", index=1, seq=101),
        _tcp_packet(b" / HTTP/1.1\r\nHost: example", index=2, seq=106),
    ]
    for packet in packets:
        scanner.scan_packet(packet)
    matches = scanner.finish()
    assert len(matches) == 1
    match = matches[0]
    assert match.signature == "http-get"
    assert match.kind == "content"
    assert (match.offset, match.length) == (2, 5)
    assert match.stream.text() == "10.0.0.1:1234 -> 10.0.0.2:80"
    assert match.packet.index == 1
    summary = scanner.summary()
    assert summary["packets"] == 3
    assert summary["tracked_packets"] == 3
    assert summary["streams"] == 1
    assert summary["streams_with_matches"] == 1
    assert summary["total_matches"] == 1
    assert summary["reassembly"]["reassembled_bytes"] == 31
    assert summary["signatures"][0]["matches"] == 1
    assert summary["signatures"][0]["severity"] == "high"
    assert summary["signatures"][1]["matches"] == 0


def test_stream_scanner_handles_out_of_order_and_retransmission():
    sigset = parse_signatures_text(SIGNATURES)
    scanner = StreamScanner(sigset)
    packets = [
        _tcp_packet(b"", index=0, flags=SYN, seq=10),
        _tcp_packet(b" world", index=1, seq=16),
        _tcp_packet(b"hello", index=2, seq=11),
        _tcp_packet(b"hello", index=3, seq=11),
        _tcp_packet(b" world", index=4, seq=16),
    ]
    matches = list(scanner.scan(packets))
    assert [(m.signature, m.offset, m.length) for m in matches] == [
        ("split-marker", 0, 11)
    ]
    assert matches[0].packet.index == 2
    summary = scanner.summary()
    reassembly = summary["reassembly"]
    assert reassembly["reassembled_bytes"] == 11
    assert reassembly["out_of_order_segments"] == 1
    assert reassembly["retransmitted_segments"] == 2
    assert reassembly["streams_with_gaps"] == 0


def test_stream_scanner_header_predicates_are_stream_level():
    sigset = parse_signatures_text(SIGNATURES)
    scanner = StreamScanner(sigset)
    packets = [
        _tcp_packet(b"", index=0, flags=SYN, seq=100),
        _tcp_packet(b"GET / HTTP/1.1", index=1, seq=101),
        _tcp_packet(
            b"GET / HTTP/1.1",
            index=2,
            src="10.0.0.2",
            dst="10.0.0.1",
            sport=80,
            dport=1234,
            seq=900,
        ),
    ]
    for packet in packets:
        scanner.scan_packet(packet)
    matches = scanner.finish()
    assert [(m.stream.text(), m.signature) for m in matches] == [
        ("10.0.0.1:1234 -> 10.0.0.2:80", "http-get")
    ]


def test_stream_scanner_flag_predicate_matches_any_packet_in_stream():
    sigset = parse_signatures_text(
        "version: 1\n"
        "signatures:\n"
        "  - name: syn-then-banner\n"
        "    content: \"banner\"\n"
        "    protocol: tcp\n"
        "    tcp_flags: syn\n"
    )
    scanner = StreamScanner(sigset)
    packets = [
        _tcp_packet(b"", index=0, flags=SYN, seq=100),
        _tcp_packet(b"x banner y", index=1, flags=PSH_ACK, seq=101),
    ]
    matches = list(scanner.scan(packets))
    assert [(m.signature, m.offset, m.length) for m in matches] == [
        ("syn-then-banner", 2, 6)
    ]
    assert matches[0].packet.index == 1


def test_stream_scanner_reports_earliest_match_per_signature_per_stream():
    sigset = parse_signatures_text(SIGNATURES)
    scanner = StreamScanner(sigset)
    packets = [
        _tcp_packet(b"", index=0, flags=SYN, seq=1),
        _tcp_packet(b"GET /one GET /two", index=1, seq=2),
    ]
    matches = list(scanner.scan(packets))
    assert [(m.signature, m.offset, m.length) for m in matches] == [
        ("http-get", 0, 5)
    ]


def test_stream_scanner_regex_anchors_at_stream_start():
    sigset = parse_signatures_text(SIGNATURES)
    anchor = [
        _tcp_packet(b"", index=0, flags=SYN, seq=1, dport=22),
        _tcp_packet(b"SSH-2.0-OpenSSH\r\n", index=1, seq=2, dport=22),
    ]
    matches = list(StreamScanner(sigset).scan(anchor))
    assert [(m.signature, m.offset, m.length) for m in matches] == [
        ("ssh-banner", 0, 8)
    ]
    prefixed = [
        _tcp_packet(b"", index=0, flags=SYN, seq=1, dport=22),
        _tcp_packet(b"xxSSH-2.0-OpenSSH\r\n", index=1, seq=2, dport=22),
    ]
    assert list(StreamScanner(sigset).scan(prefixed)) == []


def test_stream_scanner_ignores_non_tcp_and_unparsed_packets():
    sigset = parse_signatures_text(SIGNATURES)
    scanner = StreamScanner(sigset)
    arp = parse_frame(pcapgen.ethernet(b"\x00" * 28, ethertype=0x0806))
    packets = [
        _udp_packet(b"\xde\xad\xbe\xef", index=0),
        arp,
        _tcp_packet(b"", index=1, flags=SYN, seq=1),
    ]
    matches = list(scanner.scan(packets))
    assert matches == []
    summary = scanner.summary()
    assert summary["packets"] == 3
    assert summary["unparsed"] == 1
    assert summary["ignored"] == 1
    assert summary["tracked_packets"] == 1
    assert summary["streams"] == 1
    assert summary["total_matches"] == 0


def test_stream_scanner_no_payload_and_empty_signatures():
    empty = parse_signatures_text("version: 1\n")
    scanner = StreamScanner(empty)
    packets = [
        _tcp_packet(b"", index=0, flags=SYN, seq=1),
        _tcp_packet(b"GET /", index=1, seq=2),
    ]
    assert list(scanner.scan(packets)) == []
    assert scanner.summary()["signatures"] == []
    assert scanner.summary()["streams"] == 1
    assert scanner.summary()["total_matches"] == 0


def test_stream_scanner_finish_is_idempotent_and_closed():
    sigset = parse_signatures_text(SIGNATURES)
    scanner = StreamScanner(sigset)
    scanner.scan_packet(_tcp_packet(b"GET /", index=0, seq=1))
    first = scanner.finish()
    second = scanner.finish()
    assert first == second
    assert scanner.summary()["total_matches"] == 1
    try:
        scanner.scan_packet(_tcp_packet(b"more", index=1, seq=6))
    except RuntimeError as exc:
        assert "already finished" in str(exc)
    else:  # pragma: no cover - assertion failure path
        raise AssertionError("expected RuntimeError after finish")


def test_stream_match_to_dict():
    sigset = parse_signatures_text(SIGNATURES)
    scanner = StreamScanner(sigset)
    scanner.scan_packet(_tcp_packet(b"xx GET / HTTP", index=7, seq=50))
    match = scanner.finish()[0]
    assert stream_match_to_dict(match) == {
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
    severity: low
"""


def _write_cli_fixtures(tmp_path):
    sig_path = tmp_path / "signatures.yaml"
    sig_path.write_text(CLI_SIGNATURES, encoding="utf-8")
    frames = [
        (1700000000, 1, _tcp_frame(b"", flags=SYN, seq=1000)),
        (1700000000, 2, _tcp_frame(b"GET", seq=1001)),
        (1700000000, 3, _tcp_frame(b" / HTTP/1.1\r\nHost: x", seq=1004)),
        (
            1700000000,
            4,
            _tcp_frame(
                b"",
                src="10.0.0.2",
                dst="10.0.0.1",
                sport=80,
                dport=1234,
                flags=SYN_ACK,
                seq=5000,
            ),
        ),
        (
            1700000000,
            5,
            _tcp_frame(
                b"SSH-2.0-OpenSSH\r\n",
                src="10.0.0.2",
                dst="10.0.0.1",
                sport=80,
                dport=1234,
                seq=5001,
            ),
        ),
        (1700000000, 6, _tcp_frame(b"", flags=SYN, sport=1235, dport=22, seq=7000)),
        (
            1700000000,
            7,
            _tcp_frame(b"SSH-2.0-OpenSSH\r\n", sport=1235, dport=22, seq=7001),
        ),
        (
            1700000000,
            8,
            pcapgen.ethernet(
                pcapgen.ipv4(
                    "10.0.0.1",
                    "10.0.0.2",
                    17,
                    pcapgen.udp(5353, 9999, b"\xde\xad\xbe\xef"),
                )
            ),
        ),
    ]
    pcap_path = tmp_path / "streams.pcap"
    pcap_path.write_bytes(pcapgen.pcap(frames))
    return sig_path, pcap_path


def test_cli_stream_scan_text(tmp_path, capsys):
    sig_path, pcap_path = _write_cli_fixtures(tmp_path)
    rc = main(["stream-scan", "--signatures", str(sig_path), str(pcap_path)])
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    lines = captured.out.splitlines()
    assert lines[0] == (
        "1 1700000000.000002 tcp 10.0.0.1:1234 -> 10.0.0.2:80 "
        "http-get content offset=0 len=5 severity=high"
    )
    assert lines[1] == (
        "6 1700000000.000007 tcp 10.0.0.1:1235 -> 10.0.0.2:22 "
        "ssh-banner regex offset=0 len=8 severity=low"
    )
    assert lines[2] == ""
    assert lines[3] == "Packets: 8 (7 tracked TCP, 1 ignored, 0 unparsed)"
    assert lines[4] == "Streams: 3 (2 with matches), 57 bytes reassembled"
    assert lines[5] == "Matches: 2"
    assert lines[6] == (
        "Alerts: 2 (info 0, low 1, medium 0, high 1, critical 0)"
    )
    assert lines[7] == (
        "Signature http-get (content, severity=high): 1 matches"
    )
    assert lines[8] == (
        "Signature ssh-banner (regex, severity=low): 1 matches"
    )


def test_cli_stream_scan_json_and_alerts(tmp_path, capsys):
    sig_path, pcap_path = _write_cli_fixtures(tmp_path)
    alerts_path = tmp_path / "alerts.jsonl"
    rc = main(
        [
            "stream-scan",
            "--signatures",
            str(sig_path),
            "--alerts",
            str(alerts_path),
            "--json",
            str(pcap_path),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    doc = json.loads(captured.out)
    assert doc["engine"] == "cpu-stream-signatures"
    assert doc["pcap"] == str(pcap_path)
    assert doc["signature_file"] == str(sig_path)
    assert doc["packets"] == 8
    assert doc["unparsed"] == 0
    assert doc["ignored"] == 1
    assert doc["tracked_packets"] == 7
    assert doc["streams"] == 3
    assert doc["streams_with_matches"] == 2
    assert doc["total_matches"] == 2
    assert doc["total_alerts"] == 2
    assert doc["severity_counts"] == {
        "info": 0,
        "low": 1,
        "medium": 0,
        "high": 1,
        "critical": 0,
    }
    assert doc["reassembly"] == {
        "streams": 3,
        "packets": 7,
        "payload_packets": 4,
        "out_of_order_segments": 0,
        "retransmitted_segments": 0,
        "overlap_bytes": 0,
        "duplicate_bytes": 0,
        "reassembled_bytes": 57,
        "buffered_bytes": 0,
        "buffered_segments": 0,
        "streams_with_gaps": 0,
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
            "severity": "low",
            "description": "",
            "matches": 1,
        },
    ]
    assert doc["matches"] == [
        {
            "index": 1,
            "timestamp": "1700000000.000002",
            "protocol": "tcp",
            "src": "10.0.0.1",
            "src_port": 1234,
            "dst": "10.0.0.2",
            "dst_port": 80,
            "signature": "http-get",
            "kind": "content",
            "offset": 0,
            "length": 5,
        },
        {
            "index": 6,
            "timestamp": "1700000000.000007",
            "protocol": "tcp",
            "src": "10.0.0.1",
            "src_port": 1235,
            "dst": "10.0.0.2",
            "dst_port": 22,
            "signature": "ssh-banner",
            "kind": "regex",
            "offset": 0,
            "length": 8,
        },
    ]
    assert doc["alerts"] == [
        {
            "alert_id": 1,
            "index": 1,
            "timestamp": "1700000000.000002",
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
            "offset": 0,
            "length": 5,
        },
        {
            "alert_id": 2,
            "index": 6,
            "timestamp": "1700000000.000007",
            "protocol": "tcp",
            "src": "10.0.0.1",
            "src_port": 1235,
            "dst": "10.0.0.2",
            "dst_port": 22,
            "signature": "ssh-banner",
            "severity": "low",
            "description": "",
            "kind": "regex",
            "pattern": "^SSH-2\\.0-",
            "offset": 0,
            "length": 8,
        },
    ]
    lines = alerts_path.read_text(encoding="utf-8").splitlines()
    assert [json.loads(line) for line in lines] == doc["alerts"]


def test_cli_stream_scan_errors(tmp_path, capsys):
    sig_path, pcap_path = _write_cli_fixtures(tmp_path)
    bad_sig = tmp_path / "bad.yaml"
    bad_sig.write_text("signatures:\n  - name: a\n", encoding="utf-8")
    assert main(["stream-scan", "--signatures", str(bad_sig), str(pcap_path)]) == 2
    assert "must define one of" in capsys.readouterr().err
    missing_sig = tmp_path / "missing.yaml"
    assert main(
        ["stream-scan", "--signatures", str(missing_sig), str(pcap_path)]
    ) == 1
    assert "cannot read signatures file" in capsys.readouterr().err
    missing_pcap = tmp_path / "missing.pcap"
    assert main(
        ["stream-scan", "--signatures", str(sig_path), str(missing_pcap)]
    ) == 1
    assert "cannot read pcap file" in capsys.readouterr().err
    bad_pcap = tmp_path / "bad.pcap"
    bad_pcap.write_bytes(b"not a pcap")
    assert main(
        ["stream-scan", "--signatures", str(sig_path), str(bad_pcap)]
    ) == 2
    assert "error:" in capsys.readouterr().err
    bad_alerts = tmp_path / "no-such-dir" / "alerts.jsonl"
    rc = main(
        [
            "stream-scan",
            "--signatures",
            str(sig_path),
            "--alerts",
            str(bad_alerts),
            str(pcap_path),
        ]
    )
    assert rc == 1
    assert "cannot write alerts file" in capsys.readouterr().err
