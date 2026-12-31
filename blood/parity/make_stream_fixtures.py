#!/usr/bin/env python3
"""Build the differential fixtures for the Blood CPU `stream-scan` CLI.

Writes `blood/fixtures/stream-sample.pcap` (out-of-order, overlap,
retransmission, sequence wrap, mid-stream anchor and a gap), then runs the
Python reference CLI (`python -m firebreak stream-scan`) over every fixture
pcap to record `<pcap>.stream.expected.txt`, `.stream.expected.json` and
`.stream.alerts.expected.jsonl`. Run from the repo root:

    python blood/parity/make_stream_fixtures.py
"""

from __future__ import annotations

import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tests.pcapgen import (  # noqa: E402
    TCP_ACK,
    TCP_PSH,
    TCP_SYN,
    ethernet,
    ipv4,
    pcap,
    tcp,
    udp,
)

FIXTURES = ROOT / "blood" / "fixtures"
SIGNATURES = FIXTURES / "signatures.yaml"
STREAM_PCAPS = [
    "stream-sample.pcap",
    "scan-sample.pcap",
    "sample-us.pcap",
    "sample-ns-be.pcap",
]
PSH_ACK = TCP_PSH | TCP_ACK
SYN_ACK = TCP_SYN | TCP_ACK


def _tcp_frame(
    src: str,
    dst: str,
    sport: int,
    dport: int,
    flags: int,
    seq: int = 0,
    payload: bytes = b"",
) -> bytes:
    return ethernet(
        ipv4(src, dst, 6, tcp(sport, dport, flags=flags, seq=seq, payload=payload))
    )


def build_stream_sample() -> bytes:
    t = 1700000200
    frames = [
        # Stream A: in-order request split across two segments.
        (t, 100000, _tcp_frame("10.0.0.5", "93.184.216.34", 53000, 80, TCP_SYN, seq=1000)),
        (t, 200000, _tcp_frame("10.0.0.5", "93.184.216.34", 53000, 80, PSH_ACK, seq=1001, payload=b"GET /ad")),
        (t, 300000, _tcp_frame("10.0.0.5", "93.184.216.34", 53000, 80, PSH_ACK, seq=1008, payload=b"min/login HTTP/1.1\r\n")),
        # Stream B: reply direction; src is public so admin-area stays ineligible.
        (t, 400000, _tcp_frame("93.184.216.34", "10.0.0.5", 80, 53000, SYN_ACK, seq=5000)),
        (t, 500000, _tcp_frame("93.184.216.34", "10.0.0.5", 80, 53000, PSH_ACK, seq=5001, payload=b"HTTP/1.1 200 OK\r\nADMINAREA\r\n")),
        # Stream C: out-of-order, retransmission, partial overlap on port 443.
        (t, 600000, _tcp_frame("10.0.0.5", "10.0.0.9", 53001, 443, TCP_SYN, seq=2000)),
        (t, 700000, _tcp_frame("10.0.0.5", "10.0.0.9", 53001, 443, PSH_ACK, seq=2004, payload=b"ret")),
        (t, 800000, _tcp_frame("10.0.0.5", "10.0.0.9", 53001, 443, PSH_ACK, seq=2001, payload=b"sec")),
        (t, 900000, _tcp_frame("10.0.0.5", "10.0.0.9", 53001, 443, PSH_ACK, seq=2004, payload=b"ret")),
        (t, 1000000, _tcp_frame("10.0.0.5", "10.0.0.9", 53001, 443, PSH_ACK, seq=2003, payload=b"XretX")),
        # Stream D: sequence number wraps across 2^32.
        (t, 1100000, _tcp_frame("10.0.0.5", "10.0.0.9", 53002, 8080, TCP_SYN, seq=0xFFFFFFFE)),
        (t, 1200000, _tcp_frame("10.0.0.5", "10.0.0.9", 53002, 8080, PSH_ACK, seq=0xFFFFFFFF, payload=b"xAD")),
        (t, 1300000, _tcp_frame("10.0.0.5", "10.0.0.9", 53002, 8080, PSH_ACK, seq=2, payload=b"MINAREAy")),
        # Stream E: mid-stream anchor with a permanent gap.
        (t, 1400000, _tcp_frame("10.0.0.5", "10.0.0.9", 53003, 8080, PSH_ACK, seq=3000, payload=b"abc")),
        (t, 1500000, _tcp_frame("10.0.0.5", "10.0.0.9", 53003, 8080, PSH_ACK, seq=3006, payload=b"ghi")),
        # Ignored UDP and unparsed ARP.
        (t, 1600000, ethernet(ipv4("10.0.0.5", "8.8.8.8", 17, udp(53000, 53, b"admin")))),
        (t, 1700000, ethernet(b"\x00" * 28, ethertype=0x0806)),
    ]
    return pcap(frames)


def main() -> None:
    if not SIGNATURES.exists():
        raise SystemExit(f"missing signatures fixture: {SIGNATURES}")
    (FIXTURES / "stream-sample.pcap").write_bytes(build_stream_sample())
    sig_arg = "blood/fixtures/signatures.yaml"
    for pcap_name in STREAM_PCAPS:
        pcap_arg = f"blood/fixtures/{pcap_name}"
        base_cmd = [
            sys.executable,
            "-m",
            "firebreak",
            "stream-scan",
            "--signatures",
            sig_arg,
        ]
        result = subprocess.run(
            base_cmd + [pcap_arg],
            cwd=ROOT,
            capture_output=True,
            check=True,
        ).stdout.replace(b"\r\n", b"\n")
        expected_name = pcap_name.replace(".pcap", ".stream.expected.txt")
        (FIXTURES / expected_name).write_bytes(result)
        print(f"wrote {expected_name} ({len(result)} bytes)")

        json_result = subprocess.run(
            base_cmd + ["--json", pcap_arg],
            cwd=ROOT,
            capture_output=True,
            check=True,
        ).stdout.replace(b"\r\n", b"\n")
        json_name = pcap_name.replace(".pcap", ".stream.expected.json")
        (FIXTURES / json_name).write_bytes(json_result)
        print(f"wrote {json_name} ({len(json_result)} bytes)")

        alerts_name = pcap_name.replace(".pcap", ".stream.alerts.expected.jsonl")
        with tempfile.TemporaryDirectory() as tmp:
            alerts_path = Path(tmp) / "alerts.jsonl"
            subprocess.run(
                base_cmd + ["--alerts", str(alerts_path), pcap_arg],
                cwd=ROOT,
                capture_output=True,
                check=True,
            )
            alerts_bytes = alerts_path.read_bytes().replace(b"\r\n", b"\n")
        (FIXTURES / alerts_name).write_bytes(alerts_bytes)
        print(f"wrote {alerts_name} ({len(alerts_bytes)} bytes)")


if __name__ == "__main__":
    main()
