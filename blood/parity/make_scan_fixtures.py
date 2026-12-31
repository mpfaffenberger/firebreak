#!/usr/bin/env python3
"""Build the differential fixtures for the Blood CPU `scan` CLI.

Writes `blood/fixtures/scan-sample.pcap` and `blood/fixtures/signatures.yaml`,
then runs the Python reference CLI (`python -m firebreak scan`) over the
fixture pcaps to record `<pcap>.scan.expected.txt`, `<pcap>.scan.expected.json`
and `scan-sample.alerts.expected.jsonl`. Run from the repo root:

    python blood/parity/make_scan_fixtures.py
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tests.pcapgen import (  # noqa: E402
    TCP_ACK,
    TCP_PSH,
    TCP_SYN,
    ethernet,
    icmp,
    ipv4,
    pcap,
    tcp,
    udp,
)

FIXTURES = ROOT / "blood" / "fixtures"
SIGNATURES = FIXTURES / "signatures.yaml"
SCAN_PCAPS = ["scan-sample.pcap", "sample-us.pcap", "sample-ns-be.pcap"]

SIGNATURES_YAML = """version: 1
signatures:
  - name: web-admin-uri
    content: "/admin"
    severity: high
    description: "Admin URI in a web request"
  - name: login-password-nocase
    content: "password"
    nocase: true
    severity: medium
    description: "Password value in cleartext"
  - name: dns-admin-label
    hex: "61 64 6d 69 6e"
    severity: low
    description: "Hex-encoded admin label"
  - name: icmp-ping-payload
    content: "ping-"
    protocol: icmp
    severity: info
    description: "ICMP echo payload"
  - name: tcp-to-https-secret
    content: "secret"
    protocol: tcp
    dst_port: 443
    tcp_flags: [psh, ack]
    severity: critical
    description: "Secret sent over HTTPS"
  - name: pe-marker
    hex: "4d5a9000"
    severity: high
    description: "MZ header marker"
  - name: auth-basic-regex
    regex: "Authorization: Basic [a-z]+"
    severity: low
    description: "Basic auth header"
  - name: admin-area
    content: "ADMINAREA"
    nocase: true
    src: 10.0.0.0/8
    severity: medium
    description: "AdminArea token from internal hosts"
  - name: never-matches
    content: "nonexistent-needle"
    severity: info
    description: "Unused signature for zero-count rows"
"""


def build_scan_sample() -> bytes:
    t = 1700000100
    web_payload = (
        b"GET /admin/login HTTP/1.1\r\n"
        b"Host: example.com\r\n"
        b"X-Password: hunter2\r\n"
        b"\r\n"
    )
    frames = [
        (
            t,
            100000,
            ethernet(
                ipv4(
                    "10.0.0.5",
                    "93.184.216.34",
                    6,
                    tcp(
                        53000,
                        80,
                        flags=TCP_PSH | TCP_ACK,
                        seq=1000,
                        payload=web_payload,
                    ),
                )
            ),
        ),
        (
            t,
            200000,
            ethernet(
                ipv4(
                    "10.0.0.5",
                    "8.8.8.8",
                    17,
                    udp(53000, 53, b"\x12\x34\x01\x00admin\x00"),
                )
            ),
        ),
        (
            t,
            300000,
            ethernet(
                ipv4(
                    "10.0.0.5",
                    "10.0.0.9",
                    6,
                    tcp(53001, 4444, flags=TCP_SYN),
                )
            ),
        ),
        (
            t,
            400000,
            ethernet(
                ipv4(
                    "10.0.0.1",
                    "10.0.0.2",
                    1,
                    icmp(8, 0, payload=b"ping-PAYLOAD"),
                )
            ),
        ),
        (
            t,
            500000,
            ethernet(
                ipv4(
                    "10.0.0.5",
                    "93.184.216.34",
                    6,
                    tcp(
                        53002,
                        443,
                        flags=TCP_PSH | TCP_ACK,
                        payload=b"Authorization: Basic secret\r\nMZ\x90\x00",
                    ),
                )
            ),
        ),
        (t, 600000, ethernet(b"\x00" * 28, ethertype=0x0806)),
        (
            t,
            700000,
            ethernet(
                ipv4(
                    "10.0.0.5",
                    "10.0.0.9",
                    6,
                    b"frag-content-admin",
                    flags_fragment=1,
                )
            ),
        ),
        (
            t,
            800000,
            ethernet(
                ipv4(
                    "10.0.0.5",
                    "10.0.0.44",
                    6,
                    tcp(
                        53003,
                        8080,
                        flags=TCP_PSH | TCP_ACK,
                        data_offset=8,
                        options=b"\x01\x01\x01\x01",
                        payload=b"xADMINAREAy",
                    ),
                )
            ),
        ),
    ]
    return pcap(frames)


def main() -> None:
    FIXTURES.mkdir(parents=True, exist_ok=True)
    SIGNATURES.write_text(SIGNATURES_YAML, encoding="utf-8", newline="\n")
    (FIXTURES / "scan-sample.pcap").write_bytes(build_scan_sample())
    sig_arg = "blood/fixtures/signatures.yaml"
    for pcap_name in SCAN_PCAPS:
        pcap_arg = f"blood/fixtures/{pcap_name}"
        text = subprocess.run(
            [
                sys.executable,
                "-m",
                "firebreak",
                "scan",
                "--signatures",
                sig_arg,
                pcap_arg,
            ],
            cwd=ROOT,
            capture_output=True,
            check=True,
        ).stdout.replace(b"\r\n", b"\n")
        text_name = pcap_name.replace(".pcap", ".scan.expected.txt")
        (FIXTURES / text_name).write_bytes(text)
        print(f"wrote {text_name} ({len(text)} bytes)")

        scan_json = subprocess.run(
            [
                sys.executable,
                "-m",
                "firebreak",
                "scan",
                "--signatures",
                sig_arg,
                "--json",
                pcap_arg,
            ],
            cwd=ROOT,
            capture_output=True,
            check=True,
        ).stdout.replace(b"\r\n", b"\n")
        json_name = pcap_name.replace(".pcap", ".scan.expected.json")
        (FIXTURES / json_name).write_bytes(scan_json)
        print(f"wrote {json_name} ({len(scan_json)} bytes)")

        if pcap_name == "scan-sample.pcap":
            alerts_path = FIXTURES / "scan-sample.alerts.expected.jsonl"
            subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "firebreak",
                    "scan",
                    "--signatures",
                    sig_arg,
                    "--alerts",
                    str(alerts_path),
                    pcap_arg,
                ],
                cwd=ROOT,
                capture_output=True,
                check=True,
            )
            alerts_path.write_bytes(
                alerts_path.read_bytes().replace(b"\r\n", b"\n")
            )
            print(f"wrote {alerts_path.name} ({alerts_path.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
