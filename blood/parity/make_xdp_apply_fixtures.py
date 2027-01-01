#!/usr/bin/env python3
"""Generate Python-oracle fixtures for the Blood ``xdp-apply`` port.

Run from the repository root:

    python blood/parity/make_xdp_apply_fixtures.py
"""

from __future__ import annotations

import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "blood" / "fixtures"

RULES = """\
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


def _write_fixtures() -> None:
    sys.path.insert(0, str(ROOT))
    from tests import pcapgen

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

    def pcap_bytes(frames: list[bytes]) -> bytes:
        return pcapgen.pcap(
            [(1700000000, index + 1, frame) for index, frame in enumerate(frames)]
        )

    (FIXTURES / "xdp-apply-rules.yaml").write_text(RULES, encoding="utf-8")
    (FIXTURES / "xdp-apply-sample.pcap").write_bytes(pcap_bytes(base))
    (FIXTURES / "xdp-apply-long.pcap").write_bytes(pcap_bytes(base * 3))


RULES_PATH = "blood/fixtures/xdp-apply-rules.yaml"
SAMPLE = "blood/fixtures/xdp-apply-sample.pcap"
LONG = "blood/fixtures/xdp-apply-long.pcap"

CASES = [
    ("xdp-apply.default", ["--rules", RULES_PATH, SAMPLE]),
    (
        "xdp-apply.small-map",
        ["--rules", RULES_PATH, "--batch-size", "2", "--map-slots", "4", SAMPLE],
    ),
    (
        "xdp-apply.quarantine",
        ["--rules", RULES_PATH, "--quarantine-after", "1", SAMPLE],
    ),
    (
        "xdp-apply.equals",
        [
            f"--rules={RULES_PATH}",
            "--batch-size=3",
            "--map-slots=8",
            "--max-inflight=2",
            "--quarantine-after=2",
            "--threads=4",
            SAMPLE,
        ],
    ),
    (
        "xdp-apply.long",
        ["--rules", RULES_PATH, "--batch-size", "4", "--map-slots", "8", LONG],
    ),
]


def main() -> int:
    _write_fixtures()
    for name, case_args in CASES:
        for suffix, extra in (
            ("text.expected.txt", []),
            ("json.expected.json", ["--json"]),
        ):
            args = ["xdp-apply", *case_args, *extra]
            result = subprocess.run(
                [sys.executable, "-m", "firebreak", *args],
                cwd=ROOT,
                capture_output=True,
            )
            if result.returncode != 0:
                print(result.stderr.decode("utf-8", errors="replace"))
                return 1
            (FIXTURES / f"{name}.{suffix}").write_bytes(result.stdout)
    with tempfile.TemporaryDirectory() as tmp:
        prom = Path(tmp) / "metrics.prom"
        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "firebreak",
                "xdp-apply",
                "--rules",
                RULES_PATH,
                "--prometheus",
                str(prom),
                SAMPLE,
            ],
            cwd=ROOT,
            capture_output=True,
        )
        if result.returncode != 0:
            print(result.stderr.decode("utf-8", errors="replace"))
            return 1
        (FIXTURES / "xdp-apply.default.prom").write_bytes(prom.read_bytes())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
