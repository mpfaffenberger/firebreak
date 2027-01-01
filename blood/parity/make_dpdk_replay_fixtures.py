#!/usr/bin/env python3
"""Generate Python-oracle fixtures for the Blood ``dpdk-replay`` port.

Run from the repository root:

    python blood/parity/make_dpdk_replay_fixtures.py
"""

from __future__ import annotations

import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "blood" / "fixtures"


def _write_jumbo_pcap() -> None:
    sys.path.insert(0, str(ROOT))
    from tests import pcapgen

    frames = [
        pcapgen.ethernet(
            pcapgen.ipv4("10.0.0.1", "10.0.0.2", 6, pcapgen.tcp(40000, 80))
        ),
        pcapgen.ethernet(
            pcapgen.ipv4(
                "10.0.0.1",
                "10.0.0.2",
                6,
                pcapgen.tcp(40000, 80, payload=b"A" * 2600),
            )
        ),
        pcapgen.ethernet(
            pcapgen.ipv4("10.0.0.1", "10.0.0.2", 17, pcapgen.udp(5353, 53))
        ),
    ]
    payload = pcapgen.pcap(
        [(1700000000, index + 1, frame) for index, frame in enumerate(frames)]
    )
    (FIXTURES / "dpdk-replay-jumbo.pcap").write_bytes(payload)


RULES_PATH = "blood/fixtures/xdp-apply-rules.yaml"
SAMPLE = "blood/fixtures/xdp-apply-sample.pcap"
LONG = "blood/fixtures/xdp-apply-long.pcap"
JUMBO = "blood/fixtures/dpdk-replay-jumbo.pcap"

CASES = [
    ("dpdk-replay.default", ["--rules", RULES_PATH, SAMPLE]),
    (
        "dpdk-replay.small-ring",
        [
            "--rules",
            RULES_PATH,
            "--batch-size",
            "2",
            "--ring-capacity",
            "4",
            "--mbuf-size",
            "128",
            "--pool-size",
            "3",
            "--rx-desc-size",
            "2",
            "--tx-desc-size",
            "2",
            SAMPLE,
        ],
    ),
    (
        "dpdk-replay.verdict-map",
        ["--rules", RULES_PATH, "--verdict-map-slots", "8", SAMPLE],
    ),
    (
        "dpdk-replay.equals",
        [
            f"--rules={RULES_PATH}",
            "--batch-size=3",
            "--ring-capacity=8",
            "--max-inflight=2",
            "--quarantine-after=2",
            "--verdict-map-slots=4",
            "--mbuf-size=1024",
            "--mbuf-segments=2",
            "--pool-size=8",
            "--rx-desc-size=4",
            "--tx-desc-size=4",
            "--tx-free-thresh=1",
            "--threads=4",
            SAMPLE,
        ],
    ),
    (
        "dpdk-replay.jumbo",
        [
            "--rules",
            RULES_PATH,
            "--mbuf-size",
            "1024",
            "--mbuf-segments",
            "4",
            "--pool-size",
            "4",
            "--rx-desc-size",
            "4",
            "--tx-desc-size",
            "2",
            "--tx-free-thresh",
            "1",
            JUMBO,
        ],
    ),
    (
        "dpdk-replay.long",
        [
            "--rules",
            RULES_PATH,
            "--batch-size",
            "4",
            "--pool-size",
            "2",
            "--rx-desc-size",
            "2",
            "--tx-desc-size",
            "2",
            LONG,
        ],
    ),
]


def main() -> int:
    _write_jumbo_pcap()
    for name, case_args in CASES:
        for suffix, extra in (
            ("text.expected.txt", []),
            ("json.expected.json", ["--json"]),
        ):
            args = ["dpdk-replay", *case_args, *extra]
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
                "dpdk-replay",
                "--rules",
                RULES_PATH,
                "--verdict-map-slots",
                "8",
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
        (FIXTURES / "dpdk-replay.verdict-map.prom").write_bytes(prom.read_bytes())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
