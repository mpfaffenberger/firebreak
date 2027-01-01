#!/usr/bin/env python3
"""Generate Python-oracle fixtures for the Blood ``dpdk-mq-replay`` port.

Run from the repository root:

    python blood/parity/make_dpdk_mq_fixtures.py
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "blood" / "fixtures"

RULES_PATH = "blood/fixtures/xdp-apply-rules.yaml"
SAMPLE = "blood/fixtures/xdp-apply-sample.pcap"
LONG = "blood/fixtures/xdp-apply-long.pcap"
JUMBO = "blood/fixtures/dpdk-replay-jumbo.pcap"

CASES = [
    ("dpdk-mq-replay.default", ["--rules", RULES_PATH, SAMPLE]),
    (
        "dpdk-mq-replay.multi-queue",
        [
            "--rules",
            RULES_PATH,
            "--batch-size",
            "4",
            "--ring-capacity",
            "16",
            "--max-inflight",
            "2",
            "--quarantine-after",
            "2",
            "--verdict-map-slots",
            "4",
            "--mbuf-size",
            "1024",
            "--mbuf-segments",
            "3",
            "--pool-size",
            "16",
            "--rx-queues",
            "3",
            "--tx-queues",
            "2",
            "--rx-desc-size",
            "4",
            "--tx-desc-size",
            "4",
            "--tx-free-thresh",
            "1",
            "--threads",
            "4",
            SAMPLE,
        ],
    ),
    (
        "dpdk-mq-replay.small-ring",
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
            "--rx-queues",
            "3",
            "--tx-queues",
            "2",
            "--rx-desc-size",
            "2",
            "--tx-desc-size",
            "2",
            "--tx-free-thresh",
            "1",
            "--verdict-map-slots",
            "2",
            SAMPLE,
        ],
    ),
    (
        "dpdk-mq-replay.jumbo",
        [
            "--rules",
            RULES_PATH,
            "--mbuf-size",
            "1024",
            "--mbuf-segments",
            "4",
            "--pool-size",
            "4",
            "--rx-queues",
            "4",
            "--tx-queues",
            "1",
            "--rx-desc-size",
            "4",
            "--tx-desc-size",
            "2",
            "--tx-free-thresh",
            "1",
            "--verdict-map-slots",
            "4",
            JUMBO,
        ],
    ),
    (
        "dpdk-mq-replay.long",
        [
            "--rules",
            RULES_PATH,
            "--batch-size",
            "4",
            "--ring-capacity",
            "6",
            "--pool-size",
            "2",
            "--rx-queues",
            "3",
            "--tx-queues",
            "2",
            "--rx-desc-size",
            "2",
            "--tx-desc-size",
            "2",
            "--verdict-map-slots",
            "2",
            LONG,
        ],
    ),
    (
        "dpdk-mq-replay.equals",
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
            "--rx-queues=2",
            "--tx-queues=2",
            "--rx-desc-size=4",
            "--tx-desc-size=4",
            "--tx-free-thresh=1",
            "--threads=4",
            SAMPLE,
        ],
    ),
    (
        "dpdk-mq-replay.tx-pressure",
        [
            "--rules",
            RULES_PATH,
            "--batch-size",
            "2",
            "--ring-capacity",
            "4",
            "--pool-size",
            "8",
            "--rx-queues",
            "2",
            "--tx-queues",
            "1",
            "--rx-desc-size",
            "4",
            "--tx-desc-size",
            "1",
            "--tx-free-thresh",
            "0",
            "--verdict-map-slots",
            "1",
            LONG,
        ],
    ),
]


def main() -> int:
    for name, case_args in CASES:
        for suffix, extra in (
            ("text.expected.txt", []),
            ("json.expected.json", ["--json"]),
        ):
            args = ["dpdk-mq-replay", *case_args, *extra]
            result = subprocess.run(
                [sys.executable, "-m", "firebreak", *args],
                cwd=ROOT,
                capture_output=True,
            )
            if result.returncode != 0:
                print(result.stderr.decode("utf-8", errors="replace"))
                return 1
            (FIXTURES / f"{name}.{suffix}").write_bytes(result.stdout)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
