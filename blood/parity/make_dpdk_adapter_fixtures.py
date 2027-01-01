#!/usr/bin/env python3
"""Generate Python-oracle fixtures for the Blood ``dpdk-adapter`` port.

Run from the repository root:

    python blood/parity/make_dpdk_adapter_fixtures.py
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "blood" / "fixtures"

RULES_PATH = "blood/fixtures/xdp-apply-rules.yaml"
RELOAD_A = "blood/fixtures/reload-rules-a.yaml"
RELOAD_B = "blood/fixtures/reload-rules-b.yaml"
SAMPLE = "blood/fixtures/xdp-apply-sample.pcap"
LONG = "blood/fixtures/xdp-apply-long.pcap"
JUMBO = "blood/fixtures/dpdk-replay-jumbo.pcap"

CASES = [
    ("dpdk-adapter.default", ["--rules", RULES_PATH, SAMPLE]),
    (
        "dpdk-adapter.multi-queue",
        [
            "--rules",
            RULES_PATH,
            "--batch-size",
            "4",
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
        "dpdk-adapter.reload",
        [
            "--rules",
            RULES_PATH,
            "--reload",
            f"2={RELOAD_B}",
            "--reload",
            f"4={RELOAD_A}",
            "--batch-size",
            "2",
            "--max-inflight",
            "1",
            "--verdict-map-slots",
            "4",
            "--mbuf-size",
            "512",
            "--pool-size",
            "8",
            "--rx-queues",
            "2",
            "--tx-queues",
            "1",
            "--rx-desc-size",
            "4",
            "--tx-desc-size",
            "4",
            "--tx-free-thresh",
            "1",
            SAMPLE,
        ],
    ),
    (
        "dpdk-adapter.max-polls",
        [
            "--rules",
            RULES_PATH,
            "--batch-size",
            "2",
            "--max-polls",
            "1",
            "--mbuf-size",
            "256",
            "--pool-size",
            "8",
            "--rx-queues",
            "1",
            "--tx-queues",
            "1",
            "--rx-desc-size",
            "4",
            "--tx-desc-size",
            "4",
            SAMPLE,
        ],
    ),
    (
        "dpdk-adapter.jumbo",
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
        "dpdk-adapter.long",
        [
            "--rules",
            RULES_PATH,
            "--batch-size",
            "4",
            "--max-inflight",
            "4",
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
        "dpdk-adapter.equals",
        [
            f"--rules={RULES_PATH}",
            f"--reload=3={RELOAD_B}",
            "--batch-size=3",
            "--max-polls=4",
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
        "dpdk-adapter.tx-pressure",
        [
            "--rules",
            RULES_PATH,
            "--batch-size",
            "2",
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
            args = ["dpdk-adapter", *case_args, *extra]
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
