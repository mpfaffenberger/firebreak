"""Generate Python-oracle golden fixtures for the Blood `dpdk-burst` port."""

from __future__ import annotations

import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "blood" / "fixtures"
RULES = "blood/fixtures/xdp-apply-rules.yaml"
SAMPLE = "blood/fixtures/xdp-apply-sample.pcap"
LONG = "blood/fixtures/xdp-apply-long.pcap"
JUMBO = "blood/fixtures/dpdk-replay-jumbo.pcap"

CASES = [
    ("dpdk-burst.default", ["--rules", RULES, SAMPLE]),
    (
        "dpdk-burst.equals",
        [
            f"--rules={RULES}",
            "--batch-size=3",
            "--ring-capacity=8",
            "--max-inflight=2",
            "--quarantine-after=2",
            "--mbufs=512",
            "--mbuf-cache=0",
            "--threads=4",
            LONG,
        ],
    ),
    (
        "dpdk-burst.mq-rss",
        [
            "--rules",
            RULES,
            "--rx-queues",
            "2",
            "--tx-queues",
            "2",
            "--rss",
            "--rss-hash",
            "tcp-ipv4",
            "--mbufs",
            "512",
            "--mbuf-cache",
            "0",
            "--promiscuous",
            LONG,
        ],
    ),
    (
        "dpdk-burst.jumbo",
        [
            "--rules",
            RULES,
            "--mbuf-segments",
            "4",
            "--data-room",
            "4096",
            "--mbufs",
            "256",
            "--mbuf-cache",
            "0",
            JUMBO,
        ],
    ),
    (
        "dpdk-burst.small-pool",
        [
            "--rules",
            RULES,
            "--mbufs",
            "256",
            "--mbuf-cache",
            "0",
            "--rx-desc",
            "64",
            "--tx-desc",
            "64",
            "--batch-size",
            "4",
            "--ring-capacity",
            "6",
            LONG,
        ],
    ),
    (
        "dpdk-burst.fault-tx",
        [
            "--rules",
            RULES,
            "--fault",
            "rte_eth_tx_burst:5",
            "--fault",
            "rte_pktmbuf_free:5",
            LONG,
        ],
    ),
    (
        "dpdk-burst.avail-ports",
        ["--rules", RULES, "--avail-ports", "4", "--port", "3", SAMPLE],
    ),
]


def main() -> None:
    for slug, args in CASES:
        for suffix, extra in (
            (".text.expected.txt", []),
            (".json.expected.json", ["--json"]),
        ):
            result = subprocess.run(
                [sys.executable, "-m", "firebreak", "dpdk-burst", *args, *extra],
                cwd=ROOT,
                capture_output=True,
                check=True,
            )
            text = result.stdout.decode("utf-8").replace("\r\n", "\n")
            (FIXTURES / (slug + suffix)).write_text(text, encoding="utf-8", newline="\n")
        with tempfile.TemporaryDirectory() as tmp:
            prom = Path(tmp) / "out.prom"
            subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "firebreak",
                    "dpdk-burst",
                    *args,
                    "--prometheus",
                    str(prom),
                ],
                cwd=ROOT,
                capture_output=True,
                check=True,
            )
            if slug in ("dpdk-burst.default", "dpdk-burst.mq-rss"):
                (FIXTURES / (slug + ".prom")).write_text(
                    prom.read_text(encoding="utf-8").replace("\r\n", "\n"),
                    encoding="utf-8",
                    newline="\n",
                )
        print("wrote", slug)


if __name__ == "__main__":
    main()
