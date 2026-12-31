"""Generate expected outputs for the `firebreak live-apply` Blood parity tests.

Run from the repo root:

    python blood/parity/make_livepath_fixtures.py

The Python live path (`firebreak/livepath.py` and
`firebreak.cli::_run_live_apply`) is the reference oracle. This script
captures the exact text and `--json` output for the shared fixtures and for
the batch/backpressure/reload cases.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "blood" / "fixtures"

CASES = [
    (
        "sample-us.live",
        ["sample-us.pcap"],
    ),
    (
        "sample-ns-be.live-batches",
        [
            "sample-ns-be.pcap",
            "--batch-size",
            "2",
            "--max-inflight",
            "1",
            "--quarantine-after",
            "3",
        ],
    ),
    (
        "sample-us.live-reload",
        [
            "sample-us.pcap",
            "--batch-size",
            "4",
            "--max-inflight",
            "1",
            "--reload",
            "9=blood/fixtures/reload-rules-b.yaml",
            "--reload",
            "3=blood/fixtures/reload-rules-a.yaml",
            "--reload",
            "12=blood/fixtures/reload-rules-b.yaml",
        ],
    ),
    (
        "scan-empty.live",
        ["scan-empty.pcap"],
    ),
]


def _command(case_args: list[str], json_output: bool) -> list[str]:
    # Keep the case options in Python-order; pcap/rules paths are relative so
    # the JSON echoes exactly what the Blood CLI echoes.
    pcap = case_args[0]
    rest = case_args[1:]
    cmd = [
        sys.executable,
        "-m",
        "firebreak",
        "live-apply",
        "--rules",
        "blood/fixtures/rules.yaml",
    ]
    cmd.extend(rest)
    if json_output:
        cmd.append("--json")
    cmd.append("blood/fixtures/" + pcap)
    return cmd


def main() -> int:
    for name, case_args in CASES:
        for json_output, suffix in ((False, ".expected.txt"), (True, ".expected.json")):
            cmd = _command(case_args, json_output)
            result = subprocess.run(
                cmd, cwd=ROOT, capture_output=True, check=False
            )
            if result.returncode != 0:
                print(result.stderr.decode("utf-8", errors="replace"), file=sys.stderr)
                return result.returncode
            data = result.stdout.replace(b"\r\n", b"\n")
            out = FIXTURES / (name + suffix)
            out.write_bytes(data)
            print(f"wrote {out.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
