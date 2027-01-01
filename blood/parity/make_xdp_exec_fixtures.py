#!/usr/bin/env python3
"""Generate Python-oracle fixtures for the Blood ``xdp-exec`` port.

Run from the repository root:

    python blood/parity/make_xdp_exec_fixtures.py
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "blood" / "fixtures"

CASES = [
    ("xdp-exec.default", []),
    (
        "xdp-exec.custom",
        [
            "--queue",
            "1",
            "--chunk-size",
            "4096",
            "--chunks",
            "512",
            "--headroom",
            "64",
            "--page-size",
            "8192",
        ],
    ),
    (
        "xdp-exec.flags",
        [
            "--ifindex",
            "2",
            "--chunks",
            "2048",
            "--umem-addr",
            "65536",
            "--bind-flags",
            "shared-umem,sg",
            "--shared-umem-fd",
            "7",
            "--umem-flags",
            "tx-metadata",
            "--tx-metadata-len",
            "32",
            "--rx-ring-size",
            "128",
            "--tx-ring-size",
            "32",
        ],
    ),
    (
        "xdp-exec.v1",
        ["--ifindex", "3", "--umem-reg-version", "1", "--chunks", "32"],
    ),
    (
        "xdp-exec.queries",
        ["--query-statistics", "--query-options", "--chunks", "64"],
    ),
]


def main() -> int:
    for name, case_args in CASES:
        for suffix, extra in (
            ("text.expected.txt", []),
            ("json.expected.json", ["--json"]),
        ):
            args = ["xdp-exec", "--dry-run", *case_args, *extra]
            result = subprocess.run(
                [sys.executable, "-m", "firebreak", *args],
                cwd=ROOT,
                capture_output=True,
                check=False,
            )
            if result.returncode != 0:
                raise SystemExit(
                    f"python oracle failed for {args}: {result.stderr.decode()}"
                )
            text = result.stdout.decode("utf-8").replace("\r\n", "\n")
            out_name = f"{name}.{suffix}"
            (FIXTURES / out_name).write_bytes(text.encode("utf-8"))
            print(f"wrote {out_name} ({len(text)} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
