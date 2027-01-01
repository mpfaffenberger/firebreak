#!/usr/bin/env python3
"""Generate Python-oracle fixtures for the Blood ``xdp-load`` port.

Run from the repository root:

    python blood/parity/make_xdp_load_fixtures.py
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "blood" / "fixtures"

CASES = [
    ("xdp-load.default", []),
    (
        "xdp-load.verify",
        [
            "--ifindex",
            "2",
            "--map-slots",
            "64",
            "--generation",
            "1",
            "--verify",
        ],
    ),
    (
        "xdp-load.flags",
        [
            "--map-flags",
            "no-prealloc,mmapable",
            "--prog-flags",
            "any-alignment",
            "--map-name",
            "alt_map",
            "--license",
            "Dual MIT/GPL",
            "--prog-name",
            "alt_prog",
        ],
    ),
    (
        "xdp-load.boundary",
        [
            "--map-slots",
            "1",
            "--generation",
            "2147483647",
            "--verify",
        ],
    ),
    (
        "xdp-load.equals",
        [
            "--ifindex=7",
            "--map-slots=4096",
            "--generation=9",
            "--map-name=eq_map",
            "--license=Apache-2.0",
            "--prog-name=eq_prog",
        ],
    ),
]


def main() -> int:
    for name, case_args in CASES:
        for suffix, extra in (
            ("text.expected.txt", []),
            ("json.expected.json", ["--json"]),
        ):
            args = ["xdp-load", "--dry-run", *case_args, *extra]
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
