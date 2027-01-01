#!/usr/bin/env python3
"""Generate Python-oracle fixtures for the Blood ``xdp-program`` port.

Run from the repository root:

    python blood/parity/make_xdp_program_fixtures.py
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "blood" / "fixtures"
PROGRAM = FIXTURES / "xdp-program.bpf"

CASES = [
    ("xdp-program.default", []),
    ("xdp-program.custom", ["--map-fd", "7", "--map-slots", "64", "--generation", "9"]),
    ("xdp-program.single", ["--map-fd", "0", "--map-slots", "1", "--generation", "1"]),
]


def main() -> int:
    for name, case_args in CASES:
        for suffix, extra in (
            ("text.expected.txt", []),
            ("json.expected.json", ["--json"]),
        ):
            args = ["xdp-program", *case_args, *extra]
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
    out_args = [
        "xdp-program",
        "--map-fd",
        "3",
        "--map-slots",
        "8",
        "--generation",
        "2",
        "--output",
        str(PROGRAM),
    ]
    result = subprocess.run(
        [sys.executable, "-m", "firebreak", *out_args],
        cwd=ROOT,
        capture_output=True,
        check=False,
    )
    if result.returncode != 0:
        raise SystemExit(f"python oracle failed for {out_args}: {result.stderr.decode()}")
    print(f"wrote xdp-program.bpf ({PROGRAM.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
