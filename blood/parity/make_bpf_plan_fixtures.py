#!/usr/bin/env python3
"""Generate Python-oracle fixtures for the Blood ``bpf-plan`` port.

Run from the repository root:

    python blood/parity/make_bpf_plan_fixtures.py
"""

from __future__ import annotations

import struct
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "blood" / "fixtures"
PROGRAM = FIXTURES / "bpf-program.bpf"


def make_program(insns: int) -> bytes:
    return b"".join(struct.pack("<BBhi", 0x95, 0, 0, 0) for _ in range(insns))


CASES = [
    ("bpf-plan.text.expected.txt", ["bpf-plan"]),
    ("bpf-plan.json.expected.json", ["bpf-plan", "--json"]),
    (
        "bpf-plan-custom.text.expected.txt",
        [
            "bpf-plan",
            "--ifindex", "5",
            "--map-slots", "64",
            "--value-size", "8",
            "--map-flags", "rdonly,mmapable",
            "--map-name", "fb_verdict",
            "--insn-count", "4",
            "--license", "Dual BSD/GPL",
            "--prog-name", "fb_xdp",
            "--prog-flags", "sleepable",
            "--insns-addr", "4096",
            "--license-addr", "8192",
        ],
    ),
    (
        "bpf-plan-custom.json.expected.json",
        [
            "bpf-plan",
            "--json",
            "--ifindex", "5",
            "--map-slots", "64",
            "--value-size", "8",
            "--map-flags", "rdonly,mmapable",
            "--map-name", "fb_verdict",
            "--insn-count", "4",
            "--license", "Dual BSD/GPL",
            "--prog-name", "fb_xdp",
            "--prog-flags", "sleepable",
            "--insns-addr", "4096",
            "--license-addr", "8192",
        ],
    ),
    (
        "bpf-plan-program.text.expected.txt",
        ["bpf-plan", "--program", "blood/fixtures/bpf-program.bpf"],
    ),
    (
        "bpf-plan-program.json.expected.json",
        [
            "bpf-plan",
            "--json",
            "--program",
            "blood/fixtures/bpf-program.bpf",
        ],
    ),
]


def main() -> int:
    PROGRAM.write_bytes(make_program(3))
    for name, args in CASES:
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
        (FIXTURES / name).write_bytes(text.encode("utf-8"))
        print(f"wrote {name} ({len(text)} bytes)")
    print(f"wrote bpf-program.bpf ({PROGRAM.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
