"""Build the differential fixtures for the Blood `rulepack` CLI.

Runs the Python reference CLI from the repo root against `examples/rulepacks`
and records text and `--json` output for `list`, `show` (dns-guard,
web-baseline) and `validate`. Host path separators are folded to `/` in the
fixtures; `tests/test_blood_port.py` normalizes both sides the same way.
Run from the repo root:

    python blood/parity/make_rulepack_fixtures.py
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "blood" / "fixtures"
PACKS = "examples/rulepacks"

CASES = [
    ("rulepack-list.expected.txt", ["rulepack", "list", "--packs", PACKS]),
    ("rulepack-list.expected.json", ["rulepack", "list", "--packs", PACKS, "--json"]),
    (
        "rulepack-validate.expected.txt",
        ["rulepack", "validate", "--packs", PACKS],
    ),
    (
        "rulepack-validate.expected.json",
        ["rulepack", "validate", "--packs", PACKS, "--json"],
    ),
    (
        "rulepack-show-dns-guard.expected.txt",
        ["rulepack", "show", "dns-guard", "--packs", PACKS],
    ),
    (
        "rulepack-show-dns-guard.expected.json",
        ["rulepack", "show", "dns-guard", "--packs", PACKS, "--json"],
    ),
    (
        "rulepack-show-web-baseline.expected.txt",
        ["rulepack", "show", "web-baseline", "--packs", PACKS],
    ),
    (
        "rulepack-show-web-baseline.expected.json",
        ["rulepack", "show", "web-baseline", "--packs", PACKS, "--json"],
    ),
]


def main() -> int:
    for name, args in CASES:
        result = subprocess.run(
            [sys.executable, "-m", "firebreak", *args],
            cwd=ROOT,
            capture_output=True,
            check=True,
        )
        text = result.stdout.decode("utf-8").replace("\r\n", "\n").replace("\\", "/")
        (FIXTURES / name).write_bytes(text.encode("utf-8"))
        print(f"wrote {name} ({len(text)} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
