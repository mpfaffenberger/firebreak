#!/usr/bin/env python3
"""Build the differential fixtures for the Blood `scan --prometheus` export.

Writes `blood/fixtures/scan-empty.pcap` (a header-only pcap), then runs the
Python reference CLI (`python -m firebreak scan --prometheus`) over the scan
fixture pcaps to record `<pcap>.scan.expected.prom`. Run from the repo root:

    python blood/parity/make_scan_prom_fixtures.py
"""

from __future__ import annotations

import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tests.pcapgen import pcap  # noqa: E402

FIXTURES = ROOT / "blood" / "fixtures"
SIGNATURES = FIXTURES / "signatures.yaml"
PROM_PCAPS = [
    "scan-sample.pcap",
    "sample-us.pcap",
    "sample-ns-be.pcap",
    "scan-empty.pcap",
]


def main() -> int:
    (FIXTURES / "scan-empty.pcap").write_bytes(pcap([]))
    with tempfile.TemporaryDirectory() as tmp:
        for name in PROM_PCAPS:
            out_path = Path(tmp) / (name + ".prom")
            result = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "firebreak",
                    "scan",
                    "--signatures",
                    str(SIGNATURES.relative_to(ROOT)),
                    "--prometheus",
                    str(out_path),
                    str((FIXTURES / name).relative_to(ROOT)),
                ],
                cwd=ROOT,
                capture_output=True,
                check=False,
            )
            if result.returncode != 0:
                sys.stderr.write(result.stderr.decode("utf-8", errors="replace"))
                return result.returncode
            expected = out_path.read_bytes().replace(b"\r\n", b"\n")
            target = FIXTURES / name.replace(".pcap", ".scan.expected.prom")
            target.write_bytes(expected)
            print(f"wrote {target.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
