#!/usr/bin/env python3
"""Build the differential fixtures for the Blood `nat` telemetry exports.

Runs the Python reference CLI (`python -m firebreak nat --nat ...
--prometheus ... --dashboard ... --otlp-file ...`) over the shared NAT
fixtures and records `<rules>.<pcap>.nat.expected.prom`,
`<rules>.<pcap>.nat.expected.html` and `<rules>.<pcap>.nat.expected.otlp.json`,
with the wall-clock timestamps replaced by placeholders:

* `at YYYY-MM-DD HH:MM:SS UTC` -> `at __GENERATED_AT__` in the dashboard
* `"timeUnixNano":"<ns>"` / `"startTimeUnixNano":"<ns>"` -> `"__TIME_UNIX_NANO__"`

Run from the repo root:

    python blood/parity/make_nat_telemetry_fixtures.py
"""

from __future__ import annotations

import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "blood" / "fixtures"
NAT_EXPORT_CASES = [
    ("nat-snat", "nat-sample"),
    ("nat-dnat", "nat-sample"),
    ("nat-snat", "sample-us"),
]

DASHBOARD_STAMP = re.compile(r" at \d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} UTC")
OTLP_STAMP = re.compile(r'"(timeUnixNano|startTimeUnixNano)":"\d+"')


def normalize_dashboard(text: str) -> str:
    """Replace the dashboard wall-clock stamp with a placeholder."""
    return DASHBOARD_STAMP.sub(" at __GENERATED_AT__", text)


def normalize_otlp(text: str) -> str:
    """Replace OTLP nanosecond timestamps with a placeholder."""
    return OTLP_STAMP.sub(r'"\1":"__TIME_UNIX_NANO__"', text)


def main() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        for rules_name, pcap_name in NAT_EXPORT_CASES:
            stem = f"{rules_name}.{pcap_name}"
            prom_path = Path(tmp) / (stem + ".prom")
            dashboard_path = Path(tmp) / (stem + ".html")
            otlp_path = Path(tmp) / (stem + ".otlp.json")
            result = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "firebreak",
                    "nat",
                    "--nat",
                    f"blood/fixtures/{rules_name}.yaml",
                    "--prometheus",
                    str(prom_path),
                    "--dashboard",
                    str(dashboard_path),
                    "--otlp-file",
                    str(otlp_path),
                    f"blood/fixtures/{pcap_name}.pcap",
                ],
                cwd=ROOT,
                capture_output=True,
                check=False,
            )
            if result.returncode != 0:
                sys.stderr.write(result.stderr.decode("utf-8", errors="replace"))
                return result.returncode
            prom = prom_path.read_text(encoding="utf-8").replace("\r\n", "\n")
            dashboard = normalize_dashboard(
                dashboard_path.read_text(encoding="utf-8").replace("\r\n", "\n")
            )
            otlp = normalize_otlp(
                otlp_path.read_text(encoding="utf-8").replace("\r\n", "\n")
            )
            targets = {
                FIXTURES / f"{stem}.nat.expected.prom": prom,
                FIXTURES / f"{stem}.nat.expected.html": dashboard,
                FIXTURES / f"{stem}.nat.expected.otlp.json": otlp,
            }
            for target, content in targets.items():
                target.write_bytes(content.encode("utf-8"))
                print(f"wrote {target.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
