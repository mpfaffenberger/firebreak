#!/usr/bin/env python3
"""Build the differential fixtures for the Blood `flows` telemetry exports.

Runs the Python reference CLI (`python -m firebreak flows --prometheus
--dashboard --otlp-file`) over the shared flow-table fixtures and records
`<pcap>.flows.expected.prom`, `<pcap>.flows.expected.html` and
`<pcap>.flows.expected.otlp.json`, with the wall-clock timestamps replaced by
placeholders:

* `at YYYY-MM-DD HH:MM:SS UTC` -> `at __GENERATED_AT__` in the dashboard
* `"timeUnixNano":"<ns>"` / `"startTimeUnixNano":"<ns>"` -> `"__TIME_UNIX_NANO__"`

Run from the repo root:

    python blood/parity/make_flows_telemetry_fixtures.py
"""

from __future__ import annotations

import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "blood" / "fixtures"
EXPORT_PCAPS = [
    "sample-us.pcap",
    "sample-ns-be.pcap",
    "nat-sample.pcap",
    "scan-empty.pcap",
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
        for name in EXPORT_PCAPS:
            prom_path = Path(tmp) / (name + ".prom")
            dashboard_path = Path(tmp) / (name + ".html")
            otlp_path = Path(tmp) / (name + ".otlp.json")
            result = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "firebreak",
                    "flows",
                    "--prometheus",
                    str(prom_path),
                    "--dashboard",
                    str(dashboard_path),
                    "--otlp-file",
                    str(otlp_path),
                    str((FIXTURES / name).relative_to(ROOT)),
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
            stem = name.replace(".pcap", "")
            targets = [
                (stem + ".flows.expected.prom", prom),
                (stem + ".flows.expected.html", dashboard),
                (stem + ".flows.expected.otlp.json", otlp),
            ]
            for suffix, content in targets:
                target = FIXTURES / suffix
                target.write_bytes(content.encode("utf-8"))
                print(f"wrote {target.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
