#!/usr/bin/env python3
"""Build the differential fixtures for the Blood `stream-scan --dashboard` and
`stream-scan --otlp-file` exports.

Runs the Python reference CLI (`python -m firebreak stream-scan --dashboard ...
--otlp-file ...`) over the stream fixture pcaps and records
`<pcap>.stream.expected.html` and `<pcap>.stream.expected.otlp.json`, with the
wall-clock timestamps replaced by placeholders:

* `at YYYY-MM-DD HH:MM:SS UTC` -> `at __GENERATED_AT__` in the dashboard
* `"timeUnixNano":"<ns>"` / `"startTimeUnixNano":"<ns>"` -> `"__TIME_UNIX_NANO__"`

Run from the repo root:

    python blood/parity/make_stream_dashboard_fixtures.py
"""

from __future__ import annotations

import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "blood" / "fixtures"
SIGNATURES = FIXTURES / "signatures.yaml"
EXPORT_PCAPS = [
    "stream-sample.pcap",
    "scan-sample.pcap",
    "sample-us.pcap",
    "sample-ns-be.pcap",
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
            dashboard_path = Path(tmp) / (name + ".html")
            otlp_path = Path(tmp) / (name + ".otlp.json")
            result = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "firebreak",
                    "stream-scan",
                    "--signatures",
                    str(SIGNATURES.relative_to(ROOT)),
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
            dashboard = normalize_dashboard(
                dashboard_path.read_text(encoding="utf-8").replace("\r\n", "\n")
            )
            otlp = normalize_otlp(
                otlp_path.read_text(encoding="utf-8").replace("\r\n", "\n")
            )
            html_target = FIXTURES / name.replace(".pcap", ".stream.expected.html")
            json_target = FIXTURES / name.replace(".pcap", ".stream.expected.otlp.json")
            html_target.write_bytes(dashboard.encode("utf-8"))
            json_target.write_bytes(otlp.encode("utf-8"))
            print(f"wrote {html_target.relative_to(ROOT)}")
            print(f"wrote {json_target.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
