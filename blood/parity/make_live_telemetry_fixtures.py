"""Generate expected telemetry exports for `firebreak live-apply` parity tests.

Run from the repo root:

    python blood/parity/make_live_telemetry_fixtures.py

The Python live path (`firebreak/telemetry.py::live_path_metrics` and
`firebreak.cli::_run_live_apply`) is the reference oracle. This script
captures the Prometheus exposition, static HTML dashboard and OTLP JSON body
for the shared live-apply fixtures. Wall-clock stamps are normalised to
placeholders so the fixtures are deterministic:

* `at YYYY-MM-DD HH:MM:SS UTC` -> `at __GENERATED_AT__` in the dashboard
* `"timeUnixNano":"<ns>"` / `"startTimeUnixNano":"<ns>"` ->
  `"__TIME_UNIX_NANO__"`
"""

from __future__ import annotations

import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "blood" / "fixtures"

DASHBOARD_STAMP = re.compile(r" at \d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} UTC")
OTLP_STAMP = re.compile(r'"(timeUnixNano|startTimeUnixNano)":"\d+"')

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

ENTRIES = (
    ("prom", "--prometheus", ".expected.prom"),
    ("html", "--dashboard", ".expected.html"),
    ("otlp", "--otlp-file", ".expected.otlp.json"),
)


def _normalize(kind: str, text: str) -> str:
    text = text.replace("\r\n", "\n")
    if kind == "html":
        return DASHBOARD_STAMP.sub(" at __GENERATED_AT__", text)
    if kind == "otlp":
        return OTLP_STAMP.sub(r'"\1":"__TIME_UNIX_NANO__"', text)
    return text


def main() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        tmpdir = Path(tmp)
        for name, case_args in CASES:
            pcap = case_args[0]
            rest = case_args[1:]
            paths = {}
            cmd = [
                sys.executable,
                "-m",
                "firebreak",
                "live-apply",
                "--rules",
                "blood/fixtures/rules.yaml",
            ]
            cmd.extend(rest)
            for kind, flag, _suffix in ENTRIES:
                path = tmpdir / f"{name}.{kind}"
                paths[kind] = path
                cmd.extend([flag, str(path)])
            cmd.append("blood/fixtures/" + pcap)
            result = subprocess.run(cmd, cwd=ROOT, capture_output=True, check=False)
            if result.returncode != 0:
                print(
                    result.stderr.decode("utf-8", errors="replace"),
                    file=sys.stderr,
                )
                return result.returncode
            for kind, _flag, suffix in ENTRIES:
                text = paths[kind].read_text(encoding="utf-8")
                data = _normalize(kind, text).encode("utf-8")
                out = FIXTURES / (name + suffix)
                out.write_bytes(data)
                print(f"wrote {out.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
