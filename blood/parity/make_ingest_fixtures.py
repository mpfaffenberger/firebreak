"""Generate expected outputs for the `firebreak ingest` Blood parity tests.

Run from the repo root:

    python blood/parity/make_ingest_fixtures.py

The Python ingest loop (`firebreak/ingest.py`, `firebreak/telemetry.py` and
`firebreak.cli::_run_ingest`) is the reference oracle. This script captures
the exact text, `--json` and Prometheus/dashboard/OTLP telemetry exports for
the ring/batch cases. Wall-clock stamps are normalised to placeholders so the
fixtures are deterministic:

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
        "sample-us.ingest",
        [
            "sample-us.pcap",
            "--batch-size",
            "4",
            "--ring-capacity",
            "8",
        ],
    ),
    (
        "sample-ns-be.ingest-batches",
        [
            "sample-ns-be.pcap",
            "--batch-size",
            "2",
            "--ring-capacity",
            "3",
            "--max-inflight",
            "1",
            "--quarantine-after",
            "3",
        ],
    ),
    (
        "scan-empty.ingest",
        ["scan-empty.pcap"],
    ),
]

TEXT_ENTRIES = (
    (".expected.txt", []),
    (".expected.json", ["--json"]),
)

EXPORT_ENTRIES = (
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


def _base_command(case_args: list[str]) -> list[str]:
    pcap = case_args[0]
    rest = case_args[1:]
    cmd = [
        sys.executable,
        "-m",
        "firebreak",
        "ingest",
        "--rules",
        "blood/fixtures/rules.yaml",
    ]
    cmd.extend(rest)
    return cmd + ["blood/fixtures/" + pcap]


def main() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        tmpdir = Path(tmp)
        for name, case_args in CASES:
            for suffix, flags in TEXT_ENTRIES:
                cmd = _base_command(case_args)
                cmd.extend(flags)
                result = subprocess.run(
                    cmd, cwd=ROOT, capture_output=True, check=False
                )
                if result.returncode != 0:
                    print(
                        result.stderr.decode("utf-8", errors="replace"),
                        file=sys.stderr,
                    )
                    return result.returncode
                data = _normalize("text", result.stdout.decode("utf-8")).encode(
                    "utf-8"
                )
                out = FIXTURES / (name + suffix)
                out.write_bytes(data)
                print(f"wrote {out.relative_to(ROOT)}")
            paths = {}
            cmd = _base_command(case_args)
            for kind, flag, _suffix in EXPORT_ENTRIES:
                path = tmpdir / f"{name}.{kind}"
                paths[kind] = path
                cmd.extend([flag, str(path)])
            result = subprocess.run(cmd, cwd=ROOT, capture_output=True, check=False)
            if result.returncode != 0:
                print(
                    result.stderr.decode("utf-8", errors="replace"),
                    file=sys.stderr,
                )
                return result.returncode
            for kind, _flag, suffix in EXPORT_ENTRIES:
                text = paths[kind].read_text(encoding="utf-8")
                data = _normalize(kind, text).encode("utf-8")
                out = FIXTURES / (name + suffix)
                out.write_bytes(data)
                print(f"wrote {out.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
