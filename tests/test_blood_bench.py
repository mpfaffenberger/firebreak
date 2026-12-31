import json
import os
import re
import shutil
import struct
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
BLOOD_DIR = ROOT / "blood"
FIXTURES = BLOOD_DIR / "fixtures"
BLOOD_ENTRY = "firebreak.main"
RULES = "blood/fixtures/rules.yaml"
PCAP = "blood/fixtures/sample-us.pcap"

DETERMINISTIC_KEYS = [
    "engine",
    "pcap",
    "rules",
    "packets",
    "pcap_bytes",
    "rules_count",
    "default_action",
    "repeats",
    "warmup",
    "counters",
]


def _normalize_newlines(text: str) -> str:
    return text.replace("\r\n", "\n")


def _run_python_bench(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "firebreak", "bench", *args],
        cwd=ROOT,
        capture_output=True,
        check=False,
    )


@pytest.fixture(scope="module")
def blood_bin():
    blood = os.environ.get("BLOOD_BIN") or shutil.which("blood")
    if not blood:
        pytest.skip("Blood toolchain not installed (set BLOOD_BIN or put blood on PATH)")
    return blood


@pytest.fixture(scope="module")
def blood_exe(blood_bin, tmp_path_factory):
    suffix = ".exe" if os.name == "nt" else ""
    out = tmp_path_factory.mktemp("blood-bench-bin") / ("firebreak-blood" + suffix)
    result = subprocess.run(
        [blood_bin, "build", BLOOD_ENTRY, "-o", str(out)],
        cwd=BLOOD_DIR,
        capture_output=True,
    )
    if result.returncode != 0:
        pytest.fail(
            "blood build failed:\n"
            + result.stdout.decode("utf-8", errors="replace")
            + result.stderr.decode("utf-8", errors="replace")
        )
    return out


def _run_blood_bench(blood_exe, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [str(blood_exe), "bench", *args],
        cwd=ROOT,
        capture_output=True,
        check=False,
    )


def test_blood_bench_json_matches_python_reference(blood_exe):
    args = ["--rules", RULES, "--repeat", "2", "--warmup", "0", "--json", PCAP]
    py = _run_python_bench(*args)
    bl = _run_blood_bench(blood_exe, *args)
    assert py.returncode == 0, py.stderr.decode("utf-8", errors="replace")
    assert bl.returncode == 0, bl.stderr.decode("utf-8", errors="replace")
    py_text = _normalize_newlines(py.stdout.decode("utf-8"))
    bl_text = _normalize_newlines(bl.stdout.decode("utf-8"))
    assert bl_text.endswith("\n")
    py_doc = json.loads(py_text)
    bl_doc = json.loads(bl_text)

    assert list(bl_doc) == list(py_doc)
    assert list(bl_doc["timings_seconds"]) == list(py_doc["timings_seconds"])
    assert list(bl_doc["throughput"]) == list(py_doc["throughput"])
    assert list(bl_doc["runs"][0]) == list(py_doc["runs"][0])
    assert list(bl_doc["environment"]) == [
        "firebreak_version",
        "runtime",
        "os",
        "gpu",
    ]
    for key in DETERMINISTIC_KEYS:
        assert bl_doc[key] == py_doc[key], key
    for stage in ("parse", "classify", "total"):
        assert list(bl_doc["timings_seconds"][stage]) == ["mean", "min", "max"]

    # Blood records its own runtime instead of Python's interpreter fingerprint.
    env = bl_doc["environment"]
    assert env["firebreak_version"] == py_doc["environment"]["firebreak_version"]
    assert env["runtime"] == "blood"
    assert env["os"] in {"linux", "macos", "windows", "wasm"}
    if env["gpu"] is not None:
        assert list(env["gpu"]) == ["name", "driver_version", "compute_capability"]
        assert all(env["gpu"].values())

    # Timing invariants on the live Blood measurements.
    runs = bl_doc["runs"]
    assert len(runs) == 2
    for run in runs:
        assert run["total_seconds"] == run["parse_seconds"] + run["classify_seconds"]
        assert run["parse_seconds"] >= 0.0
        assert run["classify_seconds"] >= 0.0
    for stage in ("parse", "classify", "total"):
        stats = bl_doc["timings_seconds"][stage]
        values = [run[f"{stage}_seconds"] for run in runs]
        assert stats["min"] == min(values)
        assert stats["max"] == max(values)
        assert stats["min"] <= stats["mean"] <= stats["max"]
        assert stats["mean"] == sum(values) / len(values)

    total_mean = bl_doc["timings_seconds"]["total"]["mean"]
    packets = bl_doc["packets"]
    pcap_bytes = bl_doc["pcap_bytes"]
    throughput = bl_doc["throughput"]
    assert throughput["packets_per_second"] == packets / total_mean
    assert throughput["nanoseconds_per_packet"] == (total_mean / packets) * 1e9
    assert throughput["pcap_bytes_per_second"] == pcap_bytes / total_mean


def test_blood_bench_text_matches_python_structure(blood_exe):
    args = ["--rules", RULES, "--repeat", "2", "--warmup", "0", PCAP]
    py = _run_python_bench(*args)
    bl = _run_blood_bench(blood_exe, *args)
    assert py.returncode == 0, py.stderr.decode("utf-8", errors="replace")
    assert bl.returncode == 0, bl.stderr.decode("utf-8", errors="replace")
    py_lines = _normalize_newlines(py.stdout.decode("utf-8")).splitlines()
    bl_lines = _normalize_newlines(bl.stdout.decode("utf-8")).splitlines()
    assert len(bl_lines) == len(py_lines)

    fixed_prefixes = ("Engine:", "Pcap:", "Rules:", "Repeats:", "Counters:", "Rule ")
    for py_line, bl_line in zip(py_lines, bl_lines):
        if py_line.startswith(fixed_prefixes):
            assert bl_line == py_line
        elif py_line.startswith("Run "):
            pattern = re.escape(py_line[: py_line.index(":") + 1])
            assert re.fullmatch(
                pattern + r" \d+\.\d{3} ms \(parse \d+\.\d{3} ms, "
                r"classify \d+\.\d{3} ms\) \d+ packets/s",
                bl_line,
            ), bl_line
        elif py_line.startswith("Mean:"):
            assert re.fullmatch(
                r"Mean: total \d+\.\d{3} ms \(parse \d+\.\d{3} ms, "
                r"classify \d+\.\d{3} ms\)",
                bl_line,
            ), bl_line
        elif py_line.startswith("Throughput:"):
            assert re.fullmatch(
                r"Throughput: \d+ packets/s, \d+ ns/packet, \d+\.\d{3} MiB/s",
                bl_line,
            ), bl_line
        else:
            assert bl_line == py_line
    assert bl_lines[-1] == py_lines[-1]


def test_blood_bench_report_is_accepted_by_benchsuite(blood_exe, tmp_path):
    from firebreak import benchsuite

    args = ["--rules", RULES, "--repeat", "1", "--warmup", "0", "--json", PCAP]
    py = _run_python_bench(*args)
    assert py.returncode == 0, py.stderr.decode("utf-8", errors="replace")
    py_doc = json.loads(_normalize_newlines(py.stdout.decode("utf-8")))
    bl = _run_blood_bench(blood_exe, *args)
    assert bl.returncode == 0, bl.stderr.decode("utf-8", errors="replace")
    report_path = tmp_path / "blood-bench.json"
    report_path.write_bytes(bl.stdout)
    report = benchsuite.load_report_file(report_path)
    assert report.engine == "cpu-reference"
    assert report.pcap == PCAP
    assert report.rules == RULES
    assert report.packets == py_doc["packets"] > 0
    assert report.rules_count == py_doc["rules_count"] > 0
    assert report.packets_per_second > 0.0
    assert report.mean_total_seconds > 0.0
    assert report.counters == py_doc["counters"]


def test_blood_bench_empty_pcap_zero_throughput(blood_exe, tmp_path):
    empty = tmp_path / "empty.pcap"
    header = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    empty.write_bytes(header)
    args = ["--rules", RULES, "--repeat", "2", "--warmup", "0", "--json", str(empty)]
    py = _run_python_bench(*args)
    bl = _run_blood_bench(blood_exe, *args)
    assert py.returncode == 0, py.stderr.decode("utf-8", errors="replace")
    assert bl.returncode == 0, bl.stderr.decode("utf-8", errors="replace")
    py_doc = json.loads(_normalize_newlines(py.stdout.decode("utf-8")))
    bl_doc = json.loads(_normalize_newlines(bl.stdout.decode("utf-8")))
    assert bl_doc["packets"] == py_doc["packets"] == 0
    assert bl_doc["pcap_bytes"] == len(header)
    assert bl_doc["counters"] == py_doc["counters"]
    assert bl_doc["throughput"]["packets_per_second"] == 0.0
    assert bl_doc["throughput"]["nanoseconds_per_packet"] == 0.0
    assert bl_doc["throughput"]["pcap_bytes_per_second"] > 0.0

    text_run = _run_blood_bench(
        blood_exe, "--rules", RULES, "--repeat", "1", "--warmup", "0", str(empty)
    )
    assert text_run.returncode == 0
    text = _normalize_newlines(text_run.stdout.decode("utf-8"))
    assert "0 packets/s" in text
    assert "Counters: 0 packets, default (drop) 0" in text


@pytest.mark.parametrize(
    "case",
    [
        "missing-rules",
        "missing-pcap",
        "bad-rules",
        "bad-pcap",
        "repeat-zero",
        "repeat-negative",
        "repeat-text",
        "warmup-negative",
        "missing-pcap-arg",
        "unknown-flag",
    ],
)
def test_blood_bench_error_exit_codes_match_python(blood_exe, tmp_path, case):
    bad_rules = tmp_path / "bad.yaml"
    bad_rules.write_text("rules: [\n", encoding="utf-8")
    bad_pcap = tmp_path / "bad.pcap"
    bad_pcap.write_bytes(b"not a pcap")
    args = {
        "missing-rules": ["--rules", "blood/fixtures/nope.yaml", PCAP],
        "missing-pcap": ["--rules", RULES, "blood/fixtures/nope.pcap"],
        "bad-rules": ["--rules", str(bad_rules), PCAP],
        "bad-pcap": ["--rules", RULES, str(bad_pcap)],
        "repeat-zero": ["--rules", RULES, "--repeat", "0", PCAP],
        "repeat-negative": ["--rules", RULES, "--repeat", "-1", PCAP],
        "repeat-text": ["--rules", RULES, "--repeat", "abc", PCAP],
        "warmup-negative": ["--rules", RULES, "--warmup", "-1", PCAP],
        "missing-pcap-arg": ["--rules", RULES],
        "unknown-flag": ["--rules", RULES, "--bogus", PCAP],
    }[case]
    py = _run_python_bench(*args)
    bl = _run_blood_bench(blood_exe, *args)
    assert py.returncode != 0
    assert bl.returncode == py.returncode, bl.stderr.decode("utf-8", errors="replace")
    assert bl.stdout == b""
    stderr = _normalize_newlines(bl.stderr.decode("utf-8", errors="replace"))
    if case in ("missing-rules", "missing-pcap"):
        assert stderr.startswith("error: cannot read ")
        assert stderr.strip().endswith(".yaml") or stderr.strip().endswith(".pcap")
    elif case == "repeat-zero":
        assert "argument --repeat: expected a positive integer, got '0'" in stderr
    elif case == "repeat-negative":
        assert "argument --repeat: expected a positive integer, got '-1'" in stderr
    elif case == "repeat-text":
        assert "argument --repeat: expected a positive integer, got 'abc'" in stderr
    elif case == "warmup-negative":
        assert "argument --warmup: expected a non-negative integer, got '-1'" in stderr
