import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

from firebreak import benchsuite
from firebreak.gpu import gpu_available
from firebreak.gpubench import split_batches
from firebreak.pcap import iter_pcap_frames_file

ROOT = Path(__file__).resolve().parents[1]
BLOOD_DIR = ROOT / "blood"
BLOOD_ENTRY = "firebreak.main"

PCAP_FLAVORS = "blood/fixtures/gpu-flavors.pcap"
PCAP_EMPTY = "blood/fixtures/scan-empty.pcap"
RULES_FLAVORS = "blood/fixtures/gpu-rules.yaml"

GPU_AVAILABLE = gpu_available()
requires_gpu = pytest.mark.skipif(
    not GPU_AVAILABLE,
    reason="Python CUDA oracle is not available on this host",
)


@pytest.fixture(scope="module")
def blood_exe():
    blood = os.environ.get("BLOOD_BIN") or shutil.which("blood")
    if not blood:
        pytest.skip("Blood toolchain not installed (set BLOOD_BIN or put blood on PATH)")
    suffix = ".exe" if os.name == "nt" else ""
    out = Path(tempfile.mkdtemp(prefix="blood-gpubench-bin")) / (
        "firebreak-blood" + suffix
    )
    result = subprocess.run(
        [blood, "build", BLOOD_ENTRY, "-o", str(out)],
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


def _run(blood_exe, args, *, python=False):
    cmd = (
        [sys.executable, "-m", "firebreak", *args]
        if python
        else [str(blood_exe), *args]
    )
    return subprocess.run(cmd, cwd=ROOT, capture_output=True, check=False)


def _norm(data: bytes) -> str:
    return data.decode("utf-8", errors="replace").replace("\r\n", "\n")


def _json_run(blood_exe, args):
    py = _run(blood_exe, [*args, "--json"], python=True)
    bl = _run(blood_exe, [*args, "--json"])
    assert py.returncode == 0, _norm(py.stderr)
    assert bl.returncode == 0, _norm(bl.stderr)
    py_text = _norm(py.stdout)
    bl_text = _norm(bl.stdout)
    return py_text, json.loads(py_text), bl_text, json.loads(bl_text)


DETERMINISTIC_KEYS = (
    "engine",
    "pcap",
    "rules",
    "packets",
    "pcap_bytes",
    "rules_count",
    "default_action",
    "gpu",
    "threads_per_block",
    "repeats",
    "warmup",
    "rule_table_upload_bytes",
    "counters",
)

SWEEP_KEYS = (
    "batch_size",
    "batches_per_run",
    "packets",
    "transfer_bytes",
    "counters",
)


def _deterministic(doc):
    out = {key: doc[key] for key in DETERMINISTIC_KEYS}
    out["sweeps"] = [
        {key: sweep[key] for key in SWEEP_KEYS} for sweep in doc["sweeps"]
    ]
    return out


TEXT_MS = r"\d+\.\d{3}"


def _check_text_parity(py_text: str, bl_text: str, batch_sizes, packets: int):
    py_lines = py_text.split("\n")
    bl_lines = bl_text.split("\n")
    assert len(bl_lines) == len(py_lines)
    assert bl_lines[-1] == "" and py_lines[-1] == ""
    sizes = {str(size) for size in batch_sizes}
    for py_line, bl_line in zip(py_lines, bl_lines):
        if py_line.startswith("GPU: "):
            assert bl_line.startswith("GPU: ")
            assert not bl_line.startswith("GPU: unknown")
        elif py_line.startswith("Rule table upload: "):
            m = re.fullmatch(
                rf"Rule table upload: {TEXT_MS} ms \((\d+) bytes\)", bl_line
            )
            assert m, bl_line
            assert py_line.endswith(f"({m.group(1)} bytes)")
        elif py_line.startswith("Batch size "):
            m = re.fullmatch(
                rf"Batch size (\d+): (\d+) batches/run, mean {TEXT_MS} ms, "
                rf"(\d+) packets/s \((\d+) ns/packet\)",
                bl_line,
            )
            assert m, bl_line
            head = py_line.split(" batches/run")[0]
            assert bl_line.startswith(head + " batches/run")
            if packets == 0:
                assert m.group(3) == "0" and m.group(4) == "0"
            else:
                assert int(m.group(3)) > 0
        elif py_line.startswith("  pack "):
            assert re.fullmatch(
                rf"  pack {TEXT_MS} ms, h2d {TEXT_MS} ms, kernel {TEXT_MS} ms, "
                rf"d2h {TEXT_MS} ms, host {TEXT_MS} ms, transfer {TEXT_MS} ms",
                bl_line,
            ), bl_line
        elif py_line.startswith("  transfer "):
            m = re.fullmatch(
                r"  transfer \d+\.\d% of total, kernel \d+\.\d% of total, "
                r"bytes/run upload (\d+), download (\d+)",
                bl_line,
            )
            assert m, bl_line
            assert py_line.endswith(
                f"bytes/run upload {m.group(1)}, download {m.group(2)}"
            )
        elif py_line.startswith("Best batch size by throughput: "):
            m = re.fullmatch(r"Best batch size by throughput: (\d+)", bl_line)
            assert m and m.group(1) in sizes, bl_line
            assert int(m.group(1)) in batch_sizes
        else:
            assert bl_line == py_line, (py_line, bl_line)


@requires_gpu
@pytest.mark.parametrize(
    "extra",
    [
        ["--batch-sizes", "1,4", "--repeat", "2", "--warmup", "1"],
        ["--batch-sizes", "3", "--repeat", "1", "--warmup", "0"],
        ["--batch-sizes", "2,100", "--threads", "512", "--repeat", "1"],
    ],
    ids=["two-sizes", "single-size", "custom-threads"],
)
def test_blood_gpu_bench_text_matches_python_reference(blood_exe, extra):
    args = ["gpu-bench", "--rules", RULES_FLAVORS, *extra, PCAP_FLAVORS]
    py = _run(blood_exe, args, python=True)
    bl = _run(blood_exe, args)
    assert py.returncode == 0, _norm(py.stderr)
    assert bl.returncode == 0, _norm(bl.stderr)
    py_text = _norm(py.stdout)
    bl_text = _norm(bl.stdout)
    packets = json.loads(
        _norm(_run(blood_exe, [*args, "--json"], python=True).stdout)
    )["packets"]
    batch_sizes = [int(x) for x in extra[1].split(",")]
    _check_text_parity(py_text, bl_text, batch_sizes, packets)


@requires_gpu
def test_blood_gpu_bench_alias_matches_python_reference(blood_exe):
    args = ["gpu-bench", "-r", RULES_FLAVORS, "--batch-sizes", "4", PCAP_FLAVORS]
    py = _run(blood_exe, args, python=True)
    bl = _run(blood_exe, args)
    assert py.returncode == 0, _norm(py.stderr)
    assert bl.returncode == 0, _norm(bl.stderr)
    packets = len(list(iter_pcap_frames_file(ROOT / PCAP_FLAVORS)))
    _check_text_parity(_norm(py.stdout), _norm(bl.stdout), [4], packets)


def _assert_timing_invariants(doc, repeats):
    packets = doc["packets"]
    for sweep in doc["sweeps"]:
        assert sweep["packets"] == packets
        timings = sweep["timings_seconds"]
        assert list(timings) == ["pack", "h2d", "kernel", "d2h", "host", "transfer", "total"]
        for stage in timings.values():
            assert set(stage) == {"mean", "min", "max"}
            assert 0.0 <= stage["min"] <= stage["mean"] <= stage["max"]
        assert timings["total"]["mean"] >= 0.0
        stage_sum = sum(
            timings[name]["mean"]
            for name in ("pack", "h2d", "kernel", "d2h", "host")
        )
        assert timings["total"]["mean"] == pytest.approx(stage_sum, rel=1e-9, abs=1e-12)
        transfer_mean = timings["h2d"]["mean"] + timings["d2h"]["mean"]
        assert timings["transfer"]["mean"] == pytest.approx(
            transfer_mean, rel=1e-9, abs=1e-12
        )
        throughput = sweep["throughput"]
        assert list(throughput) == ["packets_per_second", "nanoseconds_per_packet"]
        total_mean = timings["total"]["mean"]
        if packets > 0 and total_mean > 0.0:
            assert throughput["packets_per_second"] == pytest.approx(
                packets / total_mean, rel=1e-9
            )
            assert throughput["nanoseconds_per_packet"] == pytest.approx(
                total_mean / packets * 1e9, rel=1e-9
            )
            assert 0.0 <= sweep["transfer_overhead_fraction"] <= 1.0
            assert 0.0 <= sweep["kernel_fraction"] <= 1.0
            assert sweep["transfer_overhead_fraction"] == pytest.approx(
                transfer_mean / total_mean, rel=1e-9
            )
            assert sweep["kernel_fraction"] == pytest.approx(
                timings["kernel"]["mean"] / total_mean, rel=1e-9
            )
        transfer_bytes = sweep["transfer_bytes"]
        assert list(transfer_bytes) == ["upload", "download", "total"]
        assert transfer_bytes["total"] == (
            transfer_bytes["upload"] + transfer_bytes["download"]
        )
        assert transfer_bytes["download"] == packets * 35
        frames = [frame.data for frame in iter_pcap_frames_file(ROOT / doc["pcap"])]
        expected_upload = 0
        for chunk in split_batches(frames, sweep["batch_size"]):
            width = max((len(frame) for frame in chunk), default=0) or 1
            expected_upload += len(chunk) * width + len(chunk) * 4
        assert transfer_bytes["upload"] == expected_upload


def _assert_environment(doc, gpu_name):
    env = doc["environment"]
    assert list(env) == ["firebreak_version", "runtime", "os", "gpu"]
    assert env["runtime"] == "blood"
    assert isinstance(env["os"], str) and env["os"]
    assert isinstance(env["firebreak_version"], str) and env["firebreak_version"]
    gpu = env["gpu"]
    assert isinstance(gpu, dict)
    assert list(gpu) == ["name", "driver_version", "compute_capability"]
    assert gpu["name"] == gpu_name
    assert isinstance(gpu["driver_version"], str)
    assert isinstance(gpu["compute_capability"], str)


@requires_gpu
def test_blood_gpu_bench_json_matches_python_reference(blood_exe):
    args = [
        "gpu-bench",
        "--rules",
        RULES_FLAVORS,
        "--batch-sizes",
        "1,4",
        "--threads",
        "128",
        "--repeat",
        "2",
        "--warmup",
        "1",
        PCAP_FLAVORS,
    ]
    py_text, py_doc, bl_text, bl_doc = _json_run(blood_exe, args)
    assert _deterministic(bl_doc) == _deterministic(py_doc)
    assert list(bl_doc) == list(py_doc)
    assert list(bl_doc["sweeps"][0]) == list(py_doc["sweeps"][0])
    assert list(bl_doc["sweeps"][0]["timings_seconds"]) == list(
        py_doc["sweeps"][0]["timings_seconds"]
    )
    assert bl_doc["engine"] == "gpu-classifier"
    assert bl_doc["repeats"] == 2 and bl_doc["warmup"] == 1
    assert bl_doc["threads_per_block"] == 128
    assert bl_doc["rules_count"] == py_doc["rules_count"]
    assert bl_doc["rule_table_upload_bytes"] == bl_doc["rules_count"] * 96
    assert bl_doc["best_batch_size"] in (1, 4)
    best = max(
        bl_doc["sweeps"],
        key=lambda s: s["throughput"]["packets_per_second"],
    )
    assert bl_doc["best_batch_size"] == best["batch_size"]
    assert bl_doc["counters"] == bl_doc["sweeps"][0]["counters"]
    _assert_timing_invariants(bl_doc, 2)
    _assert_environment(bl_doc, bl_doc["gpu"])
    assert bl_text == json.dumps(bl_doc, indent=2) + "\n"
    assert "\r\n" not in bl_text


@requires_gpu
def test_blood_gpu_bench_json_loads_in_benchsuite(blood_exe, tmp_path):
    args = [
        "gpu-bench",
        "--rules",
        RULES_FLAVORS,
        "--batch-sizes",
        "1,4",
        "--repeat",
        "1",
        PCAP_FLAVORS,
    ]
    _, _, bl_text, bl_doc = _json_run(blood_exe, args)
    path = tmp_path / "gpu-bench.json"
    path.write_text(bl_text, encoding="utf-8")
    report = benchsuite.load_report_file(path)
    assert report.engine == "gpu-classifier"
    assert report.pcap == PCAP_FLAVORS
    assert report.rules == RULES_FLAVORS
    assert report.packets == bl_doc["packets"] > 0
    assert report.rules_count == bl_doc["rules_count"]
    sweep = next(
        s for s in bl_doc["sweeps"] if s["batch_size"] == report.batch_size
    )
    assert report.packets_per_second == pytest.approx(
        sweep["throughput"]["packets_per_second"]
    )
    assert report.mean_total_seconds == pytest.approx(
        sweep["timings_seconds"]["total"]["mean"]
    )
    assert report.mean_total_seconds > 0.0
    assert report.counters == bl_doc["counters"]
    assert report.batch_size in (1, 4)
    assert report.gpu == bl_doc["gpu"]
    chosen = benchsuite.load_report_file(path, batch_size=4)
    assert chosen.batch_size == 4


@requires_gpu
def test_blood_gpu_bench_empty_pcap_matches_python_reference(blood_exe):
    args = [
        "gpu-bench",
        "--rules",
        RULES_FLAVORS,
        "--batch-sizes",
        "4,8",
        "--repeat",
        "1",
        "--warmup",
        "0",
        PCAP_EMPTY,
    ]
    py_text, py_doc, bl_text, bl_doc = _json_run(blood_exe, args)
    assert _deterministic(bl_doc) == _deterministic(py_doc)
    assert bl_doc["packets"] == 0
    assert bl_doc["best_batch_size"] == py_doc["best_batch_size"] == 4
    for sweep in bl_doc["sweeps"]:
        assert sweep["batches_per_run"] == 0
        assert sweep["packets"] == 0
        assert sweep["transfer_bytes"] == {"upload": 0, "download": 0, "total": 0}
        assert sweep["throughput"] == {
            "packets_per_second": 0.0,
            "nanoseconds_per_packet": 0.0,
        }
        assert sweep["transfer_overhead_fraction"] == 0.0
        assert sweep["kernel_fraction"] == 0.0
        for stage in sweep["timings_seconds"].values():
            assert stage == {"mean": 0.0, "min": 0.0, "max": 0.0}
        assert sweep["counters"]["packets"] == 0
        assert all(rule["hits"] == 0 for rule in sweep["counters"]["rules"])
    assert bl_text == json.dumps(bl_doc, indent=2) + "\n"
    py = _run(blood_exe, args, python=True)
    bl = _run(blood_exe, args)
    assert py.returncode == 0, _norm(py.stderr)
    assert bl.returncode == 0, _norm(bl.stderr)
    _check_text_parity(_norm(py.stdout), _norm(bl.stdout), [4, 8], 0)
    assert "0 batches/run" in _norm(bl.stdout)
    assert "0 packets/s (0 ns/packet)" in _norm(bl.stdout)


ARG_ERROR_CASES = [
    (
        "batch-sizes-text",
        ["--batch-sizes", "abc"],
        "argument --batch-sizes: batch size must be a positive integer, got 'abc'",
    ),
    (
        "batch-sizes-zero",
        ["--batch-sizes", "0"],
        "argument --batch-sizes: batch size must be a positive integer, got '0'",
    ),
    (
        "batch-sizes-empty",
        ["--batch-sizes", ""],
        "argument --batch-sizes: expected comma-separated batch sizes, got ''",
    ),
    (
        "batch-sizes-gap",
        ["--batch-sizes", "4,,8"],
        "argument --batch-sizes: expected comma-separated batch sizes, got '4,,8'",
    ),
    (
        "batch-sizes-negative",
        ["--batch-sizes", "-1"],
        "argument --batch-sizes: batch size must be a positive integer, got '-1'",
    ),
    (
        "threads-zero",
        ["--threads", "0"],
        "argument --threads: expected a positive integer, got '0'",
    ),
    (
        "threads-text",
        ["--threads", "abc"],
        "argument --threads: expected a positive integer, got 'abc'",
    ),
    (
        "repeat-zero",
        ["--repeat", "0"],
        "argument --repeat: expected a positive integer, got '0'",
    ),
    (
        "repeat-negative",
        ["--repeat", "-1"],
        "argument --repeat: expected a positive integer, got '-1'",
    ),
    (
        "repeat-text",
        ["--repeat", "abc"],
        "argument --repeat: expected a positive integer, got 'abc'",
    ),
    (
        "warmup-negative",
        ["--warmup", "-1"],
        "argument --warmup: expected a non-negative integer, got '-1'",
    ),
    (
        "warmup-text",
        ["--warmup", "abc"],
        "argument --warmup: expected a non-negative integer, got 'abc'",
    ),
]


@pytest.mark.parametrize(
    "extra, message",
    [(extra, message) for _, extra, message in ARG_ERROR_CASES],
    ids=[name for name, _, _ in ARG_ERROR_CASES],
)
def test_blood_gpu_bench_rejects_bad_argument_values(blood_exe, extra, message):
    args = ["gpu-bench", "--rules", RULES_FLAVORS, *extra, PCAP_FLAVORS]
    py = _run(blood_exe, args, python=True)
    bl = _run(blood_exe, args)
    assert py.returncode == 2
    assert bl.returncode == py.returncode
    assert _norm(bl.stdout) == ""
    assert _norm(bl.stderr).strip().endswith(message)
    assert message in _norm(py.stderr)


USAGE_CASES = [
    ("missing-rules-option", ["gpu-bench", PCAP_FLAVORS]),
    ("missing-pcap", ["gpu-bench", "--rules", RULES_FLAVORS]),
    ("unknown-flag", ["gpu-bench", "--bogus", "--rules", RULES_FLAVORS, PCAP_FLAVORS]),
    ("extra-positional", ["gpu-bench", "--rules", RULES_FLAVORS, PCAP_FLAVORS, PCAP_FLAVORS]),
    ("dangling-rules", ["gpu-bench", "--rules"]),
    ("dangling-batch-sizes", ["gpu-bench", "--rules", RULES_FLAVORS, "--batch-sizes"]),
    ("rule-option-as-value", ["gpu-bench", "--rules", "--json", PCAP_FLAVORS]),
]


@pytest.mark.parametrize(
    "args",
    [args for _, args in USAGE_CASES],
    ids=[name for name, _ in USAGE_CASES],
)
def test_blood_gpu_bench_rejects_usage_errors(blood_exe, args):
    py = _run(blood_exe, args, python=True)
    bl = _run(blood_exe, args)
    assert bl.returncode == 2
    assert py.returncode == 2
    assert _norm(bl.stdout) == ""
    assert _norm(bl.stderr).strip() != ""


FILE_ERROR_CASES = [
    (
        "missing-rules-file",
        ["gpu-bench", "--rules", "blood/fixtures/nope.yaml", PCAP_FLAVORS],
        "error: cannot read rules file",
    ),
    (
        "missing-pcap-file",
        ["gpu-bench", "--rules", RULES_FLAVORS, "blood/fixtures/nope.pcap"],
        "error: cannot read pcap file",
    ),
]


@pytest.mark.parametrize(
    "args, fragment",
    [(args, fragment) for _, args, fragment in FILE_ERROR_CASES],
    ids=[name for name, _, _ in FILE_ERROR_CASES],
)
def test_blood_gpu_bench_reports_unreadable_files(blood_exe, args, fragment):
    py = _run(blood_exe, args, python=True)
    bl = _run(blood_exe, args)
    assert py.returncode == 1
    assert bl.returncode == py.returncode
    assert _norm(bl.stdout) == ""
    assert _norm(bl.stderr).startswith(fragment)
    assert fragment in _norm(py.stderr)


def test_blood_gpu_bench_rejects_bad_rules_and_pcap(blood_exe, tmp_path):
    bad_rules = tmp_path / "bad-rules.yaml"
    bad_rules.write_text("rules:\n  - name: broken\n    match: [\n", encoding="utf-8")
    bad_pcap = tmp_path / "bad.pcap"
    bad_pcap.write_bytes(b"not a pcap")
    # PyYAML and the Blood YAML parser word the syntax error differently.
    rules_args = ["gpu-bench", "--rules", str(bad_rules), PCAP_FLAVORS]
    py = _run(blood_exe, rules_args, python=True)
    bl = _run(blood_exe, rules_args)
    assert py.returncode == 2, _norm(py.stderr)
    assert bl.returncode == py.returncode
    assert _norm(bl.stdout) == ""
    assert _norm(bl.stderr).startswith("error: ")
    assert "invalid YAML" in _norm(bl.stderr)
    assert "invalid YAML" in _norm(py.stderr)
    pcap_args = ["gpu-bench", "--rules", RULES_FLAVORS, str(bad_pcap)]
    py = _run(blood_exe, pcap_args, python=True)
    bl = _run(blood_exe, pcap_args)
    assert py.returncode == 2, _norm(py.stderr)
    assert bl.returncode == py.returncode
    assert _norm(bl.stdout) == ""
    assert _norm(bl.stderr) == _norm(py.stderr)
