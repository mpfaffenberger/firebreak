import os
import pathlib
import shutil
import subprocess
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
BLOOD_DIR = ROOT / "blood"
SAMPLE = "blood/fixtures/scan-sample.pcap"
SIGNATURES = "blood/fixtures/signatures.yaml"


def _normalize_newlines(text: str) -> str:
    return text.replace("\r\n", "\n")


def _run_scan(cmd, extra):
    return subprocess.run(
        cmd + ["scan"] + extra, cwd=ROOT, capture_output=True
    )


@pytest.fixture(scope="module")
def blood_bin():
    blood = os.environ.get("BLOOD_BIN") or shutil.which("blood")
    if not blood:
        pytest.skip(
            "Blood toolchain not installed (set BLOOD_BIN or put blood on PATH)"
        )
    return blood


@pytest.fixture(scope="module")
def blood_exe(blood_bin, tmp_path_factory):
    suffix = ".exe" if os.name == "nt" else ""
    out = tmp_path_factory.mktemp("blood-scan-options-bin") / (
        "firebreak-blood" + suffix
    )
    result = subprocess.run(
        [blood_bin, "build", "firebreak.main", "-o", str(out)],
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


@pytest.fixture(scope="module")
def signatures_file(tmp_path_factory):
    if (ROOT / SIGNATURES).exists():
        return SIGNATURES
    pytest.skip("signature fixture missing")


@pytest.mark.parametrize(
    "extra",
    [
        [
            "--signatures",
            SIGNATURES,
            "--engine",
            "cpu",
            "--batch-size",
            "128",
            "--threads",
            "64",
            SAMPLE,
        ],
        [
            "--signatures",
            SIGNATURES,
            "--engine",
            "cpu",
            "--json",
            SAMPLE,
        ],
        [
            "--signatures",
            SIGNATURES,
            "--batch-size",
            "1",
            "--threads",
            "1",
            "--json",
            SAMPLE,
        ],
    ],
)
def test_blood_cli_scan_engine_options_match_python(
    extra, signatures_file, blood_exe
):
    outputs = []
    for cmd in ([sys.executable, "-m", "firebreak"], [str(blood_exe)]):
        result = _run_scan(cmd, extra)
        assert result.returncode == 0, result.stderr.decode(
            "utf-8", errors="replace"
        )
        outputs.append(_normalize_newlines(result.stdout.decode("utf-8")))
    assert outputs[0] == outputs[1]


@pytest.mark.parametrize(
    "flag,value,expected",
    [
        ("--batch-size", "0", "argument --batch-size: expected a positive integer"),
        ("--threads", "abc", "argument --threads: expected a positive integer"),
        (
            "--engine",
            "gpu2",
            "argument --engine: invalid choice: 'gpu2'",
        ),
    ],
)
def test_blood_cli_scan_engine_option_errors_match_python(
    flag, value, expected, blood_exe
):
    extra = ["--signatures", SIGNATURES, flag, value, SAMPLE]
    for cmd in ([sys.executable, "-m", "firebreak"], [str(blood_exe)]):
        result = _run_scan(cmd, extra)
        assert result.returncode == 2, result.stderr.decode(
            "utf-8", errors="replace"
        )
        assert result.stdout == b""
        stderr = _normalize_newlines(result.stderr.decode("utf-8"))
        assert expected in stderr


def test_blood_cli_scan_gpu_engine_matches_python(blood_exe):
    extra = [
        "--signatures",
        "blood/fixtures/gpu-scan-signatures.yaml",
        "--engine",
        "gpu",
        "--batch-size",
        "2",
        "--threads",
        "64",
        "--json",
        "blood/fixtures/gpu-scan-sample.pcap",
    ]
    results = []
    for cmd in ([sys.executable, "-m", "firebreak"], [str(blood_exe)]):
        result = _run_scan(cmd, extra)
        results.append(
            (
                result.returncode,
                result.stdout,
                _normalize_newlines(result.stderr.decode("utf-8")),
            )
        )
    assert results[0][0] == results[1][0]
    if results[0][0] == 0:
        py_out = _normalize_newlines(results[0][1].decode("utf-8"))
        blood_out = _normalize_newlines(results[1][1].decode("utf-8"))
        assert py_out == blood_out
        assert '"engine": "gpu-signatures"' in py_out
    else:
        assert results[0][0] == 2
        assert results[0][1] == b"" and results[1][1] == b""
        assert results[0][2] == results[1][2]
        assert "no CUDA device or Numba CUDA toolchain available" in results[0][2]


def test_blood_cli_scan_engine_option_missing_value_fails(blood_exe):
    for flag in ("--engine", "--batch-size", "--threads"):
        result = _run_scan(
            [str(blood_exe)], ["--signatures", SIGNATURES, SAMPLE, flag]
        )
        assert result.returncode == 2
        assert result.stdout == b""
        assert b"usage: firebreak" in result.stderr
