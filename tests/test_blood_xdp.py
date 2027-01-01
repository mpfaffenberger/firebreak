import os
import pathlib
import shutil
import subprocess
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
BLOOD_DIR = ROOT / "blood"
FIXTURES = BLOOD_DIR / "fixtures"
BLOOD_ENTRY = "firebreak.main"

RULES = "blood/fixtures/rules.yaml"
SAMPLE = "blood/fixtures/sample-us.pcap"


def _normalize_newlines(text: str) -> str:
    return text.replace("\r\n", "\n")


def _run_xdp_replay(cmd, extra):
    return subprocess.run(
        cmd + ["xdp-replay"] + extra, cwd=ROOT, capture_output=True
    )


def _error_text(stderr: bytes) -> str:
    text = _normalize_newlines(stderr.decode("utf-8", errors="replace"))
    lines = [line for line in text.splitlines() if line.strip()]
    assert lines, stderr
    return lines[-1].split("error: ", 1)[-1]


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
    out = tmp_path_factory.mktemp("blood-xdp-bin") / (
        "firebreak-blood" + suffix
    )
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


XDP_REPLAY_CASES = [
    ["--rules", RULES, SAMPLE],
    [
        "--rules",
        RULES,
        "--batch-size",
        "4",
        "--ring-capacity",
        "8",
        "--chunk-size",
        "256",
        "--chunks",
        "16",
        "--rx-ring-size",
        "8",
        "--tx-ring-size",
        "8",
        SAMPLE,
    ],
    [
        "--rules",
        RULES,
        "--batch-size",
        "2",
        "--ring-capacity",
        "4",
        "--max-inflight",
        "1",
        "--quarantine-after",
        "2",
        "--verdict-map-slots",
        "4",
        SAMPLE,
    ],
    [
        "-r",
        RULES,
        "--batch-size=3",
        "--ring-capacity=6",
        "--chunk-size=128",
        "--chunks=32",
        "--rx-ring-size=4",
        "--tx-ring-size=4",
        "--threads=2",
        SAMPLE,
    ],
]


@pytest.mark.parametrize("extra_args", XDP_REPLAY_CASES)
@pytest.mark.parametrize("json_output", [False, True], ids=["text", "json"])
def test_blood_cli_xdp_replay_matches_python(extra_args, json_output, blood_exe):
    extra = extra_args + (["--json"] if json_output else [])
    outputs = []
    for cmd in ([sys.executable, "-m", "firebreak"], [str(blood_exe)]):
        result = _run_xdp_replay(cmd, extra)
        assert result.returncode == 0, result.stderr.decode(
            "utf-8", errors="replace"
        )
        outputs.append(_normalize_newlines(result.stdout.decode("utf-8")))
    assert outputs[0] == outputs[1]


@pytest.mark.parametrize(
    "extra",
    [
        ["--rules", RULES, "--max-inflight=1", "--json", SAMPLE],
        ["--rules", RULES, "--verdict-map-slots", "3", "--json", SAMPLE],
        ["--rules", RULES, "--quarantine-after", "3", SAMPLE],
    ],
)
def test_blood_cli_xdp_replay_variants_match_python(extra, blood_exe):
    outputs = []
    for cmd in ([sys.executable, "-m", "firebreak"], [str(blood_exe)]):
        result = _run_xdp_replay(cmd, extra)
        assert result.returncode == 0, result.stderr.decode(
            "utf-8", errors="replace"
        )
        outputs.append(_normalize_newlines(result.stdout.decode("utf-8")))
    assert outputs[0] == outputs[1]


@pytest.mark.parametrize(
    "extra",
    [
        ["--rules", RULES, "--rx-ring-size", "3", SAMPLE],
        ["--rules", RULES, "--tx-ring-size", "5", SAMPLE],
        ["--rules", RULES, "--chunk-size", "0", SAMPLE],
        ["--rules", RULES, "--chunks", "0", SAMPLE],
        ["--rules", RULES, "--engine", "bad", SAMPLE],
    ],
)
def test_blood_cli_xdp_replay_errors_match_python(extra, blood_exe):
    python_result = _run_xdp_replay([sys.executable, "-m", "firebreak"], extra)
    blood_result = _run_xdp_replay([str(blood_exe)], extra)
    assert python_result.returncode == blood_result.returncode == 2
    assert _error_text(blood_result.stderr) == _error_text(python_result.stderr)


def test_blood_cli_xdp_replay_rejects_gpu_engine(blood_exe):
    result = _run_xdp_replay(
        [str(blood_exe)], ["--rules", RULES, "--engine", "gpu", SAMPLE]
    )
    assert result.returncode == 2
    assert "Blood port" in _error_text(result.stderr)
