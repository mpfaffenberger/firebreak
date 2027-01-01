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


def _normalize_newlines(text: str) -> str:
    return text.replace("\r\n", "\n")


def _run_reta(cmd, extra):
    return subprocess.run(
        cmd + ["dpdk-reta"] + extra, cwd=ROOT, capture_output=True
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
    out = tmp_path_factory.mktemp("blood-reta-bin") / ("firebreak-blood" + suffix)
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


DPDK_RETA_CASES = [
    ([], "dpdk-reta.default"),
    (
        [
            "--port",
            "1",
            "--rx-queues",
            "2",
            "--reta-size",
            "4",
            "--entries",
            "0,1,1,0",
        ],
        "dpdk-reta.entries",
    ),
    (
        [
            "--port",
            "2",
            "--rx-queues",
            "3",
            "--reta-size",
            "16",
            "--weights",
            "2,1,1",
        ],
        "dpdk-reta.weights",
    ),
]


@pytest.mark.parametrize("extra_args,slug", DPDK_RETA_CASES)
@pytest.mark.parametrize("json_output", [False, True], ids=["text", "json"])
def test_blood_cli_dpdk_reta_matches_python_reference_and_golden(
    extra_args, slug, json_output, blood_exe
):
    suffix = ".json.expected.json" if json_output else ".text.expected.txt"
    extra = extra_args + (["--json"] if json_output else [])
    expected = _normalize_newlines(
        (FIXTURES / (slug + suffix)).read_text(encoding="utf-8")
    )
    outputs = []
    for cmd in ([sys.executable, "-m", "firebreak"], [str(blood_exe)]):
        result = _run_reta(cmd, extra)
        assert result.returncode == 0, result.stderr.decode(
            "utf-8", errors="replace"
        )
        outputs.append(_normalize_newlines(result.stdout.decode("utf-8")))
    assert outputs[0] == outputs[1] == expected


@pytest.mark.parametrize(
    "extra",
    [
        ["--port=7", "--rx-queues=4", "--reta-size=32", "--json"],
        ["--port", "+3", "--weights", "3,1", "--reta-size", "8"],
        ["--port", "-0", "--weights", "3,1", "--reta-size", "8"],
        ["--port", "31", "--rx-queues", "1", "--reta-size", "2", "--json"],
        ["--weights", "2, 1, 1", "--rx-queues", "3", "--reta-size", "16", "--json"],
        ["--rx-queues", "4", "--reta-size", "64", "--weights", "2,1,1,0"],
        ["--rx-queues", "8", "--reta-size", "512", "--weights", "3,2,2,1,1,0,0,0"],
        ["--rx-queues", "2", "--reta-size", "128", "--weights", "1,0"],
        [
            "--entries",
            ",".join(str(i % 3) for i in range(64)),
            "--rx-queues",
            "3",
            "--reta-size",
            "64",
            "--json",
        ],
    ],
)
def test_blood_cli_dpdk_reta_flag_forms_match_python(extra, blood_exe):
    outputs = []
    for cmd in ([sys.executable, "-m", "firebreak"], [str(blood_exe)]):
        result = _run_reta(cmd, extra)
        assert result.returncode == 0, result.stderr.decode(
            "utf-8", errors="replace"
        )
        outputs.append(_normalize_newlines(result.stdout.decode("utf-8")))
    assert outputs[0] == outputs[1]


DPDK_RETA_ERRORS = [
    (["--port", "32"], b"port_id must be below 32"),
    (["--port", "-1"], b"non-negative integer"),
    (["--port", "abc"], b"non-negative integer"),
    (["--port=abc"], b"non-negative integer"),
    (["--port="], b"non-negative integer"),
    (["--rx-queues", "0"], b"positive integer"),
    (["--rx-queues", "65"], b"between 1 and 64"),
    (["--rx-queues", "-2"], b"positive integer"),
    (["--reta-size", "0"], b"positive integer"),
    (["--reta-size", "3"], b"power of two"),
    (["--reta-size", "1024"], b"between 1 and 512"),
    (["--reta-size", "100"], b"power of two"),
    (["--entries", "0,x"], b"comma-separated list of integers"),
    (["--entries", "0,"], b"comma-separated list of integers"),
    (["--weights", "1,,2"], b"comma-separated list of integers"),
    (["--entries", "0,1"], b"RETA must have 128 entries"),
    (
        ["--rx-queues", "2", "--reta-size", "4", "--entries", "0,2,1,0"],
        b"outside 0..1",
    ),
    (
        ["--rx-queues", "2", "--reta-size", "8", "--weights", "1"],
        b"one value per RX queue",
    ),
    (
        ["--rx-queues", "2", "--reta-size", "8", "--weights", "0,0"],
        b"sum to at least 1",
    ),
    (
        [
            "--rx-queues",
            "2",
            "--reta-size",
            "8",
            "--weights",
            "1,1",
            "--entries",
            "0,1,0,1,0,1,0,1",
        ],
        b"not allowed with",
    ),
    (["--bogus"], b"usage:"),
    (["--port"], b"usage:"),
    (["--entries"], b"usage:"),
    (["extra"], b"usage:"),
]


@pytest.mark.parametrize("extra,fragment", DPDK_RETA_ERRORS)
def test_blood_cli_dpdk_reta_errors_match_python_exit_code(
    extra, fragment, blood_exe
):
    for cmd in ([sys.executable, "-m", "firebreak"], [str(blood_exe)]):
        result = _run_reta(cmd, extra)
        assert result.returncode == 2, (extra, result.stderr)
        assert result.stdout == b"", extra
        assert fragment in result.stderr, (extra, result.stderr)
