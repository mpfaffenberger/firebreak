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


def _run_xdp_load(cmd, extra):
    return subprocess.run(
        cmd + ["xdp-load"] + extra, cwd=ROOT, capture_output=True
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
    out = tmp_path_factory.mktemp("blood-xdpload-bin") / (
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


XDP_LOAD_CASES = [
    ([], "xdp-load.default"),
    (
        [
            "--ifindex",
            "2",
            "--map-slots",
            "64",
            "--generation",
            "1",
            "--verify",
        ],
        "xdp-load.verify",
    ),
    (
        [
            "--map-flags",
            "no-prealloc,mmapable",
            "--prog-flags",
            "any-alignment",
            "--map-name",
            "alt_map",
            "--license",
            "Dual MIT/GPL",
            "--prog-name",
            "alt_prog",
        ],
        "xdp-load.flags",
    ),
    (
        ["--map-slots", "1", "--generation", "2147483647", "--verify"],
        "xdp-load.boundary",
    ),
    (
        [
            "--ifindex=7",
            "--map-slots=4096",
            "--generation=9",
            "--map-name=eq_map",
            "--license=Apache-2.0",
            "--prog-name=eq_prog",
        ],
        "xdp-load.equals",
    ),
]


@pytest.mark.parametrize("extra_args,slug", XDP_LOAD_CASES)
@pytest.mark.parametrize("json_output", [False, True], ids=["text", "json"])
def test_blood_cli_xdp_load_matches_python_reference_and_golden(
    extra_args, slug, json_output, blood_exe
):
    suffix = ".json.expected.json" if json_output else ".text.expected.txt"
    extra = ["--dry-run"] + extra_args + (["--json"] if json_output else [])
    expected = _normalize_newlines(
        (FIXTURES / (slug + suffix)).read_text(encoding="utf-8")
    )
    outputs = []
    for cmd in ([sys.executable, "-m", "firebreak"], [str(blood_exe)]):
        result = _run_xdp_load(cmd, extra)
        assert result.returncode == 0, result.stderr.decode(
            "utf-8", errors="replace"
        )
        outputs.append(_normalize_newlines(result.stdout.decode("utf-8")))
    assert outputs[0] == outputs[1] == expected


@pytest.mark.parametrize(
    "extra",
    [
        ["--dry-run", "--verify"],
        ["--dry-run", "--verify", "--json"],
        ["--dry-run", "--map-flags=rdonly", "--json"],
        ["--dry-run", "--prog-flags=strict-alignment,any-alignment"],
        ["--dry-run", "--ifindex=2", "--map-slots=32", "--generation=3"],
        ["--dry-run", "--map-name=short", "--license=MIT", "--prog-name=p"],
    ],
)
def test_blood_cli_xdp_load_variants_match_python(extra, blood_exe):
    outputs = []
    for cmd in ([sys.executable, "-m", "firebreak"], [str(blood_exe)]):
        result = _run_xdp_load(cmd, extra)
        assert result.returncode == 0, result.stderr.decode(
            "utf-8", errors="replace"
        )
        outputs.append(_normalize_newlines(result.stdout.decode("utf-8")))
    assert outputs[0] == outputs[1]


XDP_LOAD_ERRORS = [
    (["--dry-run", "--map-slots", "3"], "map_slots must be a power of two, got 3", 2),
    (
        ["--dry-run", "--generation", "2147483648"],
        "generation must fit in the signed 32-bit mov immediate, got 2147483648",
        2,
    ),
    (["--dry-run", "--ifindex", "0"], "expected a positive integer", 2),
    (["--dry-run", "--map-slots", "0"], "expected a positive integer", 2),
    (
        ["--dry-run", "--generation", "-1"],
        "expected a non-negative integer",
        2,
    ),
    (["--dry-run", "--map-flags", "bogus"], "unknown map flag 'bogus'", 2),
    (
        ["--dry-run", "--prog-flags", "bogus"],
        "unknown program flag 'bogus'",
        2,
    ),
    (
        ["--dry-run", "--map-name", "bad-name!"],
        "map_name must contain only letters, digits, '_' or '.'",
        2,
    ),
    (
        ["--dry-run", "--prog-name", "bad-name!"],
        "prog_name must contain only letters, digits, '_' or '.'",
        2,
    ),
    (
        ["--dry-run", "--map-name", "a" * 40],
        "map_name must be at most 15 characters, got 40",
        2,
    ),
    (["--dry-run", "--map-slots"], "argument --map-slots: expected one argument", 2),
    (["--dry-run", "--bogus"], "unrecognized arguments: --bogus", 2),
    (["--map-slots", "3"], "map_slots must be a power of two, got 3", 2),
]


@pytest.mark.parametrize("extra,fragment,code", XDP_LOAD_ERRORS)
def test_blood_cli_xdp_load_errors_match_python(
    extra, fragment, code, blood_exe
):
    results = []
    for cmd in ([sys.executable, "-m", "firebreak"], [str(blood_exe)]):
        result = _run_xdp_load(cmd, extra)
        assert result.returncode == code, (extra, result.stderr)
        assert result.stdout == b"", extra
        assert fragment.encode("utf-8") in result.stderr, (extra, result.stderr)
        results.append(result)
    assert _error_text(results[0].stderr) == _error_text(results[1].stderr)


def test_blood_cli_xdp_load_non_dry_run_matches_python_on_windows(blood_exe):
    for cmd in ([sys.executable, "-m", "firebreak"], [str(blood_exe)]):
        result = _run_xdp_load(cmd, ["--ifindex", "2"])
        assert result.returncode == 2, (cmd, result.stderr)
        assert result.stdout == b""
    blood = _run_xdp_load([str(blood_exe)], ["--ifindex", "2"])
    if not sys.platform.startswith("linux"):
        python = _run_xdp_load(
            [sys.executable, "-m", "firebreak"], ["--ifindex", "2"]
        )
        assert b"bpf() syscalls require Linux" in python.stderr
        assert _error_text(python.stderr) == _error_text(blood.stderr)
    else:
        assert b"not ported to Blood" in blood.stderr
