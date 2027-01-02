import os
import pathlib
import shutil
import subprocess

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
BLOOD_DIR = ROOT / "blood"
FIXTURE = BLOOD_DIR / "fixtures" / "xdp-reload.expected.txt"
ORACLE = BLOOD_DIR / "parity" / "make_xdp_reload_fixtures.py"
PARITY_TEST = BLOOD_DIR / "xdp_reload_parity_tests.blood"


def _normalize_newlines(text: str) -> str:
    return text.replace("\r\n", "\n")


def _load_oracle():
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "make_xdp_reload_fixtures", ORACLE
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _blood_string_escape(text: str) -> str:
    return (
        text.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\n", "\\n")
    )


def test_xdp_reload_fixture_matches_python_oracle():
    expected = _normalize_newlines(FIXTURE.read_text(encoding="utf-8"))
    transcript = _normalize_newlines(_load_oracle().build_transcript())
    assert transcript == expected


def test_xdp_reload_fixture_covers_reload_paths():
    text = FIXTURE.read_text(encoding="utf-8")
    for fragment in (
        "== generation-switch ==",
        "== reload-errors ==",
        "== close-errors ==",
        "-- apply",
        "-- close",
        "-- invalid generation",
        "-- initial load failure",
        "-- close aggregation",
        "state: generation=1 reloads=0 load_failures=0 close_failures=0",
        "session[1]: ifindex=1 map_slots=16 generation=2",
        "g2 i1 drop+log -> index=1 action=1 flags=1 reason=1",
        "g3 i2 pass+mark -> index=2 action=2 flags=2 reason=0",
        "after-close i3 pass -> index=3 action=1 flags=1 reason=6",
        "map[100][0]: frame=0 action=2 generation=1 flags=0",
        "last_load_error: BPF_PROG_LOAD failed: Input/output error "
        "(errno 5, EIO)",
        "last_load_error: loader returned 8 map slots, expected 16",
        "last_load_error: loader returned ifindex 2, expected 1",
        "ctor g-big error: generation must be an unsigned 32-bit integer, "
        "got 4294967296",
        "apply g-big error: generation must be an unsigned 32-bit integer, "
        "got 4294967296",
        "ctor load error: BPF_MAP_CREATE failed: Operation not permitted "
        "(errno 1, EPERM)",
        "last_load_error: close",
        "close error: close",
        "generations=1:100,101,102,true,false;2:103,104,105,true,false;",
        "generations=1:100,101,102,false,true",
    ):
        assert fragment in text, fragment


def test_xdp_reload_parity_blood_test_embeds_oracle_transcript():
    expected = _normalize_newlines(FIXTURE.read_text(encoding="utf-8"))
    blood_text = PARITY_TEST.read_text(encoding="utf-8")
    literal = _blood_string_escape(expected)
    assert literal in blood_text


def test_blood_xdp_reload_tests_pass():
    blood = os.environ.get("BLOOD_BIN") or shutil.which("blood")
    if not blood:
        pytest.skip(
            "Blood toolchain not installed (set BLOOD_BIN or put blood on PATH)"
        )
    result = subprocess.run(
        [blood, "test"], cwd=BLOOD_DIR, capture_output=True
    )
    stdout = result.stdout.decode("utf-8", errors="replace")
    stderr = result.stderr.decode("utf-8", errors="replace")
    assert result.returncode == 0, stdout + stderr
    assert "failed=0" in stdout, stdout[-400:]
    assert "refused=0" in stdout, stdout[-400:]
    assert "xdp_reload" not in stderr, stderr
