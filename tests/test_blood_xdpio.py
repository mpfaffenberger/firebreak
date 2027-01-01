import os
import pathlib
import shutil
import subprocess

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
BLOOD_DIR = ROOT / "blood"
FXDP_IO = BLOOD_DIR / "fixtures" / "xdp-io.expected.txt"
ORACLE = BLOOD_DIR / "parity" / "make_xdp_io_fixtures.py"
PARITY_TEST = BLOOD_DIR / "xdpio_parity_tests.blood"


def _normalize_newlines(text: str) -> str:
    return text.replace("\r\n", "\n")


def _load_oracle():
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "make_xdp_io_fixtures", ORACLE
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


def test_xdp_io_fixture_matches_python_oracle():
    expected = _normalize_newlines(FXDP_IO.read_text(encoding="utf-8"))
    transcript = _normalize_newlines(_load_oracle().build_transcript())
    assert transcript == expected


def test_xdp_io_fixture_covers_socket_io_paths():
    text = FXDP_IO.read_text(encoding="utf-8")
    for fragment in (
        "== kick ==",
        "== poll ==",
        "== rings ==",
        "== wakeup ==",
        "== v1 ==",
        "== closed ==",
        'kick-default {"fd":11,"flags":64,"bytes_sent":0,"reason":"wakeup"}',
        "sendto(AF_XDP kick) failed: errno 11 (EAGAIN)",
        "poll(AF_XDP) returned out-of-range revents 0x11170",
        "events may only request POLLIN and POLLOUT, got 0x2",
        "timeout_ms must be -1 (block) or 0..2147483647, got 2147483648",
        "ring-tx-reserve-zero error count must be at least 1, got 0",
        "ring-unknown error unknown ring 'other'; known rx, tx, fill, completion",
        'kick-if-needed-default '
        '{"fd":11,"flags":64,"bytes_sent":0,"reason":"fill ring"}',
        "v1-set-flags error tx: this ring layout has no flags field "
        "(XDP_MMAP_OFFSETS v1)",
        "closed-kick error kick requires an open AF_XDP socket; the session is closed",
        "closed-kick-if-needed error ring('tx') requires an open "
        "AF_XDP socket; the session is closed",
    ):
        assert fragment in text, fragment


def test_xdp_io_parity_blood_test_embeds_oracle_transcript():
    expected = _normalize_newlines(FXDP_IO.read_text(encoding="utf-8"))
    blood_text = PARITY_TEST.read_text(encoding="utf-8")
    literal = f'let expected: str = "{_blood_string_escape(expected)}"'
    assert literal in blood_text


def test_blood_xdpio_tests_pass():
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
    assert "xdpio" not in stderr, stderr
