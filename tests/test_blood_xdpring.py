import os
import pathlib
import shutil
import subprocess

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
BLOOD_DIR = ROOT / "blood"
FXDP_RING = BLOOD_DIR / "fixtures" / "xdp-ring.expected.txt"
ORACLE = BLOOD_DIR / "parity" / "make_xdp_ring_fixtures.py"


def _normalize_newlines(text: str) -> str:
    return text.replace("\r\n", "\n")


def _load_oracle():
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "make_xdp_ring_fixtures", ORACLE
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_xdp_ring_fixture_matches_python_oracle():
    expected = _normalize_newlines(FXDP_RING.read_text(encoding="utf-8"))
    transcript = _normalize_newlines(_load_oracle().build_transcript())
    assert transcript == expected


def test_xdp_ring_fixture_covers_ring_and_poll_paths():
    text = FXDP_RING.read_text(encoding="utf-8")
    for fragment in (
        "== desc ring ==",
        "== addr ring ==",
        "== flags ==",
        "== constructor ==",
        "== poll ==",
        "reserve count=1 start=none",
        "rx: publish the outstanding reservation before reserving again",
        "fill: addr ring cannot hold xdp_desc entries",
        "ring kind must be one of ['addr', 'desc'], got 'bogus'",
        "rx: this ring layout has no flags field (XDP_MMAP_OFFSETS v1)",
        "pollfd-hex 0300000005000000",
        "flags bits=0x3f names=[POLLIN,POLLOUT,POLLERR,POLLHUP,POLLNVAL,0x2]",
    ):
        assert fragment in text, fragment


def test_blood_xdpring_tests_pass():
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
    assert "xdpring" not in stderr, stderr
