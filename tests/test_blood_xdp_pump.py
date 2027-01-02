import os
import pathlib
import shutil
import subprocess

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
BLOOD_DIR = ROOT / "blood"
FXPUMP = BLOOD_DIR / "fixtures" / "xdp-pump.expected.txt"
ORACLE = BLOOD_DIR / "parity" / "make_xdp_pump_fixtures.py"
PARITY_TEST = BLOOD_DIR / "xdppump_parity_tests.blood"


def _normalize_newlines(text: str) -> str:
    return text.replace("\r\n", "\n")


def _load_oracle():
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "make_xdp_pump_fixtures", ORACLE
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


def test_xdp_pump_fixture_matches_python_oracle():
    expected = _normalize_newlines(FXPUMP.read_text(encoding="utf-8"))
    transcript = _normalize_newlines(_load_oracle().build_transcript())
    assert transcript == expected


def test_xdp_pump_fixture_covers_pump_paths():
    text = FXPUMP.read_text(encoding="utf-8")
    for fragment in (
        "== ctor ==",
        "== single ==",
        "== errors ==",
        "== sg ==",
        "closed-ctor error cannot pump a closed AF_XDP socket session",
        "no-umem-ctor error session has no UMEM address (0)",
        'consume-1-data alpha',
        'consume-rest-data bravo',
        'drain-tx-1 [["ping"],["pong"]]',
        'transmit-full false',
        'transmit-retry true',
        'transmit-frame true',
        'drain-tx-3 [["alpha"]]',
        "rx-bad-options error RX descriptor for UMEM chunk 2048 has "
        "unsupported options 0x2",
        "rx-contd-without-sg error RX descriptor sets XDP_PKT_CONTD but "
        "bind_flags does not include XDP_USE_SG",
        "rx-duplicate error duplicate RX descriptor for UMEM chunk 2048",
        "recycle-owner error completion for UMEM chunk 4096 does not match "
        "a queued TX chunk (owner: fill)",
        "recycle-duplicate error duplicate completion for UMEM chunk 8192",
        "txchunks-nosg error multi-buffer TX requires XDP_USE_SG in "
        "bind_flags",
        "closed-tx error transmit on a closed AF_XDP socket session",
        "closed-txframe error transmit_chunks on a closed AF_XDP socket "
        "session",
        'consume-chain1-data headtail',
        'consume-rest-data abbccc done',
        'dump-tx-2 [["a","bb","ccc"]]',
        "rx-incomplete-chain error incomplete multi-buffer RX chain: "
        "descriptor for UMEM chunk 12288 sets XDP_PKT_CONTD with no "
        "continuation",
        'dump-tx-3 [["done","ok!"]]',
    ):
        assert fragment in text, fragment


def test_xdp_pump_parity_blood_test_embeds_oracle_transcript():
    expected = _normalize_newlines(FXPUMP.read_text(encoding="utf-8"))
    blood_text = PARITY_TEST.read_text(encoding="utf-8")
    literal = f'let expected: str = "{_blood_string_escape(expected)}"'
    assert literal in blood_text


def test_blood_xdp_pump_tests_pass():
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
    assert "xdp_pump" not in stderr, stderr
