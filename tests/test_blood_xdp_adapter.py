import os
import pathlib
import shutil
import subprocess

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
BLOOD_DIR = ROOT / "blood"
FXADAPTER = BLOOD_DIR / "fixtures" / "xdp-adapter.expected.txt"
ORACLE = BLOOD_DIR / "parity" / "make_xdp_adapter_fixtures.py"
PARITY_TEST = BLOOD_DIR / "xdpadapter_parity_tests.blood"
UNIT_TEST = BLOOD_DIR / "xdpadapter_tests.blood"


def _normalize_newlines(text: str) -> str:
    return text.replace("\r\n", "\n")


def _load_oracle():
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "make_xdp_adapter_fixtures", ORACLE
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


def test_xdp_adapter_fixture_matches_python_oracle():
    expected = _normalize_newlines(FXADAPTER.read_text(encoding="utf-8"))
    transcript = _normalize_newlines(_load_oracle().build_transcript())
    assert transcript == expected


def test_xdp_adapter_fixture_covers_adapter_paths():
    text = FXADAPTER.read_text(encoding="utf-8")
    for fragment in (
        "kernel-error-segment-zero segment_bytes must be an integer from 1 "
        "to 2048, got 0",
        "kernel-error-segment-no-sg segment_bytes requires XDP_USE_SG in "
        "bind_flags",
        "kernel-error-frame-large frame of 2049 bytes is larger than the "
        "2048-byte UMEM chunk",
        "kernel-error-frame-chunks frame of 65 bytes needs 9 UMEM chunks at "
        "8 bytes per chunk, but the plan has only 8",
        "kernel-error-frame-rx-desc frame of 33 bytes needs 5 RX "
        "descriptors, but rx_ring_size is 4",
        'kernel-accept {"frames_queued":2,"frames_pending":2,',
        "adapter-error-timeout poll_timeout_ms must be -1 (block) or "
        "0..2147483647, got -2",
        "adapter-error-events poll_events may only request POLLIN and "
        "POLLOUT, got 8",
        "adapter-error-idle idle_polls must be at least 1, got 0",
        "adapter-error-tsres ts_resolution must be a positive integer, got 0",
        "adapter-error-max-frames max_frames must be at least 1, got 0",
        'basic-kernel-setup {"frames_queued":4,"frames_pending":4,',
        '"call_names":["socket","setsockopt","setsockopt",',
        "basic-recv1-frames 2|",
        '"adapter_transmitted":1',
        '"adapter_dropped_freed":1',
        '"adapter_unmatched_decisions":1',
        '"adapter_verdict_published":3',
        '"captured_tx_frames":3',
        '"calls":25',
        '"call_names":[',
        '"closed":true',
        "basic-closed-recv-frames 0|",
        "verdict-metrics ",
        "run-decisions ",
        "run-error-reload reload index 9 is out of range for 2 received "
        "frames",
        "run-error-batch batch_size must be at least 1, got 0",
        "shim-run-decisions ",
        "shim-run-metrics ",
    ):
        assert fragment in text, fragment


def test_xdp_adapter_parity_test_embeds_oracle_transcript():
    expected = _normalize_newlines(FXADAPTER.read_text(encoding="utf-8"))
    blood_text = PARITY_TEST.read_text(encoding="utf-8")
    literal = f'let expected: str = "{_blood_string_escape(expected)}"'
    assert literal in blood_text


def test_xdp_adapter_parity_payloads_and_rules_match_reference():
    from tests.test_xdppump import RELOAD_RULES, RULES, sample_payloads

    blood_text = PARITY_TEST.read_text(encoding="utf-8")
    for payload in sample_payloads():
        assert payload.hex() in blood_text
    assert _blood_string_escape(RULES) in blood_text
    assert _blood_string_escape(RELOAD_RULES) in blood_text


def test_xdp_adapter_unit_tests_cover_core_behaviors():
    text = UNIT_TEST.read_text(encoding="utf-8")
    for fragment in (
        "segments rx frames and frees them on drop",
        "segmented tx captures frame and handles tx backpressure",
        "manual service and readiness",
        "tx chain errors surface as io errors",
        "idle polls unset never exhausts and max_polls limits the run",
        "verdict shim fails closed on invalid decision action",
        "rejects verdict map without slots",
    ):
        assert fragment in text, fragment


def test_blood_xdp_adapter_tests_pass():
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
    assert "xdp adapter" not in stderr, stderr
