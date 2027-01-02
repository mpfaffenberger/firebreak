import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
BLOOD_DIR = ROOT / "blood"
BLOOD_ENTRY = "firebreak.main"
BLOOD_CHECK_NAMES = ["blood", "firebreak", "host", "yaml", "regex", "gpu"]
LINE_RE = re.compile(r"^\[(ok|warn|fail|\?)\]\s+(\S+)\s{2,}(.*)$")
HINT_RE = re.compile(r"^\s+hint: .+$")
VERDICT_RE = re.compile(
    r"^Environment (ok|failed): (\d+) ok, (\d+) warning\(s\), (\d+) failure\(s\)$"
)


def _normalize_newlines(text: str) -> str:
    return text.replace("\r\n", "\n")


def _run_python_doctor(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "firebreak", "doctor", *args],
        cwd=ROOT,
        capture_output=True,
        check=False,
    )


@pytest.fixture(scope="module")
def blood_bin():
    blood = os.environ.get("BLOOD_BIN") or shutil.which("blood")
    if not blood:
        pytest.skip("Blood toolchain not installed (set BLOOD_BIN or put blood on PATH)")
    return blood


@pytest.fixture(scope="module")
def blood_exe(blood_bin, tmp_path_factory):
    suffix = ".exe" if os.name == "nt" else ""
    out = tmp_path_factory.mktemp("blood-doctor-bin") / ("firebreak-blood" + suffix)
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


def _doctor_env(blood_bin) -> dict:
    return {**os.environ, "BLOOD_BIN": str(blood_bin)}


def _run_blood_doctor(blood_exe, *args: str, env=None, cwd=ROOT) -> subprocess.CompletedProcess:
    return subprocess.run(
        [str(blood_exe), "doctor", *args],
        cwd=cwd,
        env=env,
        capture_output=True,
        check=False,
    )


def _parse_text_checks(text: str):
    """Return [(tag, name, detail, hint_or_None)] and the verdict tuple."""
    lines = _normalize_newlines(text).splitlines()
    checks = []
    for line in lines[:-1]:
        if HINT_RE.match(line):
            tag, name, detail, _hint = checks[-1]
            checks[-1] = (tag, name, detail, line.split("hint: ", 1)[1])
            continue
        match = LINE_RE.match(line)
        assert match, line
        checks.append((match.group(1), match.group(2), match.group(3), None))
    verdict = VERDICT_RE.match(lines[-1])
    assert verdict, lines[-1]
    return checks, verdict


def test_blood_doctor_text_matches_python_layout(blood_exe, blood_bin):
    bl = _run_blood_doctor(blood_exe, env=_doctor_env(blood_bin))
    py = _run_python_doctor()
    assert bl.returncode == py.returncode, bl.stderr.decode("utf-8", errors="replace")
    bl_text = _normalize_newlines(bl.stdout.decode("utf-8"))
    py_text = _normalize_newlines(py.stdout.decode("utf-8"))
    assert bl_text.endswith("\n")
    bl_checks, bl_verdict = _parse_text_checks(bl_text)
    py_checks, _py_verdict = _parse_text_checks(py_text)
    assert [c[1] for c in bl_checks] == BLOOD_CHECK_NAMES
    assert [c[1] for c in py_checks] == [
        "python",
        "firebreak",
        "host",
        "yaml",
        "numpy",
        "numba",
        "pytest",
        "gpu",
    ]
    py_by_name = {c[1]: c for c in py_checks}
    bl_by_name = {c[1]: c for c in bl_checks}
    for shared in ("firebreak", "host", "yaml", "gpu"):
        assert bl_by_name[shared][0] == py_by_name[shared][0], shared
    assert bl_by_name["blood"][0] == "ok"
    assert bl_by_name["blood"][2].startswith("0.0.28")
    assert "blood build firebreak.main" in (bl_by_name["firebreak"][3] or "")
    assert bl_by_name["regex"][0] == "ok"
    gpu_detail = bl_by_name["gpu"][2]
    if py_by_name["gpu"][0] == "warn":
        assert gpu_detail.endswith("; CPU results only")
        assert bl_by_name["gpu"][3] and "docs/setup.md" in bl_by_name["gpu"][3]
    else:
        assert py_by_name["gpu"][2] == gpu_detail
    statuses = [c[0] for c in bl_checks]
    verdict_ok, ok_n, warn_n, fail_n = bl_verdict.groups()
    assert int(ok_n) == statuses.count("ok")
    assert int(warn_n) == statuses.count("warn")
    assert int(fail_n) == statuses.count("fail")
    assert (verdict_ok == "ok") == (int(fail_n) == 0)
    assert bl.returncode == (0 if verdict_ok == "ok" else 1)


def test_blood_doctor_json_matches_python_schema(blood_exe, blood_bin):
    import firebreak

    bl = _run_blood_doctor(blood_exe, "--json", env=_doctor_env(blood_bin))
    py = _run_python_doctor("--json")
    assert bl.returncode == py.returncode, bl.stderr.decode("utf-8", errors="replace")
    bl_text = _normalize_newlines(bl.stdout.decode("utf-8"))
    py_text = _normalize_newlines(py.stdout.decode("utf-8"))
    assert bl_text.endswith("\n")
    assert py_text.endswith("\n")
    bl_doc = json.loads(bl_text)
    py_doc = json.loads(py_text)
    assert list(bl_doc) == list(py_doc)
    assert list(bl_doc["summary"]) == list(py_doc["summary"])
    assert list(bl_doc["checks"][0]) == list(py_doc["checks"][0])
    assert bl_doc["version"] == py_doc["version"] == firebreak.__version__
    assert bl_doc["gpu_required"] is False
    assert [c["name"] for c in bl_doc["checks"]] == BLOOD_CHECK_NAMES
    statuses = [c["status"] for c in bl_doc["checks"]]
    summary = bl_doc["summary"]
    assert summary["ok"] == statuses.count("ok")
    assert summary["warnings"] == statuses.count("warn")
    assert summary["failures"] == statuses.count("fail")
    assert bl_doc["ok"] is (summary["failures"] == 0)
    for check in bl_doc["checks"]:
        assert check["status"] in {"ok", "warn", "fail"}
        assert isinstance(check["required"], bool)
        assert check["hint"] is None or isinstance(check["hint"], str)
        assert check["detail"]


def test_blood_doctor_require_gpu_flag(blood_exe, blood_bin):
    args = ("--json", "--require-gpu")
    bl = _run_blood_doctor(blood_exe, *args, env=_doctor_env(blood_bin))
    doc = json.loads(_normalize_newlines(bl.stdout.decode("utf-8")))
    assert doc["gpu_required"] is True
    gpu = [c for c in doc["checks"] if c["name"] == "gpu"][0]
    assert gpu["required"] is True
    if gpu["status"] == "ok":
        assert gpu["hint"] is None
        assert bl.returncode == 0
    else:
        assert gpu["status"] == "fail"
        assert "docs/setup.md" in (gpu["hint"] or "")
        assert bl.returncode == 1
        assert doc["ok"] is False
    text_run = _run_blood_doctor(blood_exe, "--require-gpu", env=_doctor_env(blood_bin))
    assert text_run.returncode == bl.returncode
    checks, _verdict = _parse_text_checks(text_run.stdout.decode("utf-8"))
    assert [c[1] for c in checks] == BLOOD_CHECK_NAMES


def test_blood_doctor_missing_toolchain_fails(blood_exe, tmp_path):
    missing = tmp_path / "nope" / "blood.exe"
    env = {**os.environ, "BLOOD_BIN": str(missing)}
    bl = _run_blood_doctor(blood_exe, "--json", env=env)
    assert bl.returncode == 1
    doc = json.loads(_normalize_newlines(bl.stdout.decode("utf-8")))
    assert doc["ok"] is False
    first = doc["checks"][0]
    assert first["name"] == "blood"
    assert first["status"] == "fail"
    assert first["required"] is True
    assert first["detail"] == "blood toolchain not found (requires >= 0.0.28)"
    assert "docs/blood-rewrite.md" in first["hint"]
    assert doc["summary"]["failures"] == 1
    text_run = _run_blood_doctor(blood_exe, env=env)
    assert text_run.returncode == 1
    text = _normalize_newlines(text_run.stdout.decode("utf-8"))
    assert text.splitlines()[0].startswith("[fail] blood")
    checks, verdict = _parse_text_checks(text)
    assert verdict.group(1) == "failed"
    assert verdict.group(4) == "1"
    assert checks[0][1] == "blood"
    assert checks[0][3] and "BLOOD_BIN" in checks[0][3]


def test_blood_doctor_rejects_unknown_flag(blood_exe, blood_bin):
    py = _run_python_doctor("--bogus")
    bl = _run_blood_doctor(blood_exe, "--bogus", env=_doctor_env(blood_bin))
    assert py.returncode == 2
    assert bl.returncode == 2
    assert bl.stdout == b""
    stderr = _normalize_newlines(bl.stderr.decode("utf-8", errors="replace"))
    assert "firebreak doctor [--json] [--require-gpu]" in stderr


def test_doctor_parity_fixtures_are_current():
    result = subprocess.run(
        [sys.executable, "blood/parity/make_doctor_fixtures.py", "--check"],
        cwd=ROOT,
        capture_output=True,
        check=False,
    )
    assert result.returncode == 0, (
        result.stdout.decode("utf-8", errors="replace")
        + result.stderr.decode("utf-8", errors="replace")
    )
