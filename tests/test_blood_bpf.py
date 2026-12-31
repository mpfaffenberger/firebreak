import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
BLOOD_DIR = ROOT / "blood"
FIXTURES = BLOOD_DIR / "fixtures"
BLOOD_ENTRY = "firebreak.main"
PROGRAM = "blood/fixtures/bpf-program.bpf"

TEXT_CASES = [
    ("bpf-plan.text.expected.txt", ["bpf-plan"]),
    (
        "bpf-plan-custom.text.expected.txt",
        [
            "bpf-plan",
            "--ifindex", "5",
            "--map-slots", "64",
            "--value-size", "8",
            "--map-flags", "rdonly,mmapable",
            "--map-name", "fb_verdict",
            "--insn-count", "4",
            "--license", "Dual BSD/GPL",
            "--prog-name", "fb_xdp",
            "--prog-flags", "sleepable",
            "--insns-addr", "4096",
            "--license-addr", "8192",
        ],
    ),
    ("bpf-plan-program.text.expected.txt", ["bpf-plan", "--program", PROGRAM]),
]

JSON_CASES = [
    ("bpf-plan.json.expected.json", ["bpf-plan", "--json"]),
    (
        "bpf-plan-custom.json.expected.json",
        [
            "bpf-plan",
            "--json",
            "--ifindex", "5",
            "--map-slots", "64",
            "--value-size", "8",
            "--map-flags", "rdonly,mmapable",
            "--map-name", "fb_verdict",
            "--insn-count", "4",
            "--license", "Dual BSD/GPL",
            "--prog-name", "fb_xdp",
            "--prog-flags", "sleepable",
            "--insns-addr", "4096",
            "--license-addr", "8192",
        ],
    ),
    (
        "bpf-plan-program.json.expected.json",
        ["bpf-plan", "--json", "--program", PROGRAM],
    ),
]

ERROR_CASES = [
    (["bpf-plan", "--map-slots", "3"], 2, "power of two"),
    (["bpf-plan", "--map-name", "x" * 16], 2, "at most 15"),
    (["bpf-plan", "--ifindex", "0"], 2, "positive integer"),
    (["bpf-plan", "--map-flags", "bogus"], 2, "unknown map flag"),
    (["bpf-plan", "--prog-flags", "bogus"], 2, "unknown program flag"),
    (["bpf-plan", "--program", "blood/fixtures/nope.bpf"], 1, "cannot read program file"),
    (["bpf-plan", "--program", "blood/fixtures/bpf-bad.bpf"], 2, "multiple of 8"),
    (
        ["bpf-plan", "--json", "--program", PROGRAM, "--insn-count", "4"],
        2,
        "does not match",
    ),
    (["bpf-plan", "--json", "--map-slots", "3"], 2, "power of two"),
    (["bpf-plan", "--prog-name", "x" * 16], 2, "at most 15"),
    (["bpf-plan", "--license", ""], 2, "license must not be empty"),
    (["bpf-plan", "--map-name", "caf\u00e9"], 2, "must be ASCII"),
    (["bpf-plan", "--nope"], 2, "unrecognized arguments"),
    (["bpf-plan", "extra"], 2, "unrecognized arguments"),
]


def _normalize_newlines(text: str) -> str:
    return text.replace("\r\n", "\n")


def _run_python(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "firebreak", *args],
        cwd=ROOT,
        capture_output=True,
        check=False,
    )


def _run_blood(exe, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [str(exe), *args],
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
    out = tmp_path_factory.mktemp("blood-bpf-bin") / ("firebreak-blood" + suffix)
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


@pytest.fixture(scope="module", autouse=True)
def bad_program_fixture():
    path = FIXTURES / "bpf-bad.bpf"
    path.write_bytes(b"\x00" * 7)
    yield path
    path.unlink(missing_ok=True)


def test_bpf_program_fixture_is_three_exit_instructions():
    data = (FIXTURES / "bpf-program.bpf").read_bytes()
    assert len(data) == 24
    assert data == b"\x95\x00\x00\x00\x00\x00\x00\x00" * 3


@pytest.mark.parametrize("fixture_name,args", TEXT_CASES)
def test_blood_bpf_plan_text_fixtures(blood_exe, fixture_name, args):
    expected = _normalize_newlines((FIXTURES / fixture_name).read_text(encoding="utf-8"))
    py = _run_python(*args)
    bl = _run_blood(blood_exe, *args)
    assert py.returncode == 0, py.stderr.decode("utf-8", errors="replace")
    assert bl.returncode == 0, bl.stderr.decode("utf-8", errors="replace")
    py_text = _normalize_newlines(py.stdout.decode("utf-8"))
    bl_text = _normalize_newlines(bl.stdout.decode("utf-8"))
    assert py_text == expected
    assert bl_text == expected
    assert bl_text.endswith("\n")
    assert bl.stderr == b""


@pytest.mark.parametrize("fixture_name,args", JSON_CASES)
def test_blood_bpf_plan_json_fixtures(blood_exe, fixture_name, args):
    expected = _normalize_newlines((FIXTURES / fixture_name).read_text(encoding="utf-8"))
    py = _run_python(*args)
    bl = _run_blood(blood_exe, *args)
    assert py.returncode == 0, py.stderr.decode("utf-8", errors="replace")
    assert bl.returncode == 0, bl.stderr.decode("utf-8", errors="replace")
    py_text = _normalize_newlines(py.stdout.decode("utf-8"))
    bl_text = _normalize_newlines(bl.stdout.decode("utf-8"))
    assert py_text == expected
    assert bl_text == expected
    assert bl_text.endswith("\n")
    assert bl.stderr == b""
    bl_doc = json.loads(bl_text)
    assert list(bl_doc) == ["ifindex", "map", "program", "link", "syscalls"]
    assert [call["name"] for call in bl_doc["syscalls"]] == [
        "BPF_MAP_CREATE",
        "BPF_PROG_LOAD",
        "BPF_LINK_CREATE",
    ]
    assert [call["length"] for call in bl_doc["syscalls"]] == [72, 72, 16]


def test_blood_bpf_plan_custom_json_fields(blood_exe):
    args = JSON_CASES[1][1]
    bl = _run_blood(blood_exe, *args)
    assert bl.returncode == 0
    doc = json.loads(bl.stdout.decode("utf-8"))
    assert doc["ifindex"] == 5
    assert doc["map"]["name"] == "fb_verdict"
    assert doc["map"]["slots"] == 64
    assert doc["map"]["slot_mask"] == 63
    assert doc["map"]["value_size"] == 8
    assert doc["map"]["flag_names"] == ["rdonly", "mmapable"]
    assert doc["program"]["insn_count"] == 4
    assert doc["program"]["program_size"] == 32
    assert doc["program"]["license"] == "Dual BSD/GPL"
    assert doc["program"]["insns_addr"] == 4096
    assert doc["program"]["license_addr"] == 8192
    assert doc["program"]["flag_names"] == ["sleepable"]
    assert doc["link"]["target_ifindex"] == 5


def test_blood_bpf_plan_program_bytes(blood_exe):
    args = ["bpf-plan", "--json", "--program", PROGRAM]
    bl = _run_blood(blood_exe, *args)
    assert bl.returncode == 0
    doc = json.loads(bl.stdout.decode("utf-8"))
    assert doc["program"]["insn_count"] == 3
    assert doc["program"]["program_size"] == 24


@pytest.mark.parametrize("args,code,needle", ERROR_CASES)
def test_blood_bpf_plan_errors_match_python(blood_exe, args, code, needle):
    py = _run_python(*args)
    bl = _run_blood(blood_exe, *args)
    assert py.returncode == code
    assert bl.returncode == code
    assert bl.stdout == b""
    err = bl.stderr.decode("utf-8", errors="replace")
    assert "error:" in err
    assert needle in err
    assert needle in py.stderr.decode("utf-8", errors="replace")
