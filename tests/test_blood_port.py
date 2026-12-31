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
PCAPS = ["sample-us.pcap", "sample-ns-be.pcap"]


def _normalize_newlines(text: str) -> str:
    return text.replace("\r\n", "\n")


def _expected(pcap_name: str, json_output: bool = False) -> str:
    suffix = ".expected.json" if json_output else ".expected.txt"
    name = pcap_name.replace(".pcap", suffix)
    return _normalize_newlines((FIXTURES / name).read_text(encoding="utf-8"))


def _run_python_reference(pcap_name: str, json_output: bool = False) -> str:
    cmd = [
        sys.executable,
        "-m",
        "firebreak",
        "pcap",
        "--rules",
        str(FIXTURES / "rules.yaml"),
    ]
    if json_output:
        cmd.append("--json")
    cmd.append(str(FIXTURES / pcap_name))
    result = subprocess.run(
        cmd,
        cwd=ROOT,
        capture_output=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr.decode("utf-8", errors="replace")
    return _normalize_newlines(result.stdout.decode("utf-8"))


@pytest.mark.parametrize("json_output", [False, True], ids=["text", "json"])
@pytest.mark.parametrize("pcap_name", PCAPS)
def test_blood_fixture_matches_python_reference(pcap_name, json_output):
    assert _run_python_reference(pcap_name, json_output) == _expected(
        pcap_name, json_output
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
    out = tmp_path_factory.mktemp("blood-bin") / ("firebreak-blood" + suffix)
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


@pytest.mark.parametrize("json_output", [False, True], ids=["text", "json"])
@pytest.mark.parametrize("pcap_name", PCAPS)
def test_blood_cli_matches_python_reference(pcap_name, json_output, blood_exe):
    cmd = [
        str(blood_exe),
        "pcap",
        "--rules",
        str(FIXTURES / "rules.yaml"),
    ]
    if json_output:
        cmd.append("--json")
    cmd.append(str(FIXTURES / pcap_name))
    result = subprocess.run(cmd, cwd=ROOT, capture_output=True)
    assert result.returncode == 0, result.stderr.decode("utf-8", errors="replace")
    assert _normalize_newlines(result.stdout.decode("utf-8")) == _expected(
        pcap_name, json_output
    )


def _run_python_reference_flows(pcap_name: str) -> str:
    result = subprocess.run(
        [sys.executable, "-m", "firebreak", "flows", str(FIXTURES / pcap_name)],
        cwd=ROOT,
        capture_output=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr.decode("utf-8", errors="replace")
    return _normalize_newlines(result.stdout.decode("utf-8"))


def _expected_flows(pcap_name: str) -> str:
    name = pcap_name.replace(".pcap", ".flows.expected.txt")
    return _normalize_newlines((FIXTURES / name).read_text(encoding="utf-8"))


@pytest.mark.parametrize("pcap_name", PCAPS)
def test_flows_fixture_matches_python_reference(pcap_name):
    assert _run_python_reference_flows(pcap_name) == _expected_flows(pcap_name)


@pytest.mark.parametrize("pcap_name", PCAPS)
def test_blood_cli_flows_matches_python_reference(pcap_name, blood_exe):
    result = subprocess.run(
        [str(blood_exe), "flows", str(FIXTURES / pcap_name)],
        cwd=ROOT,
        capture_output=True,
    )
    assert result.returncode == 0, result.stderr.decode("utf-8", errors="replace")
    assert _normalize_newlines(result.stdout.decode("utf-8")) == _expected_flows(
        pcap_name
    )


def test_blood_checks_clean(blood_bin):
    for args in (["check"], ["test"], ["lint"]):
        result = subprocess.run(
            [blood_bin] + args, cwd=BLOOD_DIR, capture_output=True
        )
        assert result.returncode == 0, (
            args[0]
            + " failed:\n"
            + result.stdout.decode("utf-8", errors="replace")
            + result.stderr.decode("utf-8", errors="replace")
        )
