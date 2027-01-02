import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from firebreak.gpu import gpu_available

ROOT = Path(__file__).resolve().parents[1]
BLOOD_DIR = ROOT / "blood"
FIXTURES = BLOOD_DIR / "fixtures"
BLOOD_ENTRY = "firebreak.main"

PCAP = "blood/fixtures/sample-us.pcap"
PCAP_BE = "blood/fixtures/sample-ns-be.pcap"
PCAP_FLAVORS = "blood/fixtures/gpu-flavors.pcap"
PCAP_EMPTY = "blood/fixtures/scan-empty.pcap"
RULES = "blood/fixtures/rules.yaml"
RULES_FLAVORS = "blood/fixtures/gpu-rules.yaml"
RULES_MARK = "blood/fixtures/gpu-rules-mark.yaml"

GPU_AVAILABLE = gpu_available()
requires_gpu = pytest.mark.skipif(
    not GPU_AVAILABLE, reason="Python CUDA oracle is not available on this host"
)


@pytest.fixture(scope="module")
def blood_exe():
    blood = os.environ.get("BLOOD_BIN") or shutil.which("blood")
    if not blood:
        pytest.skip("Blood toolchain not installed (set BLOOD_BIN or put blood on PATH)")
    suffix = ".exe" if os.name == "nt" else ""
    import tempfile

    out = Path(tempfile.mkdtemp(prefix="blood-gpu-bin")) / ("firebreak-blood" + suffix)
    result = subprocess.run(
        [blood, "build", BLOOD_ENTRY, "-o", str(out)],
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


def _run(blood_exe, args, *, python=False):
    cmd = (
        [sys.executable, "-m", "firebreak", *args]
        if python
        else [str(blood_exe), *args]
    )
    return subprocess.run(cmd, cwd=ROOT, capture_output=True, check=False)


def _norm(data: bytes) -> str:
    return data.decode("utf-8", errors="replace").replace("\r\n", "\n")


PARITY_CASES = [
    ["gpu-parse", PCAP],
    ["gpu-parse", "--json", PCAP],
    ["gpu-parse", "--threads", "1", PCAP_BE],
    ["gpu-parse", "--threads", "1024", PCAP],
    ["gpu-parse", PCAP_FLAVORS],
    ["gpu-parse", "--json", PCAP_FLAVORS],
    ["gpu-classify", "--rules", RULES, PCAP],
    ["gpu-classify", "--rules", RULES, "--json", PCAP],
    ["gpu-classify", "--rules", RULES_FLAVORS, PCAP_FLAVORS],
    ["gpu-classify", "--rules", RULES_FLAVORS, "--json", PCAP_FLAVORS],
    ["gpu-classify", "-r", RULES_MARK, PCAP_FLAVORS],
    ["gpu-classify", "--rules", RULES_MARK, "--json", "--threads", "512", PCAP_FLAVORS],
    ["gpu-classify", "--rules", "blood/fixtures/xdp-apply-rules.yaml", PCAP_BE],
]


@requires_gpu
@pytest.mark.parametrize("args", PARITY_CASES, ids=lambda a: " ".join(a))
def test_blood_gpu_cli_matches_python_reference(blood_exe, args):
    py = _run(blood_exe, args, python=True)
    bl = _run(blood_exe, args)
    assert py.returncode == 0, _norm(py.stderr)
    assert bl.returncode == py.returncode, _norm(bl.stderr)
    assert _norm(bl.stdout) == _norm(py.stdout)


@requires_gpu
def test_blood_gpu_parse_json_matches_reference_document(blood_exe):
    args = ["gpu-parse", "--json", PCAP_FLAVORS]
    py = _run(blood_exe, args, python=True)
    bl = _run(blood_exe, args)
    assert py.returncode == 0, _norm(py.stderr)
    assert bl.returncode == 0, _norm(bl.stderr)
    py_doc = json.loads(_norm(py.stdout))
    bl_doc = json.loads(_norm(bl.stdout))
    assert list(bl_doc) == [
        "engine",
        "gpu",
        "packets",
        "parsed",
        "unparsed",
        "headers",
    ]
    assert bl_doc == py_doc
    assert bl_doc["engine"] == "gpu-header-parser"
    assert bl_doc["packets"] == len(bl_doc["headers"])
    assert bl_doc["parsed"] + bl_doc["unparsed"] == bl_doc["packets"]


@requires_gpu
def test_blood_gpu_classify_json_matches_reference_document(blood_exe):
    args = ["gpu-classify", "--rules", RULES_FLAVORS, "--json", PCAP_FLAVORS]
    py = _run(blood_exe, args, python=True)
    bl = _run(blood_exe, args)
    assert py.returncode == 0, _norm(py.stderr)
    assert bl.returncode == 0, _norm(bl.stderr)
    py_doc = json.loads(_norm(py.stdout))
    bl_doc = json.loads(_norm(bl.stdout))
    assert list(bl_doc) == [
        "engine",
        "gpu",
        "packets",
        "default_action",
        "default_hits",
        "rules",
        "verdicts",
    ]
    assert bl_doc == py_doc
    assert bl_doc["engine"] == "gpu-classifier"
    rule_hits = sum(rule["hits"] for rule in bl_doc["rules"])
    assert rule_hits + bl_doc["default_hits"] == bl_doc["packets"]
    assert list(bl_doc["verdicts"][0]) == [
        "index",
        "timestamp",
        "parsed",
        "protocol",
        "src",
        "src_port",
        "dst",
        "dst_port",
        "tcp_flags",
        "action",
        "rule",
        "flow_hash",
    ]


def test_blood_gpu_empty_pcap_works_without_kernel_input(blood_exe):
    for args in (
        ["gpu-parse", "--json", PCAP_EMPTY],
        ["gpu-classify", "--rules", RULES_FLAVORS, "--json", PCAP_EMPTY],
        ["gpu-parse", PCAP_EMPTY],
        ["gpu-classify", "--rules", RULES_FLAVORS, PCAP_EMPTY],
    ):
        bl = _run(blood_exe, args)
        py = _run(blood_exe, args, python=True)
        assert py.returncode == 0, _norm(py.stderr)
        assert bl.returncode == 0, _norm(bl.stderr)
        assert _norm(bl.stdout) == _norm(py.stdout), args
    doc = json.loads(
        _norm(_run(blood_exe, ["gpu-parse", "--json", PCAP_EMPTY]).stdout)
    )
    assert doc["packets"] == 0 and doc["headers"] == []
    doc = json.loads(
        _norm(
            _run(
                blood_exe,
                ["gpu-classify", "--rules", RULES_FLAVORS, "--json", PCAP_EMPTY],
            ).stdout
        )
    )
    assert doc["packets"] == 0 and doc["verdicts"] == [] and doc["default_hits"] == 0


def test_blood_gpu_cli_error_exit_codes_match_python(blood_exe, tmp_path):
    bad_rules = tmp_path / "bad-rules.yaml"
    bad_rules.write_text("default_action: nope\nrules: []\n", encoding="utf-8")
    bad_pcap = tmp_path / "bad.pcap"
    bad_pcap.write_bytes(b"not a pcap at all")
    cases = [
        (["gpu-parse", "--threads", "0", PCAP], "expected a positive integer"),
        (["gpu-parse", "--threads", "abc", PCAP], "expected a positive integer"),
        (["gpu-parse", "blood/fixtures/does-not-exist.pcap"], "cannot read pcap file"),
        (["gpu-parse", str(bad_pcap)], "pcap"),
        (["gpu-parse"], "usage"),
        (["gpu-parse", "--json"], "usage"),
        (["gpu-classify", "--rules", RULES, "--threads", "-1", PCAP], ""),
        (["gpu-classify", "--rules", "blood/fixtures/nope.yaml", PCAP], "cannot read rules file"),
        (["gpu-classify", "--rules", str(bad_rules), PCAP], "default_action"),
        (["gpu-classify", PCAP], "usage"),
        (["gpu-classify", "--rules", RULES, PCAP, "extra"], "usage"),
    ]
    for args, needle in cases:
        py = _run(blood_exe, args, python=True)
        bl = _run(blood_exe, args)
        assert py.returncode != 0, args
        assert bl.returncode == py.returncode, (args, _norm(bl.stderr), _norm(py.stderr))
        assert bl.stdout == b"", args
        assert bl.stderr, args
        if needle:
            py_err = _norm(py.stderr).lower()
            bl_err = _norm(bl.stderr).lower()
            assert needle.lower() in py_err, (args, _norm(py.stderr))
            assert needle.lower() in bl_err, (args, _norm(bl.stderr))
