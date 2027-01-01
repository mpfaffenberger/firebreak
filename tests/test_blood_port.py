import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
from pathlib import Path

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


RELOAD_CASES = [
    (
        "sample-us.pcap",
        [(9, "reload-rules-b.yaml"), (3, "reload-rules-a.yaml"), (12, "reload-rules-b.yaml")],
        "sample-us.reload.expected.txt",
    ),
    (
        "sample-us.pcap",
        [(0, "reload-rules-a.yaml")],
        "sample-us.reload0.expected.txt",
    ),
    (
        "sample-ns-be.pcap",
        [(1, "reload-rules-a.yaml")],
        "sample-ns-be.reload.expected.txt",
    ),
]


def _reload_args(reloads):
    args = []
    for index, name in reloads:
        args.extend(["--reload", f"{index}=blood/fixtures/{name}"])
    return args


def _expected_text(name: str) -> str:
    return _normalize_newlines((FIXTURES / name).read_text(encoding="utf-8"))


def _run_reload(cmd, pcap_name: str, reloads):
    return subprocess.run(
        cmd
        + ["pcap", "--rules", "blood/fixtures/rules.yaml"]
        + _reload_args(reloads)
        + [f"blood/fixtures/{pcap_name}"],
        cwd=ROOT,
        capture_output=True,
    )


@pytest.mark.parametrize("pcap_name,reloads,expected_name", RELOAD_CASES)
def test_blood_reload_fixture_matches_python_reference(
    pcap_name, reloads, expected_name
):
    result = _run_reload([sys.executable, "-m", "firebreak"], pcap_name, reloads)
    assert result.returncode == 0, result.stderr.decode("utf-8", errors="replace")
    actual = _normalize_newlines(result.stdout.decode("utf-8"))
    assert actual == _expected_text(expected_name)


@pytest.mark.parametrize("pcap_name,reloads,expected_name", RELOAD_CASES)
def test_blood_cli_reload_matches_python_reference(
    pcap_name, reloads, expected_name, blood_exe
):
    result = _run_reload([str(blood_exe)], pcap_name, reloads)
    assert result.returncode == 0, result.stderr.decode("utf-8", errors="replace")
    actual = _normalize_newlines(result.stdout.decode("utf-8"))
    assert actual == _expected_text(expected_name)


@pytest.mark.parametrize(
    "reload_args,expected_code",
    [
        (["--reload", "99=blood/fixtures/reload-rules-a.yaml"], 2),
        (["--reload", "bad"], 2),
        (["--reload", "2=blood/fixtures/missing.yaml"], 1),
    ],
)
def test_blood_cli_reload_errors_match_python_exit_code(
    reload_args, expected_code, blood_exe
):
    for cmd in (
        [sys.executable, "-m", "firebreak", "pcap", "--rules", "blood/fixtures/rules.yaml"]
        + reload_args
        + ["blood/fixtures/sample-us.pcap"],
        [str(blood_exe), "pcap", "--rules", "blood/fixtures/rules.yaml"]
        + reload_args
        + ["blood/fixtures/sample-us.pcap"],
    ):
        result = subprocess.run(cmd, cwd=ROOT, capture_output=True)
        assert result.returncode == expected_code
        assert result.stdout == b""
        assert result.stderr.strip() != b""


RELOAD_JSON_CASES = [
    (pcap_name, reloads, expected_name.replace(".expected.txt", ".expected.json"))
    for pcap_name, reloads, expected_name in RELOAD_CASES
]


def _run_reload_json(cmd, pcap_name: str, reloads):
    return subprocess.run(
        cmd
        + ["pcap", "--rules", "blood/fixtures/rules.yaml", "--json"]
        + _reload_args(reloads)
        + [f"blood/fixtures/{pcap_name}"],
        cwd=ROOT,
        capture_output=True,
    )


@pytest.mark.parametrize("pcap_name,reloads,expected_name", RELOAD_JSON_CASES)
def test_blood_reload_json_matches_python_reference(
    pcap_name, reloads, expected_name
):
    result = _run_reload_json([sys.executable, "-m", "firebreak"], pcap_name, reloads)
    assert result.returncode == 0, result.stderr.decode("utf-8", errors="replace")
    actual = _normalize_newlines(result.stdout.decode("utf-8"))
    assert actual == _expected_text(expected_name)


@pytest.mark.parametrize("pcap_name,reloads,expected_name", RELOAD_JSON_CASES)
def test_blood_cli_reload_json_matches_python_reference(
    pcap_name, reloads, expected_name, blood_exe
):
    result = _run_reload_json([str(blood_exe)], pcap_name, reloads)
    assert result.returncode == 0, result.stderr.decode("utf-8", errors="replace")
    actual = _normalize_newlines(result.stdout.decode("utf-8"))
    assert actual == _expected_text(expected_name)


def _expected_flows_json(pcap_name: str) -> str:
    name = pcap_name.replace(".pcap", ".flows.expected.json")
    return _normalize_newlines((FIXTURES / name).read_text(encoding="utf-8"))


@pytest.mark.parametrize("pcap_name", PCAPS)
def test_flows_json_fixture_matches_python_reference(pcap_name):
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "firebreak",
            "flows",
            "--json",
            f"blood/fixtures/{pcap_name}",
        ],
        cwd=ROOT,
        capture_output=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr.decode("utf-8", errors="replace")
    assert _normalize_newlines(result.stdout.decode("utf-8")) == _expected_flows_json(
        pcap_name
    )


@pytest.mark.parametrize("pcap_name", PCAPS)
def test_blood_cli_flows_json_matches_python_reference(pcap_name, blood_exe):
    result = subprocess.run(
        [
            str(blood_exe),
            "flows",
            "--json",
            f"blood/fixtures/{pcap_name}",
        ],
        cwd=ROOT,
        capture_output=True,
    )
    assert result.returncode == 0, result.stderr.decode("utf-8", errors="replace")
    assert _normalize_newlines(result.stdout.decode("utf-8")) == _expected_flows_json(
        pcap_name
    )


def test_blood_cli_flows_json_empty_pcap_matches_python_reference(tmp_path, blood_exe):
    empty = tmp_path / "empty.pcap"
    empty.write_bytes(
        bytes.fromhex("d4c3b2a1020004000000000000000000ffff000001000000")
    )
    outputs = []
    for cmd in (
        [sys.executable, "-m", "firebreak", "flows", "--json", str(empty)],
        [str(blood_exe), "flows", "--json", str(empty)],
    ):
        result = subprocess.run(cmd, cwd=ROOT, capture_output=True)
        assert result.returncode == 0, result.stderr.decode("utf-8", errors="replace")
        outputs.append(_normalize_newlines(result.stdout.decode("utf-8")))
    assert outputs[0] == outputs[1]


@pytest.mark.parametrize(
    "args,expected_code",
    [
        (["--json", "blood/fixtures/missing.pcap"], 1),
        (["--json"], 2),
        (["--json", "--bogus", "blood/fixtures/sample-us.pcap"], 2),
    ],
)
def test_blood_cli_flows_errors_match_python_exit_code(args, expected_code, blood_exe):
    for cmd in (
        [sys.executable, "-m", "firebreak", "flows"] + args,
        [str(blood_exe), "flows"] + args,
    ):
        result = subprocess.run(cmd, cwd=ROOT, capture_output=True)
        assert result.returncode == expected_code
        assert result.stdout == b""
        assert result.stderr.strip() != b""


def test_blood_cli_flows_bad_pcap_matches_python_exit_code(tmp_path, blood_exe):
    bad = tmp_path / "bad.pcap"
    bad.write_bytes(b"not a pcap at all")
    for cmd in (
        [sys.executable, "-m", "firebreak", "flows", "--json", str(bad)],
        [str(blood_exe), "flows", "--json", str(bad)],
    ):
        result = subprocess.run(cmd, cwd=ROOT, capture_output=True)
        assert result.returncode == 2
        assert result.stdout == b""
        assert result.stderr.strip() != b""


NAT_CASES = [
    ("nat-snat", "nat-sample"),
    ("nat-dnat", "nat-sample"),
    ("nat-snat", "sample-us"),
]


def _nat_expected(rules_name: str, pcap_name: str, json_output: bool) -> str:
    suffix = "json" if json_output else "txt"
    path = FIXTURES / f"{rules_name}.{pcap_name}.expected.{suffix}"
    return _normalize_newlines(path.read_text(encoding="utf-8"))


def _nat_args(rules_name: str, pcap_name: str, json_output: bool) -> list[str]:
    args = [
        "nat",
        "--nat",
        f"blood/fixtures/{rules_name}.yaml",
    ]
    if json_output:
        args.append("--json")
    args.append(f"blood/fixtures/{pcap_name}.pcap")
    return args


@pytest.mark.parametrize("json_output", [False, True], ids=["text", "json"])
@pytest.mark.parametrize(("rules_name", "pcap_name"), NAT_CASES)
def test_nat_fixture_matches_python_reference(rules_name, pcap_name, json_output):
    result = subprocess.run(
        [sys.executable, "-m", "firebreak"] + _nat_args(rules_name, pcap_name, json_output),
        cwd=ROOT,
        capture_output=True,
    )
    assert result.returncode == 0, result.stderr.decode("utf-8", errors="replace")
    assert _normalize_newlines(result.stdout.decode("utf-8")) == _nat_expected(
        rules_name, pcap_name, json_output
    )


@pytest.mark.parametrize("json_output", [False, True], ids=["text", "json"])
@pytest.mark.parametrize(("rules_name", "pcap_name"), NAT_CASES)
def test_blood_cli_nat_matches_python_reference(
    rules_name, pcap_name, json_output, blood_exe
):
    result = subprocess.run(
        [str(blood_exe)] + _nat_args(rules_name, pcap_name, json_output),
        cwd=ROOT,
        capture_output=True,
    )
    assert result.returncode == 0, result.stderr.decode("utf-8", errors="replace")
    assert _normalize_newlines(result.stdout.decode("utf-8")) == _nat_expected(
        rules_name, pcap_name, json_output
    )


def test_blood_nat_cli_errors_match_python_reference(tmp_path, blood_exe):
    ok_nat = tmp_path / "ok.yaml"
    ok_nat.write_text("rules: []\n", encoding="utf-8")
    bad_nat = tmp_path / "bad.yaml"
    bad_nat.write_text("rules:\n  - name: a\n    action: snat\n", encoding="utf-8")
    bad_pcap = tmp_path / "bad.pcap"
    bad_pcap.write_bytes(b"not a pcap")
    pcap = str(FIXTURES / "nat-sample.pcap")
    cases = [
        (["nat", "--nat", str(bad_nat), pcap], 2, "missing required key 'to'"),
        (["nat", "--nat", str(tmp_path / "missing.yaml"), pcap], 1, "cannot read NAT rules file"),
        (["nat", "--nat", str(ok_nat), str(tmp_path / "missing.pcap")], 1, "cannot read pcap file"),
        (["nat", "--nat", str(ok_nat), str(bad_pcap)], 2, "error:"),
        (["nat", pcap], 2, "usage:"),
    ]
    for args, expected_code, fragment in cases:
        blood_result = subprocess.run(
            [str(blood_exe)] + args, cwd=ROOT, capture_output=True
        )
        assert blood_result.returncode == expected_code, args
        assert blood_result.stdout == b"", args
        assert fragment in blood_result.stderr.decode("utf-8", errors="replace"), (
            args,
            blood_result.stderr,
        )
        reference = subprocess.run(
            [sys.executable, "-m", "firebreak"] + args, cwd=ROOT, capture_output=True
        )
        assert reference.returncode == expected_code, args
        assert fragment in reference.stderr.decode("utf-8", errors="replace"), (
            args,
            reference.stderr,
        )


SCAN_PCAPS = ["scan-sample.pcap", "sample-us.pcap", "sample-ns-be.pcap"]


def _expected_scan(pcap_name: str) -> str:
    name = pcap_name.replace(".pcap", ".scan.expected.txt")
    return _normalize_newlines((FIXTURES / name).read_text(encoding="utf-8"))


def _run_python_reference_scan(pcap_name: str) -> str:
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "firebreak",
            "scan",
            "--signatures",
            str(FIXTURES / "signatures.yaml"),
            str(FIXTURES / pcap_name),
        ],
        cwd=ROOT,
        capture_output=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr.decode("utf-8", errors="replace")
    return _normalize_newlines(result.stdout.decode("utf-8"))


@pytest.mark.parametrize("pcap_name", SCAN_PCAPS)
def test_scan_fixture_matches_python_reference(pcap_name):
    assert _run_python_reference_scan(pcap_name) == _expected_scan(pcap_name)


@pytest.mark.parametrize("pcap_name", SCAN_PCAPS)
def test_blood_cli_scan_matches_python_reference(pcap_name, blood_exe):
    result = subprocess.run(
        [
            str(blood_exe),
            "scan",
            "--signatures",
            str(FIXTURES / "signatures.yaml"),
            str(FIXTURES / pcap_name),
        ],
        cwd=ROOT,
        capture_output=True,
    )
    assert result.returncode == 0, result.stderr.decode("utf-8", errors="replace")
    assert _normalize_newlines(result.stdout.decode("utf-8")) == _expected_scan(
        pcap_name
    )


@pytest.mark.parametrize(
    "scan_args,expected_code",
    [
        (
            ["--signatures", "blood/fixtures/missing.yaml", "blood/fixtures/sample-us.pcap"],
            1,
        ),
        (
            ["--signatures", "blood/fixtures/rules.yaml", "blood/fixtures/sample-us.pcap"],
            2,
        ),
        (
            [
                "--signatures",
                "blood/fixtures/signatures.yaml",
                "blood/fixtures/signatures.yaml",
            ],
            2,
        ),
        (
            [
                "--signatures",
                "blood/fixtures/signatures.yaml",
                "blood/fixtures/missing.pcap",
            ],
            1,
        ),
        (["blood/fixtures/sample-us.pcap"], 2),
    ],
)
def test_blood_cli_scan_errors_match_python_exit_code(
    scan_args, expected_code, blood_exe
):
    for cmd in (
        [sys.executable, "-m", "firebreak", "scan"] + scan_args,
        [str(blood_exe), "scan"] + scan_args,
    ):
        result = subprocess.run(cmd, cwd=ROOT, capture_output=True)
        assert result.returncode == expected_code
        assert result.stdout == b""
        assert result.stderr.strip() != b""


SCAN_JSON_PCAPS = ["scan-sample.pcap", "sample-us.pcap", "sample-ns-be.pcap"]


def _expected_scan_json(pcap_name: str) -> str:
    name = pcap_name.replace(".pcap", ".scan.expected.json")
    return _normalize_newlines((FIXTURES / name).read_text(encoding="utf-8"))


def _scan_json_args(pcap_name: str) -> list[str]:
    return [
        "scan",
        "--signatures",
        "blood/fixtures/signatures.yaml",
        "--json",
        f"blood/fixtures/{pcap_name}",
    ]


@pytest.mark.parametrize("pcap_name", SCAN_JSON_PCAPS)
def test_scan_json_fixture_matches_python_reference(pcap_name):
    result = subprocess.run(
        [sys.executable, "-m", "firebreak"] + _scan_json_args(pcap_name),
        cwd=ROOT,
        capture_output=True,
    )
    assert result.returncode == 0, result.stderr.decode("utf-8", errors="replace")
    assert _normalize_newlines(result.stdout.decode("utf-8")) == _expected_scan_json(
        pcap_name
    )


@pytest.mark.parametrize("pcap_name", SCAN_JSON_PCAPS)
def test_blood_cli_scan_json_matches_python_reference(pcap_name, blood_exe):
    result = subprocess.run(
        [str(blood_exe)] + _scan_json_args(pcap_name),
        cwd=ROOT,
        capture_output=True,
    )
    assert result.returncode == 0, result.stderr.decode("utf-8", errors="replace")
    assert _normalize_newlines(result.stdout.decode("utf-8")) == _expected_scan_json(
        pcap_name
    )


@pytest.mark.parametrize("pcap_name", SCAN_JSON_PCAPS)
def test_blood_cli_scan_alerts_jsonl_matches_python_reference(
    tmp_path, pcap_name, blood_exe
):
    py_path = tmp_path / "py.jsonl"
    bl_path = tmp_path / "blood.jsonl"
    for cmd, path in (
        ([sys.executable, "-m", "firebreak"], py_path),
        ([str(blood_exe)], bl_path),
    ):
        result = subprocess.run(
            cmd
            + [
                "scan",
                "--signatures",
                "blood/fixtures/signatures.yaml",
                "--alerts",
                str(path),
                f"blood/fixtures/{pcap_name}",
            ],
            cwd=ROOT,
            capture_output=True,
        )
        assert result.returncode == 0, result.stderr.decode("utf-8", errors="replace")
        assert _normalize_newlines(result.stdout.decode("utf-8")) == _expected_scan(
            pcap_name
        )
    py_jsonl = _normalize_newlines(py_path.read_text(encoding="utf-8"))
    bl_jsonl = _normalize_newlines(bl_path.read_text(encoding="utf-8"))
    assert bl_jsonl == py_jsonl
    if pcap_name == "scan-sample.pcap":
        expected = _normalize_newlines(
            (FIXTURES / "scan-sample.alerts.expected.jsonl").read_text(
                encoding="utf-8"
            )
        )
        assert py_jsonl == expected


def test_blood_cli_scan_json_with_alerts_matches_python_reference(
    tmp_path, blood_exe
):
    py_path = tmp_path / "py.jsonl"
    bl_path = tmp_path / "blood.jsonl"
    outputs = []
    for cmd, path in (
        ([sys.executable, "-m", "firebreak"], py_path),
        ([str(blood_exe)], bl_path),
    ):
        result = subprocess.run(
            cmd
            + [
                "scan",
                "--signatures",
                "blood/fixtures/signatures.yaml",
                "--json",
                "--alerts",
                str(path),
                "blood/fixtures/scan-sample.pcap",
            ],
            cwd=ROOT,
            capture_output=True,
        )
        assert result.returncode == 0, result.stderr.decode("utf-8", errors="replace")
        outputs.append(_normalize_newlines(result.stdout.decode("utf-8")))
    assert outputs[0] == outputs[1] == _expected_scan_json("scan-sample.pcap")
    expected_jsonl = _normalize_newlines(
        (FIXTURES / "scan-sample.alerts.expected.jsonl").read_text(encoding="utf-8")
    )
    assert _normalize_newlines(py_path.read_text(encoding="utf-8")) == expected_jsonl
    assert _normalize_newlines(bl_path.read_text(encoding="utf-8")) == expected_jsonl


def test_blood_cli_scan_empty_alerts_file_matches_python_reference(
    tmp_path, blood_exe
):
    sigs = tmp_path / "never.yaml"
    sigs.write_text(
        "signatures:\n  - name: never-match\n"
        "    content: \"NO_MATCH_EVER_7f3a9\"\n    severity: info\n",
        encoding="utf-8",
    )
    py_path = tmp_path / "py.jsonl"
    bl_path = tmp_path / "blood.jsonl"
    outputs = []
    for cmd, path in (
        ([sys.executable, "-m", "firebreak"], py_path),
        ([str(blood_exe)], bl_path),
    ):
        result = subprocess.run(
            cmd
            + [
                "scan",
                "--signatures",
                str(sigs),
                "--alerts",
                str(path),
                "blood/fixtures/scan-sample.pcap",
            ],
            cwd=ROOT,
            capture_output=True,
        )
        assert result.returncode == 0, result.stderr.decode("utf-8", errors="replace")
        outputs.append(_normalize_newlines(result.stdout.decode("utf-8")))
    assert outputs[0] == outputs[1]
    assert "Matches: 0" in outputs[0]
    assert py_path.exists() and bl_path.exists()
    assert py_path.read_bytes() == b""
    assert bl_path.read_bytes() == b""


def test_blood_cli_scan_alerts_write_error_matches_python_reference(
    tmp_path, blood_exe
):
    missing = tmp_path / "missing-dir" / "alerts.jsonl"
    for cmd in (
        [sys.executable, "-m", "firebreak"],
        [str(blood_exe)],
    ):
        result = subprocess.run(
            cmd
            + [
                "scan",
                "--signatures",
                "blood/fixtures/signatures.yaml",
                "--alerts",
                str(missing),
                "blood/fixtures/scan-sample.pcap",
            ],
            cwd=ROOT,
            capture_output=True,
        )
        assert result.returncode == 1
        assert result.stdout == b""
        assert b"cannot write alerts file" in result.stderr


@pytest.mark.parametrize(
    "extra_args",
    [
        ["--signatures", "blood/fixtures/signatures.yaml", "--alerts"],
        [
            "--signatures",
            "blood/fixtures/signatures.yaml",
            "--alerts",
            "--json",
            "blood/fixtures/scan-sample.pcap",
        ],
        ["--signatures", "--json", "blood/fixtures/scan-sample.pcap"],
    ],
)
def test_blood_cli_scan_alerts_usage_errors_match_python_exit_code(
    extra_args, blood_exe
):
    for cmd in (
        [sys.executable, "-m", "firebreak", "scan"] + extra_args,
        [str(blood_exe), "scan"] + extra_args,
    ):
        result = subprocess.run(cmd, cwd=ROOT, capture_output=True)
        assert result.returncode == 2
        assert result.stdout == b""
        assert result.stderr.strip() != b""


STREAM_PCAPS = [
    "stream-sample.pcap",
    "scan-sample.pcap",
    "sample-us.pcap",
    "sample-ns-be.pcap",
]


def _expected_stream(pcap_name: str) -> str:
    name = pcap_name.replace(".pcap", ".stream.expected.txt")
    return _normalize_newlines((FIXTURES / name).read_text(encoding="utf-8"))


def _run_python_reference_stream(pcap_name: str) -> str:
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "firebreak",
            "stream-scan",
            "--signatures",
            str(FIXTURES / "signatures.yaml"),
            str(FIXTURES / pcap_name),
        ],
        cwd=ROOT,
        capture_output=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr.decode("utf-8", errors="replace")
    return _normalize_newlines(result.stdout.decode("utf-8"))


@pytest.mark.parametrize("pcap_name", STREAM_PCAPS)
def test_stream_fixture_matches_python_reference(pcap_name):
    assert _run_python_reference_stream(pcap_name) == _expected_stream(pcap_name)


@pytest.mark.parametrize("pcap_name", STREAM_PCAPS)
def test_blood_cli_stream_scan_matches_python_reference(pcap_name, blood_exe):
    result = subprocess.run(
        [
            str(blood_exe),
            "stream-scan",
            "--signatures",
            str(FIXTURES / "signatures.yaml"),
            str(FIXTURES / pcap_name),
        ],
        cwd=ROOT,
        capture_output=True,
    )
    assert result.returncode == 0, result.stderr.decode("utf-8", errors="replace")
    assert _normalize_newlines(result.stdout.decode("utf-8")) == _expected_stream(
        pcap_name
    )


@pytest.mark.parametrize(
    "scan_args,expected_code",
    [
        (
            ["--signatures", "blood/fixtures/missing.yaml", "blood/fixtures/sample-us.pcap"],
            1,
        ),
        (
            ["--signatures", "blood/fixtures/rules.yaml", "blood/fixtures/sample-us.pcap"],
            2,
        ),
        (
            [
                "--signatures",
                "blood/fixtures/signatures.yaml",
                "blood/fixtures/signatures.yaml",
            ],
            2,
        ),
        (
            [
                "--signatures",
                "blood/fixtures/signatures.yaml",
                "blood/fixtures/missing.pcap",
            ],
            1,
        ),
        (["blood/fixtures/sample-us.pcap"], 2),
    ],
)
def test_blood_cli_stream_scan_errors_match_python_exit_code(
    scan_args, expected_code, blood_exe
):
    for cmd in (
        [sys.executable, "-m", "firebreak", "stream-scan"] + scan_args,
        [str(blood_exe), "stream-scan"] + scan_args,
    ):
        result = subprocess.run(cmd, cwd=ROOT, capture_output=True)
        assert result.returncode == expected_code
        assert result.stdout == b""
        assert result.stderr.strip() != b""


SCAN_PROM_PCAPS = [
    "scan-sample.pcap",
    "sample-us.pcap",
    "sample-ns-be.pcap",
    "scan-empty.pcap",
]


def _expected_scan_prom(pcap_name: str) -> str:
    name = pcap_name.replace(".pcap", ".scan.expected.prom")
    return _normalize_newlines((FIXTURES / name).read_text(encoding="utf-8"))


def _scan_prom_args(pcap_name: str, metrics_path: pathlib.Path, json_output: bool = False):
    args = [
        "scan",
        "--signatures",
        "blood/fixtures/signatures.yaml",
        "--prometheus",
        str(metrics_path),
    ]
    if json_output:
        args.append("--json")
    args.append(f"blood/fixtures/{pcap_name}")
    return args


@pytest.mark.parametrize("pcap_name", SCAN_PROM_PCAPS)
def test_blood_cli_scan_prometheus_matches_python_reference(
    pcap_name, tmp_path, blood_exe
):
    blood_metrics = tmp_path / "blood.prom"
    python_metrics = tmp_path / "python.prom"
    blood_result = subprocess.run(
        [str(blood_exe)] + _scan_prom_args(pcap_name, blood_metrics),
        cwd=ROOT,
        capture_output=True,
    )
    python_result = subprocess.run(
        [sys.executable, "-m", "firebreak"]
        + _scan_prom_args(pcap_name, python_metrics),
        cwd=ROOT,
        capture_output=True,
    )
    assert blood_result.returncode == 0, blood_result.stderr.decode(
        "utf-8", errors="replace"
    )
    assert python_result.returncode == 0
    assert _normalize_newlines(blood_metrics.read_text(encoding="utf-8")) == (
        _expected_scan_prom(pcap_name)
    )
    assert _normalize_newlines(python_metrics.read_text(encoding="utf-8")) == (
        _expected_scan_prom(pcap_name)
    )
    assert _normalize_newlines(blood_result.stdout.decode("utf-8")) == (
        _normalize_newlines(python_result.stdout.decode("utf-8"))
    )


def test_blood_cli_scan_prometheus_with_json_matches_python_reference(
    tmp_path, blood_exe
):
    blood_metrics = tmp_path / "blood.prom"
    python_metrics = tmp_path / "python.prom"
    blood_result = subprocess.run(
        [str(blood_exe)]
        + _scan_prom_args("scan-sample.pcap", blood_metrics, json_output=True),
        cwd=ROOT,
        capture_output=True,
    )
    python_result = subprocess.run(
        [sys.executable, "-m", "firebreak"]
        + _scan_prom_args("scan-sample.pcap", python_metrics, json_output=True),
        cwd=ROOT,
        capture_output=True,
    )
    assert blood_result.returncode == 0, blood_result.stderr.decode(
        "utf-8", errors="replace"
    )
    assert python_result.returncode == 0
    assert _normalize_newlines(blood_metrics.read_text(encoding="utf-8")) == (
        _expected_scan_prom("scan-sample.pcap")
    )
    assert _normalize_newlines(blood_result.stdout.decode("utf-8")) == (
        _normalize_newlines(python_result.stdout.decode("utf-8"))
    )


def test_blood_cli_scan_prometheus_errors_match_python(tmp_path, blood_exe):
    signatures = "blood/fixtures/signatures.yaml"
    pcap = "blood/fixtures/scan-sample.pcap"
    missing_dir = str(tmp_path / "missing" / "metrics.prom")
    ok_metrics = tmp_path / "ok.prom"
    cases = [
        (
            [
                "scan",
                "--signatures",
                signatures,
                "--prometheus",
                missing_dir,
                pcap,
            ],
            1,
            "cannot write metrics file",
        ),
        (["scan", "--signatures", signatures, "--prometheus"], 2, "usage:"),
        (
            [
                "scan",
                "--signatures",
                signatures,
                "--prometheus",
                "--json",
                pcap,
            ],
            2,
            "usage:",
        ),
    ]
    for args, expected_code, fragment in cases:
        blood_result = subprocess.run(
            [str(blood_exe)] + args, cwd=ROOT, capture_output=True
        )
        assert blood_result.returncode == expected_code, args
        assert blood_result.stdout == b"", args
        assert fragment in blood_result.stderr.decode("utf-8", errors="replace"), (
            args,
            blood_result.stderr,
        )
        reference = subprocess.run(
            [sys.executable, "-m", "firebreak"] + args, cwd=ROOT, capture_output=True
        )
        assert reference.returncode == expected_code, args
        assert reference.stdout == b"", args

    # A writable path still writes the file when --alerts is also present.
    alerts = tmp_path / "alerts.jsonl"
    result = subprocess.run(
        [
            str(blood_exe),
            "scan",
            "--signatures",
            signatures,
            "--alerts",
            str(alerts),
            "--prometheus",
            str(ok_metrics),
            pcap,
        ],
        cwd=ROOT,
        capture_output=True,
    )
    assert result.returncode == 0, result.stderr.decode("utf-8", errors="replace")
    assert _normalize_newlines(ok_metrics.read_text(encoding="utf-8")) == (
        _expected_scan_prom("scan-sample.pcap")
    )
    assert alerts.read_bytes() == (
        FIXTURES / "scan-sample.alerts.expected.jsonl"
    ).read_bytes()


def _expected_stream_json(pcap_name: str) -> str:
    name = pcap_name.replace(".pcap", ".stream.expected.json")
    return _normalize_newlines((FIXTURES / name).read_text(encoding="utf-8"))


def _stream_json_args(pcap_name: str) -> list[str]:
    return [
        "stream-scan",
        "--signatures",
        "blood/fixtures/signatures.yaml",
        "--json",
        f"blood/fixtures/{pcap_name}",
    ]


@pytest.mark.parametrize("pcap_name", STREAM_PCAPS)
def test_stream_json_fixture_matches_python_reference(pcap_name):
    result = subprocess.run(
        [sys.executable, "-m", "firebreak"] + _stream_json_args(pcap_name),
        cwd=ROOT,
        capture_output=True,
    )
    assert result.returncode == 0, result.stderr.decode("utf-8", errors="replace")
    assert _normalize_newlines(result.stdout.decode("utf-8")) == _expected_stream_json(
        pcap_name
    )


@pytest.mark.parametrize("pcap_name", STREAM_PCAPS)
def test_blood_cli_stream_scan_json_matches_python_reference(pcap_name, blood_exe):
    result = subprocess.run(
        [str(blood_exe)] + _stream_json_args(pcap_name),
        cwd=ROOT,
        capture_output=True,
    )
    assert result.returncode == 0, result.stderr.decode("utf-8", errors="replace")
    assert _normalize_newlines(result.stdout.decode("utf-8")) == _expected_stream_json(
        pcap_name
    )


@pytest.mark.parametrize("pcap_name", STREAM_PCAPS)
def test_blood_cli_stream_scan_alerts_jsonl_matches_python_reference(
    tmp_path, pcap_name, blood_exe
):
    py_path = tmp_path / "py.jsonl"
    bl_path = tmp_path / "blood.jsonl"
    for cmd, path in (
        ([sys.executable, "-m", "firebreak"], py_path),
        ([str(blood_exe)], bl_path),
    ):
        result = subprocess.run(
            cmd
            + [
                "stream-scan",
                "--signatures",
                "blood/fixtures/signatures.yaml",
                "--alerts",
                str(path),
                f"blood/fixtures/{pcap_name}",
            ],
            cwd=ROOT,
            capture_output=True,
        )
        assert result.returncode == 0, result.stderr.decode("utf-8", errors="replace")
        assert _normalize_newlines(result.stdout.decode("utf-8")) == _expected_stream(
            pcap_name
        )
    py_jsonl = _normalize_newlines(py_path.read_text(encoding="utf-8"))
    bl_jsonl = _normalize_newlines(bl_path.read_text(encoding="utf-8"))
    assert bl_jsonl == py_jsonl
    expected_jsonl = _normalize_newlines(
        (
            FIXTURES / pcap_name.replace(".pcap", ".stream.alerts.expected.jsonl")
        ).read_text(encoding="utf-8")
    )
    assert py_jsonl == expected_jsonl


def test_blood_cli_stream_scan_json_with_alerts_matches_python_reference(
    tmp_path, blood_exe
):
    py_path = tmp_path / "py.jsonl"
    bl_path = tmp_path / "blood.jsonl"
    outputs = []
    for cmd, path in (
        ([sys.executable, "-m", "firebreak"], py_path),
        ([str(blood_exe)], bl_path),
    ):
        result = subprocess.run(
            cmd
            + [
                "stream-scan",
                "--signatures",
                "blood/fixtures/signatures.yaml",
                "--json",
                "--alerts",
                str(path),
                "blood/fixtures/stream-sample.pcap",
            ],
            cwd=ROOT,
            capture_output=True,
        )
        assert result.returncode == 0, result.stderr.decode("utf-8", errors="replace")
        outputs.append(_normalize_newlines(result.stdout.decode("utf-8")))
    assert outputs[0] == outputs[1] == _expected_stream_json("stream-sample.pcap")
    expected_jsonl = _normalize_newlines(
        (FIXTURES / "stream-sample.stream.alerts.expected.jsonl").read_text(
            encoding="utf-8"
        )
    )
    assert _normalize_newlines(py_path.read_text(encoding="utf-8")) == expected_jsonl
    assert _normalize_newlines(bl_path.read_text(encoding="utf-8")) == expected_jsonl


def test_blood_cli_stream_scan_empty_alerts_file_matches_python_reference(
    tmp_path, blood_exe
):
    sigs = tmp_path / "never.yaml"
    sigs.write_text(
        "signatures:\n"
        "  - name: never-match\n"
        "    content: \"NO_MATCH_EVER_7f3a9\"\n"
        "    severity: info\n",
        encoding="utf-8",
    )
    py_path = tmp_path / "py.jsonl"
    bl_path = tmp_path / "blood.jsonl"
    outputs = []
    for cmd, path in (
        ([sys.executable, "-m", "firebreak"], py_path),
        ([str(blood_exe)], bl_path),
    ):
        result = subprocess.run(
            cmd
            + [
                "stream-scan",
                "--signatures",
                str(sigs),
                "--alerts",
                str(path),
                "blood/fixtures/stream-sample.pcap",
            ],
            cwd=ROOT,
            capture_output=True,
        )
        assert result.returncode == 0, result.stderr.decode("utf-8", errors="replace")
        outputs.append(_normalize_newlines(result.stdout.decode("utf-8")))
    assert outputs[0] == outputs[1]
    assert "Matches: 0" in outputs[0]
    assert py_path.exists() and bl_path.exists()
    assert py_path.read_bytes() == b""
    assert bl_path.read_bytes() == b""


def test_blood_cli_stream_scan_empty_pcap_json_matches_python_reference(
    tmp_path, blood_exe
):
    empty = tmp_path / "empty.pcap"
    empty.write_bytes(
        bytes.fromhex("d4c3b2a1020004000000000000000000ffff000001000000")
    )
    outputs = []
    for cmd in (
        [
            sys.executable,
            "-m",
            "firebreak",
            "stream-scan",
            "--signatures",
            "blood/fixtures/signatures.yaml",
            "--json",
            str(empty),
        ],
        [
            str(blood_exe),
            "stream-scan",
            "--signatures",
            "blood/fixtures/signatures.yaml",
            "--json",
            str(empty),
        ],
    ):
        result = subprocess.run(cmd, cwd=ROOT, capture_output=True)
        assert result.returncode == 0, result.stderr.decode("utf-8", errors="replace")
        outputs.append(_normalize_newlines(result.stdout.decode("utf-8")))
    assert outputs[0] == outputs[1]


def test_blood_cli_stream_scan_alerts_write_error_matches_python_reference(
    tmp_path, blood_exe
):
    missing = tmp_path / "missing-dir" / "alerts.jsonl"
    for cmd in (
        [sys.executable, "-m", "firebreak"],
        [str(blood_exe)],
    ):
        result = subprocess.run(
            cmd
            + [
                "stream-scan",
                "--signatures",
                "blood/fixtures/signatures.yaml",
                "--alerts",
                str(missing),
                "blood/fixtures/stream-sample.pcap",
            ],
            cwd=ROOT,
            capture_output=True,
        )
        assert result.returncode == 1
        assert result.stdout == b""
        assert b"cannot write alerts file" in result.stderr


@pytest.mark.parametrize(
    "extra_args",
    [
        ["--signatures", "blood/fixtures/signatures.yaml", "--alerts"],
        [
            "--signatures",
            "blood/fixtures/signatures.yaml",
            "--alerts",
            "--json",
            "blood/fixtures/stream-sample.pcap",
        ],
        ["--signatures", "--json", "blood/fixtures/stream-sample.pcap"],
        [
            "--signatures",
            "blood/fixtures/signatures.yaml",
            "--bogus",
            "blood/fixtures/stream-sample.pcap",
        ],
    ],
)
def test_blood_cli_stream_scan_alerts_usage_errors_match_python_exit_code(
    extra_args, blood_exe
):
    for cmd in (
        [sys.executable, "-m", "firebreak", "stream-scan"] + extra_args,
        [str(blood_exe), "stream-scan"] + extra_args,
    ):
        result = subprocess.run(cmd, cwd=ROOT, capture_output=True)
        assert result.returncode == 2
        assert result.stdout == b""
        assert result.stderr.strip() != b""


STREAM_PROM_PCAPS = [
    "stream-sample.pcap",
    "scan-sample.pcap",
    "sample-us.pcap",
    "sample-ns-be.pcap",
    "scan-empty.pcap",
]


def _expected_stream_prom(pcap_name: str) -> str:
    name = pcap_name.replace(".pcap", ".stream.expected.prom")
    return _normalize_newlines((FIXTURES / name).read_text(encoding="utf-8"))


def _stream_prom_args(
    pcap_name: str,
    metrics_path: pathlib.Path,
    extra: list[str] | None = None,
):
    args = [
        "stream-scan",
        "--signatures",
        "blood/fixtures/signatures.yaml",
        "--prometheus",
        str(metrics_path),
    ]
    if extra:
        args.extend(extra)
    args.append(f"blood/fixtures/{pcap_name}")
    return args


@pytest.mark.parametrize("pcap_name", STREAM_PROM_PCAPS)
def test_blood_cli_stream_scan_prometheus_matches_python_reference(
    pcap_name, tmp_path, blood_exe
):
    blood_metrics = tmp_path / "blood.prom"
    python_metrics = tmp_path / "python.prom"
    blood_result = subprocess.run(
        [str(blood_exe)] + _stream_prom_args(pcap_name, blood_metrics),
        cwd=ROOT,
        capture_output=True,
    )
    python_result = subprocess.run(
        [sys.executable, "-m", "firebreak"]
        + _stream_prom_args(pcap_name, python_metrics),
        cwd=ROOT,
        capture_output=True,
    )
    assert blood_result.returncode == 0, blood_result.stderr.decode(
        "utf-8", errors="replace"
    )
    assert python_result.returncode == 0
    assert _normalize_newlines(blood_metrics.read_text(encoding="utf-8")) == (
        _expected_stream_prom(pcap_name)
    )
    assert _normalize_newlines(python_metrics.read_text(encoding="utf-8")) == (
        _expected_stream_prom(pcap_name)
    )
    assert _normalize_newlines(blood_result.stdout.decode("utf-8")) == (
        _normalize_newlines(python_result.stdout.decode("utf-8"))
    )


def test_blood_cli_stream_scan_prometheus_with_json_and_alerts_matches_python(
    tmp_path, blood_exe
):
    blood_metrics = tmp_path / "blood.prom"
    python_metrics = tmp_path / "python.prom"
    blood_alerts = tmp_path / "blood.jsonl"
    python_alerts = tmp_path / "python.jsonl"
    blood_result = subprocess.run(
        [str(blood_exe)]
        + _stream_prom_args(
            "stream-sample.pcap", blood_metrics, ["--json", "--alerts", str(blood_alerts)]
        ),
        cwd=ROOT,
        capture_output=True,
    )
    python_result = subprocess.run(
        [sys.executable, "-m", "firebreak"]
        + _stream_prom_args(
            "stream-sample.pcap",
            python_metrics,
            ["--json", "--alerts", str(python_alerts)],
        ),
        cwd=ROOT,
        capture_output=True,
    )
    assert blood_result.returncode == 0, blood_result.stderr.decode(
        "utf-8", errors="replace"
    )
    assert python_result.returncode == 0
    assert _normalize_newlines(blood_metrics.read_text(encoding="utf-8")) == (
        _expected_stream_prom("stream-sample.pcap")
    )
    assert _normalize_newlines(blood_result.stdout.decode("utf-8")) == (
        _normalize_newlines(python_result.stdout.decode("utf-8"))
    )
    assert blood_alerts.read_bytes() == python_alerts.read_bytes()


def test_blood_cli_stream_scan_prometheus_errors_match_python(tmp_path, blood_exe):
    signatures = "blood/fixtures/signatures.yaml"
    pcap = "blood/fixtures/stream-sample.pcap"
    missing_dir = str(tmp_path / "missing" / "metrics.prom")
    ok_metrics = tmp_path / "ok.prom"
    cases = [
        (
            [
                "stream-scan",
                "--signatures",
                signatures,
                "--prometheus",
                missing_dir,
                pcap,
            ],
            1,
            "cannot write metrics file",
        ),
        (["stream-scan", "--signatures", signatures, "--prometheus"], 2, "usage:"),
        (
            [
                "stream-scan",
                "--signatures",
                signatures,
                "--prometheus",
                "--json",
                pcap,
            ],
            2,
            "usage:",
        ),
    ]
    for args, expected_code, fragment in cases:
        blood_result = subprocess.run(
            [str(blood_exe)] + args, cwd=ROOT, capture_output=True
        )
        assert blood_result.returncode == expected_code, args
        assert blood_result.stdout == b"", args
        assert fragment in blood_result.stderr.decode("utf-8", errors="replace"), (
            args,
            blood_result.stderr,
        )
        reference = subprocess.run(
            [sys.executable, "-m", "firebreak"] + args, cwd=ROOT, capture_output=True
        )
        assert reference.returncode == expected_code, args
        assert reference.stdout == b"", args

    alerts = tmp_path / "alerts.jsonl"
    result = subprocess.run(
        [
            str(blood_exe),
            "stream-scan",
            "--signatures",
            signatures,
            "--alerts",
            str(alerts),
            "--prometheus",
            str(ok_metrics),
            pcap,
        ],
        cwd=ROOT,
        capture_output=True,
    )
    assert result.returncode == 0, result.stderr.decode("utf-8", errors="replace")
    assert _normalize_newlines(ok_metrics.read_text(encoding="utf-8")) == (
        _expected_stream_prom("stream-sample.pcap")
    )


RULEPACK_FIXTURES = [
    ("rulepack-list.expected.txt", ["rulepack", "list", "--packs", "examples/rulepacks"]),
    (
        "rulepack-list.expected.json",
        ["rulepack", "list", "--packs", "examples/rulepacks", "--json"],
    ),
    (
        "rulepack-validate.expected.txt",
        ["rulepack", "validate", "--packs", "examples/rulepacks"],
    ),
    (
        "rulepack-validate.expected.json",
        ["rulepack", "validate", "--packs", "examples/rulepacks", "--json"],
    ),
    (
        "rulepack-show-dns-guard.expected.txt",
        ["rulepack", "show", "dns-guard", "--packs", "examples/rulepacks"],
    ),
    (
        "rulepack-show-dns-guard.expected.json",
        ["rulepack", "show", "dns-guard", "--packs", "examples/rulepacks", "--json"],
    ),
    (
        "rulepack-show-web-baseline.expected.txt",
        ["rulepack", "show", "web-baseline", "--packs", "examples/rulepacks"],
    ),
    (
        "rulepack-show-web-baseline.expected.json",
        ["rulepack", "show", "web-baseline", "--packs", "examples/rulepacks", "--json"],
    ),
]


def _normalize_rulepack_text(text: str, tmp_path=None) -> str:
    text = _normalize_newlines(text)
    if tmp_path is not None:
        spellings = set()
        for candidate in (tmp_path, tmp_path.resolve(), Path(os.path.realpath(tmp_path))):
            spellings.add(str(candidate))
            spellings.add(candidate.as_posix())
        for spelling in sorted(spellings, key=len, reverse=True):
            text = text.replace(spelling, "<TMP>")
    return text.replace("\\", "/")


def _expected_rulepack_fixture(name: str) -> str:
    return _normalize_newlines((FIXTURES / name).read_text(encoding="utf-8"))


@pytest.mark.parametrize("fixture_name,args", RULEPACK_FIXTURES)
def test_rulepack_fixtures_match_python_and_blood(fixture_name, args, blood_exe):
    expected = _expected_rulepack_fixture(fixture_name)
    for cmd in (
        [sys.executable, "-m", "firebreak"] + args,
        [str(blood_exe)] + args,
    ):
        result = subprocess.run(cmd, cwd=ROOT, capture_output=True)
        assert result.returncode == 0, result.stderr.decode("utf-8", errors="replace")
        assert _normalize_rulepack_text(result.stdout.decode("utf-8")) == expected


RULEPACK_RULES_YAML = (
    "default_action: accept\n"
    "rules:\n"
    "  - name: allow-dns\n"
    "    action: accept\n"
)

RULEPACK_SIGS_YAML = (
    "signatures:\n"
    "  - name: sig-one\n"
    "    content: \"abc\"\n"
    "    severity: low\n"
)


def _write_rulepack(root: Path, dirname: str, manifest: str, files=None) -> Path:
    pack = root / dirname
    pack.mkdir(parents=True, exist_ok=True)
    (pack / "pack.yaml").write_bytes(manifest.encode("utf-8"))
    for name, text in (files or {}).items():
        (pack / name).write_bytes(text.encode("utf-8"))
    return pack


def _make_rulepack_tree(base: Path) -> tuple[Path, Path]:
    packs = base / "packs"
    packs.mkdir()
    _write_rulepack(
        packs,
        "ok-one",
        "name: ok-one\ndescription: First pack\nrules: rules.yaml\nsignatures: sigs.yaml\n",
        {"rules.yaml": RULEPACK_RULES_YAML, "sigs.yaml": RULEPACK_SIGS_YAML},
    )
    two = packs / "ok-two"
    two.mkdir()
    (two / "pack.yml").write_bytes(
        b"name: ok-two\nsignatures: sigs.yaml\n"
    )
    (two / "sigs.yaml").write_bytes(RULEPACK_SIGS_YAML.encode("utf-8"))
    _write_rulepack(packs, "notapack", "name: nope\n")
    bad = packs / "bad"
    bad.mkdir()
    (bad / "pack.yaml").write_bytes(b"name: bad\nrules: rules.yaml\n")
    (bad / "rules.yaml").write_bytes(b"rules: nope\n")
    valid = base / "valid"
    valid.mkdir()
    _write_rulepack(
        valid,
        "ok-one",
        "name: ok-one\ndescription: First pack\nrules: rules.yaml\nsignatures: sigs.yaml\n",
        {"rules.yaml": RULEPACK_RULES_YAML, "sigs.yaml": RULEPACK_SIGS_YAML},
    )
    return packs, valid


def test_rulepack_commands_match_python_reference(tmp_path, blood_exe):
    packs, valid = _make_rulepack_tree(tmp_path)
    empty = tmp_path / "empty"
    empty.mkdir()
    cases = [
        ["rulepack", "show", "ok-one", "--packs", str(packs)],
        ["rulepack", "show", "ok-one", "--packs", str(packs), "--json"],
        ["rulepack", "show", "ok-two", "--packs", str(packs)],
        ["rulepack", "show", "ok-two", "--packs", str(packs), "--json"],
        ["rulepack", "show", "missing", "--packs", str(packs)],
        ["rulepack", "list", "--packs", str(valid)],
        ["rulepack", "list", "--packs", str(valid), "--json"],
        ["rulepack", "validate", "--packs", str(valid)],
        ["rulepack", "validate", "--packs", str(valid), "--json"],
        ["rulepack", "list", "--packs", str(empty)],
        ["rulepack", "list", "--packs", str(empty), "--json"],
        ["rulepack", "validate", "--packs", str(empty)],
        ["rulepack", "validate", "--packs", str(empty), "--json"],
        ["rulepack", "list", "--packs", str(packs)],
        ["rulepack", "list", "--packs", str(packs), "--json"],
        ["rulepack", "validate", "--packs", str(packs)],
        ["rulepack", "validate", "--packs", str(packs), "--json"],
        ["rulepack", "list", "--packs", str(tmp_path / "nope")],
    ]
    for args in cases:
        py = subprocess.run(
            [sys.executable, "-m", "firebreak"] + args, cwd=ROOT, capture_output=True
        )
        bl = subprocess.run([str(blood_exe)] + args, cwd=ROOT, capture_output=True)
        py_out = _normalize_rulepack_text(py.stdout.decode("utf-8"), tmp_path)
        bl_out = _normalize_rulepack_text(bl.stdout.decode("utf-8"), tmp_path)
        py_err = _normalize_rulepack_text(py.stderr.decode("utf-8"), tmp_path)
        bl_err = _normalize_rulepack_text(bl.stderr.decode("utf-8"), tmp_path)
        if py.returncode == 1 and "cannot read rule packs directory" in py_err:
            assert bl.returncode == py.returncode == 1
            assert py_out == bl_out == ""
            assert bl_err.startswith("error: cannot read rule packs directory")
            continue
        assert bl.returncode == py.returncode, args
        assert bl_out == py_out, args
        assert bl_err == py_err, args


RULEPACK_BAD_MANIFESTS = {
    "badyaml": "name: [broken\n",
    "toplist": "- a\n- b\n",
    "empty": "",
    "unknown": "name: unk\nrules: r.yaml\nzeta: 1\nalpha: 2\n",
    "version2": "name: v2\nversion: 2\nrules: r.yaml\n",
    "versiontrue": "name: vt\nversion: true\nrules: r.yaml\n",
    "versionstr": "name: vs\nversion: \"1\"\nrules: r.yaml\n",
    "versionfloat": "name: vf\nversion: 1.0\nrules: r.yaml\n",
    "noname": "rules: r.yaml\n",
    "badname": "name: Bad Name\nrules: r.yaml\n",
    "emptyname": "name: \"  \"\nrules: r.yaml\n",
    "namelist": "name: [a, b]\nrules: r.yaml\n",
    "baddesc": "name: bd\ndescription: 3\nrules: r.yaml\n",
    "norules": "name: nr\n",
    "emptyrules": "name: er\nrules: \"\"\n",
    "dotdot": "name: dd\nrules: ../x.yaml\n",
    "abs": "name: ab\nrules: /etc/passwd\n",
    "missingfile": "name: mf\nrules: r.yaml\n",
}


def test_rulepack_manifest_errors_match_python_reference(tmp_path, blood_exe):
    for dirname, manifest in RULEPACK_BAD_MANIFESTS.items():
        base = tmp_path / dirname
        _write_rulepack(base, "p", manifest)
        args = ["rulepack", "show", "p", "--packs", str(base)]
        py = subprocess.run(
            [sys.executable, "-m", "firebreak"] + args, cwd=ROOT, capture_output=True
        )
        bl = subprocess.run([str(blood_exe)] + args, cwd=ROOT, capture_output=True)
        py_err = _normalize_rulepack_text(py.stderr.decode("utf-8"), tmp_path)
        bl_err = _normalize_rulepack_text(bl.stderr.decode("utf-8"), tmp_path)
        assert bl.returncode == py.returncode == 2, dirname
        assert py.stdout == bl.stdout == b"", dirname
        if dirname == "missingfile":
            assert bl_err.startswith(
                "error: <TMP>/missingfile/p/pack.yaml: cannot read rules file 'r.yaml'"
            ), bl_err
            assert "cannot read rules file" in py_err
        elif dirname == "badyaml":
            assert bl_err.startswith(
                "error: <TMP>/badyaml/p/pack.yaml: invalid YAML: "
            ), bl_err
            assert py_err.startswith(
                "error: <TMP>/badyaml/p/pack.yaml: invalid YAML: "
            ), py_err
        else:
            assert bl_err == py_err, dirname


def test_rulepack_usage_errors_match_python_exit_code(blood_exe):
    cases = [
        ["rulepack"],
        ["rulepack", "bogus"],
        ["rulepack", "show"],
        ["rulepack", "show", "--packs", "examples/rulepacks"],
        ["rulepack", "list", "--bogus"],
        ["rulepack", "list", "extra-positional"],
        ["rulepack", "list", "--packs"],
    ]
    for args in cases:
        py = subprocess.run(
            [sys.executable, "-m", "firebreak"] + args, cwd=ROOT, capture_output=True
        )
        bl = subprocess.run([str(blood_exe)] + args, cwd=ROOT, capture_output=True)
        assert py.returncode == bl.returncode == 2, args
        assert py.stdout == bl.stdout == b"", args
        assert py.stderr.strip() != b"" and bl.stderr.strip() != b"", args


SCAN_EXPORT_PCAPS = [
    "scan-sample.pcap",
    "sample-us.pcap",
    "sample-ns-be.pcap",
    "scan-empty.pcap",
]

_DASHBOARD_STAMP = re.compile(r" at \d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} UTC")
_OTLP_STAMP = re.compile(r'"(timeUnixNano|startTimeUnixNano)":"\d+"')


def _normalize_scan_dashboard(text: str) -> str:
    return _DASHBOARD_STAMP.sub(" at __GENERATED_AT__", _normalize_newlines(text))


def _normalize_scan_otlp(text: str) -> str:
    return _OTLP_STAMP.sub(
        r'"\1":"__TIME_UNIX_NANO__"', _normalize_newlines(text)
    )


def _expected_scan_dashboard(pcap_name: str) -> str:
    name = pcap_name.replace(".pcap", ".scan.expected.html")
    return _normalize_newlines((FIXTURES / name).read_text(encoding="utf-8"))


def _expected_scan_otlp(pcap_name: str) -> str:
    name = pcap_name.replace(".pcap", ".scan.expected.otlp.json")
    return _normalize_newlines((FIXTURES / name).read_text(encoding="utf-8"))


def _scan_export_args(pcap_name: str, dashboard_path, otlp_path, json_output=False):
    args = [
        "scan",
        "--signatures",
        "blood/fixtures/signatures.yaml",
        "--dashboard",
        str(dashboard_path),
        "--otlp-file",
        str(otlp_path),
    ]
    if json_output:
        args.append("--json")
    args.append(f"blood/fixtures/{pcap_name}")
    return args


@pytest.mark.parametrize("pcap_name", SCAN_EXPORT_PCAPS)
def test_blood_cli_scan_dashboard_and_otlp_match_python_reference(
    pcap_name, tmp_path, blood_exe
):
    blood_dashboard = tmp_path / "blood.html"
    blood_otlp = tmp_path / "blood.otlp.json"
    python_dashboard = tmp_path / "python.html"
    python_otlp = tmp_path / "python.otlp.json"
    blood_result = subprocess.run(
        [str(blood_exe)]
        + _scan_export_args(pcap_name, blood_dashboard, blood_otlp),
        cwd=ROOT,
        capture_output=True,
    )
    python_result = subprocess.run(
        [sys.executable, "-m", "firebreak"]
        + _scan_export_args(pcap_name, python_dashboard, python_otlp),
        cwd=ROOT,
        capture_output=True,
    )
    assert blood_result.returncode == 0, blood_result.stderr.decode(
        "utf-8", errors="replace"
    )
    assert python_result.returncode == 0, python_result.stderr.decode(
        "utf-8", errors="replace"
    )
    blood_html = _normalize_scan_dashboard(
        blood_dashboard.read_text(encoding="utf-8")
    )
    python_html = _normalize_scan_dashboard(
        python_dashboard.read_text(encoding="utf-8")
    )
    assert blood_html == _expected_scan_dashboard(pcap_name)
    assert python_html == _expected_scan_dashboard(pcap_name)
    assert blood_html == python_html
    blood_body = _normalize_scan_otlp(blood_otlp.read_text(encoding="utf-8"))
    python_body = _normalize_scan_otlp(python_otlp.read_text(encoding="utf-8"))
    assert blood_body == _expected_scan_otlp(pcap_name)
    assert python_body == _expected_scan_otlp(pcap_name)
    assert blood_body == python_body
    assert _normalize_newlines(blood_result.stdout.decode("utf-8")) == (
        _normalize_newlines(python_result.stdout.decode("utf-8"))
    )
    assert "\r\n" not in blood_dashboard.read_text(encoding="utf-8")
    assert "\r\n" not in blood_otlp.read_text(encoding="utf-8")
    assert blood_dashboard.read_text(encoding="utf-8").endswith("</html>\n")
    assert blood_otlp.read_text(encoding="utf-8").endswith("}\n")


def test_blood_cli_scan_all_exports_with_json_match_python_reference(
    tmp_path, blood_exe
):
    signatures = "blood/fixtures/signatures.yaml"
    pcap = "blood/fixtures/scan-sample.pcap"
    outputs = {}
    for label in ("blood", "python"):
        outputs[label] = {
            "alerts": tmp_path / f"{label}.alerts.jsonl",
            "prom": tmp_path / f"{label}.prom",
            "html": tmp_path / f"{label}.html",
            "otlp": tmp_path / f"{label}.otlp.json",
        }

    def export_args(label):
        paths = outputs[label]
        return [
            "scan",
            "--signatures",
            signatures,
            "--json",
            "--alerts",
            str(paths["alerts"]),
            "--prometheus",
            str(paths["prom"]),
            "--dashboard",
            str(paths["html"]),
            "--otlp-file",
            str(paths["otlp"]),
            pcap,
        ]

    blood_result = subprocess.run(
        [str(blood_exe)] + export_args("blood"), cwd=ROOT, capture_output=True
    )
    python_result = subprocess.run(
        [sys.executable, "-m", "firebreak"] + export_args("python"),
        cwd=ROOT,
        capture_output=True,
    )
    assert blood_result.returncode == 0, blood_result.stderr.decode(
        "utf-8", errors="replace"
    )
    assert python_result.returncode == 0, python_result.stderr.decode(
        "utf-8", errors="replace"
    )
    assert _normalize_newlines(blood_result.stdout.decode("utf-8")) == (
        _normalize_newlines(python_result.stdout.decode("utf-8"))
    )
    expected_alerts = (FIXTURES / "scan-sample.alerts.expected.jsonl").read_bytes()
    for label in ("blood", "python"):
        paths = outputs[label]
        assert _normalize_newlines(paths["prom"].read_text(encoding="utf-8")) == (
            _expected_scan_prom("scan-sample.pcap")
        )
        assert _normalize_scan_dashboard(
            paths["html"].read_text(encoding="utf-8")
        ) == _expected_scan_dashboard("scan-sample.pcap")
        assert _normalize_scan_otlp(
            paths["otlp"].read_text(encoding="utf-8")
        ) == _expected_scan_otlp("scan-sample.pcap")
        assert paths["alerts"].read_bytes() == expected_alerts


def test_blood_cli_scan_export_errors_match_python(tmp_path, blood_exe):
    signatures = "blood/fixtures/signatures.yaml"
    pcap = "blood/fixtures/scan-sample.pcap"
    missing = str(tmp_path / "missing")
    cases = [
        (
            [
                "scan",
                "--signatures",
                signatures,
                "--dashboard",
                missing + "/dash.html",
                pcap,
            ],
            1,
            "cannot write dashboard file",
        ),
        (
            [
                "scan",
                "--signatures",
                signatures,
                "--otlp-file",
                missing + "/otlp.json",
                pcap,
            ],
            1,
            "cannot write OTLP file",
        ),
        (["scan", "--signatures", signatures, "--dashboard"], 2, "usage:"),
        (
            [
                "scan",
                "--signatures",
                signatures,
                "--dashboard",
                "--json",
                pcap,
            ],
            2,
            "usage:",
        ),
        (["scan", "--signatures", signatures, "--otlp-file"], 2, "usage:"),
        (
            [
                "scan",
                "--signatures",
                signatures,
                "--otlp-file",
                "--json",
                pcap,
            ],
            2,
            "usage:",
        ),
    ]
    for args, expected_code, fragment in cases:
        blood_result = subprocess.run(
            [str(blood_exe)] + args, cwd=ROOT, capture_output=True
        )
        assert blood_result.returncode == expected_code, args
        assert blood_result.stdout == b"", args
        assert fragment in blood_result.stderr.decode("utf-8", errors="replace"), (
            args,
            blood_result.stderr,
        )
        reference = subprocess.run(
            [sys.executable, "-m", "firebreak"] + args, cwd=ROOT, capture_output=True
        )
        assert reference.returncode == expected_code, args
        assert reference.stdout == b"", args
        assert fragment in reference.stderr.decode("utf-8", errors="replace"), args


def test_blood_cli_scan_empty_export_paths_are_skipped_like_python(
    tmp_path, blood_exe
):
    signatures = "blood/fixtures/signatures.yaml"
    pcap = "blood/fixtures/scan-sample.pcap"
    for prefix in ([str(blood_exe)], [sys.executable, "-m", "firebreak"]):
        result = subprocess.run(
            prefix
            + [
                "scan",
                "--signatures",
                signatures,
                "--dashboard",
                "",
                "--otlp-file",
                "",
                pcap,
            ],
            cwd=ROOT,
            capture_output=True,
        )
        assert result.returncode == 0, result.stderr.decode("utf-8", errors="replace")


FLOW_EXPORT_PCAPS = [
    "sample-us.pcap",
    "sample-ns-be.pcap",
    "nat-sample.pcap",
    "scan-empty.pcap",
]


def _normalize_flow_dashboard(text: str) -> str:
    return _DASHBOARD_STAMP.sub(
        " at __GENERATED_AT__", _normalize_newlines(text)
    )


def _normalize_flow_otlp(text: str) -> str:
    return _OTLP_STAMP.sub(
        r'"\1":"__TIME_UNIX_NANO__"', _normalize_newlines(text)
    )


def _expected_flow_export(pcap_name: str, kind: str) -> str:
    name = pcap_name.replace(".pcap", ".flows.expected." + kind)
    return _normalize_newlines((FIXTURES / name).read_text(encoding="utf-8"))


def _flows_export_args(
    pcap_name: str,
    prom_path,
    dashboard_path,
    otlp_path,
    extra: list[str] | None = None,
):
    args = [
        "flows",
        "--prometheus",
        str(prom_path),
        "--dashboard",
        str(dashboard_path),
        "--otlp-file",
        str(otlp_path),
    ]
    if extra:
        args.extend(extra)
    args.append(f"blood/fixtures/{pcap_name}")
    return args


@pytest.mark.parametrize("pcap_name", FLOW_EXPORT_PCAPS)
def test_flows_export_fixtures_match_python_reference(pcap_name, tmp_path):
    prom = tmp_path / "python.prom"
    dashboard = tmp_path / "python.html"
    otlp = tmp_path / "python.otlp.json"
    result = subprocess.run(
        [sys.executable, "-m", "firebreak"]
        + _flows_export_args(pcap_name, prom, dashboard, otlp, ["--json"]),
        cwd=ROOT,
        capture_output=True,
    )
    assert result.returncode == 0, result.stderr.decode("utf-8", errors="replace")
    assert _normalize_newlines(prom.read_text(encoding="utf-8")) == (
        _expected_flow_export(pcap_name, "prom")
    )
    assert _normalize_flow_dashboard(dashboard.read_text(encoding="utf-8")) == (
        _expected_flow_export(pcap_name, "html")
    )
    assert _normalize_flow_otlp(otlp.read_text(encoding="utf-8")) == (
        _expected_flow_export(pcap_name, "otlp.json")
    )


@pytest.mark.parametrize("pcap_name", FLOW_EXPORT_PCAPS)
def test_blood_cli_flows_exports_match_python_reference(
    pcap_name, tmp_path, blood_exe
):
    blood_prom = tmp_path / "blood.prom"
    blood_dashboard = tmp_path / "blood.html"
    blood_otlp = tmp_path / "blood.otlp.json"
    python_prom = tmp_path / "python.prom"
    python_dashboard = tmp_path / "python.html"
    python_otlp = tmp_path / "python.otlp.json"
    blood_result = subprocess.run(
        [str(blood_exe)]
        + _flows_export_args(
            pcap_name, blood_prom, blood_dashboard, blood_otlp, ["--json"]
        ),
        cwd=ROOT,
        capture_output=True,
    )
    python_result = subprocess.run(
        [sys.executable, "-m", "firebreak"]
        + _flows_export_args(
            pcap_name, python_prom, python_dashboard, python_otlp, ["--json"]
        ),
        cwd=ROOT,
        capture_output=True,
    )
    assert blood_result.returncode == 0, blood_result.stderr.decode(
        "utf-8", errors="replace"
    )
    assert python_result.returncode == 0, python_result.stderr.decode(
        "utf-8", errors="replace"
    )
    assert _normalize_newlines(blood_result.stdout.decode("utf-8")) == (
        _normalize_newlines(python_result.stdout.decode("utf-8"))
    )
    blood_html = _normalize_flow_dashboard(
        blood_dashboard.read_text(encoding="utf-8")
    )
    python_html = _normalize_flow_dashboard(
        python_dashboard.read_text(encoding="utf-8")
    )
    assert blood_html == _expected_flow_export(pcap_name, "html")
    assert python_html == _expected_flow_export(pcap_name, "html")
    assert blood_html == python_html
    blood_body = _normalize_flow_otlp(blood_otlp.read_text(encoding="utf-8"))
    python_body = _normalize_flow_otlp(python_otlp.read_text(encoding="utf-8"))
    assert blood_body == _expected_flow_export(pcap_name, "otlp.json")
    assert python_body == _expected_flow_export(pcap_name, "otlp.json")
    assert blood_body == python_body
    assert _normalize_newlines(blood_prom.read_text(encoding="utf-8")) == (
        _expected_flow_export(pcap_name, "prom")
    )
    assert _normalize_newlines(python_prom.read_text(encoding="utf-8")) == (
        _expected_flow_export(pcap_name, "prom")
    )
    assert "\r\n" not in blood_prom.read_text(encoding="utf-8")
    assert "\r\n" not in blood_dashboard.read_text(encoding="utf-8")
    assert "\r\n" not in blood_otlp.read_text(encoding="utf-8")
    assert blood_dashboard.read_text(encoding="utf-8").endswith("</html>\n")
    assert blood_otlp.read_text(encoding="utf-8").endswith("}\n")


def test_blood_cli_flows_exports_with_text_match_python_reference(
    tmp_path, blood_exe
):
    outputs = {}
    for label in ("blood", "python"):
        outputs[label] = {
            "prom": tmp_path / f"{label}.prom",
            "html": tmp_path / f"{label}.html",
            "otlp": tmp_path / f"{label}.otlp.json",
        }
    blood_result = subprocess.run(
        [str(blood_exe)]
        + _flows_export_args(
            "sample-us.pcap",
            outputs["blood"]["prom"],
            outputs["blood"]["html"],
            outputs["blood"]["otlp"],
        ),
        cwd=ROOT,
        capture_output=True,
    )
    python_result = subprocess.run(
        [sys.executable, "-m", "firebreak"]
        + _flows_export_args(
            "sample-us.pcap",
            outputs["python"]["prom"],
            outputs["python"]["html"],
            outputs["python"]["otlp"],
        ),
        cwd=ROOT,
        capture_output=True,
    )
    assert blood_result.returncode == 0, blood_result.stderr.decode(
        "utf-8", errors="replace"
    )
    assert python_result.returncode == 0
    blood_stdout = _normalize_newlines(blood_result.stdout.decode("utf-8"))
    python_stdout = _normalize_newlines(python_result.stdout.decode("utf-8"))
    assert blood_stdout == _expected_flows("sample-us.pcap")
    assert python_stdout == _expected_flows("sample-us.pcap")
    assert blood_stdout == python_stdout
    for label in ("blood", "python"):
        paths = outputs[label]
        assert _normalize_newlines(paths["prom"].read_text(encoding="utf-8")) == (
            _expected_flow_export("sample-us.pcap", "prom")
        )
        assert _normalize_flow_dashboard(
            paths["html"].read_text(encoding="utf-8")
        ) == _expected_flow_export("sample-us.pcap", "html")
        assert _normalize_flow_otlp(
            paths["otlp"].read_text(encoding="utf-8")
        ) == _expected_flow_export("sample-us.pcap", "otlp.json")


def test_blood_cli_flows_export_errors_match_python(tmp_path, blood_exe):
    pcap = "blood/fixtures/sample-us.pcap"
    missing = str(tmp_path / "missing")
    cases = [
        (
            ["flows", "--prometheus", missing + "/metrics.prom", pcap],
            1,
            "cannot write metrics file",
        ),
        (
            ["flows", "--dashboard", missing + "/dash.html", pcap],
            1,
            "cannot write dashboard file",
        ),
        (
            ["flows", "--otlp-file", missing + "/otlp.json", pcap],
            1,
            "cannot write OTLP file",
        ),
        (["flows", "--prometheus"], 2, "usage:"),
        (["flows", "--prometheus", "--json", pcap], 2, "usage:"),
        (["flows", "--dashboard"], 2, "usage:"),
        (["flows", "--dashboard", "--json", pcap], 2, "usage:"),
        (["flows", "--otlp-file"], 2, "usage:"),
        (["flows", "--otlp-file", "--json", pcap], 2, "usage:"),
    ]
    for args, expected_code, fragment in cases:
        blood_result = subprocess.run(
            [str(blood_exe)] + args, cwd=ROOT, capture_output=True
        )
        assert blood_result.returncode == expected_code, args
        assert blood_result.stdout == b"", args
        assert fragment in blood_result.stderr.decode("utf-8", errors="replace"), (
            args,
            blood_result.stderr,
        )
        reference = subprocess.run(
            [sys.executable, "-m", "firebreak"] + args, cwd=ROOT, capture_output=True
        )
        assert reference.returncode == expected_code, args
        assert reference.stdout == b"", args
        assert fragment in reference.stderr.decode("utf-8", errors="replace"), args


def test_blood_cli_flows_exports_stop_in_python_order(tmp_path, blood_exe):
    pcap = "blood/fixtures/sample-us.pcap"
    missing = str(tmp_path / "missing")
    for label, prefix in (
        ("blood", [str(blood_exe)]),
        ("python", [sys.executable, "-m", "firebreak"]),
    ):
        dash = tmp_path / f"{label}-order-dash.html"
        otlp = tmp_path / f"{label}-order-otlp.json"
        result = subprocess.run(
            prefix
            + [
                "flows",
                "--prometheus",
                missing + "/metrics.prom",
                "--dashboard",
                str(dash),
                "--otlp-file",
                str(otlp),
                pcap,
            ],
            cwd=ROOT,
            capture_output=True,
        )
        assert result.returncode == 1, label
        assert result.stdout == b"", label
        assert not dash.exists(), label
        assert not otlp.exists(), label
    for label, prefix in (
        ("blood", [str(blood_exe)]),
        ("python", [sys.executable, "-m", "firebreak"]),
    ):
        prom = tmp_path / f"{label}-order.prom"
        otlp = tmp_path / f"{label}-order2-otlp.json"
        result = subprocess.run(
            prefix
            + [
                "flows",
                "--prometheus",
                str(prom),
                "--dashboard",
                missing + "/dash.html",
                "--otlp-file",
                str(otlp),
                pcap,
            ],
            cwd=ROOT,
            capture_output=True,
        )
        assert result.returncode == 1, label
        assert result.stdout == b"", label
        assert _normalize_newlines(prom.read_text(encoding="utf-8")) == (
            _expected_flow_export("sample-us.pcap", "prom")
        )
        assert not otlp.exists(), label


def test_blood_cli_flows_empty_export_paths_are_skipped_like_python(
    tmp_path, blood_exe
):
    pcap = "blood/fixtures/sample-us.pcap"
    for prefix in ([str(blood_exe)], [sys.executable, "-m", "firebreak"]):
        result = subprocess.run(
            prefix
            + [
                "flows",
                "--prometheus",
                "",
                "--dashboard",
                "",
                "--otlp-file",
                "",
                pcap,
            ],
            cwd=ROOT,
            capture_output=True,
        )
        assert result.returncode == 0, result.stderr.decode("utf-8", errors="replace")
        assert _normalize_newlines(result.stdout.decode("utf-8")) == (
            _expected_flows("sample-us.pcap")
        )


NAT_EXPORT_KINDS = ("prom", "html", "otlp")


def _expected_nat_export(rules_name: str, pcap_name: str, kind: str) -> str:
    suffix = {
        "prom": "prom",
        "html": "html",
        "otlp": "otlp.json",
    }[kind]
    path = FIXTURES / f"{rules_name}.{pcap_name}.nat.expected.{suffix}"
    return _normalize_newlines(path.read_text(encoding="utf-8"))


def _nat_export_args(
    rules_name: str,
    pcap_name: str,
    prom_path,
    dashboard_path,
    otlp_path,
    json_output: bool = False,
):
    args = [
        "nat",
        "--nat",
        f"blood/fixtures/{rules_name}.yaml",
        "--prometheus",
        str(prom_path),
        "--dashboard",
        str(dashboard_path),
        "--otlp-file",
        str(otlp_path),
    ]
    if json_output:
        args.append("--json")
    args.append(f"blood/fixtures/{pcap_name}.pcap")
    return args


@pytest.mark.parametrize(("rules_name", "pcap_name"), NAT_CASES)
def test_blood_cli_nat_telemetry_exports_match_python_reference(
    rules_name, pcap_name, tmp_path, blood_exe
):
    blood_paths = {
        "prom": tmp_path / "blood.prom",
        "html": tmp_path / "blood.html",
        "otlp": tmp_path / "blood.otlp.json",
    }
    python_paths = {
        "prom": tmp_path / "python.prom",
        "html": tmp_path / "python.html",
        "otlp": tmp_path / "python.otlp.json",
    }
    blood_result = subprocess.run(
        [str(blood_exe)]
        + _nat_export_args(
            rules_name,
            pcap_name,
            blood_paths["prom"],
            blood_paths["html"],
            blood_paths["otlp"],
        ),
        cwd=ROOT,
        capture_output=True,
    )
    python_result = subprocess.run(
        [sys.executable, "-m", "firebreak"]
        + _nat_export_args(
            rules_name,
            pcap_name,
            python_paths["prom"],
            python_paths["html"],
            python_paths["otlp"],
        ),
        cwd=ROOT,
        capture_output=True,
    )
    assert blood_result.returncode == 0, blood_result.stderr.decode(
        "utf-8", errors="replace"
    )
    assert python_result.returncode == 0, python_result.stderr.decode(
        "utf-8", errors="replace"
    )
    for kind, normalizer in (
        ("prom", _normalize_newlines),
        ("html", _normalize_scan_dashboard),
        ("otlp", _normalize_scan_otlp),
    ):
        expected = _expected_nat_export(rules_name, pcap_name, kind)
        blood_text = normalizer(blood_paths[kind].read_text(encoding="utf-8"))
        python_text = normalizer(python_paths[kind].read_text(encoding="utf-8"))
        assert blood_text == expected
        assert python_text == expected
        assert blood_text == python_text
        assert "\r\n" not in blood_paths[kind].read_text(encoding="utf-8")
    assert blood_paths["prom"].read_text(encoding="utf-8").endswith("\n")
    assert blood_paths["html"].read_text(encoding="utf-8").endswith("</html>\n")
    assert blood_paths["otlp"].read_text(encoding="utf-8").endswith("}\n")
    assert _normalize_newlines(blood_result.stdout.decode("utf-8")) == (
        _normalize_newlines(python_result.stdout.decode("utf-8"))
    )


def test_blood_cli_nat_all_exports_with_json_match_python_reference(
    tmp_path, blood_exe
):
    outputs = {}
    for label in ("blood", "python"):
        outputs[label] = {
            "prom": tmp_path / f"{label}.prom",
            "html": tmp_path / f"{label}.html",
            "otlp": tmp_path / f"{label}.otlp.json",
        }
    results = {}
    for label, prefix in (
        ("blood", [str(blood_exe)]),
        ("python", [sys.executable, "-m", "firebreak"]),
    ):
        paths = outputs[label]
        results[label] = subprocess.run(
            prefix
            + _nat_export_args(
                "nat-snat",
                "nat-sample",
                paths["prom"],
                paths["html"],
                paths["otlp"],
                json_output=True,
            ),
            cwd=ROOT,
            capture_output=True,
        )
    for label in ("blood", "python"):
        assert results[label].returncode == 0, results[label].stderr.decode(
            "utf-8", errors="replace"
        )
        assert _normalize_newlines(results[label].stdout.decode("utf-8")) == (
            _nat_expected("nat-snat", "nat-sample", True)
        )
        paths = outputs[label]
        assert _normalize_newlines(paths["prom"].read_text(encoding="utf-8")) == (
            _expected_nat_export("nat-snat", "nat-sample", "prom")
        )
        assert _normalize_scan_dashboard(
            paths["html"].read_text(encoding="utf-8")
        ) == _expected_nat_export("nat-snat", "nat-sample", "html")
        assert _normalize_scan_otlp(
            paths["otlp"].read_text(encoding="utf-8")
        ) == _expected_nat_export("nat-snat", "nat-sample", "otlp")


def test_blood_cli_nat_export_errors_match_python(tmp_path, blood_exe):
    nat = "blood/fixtures/nat-snat.yaml"
    pcap = "blood/fixtures/nat-sample.pcap"
    missing = str(tmp_path / "missing")
    cases = [
        (
            [
                "nat",
                "--nat",
                nat,
                "--prometheus",
                missing + "/metrics.prom",
                pcap,
            ],
            1,
            "cannot write metrics file",
        ),
        (
            [
                "nat",
                "--nat",
                nat,
                "--dashboard",
                missing + "/dash.html",
                pcap,
            ],
            1,
            "cannot write dashboard file",
        ),
        (
            [
                "nat",
                "--nat",
                nat,
                "--otlp-file",
                missing + "/otlp.json",
                pcap,
            ],
            1,
            "cannot write OTLP file",
        ),
        (["nat", "--nat", nat, "--prometheus"], 2, "usage:"),
        (["nat", "--nat", nat, "--prometheus", "--json", pcap], 2, "usage:"),
        (["nat", "--nat", nat, "--dashboard"], 2, "usage:"),
        (["nat", "--nat", nat, "--dashboard", "--json", pcap], 2, "usage:"),
        (["nat", "--nat", nat, "--otlp-file"], 2, "usage:"),
        (["nat", "--nat", nat, "--otlp-file", "--json", pcap], 2, "usage:"),
    ]
    for args, expected_code, fragment in cases:
        blood_result = subprocess.run(
            [str(blood_exe)] + args, cwd=ROOT, capture_output=True
        )
        assert blood_result.returncode == expected_code, args
        assert blood_result.stdout == b"", args
        assert fragment in blood_result.stderr.decode("utf-8", errors="replace"), (
            args,
            blood_result.stderr,
        )
        reference = subprocess.run(
            [sys.executable, "-m", "firebreak"] + args, cwd=ROOT, capture_output=True
        )
        assert reference.returncode == expected_code, args
        assert reference.stdout == b"", args
        assert fragment in reference.stderr.decode("utf-8", errors="replace"), args


def test_blood_cli_nat_empty_export_paths_are_skipped_like_python(
    tmp_path, blood_exe
):
    nat = "blood/fixtures/nat-snat.yaml"
    pcap = "blood/fixtures/nat-sample.pcap"
    outputs = []
    for prefix in ([str(blood_exe)], [sys.executable, "-m", "firebreak"]):
        result = subprocess.run(
            prefix
            + [
                "nat",
                "--nat",
                nat,
                "--prometheus",
                "",
                "--dashboard",
                "",
                "--otlp-file",
                "",
                pcap,
            ],
            cwd=ROOT,
            capture_output=True,
        )
        assert result.returncode == 0, result.stderr.decode("utf-8", errors="replace")
        outputs.append(_normalize_newlines(result.stdout.decode("utf-8")))
    assert outputs[0] == outputs[1] == _nat_expected("nat-snat", "nat-sample", False)


def _bench_suite_fixture_dir(tmp_path):
    for name in (
        "bench-suite.yaml",
        "bench-cpu-baseline.json",
        "bench-cpu-candidate.json",
        "bench-cpu-slow.json",
        "bench-gpu-baseline.json",
        "bench-gpu-candidate.json",
        "bench-gpu-candidate-auto.json",
    ):
        shutil.copy(FIXTURES / name, tmp_path / name)
    return tmp_path


def _run_bench_suite(cmd, args, cwd):
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT)
    return subprocess.run(
        cmd + ["bench-suite"] + args,
        cwd=cwd,
        env=env,
        capture_output=True,
    )


@pytest.mark.parametrize(
    "extra_args,expected_name",
    [
        (["--suite", "bench-suite.yaml"], "bench-suite.text.expected.txt"),
        (
            ["--suite", "bench-suite.yaml", "--json"],
            "bench-suite.json.expected.json",
        ),
        (["-s", "bench-suite.yaml"], "bench-suite.text.expected.txt"),
        (
            ["--suite=bench-suite.yaml", "--json"],
            "bench-suite.json.expected.json",
        ),
    ],
)
def test_blood_cli_bench_suite_matches_python_reference_and_golden(
    tmp_path, blood_exe, extra_args, expected_name
):
    fix = _bench_suite_fixture_dir(tmp_path)
    expected = _normalize_newlines((FIXTURES / expected_name).read_text(encoding="utf-8"))
    outputs = []
    for cmd in ([sys.executable, "-m", "firebreak"], [str(blood_exe)]):
        result = _run_bench_suite(cmd, extra_args, fix)
        assert result.returncode == 1, result.stderr.decode("utf-8", errors="replace")
        outputs.append(_normalize_newlines(result.stdout.decode("utf-8")))
    assert outputs[0] == outputs[1] == expected


def test_blood_cli_bench_suite_passing_suite_exits_zero(tmp_path, blood_exe):
    fix = _bench_suite_fixture_dir(tmp_path)
    (fix / "pass.yaml").write_text(
        "version: 1\n"
        "name: pass suite\n"
        "description: all green\n"
        "checks:\n"
        "  - name: cpu pass\n"
        "    baseline: bench-cpu-baseline.json\n"
        "    candidate: bench-cpu-candidate.json\n",
        encoding="utf-8",
    )
    outputs = []
    for cmd in ([sys.executable, "-m", "firebreak"], [str(blood_exe)]):
        result = _run_bench_suite(cmd, ["--suite", "pass.yaml"], fix)
        assert result.returncode == 0, result.stderr.decode("utf-8", errors="replace")
        outputs.append(_normalize_newlines(result.stdout.decode("utf-8")))
    assert outputs[0] == outputs[1]
    assert outputs[0].startswith("Suite: pass suite (1 checks)\nDescription: all green\n")
    assert outputs[0].endswith("Suite passed: 1/1 checks passed\n")


def test_blood_cli_bench_suite_nested_paths_match_python_reference(blood_exe):
    outputs = []
    for cmd in ([sys.executable, "-m", "firebreak"], [str(blood_exe)]):
        result = _run_bench_suite(
            cmd,
            ["--suite", "blood/fixtures/bench-suite.yaml", "--json"],
            ROOT,
        )
        assert result.returncode == 1
        outputs.append(_normalize_newlines(result.stdout.decode("utf-8")))
    assert outputs[0] == outputs[1]
    assert "bench-cpu-baseline.json" in outputs[0]


@pytest.mark.parametrize(
    "files,suite,error_fragment",
    [
        ({}, "missing.yaml", b"cannot read benchmark suite"),
        (
            {"bad.yaml": "version: 1\nname: x\nzeta: 1\nalpha: 2\nchecks: []\n"},
            "bad.yaml",
            b"unknown top-level key(s): alpha, zeta",
        ),
        (
            {
                "ver.yaml": (
                    "version: 2\nname: x\nchecks:\n"
                    "  - name: a\n    baseline: b\n    candidate: c\n"
                )
            },
            "ver.yaml",
            b"unsupported suite version 2",
        ),
        (
            {
                "bad.json": "not json",
                "rep.yaml": (
                    "version: 1\nname: x\nchecks:\n"
                    "  - name: a\n    baseline: bad.json\n    candidate: bad.json\n"
                ),
            },
            "rep.yaml",
            b"invalid JSON",
        ),
    ],
)
def test_blood_cli_bench_suite_errors_match_python_exit_code(
    tmp_path, blood_exe, files, suite, error_fragment
):
    fix = _bench_suite_fixture_dir(tmp_path)
    for name, content in files.items():
        (fix / name).write_text(content, encoding="utf-8")
    for cmd in ([sys.executable, "-m", "firebreak"], [str(blood_exe)]):
        result = _run_bench_suite(cmd, ["--suite", suite], fix)
        assert result.returncode == 2
        assert result.stdout == b""
        assert error_fragment in result.stderr


def test_blood_cli_bench_suite_missing_report_file_exit_two(tmp_path, blood_exe):
    fix = _bench_suite_fixture_dir(tmp_path)
    (fix / "ghost.yaml").write_text(
        "version: 1\nname: x\nchecks:\n"
        "  - name: a\n    baseline: ghost.json\n"
        "    candidate: bench-cpu-candidate.json\n",
        encoding="utf-8",
    )
    for cmd in ([sys.executable, "-m", "firebreak"], [str(blood_exe)]):
        result = _run_bench_suite(cmd, ["--suite", "ghost.yaml"], fix)
        assert result.returncode == 2
        assert result.stdout == b""
        assert b"cannot read benchmark suite" in result.stderr


@pytest.mark.parametrize(
    "args",
    [
        [],
        ["--json"],
        ["--suite"],
        ["--suite", "bench-suite.yaml", "--bogus"],
        ["--suite="],
    ],
)
def test_blood_cli_bench_suite_usage_errors_exit_two(args, blood_exe):
    for cmd in ([sys.executable, "-m", "firebreak"], [str(blood_exe)]):
        result = _run_bench_suite(cmd, args, ROOT)
        assert result.returncode == 2
        assert result.stdout == b""


def _bench_suite_expected_export(kind: str) -> str:
    suffix = {"prom": "prom", "html": "html", "otlp": "otlp.json"}[kind]
    path = FIXTURES / f"bench-suite.expected.{suffix}"
    text = _normalize_newlines(path.read_text(encoding="utf-8"))
    if kind == "html":
        return _normalize_scan_dashboard(text)
    if kind == "otlp":
        return _normalize_scan_otlp(text)
    return text


def _bench_suite_export_args(suite_name, prom, dashboard, otlp, json_output=False):
    args = ["--suite", suite_name]
    if prom is not None:
        args.extend(["--prometheus", str(prom)])
    if dashboard is not None:
        args.extend(["--dashboard", str(dashboard)])
    if otlp is not None:
        args.extend(["--otlp-file", str(otlp)])
    if json_output:
        args.append("--json")
    return args


@pytest.mark.parametrize("json_output", [False, True], ids=["text", "json"])
def test_blood_cli_bench_suite_telemetry_exports_match_python_reference(
    tmp_path, blood_exe, json_output
):
    fix = _bench_suite_fixture_dir(tmp_path)
    outputs = {
        "blood": {
            "prom": tmp_path / "blood.prom",
            "html": tmp_path / "blood.html",
            "otlp": tmp_path / "blood.otlp.json",
        },
        "python": {
            "prom": tmp_path / "python.prom",
            "html": tmp_path / "python.html",
            "otlp": tmp_path / "python.otlp.json",
        },
    }
    results = {}
    for label, cmd in (
        ("blood", [str(blood_exe)]),
        ("python", [sys.executable, "-m", "firebreak"]),
    ):
        paths = outputs[label]
        results[label] = _run_bench_suite(
            cmd,
            _bench_suite_export_args(
                "bench-suite.yaml",
                paths["prom"],
                paths["html"],
                paths["otlp"],
                json_output=json_output,
            ),
            fix,
        )
    stdout_name = (
        "bench-suite.json.expected.json"
        if json_output
        else "bench-suite.text.expected.txt"
    )
    expected_stdout = _normalize_newlines(
        (FIXTURES / stdout_name).read_text(encoding="utf-8")
    )
    for label in ("blood", "python"):
        assert results[label].returncode == 1, results[label].stderr.decode(
            "utf-8", errors="replace"
        )
        assert _normalize_newlines(results[label].stdout.decode("utf-8")) == (
            expected_stdout
        )
        paths = outputs[label]
        prom_text = paths["prom"].read_text(encoding="utf-8")
        html_text = paths["html"].read_text(encoding="utf-8")
        otlp_text = paths["otlp"].read_text(encoding="utf-8")
        assert prom_text.endswith("\n")
        assert html_text.endswith("</html>\n")
        assert otlp_text.endswith("}\n")
        assert "\r\n" not in prom_text
        assert "\r\n" not in html_text
        assert "\r\n" not in otlp_text
        assert _normalize_newlines(prom_text) == _bench_suite_expected_export("prom")
        assert _normalize_scan_dashboard(html_text) == (
            _bench_suite_expected_export("html")
        )
        assert _normalize_scan_otlp(otlp_text) == _bench_suite_expected_export("otlp")


def test_blood_cli_bench_suite_export_errors_match_python(tmp_path, blood_exe):
    fix = _bench_suite_fixture_dir(tmp_path)
    missing = str(tmp_path / "missing")
    cases = [
        (
            [
                "--suite",
                "bench-suite.yaml",
                "--prometheus",
                missing + "/metrics.prom",
            ],
            1,
            "cannot write metrics file",
        ),
        (
            [
                "--suite",
                "bench-suite.yaml",
                "--dashboard",
                missing + "/dash.html",
            ],
            1,
            "cannot write dashboard file",
        ),
        (
            [
                "--suite",
                "bench-suite.yaml",
                "--otlp-file",
                missing + "/otlp.json",
            ],
            1,
            "cannot write OTLP file",
        ),
        (["--suite", "bench-suite.yaml", "--prometheus"], 2, "usage:"),
        (
            ["--suite", "bench-suite.yaml", "--prometheus", "--json"],
            2,
            "usage:",
        ),
        (["--suite", "bench-suite.yaml", "--dashboard"], 2, "usage:"),
        (
            ["--suite", "bench-suite.yaml", "--dashboard", "--json"],
            2,
            "usage:",
        ),
        (["--suite", "bench-suite.yaml", "--otlp-file"], 2, "usage:"),
        (
            ["--suite", "bench-suite.yaml", "--otlp-file", "--json"],
            2,
            "usage:",
        ),
    ]
    for args, expected_code, fragment in cases:
        for cmd in ([str(blood_exe)], [sys.executable, "-m", "firebreak"]):
            result = _run_bench_suite(cmd, args, fix)
            assert result.returncode == expected_code, (cmd, args)
            assert result.stdout == b"", (cmd, args)
            assert fragment in result.stderr.decode("utf-8", errors="replace"), (
                cmd,
                args,
                result.stderr,
            )


def test_blood_cli_bench_suite_empty_export_paths_are_skipped_like_python(
    tmp_path, blood_exe
):
    fix = _bench_suite_fixture_dir(tmp_path)
    outputs = []
    for cmd in ([str(blood_exe)], [sys.executable, "-m", "firebreak"]):
        result = _run_bench_suite(
            cmd,
            [
                "--suite",
                "bench-suite.yaml",
                "--prometheus",
                "",
                "--dashboard",
                "",
                "--otlp-file",
                "",
            ],
            fix,
        )
        assert result.returncode == 1, result.stderr.decode("utf-8", errors="replace")
        outputs.append(_normalize_newlines(result.stdout.decode("utf-8")))
    expected = _normalize_newlines(
        (FIXTURES / "bench-suite.text.expected.txt").read_text(encoding="utf-8")
    )
    assert outputs[0] == outputs[1] == expected


def test_blood_cli_bench_suite_suite_error_skips_exports(tmp_path, blood_exe):
    fix = _bench_suite_fixture_dir(tmp_path)
    for label, cmd in (
        ("blood", [str(blood_exe)]),
        ("python", [sys.executable, "-m", "firebreak"]),
    ):
        prom = tmp_path / f"{label}.prom"
        result = _run_bench_suite(
            cmd,
            ["--suite", "missing.yaml", "--prometheus", str(prom)],
            fix,
        )
        assert result.returncode == 2
        assert result.stdout == b""
        assert not prom.exists()


STREAM_EXPORT_PCAPS = STREAM_PCAPS


def _expected_stream_dashboard(pcap_name: str) -> str:
    name = pcap_name.replace(".pcap", ".stream.expected.html")
    return _normalize_newlines((FIXTURES / name).read_text(encoding="utf-8"))


def _expected_stream_otlp(pcap_name: str) -> str:
    name = pcap_name.replace(".pcap", ".stream.expected.otlp.json")
    return _normalize_newlines((FIXTURES / name).read_text(encoding="utf-8"))


def _normalize_stream_dashboard(text: str) -> str:
    return _DASHBOARD_STAMP.sub(" at __GENERATED_AT__", _normalize_newlines(text))


def _normalize_stream_otlp(text: str) -> str:
    return _OTLP_STAMP.sub(r'"\1":"__TIME_UNIX_NANO__"', _normalize_newlines(text))


def _stream_export_args(
    pcap_name: str,
    dashboard_path,
    otlp_path,
    prometheus_path=None,
    alerts_path=None,
    json_output: bool = False,
):
    args = [
        "stream-scan",
        "--signatures",
        "blood/fixtures/signatures.yaml",
        "--dashboard",
        str(dashboard_path),
        "--otlp-file",
        str(otlp_path),
    ]
    if prometheus_path is not None:
        args.extend(["--prometheus", str(prometheus_path)])
    if alerts_path is not None:
        args.extend(["--alerts", str(alerts_path)])
    if json_output:
        args.append("--json")
    args.append(f"blood/fixtures/{pcap_name}")
    return args


@pytest.mark.parametrize("pcap_name", STREAM_EXPORT_PCAPS)
def test_stream_dashboard_and_otlp_fixtures_match_python_reference(
    pcap_name, tmp_path
):
    dashboard = tmp_path / "out.html"
    otlp = tmp_path / "out.otlp.json"
    result = subprocess.run(
        [sys.executable, "-m", "firebreak"]
        + _stream_export_args(pcap_name, dashboard, otlp),
        cwd=ROOT,
        capture_output=True,
    )
    assert result.returncode == 0, result.stderr.decode("utf-8", errors="replace")
    html = dashboard.read_text(encoding="utf-8")
    body = otlp.read_text(encoding="utf-8")
    assert _normalize_stream_dashboard(html) == _expected_stream_dashboard(pcap_name)
    assert _normalize_stream_otlp(body) == _expected_stream_otlp(pcap_name)
    assert "\r\n" not in html
    assert "\r\n" not in body
    assert html.endswith("</html>\n")
    assert body.endswith("}\n")


@pytest.mark.parametrize("pcap_name", STREAM_EXPORT_PCAPS)
def test_blood_cli_stream_scan_exports_match_python_reference(
    pcap_name, tmp_path, blood_exe
):
    blood_dashboard = tmp_path / "blood.html"
    blood_otlp = tmp_path / "blood.otlp.json"
    python_dashboard = tmp_path / "python.html"
    python_otlp = tmp_path / "python.otlp.json"
    blood_result = subprocess.run(
        [str(blood_exe)]
        + _stream_export_args(pcap_name, blood_dashboard, blood_otlp),
        cwd=ROOT,
        capture_output=True,
    )
    python_result = subprocess.run(
        [sys.executable, "-m", "firebreak"]
        + _stream_export_args(pcap_name, python_dashboard, python_otlp),
        cwd=ROOT,
        capture_output=True,
    )
    assert blood_result.returncode == 0, blood_result.stderr.decode(
        "utf-8", errors="replace"
    )
    assert python_result.returncode == 0
    blood_html = _normalize_stream_dashboard(
        blood_dashboard.read_text(encoding="utf-8")
    )
    python_html = _normalize_stream_dashboard(
        python_dashboard.read_text(encoding="utf-8")
    )
    assert blood_html == _expected_stream_dashboard(pcap_name)
    assert python_html == _expected_stream_dashboard(pcap_name)
    assert blood_html == python_html
    blood_body = _normalize_stream_otlp(blood_otlp.read_text(encoding="utf-8"))
    python_body = _normalize_stream_otlp(python_otlp.read_text(encoding="utf-8"))
    assert blood_body == _expected_stream_otlp(pcap_name)
    assert python_body == _expected_stream_otlp(pcap_name)
    assert blood_body == python_body
    assert _normalize_newlines(blood_result.stdout.decode("utf-8")) == (
        _normalize_newlines(python_result.stdout.decode("utf-8"))
    )
    assert "\r\n" not in blood_dashboard.read_text(encoding="utf-8")
    assert "\r\n" not in blood_otlp.read_text(encoding="utf-8")
    assert blood_dashboard.read_text(encoding="utf-8").endswith("</html>\n")
    assert blood_otlp.read_text(encoding="utf-8").endswith("}\n")


def test_blood_cli_stream_scan_exports_with_text_match_python_reference(
    tmp_path, blood_exe
):
    pcap_name = "stream-sample.pcap"
    outputs = {}
    for label in ("blood", "python"):
        outputs[label] = {
            "alerts": tmp_path / f"{label}.alerts.jsonl",
            "prom": tmp_path / f"{label}.prom",
            "html": tmp_path / f"{label}.html",
            "otlp": tmp_path / f"{label}.otlp.json",
        }

    def export_args(label):
        paths = outputs[label]
        return _stream_export_args(
            pcap_name,
            paths["html"],
            paths["otlp"],
            prometheus_path=paths["prom"],
            alerts_path=paths["alerts"],
        )

    blood_result = subprocess.run(
        [str(blood_exe)] + export_args("blood"), cwd=ROOT, capture_output=True
    )
    python_result = subprocess.run(
        [sys.executable, "-m", "firebreak"] + export_args("python"),
        cwd=ROOT,
        capture_output=True,
    )
    assert blood_result.returncode == 0, blood_result.stderr.decode(
        "utf-8", errors="replace"
    )
    assert python_result.returncode == 0
    blood_out = _normalize_newlines(blood_result.stdout.decode("utf-8"))
    python_out = _normalize_newlines(python_result.stdout.decode("utf-8"))
    assert blood_out == python_out == _expected_stream(pcap_name)
    for label in ("blood", "python"):
        paths = outputs[label]
        assert _normalize_newlines(paths["prom"].read_text(encoding="utf-8")) == (
            _expected_stream_prom(pcap_name)
        )
        assert _normalize_stream_dashboard(
            paths["html"].read_text(encoding="utf-8")
        ) == _expected_stream_dashboard(pcap_name)
        assert _normalize_stream_otlp(
            paths["otlp"].read_text(encoding="utf-8")
        ) == _expected_stream_otlp(pcap_name)
    assert outputs["blood"]["alerts"].read_bytes() == (
        outputs["python"]["alerts"].read_bytes()
    )


def test_blood_cli_stream_scan_exports_with_alerts_and_json_match_python(
    tmp_path, blood_exe
):
    pcap_name = "stream-sample.pcap"
    outputs = {}
    for label in ("blood", "python"):
        outputs[label] = {
            "alerts": tmp_path / f"{label}.alerts.jsonl",
            "html": tmp_path / f"{label}.html",
            "otlp": tmp_path / f"{label}.otlp.json",
        }

    def export_args(label):
        paths = outputs[label]
        return _stream_export_args(
            pcap_name,
            paths["html"],
            paths["otlp"],
            alerts_path=paths["alerts"],
            json_output=True,
        )

    blood_result = subprocess.run(
        [str(blood_exe)] + export_args("blood"), cwd=ROOT, capture_output=True
    )
    python_result = subprocess.run(
        [sys.executable, "-m", "firebreak"] + export_args("python"),
        cwd=ROOT,
        capture_output=True,
    )
    assert blood_result.returncode == 0, blood_result.stderr.decode(
        "utf-8", errors="replace"
    )
    assert python_result.returncode == 0
    assert _normalize_newlines(blood_result.stdout.decode("utf-8")) == (
        _normalize_newlines(python_result.stdout.decode("utf-8"))
    )
    for label in ("blood", "python"):
        paths = outputs[label]
        assert _normalize_stream_dashboard(
            paths["html"].read_text(encoding="utf-8")
        ) == _expected_stream_dashboard(pcap_name)
        assert _normalize_stream_otlp(
            paths["otlp"].read_text(encoding="utf-8")
        ) == _expected_stream_otlp(pcap_name)
    assert outputs["blood"]["alerts"].read_bytes() == (
        outputs["python"]["alerts"].read_bytes()
    )


def test_blood_cli_stream_scan_export_errors_match_python(tmp_path, blood_exe):
    signatures = "blood/fixtures/signatures.yaml"
    pcap = "blood/fixtures/stream-sample.pcap"
    missing = str(tmp_path / "missing")
    cases = [
        (
            [
                "stream-scan",
                "--signatures",
                signatures,
                "--dashboard",
                f"{missing}/dash.html",
                pcap,
            ],
            1,
            "cannot write dashboard file",
        ),
        (
            [
                "stream-scan",
                "--signatures",
                signatures,
                "--otlp-file",
                f"{missing}/otlp.json",
                pcap,
            ],
            1,
            "cannot write OTLP file",
        ),
        (["stream-scan", "--signatures", signatures, "--dashboard"], 2, "usage:"),
        (
            [
                "stream-scan",
                "--signatures",
                signatures,
                "--dashboard",
                "--json",
                pcap,
            ],
            2,
            "usage:",
        ),
        (["stream-scan", "--signatures", signatures, "--otlp-file"], 2, "usage:"),
        (
            [
                "stream-scan",
                "--signatures",
                signatures,
                "--otlp-file",
                "-x",
                pcap,
            ],
            2,
            "usage:",
        ),
    ]
    for args, expected_code, fragment in cases:
        blood_result = subprocess.run(
            [str(blood_exe)] + args, cwd=ROOT, capture_output=True
        )
        assert blood_result.returncode == expected_code, args
        assert blood_result.stdout == b"", args
        assert fragment in blood_result.stderr.decode("utf-8", errors="replace"), (
            args,
            blood_result.stderr,
        )
        reference = subprocess.run(
            [sys.executable, "-m", "firebreak"] + args, cwd=ROOT, capture_output=True
        )
        assert reference.returncode == expected_code, args
        assert reference.stdout == b"", args


def test_blood_cli_stream_scan_exports_stop_in_python_order(tmp_path, blood_exe):
    signatures = "blood/fixtures/signatures.yaml"
    pcap = "blood/fixtures/stream-sample.pcap"
    missing = str(tmp_path / "missing")

    def run(args, expected_fragment):
        for cmd in ([str(blood_exe)], [sys.executable, "-m", "firebreak"]):
            result = subprocess.run(cmd + args, cwd=ROOT, capture_output=True)
            assert result.returncode == 1, args
            assert result.stdout == b"", args
            assert expected_fragment in result.stderr.decode("utf-8", errors="replace")

    prom = tmp_path / "prom.txt"
    dash = tmp_path / "dash.html"
    otlp = tmp_path / "otlp.json"
    run(
        [
            "stream-scan",
            "--signatures",
            signatures,
            "--alerts",
            f"{missing}/alerts.jsonl",
            "--prometheus",
            str(prom),
            "--dashboard",
            str(dash),
            "--otlp-file",
            str(otlp),
            pcap,
        ],
        "cannot write alerts file",
    )
    assert not prom.exists()
    assert not dash.exists()
    assert not otlp.exists()

    run(
        [
            "stream-scan",
            "--signatures",
            signatures,
            "--prometheus",
            str(prom),
            "--dashboard",
            f"{missing}/dash.html",
            "--otlp-file",
            str(otlp),
            pcap,
        ],
        "cannot write dashboard file",
    )
    assert prom.exists()
    assert not dash.exists()
    assert not otlp.exists()

    run(
        [
            "stream-scan",
            "--signatures",
            signatures,
            "--prometheus",
            f"{missing}/prom.txt",
            "--dashboard",
            str(dash),
            "--otlp-file",
            str(otlp),
            pcap,
        ],
        "cannot write metrics file",
    )
    assert not dash.exists()
    assert not otlp.exists()


def test_blood_cli_stream_scan_empty_export_paths_are_skipped(
    tmp_path, blood_exe
):
    args = [
        "stream-scan",
        "--signatures",
        "blood/fixtures/signatures.yaml",
        "--prometheus",
        "",
        "--dashboard",
        "",
        "--otlp-file",
        "",
        "blood/fixtures/stream-sample.pcap",
    ]
    blood_result = subprocess.run(
        [str(blood_exe)] + args, cwd=ROOT, capture_output=True
    )
    python_result = subprocess.run(
        [sys.executable, "-m", "firebreak"] + args,
        cwd=ROOT,
        capture_output=True,
    )
    assert blood_result.returncode == 0, blood_result.stderr.decode(
        "utf-8", errors="replace"
    )
    assert python_result.returncode == 0
    blood_out = _normalize_newlines(blood_result.stdout.decode("utf-8"))
    python_out = _normalize_newlines(python_result.stdout.decode("utf-8"))
    assert blood_out == python_out == _expected_stream("stream-sample.pcap")


LIVE_CASES = [
    (
        "sample-us.live",
        ["sample-us.pcap"],
    ),
    (
        "sample-ns-be.live-batches",
        [
            "sample-ns-be.pcap",
            "--batch-size",
            "2",
            "--max-inflight",
            "1",
            "--quarantine-after",
            "3",
        ],
    ),
    (
        "sample-us.live-reload",
        [
            "sample-us.pcap",
            "--batch-size",
            "4",
            "--max-inflight",
            "1",
            "--reload",
            "9=blood/fixtures/reload-rules-b.yaml",
            "--reload",
            "3=blood/fixtures/reload-rules-a.yaml",
            "--reload",
            "12=blood/fixtures/reload-rules-b.yaml",
        ],
    ),
    (
        "scan-empty.live",
        ["scan-empty.pcap"],
    ),
]


def _live_args(case_args, json_output):
    pcap = case_args[0]
    rest = case_args[1:]
    args = [
        "live-apply",
        "--rules",
        "blood/fixtures/rules.yaml",
    ]
    args.extend(rest)
    if json_output:
        args.append("--json")
    args.append("blood/fixtures/" + pcap)
    return args


def _live_expected(name, json_output):
    suffix = ".expected.json" if json_output else ".expected.txt"
    return _normalize_newlines(
        (FIXTURES / (name + suffix)).read_text(encoding="utf-8")
    )


@pytest.mark.parametrize("json_output", [False, True], ids=["text", "json"])
@pytest.mark.parametrize(
    "name,case_args", LIVE_CASES, ids=[case[0] for case in LIVE_CASES]
)
def test_blood_live_fixture_matches_python_reference(
    name, case_args, json_output
):
    args = _live_args(case_args, json_output)
    result = subprocess.run(
        [sys.executable, "-m", "firebreak"] + args,
        cwd=ROOT,
        capture_output=True,
    )
    assert result.returncode == 0, result.stderr.decode("utf-8", errors="replace")
    assert _normalize_newlines(result.stdout.decode("utf-8")) == _live_expected(
        name, json_output
    )


@pytest.mark.parametrize("json_output", [False, True], ids=["text", "json"])
@pytest.mark.parametrize(
    "name,case_args", LIVE_CASES, ids=[case[0] for case in LIVE_CASES]
)
def test_blood_cli_live_matches_python_reference(
    name, case_args, json_output, blood_exe
):
    args = _live_args(case_args, json_output)
    result = subprocess.run(
        [str(blood_exe)] + args,
        cwd=ROOT,
        capture_output=True,
    )
    assert result.returncode == 0, result.stderr.decode("utf-8", errors="replace")
    assert _normalize_newlines(result.stdout.decode("utf-8")) == _live_expected(
        name, json_output
    )
    reference = subprocess.run(
        [sys.executable, "-m", "firebreak"] + args,
        cwd=ROOT,
        capture_output=True,
    )
    assert reference.returncode == 0
    assert _normalize_newlines(result.stdout.decode("utf-8")) == (
        _normalize_newlines(reference.stdout.decode("utf-8"))
    )


def test_blood_cli_live_errors_match_python(blood_exe):
    f = "blood/fixtures/"
    cases = [
        ["live-apply", "--rules", f + "missing.yaml", f + "sample-us.pcap"],
        ["live-apply", "--rules", f + "rules.yaml", f + "missing.pcap"],
        ["live-apply", "--rules", f + "signatures.yaml", f + "sample-us.pcap"],
        ["live-apply", "--rules", f + "rules.yaml", "README.md"],
        [
            "live-apply",
            "--rules",
            f + "rules.yaml",
            "--batch-size",
            "0",
            f + "sample-us.pcap",
        ],
        [
            "live-apply",
            "--rules",
            f + "rules.yaml",
            "--max-inflight",
            "0",
            f + "sample-us.pcap",
        ],
        [
            "live-apply",
            "--rules",
            f + "rules.yaml",
            "--quarantine-after",
            "0",
            f + "sample-us.pcap",
        ],
        [
            "live-apply",
            "--rules",
            f + "rules.yaml",
            "--reload",
            "99=" + f + "reload-rules-a.yaml",
            f + "sample-us.pcap",
        ],
        [
            "live-apply",
            "--rules",
            f + "rules.yaml",
            "--reload",
            "0=" + f + "reload-rules-a.yaml",
            f + "scan-empty.pcap",
        ],
        [
            "live-apply",
            "--rules",
            f + "rules.yaml",
            "--reload",
            "bad",
            f + "sample-us.pcap",
        ],
        ["live-apply", "--rules", "--json", f + "sample-us.pcap"],
        [
            "live-apply",
            "--rules",
            f + "rules.yaml",
            "--engine",
            "bogus",
            f + "sample-us.pcap",
        ],
        [
            "live-apply",
            "--rules",
            f + "rules.yaml",
            "--threads",
            "0",
            f + "sample-us.pcap",
        ],
        [
            "live-apply",
            "--rules",
            f + "rules.yaml",
            "--threads",
            "abc",
            f + "sample-us.pcap",
        ],
        [
            "live-apply",
            "--rules",
            f + "rules.yaml",
            "--bogus",
            f + "sample-us.pcap",
        ],
        [
            "live-apply",
            "--rules",
            f + "rules.yaml",
            f + "sample-us.pcap",
            "extra",
        ],
        ["live-apply", f + "sample-us.pcap"],
        ["live-apply", "--rules", f + "rules.yaml"],
    ]
    for args in cases:
        blood_result = subprocess.run(
            [str(blood_exe)] + args, cwd=ROOT, capture_output=True
        )
        reference = subprocess.run(
            [sys.executable, "-m", "firebreak"] + args,
            cwd=ROOT,
            capture_output=True,
        )
        assert blood_result.returncode == reference.returncode, args
        assert blood_result.stdout == reference.stdout == b"", args
        assert blood_result.stderr != b"", args
        assert reference.stderr != b"", args


def test_blood_cli_live_gpu_engine_is_reported_as_out_of_scope(blood_exe):
    result = subprocess.run(
        [
            str(blood_exe),
            "live-apply",
            "--rules",
            "blood/fixtures/rules.yaml",
            "--engine",
            "gpu",
            "blood/fixtures/sample-us.pcap",
        ],
        cwd=ROOT,
        capture_output=True,
    )
    assert result.returncode == 2
    assert result.stdout == b""
    assert "GPU engine is not available" in result.stderr.decode(
        "utf-8", errors="replace"
    )


LIVE_TELEMETRY_EXPORTS = (
    ("prom", "--prometheus", ".expected.prom", _normalize_newlines),
    ("html", "--dashboard", ".expected.html", _normalize_scan_dashboard),
    ("otlp", "--otlp-file", ".expected.otlp.json", _normalize_scan_otlp),
)


def _live_export_args(
    case_args, prom_path, dashboard_path, otlp_path, json_output=False
):
    pcap = case_args[0]
    rest = case_args[1:]
    args = [
        "live-apply",
        "--rules",
        "blood/fixtures/rules.yaml",
    ]
    args.extend(rest)
    args.extend(
        [
            "--prometheus",
            str(prom_path),
            "--dashboard",
            str(dashboard_path),
            "--otlp-file",
            str(otlp_path),
        ]
    )
    if json_output:
        args.append("--json")
    args.append("blood/fixtures/" + pcap)
    return args


def _live_export_paths(tmp_path, label):
    return {
        "prom": tmp_path / f"{label}.prom",
        "html": tmp_path / f"{label}.html",
        "otlp": tmp_path / f"{label}.otlp.json",
    }


def _live_export_args_for(case_args, paths, json_output=False):
    return _live_export_args(
        case_args,
        paths["prom"],
        paths["html"],
        paths["otlp"],
        json_output=json_output,
    )


@pytest.mark.parametrize(
    "name,case_args", LIVE_CASES, ids=[case[0] for case in LIVE_CASES]
)
def test_blood_cli_live_telemetry_exports_match_python_reference(
    name, case_args, tmp_path, blood_exe
):
    blood_paths = _live_export_paths(tmp_path, "blood")
    python_paths = _live_export_paths(tmp_path, "python")
    blood_result = subprocess.run(
        [str(blood_exe)]
        + _live_export_args_for(case_args, blood_paths),
        cwd=ROOT,
        capture_output=True,
    )
    python_result = subprocess.run(
        [sys.executable, "-m", "firebreak"]
        + _live_export_args_for(case_args, python_paths),
        cwd=ROOT,
        capture_output=True,
    )
    assert blood_result.returncode == 0, blood_result.stderr.decode(
        "utf-8", errors="replace"
    )
    assert python_result.returncode == 0, python_result.stderr.decode(
        "utf-8", errors="replace"
    )
    for kind, _flag, suffix, normalizer in LIVE_TELEMETRY_EXPORTS:
        expected = _normalize_newlines(
            (FIXTURES / (name + suffix)).read_text(encoding="utf-8")
        )
        blood_raw = blood_paths[kind].read_text(encoding="utf-8")
        python_raw = python_paths[kind].read_text(encoding="utf-8")
        assert "\r\n" not in blood_raw
        assert normalizer(blood_raw) == expected
        assert normalizer(python_raw) == expected
        assert normalizer(blood_raw) == normalizer(python_raw)
    assert blood_paths["prom"].read_text(encoding="utf-8").endswith("\n")
    assert blood_paths["html"].read_text(encoding="utf-8").endswith("</html>\n")
    assert blood_paths["otlp"].read_text(encoding="utf-8").endswith("}\n")
    assert _normalize_newlines(blood_result.stdout.decode("utf-8")) == (
        _normalize_newlines(python_result.stdout.decode("utf-8"))
    )


def test_blood_cli_live_all_exports_with_json_match_python_reference(
    tmp_path, blood_exe
):
    case_args = ["sample-us.pcap"]
    results = {}
    paths_by_label = {}
    for label, prefix in (
        ("blood", [str(blood_exe)]),
        ("python", [sys.executable, "-m", "firebreak"]),
    ):
        paths = _live_export_paths(tmp_path, label)
        paths_by_label[label] = paths
        results[label] = subprocess.run(
            prefix
            + _live_export_args_for(case_args, paths, json_output=True),
            cwd=ROOT,
            capture_output=True,
        )
    for label in ("blood", "python"):
        assert results[label].returncode == 0, results[label].stderr.decode(
            "utf-8", errors="replace"
        )
        assert _normalize_newlines(results[label].stdout.decode("utf-8")) == (
            _live_expected("sample-us.live", True)
        )
        paths = paths_by_label[label]
        for kind, _flag, suffix, normalizer in LIVE_TELEMETRY_EXPORTS:
            expected = _normalize_newlines(
                (FIXTURES / ("sample-us.live" + suffix)).read_text(
                    encoding="utf-8"
                )
            )
            assert normalizer(paths[kind].read_text(encoding="utf-8")) == (
                expected
            )


def test_blood_cli_live_export_errors_match_python(tmp_path, blood_exe):
    rules = "blood/fixtures/rules.yaml"
    pcap = "blood/fixtures/sample-us.pcap"
    missing = str(tmp_path / "missing")
    cases = [
        (
            ["live-apply", "--rules", rules, "--prometheus", missing + "/m.prom", pcap],
            1,
            "cannot write metrics file",
        ),
        (
            [
                "live-apply",
                "--rules",
                rules,
                "--dashboard",
                missing + "/dash.html",
                pcap,
            ],
            1,
            "cannot write dashboard file",
        ),
        (
            [
                "live-apply",
                "--rules",
                rules,
                "--otlp-file",
                missing + "/otlp.json",
                pcap,
            ],
            1,
            "cannot write OTLP file",
        ),
        (["live-apply", "--rules", rules, "--prometheus"], 2, "usage:"),
        (
            [
                "live-apply",
                "--rules",
                rules,
                "--prometheus",
                "--json",
                pcap,
            ],
            2,
            "usage:",
        ),
        (["live-apply", "--rules", rules, "--dashboard"], 2, "usage:"),
        (
            [
                "live-apply",
                "--rules",
                rules,
                "--dashboard",
                "--json",
                pcap,
            ],
            2,
            "usage:",
        ),
        (["live-apply", "--rules", rules, "--otlp-file"], 2, "usage:"),
        (
            [
                "live-apply",
                "--rules",
                rules,
                "--otlp-file",
                "--json",
                pcap,
            ],
            2,
            "usage:",
        ),
    ]
    for args, expected_code, fragment in cases:
        blood_result = subprocess.run(
            [str(blood_exe)] + args, cwd=ROOT, capture_output=True
        )
        python_result = subprocess.run(
            [sys.executable, "-m", "firebreak"] + args,
            cwd=ROOT,
            capture_output=True,
        )
        assert blood_result.returncode == expected_code, args
        assert python_result.returncode == expected_code, args
        assert blood_result.stdout == b"", args
        assert python_result.stdout == b"", args
        assert fragment in blood_result.stderr.decode(
            "utf-8", errors="replace"
        ), args
        assert fragment in python_result.stderr.decode(
            "utf-8", errors="replace"
        ), args


def test_blood_cli_live_empty_export_paths_are_skipped_like_python(blood_exe):
    for prefix in ([str(blood_exe)], [sys.executable, "-m", "firebreak"]):
        result = subprocess.run(
            prefix
            + [
                "live-apply",
                "--rules",
                "blood/fixtures/rules.yaml",
                "--prometheus",
                "",
                "--dashboard",
                "",
                "--otlp-file",
                "",
                "blood/fixtures/sample-us.pcap",
            ],
            cwd=ROOT,
            capture_output=True,
        )
        assert result.returncode == 0, result.stderr.decode("utf-8", errors="replace")
        assert _normalize_newlines(result.stdout.decode("utf-8")) == (
            _live_expected("sample-us.live", False)
        )


DPDK_RSS_CASES = [
    ([], "dpdk-rss.default"),
    (["--key-seed", "rotate-2026", "--port", "2"], "dpdk-rss.seed"),
    (
        [
            "--key-seed",
            "steer-2026",
            "--port",
            "3",
            "--rss-hash",
            "ipv4,tcp-ipv4,tcp-ipv6",
            "--rss-caps",
            "ipv4,tcp-ipv4,tcp-ipv6,udp-ipv4",
        ],
        "dpdk-rss.caps",
    ),
    (
        [
            "--rss-key",
            "aa" * 40,
            "--port",
            "1",
            "--rss-hash",
            "ipv4,tcp-ipv4,udp-ipv4",
        ],
        "dpdk-rss.key",
    ),
]


def _run_dpdk_rss(cmd, extra):
    return subprocess.run(
        cmd + ["dpdk-rss"] + extra, cwd=ROOT, capture_output=True
    )


@pytest.mark.parametrize("extra_args,slug", DPDK_RSS_CASES)
@pytest.mark.parametrize("json_output", [False, True], ids=["text", "json"])
def test_blood_cli_dpdk_rss_matches_python_reference_and_golden(
    extra_args, slug, json_output, blood_exe
):
    suffix = ".json.expected.json" if json_output else ".text.expected.txt"
    extra = extra_args + (["--json"] if json_output else [])
    expected = _normalize_newlines(
        (FIXTURES / (slug + suffix)).read_text(encoding="utf-8")
    )
    outputs = []
    for cmd in ([sys.executable, "-m", "firebreak"], [str(blood_exe)]):
        result = _run_dpdk_rss(cmd, extra)
        assert result.returncode == 0, result.stderr.decode("utf-8", errors="replace")
        outputs.append(_normalize_newlines(result.stdout.decode("utf-8")))
    assert outputs[0] == outputs[1] == expected


@pytest.mark.parametrize(
    "extra",
    [
        ["--port=7", "--json"],
        ["--port", "+3"],
        ["--port", "-0"],
        ["--rss-key", " ".join(["aa"] * 40), "--json"],
        ["--rss-key", ":".join(["AA"] * 40), "--json"],
        ["--rss-key", "aa".join([" "] * 40) + "aa", "--json"],
        ["--rss-hash", " tcp-ipv4 , udp-ipv4 ", "--json"],
        ["--rss-hash", "IPv4,Frag_IPv4"],
        ["--rss-hash", "ipv4,tcp_ipv4,ipv6,other-ipv6"],
        [
            "--rss-hash",
            "tcp-ipv4",
            "--rss-caps",
            "tcp-ipv4,ipv6,other-ipv6",
            "--json",
        ],
        ["--rss-hash=tcp-ipv4,udp-ipv4", "--json"],
        ["--key-seed=rotate-2026", "--json"],
        ["--rss-caps=tcp-ipv4,udp-ipv4", "--port", "31"],
    ],
)
def test_blood_cli_dpdk_rss_flag_forms_match_python(extra, blood_exe):
    outputs = []
    for cmd in ([sys.executable, "-m", "firebreak"], [str(blood_exe)]):
        result = _run_dpdk_rss(cmd, extra)
        assert result.returncode == 0, result.stderr.decode("utf-8", errors="replace")
        outputs.append(_normalize_newlines(result.stdout.decode("utf-8")))
    assert outputs[0] == outputs[1]


DPDK_RSS_ERRORS = [
    (["--rss-key", "none"], b"40-byte hex RSS key"),
    (["--rss-key", "zz"], b"40-byte hex RSS key"),
    (["--rss-key", "aa"], b"40-byte hex RSS key"),
    (["--rss-key", "aa" * 40 + "a"], b"40-byte hex RSS key"),
    (["--rss-key="], b"40-byte hex RSS key"),
    (["--rss-hash", "none"], b"at least one hash function"),
    (["--rss-hash="], b"at least one hash function"),
    (["--rss-caps="], b"not supported by the port"),
    (["--rss-hash", "tcp-ipv4", "--rss-caps", "ipv4"], b"not supported by the port"),
    (["--rss-hash", "tcp-ipv4", "--rss-caps", "none"], b"not supported by the port"),
    (["--rss-hash", "tcp-ipv4,"], b"empty flag"),
    (["--rss-hash", "bogus"], b"unknown flag"),
    (["--rss-caps", "bogus"], b"unknown flag"),
    (["--port", "32"], b"port_id must be below 32"),
    (["--port", "-1"], b"non-negative integer"),
    (["--port", "abc"], b"non-negative integer"),
    (["--port=abc"], b"non-negative integer"),
    (["--port="], b"non-negative integer"),
    (["--key-seed", ""], b"seed must be a non-empty string"),
    (["--key-seed="], b"seed must be a non-empty string"),
    (["--rss-key", "aa" * 40, "--key-seed", "x"], b"not allowed with"),
    (["--key-seed", "x", "--rss-key", "aa" * 40], b"not allowed with"),
    (["--random-key", "--rss-key", "aa" * 40], b"not allowed with"),
    (["--key-seed", "x", "--random-key"], b"not allowed with"),
    (["--bogus"], b"usage:"),
    (["--port"], b"usage:"),
    (["--rss-hash"], b"usage:"),
    (["--rss-key"], b"usage:"),
    (["--key-seed"], b"usage:"),
    (["extra"], b"usage:"),
]


@pytest.mark.parametrize("extra,fragment", DPDK_RSS_ERRORS)
def test_blood_cli_dpdk_rss_errors_match_python_exit_code(
    extra, fragment, blood_exe
):
    for cmd in ([sys.executable, "-m", "firebreak"], [str(blood_exe)]):
        result = _run_dpdk_rss(cmd, extra)
        assert result.returncode == 2, (extra, result.stderr)
        assert result.stdout == b"", extra
        assert fragment in result.stderr, (extra, result.stderr)


def test_blood_cli_dpdk_rss_random_key_matches_python_shape(blood_exe):
    normalized_docs = []
    for cmd in ([sys.executable, "-m", "firebreak"], [str(blood_exe)]):
        seen = set()
        for _ in range(2):
            result = _run_dpdk_rss(cmd, ["--random-key", "--json"])
            assert result.returncode == 0, result.stderr.decode(
                "utf-8", errors="replace"
            )
            doc = json.loads(result.stdout.decode("utf-8"))
            key = doc["rss_key_hex"]
            assert len(key) == 80
            assert all(c in "0123456789abcdef" for c in key)
            assert doc["rss_key_len"] == 40
            assert doc["step"]["arguments"]["rss_key_hex"] == key
            assert doc["steps"][0]["arguments"]["rss_key_hex"] == key
            seen.add(key)
            normalized_docs.append(
                json.loads(json.dumps(doc).replace(key, "<key>"))
            )
        assert len(seen) == 2
    assert normalized_docs[0] == normalized_docs[1]
    assert normalized_docs[2] == normalized_docs[3]
    assert normalized_docs[0] == normalized_docs[2]


XDP_CONFIG_CASES = [
    ("xdp-config.default", []),
    (
        "xdp-config.shared-txmeta",
        [
            "--ifindex",
            "2",
            "--queue",
            "1",
            "--chunk-size",
            "4096",
            "--chunks",
            "512",
            "--rx-ring-size",
            "256",
            "--tx-ring-size",
            "64",
            "--headroom",
            "64",
            "--umem-addr",
            "8192",
            "--page-size",
            "8192",
            "--bind-flags",
            "shared-umem,sg",
            "--shared-umem-fd",
            "7",
            "--umem-flags",
            "tx-metadata",
            "--tx-metadata-len",
            "32",
        ],
    ),
    ("xdp-config.v1", ["--ifindex", "3", "--umem-reg-version", "1"]),
]


@pytest.mark.parametrize("json_output", [False, True], ids=["text", "json"])
@pytest.mark.parametrize(
    "name,case_args", XDP_CONFIG_CASES, ids=[case[0] for case in XDP_CONFIG_CASES]
)
def test_blood_cli_xdp_config_matches_python_reference(
    name, case_args, json_output, blood_exe
):
    args = ["xdp-config"] + case_args + (["--json"] if json_output else [])
    suffix = "json.expected.json" if json_output else "text.expected.txt"
    golden = _normalize_newlines(
        (FIXTURES / f"{name}.{suffix}").read_text(encoding="utf-8")
    )
    result = subprocess.run([str(blood_exe)] + args, cwd=ROOT, capture_output=True)
    assert result.returncode == 0, result.stderr.decode("utf-8", errors="replace")
    assert _normalize_newlines(result.stdout.decode("utf-8")) == golden
    reference = subprocess.run(
        [sys.executable, "-m", "firebreak"] + args, cwd=ROOT, capture_output=True
    )
    assert reference.returncode == 0
    assert _normalize_newlines(result.stdout.decode("utf-8")) == (
        _normalize_newlines(reference.stdout.decode("utf-8"))
    )


def test_blood_cli_xdp_config_equals_form_matches_python(blood_exe):
    args = [
        "xdp-config",
        "--ifindex=4",
        "--queue=2",
        "--chunk-size=4096",
        "--chunks=8",
        "--bind-flags=copy,need-wakeup",
        "--umem-flags=none",
        "--json",
    ]
    blood_result = subprocess.run(
        [str(blood_exe)] + args, cwd=ROOT, capture_output=True
    )
    assert blood_result.returncode == 0, blood_result.stderr.decode(
        "utf-8", errors="replace"
    )
    reference = subprocess.run(
        [sys.executable, "-m", "firebreak"] + args, cwd=ROOT, capture_output=True
    )
    assert reference.returncode == 0
    assert _normalize_newlines(blood_result.stdout.decode("utf-8")) == (
        _normalize_newlines(reference.stdout.decode("utf-8"))
    )


def test_blood_cli_xdp_config_errors_match_python(blood_exe):
    cases = [
        ["--ifindex", "0"],
        ["--ifindex", "4294967296"],
        ["--queue", "-1"],
        ["--chunk-size", "1024"],
        ["--chunk-size", "3000"],
        ["--page-size", "1024"],
        ["--chunks", "0"],
        ["--headroom", "2048"],
        ["--umem-addr", "1"],
        ["--rx-ring-size", "48"],
        ["--bind-flags", "copy,zerocopy"],
        ["--bind-flags", "bogus"],
        ["--bind-flags", "shared-umem"],
        ["--shared-umem-fd", "7"],
        ["--umem-flags", "bogus"],
        ["--umem-flags", "tx-metadata"],
        ["--tx-metadata-len", "32"],
        ["--umem-reg-version", "3"],
        ["--ifindex"],
        ["--bogus"],
    ]
    for case in cases:
        args = ["xdp-config"] + case
        blood_result = subprocess.run(
            [str(blood_exe)] + args, cwd=ROOT, capture_output=True
        )
        reference = subprocess.run(
            [sys.executable, "-m", "firebreak"] + args, cwd=ROOT, capture_output=True
        )
        assert blood_result.returncode == reference.returncode == 2, case
        assert blood_result.stdout == reference.stdout == b"", case
        assert blood_result.stderr != b"", case
        ref_lines = (
            reference.stderr.decode("utf-8", errors="replace").strip().splitlines()
        )
        reason = ref_lines[-1].split("error: ", 1)[-1]
        if reason.startswith("argument "):
            reason = reason.split(": ", 1)[1]
        if "unrecognized arguments" not in reason:
            assert reason in blood_result.stderr.decode(
                "utf-8", errors="replace"
            ), (case, reason)


def _dpdk_stats_cases():
    from firebreak.dpdkstats import EthLink, EthStats, pack_eth_link, pack_eth_stats

    stats_a = EthStats(
        ipackets=100,
        opackets=90,
        ibytes=6400,
        obytes=5760,
        imissed=3,
        ierrors=2,
        oerrors=1,
        rx_nombuf=4,
        q_ipackets=(10, 20, 0, 5) + (0,) * 12,
        q_opackets=(20, 40, 0, 10) + (0,) * 12,
        q_ibytes=(1000, 2000, 0, 500) + (0,) * 12,
        q_obytes=(2000, 4000, 0, 1000) + (0,) * 12,
        q_errors=(0, 0, 1) + (0,) * 13,
    )
    stats_small = EthStats(
        ipackets=2,
        opackets=1,
        ibytes=128,
        obytes=64,
    )
    link_up = EthLink(speed=10000, duplex="full", autoneg=True, up=True)
    link_degraded = EthLink(speed=1000, duplex="half", autoneg=True, up=True)
    link_down = EthLink(speed=0, duplex="half", autoneg=False, up=False)
    a = pack_eth_stats(stats_a).hex()
    small = pack_eth_stats(stats_small).hex()
    lu = pack_eth_link(link_up).hex()
    lg = pack_eth_link(link_degraded).hex()
    ld = pack_eth_link(link_down).hex()
    return [
        ("default", []),
        ("plan", ["--port", "3", "--reset-stats", "--link-nowait"]),
        (
            "snapshot",
            [
                "--stats-hex",
                a,
                "--stats-prev-hex",
                small,
                "--link-hex",
                lu,
                "--expected-speed",
                "10000",
                "--require-full-duplex",
            ],
        ),
        (
            "degraded",
            [
                "--stats-hex",
                a,
                "--link-hex",
                lg,
                "--expected-speed",
                "10000",
                "--require-full-duplex",
            ],
        ),
        ("down", ["--link-hex", ld]),
    ]


DPDK_STATS_CASES = _dpdk_stats_cases()


@pytest.mark.parametrize("json_output", [False, True], ids=["text", "json"])
@pytest.mark.parametrize(
    "name,case_args", DPDK_STATS_CASES, ids=[case[0] for case in DPDK_STATS_CASES]
)
def test_blood_cli_dpdk_stats_matches_python_reference_and_golden(
    name, case_args, json_output, blood_exe
):
    args = ["dpdk-stats"] + case_args + (["--json"] if json_output else [])
    suffix = "json.expected.json" if json_output else "text.expected.txt"
    golden = _normalize_newlines(
        (FIXTURES / f"dpdk-stats.{name}.{suffix}").read_text(encoding="utf-8")
    )
    result = subprocess.run([str(blood_exe)] + args, cwd=ROOT, capture_output=True)
    assert result.returncode == 0, result.stderr.decode("utf-8", errors="replace")
    assert _normalize_newlines(result.stdout.decode("utf-8")) == golden
    reference = subprocess.run(
        [sys.executable, "-m", "firebreak"] + args, cwd=ROOT, capture_output=True
    )
    assert reference.returncode == 0
    assert _normalize_newlines(result.stdout.decode("utf-8")) == (
        _normalize_newlines(reference.stdout.decode("utf-8"))
    )


def test_blood_cli_dpdk_stats_equals_form_matches_python(blood_exe):
    from firebreak.dpdkstats import EthLink, EthStats, pack_eth_link, pack_eth_stats

    stats = EthStats(ipackets=9, opackets=4, q_ipackets=(1, 2) + (0,) * 14)
    link = EthLink(speed=25000, duplex="full", autoneg=True, up=True)
    args = [
        "dpdk-stats",
        "--port=5",
        "--stats-hex=" + pack_eth_stats(stats).hex(),
        "--link-hex=" + pack_eth_link(link).hex(),
        "--expected-speed=25000",
        "--reset-stats",
        "--link-nowait",
        "--require-full-duplex",
        "--json",
    ]
    blood_result = subprocess.run(
        [str(blood_exe)] + args, cwd=ROOT, capture_output=True
    )
    assert blood_result.returncode == 0, blood_result.stderr.decode(
        "utf-8", errors="replace"
    )
    reference = subprocess.run(
        [sys.executable, "-m", "firebreak"] + args, cwd=ROOT, capture_output=True
    )
    assert reference.returncode == 0
    assert _normalize_newlines(blood_result.stdout.decode("utf-8")) == (
        _normalize_newlines(reference.stdout.decode("utf-8"))
    )


def test_blood_cli_dpdk_stats_errors_match_python(blood_exe):
    from firebreak.dpdkstats import EthStats, pack_eth_stats

    stats_a = EthStats(ipackets=100, q_ipackets=(10,) + (0,) * 15)
    stats_small = EthStats(ipackets=2)
    a_hex = pack_eth_stats(stats_a).hex()
    small_hex = pack_eth_stats(stats_small).hex()
    cases = [
        ["--port", "99"],
        ["--port", "-1"],
        ["--port", "abc"],
        ["--port"],
        ["--stats-hex", "zz"],
        ["--stats-hex", "a"],
        ["--stats-hex", "00"],
        ["--stats-prev-hex", "a"],
        ["--link-hex", "0000000000"],
        ["--link-hex", "0000000000ff"],
        ["--link-hex", "0000000001"],
        ["--link-hex", "0300000008"],
        ["--link-hex", "0000000000000000", "--expected-speed", "0"],
        ["--link-hex", "0000000000000000", "--expected-speed", "3000"],
        ["--link-hex", "0000000000000000", "--expected-speed", "abc"],
        ["--stats-prev-hex", small_hex],
        ["--expected-speed", "10000"],
        ["--require-full-duplex"],
        ["--stats-hex", small_hex, "--stats-prev-hex", a_hex],
        ["--stats-hex", small_hex, "--stats-prev-hex", a_hex, "--json"],
        ["--bogus"],
        ["--stats-hex"],
    ]
    for case in cases:
        args = ["dpdk-stats"] + case
        blood_result = subprocess.run(
            [str(blood_exe)] + args, cwd=ROOT, capture_output=True
        )
        reference = subprocess.run(
            [sys.executable, "-m", "firebreak"] + args, cwd=ROOT, capture_output=True
        )
        assert blood_result.returncode == reference.returncode == 2, case
        assert blood_result.stdout == reference.stdout == b"", case
        assert blood_result.stderr != b"", case
        ref_lines = (
            reference.stderr.decode("utf-8", errors="replace").strip().splitlines()
        )
        reason = ref_lines[-1].split("error: ", 1)[-1]
        if reason.startswith("argument "):
            reason = reason.split(": ", 1)[1]
        if "unrecognized arguments" in reason or "expected one argument" in reason:
            continue
        assert reason in blood_result.stderr.decode(
            "utf-8", errors="replace"
        ), (case, reason)


XDP_PROGRAM_CASES = [
    ("xdp-program.default", []),
    (
        "xdp-program.custom",
        ["--map-fd", "7", "--map-slots", "64", "--generation", "9"],
    ),
    (
        "xdp-program.single",
        ["--map-fd", "0", "--map-slots", "1", "--generation", "1"],
    ),
]


@pytest.mark.parametrize("json_output", [False, True], ids=["text", "json"])
@pytest.mark.parametrize(
    "name,case_args",
    XDP_PROGRAM_CASES,
    ids=[case[0] for case in XDP_PROGRAM_CASES],
)
def test_blood_cli_xdp_program_matches_python_reference(
    name, case_args, json_output, blood_exe
):
    args = ["xdp-program"] + case_args + (["--json"] if json_output else [])
    suffix = "json.expected.json" if json_output else "text.expected.txt"
    golden = _normalize_newlines(
        (FIXTURES / f"{name}.{suffix}").read_text(encoding="utf-8")
    )
    result = subprocess.run([str(blood_exe)] + args, cwd=ROOT, capture_output=True)
    assert result.returncode == 0, result.stderr.decode("utf-8", errors="replace")
    assert _normalize_newlines(result.stdout.decode("utf-8")) == golden
    reference = subprocess.run(
        [sys.executable, "-m", "firebreak"] + args, cwd=ROOT, capture_output=True
    )
    assert reference.returncode == 0
    assert _normalize_newlines(result.stdout.decode("utf-8")) == (
        _normalize_newlines(reference.stdout.decode("utf-8"))
    )


def test_blood_cli_xdp_program_equals_form_matches_python(blood_exe):
    args = [
        "xdp-program",
        "--map-fd=7",
        "--map-slots=64",
        "--generation=9",
        "--json",
    ]
    blood_result = subprocess.run(
        [str(blood_exe)] + args, cwd=ROOT, capture_output=True
    )
    assert blood_result.returncode == 0, blood_result.stderr.decode(
        "utf-8", errors="replace"
    )
    reference = subprocess.run(
        [sys.executable, "-m", "firebreak"] + args, cwd=ROOT, capture_output=True
    )
    assert reference.returncode == 0
    assert _normalize_newlines(blood_result.stdout.decode("utf-8")) == (
        _normalize_newlines(reference.stdout.decode("utf-8"))
    )


@pytest.mark.parametrize("json_output", [False, True], ids=["text", "json"])
def test_blood_cli_xdp_program_output_file_matches_python(
    json_output, tmp_path, blood_exe
):
    expected = (FIXTURES / "xdp-program.bpf").read_bytes()
    outputs = {}
    for label, prefix in (
        ("blood", [str(blood_exe)]),
        ("python", [sys.executable, "-m", "firebreak"]),
    ):
        out_path = tmp_path / f"{label}.bpf"
        args = [
            "xdp-program",
            "--map-fd",
            "3",
            "--map-slots",
            "8",
            "--generation",
            "2",
            "--output",
            str(out_path),
        ]
        if json_output:
            args.append("--json")
        result = subprocess.run(prefix + args, cwd=ROOT, capture_output=True)
        assert result.returncode == 0, result.stderr.decode("utf-8", errors="replace")
        assert out_path.read_bytes() == expected
        text = _normalize_newlines(result.stdout.decode("utf-8"))
        text = text.replace(str(out_path).replace("\\", "\\\\"), "<out>")
        text = text.replace(str(out_path), "<out>")
        outputs[label] = text
    assert outputs["blood"] == outputs["python"]
    if json_output:
        assert '"output": "<out>"' in outputs["blood"]
    else:
        assert "Program written to" in outputs["blood"]


def test_blood_cli_xdp_program_errors_match_python(blood_exe, tmp_path):
    cases = [
        ["--map-slots", "3"],
        ["--map-slots", "0"],
        ["--map-slots", "-3"],
        ["--map-fd", "-1"],
        ["--map-fd", "2147483648"],
        ["--map-fd", "abc"],
        ["--generation", "-1"],
        ["--generation", "2147483648"],
        ["--map-fd"],
        ["--output"],
        ["--bogus"],
    ]
    for case in cases:
        args = ["xdp-program"] + case
        blood_result = subprocess.run(
            [str(blood_exe)] + args, cwd=ROOT, capture_output=True
        )
        reference = subprocess.run(
            [sys.executable, "-m", "firebreak"] + args, cwd=ROOT, capture_output=True
        )
        assert blood_result.returncode == reference.returncode == 2, case
        assert blood_result.stdout == reference.stdout == b"", case
        assert blood_result.stderr != b"", case
        ref_lines = (
            reference.stderr.decode("utf-8", errors="replace").strip().splitlines()
        )
        reason = ref_lines[-1].split("error: ", 1)[-1]
        if reason.startswith("argument "):
            reason = reason.split(": ", 1)[1]
        if "unrecognized arguments" not in reason:
            assert reason in blood_result.stderr.decode(
                "utf-8", errors="replace"
            ), (case, reason)
    bad_out = tmp_path / "missing-dir" / "x.bpf"
    args = ["xdp-program", "--output", str(bad_out)]
    blood_result = subprocess.run(
        [str(blood_exe)] + args, cwd=ROOT, capture_output=True
    )
    reference = subprocess.run(
        [sys.executable, "-m", "firebreak"] + args, cwd=ROOT, capture_output=True
    )
    assert blood_result.returncode == reference.returncode == 1
    assert blood_result.stdout == b""
    assert "cannot write program file" in blood_result.stderr.decode(
        "utf-8", errors="replace"
    )


INGEST_CASES = [
    (
        "sample-us.ingest",
        ["sample-us.pcap", "--batch-size", "4", "--ring-capacity", "8"],
    ),
    (
        "sample-ns-be.ingest-batches",
        [
            "sample-ns-be.pcap",
            "--batch-size",
            "2",
            "--ring-capacity",
            "3",
            "--max-inflight",
            "1",
            "--quarantine-after",
            "3",
        ],
    ),
    ("scan-empty.ingest", ["scan-empty.pcap"]),
]


def _ingest_args(case_args, json_output):
    pcap = case_args[0]
    rest = case_args[1:]
    args = ["ingest", "--rules", "blood/fixtures/rules.yaml"]
    args.extend(rest)
    if json_output:
        args.append("--json")
    args.append("blood/fixtures/" + pcap)
    return args


def _ingest_expected(name, json_output):
    suffix = ".expected.json" if json_output else ".expected.txt"
    return _normalize_newlines(
        (FIXTURES / (name + suffix)).read_text(encoding="utf-8")
    )


@pytest.mark.parametrize("json_output", [False, True], ids=["text", "json"])
@pytest.mark.parametrize(
    "name,case_args", INGEST_CASES, ids=[case[0] for case in INGEST_CASES]
)
def test_blood_ingest_fixture_matches_python_reference(
    name, case_args, json_output
):
    args = _ingest_args(case_args, json_output)
    result = subprocess.run(
        [sys.executable, "-m", "firebreak"] + args,
        cwd=ROOT,
        capture_output=True,
    )
    assert result.returncode == 0, result.stderr.decode("utf-8", errors="replace")
    assert _normalize_newlines(result.stdout.decode("utf-8")) == (
        _ingest_expected(name, json_output)
    )


@pytest.mark.parametrize("json_output", [False, True], ids=["text", "json"])
@pytest.mark.parametrize(
    "name,case_args", INGEST_CASES, ids=[case[0] for case in INGEST_CASES]
)
def test_blood_cli_ingest_matches_python_reference(
    name, case_args, json_output, blood_exe
):
    args = _ingest_args(case_args, json_output)
    result = subprocess.run(
        [str(blood_exe)] + args, cwd=ROOT, capture_output=True
    )
    assert result.returncode == 0, result.stderr.decode("utf-8", errors="replace")
    assert _normalize_newlines(result.stdout.decode("utf-8")) == (
        _ingest_expected(name, json_output)
    )
    reference = subprocess.run(
        [sys.executable, "-m", "firebreak"] + args,
        cwd=ROOT,
        capture_output=True,
    )
    assert reference.returncode == 0
    assert _normalize_newlines(result.stdout.decode("utf-8")) == (
        _normalize_newlines(reference.stdout.decode("utf-8"))
    )


def test_blood_cli_ingest_errors_match_python(blood_exe):
    f = "blood/fixtures/"
    cases = [
        ["ingest", "--rules", f + "missing.yaml", f + "sample-us.pcap"],
        ["ingest", "--rules", f + "rules.yaml", f + "missing.pcap"],
        ["ingest", "--rules", f + "signatures.yaml", f + "sample-us.pcap"],
        ["ingest", "--rules", f + "rules.yaml", "README.md"],
        [
            "ingest",
            "--rules",
            f + "rules.yaml",
            "--batch-size",
            "0",
            f + "sample-us.pcap",
        ],
        [
            "ingest",
            "--rules",
            f + "rules.yaml",
            "--ring-capacity",
            "0",
            f + "sample-us.pcap",
        ],
        [
            "ingest",
            "--rules",
            f + "rules.yaml",
            "--max-inflight",
            "0",
            f + "sample-us.pcap",
        ],
        [
            "ingest",
            "--rules",
            f + "rules.yaml",
            "--quarantine-after",
            "0",
            f + "sample-us.pcap",
        ],
        [
            "ingest",
            "--rules",
            f + "rules.yaml",
            "--batch-size",
            "abc",
            f + "sample-us.pcap",
        ],
        [
            "ingest",
            "--rules",
            f + "rules.yaml",
            "--engine",
            "bogus",
            f + "sample-us.pcap",
        ],
        [
            "ingest",
            "--rules",
            f + "rules.yaml",
            "--pipeline",
            "bogus",
            f + "sample-us.pcap",
        ],
        [
            "ingest",
            "--rules",
            f + "rules.yaml",
            "--threads",
            "0",
            f + "sample-us.pcap",
        ],
        [
            "ingest",
            "--rules",
            f + "rules.yaml",
            "--threads",
            "abc",
            f + "sample-us.pcap",
        ],
        [
            "ingest",
            "--rules",
            f + "rules.yaml",
            "--serve-seconds",
            "1",
            f + "sample-us.pcap",
        ],
        [
            "ingest",
            "--rules",
            f + "rules.yaml",
            "--bogus",
            f + "sample-us.pcap",
        ],
        [
            "ingest",
            "--rules",
            f + "rules.yaml",
            f + "sample-us.pcap",
            "extra",
        ],
        ["ingest", "--rules", "--json", f + "sample-us.pcap"],
        ["ingest", f + "sample-us.pcap"],
        ["ingest", "--rules", f + "rules.yaml"],
    ]
    for args in cases:
        blood_result = subprocess.run(
            [str(blood_exe)] + args, cwd=ROOT, capture_output=True
        )
        reference = subprocess.run(
            [sys.executable, "-m", "firebreak"] + args,
            cwd=ROOT,
            capture_output=True,
        )
        assert blood_result.returncode == reference.returncode, args
        assert blood_result.stdout == reference.stdout == b"", args
        assert blood_result.stderr != b"", args
        assert reference.stderr != b"", args


@pytest.mark.parametrize(
    "flag,expected_code,fragment",
    [
        (
            ["--engine", "gpu"],
            2,
            "GPU engine is not available in the Blood port",
        ),
    ],
    ids=["gpu-engine"],
)
def test_blood_cli_ingest_out_of_scope_modes_are_reported(
    flag, expected_code, fragment, blood_exe
):
    result = subprocess.run(
        [
            str(blood_exe),
            "ingest",
            "--rules",
            "blood/fixtures/rules.yaml",
        ]
        + flag
        + ["blood/fixtures/sample-us.pcap"],
        cwd=ROOT,
        capture_output=True,
    )
    assert result.returncode == expected_code
    assert result.stdout == b""
    assert fragment in result.stderr.decode("utf-8", errors="replace")


THREADED_DYNAMIC_FIELDS = frozenset(
    {"producer_waits", "consumer_waits", "idle_polls", "ring_peak_occupancy"}
)
_THREADED_LINE_RE = re.compile(
    r"Threaded: producer waited \d+ times, consumer waited \d+ times, idle polls \d+"
)
_PEAK_OCCUPANCY_RE = re.compile(r"peak occupancy \d+")


def _threaded_args(case_args, json_output=False):
    pcap = case_args[0]
    rest = case_args[1:]
    args = ["ingest", "--rules", "blood/fixtures/rules.yaml", "--pipeline", "threaded"]
    args.extend(rest)
    if json_output:
        args.append("--json")
    args.append("blood/fixtures/" + pcap)
    return args


def _threaded_export_args(case_args, paths):
    args = _threaded_args(case_args)
    for kind, flag, _suffix, _norm in INGEST_TELEMETRY_EXPORTS:
        args.extend([flag, str(paths[kind])])
    return args


def _normalize_threaded_text(text):
    text = _normalize_newlines(text)
    text = _THREADED_LINE_RE.sub(
        "Threaded: producer waited N times, consumer waited N times, idle polls N",
        text,
    )
    return _PEAK_OCCUPANCY_RE.sub("peak occupancy N", text)


def _parse_prometheus_entries(text):
    entries = []
    for line in _normalize_newlines(text).splitlines():
        if not line or line.startswith("#"):
            continue
        key, value = line.rsplit(" ", 1)
        entries.append((key, value))
    return entries


@pytest.mark.parametrize("json_output", [False, True], ids=["text", "json"])
@pytest.mark.parametrize(
    "name,case_args", INGEST_CASES, ids=[case[0] for case in INGEST_CASES]
)
def test_blood_cli_ingest_threaded_matches_python_reference(
    name, case_args, json_output, blood_exe
):
    args = _threaded_args(case_args, json_output)
    blood_result = subprocess.run(
        [str(blood_exe)] + args, cwd=ROOT, capture_output=True
    )
    python_result = subprocess.run(
        [sys.executable, "-m", "firebreak"] + args,
        cwd=ROOT,
        capture_output=True,
    )
    assert blood_result.returncode == 0, blood_result.stderr.decode(
        "utf-8", errors="replace"
    )
    assert python_result.returncode == 0, python_result.stderr.decode(
        "utf-8", errors="replace"
    )
    blood_out = blood_result.stdout.decode("utf-8")
    python_out = python_result.stdout.decode("utf-8")
    if json_output:
        blood_doc = json.loads(blood_out)
        python_doc = json.loads(python_out)
        assert list(blood_doc) == list(python_doc)
        assert blood_doc["pipeline"] == "threaded"
        assert blood_doc["threaded"] is True
        assert blood_doc["stopped_early"] is False
        assert blood_doc["remaining_ring"] == 0
        for field in THREADED_DYNAMIC_FIELDS:
            assert isinstance(blood_doc[field], int), field
            assert isinstance(python_doc[field], int), field
        for key in python_doc:
            if key in THREADED_DYNAMIC_FIELDS:
                continue
            assert blood_doc[key] == python_doc[key], key
    else:
        assert _normalize_threaded_text(blood_out) == _normalize_threaded_text(
            python_out
        )
        assert "Threaded: producer waited " in blood_out
        assert blood_out.count("Threaded: ") == 1


def test_blood_cli_ingest_threaded_matches_serial_decisions(blood_exe):
    case_args = ["sample-us.pcap", "--batch-size", "4", "--ring-capacity", "8"]
    serial_result = subprocess.run(
        [str(blood_exe)] + _ingest_args(case_args, True),
        cwd=ROOT,
        capture_output=True,
    )
    threaded_result = subprocess.run(
        [str(blood_exe)] + _threaded_args(case_args, True),
        cwd=ROOT,
        capture_output=True,
    )
    assert serial_result.returncode == 0, serial_result.stderr.decode(
        "utf-8", errors="replace"
    )
    assert threaded_result.returncode == 0, threaded_result.stderr.decode(
        "utf-8", errors="replace"
    )
    serial_doc = json.loads(serial_result.stdout.decode("utf-8"))
    threaded_doc = json.loads(threaded_result.stdout.decode("utf-8"))
    assert "threaded" not in serial_doc
    assert threaded_doc["threaded"] is True
    assert threaded_doc["pipeline"] == "threaded"
    assert threaded_doc["decisions"] == serial_doc["decisions"]
    for key in serial_doc:
        if key == "pipeline" or key in THREADED_DYNAMIC_FIELDS:
            continue
        if key in ("live_backpressure_retries", "backpressure_events"):
            # The threaded pipeline only submits when the consumer pops a
            # batch, so the serial and threaded runs can drain at different
            # points; each mode is compared against its Python reference.
            continue
        assert threaded_doc[key] == serial_doc[key], key


def test_blood_cli_ingest_threaded_telemetry_matches_python_reference(
    tmp_path, blood_exe
):
    case_args = ["sample-us.pcap", "--batch-size", "4", "--ring-capacity", "8"]
    outputs = {}
    for label, prefix in (
        ("blood", [str(blood_exe)]),
        ("python", [sys.executable, "-m", "firebreak"]),
    ):
        paths = _ingest_export_paths(tmp_path, label)
        result = subprocess.run(
            prefix + _threaded_export_args(case_args, paths),
            cwd=ROOT,
            capture_output=True,
        )
        assert result.returncode == 0, result.stderr.decode(
            "utf-8", errors="replace"
        )
        outputs[label] = {
            kind: paths[kind].read_text(encoding="utf-8")
            for kind in ("prom", "html", "otlp")
        }
    blood_prom = outputs["blood"]["prom"]
    python_prom = outputs["python"]["prom"]
    assert [
        line for line in _normalize_newlines(blood_prom).splitlines() if line.startswith("#")
    ] == [
        line for line in _normalize_newlines(python_prom).splitlines() if line.startswith("#")
    ]
    blood_entries = _parse_prometheus_entries(blood_prom)
    python_entries = _parse_prometheus_entries(python_prom)
    assert [key for key, _value in blood_entries] == [
        key for key, _value in python_entries
    ]
    assert len(blood_entries) == 44
    for (b_key, b_val), (_p_key, p_val) in zip(blood_entries, python_entries):
        if any(name in b_key for name in THREADED_DYNAMIC_FIELDS):
            assert b_val.isdigit() and p_val.isdigit(), b_key
        else:
            assert b_val == p_val, b_key
    for label in ("blood", "python"):
        html = outputs[label]["html"]
        otlp = outputs[label]["otlp"]
        for name in (
            "producer_waits_total",
            "consumer_waits_total",
            "idle_polls_total",
            "stopped_early",
            "remaining_ring",
        ):
            assert name in html, (label, name)
            assert name in otlp, (label, name)


def test_blood_cli_ingest_threaded_invalid_pipeline_matches_python(blood_exe):
    args = [
        "ingest",
        "--rules",
        "blood/fixtures/rules.yaml",
        "--pipeline",
        "bogus",
        "blood/fixtures/sample-us.pcap",
    ]
    blood_result = subprocess.run(
        [str(blood_exe)] + args, cwd=ROOT, capture_output=True
    )
    python_result = subprocess.run(
        [sys.executable, "-m", "firebreak"] + args,
        cwd=ROOT,
        capture_output=True,
    )
    assert blood_result.returncode == python_result.returncode == 2
    assert blood_result.stdout == python_result.stdout == b""
    assert "--pipeline" in blood_result.stderr.decode("utf-8", errors="replace")


INGEST_TELEMETRY_EXPORTS = (
    ("prom", "--prometheus", ".expected.prom", _normalize_newlines),
    ("html", "--dashboard", ".expected.html", _normalize_scan_dashboard),
    ("otlp", "--otlp-file", ".expected.otlp.json", _normalize_scan_otlp),
)


def _ingest_export_args(case_args, paths, json_output=False):
    pcap = case_args[0]
    rest = case_args[1:]
    args = ["ingest", "--rules", "blood/fixtures/rules.yaml"]
    args.extend(rest)
    for kind, flag, _suffix, _norm in INGEST_TELEMETRY_EXPORTS:
        args.extend([flag, str(paths[kind])])
    if json_output:
        args.append("--json")
    args.append("blood/fixtures/" + pcap)
    return args


def _ingest_export_paths(tmp_path, label):
    return {
        "prom": tmp_path / f"{label}.prom",
        "html": tmp_path / f"{label}.html",
        "otlp": tmp_path / f"{label}.otlp.json",
    }


@pytest.mark.parametrize(
    "name,case_args", INGEST_CASES, ids=[case[0] for case in INGEST_CASES]
)
def test_blood_cli_ingest_telemetry_exports_match_python_reference(
    name, case_args, tmp_path, blood_exe
):
    blood_paths = _ingest_export_paths(tmp_path, "blood")
    python_paths = _ingest_export_paths(tmp_path, "python")
    blood_result = subprocess.run(
        [str(blood_exe)] + _ingest_export_args(case_args, blood_paths),
        cwd=ROOT,
        capture_output=True,
    )
    python_result = subprocess.run(
        [sys.executable, "-m", "firebreak"]
        + _ingest_export_args(case_args, python_paths),
        cwd=ROOT,
        capture_output=True,
    )
    assert blood_result.returncode == 0, blood_result.stderr.decode(
        "utf-8", errors="replace"
    )
    assert python_result.returncode == 0, python_result.stderr.decode(
        "utf-8", errors="replace"
    )
    for kind, _flag, suffix, normalizer in INGEST_TELEMETRY_EXPORTS:
        expected = _normalize_newlines(
            (FIXTURES / (name + suffix)).read_text(encoding="utf-8")
        )
        blood_raw = blood_paths[kind].read_text(encoding="utf-8")
        python_raw = python_paths[kind].read_text(encoding="utf-8")
        assert normalizer(blood_raw) == expected
        assert normalizer(python_raw) == expected
        assert normalizer(blood_raw) == normalizer(python_raw)
    assert _normalize_newlines(blood_result.stdout.decode("utf-8")) == (
        _normalize_newlines(python_result.stdout.decode("utf-8"))
    )


def test_blood_cli_ingest_all_exports_with_json_match_python_reference(
    tmp_path, blood_exe
):
    case_args = ["sample-us.pcap", "--batch-size", "4", "--ring-capacity", "8"]
    results = {}
    paths_by_label = {}
    for label, prefix in (
        ("blood", [str(blood_exe)]),
        ("python", [sys.executable, "-m", "firebreak"]),
    ):
        paths = _ingest_export_paths(tmp_path, label)
        paths_by_label[label] = paths
        results[label] = subprocess.run(
            prefix + _ingest_export_args(case_args, paths, json_output=True),
            cwd=ROOT,
            capture_output=True,
        )
    for label in ("blood", "python"):
        assert results[label].returncode == 0, results[label].stderr.decode(
            "utf-8", errors="replace"
        )
        assert _normalize_newlines(results[label].stdout.decode("utf-8")) == (
            _ingest_expected("sample-us.ingest", True)
        )
        paths = paths_by_label[label]
        for kind, _flag, suffix, normalizer in INGEST_TELEMETRY_EXPORTS:
            expected = _normalize_newlines(
                (FIXTURES / ("sample-us.ingest" + suffix)).read_text(
                    encoding="utf-8"
                )
            )
            assert normalizer(paths[kind].read_text(encoding="utf-8")) == (
                expected
            )


def test_blood_cli_ingest_export_errors_match_python(tmp_path, blood_exe):
    rules = "blood/fixtures/rules.yaml"
    pcap = "blood/fixtures/sample-us.pcap"
    missing = str(tmp_path / "missing")
    cases = [
        (
            ["ingest", "--rules", rules, "--prometheus", missing + "/m.prom", pcap],
            1,
            "cannot write metrics file",
        ),
        (
            ["ingest", "--rules", rules, "--dashboard", missing + "/d.html", pcap],
            1,
            "cannot write dashboard file",
        ),
        (
            ["ingest", "--rules", rules, "--otlp-file", missing + "/o.json", pcap],
            1,
            "cannot write OTLP file",
        ),
        (["ingest", "--rules", rules, "--prometheus"], 2, "usage:"),
        (["ingest", "--rules", rules, "--dashboard"], 2, "usage:"),
        (["ingest", "--rules", rules, "--otlp-file"], 2, "usage:"),
        (["ingest", "--rules", rules, "--ring-capacity"], 2, "usage:"),
        (["ingest", "--rules", rules, "--pipeline"], 2, "usage:"),
    ]
    for args, expected_code, fragment in cases:
        blood_result = subprocess.run(
            [str(blood_exe)] + args, cwd=ROOT, capture_output=True
        )
        python_result = subprocess.run(
            [sys.executable, "-m", "firebreak"] + args,
            cwd=ROOT,
            capture_output=True,
        )
        assert blood_result.returncode == expected_code, args
        assert python_result.returncode == expected_code, args
        assert blood_result.stdout == b"", args
        assert python_result.stdout == b"", args
        assert fragment in blood_result.stderr.decode(
            "utf-8", errors="replace"
        ), args
        assert fragment in python_result.stderr.decode(
            "utf-8", errors="replace"
        ), args


def test_blood_cli_ingest_empty_export_paths_are_skipped_like_python(blood_exe):
    for prefix in ([str(blood_exe)], [sys.executable, "-m", "firebreak"]):
        result = subprocess.run(
            prefix
            + [
                "ingest",
                "--rules",
                "blood/fixtures/rules.yaml",
                "--prometheus",
                "",
                "--dashboard",
                "",
                "--otlp-file",
                "",
                "blood/fixtures/sample-us.pcap",
                "--batch-size",
                "4",
                "--ring-capacity",
                "8",
            ],
            cwd=ROOT,
            capture_output=True,
        )
        assert result.returncode == 0, result.stderr.decode("utf-8", errors="replace")
        assert _normalize_newlines(result.stdout.decode("utf-8")) == (
            _ingest_expected("sample-us.ingest", False)
        )


XDP_VERIFY_MANIFEST = FIXTURES / "xdp-verify-cases.json"


def _xdp_verify_cases():
    return json.loads(XDP_VERIFY_MANIFEST.read_text(encoding="utf-8"))


@pytest.mark.parametrize(
    "case",
    _xdp_verify_cases(),
    ids=[case["name"] for case in _xdp_verify_cases()],
)
def test_blood_cli_xdp_verify_matches_python_reference(case, blood_exe):
    args = case["args"]
    result = subprocess.run([str(blood_exe)] + args, cwd=ROOT, capture_output=True)
    reference = subprocess.run(
        [sys.executable, "-m", "firebreak"] + args, cwd=ROOT, capture_output=True
    )
    assert result.returncode == case["rc"] == reference.returncode, (
        args,
        result.stderr.decode("utf-8", errors="replace"),
    )
    blood_out = _normalize_newlines(result.stdout.decode("utf-8", errors="replace"))
    blood_err = _normalize_newlines(result.stderr.decode("utf-8", errors="replace"))
    ref_out = _normalize_newlines(reference.stdout.decode("utf-8", errors="replace"))
    ref_err = _normalize_newlines(reference.stderr.decode("utf-8", errors="replace"))
    assert blood_out == ref_out, args
    assert blood_err == ref_err, args
    if "stdout" in case:
        golden = _normalize_newlines(
            (FIXTURES / case["stdout"]).read_text(encoding="utf-8")
        )
        assert blood_out == golden
        assert blood_err == ""
    else:
        golden = _normalize_newlines(
            (FIXTURES / case["stderr"]).read_text(encoding="utf-8")
        )
        assert blood_err == golden
        assert blood_out == ""


def test_blood_cli_xdp_verify_equals_form_matches_python(blood_exe):
    args = [
        "xdp-verify",
        "--map-fd=7",
        "--map-slots=64",
        "--generation=9",
        "--allow-return=pass,drop",
        "--json",
    ]
    blood_result = subprocess.run(
        [str(blood_exe)] + args, cwd=ROOT, capture_output=True
    )
    reference = subprocess.run(
        [sys.executable, "-m", "firebreak"] + args, cwd=ROOT, capture_output=True
    )
    assert blood_result.returncode == reference.returncode == 0
    assert _normalize_newlines(blood_result.stdout.decode("utf-8")) == (
        _normalize_newlines(reference.stdout.decode("utf-8"))
    )


def test_blood_cli_xdp_verify_missing_program_matches_python(blood_exe):
    args = ["xdp-verify", "--program", "blood/fixtures/does-not-exist.bpf"]
    blood_result = subprocess.run(
        [str(blood_exe)] + args, cwd=ROOT, capture_output=True
    )
    reference = subprocess.run(
        [sys.executable, "-m", "firebreak"] + args, cwd=ROOT, capture_output=True
    )
    assert blood_result.returncode == reference.returncode == 1
    assert blood_result.stdout == reference.stdout == b""
    assert "cannot read program file" in blood_result.stderr.decode(
        "utf-8", errors="replace"
    )
    assert "cannot read program file" in reference.stderr.decode(
        "utf-8", errors="replace"
    )


def test_blood_cli_xdp_verify_argument_errors_match_python(blood_exe):
    cases = [
        ["--map-fd", "abc"],
        ["--map-fd", "-1"],
        ["--map-slots", "0"],
        ["--value-size", "0"],
        ["--max-insns", "0"],
        ["--expect-map-fd", "-2"],
        ["--map-fd"],
        ["--program"],
        ["--allow-return"],
        ["--bogus"],
    ]
    for case in cases:
        args = ["xdp-verify"] + case
        blood_result = subprocess.run(
            [str(blood_exe)] + args, cwd=ROOT, capture_output=True
        )
        reference = subprocess.run(
            [sys.executable, "-m", "firebreak"] + args, cwd=ROOT, capture_output=True
        )
        assert blood_result.returncode == reference.returncode == 2, case
        assert blood_result.stdout == reference.stdout == b"", case
        assert blood_result.stderr != b"", case
        ref_lines = (
            reference.stderr.decode("utf-8", errors="replace").strip().splitlines()
        )
        reason = ref_lines[-1].split("error: ", 1)[-1]
        if reason.startswith("argument "):
            reason = reason.split(": ", 1)[1]
        if "unrecognized arguments" in reason or "expected one argument" in reason:
            continue
        assert reason in blood_result.stderr.decode(
            "utf-8", errors="replace"
        ), (case, reason)
