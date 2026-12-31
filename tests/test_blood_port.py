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
        "signatures:\n  - name: never-match\n    content: \"NO_MATCH_EVER_7f3a9\"\n    severity: info\n",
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
