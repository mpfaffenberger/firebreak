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

SCAN_CASES = [
    ("scan.pcap", "scan.expected.txt"),
    ("sample-us.pcap", "sample-us.scan.expected.txt"),
    ("sample-ns-be.pcap", "sample-ns-be.scan.expected.txt"),
]


def _run_scan(cmd, pcap_name: str):
    return subprocess.run(
        cmd
        + [
            "scan",
            "--signatures",
            "blood/fixtures/signatures.yaml",
            f"blood/fixtures/{pcap_name}",
        ],
        cwd=ROOT,
        capture_output=True,
    )


@pytest.mark.parametrize("pcap_name,expected_name", SCAN_CASES)
def test_scan_fixture_matches_python_reference(pcap_name, expected_name):
    result = _run_scan([sys.executable, "-m", "firebreak"], pcap_name)
    assert result.returncode == 0, result.stderr.decode("utf-8", errors="replace")
    actual = _normalize_newlines(result.stdout.decode("utf-8"))
    assert actual == _expected_text(expected_name)


@pytest.mark.parametrize("pcap_name,expected_name", SCAN_CASES)
def test_blood_cli_scan_matches_python_reference(
    pcap_name, expected_name, blood_exe
):
    result = _run_scan([str(blood_exe)], pcap_name)
    assert result.returncode == 0, result.stderr.decode("utf-8", errors="replace")
    actual = _normalize_newlines(result.stdout.decode("utf-8"))
    assert actual == _expected_text(expected_name)


@pytest.mark.parametrize(
    "args,expected_code",
    [
        (["--signatures", "blood/fixtures/signatures.yaml"], 2),
        ([], 2),
        (
            ["--bogus", "blood/fixtures/signatures.yaml", "blood/fixtures/scan.pcap"],
            2,
        ),
        (
            [
                "--signatures",
                "blood/fixtures/missing.yaml",
                "blood/fixtures/scan.pcap",
            ],
            1,
        ),
        (
            [
                "--signatures",
                "blood/fixtures/rules.yaml",
                "blood/fixtures/scan.pcap",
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
    ],
)
def test_blood_cli_scan_errors_match_python_exit_code(
    args, expected_code, blood_exe
):
    for cmd in (
        [sys.executable, "-m", "firebreak", "scan"] + args,
        [str(blood_exe), "scan"] + args,
    ):
        result = subprocess.run(cmd, cwd=ROOT, capture_output=True)
        assert result.returncode == expected_code
        assert result.stdout == b""
        assert result.stderr.strip() != b""


def test_blood_cli_scan_bad_pcap_and_signatures_match_exit_code(
    tmp_path, blood_exe
):
    bad_pcap = tmp_path / "bad.pcap"
    bad_pcap.write_bytes(b"not a pcap at all")
    bad_sigs = tmp_path / "bad.yaml"
    bad_sigs.write_text("signatures: [\n", encoding="utf-8")
    cases = [
        (
            [
                "--signatures",
                "blood/fixtures/signatures.yaml",
                str(bad_pcap),
            ],
            2,
        ),
        (
            [
                "--signatures",
                str(bad_sigs),
                "blood/fixtures/scan.pcap",
            ],
            2,
        ),
    ]
    for args, expected_code in cases:
        for cmd in (
            [sys.executable, "-m", "firebreak", "scan"] + args,
            [str(blood_exe), "scan"] + args,
        ):
            result = subprocess.run(cmd, cwd=ROOT, capture_output=True)
            assert result.returncode == expected_code
            assert result.stdout == b""
            assert result.stderr.strip() != b""
