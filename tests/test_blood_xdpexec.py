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


def _normalize_newlines(text: str) -> str:
    return text.replace("\r\n", "\n")


def _run_xdp_exec(cmd, extra):
    return subprocess.run(
        cmd + ["xdp-exec"] + extra, cwd=ROOT, capture_output=True
    )


@pytest.fixture(scope="module")
def blood_bin():
    blood = os.environ.get("BLOOD_BIN") or shutil.which("blood")
    if not blood:
        pytest.skip(
            "Blood toolchain not installed (set BLOOD_BIN or put blood on PATH)"
        )
    return blood


@pytest.fixture(scope="module")
def blood_exe(blood_bin, tmp_path_factory):
    suffix = ".exe" if os.name == "nt" else ""
    out = tmp_path_factory.mktemp("blood-xdpexec-bin") / (
        "firebreak-blood" + suffix
    )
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


XDP_EXEC_CASES = [
    ([], "xdp-exec.default"),
    (
        [
            "--queue",
            "1",
            "--chunk-size",
            "4096",
            "--chunks",
            "512",
            "--headroom",
            "64",
            "--page-size",
            "8192",
        ],
        "xdp-exec.custom",
    ),
    (
        [
            "--ifindex",
            "2",
            "--chunks",
            "2048",
            "--umem-addr",
            "65536",
            "--bind-flags",
            "shared-umem,sg",
            "--shared-umem-fd",
            "7",
            "--umem-flags",
            "tx-metadata",
            "--tx-metadata-len",
            "32",
            "--rx-ring-size",
            "128",
            "--tx-ring-size",
            "32",
        ],
        "xdp-exec.flags",
    ),
    (
        ["--ifindex", "3", "--umem-reg-version", "1", "--chunks", "32"],
        "xdp-exec.v1",
    ),
    (
        ["--query-statistics", "--query-options", "--chunks", "64"],
        "xdp-exec.queries",
    ),
]


@pytest.mark.parametrize("extra_args,slug", XDP_EXEC_CASES)
@pytest.mark.parametrize("json_output", [False, True], ids=["text", "json"])
def test_blood_cli_xdp_exec_matches_python_reference_and_golden(
    extra_args, slug, json_output, blood_exe
):
    suffix = ".json.expected.json" if json_output else ".text.expected.txt"
    extra = ["--dry-run"] + extra_args + (["--json"] if json_output else [])
    expected = _normalize_newlines(
        (FIXTURES / (slug + suffix)).read_text(encoding="utf-8")
    )
    outputs = []
    for cmd in ([sys.executable, "-m", "firebreak"], [str(blood_exe)]):
        result = _run_xdp_exec(cmd, extra)
        assert result.returncode == 0, result.stderr.decode(
            "utf-8", errors="replace"
        )
        outputs.append(_normalize_newlines(result.stdout.decode("utf-8")))
    assert outputs[0] == outputs[1] == expected


@pytest.mark.parametrize(
    "extra",
    [
        ["--dry-run", "--query-statistics"],
        ["--dry-run", "--query-options", "--json"],
        [
            "--dry-run",
            "--umem-addr",
            "4096",
            "--chunks",
            "512",
            "--chunk-size",
            "4096",
            "--rx-ring-size",
            "128",
            "--tx-ring-size",
            "32",
        ],
        [
            "--dry-run",
            "--umem-reg-version",
            "1",
            "--chunks",
            "32",
            "--umem-addr",
            "4096",
            "--json",
        ],
        ["--dry-run", "--bind-flags=copy,need-wakeup", "--json"],
        ["--dry-run", "--ifindex=2", "--queue=3"],
    ],
)
def test_blood_cli_xdp_exec_variants_match_python(extra, blood_exe):
    outputs = []
    for cmd in ([sys.executable, "-m", "firebreak"], [str(blood_exe)]):
        result = _run_xdp_exec(cmd, extra)
        assert result.returncode == 0, result.stderr.decode(
            "utf-8", errors="replace"
        )
        outputs.append(_normalize_newlines(result.stdout.decode("utf-8")))
    assert outputs[0] == outputs[1]


XDP_EXEC_ERRORS = [
    (
        ["--dry-run", "--umem-reg-version", "1", "--umem-flags", "unaligned"],
        "xdp_umem_reg v1 has no flags or tx_metadata_len fields",
        2,
    ),
    (["--dry-run", "--ifindex", "0"], "expected a positive integer", 2),
    (
        ["--dry-run", "--rx-ring-size", "3"],
        "rx_ring_size must be a power of two, got 3",
        2,
    ),
    (["--dry-run", "--bogus"], "unrecognized arguments: --bogus", 2),
    (
        ["--dry-run", "--ifindex"],
        "argument --ifindex: expected one argument",
        2,
    ),
    (
        ["--dry-run", "--umem-reg-version", "3"],
        "invalid choice",
        2,
    ),
    (
        ["--dry-run", "--bind-flags", "foo"],
        "unknown bind flag 'foo'",
        2,
    ),
    (
        ["--dry-run", "--page-size", "3000"],
        "page_size must be a power of two, got 3000",
        2,
    ),
    (
        ["--dry-run", "--shared-umem-fd", "3"],
        "shared_umem_fd requires XDP_SHARED_UMEM in bind_flags",
        2,
    ),
    (
        ["--dry-run", "--tx-metadata-len", "32"],
        "tx_metadata_len requires XDP_UMEM_TX_METADATA_LEN in umem_flags",
        2,
    ),
    (
        ["--dry-run", "--chunks", "0"],
        "expected a positive integer",
        2,
    ),
]


@pytest.mark.parametrize("extra,fragment,code", XDP_EXEC_ERRORS)
def test_blood_cli_xdp_exec_errors_match_python(
    extra, fragment, code, blood_exe
):
    for cmd in ([sys.executable, "-m", "firebreak"], [str(blood_exe)]):
        result = _run_xdp_exec(cmd, extra)
        assert result.returncode == code, (extra, result.stderr)
        assert result.stdout == b"", extra
        assert fragment.encode("utf-8") in result.stderr, (extra, result.stderr)


def test_blood_cli_xdp_exec_non_dry_run_reports_unsupported(blood_exe):
    for cmd in ([sys.executable, "-m", "firebreak"], [str(blood_exe)]):
        result = _run_xdp_exec(cmd, ["--ifindex", "2"])
        assert result.returncode == 2, (cmd, result.stderr)
        assert result.stdout == b""
    blood = _run_xdp_exec([str(blood_exe)], ["--ifindex", "2"])
    assert b"not ported to Blood" in blood.stderr
    if not sys.platform.startswith("linux"):
        python = _run_xdp_exec(
            [sys.executable, "-m", "firebreak"], ["--ifindex", "2"]
        )
        assert b"AF_XDP socket syscalls require Linux" in python.stderr
