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

PROGRAM16 = str(FIXTURES / "bpf-exec.program16.bin")
PROGRAM24 = str(FIXTURES / "bpf-exec.program24.bin")


def _normalize_newlines(text: str) -> str:
    return text.replace("\r\n", "\n")


def _run_bpf_exec(cmd, extra):
    return subprocess.run(
        cmd + ["bpf-exec"] + extra, cwd=ROOT, capture_output=True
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
    out = tmp_path_factory.mktemp("blood-bpfexec-bin") / (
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


BPF_EXEC_CASES = [
    (["--dry-run", "--program", PROGRAM16], "bpf-exec.default"),
    (
        [
            "--dry-run",
            "--program",
            PROGRAM24,
            "--ifindex",
            "7",
            "--map-slots",
            "32",
            "--value-size",
            "24",
            "--map-name",
            "mymap",
            "--prog-name",
            "myprog",
            "--license",
            "MIT",
        ],
        "bpf-exec.flags",
    ),
    (
        [
            "--dry-run",
            "--program",
            PROGRAM16,
            "--map-flags",
            "no-prealloc,rdonly",
            "--prog-flags",
            "strict-alignment",
        ],
        "bpf-exec.flags-only",
    ),
    (
        [
            "--dry-run",
            "--program",
            PROGRAM16,
            "--map-slots",
            "1024",
            "--ifindex",
            "3",
        ],
        "bpf-exec.wide",
    ),
]


@pytest.mark.parametrize("extra_args,slug", BPF_EXEC_CASES)
@pytest.mark.parametrize("json_output", [False, True], ids=["text", "json"])
def test_blood_cli_bpf_exec_matches_python_reference_and_golden(
    extra_args, slug, json_output, blood_exe
):
    suffix = ".json.expected.json" if json_output else ".text.expected.txt"
    extra = extra_args + (["--json"] if json_output else [])
    expected = _normalize_newlines(
        (FIXTURES / (slug + suffix)).read_text(encoding="utf-8")
    )
    outputs = []
    for cmd in ([sys.executable, "-m", "firebreak"], [str(blood_exe)]):
        result = _run_bpf_exec(cmd, extra)
        assert result.returncode == 0, result.stderr.decode(
            "utf-8", errors="replace"
        )
        outputs.append(_normalize_newlines(result.stdout.decode("utf-8")))
    assert outputs[0] == outputs[1] == expected


@pytest.mark.parametrize(
    "extra",
    [
        ["--dry-run", "--program", PROGRAM16, "--json"],
        ["--dry-run", "--program", PROGRAM24, "--map-slots", "1"],
        [
            "--dry-run",
            "--program",
            PROGRAM16,
            "--license",
            "Dual MIT/GPL",
            "--json",
        ],
        [
            "--dry-run",
            "--program",
            PROGRAM24,
            "--map-flags",
            "no-prealloc,rdonly",
            "--prog-flags",
            "strict-alignment",
        ],
        [
            "--dry-run",
            "--program",
            PROGRAM16,
            "--ifindex",
            "2",
            "--map-name",
            "a.b_9",
            "--prog-name",
            "p.1",
        ],
    ],
)
def test_blood_cli_bpf_exec_variants_match_python(extra, blood_exe):
    outputs = []
    for cmd in ([sys.executable, "-m", "firebreak"], [str(blood_exe)]):
        result = _run_bpf_exec(cmd, extra)
        assert result.returncode == 0, result.stderr.decode(
            "utf-8", errors="replace"
        )
        outputs.append(_normalize_newlines(result.stdout.decode("utf-8")))
    assert outputs[0] == outputs[1]


@pytest.fixture(scope="module")
def program_files(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("bpf-exec-programs")
    short = tmp / "prog4.bin"
    short.write_bytes(b"\x01\x02\x03\x04")
    empty = tmp / "progempty.bin"
    empty.write_bytes(b"")
    return {"short": str(short), "empty": str(empty)}


DRY16 = ["--dry-run", "--program", PROGRAM16]

BPF_EXEC_ERRORS = [
    (["--dry-run"], "bpf-exec requires --program FILE", 2),
    (
        ["--dry-run", "--program", "no-such-program.bin"],
        "cannot read program file:",
        1,
    ),
    (
        ["--dry-run", "--program", "{short}"],
        "program length 4 is not a multiple of 8 bytes per instruction",
        2,
    ),
    (
        ["--dry-run", "--program", "{empty}"],
        "program must contain at least one instruction",
        2,
    ),
    (DRY16 + ["--ifindex", "0"], "expected a positive integer", 2),
    (
        DRY16 + ["--map-slots", "3"],
        "map_slots must be a power of two, got 3",
        2,
    ),
    (DRY16 + ["--map-flags", "foo"], "argument --map-flags:", 2),
    (DRY16 + ["--prog-flags", "foo"], "argument --prog-flags:", 2),
    (
        DRY16 + ["--map-name", "bad-name"],
        "map_name must contain only letters, digits",
        2,
    ),
    (DRY16 + ["--value-size", "0"], "expected a positive integer", 2),
    (
        DRY16 + ["--bogus"],
        "unrecognized arguments: --bogus",
        2,
    ),
    (
        DRY16 + ["--ifindex"],
        "argument --ifindex: expected one argument",
        2,
    ),
]


@pytest.mark.parametrize("extra,fragment,code", BPF_EXEC_ERRORS)
def test_blood_cli_bpf_exec_errors_match_python(
    extra, fragment, code, program_files, blood_exe
):
    args = [
        part.format(**program_files) if isinstance(part, str) else part
        for part in extra
    ]
    fragment = fragment.format(**program_files)
    for cmd in ([sys.executable, "-m", "firebreak"], [str(blood_exe)]):
        result = _run_bpf_exec(cmd, args)
        assert result.returncode == code, (args, result.stderr)
        assert result.stdout == b"", args
        assert fragment.encode("utf-8") in result.stderr, (args, result.stderr)


@pytest.mark.skipif(
    sys.platform.startswith("linux"),
    reason="Python attempts real bpf() syscalls on Linux",
)
def test_blood_cli_bpf_exec_non_dry_run_matches_platform_error(blood_exe):
    for cmd in ([sys.executable, "-m", "firebreak"], [str(blood_exe)]):
        result = _run_bpf_exec(cmd, ["--program", PROGRAM16])
        assert result.returncode == 2, result.stderr
        assert result.stdout == b""
        assert b"bpf() syscalls require Linux" in result.stderr
