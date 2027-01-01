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

MAP_HEX = (FIXTURES / "bpf-map-info.hex").read_text(encoding="utf-8").strip()
PROG_HEX = (FIXTURES / "bpf-prog-info.hex").read_text(encoding="utf-8").strip()
BAD_MAP_HEX = (FIXTURES / "bpf-map-info-bad.hex").read_text(
    encoding="utf-8"
).strip()
BAD_PROG_HEX = (FIXTURES / "bpf-prog-info-bad.hex").read_text(
    encoding="utf-8"
).strip()
CUSTOM_MAP_HEX = (FIXTURES / "bpf-map-info-custom.hex").read_text(
    encoding="utf-8"
).strip()
CUSTOM_PROG_HEX = (FIXTURES / "bpf-prog-info-custom.hex").read_text(
    encoding="utf-8"
).strip()

COMBINED_ARGS = [
    "bpf-info",
    "--map-info-hex", MAP_HEX,
    "--prog-info-hex", PROG_HEX,
    "--pin-map", "/sys/fs/bpf/fb/map",
    "--pin-prog", "/sys/fs/bpf/fb/prog",
    "--get-path", "/sys/fs/bpf/fb/old",
    "--ifindex", "2",
    "--insn-count", "23",
]
CUSTOM_ARGS = [
    "bpf-info",
    "--map-info-hex", CUSTOM_MAP_HEX,
    "--prog-info-hex", CUSTOM_PROG_HEX,
    "--map-slots", "64",
    "--value-size", "8",
    "--map-name", "fb_verdict",
    "--prog-name", "fb_xdp",
    "--insn-count", "4",
    "--ifindex", "5",
]
MAP_ONLY_ARGS = ["bpf-info", "--map-info-hex", MAP_HEX]
PINS_ARGS = [
    "bpf-info",
    "--pin-map", "/sys/fs/bpf/fb/map",
    "--pin-prog", "/sys/fs/bpf/fb/prog",
    "--get-path", "/sys/fs/bpf/fb/old",
]

TEXT_CASES = [
    ("bpf-info-combined.text.expected.txt", COMBINED_ARGS),
    ("bpf-info-custom.text.expected.txt", CUSTOM_ARGS),
    ("bpf-info-map-only.text.expected.txt", MAP_ONLY_ARGS),
    ("bpf-info-pins.text.expected.txt", PINS_ARGS),
]

JSON_CASES = [
    ("bpf-info-combined.json.expected.json", COMBINED_ARGS + ["--json"]),
    ("bpf-info-custom.json.expected.json", CUSTOM_ARGS + ["--json"]),
    ("bpf-info-map-only.json.expected.json", MAP_ONLY_ARGS + ["--json"]),
    ("bpf-info-pins.json.expected.json", PINS_ARGS + ["--json"]),
]


def _mutate_hex(hex_text: str, offset: int, value: int) -> str:
    raw = bytearray.fromhex(hex_text)
    raw[offset] = value
    return raw.hex()


MAP_BAD_PAD_HEX = _mutate_hex(MAP_HEX, 76, 1)
MAP_BAD_NAME_HEX = _mutate_hex(MAP_HEX, 24, ord("!"))
PROG_BAD_GPL_HEX = _mutate_hex(PROG_HEX, 84, 2)

ERROR_CASES = [
    (["bpf-info"], 2, "requires at least one of"),
    (["bpf-info", "--nope"], 2, "unrecognized arguments"),
    (["bpf-info", "--ifindex", "0"], 2, "positive integer"),
    (["bpf-info", "--map-slots", "3"], 2, "power of two"),
    (["bpf-info", "--map-name", "x" * 16], 2, "at most 15"),
    (["bpf-info", "--map-name", "caf\u00e9"], 2, "must be ASCII"),
    (["bpf-info", "--prog-name", "a.b!"], 2, "letters, digits"),
    (["bpf-info", "--map-info-hex", "zz"], 2, "not valid hex"),
    (["bpf-info", "--map-info-hex", "00"], 2, "must be 88 bytes"),
    (
        ["bpf-info", "--prog-info-hex", "00" * 231],
        2,
        "must be 232 bytes",
    ),
    (
        ["bpf-info", "--map-info-hex", MAP_BAD_PAD_HEX],
        2,
        "alignment pad must be zero",
    ),
    (
        ["bpf-info", "--map-info-hex", MAP_BAD_NAME_HEX],
        2,
        "must contain only letters, digits",
    ),
    (
        ["bpf-info", "--prog-info-hex", PROG_BAD_GPL_HEX],
        2,
        "unexpected bits 0x2",
    ),
    (["bpf-info", "--pin-map", "rel/path"], 2, "must be absolute"),
    (["bpf-info", "--pin-map", "/"], 2, "name an object under a bpffs mount"),
    (["bpf-info", "--pin-map", "/sys/"], 2, "must not end with '/'"),
    (["bpf-info", "--pin-map", "/sys//bpf"], 2, "empty components"),
    (["bpf-info", "--pin-map", "/sys/../bpf"], 2, "'.' or '..' components"),
    (
        ["bpf-info", "--pin-map", "/sys/bad\nx"],
        2,
        "control characters",
    ),
    (["bpf-info", "--get-path", "/sys/./bpf"], 2, "'.' or '..' components"),
    (
        ["bpf-info", "--pin-prog", "/" + "a" * 4095],
        2,
        "at most 4095 bytes",
    ),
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
        pytest.skip(
            "Blood toolchain not installed (set BLOOD_BIN or put blood on PATH)"
        )
    return blood


@pytest.fixture(scope="module")
def blood_exe(blood_bin, tmp_path_factory):
    suffix = ".exe" if os.name == "nt" else ""
    out = tmp_path_factory.mktemp("blood-bpfinfo-bin") / (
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


@pytest.mark.parametrize("fixture_name,args", TEXT_CASES)
def test_blood_bpf_info_text_fixtures(blood_exe, fixture_name, args):
    expected = _normalize_newlines(
        (FIXTURES / fixture_name).read_text(encoding="utf-8")
    )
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
def test_blood_bpf_info_json_fixtures(blood_exe, fixture_name, args):
    expected = _normalize_newlines(
        (FIXTURES / fixture_name).read_text(encoding="utf-8")
    )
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
    doc = json.loads(bl_text)
    assert list(doc) == [
        "plan",
        "map_info",
        "program_info",
        "identity",
        "calls",
    ]
    if doc["identity"] is not None:
        assert list(doc["identity"]) == [
            "ok",
            "mismatches",
            "checks",
            "map",
            "program",
        ]
        assert doc["identity"]["ok"] is True
        assert doc["identity"]["mismatches"] == []


def test_blood_bpf_info_combined_json_fields(blood_exe):
    bl = _run_blood(blood_exe, *(COMBINED_ARGS + ["--json"]))
    assert bl.returncode == 0
    doc = json.loads(bl.stdout.decode("utf-8"))
    assert doc["plan"]["ifindex"] == 2
    assert doc["plan"]["map"]["slots"] == 256
    assert doc["plan"]["map"]["slot_mask"] == 255
    assert doc["plan"]["program"]["insn_count"] == 23
    assert doc["plan"]["program"]["program_size"] == 184
    assert list(doc["map_info"]) == [
        "type",
        "type_name",
        "id",
        "key_size",
        "value_size",
        "max_entries",
        "map_flags",
        "flag_names",
        "unknown_flags",
        "name",
        "ifindex",
        "btf_vmlinux_value_type_id",
        "netns_dev",
        "netns_ino",
        "btf_id",
        "btf_key_type_id",
        "btf_value_type_id",
        "map_extra",
        "size",
    ]
    assert doc["map_info"]["size"] == 88
    assert doc["map_info"]["netns_ino"] == 4026531840
    assert doc["program_info"]["size"] == 232
    assert doc["program_info"]["tag"] == "0102030405060708"
    assert doc["program_info"]["gpl_compatible"] is True
    assert len(doc["identity"]["checks"]) == 9
    assert doc["identity"]["map"]["name"] == "firebreak_vmap"
    assert doc["identity"]["program"]["name"] == "firebreak_xdp"
    assert [c["action"] for c in doc["calls"]] == [
        "pin-map",
        "pin-prog",
        "get",
    ]
    assert [c["name"] for c in doc["calls"]] == [
        "BPF_OBJ_PIN",
        "BPF_OBJ_PIN",
        "BPF_OBJ_GET",
    ]
    assert [c["command"] for c in doc["calls"]] == [6, 6, 7]
    assert [c["length"] for c in doc["calls"]] == [16, 16, 16]
    assert [c["payload_hex"] for c in doc["calls"]] == ["0" * 32] * 3
    assert [c["fd_source"] for c in doc["calls"]] == [
        "map_fd",
        "prog_fd",
        None,
    ]
    assert [c["result"] for c in doc["calls"]] == ["0", "0", "fd"]
    assert [c["path_len"] for c in doc["calls"]] == [19, 20, 19]
    assert doc["calls"][0]["path_bytes"].endswith("00")


def test_blood_bpf_info_map_only_has_null_program(blood_exe):
    bl = _run_blood(blood_exe, *(MAP_ONLY_ARGS + ["--json"]))
    assert bl.returncode == 0
    doc = json.loads(bl.stdout.decode("utf-8"))
    assert doc["map_info"] is not None
    assert doc["program_info"] is None
    assert doc["identity"]["map"] is not None
    assert doc["identity"]["program"] is None
    assert len(doc["identity"]["checks"]) == 6
    assert doc["calls"] == []


def test_blood_bpf_info_pins_only_has_null_identity(blood_exe):
    bl = _run_blood(blood_exe, *(PINS_ARGS + ["--json"]))
    assert bl.returncode == 0
    doc = json.loads(bl.stdout.decode("utf-8"))
    assert doc["map_info"] is None
    assert doc["program_info"] is None
    assert doc["identity"] is None
    assert len(doc["calls"]) == 3


@pytest.mark.parametrize(
    "args",
    [
        ["bpf-info", "--map-info-hex", BAD_MAP_HEX, "--prog-info-hex", BAD_PROG_HEX],
        ["bpf-info", "--map-info-hex", BAD_MAP_HEX, "--json"],
        [
            "bpf-info",
            "--prog-info-hex",
            BAD_PROG_HEX,
            "--pin-map",
            "/sys/fs/bpf/fb/map",
        ],
    ],
)
def test_blood_bpf_info_identity_mismatch_matches_python_stderr(
    blood_exe, args
):
    py = _run_python(*args)
    bl = _run_blood(blood_exe, *args)
    assert py.returncode == 2
    assert bl.returncode == 2
    assert bl.stdout == b""
    py_err = _normalize_newlines(py.stderr.decode("utf-8"))
    bl_err = _normalize_newlines(bl.stderr.decode("utf-8"))
    assert bl_err == py_err
    assert "kernel BPF object identity does not match" in bl_err


def test_blood_bpf_info_mismatch_lists_unknown_flags(blood_exe):
    bl = _run_blood(
        blood_exe,
        "bpf-info",
        "--map-info-hex",
        BAD_MAP_HEX,
        "--prog-info-hex",
        BAD_PROG_HEX,
    )
    assert bl.returncode == 2
    err = bl.stderr.decode("utf-8")
    assert "map.type: expected BPF_MAP_TYPE_ARRAY (2), got BPF_MAP_TYPE_HASH (1)" in err
    assert "map.key_size: expected 4, got 8" in err
    assert "map.value_size: expected 16, got 4" in err
    assert "map.max_entries: expected 256, got 128" in err
    assert "map.map_flags: expected 0x0 (none), got 0x2 (none + unknown 0x2)" in err
    assert "map.name: expected 'firebreak_vmap', got 'other'" in err
    assert "program.type: expected BPF_PROG_TYPE_XDP (6), got UNKNOWN(3) (3)" in err
    assert "program.name: expected 'firebreak_xdp', got 'bad'" in err
    assert "program.xlated_prog_len: expected 8, got 999" in err


@pytest.mark.parametrize("args,code,needle", ERROR_CASES)
def test_blood_bpf_info_errors_match_python(blood_exe, args, code, needle):
    py = _run_python(*args)
    bl = _run_blood(blood_exe, *args)
    assert py.returncode == code
    assert bl.returncode == code
    assert bl.stdout == b""
    err = bl.stderr.decode("utf-8", errors="replace")
    assert "error:" in err
    assert needle in err
    assert needle in py.stderr.decode("utf-8", errors="replace")


def test_blood_bpf_info_unicode_pin_path_json_matches_python(blood_exe):
    args = [
        "bpf-info",
        "--pin-map",
        "/sys/fs/bpf/map\u00e9",
        "--get-path",
        "/sys/fs/bpf/\U0001f680",
        "--json",
    ]
    py = _run_python(*args)
    bl = _run_blood(blood_exe, *args)
    assert py.returncode == 0, py.stderr.decode("utf-8", errors="replace")
    assert bl.returncode == 0, bl.stderr.decode("utf-8", errors="replace")
    py_text = _normalize_newlines(py.stdout.decode("utf-8"))
    bl_text = _normalize_newlines(bl.stdout.decode("utf-8"))
    assert bl_text == py_text
    assert "\\u00e9" in bl_text
    assert "\\ud83d\\ude80" in bl_text
    assert json.loads(bl_text)["calls"][0]["path"] == "/sys/fs/bpf/map\u00e9"
