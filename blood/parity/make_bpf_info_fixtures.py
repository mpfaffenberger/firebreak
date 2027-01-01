#!/usr/bin/env python3
"""Generate Python-oracle fixtures for the Blood ``bpf-info`` port.

Run from the repository root:

    python blood/parity/make_bpf_info_fixtures.py
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from firebreak import bpfinfo  # noqa: E402

FIXTURES = ROOT / "blood" / "fixtures"


def _write(name: str, text: str) -> None:
    data = text.replace("\r\n", "\n")
    (FIXTURES / name).write_bytes(data.encode("utf-8"))
    print(f"wrote {name} ({len(data)} bytes)")


def _run(args: list[str]) -> str:
    result = subprocess.run(
        [sys.executable, "-m", "firebreak", *args],
        cwd=ROOT,
        capture_output=True,
        check=False,
    )
    if result.returncode != 0:
        raise SystemExit(
            f"python oracle failed for {args}: {result.stderr.decode()}"
        )
    return result.stdout.decode("utf-8")


def main() -> int:
    map_info = bpfinfo.BpfMapInfo(
        type=2,
        id=12,
        key_size=4,
        value_size=16,
        max_entries=256,
        map_flags=0,
        name="firebreak_vmap",
        ifindex=0,
        netns_dev=8,
        netns_ino=4026531840,
        btf_id=0,
    )
    prog_info = bpfinfo.BpfProgInfo(
        type=6,
        id=21,
        tag=bytes(range(1, 9)),
        jited_prog_len=304,
        xlated_prog_len=184,
        load_time=123456789,
        created_by_uid=1000,
        nr_map_ids=1,
        name="firebreak_xdp",
        ifindex=0,
        gpl_compatible=True,
        verified_insns=23,
    )
    bad_map = bpfinfo.BpfMapInfo(
        type=1,
        id=12,
        key_size=8,
        value_size=4,
        max_entries=128,
        map_flags=2,
        name="other",
        ifindex=3,
    )
    bad_prog = bpfinfo.BpfProgInfo(
        type=3,
        id=21,
        tag=bytes(range(1, 9)),
        xlated_prog_len=999,
        name="bad",
    )
    custom_map = bpfinfo.BpfMapInfo(
        type=2,
        id=33,
        key_size=4,
        value_size=8,
        max_entries=64,
        map_flags=0,
        name="fb_verdict",
        ifindex=0,
    )
    custom_prog = bpfinfo.BpfProgInfo(
        type=6,
        id=44,
        tag=bytes([9, 8, 7, 6, 5, 4, 3, 2]),
        jited_prog_len=64,
        xlated_prog_len=32,
        name="fb_xdp",
        gpl_compatible=True,
    )

    map_hex = bpfinfo.pack_map_info(map_info).hex()
    prog_hex = bpfinfo.pack_prog_info(prog_info).hex()
    bad_map_hex = bpfinfo.pack_map_info(bad_map).hex()
    bad_prog_hex = bpfinfo.pack_prog_info(bad_prog).hex()
    custom_map_hex = bpfinfo.pack_map_info(custom_map).hex()
    custom_prog_hex = bpfinfo.pack_prog_info(custom_prog).hex()

    for name, value in (
        ("bpf-map-info.hex", map_hex),
        ("bpf-prog-info.hex", prog_hex),
        ("bpf-map-info-bad.hex", bad_map_hex),
        ("bpf-prog-info-bad.hex", bad_prog_hex),
        ("bpf-map-info-custom.hex", custom_map_hex),
        ("bpf-prog-info-custom.hex", custom_prog_hex),
    ):
        _write(name, value)

    combined = [
        "bpf-info",
        "--map-info-hex", map_hex,
        "--prog-info-hex", prog_hex,
        "--pin-map", "/sys/fs/bpf/fb/map",
        "--pin-prog", "/sys/fs/bpf/fb/prog",
        "--get-path", "/sys/fs/bpf/fb/old",
        "--ifindex", "2",
        "--insn-count", "23",
    ]
    custom = [
        "bpf-info",
        "--map-info-hex", custom_map_hex,
        "--prog-info-hex", custom_prog_hex,
        "--map-slots", "64",
        "--value-size", "8",
        "--map-name", "fb_verdict",
        "--prog-name", "fb_xdp",
        "--insn-count", "4",
        "--ifindex", "5",
    ]
    cases = [
        ("bpf-info-combined.text.expected.txt", combined),
        ("bpf-info-combined.json.expected.json", combined + ["--json"]),
        ("bpf-info-custom.text.expected.txt", custom),
        ("bpf-info-custom.json.expected.json", custom + ["--json"]),
        (
            "bpf-info-map-only.text.expected.txt",
            ["bpf-info", "--map-info-hex", map_hex],
        ),
        (
            "bpf-info-map-only.json.expected.json",
            ["bpf-info", "--map-info-hex", map_hex, "--json"],
        ),
        (
            "bpf-info-pins.text.expected.txt",
            [
                "bpf-info",
                "--pin-map", "/sys/fs/bpf/fb/map",
                "--pin-prog", "/sys/fs/bpf/fb/prog",
                "--get-path", "/sys/fs/bpf/fb/old",
            ],
        ),
        (
            "bpf-info-pins.json.expected.json",
            [
                "bpf-info",
                "--pin-map", "/sys/fs/bpf/fb/map",
                "--pin-prog", "/sys/fs/bpf/fb/prog",
                "--get-path", "/sys/fs/bpf/fb/old",
                "--json",
            ],
        ),
    ]
    for name, args in cases:
        _write(name, _run(args))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
