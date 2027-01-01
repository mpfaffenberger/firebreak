#!/usr/bin/env python3
"""Generate Python-oracle fixtures for the Blood ``xdp-verify`` port.

Run from the repository root:

    python blood/parity/make_xdp_verify_fixtures.py
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from firebreak.xdpprogram import (  # noqa: E402
    BPF_ADD,
    BPF_ALU64,
    BPF_AND,
    BPF_CALL,
    BPF_DW,
    BPF_EXIT,
    BPF_IMM,
    BPF_JEQ,
    BPF_JMP,
    BPF_K,
    BPF_LD,
    BPF_LDX,
    BPF_MEM,
    BPF_MOV,
    BPF_PSEUDO_MAP_FD,
    BPF_STX,
    BPF_W,
    BPF_X,
    BpfInstruction,
    pack_program,
)

FIXTURES = ROOT / "blood" / "fixtures"
MANIFEST = FIXTURES / "xdp-verify-cases.json"


def _insn(code, dst=0, src=0, off=0, imm=0):
    return BpfInstruction(code=code, dst=dst, src=src, off=off, imm=imm)


def _mov_imm(dst, imm):
    return _insn(BPF_ALU64 | BPF_MOV | BPF_K, dst=dst, imm=imm)


def _mov_reg(dst, src):
    return _insn(BPF_ALU64 | BPF_MOV | BPF_X, dst=dst, src=src)


def _add_imm(dst, imm):
    return _insn(BPF_ALU64 | BPF_ADD | BPF_K, dst=dst, imm=imm)


def _and_imm(dst, imm):
    return _insn(BPF_ALU64 | BPF_AND | BPF_K, dst=dst, imm=imm)


def _stx_w(dst, off, src):
    return _insn(BPF_STX | BPF_MEM | BPF_W, dst=dst, src=src, off=off)


def _ldx_w(dst, src, off):
    return _insn(BPF_LDX | BPF_MEM | BPF_W, dst=dst, src=src, off=off)


def _ld_map(dst, fd):
    return [
        _insn(BPF_LD | BPF_DW | BPF_IMM, dst=dst, src=BPF_PSEUDO_MAP_FD, imm=fd),
        _insn(0),
    ]


def _call(helper):
    return _insn(BPF_JMP | BPF_CALL, imm=helper)


def _jeq_imm(dst, imm, off):
    return _insn(BPF_JMP | BPF_JEQ | BPF_K, dst=dst, imm=imm, off=off)


def _exit():
    return _insn(BPF_JMP | BPF_EXIT)


def _rich_program():
    insns = [
        _mov_imm(2, 0),
        _stx_w(10, -4, 2),
        *_ld_map(1, 0),
        _mov_reg(2, 10),
        _add_imm(2, -4),
        _call(1),
        _jeq_imm(0, 0, 5),
        _ldx_w(1, 0, 0),
        _and_imm(1, 1),
        _jeq_imm(1, 0, 2),
        _mov_imm(0, 2),
        _exit(),
        _mov_imm(0, 1),
        _exit(),
        _mov_imm(0, 0),
    ]
    return insns


def _write_fixtures() -> None:
    verdict = FIXTURES / "xdp-verify-verdict.bpf"
    args = [
        "xdp-program",
        "--map-fd",
        "5",
        "--output",
        "blood/fixtures/xdp-verify-verdict.bpf",
    ]
    result = subprocess.run(
        [sys.executable, "-m", "firebreak", *args], cwd=ROOT, capture_output=True
    )
    if result.returncode != 0:
        raise SystemExit(f"xdp-program failed: {result.stderr.decode()}")
    (FIXTURES / "xdp-verify-tx.bpf").write_bytes(
        pack_program([_mov_imm(0, 3), _exit()])
    )
    (FIXTURES / "xdp-verify-unknown-return.bpf").write_bytes(
        pack_program([_ldx_w(0, 1, 0), _exit()])
    )
    (FIXTURES / "xdp-verify-ctx.bpf").write_bytes(
        pack_program([_ldx_w(0, 1, 0), _and_imm(0, 3), _exit()])
    )
    (FIXTURES / "xdp-verify-rich.bpf").write_bytes(pack_program(_rich_program()))
    (FIXTURES / "xdp-verify-empty.bpf").write_bytes(b"")
    (FIXTURES / "xdp-verify-truncated.bpf").write_bytes(b"\x95\x00\x00")
    if not verdict.exists():
        raise SystemExit("missing xdp-verify-verdict.bpf")


CASES = [
    ("default", ["xdp-verify"]),
    (
        "custom",
        ["xdp-verify", "--map-fd", "7", "--map-slots", "64", "--generation", "9"],
    ),
    ("any", ["xdp-verify", "--allow-return", "any"]),
    (
        "verdict-file",
        [
            "xdp-verify",
            "--program",
            "blood/fixtures/xdp-verify-verdict.bpf",
            "--expect-map-fd",
            "5",
        ],
    ),
    (
        "rich-file",
        ["xdp-verify", "--program", "blood/fixtures/xdp-verify-rich.bpf"],
    ),
    (
        "tx-file",
        [
            "xdp-verify",
            "--program",
            "blood/fixtures/xdp-verify-tx.bpf",
            "--allow-return",
            "tx",
        ],
    ),
    (
        "ctx-file",
        [
            "xdp-verify",
            "--program",
            "blood/fixtures/xdp-verify-ctx.bpf",
            "--allow-return",
            "any",
        ],
    ),
    (
        "err-disallowed",
        ["xdp-verify", "--allow-return", "drop"],
    ),
    (
        "err-expect-map-fd",
        [
            "xdp-verify",
            "--program",
            "blood/fixtures/xdp-verify-verdict.bpf",
            "--expect-map-fd",
            "6",
        ],
    ),
    (
        "err-unknown-return",
        [
            "xdp-verify",
            "--program",
            "blood/fixtures/xdp-verify-unknown-return.bpf",
        ],
    ),
    ("err-max-insns", ["xdp-verify", "--max-insns", "8"]),
    ("err-map-slots", ["xdp-verify", "--map-slots", "100"]),
    ("err-bad-action", ["xdp-verify", "--allow-return", "bogus"]),
    ("err-empty-action", ["xdp-verify", "--allow-return", " , "]),
    (
        "err-empty-file",
        ["xdp-verify", "--program", "blood/fixtures/xdp-verify-empty.bpf"],
    ),
    (
        "err-truncated",
        ["xdp-verify", "--program", "blood/fixtures/xdp-verify-truncated.bpf"],
    ),
    ("err-value-size", ["xdp-verify", "--value-size", "8"]),
]


def main() -> int:
    _write_fixtures()
    manifest = []
    for name, base_args in CASES:
        is_error = name.startswith("err-")
        variants = [("", [])] if is_error else [("text", []), ("json", ["--json"])]
        for suffix, extra in variants:
            args = [*base_args, *extra]
            result = subprocess.run(
                [sys.executable, "-m", "firebreak", *args],
                cwd=ROOT,
                capture_output=True,
                check=False,
            )
            out_text = result.stdout.decode("utf-8").replace("\r\n", "\n")
            err_text = result.stderr.decode("utf-8").replace("\r\n", "\n")
            if is_error:
                if result.returncode != 2:
                    raise SystemExit(f"expected rc 2 for {args}: {result.returncode}")
                if out_text != "":
                    raise SystemExit(f"expected empty stdout for {args}")
                out_name = f"xdp-verify.{name}.expected.err"
                (FIXTURES / out_name).write_bytes(err_text.encode("utf-8"))
                manifest.append(
                    {"name": name, "args": args, "rc": 2, "stderr": out_name}
                )
                print(f"wrote {out_name} ({len(err_text)} bytes)")
                continue
            if result.returncode != 0:
                raise SystemExit(
                    f"python oracle failed for {args}: {result.stderr.decode()}"
                )
            std_name = f"xdp-verify.{name}.{suffix}.expected"
            (FIXTURES / std_name).write_bytes(out_text.encode("utf-8"))
            manifest.append(
                {
                    "name": f"{name}.{suffix}",
                    "args": args,
                    "rc": 0,
                    "stdout": std_name,
                }
            )
            print(f"wrote {std_name} ({len(out_text)} bytes)")
    (MANIFEST).write_bytes((json.dumps(manifest, indent=2) + "\n").encode("utf-8"))
    print(f"wrote {MANIFEST.name} ({len(manifest)} cases)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
