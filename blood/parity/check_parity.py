"""Differential parity check: Blood CLI vs the Python reference.

Run from the repo root after building the Blood binary, e.g.:
    blood build firebreak.cli.main -o firebreak-blood.exe   (from blood/)
    python blood/parity/check_parity.py --blood ./firebreak-blood.exe

Generates rules/pcap fixtures with the test builders and compares stdout and
exit codes of `python -m firebreak pcap` and the Blood binary byte-for-byte.
"""

from __future__ import annotations

import argparse
import json
import random
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import pcapgen  # noqa: E402


def run(cmd: list[str], cwd: Path) -> tuple[int, bytes, bytes]:
    import os

    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT)
    proc = subprocess.run(cmd, cwd=cwd, capture_output=True, env=env)
    return proc.returncode, proc.stdout, proc.stderr


def build_frames() -> list[bytes]:
    frames: list[bytes] = []
    frames.append(pcapgen.ethernet(pcapgen.ipv4("10.1.2.3", "10.0.0.2", 6, pcapgen.tcp(1234, 80, flags=0x12, seq=1000))))
    frames.append(pcapgen.ethernet(pcapgen.ipv4("10.1.2.3", "10.0.0.2", 6, pcapgen.tcp(1234, 22, flags=0x02))))
    frames.append(pcapgen.ethernet(pcapgen.ipv4("10.0.0.1", "8.8.8.8", 17, pcapgen.udp(5353, 53, b"query"))))
    frames.append(pcapgen.ethernet(pcapgen.ipv4("10.0.0.3", "10.0.0.4", 1, pcapgen.icmp(payload=b"ping"))))
    frames.append(pcapgen.ethernet(pcapgen.ipv4("192.168.1.5", "10.0.0.9", 6, pcapgen.tcp(5000, 443, flags=0x10)), vlans=(100,)))
    frames.append(pcapgen.ethernet(pcapgen.ipv4("192.168.1.5", "10.0.0.9", 6, pcapgen.tcp(5001, 443, flags=0x10)), vlans=(100, 200)))
    frames.append(pcapgen.ethernet(pcapgen.ipv4("10.9.9.9", "10.0.0.9", 6, pcapgen.tcp(4000, 80, flags=0x12), flags_fragment=0x0001)))
    frames.append(pcapgen.ethernet(pcapgen.ipv4("10.9.9.9", "10.0.0.9", 6, pcapgen.tcp(4000, 80, flags=0x12), flags_fragment=0x2000)))
    frames.append(pcapgen.ethernet(pcapgen.ipv4("10.1.2.3", "10.0.0.2", 6, pcapgen.tcp(1234, 85, flags=0x12, data_offset=6, options=b"\x01\x01\x01\x01"), ihl=6)))
    frames.append(pcapgen.ethernet(pcapgen.ipv4("10.1.2.3", "10.0.0.2", 6, pcapgen.tcp(1234, 80, flags=0x12), total_length=40)))
    frames.append(pcapgen.ethernet(b"\x01" * 8, ethertype=0x0806))
    frames.append(pcapgen.ethernet(b"\x60" + b"\x00" * 39, ethertype=0x86DD))
    frames.append(b"\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00" + b"\x00" * 22)
    frames.append(b"\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00" + b"\x00" * 3)
    frames.append(b"\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00")
    frames.append(b"")
    frames.append(b"\x00" * 13)

    rng = random.Random(20261231)
    for _ in range(150):
        # Random IPv4-ish frames to exercise parser edge cases.
        ihl = rng.choice([0, 4, 5, 5, 5, 6, 15])
        proto = rng.choice([6, 17, 1, 47])
        payload = bytes(rng.randrange(256) for _ in range(rng.randrange(0, 60)))
        flags_frag = rng.choice([0, 0x2000, 0x0001, 0x1FFF, 0x4000])
        total_length = rng.choice([None, 0, 20, 28, 40, 100])
        ip = pcapgen.ipv4("10.0.0.1", "10.0.0.2", proto, payload, ihl=ihl if ihl >= 5 else 5, flags_fragment=flags_frag, total_length=total_length)
        if ihl < 5:
            ip = bytes([0x40 | ihl]) + ip[1:]
        frames.append(pcapgen.ethernet(ip))
    return frames


def build_pcaps(frames: list[bytes]) -> dict[str, bytes]:
    pcaps: dict[str, bytes] = {}
    pcaps["le_micro.pcap"] = pcapgen.pcap([(1700000000 + i, (i * 7919) % 1_000_000, f) for i, f in enumerate(frames)])
    pcaps["be_micro.pcap"] = pcapgen.pcap([(1700000000 + i, (i * 13) % 1_000_000, f) for i, f in enumerate(frames)], endian=">")
    pcaps["le_nano.pcap"] = pcapgen.pcap([(1700000000 + i, (i * 104729) % 1_000_000_000, f) for i, f in enumerate(frames)], nanosecond=True)
    pcaps["be_nano.pcap"] = pcapgen.pcap([(1700000000 + i, (i * 7) % 1_000_000_000, f) for i, f in enumerate(frames)], endian=">", nanosecond=True)
    pcaps["empty.pcap"] = pcapgen.pcap([])
    return pcaps


RULES: dict[str, str] = {
    "web-baseline.yaml": (ROOT / "examples" / "rulepacks" / "web-baseline" / "rules.yaml").read_text(encoding="utf-8"),
    "dns-guard.yaml": (ROOT / "examples" / "rulepacks" / "dns-guard" / "rules.yaml").read_text(encoding="utf-8"),
    "custom.yaml": """
version: 1
default_action: mark
rules:
  - name: allow-web
    action: accept
    src: 10.0.0.0/8
    protocol: tcp
    dst_port: 80-90
    tcp_flags: syn+ack
  - name: dns
    action: log
    protocol: udp
    dst_port: 53
  - name: ping
    action: accept
    protocol: icmp
  - name: ephemeral-lan
    action: accept
    src_port: 1024-65535
    dst: 192.168.0.0/16
  - name: catch-all-http
    action: accept
    dst_port: 443
""",
    "empty-rules.yaml": "default_action: drop\nrules: []\n",
}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--blood", required=True, help="path to built Blood firebreak binary")
    parser.add_argument("--python", default=sys.executable)
    args = parser.parse_args()
    blood = Path(args.blood).resolve()

    frames = build_frames()
    pcaps = build_pcaps(frames)
    failures: list[str] = []
    checked = 0
    with tempfile.TemporaryDirectory() as tmp:
        td = Path(tmp)
        for name, text in RULES.items():
            (td / name).write_text(text, encoding="utf-8")
        for name, data in pcaps.items():
            (td / name).write_bytes(data)
        for rname in RULES:
            for pname in pcaps:
                for extra in ([], ["--json"]):
                    py_cmd = [args.python, "-m", "firebreak", "pcap", "--rules", rname, *extra, pname]
                    b_cmd = [str(blood), "pcap", "--rules", rname, *extra, pname]
                    py_rc, py_out, py_err = run(py_cmd, td)
                    b_rc, b_out, b_err = run(b_cmd, td)
                    # Python text-mode stdout uses CRLF on Windows; compare content.
                    py_out = py_out.replace(b"\r\n", b"\n")
                    b_out = b_out.replace(b"\r\n", b"\n")
                    checked += 1
                    if py_rc != b_rc or py_out != b_out:
                        failures.append(
                            f"{rname} {pname} {extra}: rc py={py_rc} blood={b_rc}; "
                            f"stdout equal={py_out == b_out}; py_err={py_err!r} blood_err={b_err!r}"
                        )
        # Error paths: compare exit codes and stderr category.
        error_cases = [
            (["pcap", "--rules", "missing.yaml", "le_micro.pcap"], 1),
            (["pcap", "--rules", "custom.yaml", "missing.pcap"], 1),
            (["pcap", "--rules", "custom.yaml"], 2),
            (["pcap", "le_micro.pcap"], 2),
        ]
        for cmd_args, expected_rc in error_cases:
            py_rc, _, py_err = run([args.python, "-m", "firebreak", *cmd_args], td)
            b_rc, _, b_err = run([str(blood), *cmd_args], td)
            checked += 1
            if py_rc != expected_rc or b_rc != expected_rc:
                failures.append(f"error case {cmd_args}: py_rc={py_rc} blood_rc={b_rc} expected={expected_rc}")
            elif not b_err.startswith(b"error: "):
                failures.append(f"error case {cmd_args}: unexpected blood stderr {b_err!r}")
        # JSON sanity on one case.
        _, out, _ = run([str(blood), "pcap", "--json", "--rules", "custom.yaml", "le_micro.pcap"], td)
        json.loads(out.decode("utf-8"))  # raises if malformed

    if failures:
        print(f"PARITY FAILURES ({len(failures)} of {checked} checks):")
        for f in failures[:20]:
            print(" -", f)
        return 1
    print(f"parity ok: {checked} differential checks matched")
    print(f"frames per pcap: {len(frames)}; rules files: {len(RULES)}; pcaps: {len(pcaps)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
