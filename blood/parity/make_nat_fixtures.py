"""Generate NAT parity fixtures and Python-reference expected outputs.

Run from the repo root:

    python blood/parity/make_nat_fixtures.py

The Python NAT stage (``firebreak/nat.py`` plus ``firebreak nat``) is the
reference oracle. This script writes the NAT rule fixtures and a deterministic
synthetic pcap into ``blood/fixtures/`` and captures the exact text and JSON
output of ``python -m firebreak nat`` for each case.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tests import pcapgen  # noqa: E402

FIXTURES = ROOT / "blood" / "fixtures"

SNAT_RULES = """version: 1
rules:
  - name: egress-pool
    action: snat
    src: 10.0.0.0/24
    protocol: tcp
    ports: 40000-40002
    to: 203.0.113.5
  - name: dns-udp
    action: snat
    src: 10.0.0.0/24
    protocol: udp
    dst_port: 53
    to: 203.0.113.5
  - name: ping
    action: snat
    src: 10.0.0.0/24
    protocol: icmp
    to: 203.0.113.5
"""

DNAT_RULES = """version: 1
rules:
  - name: web-forward
    action: dnat
    dst: 203.0.113.5
    protocol: tcp
    dst_port: 443
    to: 10.0.0.10
    port: 8443
  - name: dns-forward
    action: dnat
    dst: 203.0.113.5
    protocol: udp
    src: 192.0.2.0/24
    to: 10.0.0.53
"""

PAYLOAD = b"\x00" * 4
BASE_TS = 1_700_000_000


def _tcp(src: str, dst: str, sport: int, dport: int, flags: int) -> bytes:
    l4 = pcapgen.tcp(sport, dport, flags=flags, payload=PAYLOAD)
    return pcapgen.ethernet(pcapgen.ipv4(src, dst, 6, l4))


def _udp(src: str, dst: str, sport: int, dport: int) -> bytes:
    l4 = pcapgen.udp(sport, dport, payload=PAYLOAD)
    return pcapgen.ethernet(pcapgen.ipv4(src, dst, 17, l4))


def _icmp(src: str, dst: str) -> bytes:
    l4 = pcapgen.icmp(payload=PAYLOAD)
    return pcapgen.ethernet(pcapgen.ipv4(src, dst, 1, l4))


def _arp() -> bytes:
    return pcapgen.ethernet(b"\x00" * 28, ethertype=0x0806)


def _sample_frames() -> list[tuple[int, int, bytes]]:
    syn = pcapgen.TCP_SYN
    syn_ack = pcapgen.TCP_SYN | pcapgen.TCP_ACK
    ack = pcapgen.TCP_ACK
    entries: list[tuple[int, int, bytes]] = [
        (0, _tcp("10.0.0.1", "8.8.8.8", 40001, 53, syn)),
        (1, _tcp("8.8.8.8", "203.0.113.5", 53, 40001, ack)),
        (2, _tcp("10.0.0.2", "1.1.1.1", 50000, 443, syn)),
        (3, _tcp("10.0.0.3", "1.1.1.1", 50000, 443, syn)),
        (4, _tcp("10.0.0.4", "1.1.1.1", 50000, 443, syn)),
        (5, _icmp("10.0.0.5", "8.8.8.8")),
        (6, _icmp("8.8.8.8", "203.0.113.5")),
        (7, _udp("10.0.0.6", "8.8.8.8", 53000, 53)),
        (8, _udp("8.8.8.8", "203.0.113.5", 53, 53000)),
        (9, _udp("192.0.2.9", "203.0.113.5", 53000, 53)),
        (10, _udp("10.0.0.53", "192.0.2.9", 53, 53000)),
        (11, _tcp("198.51.100.7", "203.0.113.5", 52000, 443, syn)),
        (12, _tcp("10.0.0.10", "198.51.100.7", 8443, 52000, syn_ack)),
        (13, _arp()),
        (14, _udp("10.0.0.7", "8.8.8.8", 40000, 53)),
        (15, _tcp("10.0.0.8", "1.1.1.1", 50000, 443, syn)),
        (16, _tcp("1.1.1.1", "203.0.113.5", 443, 40000, ack)),
    ]
    frames: list[tuple[int, int, bytes]] = []
    for index, frame in entries:
        if index < 15:
            ts_sec = BASE_TS
            ts_frac = index + 1
        else:
            ts_sec = BASE_TS + 301
            ts_frac = index - 14
        frames.append((ts_sec, ts_frac, frame))
    return frames


def _write_fixtures() -> None:
    (FIXTURES / "nat-snat.yaml").write_text(SNAT_RULES, encoding="utf-8", newline="\n")
    (FIXTURES / "nat-dnat.yaml").write_text(DNAT_RULES, encoding="utf-8", newline="\n")
    (FIXTURES / "nat-sample.pcap").write_bytes(pcapgen.pcap(_sample_frames()))


CASES = [
    ("nat-snat", "nat-sample"),
    ("nat-dnat", "nat-sample"),
    ("nat-snat", "sample-us"),
]


def _run_reference(rules_name: str, pcap_name: str, json_output: bool) -> str:
    cmd = [
        sys.executable,
        "-m",
        "firebreak",
        "nat",
        "--nat",
        f"blood/fixtures/{rules_name}.yaml",
    ]
    if json_output:
        cmd.append("--json")
    cmd.append(f"blood/fixtures/{pcap_name}.pcap")
    result = subprocess.run(cmd, cwd=ROOT, capture_output=True, check=False)
    if result.returncode != 0:
        raise SystemExit(result.stderr.decode("utf-8", errors="replace"))
    return result.stdout.decode("utf-8").replace("\r\n", "\n")


def main() -> None:
    _write_fixtures()
    for rules_name, pcap_name in CASES:
        for json_output, suffix in ((False, "txt"), (True, "json")):
            text = _run_reference(rules_name, pcap_name, json_output)
            out = FIXTURES / f"{rules_name}.{pcap_name}.expected.{suffix}"
            out.write_text(text, encoding="utf-8", newline="\n")
            print(f"wrote {out.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
