#!/usr/bin/env python3
"""Generate Blood parity tests for the CPU signature scanner from Python.

The Python implementation in ``firebreak/signatures.py`` is the reference
oracle. This script builds deterministic synthetic signature documents and
packets, runs the Python parser/scanner over them, and writes
``blood/signatures_parity_tests.blood`` with the exact expected
matches and summary counters. Run ``blood test`` in ``blood/`` afterwards.

Usage (from the repo root):

    python blood/parity/check_signatures_parity.py
    cd blood && blood test
"""

from __future__ import annotations

import random
import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from firebreak.signatures import SignatureScanner, parse_signatures_text  # noqa: E402

SEED = 20261231
OUT = ROOT / "blood" / "signatures_parity_tests.blood"

CONTENT_POOL = ["GET /", "Host:", "SSH-2.0-", "HTTP/1.1", "caf\u00e9", "xx", "A", "c0ffee"]
REGEX_POOL = [
    "^SSH-2\\.0-",
    "GET /[a-z]+",
    "a*",
    "b+",
    "[0-9]{2,4}",
    "x.y",
    "(foo|bar)+",
    "\\xde\\xad",
]
CIDRS = ["10.0.0.0/8", "10.0.0.0/24", "192.0.2.0/24", "192.168.1.1", "0.0.0.0/0", "172.16.0.0/12"]
PORTS = [80, 22, 443, 8000, "1024-65535", "8000-8080", "0-65535"]
FLAGS = ["syn", "ack", "psh+ack", "fin", "s", "r+a", ["syn", "ack"]]
SEVERITIES = ["info", "low", "medium", "high", "critical"]
PAYLOAD_TOKENS = [
    b"GET /index HTTP/1.1\r\n",
    b"xx Host: example.com\r\n",
    b"SSH-2.0-OpenSSH_9.6\r\n",
    b"foo bar foo",
    b"aabbaa",
    b"c0ffee",
    b"\xde\xad\xbe\xef",
    b"caf\xc3\xa9",
    b"CAF\xc3\xa9",
    b"xxxxxxx",
    b"12345",
    b"",
]
ASCII_FORMS = [b"a", b"b", b"x", b"X", b"A", b"z", b"0", b"9", b" ", b"/", b":", b"-"]


def random_payload(rng: random.Random) -> bytes:
    parts: list[bytes] = []
    for _ in range(rng.randint(0, 3)):
        if rng.random() < 0.75:
            parts.append(rng.choice(PAYLOAD_TOKENS))
        else:
            parts.append(bytes(rng.randrange(256) for _ in range(rng.randint(1, 12))))
    if rng.random() < 0.25:
        parts.append(bytes(rng.choice(ASCII_FORMS)[0] for _ in range(rng.randint(1, 10))))
    return b"".join(parts)


def random_signature(rng: random.Random, index: int) -> dict:
    sig: dict = {"name": f"sig-{index}"}
    kind = rng.choice(["content", "hex", "regex"])
    if kind == "content":
        text = rng.choice(CONTENT_POOL)
        if rng.random() < 0.3:
            text = text[:1].upper() + text[1:]
        sig["content"] = text
        if rng.random() < 0.4:
            sig["nocase"] = True
    elif kind == "hex":
        data = bytes(rng.randrange(256) for _ in range(rng.randint(1, 6)))
        hex_text = data.hex()
        sep = rng.choice(["", " ", "  "])
        if sep:
            hex_text = sep.join(hex_text[i : i + 2] for i in range(0, len(hex_text), 2))
        if rng.random() < 0.5:
            hex_text = hex_text.upper()
        sig["hex"] = hex_text
    else:
        sig["regex"] = rng.choice(REGEX_POOL)
        if rng.random() < 0.4:
            sig["nocase"] = True
    if rng.random() < 0.35:
        sig["protocol"] = rng.choice(["tcp", "udp", "icmp", "any", 6, 17, 255])
    if rng.random() < 0.2:
        sig["src"] = rng.choice(CIDRS)
    if rng.random() < 0.2:
        sig["dst"] = rng.choice(CIDRS)
    if rng.random() < 0.2:
        sig["src_port"] = rng.choice(PORTS)
    if rng.random() < 0.2:
        sig["dst_port"] = rng.choice(PORTS)
    if rng.random() < 0.15:
        sig["tcp_flags"] = rng.choice(FLAGS)
    if rng.random() < 0.5:
        sig["severity"] = rng.choice(SEVERITIES)
    if rng.random() < 0.35:
        sig["description"] = rng.choice(["desc one", "request line", ""]) 
    return sig


def random_packet(rng: random.Random) -> SimpleNamespace:
    parsed = rng.random() > 0.12
    proto = rng.choice([6, 17, 1, None])
    src = rng.choice(["10.0.0.1", "10.0.0.5", "10.0.1.5", "192.0.2.9", "192.168.1.7", "8.8.8.8"])
    dst = rng.choice(["10.0.0.2", "192.0.2.9", "192.168.1.10", "172.16.4.5", "93.184.216.34"])
    if proto in (6, 17):
        src_port = rng.choice([None, 1234, 40000, 80, 1024, 5353])
        dst_port = rng.choice([None, 80, 81, 22, 443, 8000, 8080, 9000])
    else:
        src_port = None
        dst_port = None
    flags = rng.choice([0x18, 0x02, 0x10, 0x12, 0x00, None]) if proto == 6 else None
    return SimpleNamespace(
        parsed=parsed,
        src_ip=ip_int(src) if parsed else 0,
        dst_ip=ip_int(dst) if parsed else 0,
        protocol=proto if parsed else None,
        src_port=src_port if parsed else None,
        dst_port=dst_port if parsed else None,
        tcp_flags=flags if parsed else None,
        payload=random_payload(rng) if parsed else b"",
    )


def ip_int(text: str) -> int:
    value = 0
    for part in text.split("."):
        value = (value << 8) | int(part)
    return value


def yaml_quote(value: object) -> str:
    text = str(value)
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def dump_doc(signatures: list[dict]) -> str:
    lines = ["version: 1", "signatures:"]
    for sig in signatures:
        first = True
        for key, value in sig.items():
            prefix = "  - " if first else "    "
            first = False
            if isinstance(value, list):
                lines.append(f"{prefix}{key}: [{', '.join(yaml_quote(v) for v in value)}]")
            elif isinstance(value, bool):
                lines.append(f"{prefix}{key}: {'true' if value else 'false'}")
            elif isinstance(value, int):
                lines.append(f"{prefix}{key}: {value}")
            else:
                lines.append(f"{prefix}{key}: {yaml_quote(value)}")
    return "\n".join(lines) + "\n"


def bytes_literal(data: bytes) -> str:
    return 'b"' + "".join(f"\\x{b:02x}" for b in data) + '"'


def packet_expr(pkt: SimpleNamespace, index: int) -> list[str]:
    opt_proto = ".None" if pkt.protocol is None else f".Some({pkt.protocol}u8)"
    opt_sp = ".None" if pkt.src_port is None else f".Some({pkt.src_port}u16)"
    opt_dp = ".None" if pkt.dst_port is None else f".Some({pkt.dst_port}u16)"
    opt_fl = ".None" if pkt.tcp_flags is None else f".Some({pkt.tcp_flags}u8)"
    payload = bytes_literal(pkt.payload) if pkt.payload else "[]"
    parsed = "true" if pkt.parsed else "false"
    line = (
        f"    packets.push(SignaturePacket {{ parsed: {parsed}, src_ip: {pkt.src_ip}u32, "
        f"dst_ip: {pkt.dst_ip}u32, protocol: {opt_proto}, src_port: {opt_sp}, dst_port: {opt_dp}, "
        f"tcp_flags: {opt_fl}, payload: {payload} }})"
    )
    return [line]


def main() -> None:
    rng = random.Random(SEED)
    cases: list[list[dict]] = []
    # Curated edge cases first.
    cases.append([
        {"name": "http-get", "content": "GET /", "protocol": "tcp", "dst_port": 80},
        {"name": "ssh-banner", "regex": "^SSH-2\\.0-", "protocol": "tcp", "dst_port": 22},
        {"name": "magic-bytes", "hex": "de ad be ef"},
        {"name": "host-header", "content": "Host:", "nocase": True, "dst_port": "8000-8080"},
        {"name": "lazy", "regex": "a*"},
        {"name": "web-get", "content": "GET /", "src": "10.0.0.0/24", "dst": "192.0.2.0/24",
         "src_port": "1024-65535", "dst_port": 80, "tcp_flags": "psh+ack"},
    ])
    for _ in range(36):
        count = rng.randint(1, 5)
        cases.append([random_signature(rng, i) for i in range(count)])

    test_blocks: list[str] = []
    total_matches = 0
    packet_pool: list[SimpleNamespace] = []
    for _ in range(40):
        packet_pool.append(random_packet(rng))

    for case_index, sigs in enumerate(cases):
        doc = dump_doc(sigs)
        if '"#' in doc:
            raise SystemExit(f"case {case_index}: YAML doc contains '" + '#"')
        parsed = parse_signatures_text(doc, "<parity>")
        assert [s.name for s in parsed.signatures] == [s["name"] for s in sigs]
        packets = [rng.choice(packet_pool) for _ in range(8)]
        scanner = SignatureScanner(parsed)
        match_parts: list[str] = []
        for pkt in packets:
            for m in scanner.scan_packet(pkt):
                match_parts.append(f"{m.signature}:{m.kind}:{m.offset}:{m.length}")
        summary = scanner.summary()
        expected_matches = ",".join(match_parts)
        total_matches += len(match_parts)
        hits_parts = [f"{item['name']}={item['matches']}" for item in summary["signatures"]]
        expected_summary = (
            f"packets={summary['packets']} unparsed={summary['unparsed']} "
            f"with_matches={summary['packets_with_matches']} total={summary['total_matches']} "
            f"hits={','.join(hits_parts)}"
        )
        block: list[str] = []
        block.append(f'test "parity case {case_index}" {{')
        block.append(f'    let doc: str = r#"{doc}"#')
        block.append("    let sigset = parse_signatures_text(doc, \"<parity>\")?")
        block.append("    let scanner = new_scanner(sigset)")
        block.append("    let packets: Vec<SignaturePacket> = []")
        for pkt_index, pkt in enumerate(packets):
            block.extend(packet_expr(pkt, pkt_index))
        block.append("    let ms = scan_packets(mut scanner, packets)")
        block.append("    let lines: str = \"\"")
        block.append("    for i in 0..ms.len() {")
        block.append("        if i > 0u64 { lines.push(\",\") }")
        block.append("        lines.push(ms[i].signature.clone())")
        block.append("        lines.push(\":\")")
        block.append("        lines.push(ms[i].kind.clone())")
        block.append("        lines.push(\":\")")
        block.append("        lines.push_u64(ms[i].offset)")
        block.append("        lines.push(\":\")")
        block.append("        lines.push_u64(ms[i].length)")
        block.append("    }")
        block.append(f'    assert lines == "{expected_matches}"')
        block.append("    let s = summary(scanner)")
        block.append("    let hits: str = \"\"")
        block.append("    for i in 0..s.signatures.len() {")
        block.append("        if i > 0u64 { hits.push(\",\") }")
        block.append("        hits.push(s.signatures[i].name.clone())")
        block.append("        hits.push(\"=\")")
        block.append("        hits.push_u64(s.signatures[i].matches)")
        block.append("    }")
        block.append('    let summary_line: str = "packets=${s.packets} unparsed=${s.unparsed} with_matches=${s.packets_with_matches} total=${s.total_matches} hits=${hits}"')
        block.append(f'    assert summary_line == "{expected_summary}"')
        block.append("}")
        test_blocks.append("\n".join(block))

    header = (
        "// Generated by blood/parity/check_signatures_parity.py from the Python\n"
        "// reference implementation (firebreak/signatures.py). Do not edit by hand.\n"
        "namespace firebreak\n\n"
    )
    OUT.write_text(header + "\n".join(test_blocks) + "\n", encoding="utf-8", newline="\n")
    print(f"wrote {len(test_blocks)} parity cases ({total_matches} expected matches) to {OUT.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
