#!/usr/bin/env python3
"""Generate the Python-oracle parity replay for the Blood GPU kernel model
(``blood/gpu.blood``: ``compile_rule_table``, ``pack_frames``, the header
parser kernel model and the classifier kernel model).

Run from the repository root on a host with a CUDA GPU (the oracle executes
the real Numba CUDA kernels):

    python blood/parity/make_gpu_fixtures.py

Writes the synthetic flavor pcap and rule fixtures used by the CLI parity
tests (``blood/fixtures/gpu-flavors.pcap``, ``gpu-rules.yaml``,
``gpu-rules-mark.yaml``) and rewrites ``blood/gpu_parity_tests.blood`` with
the expected transcript produced by the Python reference on the CUDA device.
"""

from __future__ import annotations

import io
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "blood" / "fixtures"
BLOOD = ROOT / "blood"

if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from firebreak import gpu  # noqa: E402
from firebreak.pcap import iter_pcap_frames  # noqa: E402
from firebreak.rules import parse_rules_text  # noqa: E402

RULES_DROP_YAML = """version: 1
default_action: drop
rules:
  - name: admin-https
    action: accept
    src: 10.1.0.0/16
    dst: 192.168.1.0/24
    protocol: tcp
    src_port: 40000-40010
    dst_port: 443
    tcp_flags: syn
  - name: dns-udp
    action: accept
    protocol: udp
    dst_port: 53
  - name: syn-only
    action: drop
    tcp_flags: syn
  - name: odd-proto
    action: log
    protocol: 47
  - name: internal-net
    action: mark
    src: 10.0.0.0/8
  - name: tail-web
    action: log
    dst_port: 80-443
"""

RULES_MARK_YAML = """version: 1
default_action: mark
rules:
  - name: ack-psh
    action: log
    tcp_flags: [ack, psh]
  - name: catch-src
    action: accept
    src: 192.168.0.0/16
  - name: catch-all-port
    action: drop
    dst_port: 1-65535
"""


def _ipv4(src: bytes, dst: bytes, proto: int, payload: bytes, *, ihl: int = 5,
          total_length: int | None = None, frag_field: int = 0) -> bytes:
    header_len = ihl * 4
    if total_length is None:
        total_length = header_len + len(payload)
    header = bytearray(header_len)
    header[0] = (4 << 4) | ihl
    header[1] = 0
    header[2] = (total_length >> 8) & 0xFF
    header[3] = total_length & 0xFF
    header[4] = 0x13
    header[5] = 0x37
    header[6] = (frag_field >> 8) & 0xFF
    header[7] = frag_field & 0xFF
    header[8] = 64
    header[9] = proto
    header[12:16] = src
    header[16:20] = dst
    return bytes(header) + payload


def _eth(payload: bytes, ethertype: int = 0x0800) -> bytes:
    return (
        bytes.fromhex("020000000002")
        + bytes.fromhex("020000000001")
        + struct.pack(">H", ethertype)
        + payload
    )


def _tcp(sport: int, dport: int, flags: int, *, data_offset: int = 5,
         payload: bytes = b"") -> bytes:
    header = struct.pack(
        ">HHIIBBHHH", sport, dport, 0x11223344, 0, (data_offset << 4), flags, 1024, 0, 0
    )
    return header + payload


def _udp(sport: int, dport: int, payload: bytes = b"") -> bytes:
    return struct.pack(">HHHH", sport, dport, 8 + len(payload), 0) + payload


def flavor_frames() -> list[bytes]:
    src = bytes([10, 1, 2, 3])
    dst = bytes([192, 168, 1, 10])
    tcp = _tcp(40000, 443, 0x02)
    frames: list[bytes] = [
        _eth(_ipv4(src, dst, 6, tcp)),  # 0: admin-https match
        _eth(_ipv4(src, dst, 17, _udp(53000, 53, b"dns"))),  # 1: dns-udp
        _eth(_ipv4(src, dst, 1, b"\x08\x00\x00\x00")),  # 2: icmp -> tail default
        _eth(b"\x00\x64" + _ipv4(src, dst, 6, tcp), 0x8100),  # 3: single VLAN
        _eth(b"\x00\x64\x00\x65" + _ipv4(src, dst, 17, _udp(53000, 53)), 0x88A8),  # 4: stacked VLAN
        _eth(_ipv4(src, dst, 6, tcp, ihl=6)),  # 5: IPv4 options (IHL 24)
        # 6: UDP l4_len 4 -> unparsed
        _eth(_ipv4(src, dst, 17, b"\x00\x01\x00\x02", total_length=24)),
        _eth(_ipv4(src, dst, 6, b"\x00" * 19)),  # 7: TCP l4_len 19 -> unparsed
        _eth(_ipv4(src, dst, 6, _tcp(1, 2, 0x02, data_offset=4))),  # 8: bad TCP data offset
        _eth(_ipv4(src, dst, 6, b"\xde\xad", frag_field=(185 << 3))),  # 9: non-first fragment
        _eth(_ipv4(src, dst, 6, tcp, frag_field=0x2000)),  # 10: first fragment (MF)
        _eth(bytes.fromhex("0001080006040001000000000000000000000000"), 0x0806),  # 11: ARP
        bytes.fromhex("020000000002"),  # 12: short Ethernet -> unparsed
        _eth(_ipv4(src, dst, 6, b"")[:10]),  # 13: truncated IPv4 -> unparsed
        _eth(_ipv4(src, dst, 17, _udp(53000, 53), total_length=0)),  # 14: TSO total_length 0
        _eth(_ipv4(src, dst, 6, tcp, total_length=10)),  # 15: total_length < ihl -> unparsed
        # 16: truncated capture, TCP header intact
        _eth(_ipv4(src, dst, 6, tcp, total_length=200)[:54]),
        _eth(_ipv4(src, dst, 6, _tcp(0, 65535, 0x12))),  # 17: boundary ports and flags
        _eth(_ipv4(src, dst, 47, b"\x00\x00\x00\x00")),  # 18: GRE (odd-proto)
        _eth(_ipv4(src, dst, 6, b"\x00")),  # 19: IP version nibble 4 but ihl 5, short l4
        b"",  # 20: zero-length frame
        _eth(_ipv4(src, dst, 6, tcp) + b"\x00" * 8),  # 21: trailing padding past total_length
        _eth(_ipv4(bytes([192, 168, 1, 20]), dst, 6, _tcp(1000, 80, 0x02))),  # 22: internal-net
    ]
    bad_version = bytearray(frames[0])
    bad_version[14] = 0x65  # nibble 6
    frames.insert(20, bytes(bad_version))  # 20: bad version; zero-length shifts to 21
    return frames


def pcap_bytes(frames: list[bytes]) -> bytes:
    out = bytearray()
    out += struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    ts_sec = 1700000100
    for index, data in enumerate(frames):
        out += struct.pack("<IIII", ts_sec + index, index * 1111, len(data), len(data))
        out += data
    return bytes(out)


def frame_bytes(pcap_file: Path) -> list[bytes]:
    return [f.data for f in iter_pcap_frames(io.BytesIO(pcap_file.read_bytes()))]


def raw_frames(pcap_file: Path):
    return list(iter_pcap_frames(io.BytesIO(pcap_file.read_bytes())))


def rules_section(kind: str, ruleset) -> list[str]:
    table = gpu.compile_rule_table(ruleset)
    lines = [f"== rules {kind} =="]
    for index, row in enumerate(table.meta.tolist()):
        name = table.rule_names[index]
        lines.append(
            f"rule {index} {name} action={row[gpu.COL_ACTION]} "
            f"predicates={row[gpu.COL_PREDICATES]} "
            f"src={row[gpu.COL_SRC_NETWORK]} src_mask={row[gpu.COL_SRC_MASK]} "
            f"dst={row[gpu.COL_DST_NETWORK]} dst_mask={row[gpu.COL_DST_MASK]} "
            f"protocol={row[gpu.COL_PROTOCOL]} "
            f"src_port={row[gpu.COL_SRC_PORT_LO]}-{row[gpu.COL_SRC_PORT_HI]} "
            f"dst_port={row[gpu.COL_DST_PORT_LO]}-{row[gpu.COL_DST_PORT_HI]} "
            f"tcp_flags={row[gpu.COL_TCP_FLAGS]}"
        )
    return lines


def pack_section(kind: str, frames: list[bytes]) -> list[str]:
    matrix, lengths = gpu.pack_frames(frames)
    width = int(matrix.shape[1])
    flat = bytes(int(v) for v in matrix.reshape(-1).tolist())
    length_text = ",".join(str(int(v)) for v in lengths.tolist())
    return [
        f"== pack {kind} ==",
        f"packed count={len(frames)} width={width}",
        f"lengths {length_text}",
        f"matrix {flat.hex()}",
    ]


def parse_section(kind: str, batch) -> list[str]:
    lines = [f"== parse {kind} ==", f"parsed-count {batch.parsed_count}"]
    count = batch.count
    for i in range(count):
        lines.append(
            f"header {i} parsed={int(batch.parsed[i])} "
            f"src_ip={int(batch.src_ip[i])} dst_ip={int(batch.dst_ip[i])} "
            f"protocol={int(batch.protocol[i])} "
            f"src_port={int(batch.src_port[i])} dst_port={int(batch.dst_port[i])} "
            f"tcp_flags={int(batch.tcp_flags[i])}"
        )
    return lines


def classify_section(kind: str, batch) -> list[str]:
    lines = [f"== classify {kind} =="]
    hits = ",".join(str(int(v)) for v in batch.rule_hits.tolist())
    lines.append(f"default-hits {int(batch.default_hits)}")
    lines.append(f"rule-hits {hits}")
    for i in range(batch.count):
        lines.append(
            f"verdict {i} rule_index={int(batch.rule_index[i])} "
            f"action={int(batch.action[i])} flow_hash={int(batch.flow_hash[i])}"
        )
    return lines


def blood_string_literal(text: str) -> str:
    return (
        text.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\n", "\\n")
    )


def main() -> int:
    if not gpu.gpu_available():
        raise SystemExit(
            "CUDA device required: the oracle runs the real Numba CUDA kernels "
            "(see docs/gpu-environment.md)"
        )

    (FIXTURES / "gpu-rules.yaml").write_text(RULES_DROP_YAML, encoding="utf-8", newline="\n")
    (FIXTURES / "gpu-rules-mark.yaml").write_text(RULES_MARK_YAML, encoding="utf-8", newline="\n")

    flavors = flavor_frames()
    (FIXTURES / "gpu-flavors.pcap").write_bytes(pcap_bytes(flavors))

    sample_file = FIXTURES / "sample-us.pcap"
    flavor_file = FIXTURES / "gpu-flavors.pcap"
    sample_frames = raw_frames(sample_file)
    flavor_raw = raw_frames(flavor_file)
    sample_bytes = [f.data for f in sample_frames]
    flavor_bytes = [f.data for f in flavor_raw]

    rules_drop = parse_rules_text(RULES_DROP_YAML, "gpu-rules.yaml")
    rules_mark = parse_rules_text(RULES_MARK_YAML, "gpu-rules-mark.yaml")

    lines: list[str] = []
    lines += rules_section("drop", rules_drop)
    lines += rules_section("mark", rules_mark)
    lines += pack_section("sample-us", sample_bytes)
    lines += pack_section("gpu-flavors", flavor_bytes)
    lines += parse_section("sample-us", gpu.parse_headers_gpu(sample_bytes))
    lines += parse_section("gpu-flavors", gpu.parse_headers_gpu(flavor_bytes))
    lines += classify_section(
        "sample-us drop", gpu.classify_frames_gpu(sample_bytes, rules_drop)
    )
    lines += classify_section(
        "gpu-flavors drop", gpu.classify_frames_gpu(flavor_bytes, rules_drop)
    )
    lines += classify_section(
        "gpu-flavors mark", gpu.classify_frames_gpu(flavor_bytes, rules_mark)
    )

    transcript = "\n".join(lines) + "\n"
    (FIXTURES / "gpu-kernels.expected.txt").write_text(transcript, encoding="utf-8", newline="\n")

    sample_hex = sample_file.read_bytes().hex()
    flavor_hex = flavor_file.read_bytes().hex()
    test_source = f'''namespace firebreak

// Python-oracle parity replay for the Blood GPU kernel model (`gpu.blood`).
// Generated from `blood/parity/make_gpu_fixtures.py`; the expected transcript
// is `blood/fixtures/gpu-kernels.expected.txt` and comes from the real Numba
// CUDA kernels on the RTX 3090.

fn gpu_t_hex(hex_text: str) -> Vec<u8> {{
    std.enc.hex_decode_vec(hex_text) catch {{ std.Malformed {{ .. }} => [] }}
}}

fn gpu_t_push_list(mut s: str, values: Vec<u64>) {{
    for i in 0..values.len() {{
        if i > 0u64 {{
            s.push(",")
        }}
        s.push_u64(values[i])
    }}
}}

fn gpu_t_push_i64_list(mut s: str, values: Vec<i64>) {{
    for i in 0..values.len() {{
        if i > 0u64 {{
            s.push(",")
        }}
        s.push_i64(values[i])
    }}
}}

fn gpu_t_rules_section(kind: str, ruleset: RuleSet) -> str {{
    let table: GpuRuleTable = gpu_compile_rule_table(ruleset)
    let s: str = "== rules ${{kind}} ==\n"
    for index in 0..table.rows.len() {{
        let row: GpuRuleRow = table.rows[index]
        s.push("rule ")
        s.push_u64(index)
        s.push(" ")
        s.push(table.rule_names[index])
        s.push(" action=")
        s.push_i64(row.action)
        s.push(" predicates=")
        s.push_i64(row.predicates)
        s.push(" src=")
        s.push_i64(row.src_network)
        s.push(" src_mask=")
        s.push_i64(row.src_mask)
        s.push(" dst=")
        s.push_i64(row.dst_network)
        s.push(" dst_mask=")
        s.push_i64(row.dst_mask)
        s.push(" protocol=")
        s.push_i64(row.protocol)
        s.push(" src_port=")
        s.push_i64(row.src_port_lo)
        s.push("-")
        s.push_i64(row.src_port_hi)
        s.push(" dst_port=")
        s.push_i64(row.dst_port_lo)
        s.push("-")
        s.push_i64(row.dst_port_hi)
        s.push(" tcp_flags=")
        s.push_i64(row.tcp_flags)
        s.push("\n")
    }}
    s
}}

fn gpu_t_pack_section(kind: str, frames: Vec<RawFrame>) -> str {{
    let packed: GpuPackedFrames = gpu_pack_frames(frames)
    let s: str = "== pack ${{kind}} ==\npacked count="
    s.push_u64(packed.count)
    s.push(" width=")
    s.push_u64(packed.width)
    s.push("\nlengths ")
    gpu_t_push_list(mut s, packed.lengths)
    s.push("\nmatrix ")
    s.push(std.enc.hex_str(packed.matrix.view_of()))
    s.push("\n")
    s
}}

fn gpu_t_parse_section(kind: str, frames: Vec<RawFrame>) -> str {{
    let batch: GpuHeaderBatch = gpu_parse_frames(frames)
    let s: str = "== parse ${{kind}} ==\nparsed-count "
    s.push_u64(batch.parsed_count)
    s.push("\n")
    for i in 0..batch.count {{
        s.push("header ")
        s.push_u64(i)
        s.push(" parsed=")
        s.push_u64(batch.parsed[i].to_u64())
        s.push(" src_ip=")
        s.push_u64(batch.src_ip[i].to_u64())
        s.push(" dst_ip=")
        s.push_u64(batch.dst_ip[i].to_u64())
        s.push(" protocol=")
        s.push_u64(batch.protocol[i].to_u64())
        s.push(" src_port=")
        s.push_i64(batch.src_port[i])
        s.push(" dst_port=")
        s.push_i64(batch.dst_port[i])
        s.push(" tcp_flags=")
        s.push_i64(batch.tcp_flags[i])
        s.push("\n")
    }}
    s
}}

fn gpu_t_classify_section(kind: str, frames: Vec<RawFrame>, ruleset: RuleSet) -> str {{
    let batch: GpuVerdictBatch = gpu_classify_frames(frames, ruleset)
    let s: str = "== classify ${{kind}} ==\ndefault-hits "
    s.push_u64(batch.default_hits)
    s.push("\nrule-hits ")
    gpu_t_push_list(mut s, batch.rule_hits)
    s.push("\n")
    for i in 0..batch.count {{
        s.push("verdict ")
        s.push_u64(i)
        s.push(" rule_index=")
        s.push_i64(batch.rule_index[i])
        s.push(" action=")
        s.push_u64(batch.action[i].to_u64())
        s.push(" flow_hash=")
        s.push_u64(batch.flow_hash[i])
        s.push("\n")
    }}
    s
}}

test "gpu kernel model python parity transcript" {{
    let sample_data: Vec<u8> = gpu_t_hex("{sample_hex}")
    let sample_frames: Vec<RawFrame> = parse_pcap_frames(sample_data)?
    let flavor_data: Vec<u8> = gpu_t_hex("{flavor_hex}")
    let flavor_frames: Vec<RawFrame> = parse_pcap_frames(flavor_data)?
    let rules_drop: RuleSet = parse_rules_text(
        "{blood_string_literal(RULES_DROP_YAML)}",
        "gpu-rules.yaml",
    )?
    let rules_mark: RuleSet = parse_rules_text(
        "{blood_string_literal(RULES_MARK_YAML)}",
        "gpu-rules-mark.yaml",
    )?

    let out: str = ""
    out.push(gpu_t_rules_section("drop", rules_drop))
    out.push(gpu_t_rules_section("mark", rules_mark))
    out.push(gpu_t_pack_section("sample-us", sample_frames))
    out.push(gpu_t_pack_section("gpu-flavors", flavor_frames))
    out.push(gpu_t_parse_section("sample-us", sample_frames))
    out.push(gpu_t_parse_section("gpu-flavors", flavor_frames))
    out.push(gpu_t_classify_section("sample-us drop", sample_frames, rules_drop))
    out.push(gpu_t_classify_section("gpu-flavors drop", flavor_frames, rules_drop))
    out.push(gpu_t_classify_section("gpu-flavors mark", flavor_frames, rules_mark))

    let expected: str = "{blood_string_literal(transcript)}"
    assert out == expected
}}
'''
    (BLOOD / "gpu_parity_tests.blood").write_text(test_source, encoding="utf-8", newline="\n")
    print(
        f"wrote gpu-flavors.pcap ({len(flavors)} frames), gpu-rules*.yaml, "
        "gpu-kernels.expected.txt, gpu_parity_tests.blood"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
