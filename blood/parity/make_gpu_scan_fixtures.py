#!/usr/bin/env python3
"""Build the differential fixtures for the Blood GPU literal signature scanner.

Writes:

* ``blood/fixtures/gpu-scan-signatures.yaml`` - literal-only signature set
* ``blood/fixtures/gpu-scan-sample.pcap`` - crafted frames covering header
  predicates, nocase/hex matches and unparsed packets
* CLI goldens recorded from the Python GPU reference on a CUDA host
  (``python -m firebreak scan --engine gpu ...``):
  ``gpu-scan-sample.gpu-scan.expected.{txt,json,prom,html,otlp.json}``,
  ``gpu-scan-sample.gpu-scan.alerts.expected.jsonl``,
  ``gpu-scan-regex.expected.err`` and
  ``<pcap>.gpu-scan.expected.{txt,json}`` for the shared scan fixture pcaps
* ``blood/gpu_scan_parity_tests.blood`` - embedded ``GpuSignatureScanner``
  oracle transcript (table layout, matches, counters, batching, errors) for
  the Blood model kernel

The Python oracle cross-checks the GPU scanner against the CPU
``SignatureScanner`` on every case before writing anything. Run from the repo
root on a host with the CUDA toolchain:

    python blood/parity/make_gpu_scan_fixtures.py
"""

from __future__ import annotations

import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from firebreak.gpusignatures import (  # noqa: E402
    GpuSignatureError,
    GpuSignatureScanner,
    compile_literal_signatures,
)
from firebreak.pcap import parse_frame  # noqa: E402
from firebreak.signatures import (  # noqa: E402
    SignatureScanner,
    parse_signatures_text,
)
from tests import pcapgen  # noqa: E402

FIXTURES = ROOT / "blood" / "fixtures"
SIGNATURES = FIXTURES / "signatures.yaml"
GPU_SIGNATURES = FIXTURES / "gpu-scan-signatures.yaml"
GPU_PCAP = FIXTURES / "gpu-scan-sample.pcap"
GPU_SIGNATURES_REF = "blood/fixtures/gpu-scan-signatures.yaml"
GPU_PCAP_REF = "blood/fixtures/gpu-scan-sample.pcap"
SHARED_PCAPS = ["scan-sample.pcap", "sample-us.pcap", "sample-ns-be.pcap", "scan-empty.pcap"]

PSH_ACK = pcapgen.TCP_PSH | pcapgen.TCP_ACK

GPU_SCAN_SIGNATURES_YAML = """version: 1
signatures:
  - name: http-get
    content: "GET /"
    protocol: tcp
    dst_port: 80
    severity: high
    description: "Cleartext HTTP request"
  - name: host-header
    content: "Host:"
    nocase: true
    protocol: tcp
    dst_port: 8000-8080
    severity: low
    description: "HTTP Host header on an alternate port"
  - name: magic-bytes
    hex: "de ad be ef"
    severity: high
    description: "Raw magic marker"
  - name: syn-payload
    content: "SYN"
    protocol: tcp
    tcp_flags: syn
    severity: medium
    description: "SYN payload marker"
  - name: ab-pair
    content: "AB"
    severity: low
    description: "Two-byte canary"
  - name: internal-src
    content: "INTERNAL"
    src: 10.0.0.0/8
    dst: 10.1.0.0/16
    severity: critical
    description: "Internal-only marker"
  - name: aba-run
    content: "ABA"
    severity: info
    description: "Overlapping run marker"
  - name: never-long
    content: "never-appears-needle"
    severity: info
    description: "Unused long literal for table padding"
"""

LITERAL_SIGNATURES = """version: 1
signatures:
  - name: http-get
    content: "GET /"
    protocol: tcp
    dst_port: 80
  - name: host-header
    content: "Host:"
    nocase: true
    protocol: tcp
    dst_port: 8000-8080
  - name: magic-bytes
    hex: "de ad be ef"
  - name: syn-payload
    content: "SYN"
    protocol: tcp
    tcp_flags: syn
  - name: ab-pair
    content: "AB"
  - name: internal-src
    content: "INTERNAL"
    src: 10.0.0.0/8
    dst: 10.1.0.0/16
"""

REGEX_SIGNATURES = """version: 1
signatures:
  - name: ssh-banner
    regex: '^SSH-2\\.0-'
  - name: literal-only
    content: "GET /"
"""

EMPTY_SIGNATURES = "version: 1\nsignatures: []\n"


# ---------------------------------------------------------------------------
# Fixture frames
# ---------------------------------------------------------------------------


def _tcp_frame(
    payload: bytes,
    *,
    src: str = "10.0.0.1",
    dst: str = "10.0.0.2",
    sport: int = 1234,
    dport: int = 80,
    flags: int = PSH_ACK,
    **kwargs,
) -> bytes:
    return pcapgen.ethernet(
        pcapgen.ipv4(
            src,
            dst,
            6,
            pcapgen.tcp(sport, dport, flags=flags, payload=payload),
            **kwargs,
        )
    )


def _udp_frame(
    payload: bytes,
    *,
    src: str = "10.0.0.1",
    dst: str = "10.0.0.2",
    sport: int = 5353,
    dport: int = 9999,
) -> bytes:
    return pcapgen.ethernet(
        pcapgen.ipv4(src, dst, 17, pcapgen.udp(sport, dport, payload))
    )


def parity_frames() -> list[bytes]:
    """Frames mirrored from tests/test_gpu_signatures.py::_fixture_frames."""
    return [
        _tcp_frame(b"xxGET /index HTTP/1.1\r\nHost: Example\r\n"),
        _tcp_frame(b"host: example", dport=8080),
        _tcp_frame(b"xxHOST: more HOST:", dport=8080),
        _udp_frame(b"\xde\xad\xbe\xef\xde\xad\xbe\xef"),
        _tcp_frame(b"ABAB SYN", flags=pcapgen.TCP_SYN),
        _tcp_frame(b"SYN"),
        _tcp_frame(b"", flags=pcapgen.TCP_SYN),
        pcapgen.ethernet(
            pcapgen.ipv4("10.0.0.1", "10.1.2.3", 1, pcapgen.icmp(payload=b"xxINTERNAL"))
        ),
        pcapgen.ethernet(
            pcapgen.ipv4("11.0.0.1", "10.1.2.3", 1, pcapgen.icmp(payload=b"INTERNAL"))
        ),
        pcapgen.ethernet(
            pcapgen.ipv4("10.0.0.1", "10.1.2.3", 6, pcapgen.tcp(1234, 81, payload=b"INTERNAL")),
            vlans=(100,),
        ),
        pcapgen.ethernet(
            pcapgen.ipv4("10.0.0.1", "10.1.2.3", 6, b"\xde\xad\xbe\xef", flags_fragment=1)
        ),
        pcapgen.ethernet(pcapgen.ipv4("10.0.0.1", "10.0.0.2", 6, b"GET /"), ethertype=0x86DD),
        b"short",
    ]


def sample_frames() -> list[bytes]:
    """Parity frames plus edge cases for the fixture pcap."""
    frames = parity_frames()
    frames.extend(
        [
            # Overlapping ABA run and AB pair on the same payload.
            _tcp_frame(b"xxABAxx"),
            # Host header nocase at the first allowed port (range edge).
            _tcp_frame(b"HOST: edge", dport=8000),
            # Host header outside the allowed port range.
            _tcp_frame(b"HOST: too high", dport=8081),
            # UDP payload with AB pair and magic prefix.
            _udp_frame(b"ab\xde\xad"),
        ]
    )
    return frames


def frame_times(frames: list[bytes]) -> list[tuple[int, int, bytes]]:
    return [(1000, index, frame) for index, frame in enumerate(frames)]


# ---------------------------------------------------------------------------
# Oracle transcript helpers
# ---------------------------------------------------------------------------


def packets_for(frames: list[bytes]):
    return [
        parse_frame(frame, index=index, ts_sec=sec, ts_frac=frac)
        for index, (sec, frac, frame) in enumerate(frame_times(frames))
    ]


def layout_line(sigset) -> str:
    table = compile_literal_signatures(sigset)
    names = ",".join(table.names)
    lengths = ",".join(str(int(n)) for n in table.lengths)
    nocase = ",".join(str(int(n)) for n in table.nocase)
    patterns = "/".join(bytes(row).hex() for row in table.patterns)
    return (
        f"layout count={table.signature_count} width={table.patterns.shape[1]} "
        f"names={names} lengths={lengths} nocase={nocase} patterns={patterns}"
    )


def matches_line(matches) -> str:
    if not matches:
        return "matches none"
    rows = [
        f"{m.packet.index}:{m.signature}:{m.kind}:{m.offset}:{m.length}"
        for m in matches
    ]
    return "matches " + " ".join(rows)


def summary_line(summary: dict, batches: int) -> str:
    hits = ",".join(
        f"{row['name']}={row['matches']}" for row in summary["signatures"]
    )
    return (
        f"summary packets={summary['packets']} unparsed={summary['unparsed']} "
        f"with_matches={summary['packets_with_matches']} "
        f"total={summary['total_matches']} batches={batches} hits={hits}"
    )


def error_message(sigset) -> str:
    try:
        compile_literal_signatures(sigset)
    except GpuSignatureError as exc:
        return str(exc)
    raise AssertionError("expected GpuSignatureError")


def unavailable_message() -> str:
    source = (ROOT / "firebreak" / "gpusignatures.py").read_text(encoding="utf-8")
    first = "no CUDA device or Numba CUDA toolchain available; "
    second = "see docs/gpu-environment.md"
    if f'"{first}"' not in source or f'"{second}"' not in source:
        raise AssertionError("GpuUnavailableError message changed in firebreak/gpusignatures.py")
    return first + second


def build_cases() -> list[dict]:
    parity = parity_frames()
    sample = sample_frames()
    cases = [
        {
            "name": "literal-fixtures",
            "doc": LITERAL_SIGNATURES,
            "frames": parity,
            "batch_size": 3,
            "threads": 64,
            "empty_sigs": False,
        },
        {
            "name": "gpu-scan-signatures-sample",
            "doc": GPU_SCAN_SIGNATURES_YAML,
            "frames": sample,
            "batch_size": 4,
            "threads": 128,
            "empty_sigs": False,
        },
        {
            "name": "single-batch",
            "doc": GPU_SCAN_SIGNATURES_YAML,
            "frames": sample[:6],
            "batch_size": 1,
            "threads": 1,
            "empty_sigs": False,
        },
        {
            "name": "empty-signatures",
            "doc": EMPTY_SIGNATURES,
            "frames": parity[:3],
            "batch_size": 2,
            "threads": 256,
            "empty_sigs": True,
        },
        {
            "name": "defaults",
            "doc": LITERAL_SIGNATURES,
            "frames": parity[:2],
            "batch_size": 256,
            "threads": 256,
            "empty_sigs": False,
        },
    ]
    for case in cases:
        sigset = parse_signatures_text(case["doc"], "<parity>")
        packets = packets_for(case["frames"])
        cpu = SignatureScanner(sigset)
        cpu_matches = list(cpu.scan(packets))
        cpu_summary = cpu.summary()
        gpu = GpuSignatureScanner(
            sigset,
            batch_size=case["batch_size"],
            threads_per_block=case["threads"],
        )
        gpu_matches = list(gpu.scan(packets))
        gpu_summary = gpu.summary()
        cpu_rows = [
            (m.packet.index, m.signature, m.kind, m.offset, m.length)
            for m in cpu_matches
        ]
        gpu_rows = [
            (m.packet.index, m.signature, m.kind, m.offset, m.length)
            for m in gpu_matches
        ]
        if cpu_rows != gpu_rows:
            raise AssertionError(f"{case['name']}: GPU and CPU matches diverged")
        if cpu_summary != gpu_summary:
            raise AssertionError(f"{case['name']}: GPU and CPU summaries diverged")
        case["layout"] = layout_line(sigset)
        case["matches"] = matches_line(gpu_matches)
        case["summary"] = summary_line(gpu_summary, gpu.batches)
    return cases


def repr_blood(text: str) -> str:
    if '"#' in text:
        raise AssertionError("embedded text cannot be a Blood raw string")
    return 'r#"' + text + '"#'


def write_parity_tests(cases: list[dict]) -> None:
    regex_msg = error_message(parse_signatures_text(REGEX_SIGNATURES, "<parity>"))
    shared_doc = SIGNATURES.read_text(encoding="utf-8")
    shared_msg = error_message(parse_signatures_text(shared_doc, "<parity>"))
    unavailable = unavailable_message()

    lines: list[str] = []
    lines.append("namespace firebreak")
    lines.append("")
    lines.append("// Generated by blood/parity/make_gpu_scan_fixtures.py - do not edit.")
    lines.append("// Oracle: firebreak.gpusignatures.GpuSignatureScanner on the RTX 3090.")
    lines.append("")
    lines.append("fn gsp_frame(hex_text: str, index: u64, ts_sec: u64, ts_frac: u64) -> Packet {")
    lines.append("    let data: Vec<u8> = std.enc.hex_decode_vec(hex_text) catch { std.Malformed { .. } => [] }")  # noqa: E501
    lines.append("    let len: u64 = data.len()")
    lines.append("    parse_frame(data, index, ts_sec, ts_frac, TS_RES_MICROS, len)")
    lines.append("}")
    lines.append("")
    lines.append("fn gsp_layout(table: LiteralSignatureTable) -> str {")
    lines.append('    let out: str = "layout count=${table.signatures.len()} width=${table.width} names="')  # noqa: E501
    lines.append("    for i in 0..table.signatures.len() {")
    lines.append('        if i > 0u64 { out.push(",") }')
    lines.append("        out.push(table.signatures[i].name)")
    lines.append("    }")
    lines.append('    out.push(" lengths=")')
    lines.append("    for i in 0..table.lengths.len() {")
    lines.append('        if i > 0u64 { out.push(",") }')
    lines.append('        out.push("${table.lengths[i]}")')
    lines.append("    }")
    lines.append('    out.push(" nocase=")')
    lines.append("    for i in 0..table.nocase.len() {")
    lines.append('        if i > 0u64 { out.push(",") }')
    lines.append('        if table.nocase[i] { out.push("1") } else { out.push("0") }')
    lines.append("    }")
    lines.append('    out.push(" patterns=")')
    lines.append("    for i in 0..table.signatures.len() {")
    lines.append('        if i > 0u64 { out.push("/") }')
    lines.append("        let row: Vec<u8> = []")
    lines.append("        for j in 0..table.width {")
    lines.append("            row.push(gs_table_pattern(table, i, j))")
    lines.append("        }")
    lines.append("        out.push(std.enc.hex_str(std.Vec.view_of(row)))")
    lines.append("    }")
    lines.append("    out")
    lines.append("}")
    lines.append("")
    lines.append("fn gsp_matches(matches: Vec<GpuSignatureMatch>, table: LiteralSignatureTable) -> str {")  # noqa: E501
    lines.append('    if matches.len() == 0u64 { return "matches none" }')
    lines.append('    let out: str = "matches"')
    lines.append("    for i in 0..matches.len() {")
    lines.append("        let m: GpuSignatureMatch = matches[i]")
    lines.append('        out.push(" ${m.packet_pos}:")')
    lines.append("        out.push(table.signatures[m.signature_index].name)")
    lines.append('        out.push(":${kind_name(table.signatures[m.signature_index].kind)}:${m.offset}:${m.length}")')  # noqa: E501
    lines.append("    }")
    lines.append("    out")
    lines.append("}")
    lines.append("")
    lines.append("fn gsp_summary(s: GpuSignatureScanner) -> str {")
    lines.append('    let out: str = "summary packets=${s.packets} unparsed=${s.unparsed} with_matches=${s.packets_with_matches} total=${s.total_matches} batches=${s.batches} hits="')  # noqa: E501
    lines.append("    for i in 0..s.signatures.len() {")
    lines.append('        if i > 0u64 { out.push(",") }')
    lines.append("        out.push(s.signatures[i].name)")
    lines.append('        out.push("=${s.signature_hits[i]}")')
    lines.append("    }")
    lines.append("    out")
    lines.append("}")
    lines.append("")
    lines.append("fn gsp_compile_error(doc: str) -> str {")
    lines.append('    let sigset: SignatureSet = try { parse_signatures_text(doc, "<parity>")? } catch { SignatureError { message } => return "parse: ${message}", }')  # noqa: E501
    lines.append("    let _t: LiteralSignatureTable = try { compile_literal_signatures(sigset)? } catch {")  # noqa: E501
    lines.append("        GpuSignatureError { msg } => return msg,")
    lines.append("    }")
    lines.append('    return "no-error"')
    lines.append("}")
    lines.append("")

    for index, case in enumerate(cases):
        lines.append(f'test "gpu signature parity {index}: {case["name"]}" {{')
        lines.append(f'    let doc: str = r#"{case["doc"]}"#')
        lines.append('    let sigset = parse_signatures_text(doc, "<parity>")?')
        lines.append("    let packets: Vec<Packet> = []")
        for pos, (sec, frac, frame) in enumerate(frame_times(case["frames"])):
            lines.append(
                f'    packets.push(gsp_frame("{frame.hex()}", {pos}u64, {sec}u64, {frac}u64))'
            )
        lines.append("    let table: LiteralSignatureTable = compile_literal_signatures(sigset)?")
        lines.append("    assert gsp_layout(table) == " + repr_blood(case["layout"]))
        lines.append(
            f'    let scanner: GpuSignatureScanner = new_gpu_signature_scanner(sigset, {case["threads"]}u64, {case["batch_size"]}u64)?'  # noqa: E501
        )
        gpu_flag = "false" if case["empty_sigs"] else "true"
        lines.append(
            f'    let matches: Vec<GpuSignatureMatch> = gpu_scanner_scan_packets(mut scanner, packets, {gpu_flag})?'  # noqa: E501
        )
        lines.append("    assert gsp_matches(matches, table) == " + repr_blood(case["matches"]))
        lines.append("    assert gsp_summary(scanner) == " + repr_blood(case["summary"]))
        lines.append("}")
        lines.append("")

    lines.append('test "gpu signature parity regex rejection" {')
    lines.append('    assert gsp_compile_error(r#"' + REGEX_SIGNATURES + '"#) == ' + repr_blood(regex_msg))  # noqa: E501
    lines.append("    let shared: str = " + repr_blood(shared_doc))
    lines.append("    assert gsp_compile_error(shared) == " + repr_blood(shared_msg))
    lines.append("}")
    lines.append("")
    lines.append('test "gpu signature parity unavailable message" {')
    lines.append("    assert GS_UNAVAILABLE_MSG == " + repr_blood(unavailable))
    lines.append("}")
    lines.append("")

    target = ROOT / "blood" / "gpu_scan_parity_tests.blood"
    target.write_bytes("\n".join(lines).encode("utf-8"))
    print(f"wrote {target.relative_to(ROOT)}")


# ---------------------------------------------------------------------------
# CLI goldens
# ---------------------------------------------------------------------------

DASHBOARD_STAMP = re.compile(r" at \d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} UTC")
OTLP_STAMP = re.compile(r'"(timeUnixNano|startTimeUnixNano)":"\d+"')


def normalize_text(data: bytes) -> str:
    return data.decode("utf-8").replace("\r\n", "\n")


def run_cli(args: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "firebreak"] + args,
        cwd=ROOT,
        capture_output=True,
        check=False,
    )


def expect_ok(args: list[str]) -> subprocess.CompletedProcess:
    result = run_cli(args)
    if result.returncode != 0:
        sys.stderr.write("command failed: " + " ".join(args) + "\n")
        sys.stderr.write(normalize_text(result.stderr))
        raise SystemExit(result.returncode)
    return result


def write_fixture(name: str, text: str) -> None:
    target = FIXTURES / name
    target.write_bytes(text.encode("utf-8"))
    print(f"wrote {target.relative_to(ROOT)}")


def cli_fixtures() -> None:
    GPU_SIGNATURES.write_bytes(GPU_SCAN_SIGNATURES_YAML.encode("utf-8"))
    print(f"wrote {GPU_SIGNATURES.relative_to(ROOT)}")
    GPU_PCAP.write_bytes(pcapgen.pcap(frame_times(sample_frames())))
    print(f"wrote {GPU_PCAP.relative_to(ROOT)}")

    base = [
        "scan",
        "--signatures",
        GPU_SIGNATURES_REF,
        "--engine",
        "gpu",
        "--batch-size",
        "3",
        "--threads",
        "64",
    ]
    with tempfile.TemporaryDirectory() as tmp:
        tmpdir = Path(tmp)
        alerts_path = tmpdir / "alerts.jsonl"
        prom_path = tmpdir / "metrics.prom"
        html_path = tmpdir / "dashboard.html"
        otlp_path = tmpdir / "otlp.json"

        text = expect_ok(base + [GPU_PCAP_REF])
        write_fixture("gpu-scan-sample.gpu-scan.expected.txt", normalize_text(text.stdout))

        doc = expect_ok(base + ["--json", GPU_PCAP_REF])
        write_fixture("gpu-scan-sample.gpu-scan.expected.json", normalize_text(doc.stdout))

        expect_ok(base + ["--alerts", str(alerts_path), GPU_PCAP_REF])
        alerts_text = alerts_path.read_text(encoding="utf-8").replace("\r\n", "\n")
        write_fixture("gpu-scan-sample.gpu-scan.alerts.expected.jsonl", alerts_text)

        expect_ok(base + ["--prometheus", str(prom_path), GPU_PCAP_REF])
        prom_text = prom_path.read_text(encoding="utf-8").replace("\r\n", "\n")
        write_fixture("gpu-scan-sample.gpu-scan.expected.prom", prom_text)

        expect_ok(
            base
            + ["--dashboard", str(html_path), "--otlp-file", str(otlp_path), GPU_PCAP_REF]
        )
        html_text = html_path.read_text(encoding="utf-8").replace("\r\n", "\n")
        html_text = DASHBOARD_STAMP.sub(" at __GENERATED_AT__", html_text)
        write_fixture("gpu-scan-sample.gpu-scan.expected.html", html_text)
        otlp_text = otlp_path.read_text(encoding="utf-8").replace("\r\n", "\n")
        otlp_text = OTLP_STAMP.sub(r'"\1":"__TIME_UNIX_NANO__"', otlp_text)
        write_fixture("gpu-scan-sample.gpu-scan.expected.otlp.json", otlp_text)

        # Shared scan fixture pcaps under the GPU engine (literal signatures).
        for pcap_name in SHARED_PCAPS:
            ref = f"blood/fixtures/{pcap_name}"
            text = expect_ok(base + [ref])
            write_fixture(
                pcap_name.replace(".pcap", ".gpu-scan.expected.txt"),
                normalize_text(text.stdout),
            )
            doc = expect_ok(base + ["--json", ref])
            write_fixture(
                pcap_name.replace(".pcap", ".gpu-scan.expected.json"),
                normalize_text(doc.stdout),
            )

        # Regex signature rejection (shared signatures.yaml contains a regex).
        result = run_cli(
            [
                "scan",
                "--signatures",
                "blood/fixtures/signatures.yaml",
                "--engine",
                "gpu",
                GPU_PCAP_REF,
            ]
        )
        if result.returncode != 2:
            raise AssertionError(f"regex rejection exit code {result.returncode}")
        err_text = normalize_text(result.stderr)
        if "CPU-only" not in err_text:
            raise AssertionError("regex rejection message missing CPU-only hint")
        write_fixture("gpu-scan-regex.expected.err", err_text)


def main() -> int:
    cli_fixtures()
    cases = build_cases()
    write_parity_tests(cases)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
