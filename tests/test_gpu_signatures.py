"""Differential tests for the Phase 3 GPU literal payload signature scanner."""

from __future__ import annotations

import json
import random

import pytest

np = pytest.importorskip("numpy")

from firebreak.cli import main  # noqa: E402
from firebreak.gpu import gpu_available  # noqa: E402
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

GPU_REASON = "CUDA GPU or Numba CUDA toolchain unavailable"
requires_gpu = pytest.mark.skipif(not gpu_available(), reason=GPU_REASON)

PSH_ACK = pcapgen.TCP_PSH | pcapgen.TCP_ACK

LITERAL_SIGNATURES = """
version: 1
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

REGEX_SIGNATURES = """
version: 1
signatures:
  - name: ssh-banner
    regex: '^SSH-2\\.0-'
  - name: literal-only
    content: "GET /"
"""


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


def _packets(frames: list[bytes]):
    return [parse_frame(frame, index=i, ts_sec=1000, ts_frac=i) for i, frame in enumerate(frames)]


def _fixture_frames() -> list[bytes]:
    return [
        # HTTP request: http-get offset 2; host-header predicate port mismatch.
        _tcp_frame(b"xxGET /index HTTP/1.1\r\nHost: Example\r\n"),
        # Case-insensitive host header on an allowed port range.
        _tcp_frame(b"host: example", dport=8080),
        # Earliest nocase match is offset 2, not the later occurrence.
        _tcp_frame(b"xxHOST: more HOST:", dport=8080),
        # Hex pattern repeated: only the earliest offset is reported.
        _udp_frame(b"\xde\xad\xbe\xef\xde\xad\xbe\xef"),
        # SYN flag predicate plus earliest "AB" offset.
        _tcp_frame(b"ABAB SYN", flags=pcapgen.TCP_SYN),
        # Same SYN payload without the SYN flag: syn-payload must not match.
        _tcp_frame(b"SYN"),
        # Empty TCP payload matches nothing.
        _tcp_frame(b"", flags=pcapgen.TCP_SYN),
        # ICMP payload with matching src/dst prefixes.
        pcapgen.ethernet(
            pcapgen.ipv4(
                "10.0.0.1", "10.1.2.3", 1, pcapgen.icmp(payload=b"xxINTERNAL")
            )
        ),
        # Same payload but wrong source prefix.
        pcapgen.ethernet(
            pcapgen.ipv4(
                "11.0.0.1", "10.1.2.3", 1, pcapgen.icmp(payload=b"INTERNAL")
            )
        ),
        # VLAN-tagged TCP packet.
        pcapgen.ethernet(
            pcapgen.ipv4(
                "10.0.0.1", "10.1.2.3", 6, pcapgen.tcp(1234, 81, payload=b"INTERNAL")
            ),
            vlans=(100,),
        ),
        # Non-first IPv4 fragment: payload starts after the IPv4 header.
        pcapgen.ethernet(
            pcapgen.ipv4(
                "10.0.0.1",
                "10.0.0.2",
                6,
                b"\xde\xad\xbe\xef",
                flags_fragment=1,
            )
        ),
        # Unparsed frames: wrong ethertype and truncated frame.
        pcapgen.ethernet(pcapgen.ipv4("10.0.0.1", "10.0.0.2", 6, b"GET /"), ethertype=0x86DD),
        b"short",
    ]


def test_compile_literal_signatures_rejects_regex():
    sigset = parse_signatures_text(REGEX_SIGNATURES)
    with pytest.raises(GpuSignatureError) as excinfo:
        compile_literal_signatures(sigset)
    assert "ssh-banner" in str(excinfo.value)
    assert "CPU-only" in str(excinfo.value)


def test_compile_literal_signatures_layout():
    table = compile_literal_signatures(parse_signatures_text(LITERAL_SIGNATURES))
    assert table.signature_count == 6
    assert table.names[0] == "http-get"
    assert table.patterns.shape == (6, max(len(s.literal) for s in table.signatures))
    assert table.lengths[0] == len(b"GET /")
    assert int(table.nocase[1]) == 1
    assert int(table.nocase[0]) == 0
    assert table.rule_table.meta.shape == (6, 12)


def test_empty_signature_set_scans_without_gpu():
    sigset = parse_signatures_text("version: 1\nsignatures: []\n")
    packets = _packets(_fixture_frames()[:2])
    scanner = GpuSignatureScanner(sigset)
    assert scanner.scan_packets(packets) == []
    assert scanner.summary()["packets"] == 2


@requires_gpu
def test_gpu_signature_scanner_matches_cpu_reference():
    sigset = parse_signatures_text(LITERAL_SIGNATURES)
    packets = _packets(_fixture_frames())

    cpu = SignatureScanner(sigset)
    cpu_matches = list(cpu.scan(packets))
    gpu = GpuSignatureScanner(sigset, batch_size=3)
    gpu_matches = list(gpu.scan(packets))

    assert [
        (m.packet.index, m.signature, m.kind, m.offset, m.length)
        for m in gpu_matches
    ] == [
        (m.packet.index, m.signature, m.kind, m.offset, m.length)
        for m in cpu_matches
    ]
    assert gpu.summary() == cpu.summary()
    assert gpu.batches == 5
    assert cpu.summary()["unparsed"] == 2
    assert cpu.summary()["total_matches"] > 0


@requires_gpu
def test_gpu_signature_scanner_randomized_differential():
    sigset = parse_signatures_text(LITERAL_SIGNATURES)
    rng = random.Random(20261230)
    fragments = [
        b"GET /", b"host:", b"HOST:", b"\xde\xad\xbe\xef",
        b"SYN", b"AB", b"INTERNAL", b"zz", b"\x00",
    ]
    frames: list[bytes] = []
    for index in range(120):
        payload = b"".join(rng.choice(fragments) for _ in range(rng.randint(0, 6)))
        kind = rng.randrange(6)
        src = rng.choice(["10.0.0.1", "10.9.8.7", "11.0.0.1", "192.168.1.5"])
        dst = rng.choice(["10.0.0.2", "10.1.2.3", "8.8.8.8"])
        sport = rng.choice([80, 1234, 5353, 8000, 8080])
        dport = rng.choice([53, 80, 22, 8080, 9999])
        if kind == 0:
            frames.append(_tcp_frame(payload, src=src, dst=dst, sport=sport, dport=dport))
        elif kind == 1:
            flags = rng.choice([pcapgen.TCP_SYN, PSH_ACK, pcapgen.TCP_ACK])
            frames.append(
                _tcp_frame(
                    payload, src=src, dst=dst, sport=sport, dport=dport, flags=flags
                )
            )
        elif kind == 2:
            frames.append(_udp_frame(payload, src=src, dst=dst, sport=sport, dport=dport))
        elif kind == 3:
            frames.append(
                pcapgen.ethernet(
                    pcapgen.ipv4(
                        src,
                        dst,
                        1,
                        pcapgen.icmp(payload=payload),
                    )
                )
            )
        elif kind == 4:
            frames.append(
                pcapgen.ethernet(
                    pcapgen.ipv4(
                        src,
                        dst,
                        17,
                        pcapgen.udp(sport, dport, payload),
                    ),
                    vlans=(7,),
                )
            )
        else:
            frames.append(b"\x00" * rng.randrange(0, 20))
    packets = _packets(frames)

    cpu = SignatureScanner(sigset)
    cpu_matches = list(cpu.scan(packets))
    gpu = GpuSignatureScanner(sigset, batch_size=17, threads_per_block=64)
    gpu_matches = list(gpu.scan(packets))

    assert [
        (m.packet.index, m.signature, m.kind, m.offset, m.length)
        for m in gpu_matches
    ] == [
        (m.packet.index, m.signature, m.kind, m.offset, m.length)
        for m in cpu_matches
    ]
    assert gpu.summary() == cpu.summary()


@requires_gpu
def test_gpu_scan_cli_matches_cpu_json(tmp_path, capsys):
    sig_path = tmp_path / "signatures.yaml"
    sig_path.write_text(LITERAL_SIGNATURES, encoding="utf-8")
    pcap_path = tmp_path / "trace.pcap"
    frames = _fixture_frames()
    pcap_path.write_bytes(
        pcapgen.pcap([(1000, i, frame) for i, frame in enumerate(frames)])
    )

    rc = main(["scan", "--signatures", str(sig_path), "--json", str(pcap_path)])
    assert rc == 0
    cpu_doc = json.loads(capsys.readouterr().out)
    rc = main(
        [
            "scan",
            "--signatures",
            str(sig_path),
            "--engine",
            "gpu",
            "--batch-size",
            "2",
            "--threads",
            "64",
            "--json",
            str(pcap_path),
        ]
    )
    assert rc == 0
    gpu_doc = json.loads(capsys.readouterr().out)
    assert cpu_doc["engine"] == "cpu-signatures"
    assert gpu_doc["engine"] == "gpu-signatures"
    cpu_doc.pop("engine")
    gpu_doc.pop("engine")
    assert gpu_doc == cpu_doc


@requires_gpu
def test_gpu_scan_cli_rejects_regex_signatures(tmp_path, capsys):
    sig_path = tmp_path / "signatures.yaml"
    sig_path.write_text(REGEX_SIGNATURES, encoding="utf-8")
    pcap_path = tmp_path / "trace.pcap"
    frames = _fixture_frames()[:2]
    pcap_path.write_bytes(
        pcapgen.pcap([(1000, i, frame) for i, frame in enumerate(frames)])
    )

    rc = main(["scan", "--signatures", str(sig_path), "--engine", "gpu", str(pcap_path)])
    assert rc == 2
    assert "CPU-only" in capsys.readouterr().err
    rc = main(["scan", "--signatures", str(sig_path), str(pcap_path)])
    assert rc == 0
    capsys.readouterr()
