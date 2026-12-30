"""CPU-vs-GPU differential tests for the Phase 1 GPU header parser."""

from __future__ import annotations

import json
import random
import struct

import pytest

np = pytest.importorskip("numpy")

from firebreak.cli import main  # noqa: E402
from firebreak.gpu import (  # noqa: E402
    GpuUnavailableError,
    gpu_available,
    pack_frames,
    parse_headers_gpu,
)
from firebreak.pcap import iter_pcap_frames_file, parse_frame  # noqa: E402
from tests import pcapgen  # noqa: E402

GPU_REASON = "CUDA GPU or Numba CUDA toolchain unavailable"
requires_gpu = pytest.mark.skipif(not gpu_available(), reason=GPU_REASON)


def _fixture_frames() -> list[bytes]:
    tcp_frame = pcapgen.ethernet(
        pcapgen.ipv4(
            "10.0.0.1",
            "10.0.0.2",
            6,
            pcapgen.tcp(1234, 80, flags=pcapgen.TCP_SYN | pcapgen.TCP_ACK),
        )
    )
    udp_frame = pcapgen.ethernet(
        pcapgen.ipv4("192.168.1.5", "8.8.8.8", 17, pcapgen.udp(5353, 53))
    )
    icmp_frame = pcapgen.ethernet(
        pcapgen.ipv4("192.168.1.5", "8.8.8.8", 1, pcapgen.icmp())
    )
    return [
        tcp_frame,
        udp_frame,
        icmp_frame,
        b"",
        b"\x00" * 10,
        tcp_frame[:13],
        tcp_frame[:14],
        tcp_frame[:33],
        tcp_frame[:34],
        tcp_frame[:53],
        tcp_frame[:54],
        pcapgen.ethernet(
            pcapgen.ipv4("10.0.0.1", "10.0.0.2", 6, pcapgen.tcp(1111, 2222)),
            vlans=(100,),
        ),
        pcapgen.ethernet(
            pcapgen.ipv4("10.0.0.1", "10.0.0.2", 6, pcapgen.tcp(3333, 4444)),
            vlans=(100, 200, 300),
        ),
        pcapgen.ethernet(
            pcapgen.ipv4("10.0.0.1", "10.0.0.2", 6, pcapgen.tcp(5555, 443), ihl=6)
        ),
        pcapgen.ethernet(
            pcapgen.ipv4(
                "10.0.0.1",
                "10.0.0.2",
                6,
                pcapgen.tcp(80, 12345, flags=pcapgen.TCP_ACK),
                flags_fragment=0x2000,
            )
        ),
        pcapgen.ethernet(
            pcapgen.ipv4(
                "10.0.0.1",
                "10.0.0.2",
                6,
                pcapgen.tcp(80, 12345, flags=pcapgen.TCP_ACK),
                flags_fragment=0x0001,
            )
        ),
        pcapgen.ethernet(b"\x00" * 28, ethertype=0x0806),
        pcapgen.ethernet(b"\x60" + b"\x00" * 39, ethertype=0x86DD),
        pcapgen.ethernet(b"\x00" * 4, ethertype=0x0800),
        pcapgen.ethernet(b"\x45" + b"\x00" * 10),
        pcapgen.ethernet(b"\x45\x00\x00\x10" + b"\x00" * 16),
        pcapgen.ethernet(b"\x55" + b"\x00" * 19),
        pcapgen.ethernet(b"\x44" + b"\x00" * 19),
        pcapgen.ethernet(pcapgen.ipv4("10.0.0.1", "10.0.0.2", 6, b"\x00" * 10)),
        pcapgen.ethernet(pcapgen.ipv4("10.0.0.1", "10.0.0.2", 17, b"\x00" * 4)),
        pcapgen.ethernet(
            pcapgen.ipv4(
                "10.0.0.1",
                "10.0.0.2",
                6,
                struct.pack("!HHIIHHHH", 1, 2, 0, 0, 0x4002, 0, 0, 0),
            )
        ),
        pcapgen.ethernet(
            pcapgen.ipv4(
                "10.0.0.1",
                "10.0.0.2",
                6,
                pcapgen.tcp(9999, 10000, data_offset=7, options=b"\x01" * 8),
            )
        ),
        # Trailing Ethernet padding is trimmed by IPv4 total length: the
        # total length covers only 4 bytes of UDP header, so it is unparsed.
        pcapgen.ethernet(
            pcapgen.ipv4(
                "10.0.0.1",
                "10.0.0.2",
                17,
                pcapgen.udp(1234, 5678),
                total_length=24,
            )
            + b"\x00" * 18
        ),
        pcapgen.ethernet(
            pcapgen.ipv4(
                "10.0.0.1",
                "10.0.0.2",
                17,
                pcapgen.udp(4321, 8765),
                total_length=0,
            )
        ),
        pcapgen.ethernet(
            pcapgen.ipv4(
                "10.0.0.1",
                "10.0.0.2",
                6,
                pcapgen.tcp(7, 8),
                total_length=1000,
            )
        ),
        pcapgen.ethernet(
            pcapgen.ipv4(
                "10.0.0.1",
                "10.0.0.2",
                6,
                pcapgen.tcp(7, 8),
                total_length=30,
            )
        ),
        pcapgen.ethernet(pcapgen.ipv4("10.0.0.1", "10.0.0.2", 1, b"")),
        pcapgen.ethernet(pcapgen.ipv4("10.0.0.1", "10.0.0.2", 47, b"\x00" * 8)),
        pcapgen.ethernet(b"\x81\x00\x00\x64", ethertype=0x0800),
        pcapgen.ethernet(
            pcapgen.ipv4("10.0.0.1", "10.0.0.2", 6, pcapgen.tcp(0, 65535, flags=0xFF))
        ),
    ]


def _assert_batch_matches_cpu(frames: list[bytes]):
    batch = parse_headers_gpu(frames)
    assert batch.count == len(frames)
    for position, frame in enumerate(frames):
        expected = parse_frame(frame, index=position)
        parsed = bool(batch.parsed[position])
        assert parsed == expected.parsed, f"frame {position}: parsed mismatch"
        if expected.parsed:
            assert int(batch.src_ip[position]) == expected.src_ip
            assert int(batch.dst_ip[position]) == expected.dst_ip
            assert int(batch.protocol[position]) == expected.protocol
            expected_src_port = -1 if expected.src_port is None else expected.src_port
            expected_dst_port = -1 if expected.dst_port is None else expected.dst_port
            expected_flags = -1 if expected.tcp_flags is None else expected.tcp_flags
            assert int(batch.src_port[position]) == expected_src_port
            assert int(batch.dst_port[position]) == expected_dst_port
            assert int(batch.tcp_flags[position]) == expected_flags
        else:
            assert int(batch.src_ip[position]) == 0
            assert int(batch.dst_ip[position]) == 0
            assert int(batch.protocol[position]) == 0
            assert int(batch.src_port[position]) == -1
            assert int(batch.dst_port[position]) == -1
            assert int(batch.tcp_flags[position]) == -1
    return batch


def _fuzz_frames(rng: random.Random, count: int = 400) -> list[bytes]:
    bases = [
        pcapgen.ethernet(
            pcapgen.ipv4(
                "10.1.2.3",
                "192.168.0.9",
                6,
                pcapgen.tcp(1234, 443, flags=pcapgen.TCP_SYN | pcapgen.TCP_ACK),
            )
        ),
        pcapgen.ethernet(
            pcapgen.ipv4("172.16.0.1", "8.8.4.4", 17, pcapgen.udp(53, 5353)),
            vlans=(7,),
        ),
        pcapgen.ethernet(
            pcapgen.ipv4("1.2.3.4", "5.6.7.8", 1, pcapgen.icmp()),
            vlans=(10, 20),
        ),
        pcapgen.ethernet(
            pcapgen.ipv4(
                "10.0.0.1",
                "10.0.0.2",
                6,
                pcapgen.tcp(80, 8080, data_offset=7, options=b"\x01" * 8),
                ihl=6,
            )
        ),
    ]
    frames: list[bytes] = []
    for _ in range(count):
        if rng.randrange(4) == 0:
            length = rng.randrange(0, 90)
            frames.append(bytes(rng.randrange(256) for _ in range(length)))
            continue
        base = bytearray(rng.choice(bases))
        for _ in range(rng.randrange(1, 4)):
            if not base:
                break
            if rng.random() < 0.6:
                base[rng.randrange(len(base))] = rng.randrange(256)
            else:
                del base[rng.randrange(len(base)) :]
        frames.append(bytes(base))
    return frames


def _write_pcap(tmp_path):
    frames = [
        (
            1700000000,
            1,
            pcapgen.ethernet(
                pcapgen.ipv4("10.0.0.1", "10.0.0.2", 6, pcapgen.tcp(1234, 80))
            ),
        ),
        (
            1700000000,
            2,
            pcapgen.ethernet(
                pcapgen.ipv4("10.0.0.1", "10.0.0.2", 17, pcapgen.udp(5353, 53))
            ),
        ),
        (
            1700000000,
            3,
            pcapgen.ethernet(
                pcapgen.ipv4("10.0.0.1", "10.0.0.2", 1, pcapgen.icmp())
            ),
        ),
        (1700000000, 4, pcapgen.ethernet(b"\x00" * 28, ethertype=0x0806)),
    ]
    pcap_path = tmp_path / "sample.pcap"
    pcap_path.write_bytes(pcapgen.pcap(frames))
    return pcap_path


def test_pack_frames_pads_to_widest_frame():
    frames = [b"\x01\x02", b"", b"\x03\x04\x05\x06"]
    matrix, lengths = pack_frames(frames)
    assert matrix.dtype == np.uint8
    assert matrix.shape == (3, 4)
    assert lengths.dtype == np.int32
    assert lengths.tolist() == [2, 0, 4]
    assert matrix[0].tolist() == [1, 2, 0, 0]
    assert matrix[1].tolist() == [0, 0, 0, 0]
    assert matrix[2].tolist() == [3, 4, 5, 6]


def test_pack_frames_all_empty_keeps_one_column():
    matrix, lengths = pack_frames([b"", b""])
    assert matrix.shape == (2, 1)
    assert matrix.tolist() == [[0], [0]]
    assert lengths.tolist() == [0, 0]


def test_empty_batch_returns_empty_arrays():
    batch = parse_headers_gpu([])
    assert batch.count == 0
    assert batch.width == 1
    assert batch.parsed.shape == (0,)
    assert batch.parsed_count == 0
    for field in (
        batch.src_ip,
        batch.dst_ip,
        batch.protocol,
        batch.src_port,
        batch.dst_port,
        batch.tcp_flags,
    ):
        assert field.shape == (0,)


def test_parse_headers_gpu_requires_device(monkeypatch):
    import firebreak.gpu as gpu_module

    monkeypatch.setattr(gpu_module, "gpu_available", lambda: False)
    with pytest.raises(GpuUnavailableError):
        parse_headers_gpu([b"\x00" * 14])


def test_pack_frames_rejects_invalid_threads():
    with pytest.raises(ValueError):
        parse_headers_gpu([], threads_per_block=0)


@requires_gpu
def test_gpu_parser_matches_cpu_on_fixture_frames():
    frames = _fixture_frames()
    batch = _assert_batch_matches_cpu(frames)
    assert batch.parsed_count == sum(1 for frame in frames if parse_frame(frame).parsed)
    assert batch.width == max(1, max(len(frame) for frame in frames))


@requires_gpu
def test_gpu_parser_matches_cpu_on_mutation_fuzz():
    frames = _fuzz_frames(random.Random(20261230))
    assert len(frames) == 400
    _assert_batch_matches_cpu(frames)


@requires_gpu
def test_gpu_parser_matches_cpu_on_pcap_frames(tmp_path):
    frames = _fixture_frames()
    records = [(1700000000 + i, i * 1000, frame) for i, frame in enumerate(frames)]
    pcap_path = tmp_path / "fixtures.pcap"
    pcap_path.write_bytes(pcapgen.pcap(records))
    raw = list(iter_pcap_frames_file(pcap_path))
    assert len(raw) == len(frames)
    assert raw[0].timestamp_text == "1700000000.000000"
    _assert_batch_matches_cpu([frame.data for frame in raw])


@requires_gpu
def test_gpu_parser_handles_multiple_blocks():
    frame = pcapgen.ethernet(
        pcapgen.ipv4("10.0.0.1", "10.0.0.2", 17, pcapgen.udp(1111, 2222))
    )
    count = 1100
    batch = parse_headers_gpu([frame] * count, threads_per_block=128)
    assert batch.count == count
    assert batch.parsed_count == count
    assert int(batch.src_port[0]) == 1111
    assert int(batch.dst_port[count - 1]) == 2222


@requires_gpu
def test_gpu_parse_cli_text_output(tmp_path, capsys):
    pcap_path = _write_pcap(tmp_path)
    rc = main(["gpu-parse", str(pcap_path)])
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    lines = captured.out.splitlines()
    assert lines[0] == (
        "0 1700000000.000001 tcp 10.0.0.1:1234 -> 10.0.0.2:80 flags=0x02"
    )
    assert lines[1] == "1 1700000000.000002 udp 10.0.0.1:5353 -> 10.0.0.2:53"
    assert lines[2] == "2 1700000000.000003 icmp 10.0.0.1 -> 10.0.0.2"
    assert lines[3] == "3 1700000000.000004 unparsed - -> -"
    assert any(line.startswith("GPU: ") for line in lines)
    assert "Packets: 4" in lines
    assert "Parsed: 3" in lines
    assert "Unparsed: 1" in lines


@requires_gpu
def test_gpu_parse_cli_json_output(tmp_path, capsys):
    pcap_path = _write_pcap(tmp_path)
    rc = main(["gpu-parse", "--json", str(pcap_path)])
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    doc = json.loads(captured.out)
    assert doc["engine"] == "gpu-header-parser"
    assert doc["packets"] == 4
    assert doc["parsed"] == 3
    assert doc["unparsed"] == 1
    assert doc["gpu"]
    headers = doc["headers"]
    assert len(headers) == 4
    assert headers[0] == {
        "index": 0,
        "timestamp": "1700000000.000001",
        "parsed": True,
        "protocol": "tcp",
        "src": "10.0.0.1",
        "src_port": 1234,
        "dst": "10.0.0.2",
        "dst_port": 80,
        "tcp_flags": pcapgen.TCP_SYN,
    }
    assert headers[1]["protocol"] == "udp"
    assert headers[1]["tcp_flags"] is None
    assert headers[2]["protocol"] == "icmp"
    assert headers[2]["src_port"] is None
    assert headers[3] == {
        "index": 3,
        "timestamp": "1700000000.000004",
        "parsed": False,
        "protocol": "unparsed",
        "src": None,
        "src_port": None,
        "dst": None,
        "dst_port": None,
        "tcp_flags": None,
    }


def test_gpu_parse_cli_reports_missing_gpu(tmp_path, capsys, monkeypatch):
    import firebreak.gpu as gpu_module

    monkeypatch.setattr(gpu_module, "gpu_available", lambda: False)
    pcap_path = _write_pcap(tmp_path)
    rc = main(["gpu-parse", str(pcap_path)])
    captured = capsys.readouterr()
    assert rc == 2
    assert captured.out == ""
    assert "no CUDA device" in captured.err


def test_gpu_parse_cli_rejects_bad_threads(tmp_path):
    pcap_path = _write_pcap(tmp_path)
    with pytest.raises(SystemExit) as excinfo:
        main(["gpu-parse", "--threads", "0", str(pcap_path)])
    assert excinfo.value.code == 2
