"""Classic pcap reader and frame parser tests."""

from __future__ import annotations

import ipaddress
import struct

import pytest

from firebreak.pcap import PcapError, parse_frame, parse_pcap_bytes
from tests import pcapgen


def _ip(value: str) -> int:
    return int(ipaddress.IPv4Address(value))


def test_parse_tcp_packet_roundtrip():
    frame = pcapgen.ethernet(
        pcapgen.ipv4(
            "10.0.0.1",
            "10.0.0.2",
            6,
            pcapgen.tcp(1234, 80, flags=pcapgen.TCP_SYN | pcapgen.TCP_ACK),
        )
    )
    data = pcapgen.pcap([(1700000000, 123456, frame)])
    packets = parse_pcap_bytes(data)
    assert len(packets) == 1
    packet = packets[0]
    assert packet.index == 0
    assert packet.ts_sec == 1700000000
    assert packet.ts_frac == 123456
    assert packet.ts_resolution == 1_000_000
    assert packet.timestamp_text == "1700000000.123456"
    assert packet.parsed is True
    assert packet.orig_len == len(frame)
    assert packet.src_ip == _ip("10.0.0.1")
    assert packet.dst_ip == _ip("10.0.0.2")
    assert packet.src_ip_text == "10.0.0.1"
    assert packet.dst_ip_text == "10.0.0.2"
    assert packet.protocol == 6
    assert packet.src_port == 1234
    assert packet.dst_port == 80
    assert packet.tcp_flags == 0x12


def test_parse_udp_and_icmp():
    udp_frame = pcapgen.ethernet(
        pcapgen.ipv4("192.168.1.5", "8.8.8.8", 17, pcapgen.udp(5353, 53))
    )
    icmp_frame = pcapgen.ethernet(
        pcapgen.ipv4("192.168.1.5", "8.8.8.8", 1, pcapgen.icmp())
    )
    packets = parse_pcap_bytes(
        pcapgen.pcap([(10, 1, udp_frame), (10, 2, icmp_frame)])
    )
    assert [p.index for p in packets] == [0, 1]
    udp, icmp = packets
    assert (udp.protocol, udp.src_port, udp.dst_port, udp.tcp_flags) == (17, 5353, 53, None)
    assert (icmp.protocol, icmp.src_port, icmp.dst_port, icmp.tcp_flags) == (1, None, None, None)
    assert icmp.parsed is True


@pytest.mark.parametrize(
    ("endian", "nanosecond"),
    [("<", False), (">", False), ("<", True), (">", True)],
)
def test_pcap_endianness_and_timestamp_resolution(endian, nanosecond):
    frame = pcapgen.ethernet(
        pcapgen.ipv4("10.0.0.1", "10.0.0.2", 6, pcapgen.tcp(1, 2))
    )
    frac = 123456789 if nanosecond else 654321
    data = pcapgen.pcap([(1700000000, frac, frame)], endian=endian, nanosecond=nanosecond)
    packet = parse_pcap_bytes(data)[0]
    assert packet.ts_frac == frac
    if nanosecond:
        assert packet.ts_resolution == 1_000_000_000
        assert packet.timestamp_text == "1700000000.123456789"
    else:
        assert packet.ts_resolution == 1_000_000
        assert packet.timestamp_text == "1700000000.654321"
    assert (packet.src_port, packet.dst_port) == (1, 2)


def test_vlan_and_qinq_tags_are_skipped():
    payload = pcapgen.ipv4("10.0.0.1", "10.0.0.2", 6, pcapgen.tcp(1111, 2222))
    single = pcapgen.ethernet(payload, vlans=(100,))
    double = pcapgen.ethernet(payload, vlans=(100, 200))
    packets = parse_pcap_bytes(
        pcapgen.pcap([(1, 0, single), (1, 0, double)])
    )
    for packet in packets:
        assert packet.parsed is True
        assert packet.protocol == 6
        assert (packet.src_port, packet.dst_port) == (1111, 2222)


def test_ipv4_options_are_skipped():
    frame = pcapgen.ethernet(
        pcapgen.ipv4(
            "10.0.0.1",
            "10.0.0.2",
            6,
            pcapgen.tcp(4444, 443),
            ihl=6,
        )
    )
    packet = parse_pcap_bytes(pcapgen.pcap([(0, 0, frame)]))[0]
    assert packet.parsed is True
    assert (packet.src_port, packet.dst_port) == (4444, 443)


def test_ipv4_fragments():
    l4 = pcapgen.tcp(80, 12345, flags=pcapgen.TCP_ACK)
    first = pcapgen.ethernet(
        pcapgen.ipv4("10.0.0.1", "10.0.0.2", 6, l4, flags_fragment=0x2000)
    )
    later = pcapgen.ethernet(
        pcapgen.ipv4("10.0.0.1", "10.0.0.2", 6, l4, flags_fragment=0x0001)
    )
    first_pkt, later_pkt = parse_pcap_bytes(
        pcapgen.pcap([(0, 0, first), (0, 1, later)])
    )
    assert first_pkt.parsed is True
    assert (first_pkt.protocol, first_pkt.src_port, first_pkt.dst_port) == (6, 80, 12345)
    assert first_pkt.tcp_flags == pcapgen.TCP_ACK

    assert later_pkt.parsed is True
    assert later_pkt.protocol == 6
    assert later_pkt.src_port is None
    assert later_pkt.dst_port is None
    assert later_pkt.tcp_flags is None


def test_non_ipv4_frames_are_unparsed():
    arp = pcapgen.ethernet(b"\x00" * 28, ethertype=0x0806)
    ipv6 = pcapgen.ethernet(b"\x60" + b"\x00" * 39, ethertype=0x86DD)
    packets = parse_pcap_bytes(pcapgen.pcap([(0, 0, arp), (0, 1, ipv6)]))
    for packet in packets:
        assert packet.parsed is False
        assert packet.src_ip is None
        assert packet.dst_ip is None
        assert packet.protocol is None
        assert packet.src_port is None
        assert packet.dst_port is None
        assert packet.orig_len > 0


@pytest.mark.parametrize(
    "frame",
    [
        b"",
        b"\x00" * 10,
        pcapgen.ethernet(b"\x00" * 19),
        pcapgen.ethernet(b"\x45" + b"\x00" * 10),
        pcapgen.ethernet(b"\x55" + b"\x00" * 19),
        pcapgen.ethernet(b"\x44" + b"\x00" * 19),
        pcapgen.ethernet(b"\x45\x00\x00\x10" + b"\x00" * 16),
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
    ],
)
def test_malformed_and_truncated_frames_are_unparsed(frame):
    packet = parse_frame(frame)
    assert packet.parsed is False
    assert packet.orig_len == len(frame)


def test_parse_frame_defaults_and_index():
    packet = parse_frame(b"\x00" * 8, index=7, ts_sec=5, ts_frac=6, ts_resolution=1_000_000)
    assert packet.index == 7
    assert packet.ts_sec == 5
    assert packet.ts_frac == 6
    assert packet.parsed is False


def test_empty_pcap_has_no_packets():
    assert parse_pcap_bytes(pcapgen.pcap([])) == []


def test_pcap_header_errors():
    with pytest.raises(PcapError, match="truncated pcap global header"):
        parse_pcap_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 5)

    pcapng = b"\x0a\x0d\x0d\x0a" + b"\x00" * 24
    with pytest.raises(PcapError, match="not a classic pcap file"):
        parse_pcap_bytes(pcapng)

    with pytest.raises(PcapError, match="unsupported pcap version 3"):
        header = struct.pack("<IHHiIII", 0xA1B2C3D4, 3, 0, 0, 0, 65535, 1)
        parse_pcap_bytes(header)

    with pytest.raises(PcapError, match="unsupported pcap linktype 101"):
        parse_pcap_bytes(pcapgen.pcap([], linktype=101))


def test_pcap_record_errors():
    header = pcapgen.pcap([])
    with pytest.raises(PcapError, match="truncated pcap record header at packet 0"):
        parse_pcap_bytes(header + b"\x00" * 8)

    bad_record = header + struct.pack("<IIII", 0, 0, 60, 60) + b"\x00" * 10
    with pytest.raises(PcapError, match="truncated pcap packet data at packet 0"):
        parse_pcap_bytes(bad_record)
