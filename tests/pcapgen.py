"""Deterministic Ethernet/IPv4 frame and classic pcap builders for tests."""

from __future__ import annotations

import ipaddress
import struct

TCP_FIN = 0x01
TCP_SYN = 0x02
TCP_RST = 0x04
TCP_PSH = 0x08
TCP_ACK = 0x10
TCP_URG = 0x20
TCP_ECE = 0x40
TCP_CWR = 0x80


def ethernet(payload: bytes, ethertype: int = 0x0800, vlans: tuple[int, ...] = ()) -> bytes:
    """Wrap payload in an Ethernet II frame with optional 802.1Q/802.1ad tags."""
    frame = bytearray(b"\x02\x00\x00\x00\x00\x02")
    frame += b"\x02\x00\x00\x00\x00\x01"
    for tag in vlans:
        frame += struct.pack("!HH", 0x8100, tag)
    frame += struct.pack("!H", ethertype)
    frame += payload
    return bytes(frame)


def ipv4(
    src: str,
    dst: str,
    protocol: int,
    payload: bytes = b"",
    *,
    ihl: int = 5,
    flags_fragment: int = 0,
    identification: int = 1,
    ttl: int = 64,
    total_length: int | None = None,
) -> bytes:
    options = b"\x00" * ((ihl - 5) * 4)
    if total_length is None:
        total_length = ihl * 4 + len(payload)
    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x40 | ihl,
        0,
        total_length,
        identification,
        flags_fragment,
        ttl,
        protocol,
        0,
        ipaddress.IPv4Address(src).packed,
        ipaddress.IPv4Address(dst).packed,
    )
    return header + options + payload


def tcp(
    sport: int,
    dport: int,
    *,
    flags: int = TCP_SYN,
    seq: int = 0,
    ack: int = 0,
    data_offset: int = 5,
    options: bytes = b"",
    payload: bytes = b"",
) -> bytes:
    pad_len = data_offset * 4 - 20 - len(options)
    if pad_len < 0:
        raise ValueError("options exceed TCP header length")
    header = struct.pack(
        "!HHIIHHHH",
        sport,
        dport,
        seq,
        ack,
        (data_offset << 12) | (flags & 0xFF),
        0,
        0,
        0,
    )
    return header + options + b"\x00" * pad_len + payload


def udp(sport: int, dport: int, payload: bytes = b"") -> bytes:
    return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload


def icmp(
    type_: int = 8, code: int = 0, rest: bytes = b"\x00\x00\x00\x00", payload: bytes = b""
) -> bytes:
    return struct.pack("!BBH", type_, code, 0) + rest + payload


def pcap(
    frames: list[tuple[int, int, bytes]],
    *,
    endian: str = "<",
    nanosecond: bool = False,
    linktype: int = 1,
    snaplen: int = 65535,
) -> bytes:
    magic = 0xA1B23C4D if nanosecond else 0xA1B2C3D4
    output = bytearray(struct.pack(endian + "IHHiIII", magic, 2, 4, 0, 0, snaplen, linktype))
    for ts_sec, ts_frac, frame in frames:
        output += struct.pack(endian + "IIII", ts_sec, ts_frac, len(frame), len(frame))
        output += frame
    return bytes(output)
