"""Classic pcap reader and Ethernet/IPv4/TCP/UDP header parser."""

from __future__ import annotations

import io
import os
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Iterator

from .packet import Packet

DLT_EN10MB = 1

# Raw 4-byte magic -> (struct endianness, timestamp units per second).
_PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", 1_000_000),
    b"\xa1\xb2\xc3\xd4": (">", 1_000_000),
    b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000),
    b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000),
}

_ETHERTYPE_IPV4 = 0x0800
_VLAN_ETHERTYPES = {0x8100, 0x88A8}


class PcapError(ValueError):
    """Raised when a pcap file is malformed or uses an unsupported format."""


@dataclass(frozen=True)
class RawFrame:
    """Raw bytes and timing metadata for one classic pcap record."""

    index: int
    ts_sec: int
    ts_frac: int
    ts_resolution: int
    orig_len: int
    data: bytes

    @property
    def timestamp_text(self) -> str:
        digits = 9 if self.ts_resolution == 1_000_000_000 else 6
        return f"{self.ts_sec}.{self.ts_frac:0{digits}d}"


def _empty_packet(
    *,
    index: int,
    ts_sec: int,
    ts_frac: int,
    ts_resolution: int,
    orig_len: int,
) -> Packet:
    return Packet(
        index=index,
        ts_sec=ts_sec,
        ts_frac=ts_frac,
        ts_resolution=ts_resolution,
        parsed=False,
        orig_len=orig_len,
    )


def _parse_ipv4(
    payload: bytes,
    *,
    index: int,
    ts_sec: int,
    ts_frac: int,
    ts_resolution: int,
    orig_len: int,
) -> Packet:
    def unparsed() -> Packet:
        return _empty_packet(
            index=index,
            ts_sec=ts_sec,
            ts_frac=ts_frac,
            ts_resolution=ts_resolution,
            orig_len=orig_len,
        )

    if len(payload) < 20:
        return unparsed()
    version = payload[0] >> 4
    ihl = (payload[0] & 0x0F) * 4
    if version != 4 or ihl < 20 or len(payload) < ihl:
        return unparsed()
    total_length = int.from_bytes(payload[2:4], "big")
    if total_length != 0 and total_length < ihl:
        return unparsed()
    # Trim Ethernet padding using the IPv4 total length when it is present.
    if total_length >= ihl:
        ip_bytes = payload[:total_length]
    else:
        ip_bytes = payload

    src_ip = int.from_bytes(payload[12:16], "big")
    dst_ip = int.from_bytes(payload[16:20], "big")
    protocol = payload[9]
    frag_field = int.from_bytes(payload[6:8], "big")
    frag_offset = (frag_field & 0x1FFF) * 8
    l4 = ip_bytes[ihl:]
    src_port: int | None = None
    dst_port: int | None = None
    tcp_flags: int | None = None
    tcp_seq: int | None = None
    packet_payload = l4

    if frag_offset == 0:
        if protocol == 6:  # TCP
            if len(l4) < 20:
                return unparsed()
            data_offset = (l4[12] >> 4) * 4
            if data_offset < 20:
                return unparsed()
            src_port = int.from_bytes(l4[0:2], "big")
            dst_port = int.from_bytes(l4[2:4], "big")
            tcp_seq = int.from_bytes(l4[4:8], "big")
            tcp_flags = l4[13]
            packet_payload = l4[data_offset:]
        elif protocol == 17:  # UDP
            if len(l4) < 8:
                return unparsed()
            src_port = int.from_bytes(l4[0:2], "big")
            dst_port = int.from_bytes(l4[2:4], "big")
            packet_payload = l4[8:]
        # ICMP and other protocols carry no L4 ports in v0; their payload
        # stays the full IP payload after the IPv4 header.
    # Non-first fragments (frag_offset != 0) have no L4 header in this frame;
    # they remain parsed and can match IP/protocol-only rules.

    return Packet(
        index=index,
        ts_sec=ts_sec,
        ts_frac=ts_frac,
        ts_resolution=ts_resolution,
        parsed=True,
        orig_len=orig_len,
        src_ip=src_ip,
        dst_ip=dst_ip,
        protocol=protocol,
        src_port=src_port,
        dst_port=dst_port,
        tcp_flags=tcp_flags,
        tcp_seq=tcp_seq,
        payload=packet_payload,
    )


def parse_frame(
    frame: bytes,
    *,
    index: int = 0,
    ts_sec: int = 0,
    ts_frac: int = 0,
    ts_resolution: int = 1_000_000,
    orig_len: int | None = None,
) -> Packet:
    """Parse one Ethernet frame into the compact Packet representation."""
    if orig_len is None:
        orig_len = len(frame)

    def unparsed() -> Packet:
        return _empty_packet(
            index=index,
            ts_sec=ts_sec,
            ts_frac=ts_frac,
            ts_resolution=ts_resolution,
            orig_len=orig_len,
        )

    if len(frame) < 14:
        return unparsed()
    ethertype = int.from_bytes(frame[12:14], "big")
    offset = 14
    while ethertype in _VLAN_ETHERTYPES:
        if len(frame) < offset + 4:
            return unparsed()
        ethertype = int.from_bytes(frame[offset + 2:offset + 4], "big")
        offset += 4
    if ethertype != _ETHERTYPE_IPV4:
        return unparsed()
    return _parse_ipv4(
        frame[offset:],
        index=index,
        ts_sec=ts_sec,
        ts_frac=ts_frac,
        ts_resolution=ts_resolution,
        orig_len=orig_len,
    )


def iter_pcap_frames(stream: BinaryIO) -> Iterator[RawFrame]:
    """Yield raw frame records from a classic pcap byte stream."""
    header = stream.read(24)
    if len(header) < 24:
        raise PcapError("truncated pcap global header")
    magic = header[:4]
    if magic not in _PCAP_MAGICS:
        raise PcapError(
            f"not a classic pcap file (magic {magic.hex()}); pcapng is not supported"
        )
    endian, resolution = _PCAP_MAGICS[magic]
    (
        version_major,
        version_minor,
        _thiszone,
        _sigfigs,
        _snaplen,
        linktype,
    ) = struct.unpack(endian + "HHiIII", header[4:24])
    if version_major != 2:
        raise PcapError(
            f"unsupported pcap version {version_major}.{version_minor} (expected 2.x)"
        )
    if linktype != DLT_EN10MB:
        raise PcapError(
            f"unsupported pcap linktype {linktype}; "
            "only Ethernet (DLT_EN10MB=1) is supported"
        )

    index = 0
    while True:
        record = stream.read(16)
        if not record:
            break
        if len(record) < 16:
            raise PcapError(f"truncated pcap record header at packet {index}")
        ts_sec, ts_frac, incl_len, orig_len = struct.unpack(
            endian + "IIII", record
        )
        data = stream.read(incl_len)
        if len(data) < incl_len:
            raise PcapError(
                f"truncated pcap packet data at packet {index}: "
                f"expected {incl_len} bytes, got {len(data)}"
            )
        yield RawFrame(
            index=index,
            ts_sec=ts_sec,
            ts_frac=ts_frac,
            ts_resolution=resolution,
            orig_len=orig_len,
            data=data,
        )
        index += 1


def iter_pcap_frames_file(path: str | os.PathLike[str]) -> Iterator[RawFrame]:
    """Yield raw frame records from a classic pcap file on disk."""
    with Path(path).open("rb") as stream:
        yield from iter_pcap_frames(stream)


def iter_pcap_stream(stream: BinaryIO) -> Iterator[Packet]:
    """Yield parsed packets from a classic pcap byte stream."""
    for frame in iter_pcap_frames(stream):
        yield parse_frame(
            frame.data,
            index=frame.index,
            ts_sec=frame.ts_sec,
            ts_frac=frame.ts_frac,
            ts_resolution=frame.ts_resolution,
            orig_len=frame.orig_len,
        )


def parse_pcap_bytes(data: bytes) -> list[Packet]:
    """Parse an in-memory classic pcap file."""
    return list(iter_pcap_stream(io.BytesIO(data)))


def iter_pcap_file(path: str | os.PathLike[str]) -> Iterator[Packet]:
    """Yield parsed packets from a classic pcap file on disk."""
    with Path(path).open("rb") as stream:
        yield from iter_pcap_stream(stream)


def read_pcap(path: str | os.PathLike[str]) -> list[Packet]:
    """Parse a classic pcap file on disk into a list of packets."""
    return list(iter_pcap_file(path))
