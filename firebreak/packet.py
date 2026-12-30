"""Decoded packet metadata shared by the pcap reader and classifiers."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass

PROTOCOL_NAMES = {1: "icmp", 6: "tcp", 17: "udp"}


def protocol_name(protocol: int | None) -> str:
    """Return a short protocol label for an IPv4 protocol number."""
    if protocol is None:
        return "unknown"
    return PROTOCOL_NAMES.get(protocol, str(protocol))


@dataclass(frozen=True)
class Packet:
    """Parsed packet fields used for rule matching and verdict output.

    Addresses and ports are plain integers so the CPU reference and later
    GPU kernels operate on the same compact representation. ``parsed`` is
    False for non-IPv4, malformed, or truncated frames; such packets never
    match rules and receive the default action.

    ``payload`` holds the captured transport payload: TCP bytes after the
    TCP header, UDP bytes after the 8-byte UDP header, and all bytes after
    the IPv4 header for ICMP, other protocols, and non-first fragments. It
    is empty for unparsed packets and packets with no payload (for example
    a bare TCP SYN).

    ``tcp_seq`` is the 32-bit TCP sequence number from the TCP header for
    first-fragment TCP packets, and ``None`` for every other packet. It is
    the input to TCP stream reassembly in ``firebreak.streams``.
    """

    index: int
    ts_sec: int
    ts_frac: int
    ts_resolution: int
    parsed: bool
    orig_len: int = 0
    src_ip: int | None = None
    dst_ip: int | None = None
    protocol: int | None = None
    src_port: int | None = None
    dst_port: int | None = None
    tcp_flags: int | None = None
    tcp_seq: int | None = None
    payload: bytes = b""

    @property
    def timestamp(self) -> float:
        return self.ts_sec + (self.ts_frac / self.ts_resolution)

    @property
    def timestamp_text(self) -> str:
        digits = 9 if self.ts_resolution == 1_000_000_000 else 6
        return f"{self.ts_sec}.{self.ts_frac:0{digits}d}"

    @property
    def src_ip_text(self) -> str | None:
        if self.src_ip is None:
            return None
        return str(ipaddress.IPv4Address(self.src_ip))

    @property
    def dst_ip_text(self) -> str | None:
        if self.dst_ip is None:
            return None
        return str(ipaddress.IPv4Address(self.dst_ip))
