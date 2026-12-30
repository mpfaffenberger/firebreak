"""CPU reference TCP stream reassembly and stream-level signature scanning.

See docs/streams.md for the exact reassembly and stream matching semantics.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import Any, Iterable, Iterator

from .packet import Packet, protocol_name
from .signatures import SignatureSet

TCP_FIN = 0x01
TCP_SYN = 0x02
TCP_RST = 0x04
TCP_ACK = 0x10

_SEQ_MOD = 1 << 32
_SEQ_HALF = 1 << 31


@dataclass(frozen=True)
class StreamKey:
    """Directional TCP stream key: source endpoint to destination endpoint."""

    src_ip: int
    src_port: int
    dst_ip: int
    dst_port: int

    @classmethod
    def from_packet(cls, packet: Packet) -> "StreamKey | None":
        """Return the stream key for a trackable TCP packet, else None."""
        if (
            not packet.parsed
            or packet.protocol != 6
            or packet.src_ip is None
            or packet.dst_ip is None
            or packet.src_port is None
            or packet.dst_port is None
            or packet.tcp_seq is None
        ):
            return None
        return cls(packet.src_ip, packet.src_port, packet.dst_ip, packet.dst_port)

    @property
    def src_ip_text(self) -> str:
        return str(ipaddress.IPv4Address(self.src_ip))

    @property
    def dst_ip_text(self) -> str:
        return str(ipaddress.IPv4Address(self.dst_ip))

    def reverse(self) -> "StreamKey":
        return StreamKey(self.dst_ip, self.dst_port, self.src_ip, self.src_port)

    def text(self) -> str:
        return (
            f"{self.src_ip_text}:{self.src_port} -> "
            f"{self.dst_ip_text}:{self.dst_port}"
        )


def _seq_delta(seq: int, base: int) -> int:
    """Return the signed 32-bit sequence distance from ``base`` to ``seq``."""
    delta = (seq - base) % _SEQ_MOD
    if delta >= _SEQ_HALF:
        delta -= _SEQ_MOD
    return delta


@dataclass
class TcpStream:
    """One directional TCP stream and its delivered bytes.

    ``data`` holds the contiguous reassembled prefix starting at stream
    offset 0. ``pending`` holds out-of-order segments keyed by their stream
    offset; each entry keeps the first-seen bytes and the packet that
    carried them. ``chunks`` maps delivered offset ranges back to the packet
    that delivered them, so matches can be attributed to a packet.
    """

    key: StreamKey
    base_seq: int | None = None
    syn_seen: bool = False
    data: bytearray = field(default_factory=bytearray)
    next_offset: int = 0
    pending: dict[int, tuple[bytes, Packet]] = field(default_factory=dict)
    chunks: list[tuple[int, int, Packet]] = field(default_factory=list)
    packets: int = 0
    payload_packets: int = 0
    out_of_order_segments: int = 0
    retransmitted_segments: int = 0
    overlap_bytes: int = 0
    duplicate_bytes: int = 0
    first_packet: Packet | None = None
    last_packet: Packet | None = None

    def packet_for_offset(self, offset: int) -> Packet | None:
        """Return the packet that delivered the byte at stream ``offset``."""
        for start, end, packet in self.chunks:
            if start <= offset < end:
                return packet
        return self.first_packet

    @property
    def buffered_bytes(self) -> int:
        return sum(len(data) for data, _ in self.pending.values())

    @property
    def has_gap(self) -> bool:
        return bool(self.pending)


class TcpReassembler:
    """Scalar directional TCP stream reassembler.

    Only parsed first-fragment TCP packets with ports and a sequence number
    are tracked; every other packet is ignored. Each direction of a
    connection is an independent stream keyed by the directional 4-tuple.
    The first packet seen for a stream anchors stream offset 0: for a SYN
    that is ``seq + 1`` (the SYN consumes one sequence number), otherwise
    it is the packet's own sequence number. Out-of-order segments are
    buffered until the gap is filled; first-seen bytes win on overlap.
    """

    def __init__(self) -> None:
        self.streams: dict[StreamKey, TcpStream] = {}
        self._order: list[StreamKey] = []
        self.tracked_packets = 0

    def add_packet(self, packet: Packet) -> TcpStream | None:
        """Feed one packet to its directional stream and return that stream."""
        key = StreamKey.from_packet(packet)
        if key is None:
            return None
        stream = self.streams.get(key)
        if stream is None:
            stream = TcpStream(key=key, first_packet=packet)
            self.streams[key] = stream
            self._order.append(key)
        stream.packets += 1
        stream.last_packet = packet
        self.tracked_packets += 1
        assert packet.tcp_seq is not None
        is_syn = bool((packet.tcp_flags or 0) & TCP_SYN)
        data_start = (packet.tcp_seq + (1 if is_syn else 0)) % _SEQ_MOD
        if stream.base_seq is None:
            stream.base_seq = data_start
            stream.syn_seen = is_syn
        payload = packet.payload
        if not payload:
            return stream
        stream.payload_packets += 1
        offset = _seq_delta(data_start, stream.base_seq)
        self._place(stream, offset, payload, packet)
        return stream

    def _place(self, stream: TcpStream, offset: int, payload: bytes, packet: Packet) -> None:
        if offset < 0:
            skip = -offset
            if skip >= len(payload):
                stream.retransmitted_segments += 1
                stream.duplicate_bytes += len(payload)
                return
            stream.overlap_bytes += skip
            payload = payload[skip:]
            offset = 0
        end = offset + len(payload)
        if end <= stream.next_offset:
            stream.retransmitted_segments += 1
            stream.duplicate_bytes += len(payload)
            return
        if offset < stream.next_offset:
            overlap = stream.next_offset - offset
            stream.overlap_bytes += overlap
            payload = payload[overlap:]
            offset = stream.next_offset
        if offset == stream.next_offset:
            self._append(stream, payload, packet)
            self._drain(stream)
            return
        if offset in stream.pending:
            # First-seen bytes win for a repeated in-flight offset.
            stream.retransmitted_segments += 1
            stream.duplicate_bytes += len(payload)
            return
        stream.pending[offset] = (payload, packet)
        stream.out_of_order_segments += 1

    def _drain(self, stream: TcpStream) -> None:
        while True:
            ready = [offset for offset in stream.pending if offset <= stream.next_offset]
            if not ready:
                return
            offset = min(ready)
            data, packet = stream.pending.pop(offset)
            end = offset + len(data)
            if end <= stream.next_offset:
                stream.retransmitted_segments += 1
                stream.duplicate_bytes += len(data)
                continue
            if offset < stream.next_offset:
                overlap = stream.next_offset - offset
                stream.overlap_bytes += overlap
                data = data[overlap:]
            self._append(stream, data, packet)

    def _append(self, stream: TcpStream, data: bytes, packet: Packet) -> None:
        if not data:
            return
        start = stream.next_offset
        end = start + len(data)
        stream.data.extend(data)
        stream.next_offset = end
        if stream.chunks and stream.chunks[-1][2] is packet and stream.chunks[-1][1] == start:
            chunk_start = stream.chunks[-1][0]
            stream.chunks[-1] = (chunk_start, end, packet)
        else:
            stream.chunks.append((start, end, packet))

    def all_streams(self) -> list[TcpStream]:
        """Return tracked streams in first-seen order."""
        return [self.streams[key] for key in self._order]

    def stream_bytes(self, key: StreamKey) -> bytes:
        """Return the contiguous reassembled bytes delivered for a stream."""
        stream = self.streams.get(key)
        if stream is None:
            return b""
        return bytes(stream.data)

    def summary(self) -> dict[str, Any]:
        streams = self.all_streams()
        return {
            "streams": len(streams),
            "packets": self.tracked_packets,
            "payload_packets": sum(stream.payload_packets for stream in streams),
            "out_of_order_segments": sum(
                stream.out_of_order_segments for stream in streams
            ),
            "retransmitted_segments": sum(
                stream.retransmitted_segments for stream in streams
            ),
            "overlap_bytes": sum(stream.overlap_bytes for stream in streams),
            "duplicate_bytes": sum(stream.duplicate_bytes for stream in streams),
            "reassembled_bytes": sum(len(stream.data) for stream in streams),
            "buffered_bytes": sum(stream.buffered_bytes for stream in streams),
            "buffered_segments": sum(len(stream.pending) for stream in streams),
            "streams_with_gaps": sum(1 for stream in streams if stream.has_gap),
        }


@dataclass(frozen=True)
class StreamMatch:
    """Earliest match of one signature inside one reassembled stream.

    ``offset`` and ``length`` are in stream coordinates (byte 0 is the
    first stream byte). ``packet`` is the packet that delivered the first
    byte of the match and supplies the alert's packet metadata.
    """

    stream: StreamKey
    packet: Packet
    signature: str
    kind: str
    offset: int
    length: int


class StreamScanner:
    """Scan reassembled directional TCP streams for payload signatures.

    Feed packets in capture order with ``scan_packet``; call ``finish``
    once to scan each complete stream. A signature's header predicates are
    stream-level: the signature is eligible for a stream when its
    predicates match at least one tracked packet in that direction. Each
    eligible signature reports at most one match per stream (its earliest
    occurrence in the reassembled bytes).
    """

    def __init__(self, signatures: SignatureSet) -> None:
        self.signatures = signatures
        self.reassembler = TcpReassembler()
        self.packets = 0
        self.unparsed = 0
        self.ignored = 0
        self.tracked_packets = 0
        self._eligible: dict[StreamKey, set[str]] = {}
        self._matches: list[StreamMatch] | None = None
        self.signature_hits = {
            signature.name: 0 for signature in signatures.signatures
        }
        self.streams_with_matches = 0
        self.total_matches = 0

    def scan_packet(self, packet: Packet) -> TcpStream | None:
        """Track one packet and mark eligible signatures for its stream."""
        if self._matches is not None:
            raise RuntimeError("stream scanner is already finished")
        self.packets += 1
        if not packet.parsed:
            self.unparsed += 1
            return None
        stream = self.reassembler.add_packet(packet)
        if stream is None:
            self.ignored += 1
            return None
        self.tracked_packets += 1
        eligible = self._eligible.setdefault(stream.key, set())
        for signature in self.signatures.signatures:
            if signature.name in eligible:
                continue
            if signature.header_matches(packet):
                eligible.add(signature.name)
        return stream

    def finish(self) -> list[StreamMatch]:
        """Scan every reassembled stream and return all matches."""
        if self._matches is not None:
            return list(self._matches)
        matches: list[StreamMatch] = []
        for stream in self.reassembler.all_streams():
            if not stream.data:
                continue
            data = bytes(stream.data)
            eligible = self._eligible.get(stream.key, set())
            stream_matched = False
            for signature in self.signatures.signatures:
                if signature.name not in eligible:
                    continue
                span = signature.find(data)
                if span is None:
                    continue
                offset, length = span
                packet = stream.packet_for_offset(offset)
                if packet is None:
                    continue
                self.signature_hits[signature.name] += 1
                matches.append(
                    StreamMatch(
                        stream=stream.key,
                        packet=packet,
                        signature=signature.name,
                        kind=signature.kind,
                        offset=offset,
                        length=length,
                    )
                )
                stream_matched = True
            if stream_matched:
                self.streams_with_matches += 1
        self.total_matches = len(matches)
        self._matches = matches
        return list(matches)

    def scan(self, packets: Iterable[Packet]) -> Iterator[StreamMatch]:
        """Track an iterable of packets and yield matches from finish()."""
        for packet in packets:
            self.scan_packet(packet)
        yield from self.finish()

    def summary(self) -> dict[str, Any]:
        reassembly = self.reassembler.summary()
        return {
            "packets": self.packets,
            "unparsed": self.unparsed,
            "ignored": self.ignored,
            "tracked_packets": self.tracked_packets,
            "streams": reassembly["streams"],
            "streams_with_matches": self.streams_with_matches,
            "total_matches": self.total_matches,
            "reassembly": reassembly,
            "signatures": [
                {
                    "name": signature.name,
                    "kind": signature.kind,
                    "pattern": signature.pattern_text,
                    "severity": signature.severity,
                    "description": signature.description,
                    "matches": self.signature_hits[signature.name],
                }
                for signature in self.signatures.signatures
            ],
        }


def stream_match_to_dict(match: StreamMatch) -> dict[str, Any]:
    """Convert a stream match to its JSON record fields."""
    packet = match.packet
    stream = match.stream
    return {
        "index": packet.index,
        "timestamp": packet.timestamp_text,
        "protocol": protocol_name(packet.protocol) if packet.parsed else "unparsed",
        "src": stream.src_ip_text,
        "src_port": stream.src_port,
        "dst": stream.dst_ip_text,
        "dst_port": stream.dst_port,
        "signature": match.signature,
        "kind": match.kind,
        "offset": match.offset,
        "length": match.length,
    }
