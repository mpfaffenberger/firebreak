"""CPU reference flow table and connection tracking model.

Groups parsed packets into bidirectional flows keyed by a canonical
5-tuple, tracks a lightweight connection state (TCP handshake and
FIN/RST teardown; new vs established for UDP/ICMP), and expires idle
flows using packet timestamps as the clock.

This module is the scalar reference implementation. Any later GPU flow
table must match its state transitions, counters, and timeouts exactly.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import Any

from .flow import flow_hash
from .packet import Packet, protocol_name

TCP_FIN = 0x01
TCP_SYN = 0x02
TCP_RST = 0x04
TCP_ACK = 0x10

PROTOCOL_ICMP = 1
PROTOCOL_TCP = 6
PROTOCOL_UDP = 17

FLOW_NEW = "new"
FLOW_ESTABLISHED = "established"
FLOW_CLOSING = "closing"
FLOW_CLOSED = "closed"
FLOW_EXPIRED = "expired"

FLOW_STATES = (FLOW_NEW, FLOW_ESTABLISHED, FLOW_CLOSING, FLOW_CLOSED)

TCP_SYN_SENT = "syn_sent"
TCP_SYN_RECEIVED = "syn_received"
TCP_ESTABLISHED = "established"
TCP_FIN_WAIT = "fin_wait"
TCP_CLOSED = "closed"

DIRECTION_FORWARD = "forward"
DIRECTION_REVERSE = "reverse"


@dataclass(frozen=True)
class FlowTimeouts:
    """Idle timeouts in seconds for flow states, keyed by protocol/state."""

    tcp_new: float = 60.0
    tcp_established: float = 300.0
    tcp_closing: float = 30.0
    tcp_closed: float = 10.0
    udp: float = 30.0
    icmp: float = 30.0
    other: float = 30.0

    def timeout_for(self, protocol: int | None, state: str) -> float:
        if protocol == PROTOCOL_TCP:
            if state == FLOW_NEW:
                return self.tcp_new
            if state == FLOW_ESTABLISHED:
                return self.tcp_established
            if state == FLOW_CLOSING:
                return self.tcp_closing
            if state == FLOW_CLOSED:
                return self.tcp_closed
            return self.tcp_new
        if protocol == PROTOCOL_UDP:
            return self.udp
        if protocol == PROTOCOL_ICMP:
            return self.icmp
        return self.other


@dataclass(frozen=True)
class Endpoint:
    """One side of a flow: IPv4 address as an integer plus optional port."""

    ip: int
    port: int | None = None

    def sort_key(self) -> tuple[int, int]:
        return (self.ip, -1 if self.port is None else self.port)

    @property
    def ip_text(self) -> str:
        return str(ipaddress.IPv4Address(self.ip))

    def text(self) -> str:
        if self.port is None:
            return self.ip_text
        return f"{self.ip_text}:{self.port}"


@dataclass(frozen=True)
class FlowKey:
    """Canonical bidirectional flow key: protocol plus ordered endpoints.

    ``a`` sorts before ``b`` by (IPv4 address, port) so forward and reverse
    packets map to the same key. Ports are ``None`` for ICMP, non-first
    fragments, and other portless protocols; those hash as the absent-port
    sentinel in ``firebreak.flow.flow_hash``.
    """

    protocol: int | None
    a: Endpoint
    b: Endpoint

    @classmethod
    def from_packet(cls, packet: Packet) -> "FlowKey":
        src = Endpoint(packet.src_ip, packet.src_port)
        dst = Endpoint(packet.dst_ip, packet.dst_port)
        if src.sort_key() <= dst.sort_key():
            return cls(packet.protocol, src, dst)
        return cls(packet.protocol, dst, src)

    def direction_of(self, packet: Packet) -> str:
        src = Endpoint(packet.src_ip, packet.src_port)
        if src == self.a:
            return DIRECTION_FORWARD
        return DIRECTION_REVERSE

    @property
    def protocol_text(self) -> str:
        return protocol_name(self.protocol)

    def hash(self) -> int:
        """Return the canonical 5-tuple hash (matches ``flow_hash``)."""
        return flow_hash(
            self.a.ip,
            self.b.ip,
            self.protocol,
            self.a.port,
            self.b.port,
        )

    def text(self) -> str:
        return f"{self.protocol_text} {self.a.text()} <-> {self.b.text()}"


@dataclass
class FlowEntry:
    """Mutable per-flow state, counters, and timing metadata."""

    key: FlowKey
    initiator_forward: bool
    first_seen: float
    last_seen: float
    state: str = FLOW_NEW
    tcp_state: str | None = None
    packets: int = 0
    forward_packets: int = 0
    reverse_packets: int = 0
    bytes: int = 0
    forward_bytes: int = 0
    reverse_bytes: int = 0
    fin_forward: bool = False
    fin_reverse: bool = False

    @property
    def initiator(self) -> Endpoint:
        return self.key.a if self.initiator_forward else self.key.b

    @property
    def responder(self) -> Endpoint:
        return self.key.b if self.initiator_forward else self.key.a

    def from_initiator(self, direction: str) -> bool:
        return (direction == DIRECTION_FORWARD) == self.initiator_forward


@dataclass(frozen=True)
class FlowUpdate:
    """Result of processing one parsed packet for its flow."""

    packet: Packet
    key: FlowKey
    direction: str
    created: bool
    state: str
    tcp_state: str | None
    expired: tuple[FlowKey, ...] = ()


class FlowTable:
    """Bidirectional flow table with lightweight connection tracking.

    Time is driven by packet timestamps. Before each packet is tracked,
    any active flow whose idle time exceeds its protocol/state timeout is
    expired. Expired entries leave ``flows`` (the active table) but stay
    in ``all_flows`` in creation order with state ``expired``.

    TCP state model:

    - SYN without ACK starts a new flow in ``syn_sent``.
    - A reverse SYN+ACK moves ``syn_sent`` to ``syn_received``.
    - A non-SYN ACK moves a ``new`` flow to ``established``; a flow whose
      first packet is not SYN (mid-stream capture or portless TCP) starts
      ``established``.
    - FIN marks that direction; the flow enters ``closing`` until FIN has
      been seen in both directions, then ``closed``. RST closes at once.
    - A fresh SYN on a closed key starts a new flow entry (port reuse).

    UDP/ICMP/other flows start ``new`` and become ``established`` on the
    first packet from the responder; they never enter closing/closed and
    expire on idle timeout.
    """

    def __init__(self, timeouts: FlowTimeouts | None = None) -> None:
        self.timeouts = timeouts or FlowTimeouts()
        self.flows: dict[FlowKey, FlowEntry] = {}
        self.all_flows: list[FlowEntry] = []
        self.packets = 0
        self.unparsed = 0
        self.flows_created = 0
        self.flows_expired = 0
        self.flows_closed = 0

    def process(self, packet: Packet) -> FlowUpdate | None:
        """Track one packet and return its flow update, or None if unparsed."""
        if not packet.parsed:
            self.unparsed += 1
            return None
        now = packet.timestamp
        expired_entries = self.expire(now)
        key = FlowKey.from_packet(packet)
        direction = key.direction_of(packet)
        entry = self.flows.get(key)
        created = False
        if entry is not None and entry.state == FLOW_CLOSED and _is_fresh_syn(packet):
            # Same 5-tuple reused after teardown: start a new flow entry.
            del self.flows[key]
            entry = None
        if entry is None:
            entry = self._create_entry(key, packet, direction, now)
            created = True
            self.flows[key] = entry
            self.all_flows.append(entry)
            self.flows_created += 1
        else:
            self._advance(entry, packet, direction)
        self._account(entry, packet, direction, now)
        self.packets += 1
        return FlowUpdate(
            packet=packet,
            key=key,
            direction=direction,
            created=created,
            state=entry.state,
            tcp_state=entry.tcp_state,
            expired=tuple(expired.key for expired in expired_entries),
        )

    def expire(self, now: float) -> list[FlowEntry]:
        """Expire and return active flows idle longer than their timeout."""
        expired: list[FlowEntry] = []
        for key, entry in list(self.flows.items()):
            timeout = self.timeouts.timeout_for(entry.key.protocol, entry.state)
            if now - entry.last_seen > timeout:
                entry.state = FLOW_EXPIRED
                del self.flows[key]
                self.flows_expired += 1
                expired.append(entry)
        return expired

    def summary(self) -> dict[str, Any]:
        active_states = {state: 0 for state in FLOW_STATES}
        for entry in self.flows.values():
            active_states[entry.state] += 1
        return {
            "packets": self.packets,
            "unparsed": self.unparsed,
            "flows_created": self.flows_created,
            "flows_expired": self.flows_expired,
            "flows_closed": self.flows_closed,
            "flows_active": len(self.flows),
            "active_states": active_states,
        }

    def _create_entry(
        self, key: FlowKey, packet: Packet, direction: str, now: float
    ) -> FlowEntry:
        entry = FlowEntry(
            key=key,
            initiator_forward=(direction == DIRECTION_FORWARD),
            first_seen=now,
            last_seen=now,
        )
        if packet.protocol == PROTOCOL_TCP:
            flags = packet.tcp_flags or 0
            if flags & TCP_RST:
                self._enter_closed(entry, TCP_CLOSED)
            elif flags & TCP_FIN:
                self._mark_fin(entry, direction)
                entry.state = FLOW_CLOSING
                entry.tcp_state = TCP_FIN_WAIT
            elif flags & TCP_SYN and not flags & TCP_ACK:
                entry.state = FLOW_NEW
                entry.tcp_state = TCP_SYN_SENT
            elif flags & TCP_SYN and flags & TCP_ACK:
                entry.state = FLOW_NEW
                entry.tcp_state = TCP_SYN_RECEIVED
            else:
                entry.state = FLOW_ESTABLISHED
                entry.tcp_state = TCP_ESTABLISHED
        else:
            entry.state = FLOW_NEW
        return entry

    def _advance(self, entry: FlowEntry, packet: Packet, direction: str) -> None:
        if entry.key.protocol == PROTOCOL_TCP and entry.tcp_state is not None:
            self._advance_tcp(entry, packet, direction)
        elif (
            entry.state == FLOW_NEW
            and not entry.from_initiator(direction)
        ):
            entry.state = FLOW_ESTABLISHED

    def _advance_tcp(self, entry: FlowEntry, packet: Packet, direction: str) -> None:
        flags = packet.tcp_flags or 0
        from_initiator = entry.from_initiator(direction)
        if flags & TCP_RST:
            self._enter_closed(entry, TCP_CLOSED)
            return
        if entry.state == FLOW_CLOSED:
            return
        if flags & TCP_FIN:
            self._mark_fin(entry, direction)
            if entry.fin_forward and entry.fin_reverse:
                self._enter_closed(entry, TCP_CLOSED)
            else:
                entry.state = FLOW_CLOSING
                entry.tcp_state = TCP_FIN_WAIT
            return
        syn = bool(flags & TCP_SYN)
        ack = bool(flags & TCP_ACK)
        if entry.state == FLOW_NEW:
            if entry.tcp_state == TCP_SYN_SENT and not from_initiator and syn and ack:
                entry.tcp_state = TCP_SYN_RECEIVED
            elif ack and not syn:
                entry.state = FLOW_ESTABLISHED
                entry.tcp_state = TCP_ESTABLISHED

    def _enter_closed(self, entry: FlowEntry, tcp_state: str | None) -> None:
        if entry.state != FLOW_CLOSED:
            self.flows_closed += 1
        entry.state = FLOW_CLOSED
        if tcp_state is not None:
            entry.tcp_state = tcp_state

    @staticmethod
    def _mark_fin(entry: FlowEntry, direction: str) -> None:
        if direction == DIRECTION_FORWARD:
            entry.fin_forward = True
        else:
            entry.fin_reverse = True

    @staticmethod
    def _account(
        entry: FlowEntry, packet: Packet, direction: str, now: float
    ) -> None:
        entry.last_seen = max(entry.last_seen, now)
        size = packet.orig_len
        entry.packets += 1
        entry.bytes += size
        if direction == DIRECTION_FORWARD:
            entry.forward_packets += 1
            entry.forward_bytes += size
        else:
            entry.reverse_packets += 1
            entry.reverse_bytes += size


def _is_fresh_syn(packet: Packet) -> bool:
    if packet.protocol != PROTOCOL_TCP:
        return False
    flags = packet.tcp_flags or 0
    return bool(flags & TCP_SYN) and not bool(flags & TCP_ACK)


def flow_update_to_dict(update: FlowUpdate) -> dict[str, Any]:
    packet = update.packet
    return {
        "index": packet.index,
        "timestamp": packet.timestamp_text,
        "protocol": protocol_name(packet.protocol),
        "src": packet.src_ip_text,
        "src_port": packet.src_port,
        "dst": packet.dst_ip_text,
        "dst_port": packet.dst_port,
        "direction": update.direction,
        "created": update.created,
        "state": update.state,
        "tcp_state": update.tcp_state,
        "flow_hash": f"0x{update.key.hash():016x}",
        "expired": [key.text() for key in update.expired],
    }


def flow_entry_to_dict(entry: FlowEntry) -> dict[str, Any]:
    key = entry.key
    return {
        "protocol": key.protocol_text,
        "a": {"ip": key.a.ip_text, "port": key.a.port},
        "b": {"ip": key.b.ip_text, "port": key.b.port},
        "initiator": "a" if entry.initiator_forward else "b",
        "state": entry.state,
        "tcp_state": entry.tcp_state,
        "packets": entry.packets,
        "forward_packets": entry.forward_packets,
        "reverse_packets": entry.reverse_packets,
        "bytes": entry.bytes,
        "forward_bytes": entry.forward_bytes,
        "reverse_bytes": entry.reverse_bytes,
        "flow_hash": f"0x{key.hash():016x}",
        "first_seen": entry.first_seen,
        "last_seen": entry.last_seen,
    }
