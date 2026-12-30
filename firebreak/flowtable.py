"""CPU reference flow table and connection tracking model.

Groups parsed packets into bidirectional flows keyed by a canonical
5-tuple, tracks connection state (a full initiator-side TCP state
machine with half-close and TIME_WAIT states; new vs established for
UDP/ICMP), and expires idle flows using packet timestamps as the clock.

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
TCP_FIN_WAIT_1 = "fin_wait_1"
TCP_FIN_WAIT_2 = "fin_wait_2"
TCP_CLOSE_WAIT = "close_wait"
TCP_CLOSING = "closing"
TCP_LAST_ACK = "last_ack"
TCP_TIME_WAIT = "time_wait"
TCP_CLOSED = "closed"

TCP_STATES = (
    TCP_SYN_SENT,
    TCP_SYN_RECEIVED,
    TCP_ESTABLISHED,
    TCP_FIN_WAIT_1,
    TCP_FIN_WAIT_2,
    TCP_CLOSE_WAIT,
    TCP_CLOSING,
    TCP_LAST_ACK,
    TCP_TIME_WAIT,
    TCP_CLOSED,
)

# Teardown states that share the ``tcp_closing`` idle timeout.
TCP_CLOSING_STATES = (
    TCP_FIN_WAIT_1,
    TCP_FIN_WAIT_2,
    TCP_CLOSE_WAIT,
    TCP_CLOSING,
    TCP_LAST_ACK,
)

_TCP_FLOW_STATE = {
    TCP_SYN_SENT: FLOW_NEW,
    TCP_SYN_RECEIVED: FLOW_NEW,
    TCP_ESTABLISHED: FLOW_ESTABLISHED,
    TCP_FIN_WAIT_1: FLOW_CLOSING,
    TCP_FIN_WAIT_2: FLOW_CLOSING,
    TCP_CLOSE_WAIT: FLOW_CLOSING,
    TCP_CLOSING: FLOW_CLOSING,
    TCP_LAST_ACK: FLOW_CLOSED,
    TCP_TIME_WAIT: FLOW_CLOSED,
    TCP_CLOSED: FLOW_CLOSED,
}

DIRECTION_FORWARD = "forward"
DIRECTION_REVERSE = "reverse"


def _flow_state_for_tcp(tcp_state: str) -> str:
    return _TCP_FLOW_STATE[tcp_state]


@dataclass(frozen=True)
class FlowTimeouts:
    """Idle timeouts in seconds for flow states, keyed by protocol/state.

    TCP ``time_wait`` has its own timeout (``tcp_time_wait``); the other
    teardown states (``fin_wait_1``, ``fin_wait_2``, ``close_wait``,
    ``closing``, ``last_ack``) use ``tcp_closing``, handshake states use
    ``tcp_new``, and ``closed`` uses ``tcp_closed``.
    """

    tcp_new: float = 60.0
    tcp_established: float = 300.0
    tcp_closing: float = 30.0
    tcp_time_wait: float = 120.0
    tcp_closed: float = 10.0
    udp: float = 30.0
    icmp: float = 30.0
    other: float = 30.0

    def timeout_for(
        self,
        protocol: int | None,
        state: str,
        tcp_state: str | None = None,
    ) -> float:
        if protocol == PROTOCOL_TCP:
            if tcp_state == TCP_TIME_WAIT:
                return self.tcp_time_wait
            if tcp_state in TCP_CLOSING_STATES:
                return self.tcp_closing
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
    """Bidirectional flow table with connection tracking.

    Time is driven by packet timestamps. Before each packet is tracked,
    any active flow whose idle time exceeds its protocol/state timeout is
    expired. Expired entries leave ``flows`` (the active table) but stay
    in ``all_flows`` in creation order with state ``expired``.

    TCP state model (states are from the initiator's perspective):

    - SYN without ACK starts a flow in ``syn_sent``; a reverse SYN+ACK
      moves it to ``syn_received``; an initiator ACK then moves it to
      ``established``. A flow whose first packet is not SYN (mid-stream
      capture or portless TCP) starts ``established``.
    - An initiator FIN in ``established`` enters ``fin_wait_1``; a
      responder FIN enters ``close_wait``.
    - ``fin_wait_1`` + responder ACK -> ``fin_wait_2``; responder FIN+ACK
      -> ``time_wait``; responder FIN without ACK (simultaneous close)
      -> ``closing``, then a responder ACK -> ``time_wait``.
    - ``fin_wait_2`` + responder FIN -> ``time_wait``.
    - ``close_wait`` + initiator FIN -> ``last_ack``; responder ACK ->
      ``closed``.
    - RST closes immediately. A fresh SYN on a closed key starts a new
      flow entry (port reuse). SYN retransmissions leave state unchanged.

    Flow-level ``state`` is derived from ``tcp_state``: handshake states
    are ``new``, ``established`` is ``established``, the half-closed
    teardown states are ``closing``, and ``last_ack``/``time_wait``/
    ``closed`` are ``closed``.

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
            timeout = self.timeouts.timeout_for(
                entry.key.protocol, entry.state, entry.tcp_state
            )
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
                self._set_tcp(entry, TCP_CLOSED)
            elif flags & TCP_FIN:
                self._set_tcp(entry, TCP_FIN_WAIT_1)
            elif flags & TCP_SYN and not flags & TCP_ACK:
                self._set_tcp(entry, TCP_SYN_SENT)
            elif flags & TCP_SYN and flags & TCP_ACK:
                self._set_tcp(entry, TCP_SYN_RECEIVED)
            else:
                self._set_tcp(entry, TCP_ESTABLISHED)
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
        if flags & TCP_RST:
            self._set_tcp(entry, TCP_CLOSED)
            return
        tcp_state = entry.tcp_state or TCP_ESTABLISHED
        if tcp_state == TCP_CLOSED:
            return
        fin = bool(flags & TCP_FIN)
        syn = bool(flags & TCP_SYN)
        ack = bool(flags & TCP_ACK)
        from_initiator = entry.from_initiator(direction)

        if tcp_state == TCP_SYN_SENT:
            if from_initiator:
                return  # SYN retransmission or stray packet
            if syn and ack:
                self._set_tcp(entry, TCP_SYN_RECEIVED)
            elif ack and not syn:
                self._set_tcp(entry, TCP_ESTABLISHED)
            return
        if tcp_state == TCP_SYN_RECEIVED:
            if from_initiator and ack and not syn:
                self._set_tcp(entry, TCP_ESTABLISHED)
            return
        if tcp_state == TCP_ESTABLISHED:
            if fin:
                if from_initiator:
                    self._set_tcp(entry, TCP_FIN_WAIT_1)
                else:
                    self._set_tcp(entry, TCP_CLOSE_WAIT)
            return
        if tcp_state == TCP_FIN_WAIT_1:
            if from_initiator:
                return
            if fin:
                if ack:
                    self._set_tcp(entry, TCP_TIME_WAIT)
                else:
                    self._set_tcp(entry, TCP_CLOSING)
            elif ack and not syn:
                self._set_tcp(entry, TCP_FIN_WAIT_2)
            return
        if tcp_state == TCP_FIN_WAIT_2:
            if not from_initiator and fin:
                self._set_tcp(entry, TCP_TIME_WAIT)
            return
        if tcp_state == TCP_CLOSE_WAIT:
            if from_initiator and fin:
                self._set_tcp(entry, TCP_LAST_ACK)
            return
        if tcp_state == TCP_CLOSING:
            if not from_initiator and ack and not syn and not fin:
                self._set_tcp(entry, TCP_TIME_WAIT)
            return
        if tcp_state == TCP_LAST_ACK:
            if not from_initiator and ack and not syn and not fin:
                self._set_tcp(entry, TCP_CLOSED)
            return

    def _set_tcp(self, entry: FlowEntry, tcp_state: str) -> None:
        new_state = _flow_state_for_tcp(tcp_state)
        if new_state == FLOW_CLOSED and entry.state != FLOW_CLOSED:
            self.flows_closed += 1
        entry.tcp_state = tcp_state
        entry.state = new_state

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
