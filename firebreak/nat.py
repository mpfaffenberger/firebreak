"""CPU reference NAT stage: source and destination translation.

A separate, stateful stage that rewrites parsed packet endpoints according
to an ordered list of SNAT/DNAT rules and remembers every translation so
return traffic is translated back. Like the flow table this is the scalar
golden implementation; no GPU kernel exists yet.
"""

from __future__ import annotations

import ipaddress
import os
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Mapping

import yaml

from .flowtable import DIRECTION_FORWARD, DIRECTION_REVERSE, Endpoint
from .packet import Packet, protocol_name
from .rules import (
    Cidr,
    PortRange,
    RuleError,
    _parse_cidr,
    _parse_port_range,
    _parse_protocol,
)

SNAT = "snat"
DNAT = "dnat"
NAT_ACTIONS = (SNAT, DNAT)

STATUS_TRANSLATED = "translated"
STATUS_PASSTHROUGH = "passthrough"
STATUS_EXHAUSTED = "exhausted"

MAPPING_ACTIVE = "active"
MAPPING_EXPIRED = "expired"

PROTOCOL_ICMP = 1
PROTOCOL_TCP = 6
PROTOCOL_UDP = 17
PORT_PROTOCOLS = (PROTOCOL_TCP, PROTOCOL_UDP)

TOP_LEVEL_KEYS = {"version", "rules"}
RULE_KEYS = {
    "name",
    "action",
    "src",
    "dst",
    "protocol",
    "src_port",
    "dst_port",
    "to",
    "port",
    "ports",
}


class NatError(ValueError):
    """Raised when a NAT rules file cannot be parsed or fails validation."""


@dataclass(frozen=True)
class NatTimeouts:
    """Idle timeouts in seconds for active NAT mappings, by protocol."""

    tcp: float = 300.0
    udp: float = 30.0
    icmp: float = 30.0
    other: float = 30.0

    def timeout_for(self, protocol: int | None) -> float:
        if protocol == PROTOCOL_TCP:
            return self.tcp
        if protocol == PROTOCOL_UDP:
            return self.udp
        if protocol == PROTOCOL_ICMP:
            return self.icmp
        return self.other


@dataclass(frozen=True)
class NatRule:
    """One ordered first-match NAT rule.

    ``snat`` rules rewrite the source endpoint to ``to`` plus either the
    original source port or a port allocated from ``ports``; ``dnat`` rules
    rewrite the destination endpoint to ``to`` plus either the original
    destination port or the fixed ``port``.
    """

    name: str
    action: str
    to: int
    src: Cidr | None = None
    dst: Cidr | None = None
    protocol: int | None = None
    src_port: PortRange | None = None
    dst_port: PortRange | None = None
    port: int | None = None
    ports: PortRange | None = None

    @property
    def to_text(self) -> str:
        return str(ipaddress.IPv4Address(self.to))

    def matches(self, packet: Packet) -> bool:
        """Return True when every predicate on this rule matches the packet."""
        if not packet.parsed:
            return False
        if self.src is not None and not self.src.matches(packet.src_ip):
            return False
        if self.dst is not None and not self.dst.matches(packet.dst_ip):
            return False
        if self.protocol is not None and packet.protocol != self.protocol:
            return False
        if self.src_port is not None and not self.src_port.matches(packet.src_port):
            return False
        if self.dst_port is not None and not self.dst_port.matches(packet.dst_port):
            return False
        return True


@dataclass(frozen=True)
class NatRuleSet:
    rules: tuple[NatRule, ...] = ()
    version: int = 1

    def rule_names(self) -> tuple[str, ...]:
        return tuple(rule.name for rule in self.rules)


@dataclass(frozen=True)
class NatKey:
    """Directional 5-tuple used as a NAT table lookup key."""

    protocol: int | None
    src: Endpoint
    dst: Endpoint

    @classmethod
    def from_packet(cls, packet: Packet) -> "NatKey":
        return cls(
            packet.protocol,
            Endpoint(packet.src_ip, packet.src_port),
            Endpoint(packet.dst_ip, packet.dst_port),
        )

    def text(self) -> str:
        return f"{protocol_name(self.protocol)} {self.src.text()} -> {self.dst.text()}"


@dataclass
class NatMapping:
    """One active or expired translation between original and NATed endpoints."""

    rule: str
    action: str
    protocol: int | None
    original_src: Endpoint
    original_dst: Endpoint
    translated_src: Endpoint
    translated_dst: Endpoint
    first_seen: float
    last_seen: float
    state: str = MAPPING_ACTIVE
    packets: int = 0
    forward_packets: int = 0
    reverse_packets: int = 0
    bytes: int = 0

    @property
    def forward_key(self) -> NatKey:
        return NatKey(self.protocol, self.original_src, self.original_dst)

    @property
    def reverse_key(self) -> NatKey:
        # Return traffic arrives from the translated destination back to the
        # translated source.
        return NatKey(self.protocol, self.translated_dst, self.translated_src)


@dataclass(frozen=True)
class NatOutcome:
    """Result of running one packet through the NAT stage."""

    packet: Packet
    translated_packet: Packet
    changed: bool
    status: str
    direction: str | None
    rule: str | None
    mapping: NatMapping | None


class NatTable:
    """Stateful CPU reference NAT stage.

    Packets are processed in one pass:

    1. Unparsed packets pass through untouched.
    2. Idle mappings are expired using the packet timestamp as the clock.
    3. A packet matching an existing mapping's reverse key is translated
       back to the original endpoints (return traffic).
    4. A packet matching an existing mapping's forward key is translated
       with the recorded translation.
    5. Otherwise the first matching rule creates a mapping and translates
       the packet. If no port can be allocated the packet is left
       unchanged with status ``exhausted`` so the caller can fail closed.
    6. Packets matching no rule pass through untouched.

    Existing mappings are consulted before rules, so return traffic for an
    established mapping is always de-translated even if a rule would also
    match the reverse packet.
    """

    def __init__(
        self, ruleset: NatRuleSet, timeouts: NatTimeouts | None = None
    ) -> None:
        self.ruleset = ruleset
        self.timeouts = timeouts or NatTimeouts()
        self.mappings: dict[NatKey, NatMapping] = {}
        self.reverse_index: dict[NatKey, NatMapping] = {}
        self.all_mappings: list[NatMapping] = []
        self.packets = 0
        self.unparsed = 0
        self.translated = 0
        self.forward_translations = 0
        self.reverse_translations = 0
        self.passthrough = 0
        self.exhausted = 0
        self.mappings_created = 0
        self.mappings_expired = 0
        self.rule_translations = {rule.name: 0 for rule in ruleset.rules}

    def process(self, packet: Packet) -> NatOutcome:
        """Translate one packet and account for it in the mapping table."""
        self.packets += 1
        if not packet.parsed:
            self.unparsed += 1
            self.passthrough += 1
            return NatOutcome(
                packet=packet,
                translated_packet=packet,
                changed=False,
                status=STATUS_PASSTHROUGH,
                direction=None,
                rule=None,
                mapping=None,
            )
        now = packet.timestamp
        self.expire(now)
        key = NatKey.from_packet(packet)
        reverse = self.reverse_index.get(key)
        if reverse is not None:
            return self._translate_reverse(packet, reverse, now)
        forward = self.mappings.get(key)
        if forward is not None:
            return self._translate_forward(packet, forward, now)
        rule = self._match(packet)
        if rule is None:
            self.passthrough += 1
            return NatOutcome(
                packet=packet,
                translated_packet=packet,
                changed=False,
                status=STATUS_PASSTHROUGH,
                direction=None,
                rule=None,
                mapping=None,
            )
        mapping = self._create_mapping(packet, rule, now)
        if mapping is None:
            self.exhausted += 1
            return NatOutcome(
                packet=packet,
                translated_packet=packet,
                changed=False,
                status=STATUS_EXHAUSTED,
                direction=DIRECTION_FORWARD,
                rule=rule.name,
                mapping=None,
            )
        return self._translate_forward(packet, mapping, now)

    def expire(self, now: float) -> list[NatMapping]:
        """Expire and return active mappings idle longer than their timeout."""
        expired: list[NatMapping] = []
        for mapping in list(self.mappings.values()):
            timeout = self.timeouts.timeout_for(mapping.protocol)
            if now - mapping.last_seen > timeout:
                mapping.state = MAPPING_EXPIRED
                del self.mappings[mapping.forward_key]
                self.reverse_index.pop(mapping.reverse_key, None)
                self.mappings_expired += 1
                expired.append(mapping)
        return expired

    def summary(self) -> dict[str, Any]:
        return {
            "packets": self.packets,
            "unparsed": self.unparsed,
            "translated": self.translated,
            "forward": self.forward_translations,
            "reverse": self.reverse_translations,
            "passthrough": self.passthrough,
            "exhausted": self.exhausted,
            "mappings_created": self.mappings_created,
            "mappings_active": len(self.mappings),
            "mappings_expired": self.mappings_expired,
            "rules": [
                {
                    "name": rule.name,
                    "action": rule.action,
                    "translations": self.rule_translations[rule.name],
                }
                for rule in self.ruleset.rules
            ],
        }

    def _match(self, packet: Packet) -> NatRule | None:
        for rule in self.ruleset.rules:
            if rule.matches(packet):
                return rule
        return None

    def _translate_forward(
        self, packet: Packet, mapping: NatMapping, now: float
    ) -> NatOutcome:
        translated = self._rewrite(
            packet, mapping.translated_src, mapping.translated_dst
        )
        self._account(mapping, packet, DIRECTION_FORWARD, now)
        self.translated += 1
        self.forward_translations += 1
        self.rule_translations[mapping.rule] += 1
        return NatOutcome(
            packet=packet,
            translated_packet=translated,
            changed=translated is not packet,
            status=STATUS_TRANSLATED,
            direction=DIRECTION_FORWARD,
            rule=mapping.rule,
            mapping=mapping,
        )

    def _translate_reverse(
        self, packet: Packet, mapping: NatMapping, now: float
    ) -> NatOutcome:
        translated = self._rewrite(
            packet, mapping.original_dst, mapping.original_src
        )
        self._account(mapping, packet, DIRECTION_REVERSE, now)
        self.translated += 1
        self.reverse_translations += 1
        return NatOutcome(
            packet=packet,
            translated_packet=translated,
            changed=translated is not packet,
            status=STATUS_TRANSLATED,
            direction=DIRECTION_REVERSE,
            rule=mapping.rule,
            mapping=mapping,
        )

    @staticmethod
    def _rewrite(packet: Packet, src: Endpoint, dst: Endpoint) -> Packet:
        if (
            packet.src_ip == src.ip
            and packet.src_port == src.port
            and packet.dst_ip == dst.ip
            and packet.dst_port == dst.port
        ):
            return packet
        return replace(
            packet,
            src_ip=src.ip,
            src_port=src.port,
            dst_ip=dst.ip,
            dst_port=dst.port,
        )

    def _create_mapping(
        self, packet: Packet, rule: NatRule, now: float
    ) -> NatMapping | None:
        original_src = Endpoint(packet.src_ip, packet.src_port)
        original_dst = Endpoint(packet.dst_ip, packet.dst_port)
        if rule.action == SNAT:
            if rule.ports is not None:
                port = self._allocate_port(packet, rule, original_dst)
                if port is None:
                    return None
                translated_src = Endpoint(rule.to, port)
            else:
                translated_src = Endpoint(rule.to, packet.src_port)
            translated_dst = original_dst
        else:
            if rule.port is not None:
                translated_dst = Endpoint(rule.to, rule.port)
            else:
                translated_dst = Endpoint(rule.to, packet.dst_port)
            translated_src = original_src
        mapping = NatMapping(
            rule=rule.name,
            action=rule.action,
            protocol=packet.protocol,
            original_src=original_src,
            original_dst=original_dst,
            translated_src=translated_src,
            translated_dst=translated_dst,
            first_seen=now,
            last_seen=now,
        )
        if mapping.reverse_key in self.reverse_index:
            return None
        self.mappings[mapping.forward_key] = mapping
        self.reverse_index[mapping.reverse_key] = mapping
        self.all_mappings.append(mapping)
        self.mappings_created += 1
        return mapping

    def _allocate_port(
        self, packet: Packet, rule: NatRule, original_dst: Endpoint
    ) -> int | None:
        pool = rule.ports
        assert pool is not None

        def is_free(port: int) -> bool:
            reverse_key = NatKey(
                packet.protocol, original_dst, Endpoint(rule.to, port)
            )
            return reverse_key not in self.reverse_index

        source_port = packet.src_port
        if (
            source_port is not None
            and pool.start <= source_port <= pool.end
            and is_free(source_port)
        ):
            return source_port
        for port in range(pool.start, pool.end + 1):
            if port == source_port:
                continue
            if is_free(port):
                return port
        return None

    @staticmethod
    def _account(
        mapping: NatMapping, packet: Packet, direction: str, now: float
    ) -> None:
        mapping.last_seen = max(mapping.last_seen, now)
        mapping.packets += 1
        mapping.bytes += packet.orig_len
        if direction == DIRECTION_FORWARD:
            mapping.forward_packets += 1
        else:
            mapping.reverse_packets += 1


def _cidr(value: Any, field: str, where: str) -> Cidr:
    try:
        return _parse_cidr(value, field, where)
    except RuleError as exc:
        raise NatError(str(exc)) from exc


def _port_range(value: Any, field: str, where: str) -> PortRange:
    try:
        return _parse_port_range(value, field, where)
    except RuleError as exc:
        raise NatError(str(exc)) from exc


def _protocol(value: Any, where: str) -> int | None:
    try:
        return _parse_protocol(value, where)
    except RuleError as exc:
        raise NatError(str(exc)) from exc


def _parse_ipv4(value: Any, field: str, where: str) -> int:
    if not isinstance(value, str):
        raise NatError(
            f"{where}: {field} must be an IPv4 address string, got {value!r}"
        )
    try:
        return int(ipaddress.IPv4Address(value.strip()))
    except ValueError as exc:
        raise NatError(
            f"{where}: invalid {field} IPv4 address {value!r}: {exc}"
        ) from exc


def _parse_single_port(value: Any, field: str, where: str) -> int:
    if isinstance(value, bool):
        raise NatError(f"{where}: {field} must be a port number, got {value!r}")
    if isinstance(value, int):
        port = value
    elif isinstance(value, str) and value.strip().isdigit():
        port = int(value.strip())
    else:
        raise NatError(
            f"{where}: {field} must be a port number 0-65535, got {value!r}"
        )
    if not 0 <= port <= 65535:
        raise NatError(f"{where}: {field} port {port} is out of range 0-65535")
    return port


def _parse_rule(raw: Any, index: int, source: str) -> NatRule:
    if not isinstance(raw, Mapping):
        raise NatError(f"{source}: rules[{index}] must be a mapping")
    unknown = sorted(set(raw) - RULE_KEYS)
    if unknown:
        raise NatError(
            f"{source}: rules[{index}] has unknown key(s): {', '.join(unknown)}"
        )
    name = raw.get("name")
    if not isinstance(name, str) or not name.strip():
        raise NatError(
            f"{source}: rules[{index}] must have a non-empty string 'name'"
        )
    name = name.strip()
    where = f"{source}: rule '{name}'"

    action = raw.get("action")
    if not isinstance(action, str) or action not in NAT_ACTIONS:
        raise NatError(
            f"{where}: 'action' must be one of {', '.join(NAT_ACTIONS)}, "
            f"got {action!r}"
        )
    if "to" not in raw:
        raise NatError(f"{where}: missing required key 'to'")
    to = _parse_ipv4(raw["to"], "to", where)

    src = _cidr(raw["src"], "src", where) if "src" in raw else None
    dst = _cidr(raw["dst"], "dst", where) if "dst" in raw else None
    protocol = _protocol(raw["protocol"], where) if "protocol" in raw else None
    src_port = (
        _port_range(raw["src_port"], "src_port", where)
        if "src_port" in raw
        else None
    )
    dst_port = (
        _port_range(raw["dst_port"], "dst_port", where)
        if "dst_port" in raw
        else None
    )

    port: int | None = None
    ports: PortRange | None = None
    if "port" in raw:
        if action != DNAT:
            raise NatError(f"{where}: 'port' is only valid on dnat rules")
        port = _parse_single_port(raw["port"], "port", where)
        if protocol not in PORT_PROTOCOLS:
            raise NatError(f"{where}: 'port' requires 'protocol' tcp or udp")
    if "ports" in raw:
        if action != SNAT:
            raise NatError(f"{where}: 'ports' is only valid on snat rules")
        ports = _port_range(raw["ports"], "ports", where)
        if protocol not in PORT_PROTOCOLS:
            raise NatError(f"{where}: 'ports' requires 'protocol' tcp or udp")

    return NatRule(
        name=name,
        action=action,
        to=to,
        src=src,
        dst=dst,
        protocol=protocol,
        src_port=src_port,
        dst_port=dst_port,
        port=port,
        ports=ports,
    )


def parse_nat_rules_text(text: str, source: str = "<string>") -> NatRuleSet:
    """Parse and validate a YAML NAT rules document."""
    try:
        document = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise NatError(f"{source}: invalid YAML: {exc}") from exc
    if not isinstance(document, Mapping):
        raise NatError(f"{source}: top level must be a mapping")
    unknown = sorted(set(document) - TOP_LEVEL_KEYS)
    if unknown:
        raise NatError(
            f"{source}: unknown top-level key(s): {', '.join(unknown)}"
        )
    version = document.get("version", 1)
    if isinstance(version, bool) or not isinstance(version, int) or version != 1:
        raise NatError(
            f"{source}: unsupported NAT format version {version!r} (expected 1)"
        )
    raw_rules = document.get("rules")
    if raw_rules is None:
        raw_rules = []
    if not isinstance(raw_rules, list):
        raise NatError(f"{source}: 'rules' must be a list")
    rules: list[NatRule] = []
    seen: set[str] = set()
    for index, raw_rule in enumerate(raw_rules):
        rule = _parse_rule(raw_rule, index, source)
        if rule.name in seen:
            raise NatError(f"{source}: duplicate rule name {rule.name!r}")
        seen.add(rule.name)
        rules.append(rule)
    return NatRuleSet(rules=tuple(rules), version=1)


def load_nat_rules_file(path: str | os.PathLike[str]) -> NatRuleSet:
    """Read and parse a YAML NAT rules file from disk."""
    file_path = Path(path)
    text = file_path.read_text(encoding="utf-8")
    return parse_nat_rules_text(text, source=str(file_path))


def _endpoint_to_dict(endpoint: Endpoint) -> dict[str, Any]:
    return {"ip": endpoint.ip_text, "port": endpoint.port}


def nat_outcome_to_dict(outcome: NatOutcome) -> dict[str, Any]:
    packet = outcome.packet
    translated = outcome.translated_packet
    return {
        "index": packet.index,
        "timestamp": packet.timestamp_text,
        "parsed": packet.parsed,
        "protocol": protocol_name(packet.protocol) if packet.parsed else "unparsed",
        "src": packet.src_ip_text,
        "src_port": packet.src_port,
        "dst": packet.dst_ip_text,
        "dst_port": packet.dst_port,
        "status": outcome.status,
        "direction": outcome.direction,
        "rule": outcome.rule,
        "changed": outcome.changed,
        "new_src": translated.src_ip_text,
        "new_src_port": translated.src_port,
        "new_dst": translated.dst_ip_text,
        "new_dst_port": translated.dst_port,
    }


def nat_mapping_to_dict(mapping: NatMapping) -> dict[str, Any]:
    return {
        "rule": mapping.rule,
        "action": mapping.action,
        "protocol": protocol_name(mapping.protocol),
        "original_src": _endpoint_to_dict(mapping.original_src),
        "original_dst": _endpoint_to_dict(mapping.original_dst),
        "translated_src": _endpoint_to_dict(mapping.translated_src),
        "translated_dst": _endpoint_to_dict(mapping.translated_dst),
        "state": mapping.state,
        "packets": mapping.packets,
        "forward_packets": mapping.forward_packets,
        "reverse_packets": mapping.reverse_packets,
        "bytes": mapping.bytes,
        "first_seen": mapping.first_seen,
        "last_seen": mapping.last_seen,
    }
