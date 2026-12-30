"""YAML rule parsing, validation and the compiled rule model.

See docs/rule-format.md for the format and exact matching semantics.
"""

from __future__ import annotations

import ipaddress
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

import yaml

VALID_ACTIONS = ("accept", "drop", "mark", "log")

PROTOCOLS = {
    "icmp": 1,
    "tcp": 6,
    "udp": 17,
}

TCP_FLAG_BITS = {
    "fin": 0x01,
    "f": 0x01,
    "syn": 0x02,
    "s": 0x02,
    "rst": 0x04,
    "r": 0x04,
    "psh": 0x08,
    "p": 0x08,
    "ack": 0x10,
    "a": 0x10,
    "urg": 0x20,
    "u": 0x20,
    "ece": 0x40,
    "e": 0x40,
    "cwr": 0x80,
    "c": 0x80,
}

TOP_LEVEL_KEYS = {"version", "default_action", "rules"}
RULE_KEYS = {
    "name",
    "action",
    "src",
    "dst",
    "protocol",
    "src_port",
    "dst_port",
    "tcp_flags",
}

_PORT_RE = re.compile(r"^[0-9]+$")
_RANGE_RE = re.compile(r"^([0-9]+)\s*-\s*([0-9]+)$")
_FLAG_SPLIT_RE = re.compile(r"[+,|\s]+")


class RuleError(ValueError):
    """Raised when a rules file cannot be parsed or fails validation."""


@dataclass(frozen=True)
class Cidr:
    network: int
    mask: int
    prefixlen: int
    text: str

    def matches(self, addr: int) -> bool:
        return (addr & self.mask) == self.network


@dataclass(frozen=True)
class PortRange:
    start: int
    end: int

    def matches(self, port: int | None) -> bool:
        return port is not None and self.start <= port <= self.end


@dataclass(frozen=True)
class Rule:
    name: str
    action: str
    src: Cidr | None = None
    dst: Cidr | None = None
    protocol: int | None = None
    src_port: PortRange | None = None
    dst_port: PortRange | None = None
    tcp_flags: int | None = None

    def matches(self, packet: Any) -> bool:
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
        if self.tcp_flags is not None:
            if packet.protocol != 6 or packet.tcp_flags is None:
                return False
            if (packet.tcp_flags & self.tcp_flags) != self.tcp_flags:
                return False
        return True


@dataclass(frozen=True)
class RuleSet:
    default_action: str
    rules: tuple[Rule, ...] = ()
    version: int = 1

    def rule_names(self) -> tuple[str, ...]:
        return tuple(rule.name for rule in self.rules)


def _parse_cidr(value: Any, field: str, where: str) -> Cidr:
    if not isinstance(value, str):
        raise RuleError(
            f"{where}: {field} must be an IPv4 address or CIDR string, got {value!r}"
        )
    text = value.strip()
    try:
        network = ipaddress.ip_network(text, strict=False)
    except ValueError as exc:
        raise RuleError(f"{where}: invalid {field} CIDR {value!r}: {exc}") from exc
    if network.version != 4:
        raise RuleError(f"{where}: {field} must be IPv4, got {value!r}")
    return Cidr(
        network=int(network.network_address),
        mask=int(network.netmask),
        prefixlen=network.prefixlen,
        text=str(network),
    )


def _parse_port_number(value: int, field: str, where: str) -> int:
    if not 0 <= value <= 65535:
        raise RuleError(f"{where}: {field} port {value} is out of range 0-65535")
    return value


def _parse_port_range(value: Any, field: str, where: str) -> PortRange:
    if isinstance(value, bool):
        raise RuleError(
            f"{where}: {field} must be an integer port or 'LOW-HIGH' range, got {value!r}"
        )
    if isinstance(value, int):
        port = _parse_port_number(value, field, where)
        return PortRange(port, port)
    if isinstance(value, str):
        text = value.strip()
        if _PORT_RE.match(text):
            port = _parse_port_number(int(text), field, where)
            return PortRange(port, port)
        match = _RANGE_RE.match(text)
        if match:
            low = _parse_port_number(int(match.group(1)), field, where)
            high = _parse_port_number(int(match.group(2)), field, where)
            if low > high:
                raise RuleError(
                    f"{where}: {field} range {value!r} has low port greater than high port"
                )
            return PortRange(low, high)
    raise RuleError(
        f"{where}: {field} must be an integer port or 'LOW-HIGH' range, got {value!r}"
    )


def _parse_protocol(value: Any, where: str) -> int | None:
    if isinstance(value, bool):
        raise RuleError(
            f"{where}: protocol must be a name (tcp, udp, icmp, any) or number 0-255, got {value!r}"
        )
    if isinstance(value, int):
        if not 0 <= value <= 255:
            raise RuleError(f"{where}: protocol number {value} is out of range 0-255")
        return value
    if isinstance(value, str):
        key = value.strip().lower()
        if key == "any":
            return None
        if key in PROTOCOLS:
            return PROTOCOLS[key]
        if _PORT_RE.match(key):
            number = int(key)
            if 0 <= number <= 255:
                return number
    raise RuleError(
        f"{where}: protocol must be a name (tcp, udp, icmp, any) or number 0-255, got {value!r}"
    )


def _parse_tcp_flags(value: Any, where: str) -> int:
    if isinstance(value, str):
        tokens = [t for t in _FLAG_SPLIT_RE.split(value.strip().lower()) if t]
    elif isinstance(value, (list, tuple)):
        if not all(isinstance(item, str) for item in value):
            raise RuleError(
                f"{where}: tcp_flags list entries must be strings, got {value!r}"
            )
        tokens = [item.strip().lower() for item in value if item.strip()]
    else:
        raise RuleError(
            f"{where}: tcp_flags must be a string or list of TCP flag names, got {value!r}"
        )
    if not tokens:
        raise RuleError(f"{where}: tcp_flags must name at least one TCP flag")
    mask = 0
    for token in tokens:
        if token not in TCP_FLAG_BITS:
            valid = ", ".join(sorted(set(TCP_FLAG_BITS)))
            raise RuleError(
                f"{where}: unknown TCP flag {token!r} (valid flags: {valid})"
            )
        mask |= TCP_FLAG_BITS[token]
    return mask


def _parse_rule(raw: Any, index: int, source: str) -> Rule:
    if not isinstance(raw, Mapping):
        raise RuleError(f"{source}: rules[{index}] must be a mapping")
    unknown = sorted(set(raw) - RULE_KEYS)
    if unknown:
        raise RuleError(
            f"{source}: rules[{index}] has unknown key(s): {', '.join(unknown)}"
        )
    name = raw.get("name")
    if not isinstance(name, str) or not name.strip():
        raise RuleError(f"{source}: rules[{index}] must have a non-empty string 'name'")
    name = name.strip()
    where = f"{source}: rule '{name}'"

    action = raw.get("action")
    if not isinstance(action, str) or action not in VALID_ACTIONS:
        raise RuleError(
            f"{where}: 'action' must be one of {', '.join(VALID_ACTIONS)}, got {action!r}"
        )

    src = _parse_cidr(raw["src"], "src", where) if "src" in raw else None
    dst = _parse_cidr(raw["dst"], "dst", where) if "dst" in raw else None
    protocol = (
        _parse_protocol(raw["protocol"], where) if "protocol" in raw else None
    )
    src_port = (
        _parse_port_range(raw["src_port"], "src_port", where)
        if "src_port" in raw
        else None
    )
    dst_port = (
        _parse_port_range(raw["dst_port"], "dst_port", where)
        if "dst_port" in raw
        else None
    )
    tcp_flags = (
        _parse_tcp_flags(raw["tcp_flags"], where) if "tcp_flags" in raw else None
    )
    return Rule(
        name=name,
        action=action,
        src=src,
        dst=dst,
        protocol=protocol,
        src_port=src_port,
        dst_port=dst_port,
        tcp_flags=tcp_flags,
    )


def parse_rules_text(text: str, source: str = "<string>") -> RuleSet:
    """Parse and validate a YAML rules document."""
    try:
        document = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise RuleError(f"{source}: invalid YAML: {exc}") from exc
    if not isinstance(document, Mapping):
        raise RuleError(f"{source}: top level must be a mapping")
    unknown = sorted(set(document) - TOP_LEVEL_KEYS)
    if unknown:
        raise RuleError(f"{source}: unknown top-level key(s): {', '.join(unknown)}")

    version = document.get("version", 1)
    if isinstance(version, bool) or not isinstance(version, int) or version != 1:
        raise RuleError(
            f"{source}: unsupported rule format version {version!r} (expected 1)"
        )

    if "default_action" not in document:
        raise RuleError(f"{source}: missing required top-level key 'default_action'")
    default_action = document["default_action"]
    if not isinstance(default_action, str) or default_action not in VALID_ACTIONS:
        raise RuleError(
            f"{source}: default_action must be one of "
            f"{', '.join(VALID_ACTIONS)}, got {default_action!r}"
        )

    raw_rules = document.get("rules")
    if raw_rules is None:
        raw_rules = []
    if not isinstance(raw_rules, list):
        raise RuleError(f"{source}: 'rules' must be a list")

    rules: list[Rule] = []
    seen: set[str] = set()
    for index, raw_rule in enumerate(raw_rules):
        rule = _parse_rule(raw_rule, index, source)
        if rule.name in seen:
            raise RuleError(f"{source}: duplicate rule name {rule.name!r}")
        seen.add(rule.name)
        rules.append(rule)

    return RuleSet(default_action=default_action, rules=tuple(rules), version=1)


def load_rules_file(path: str | os.PathLike[str]) -> RuleSet:
    """Read and parse a YAML rules file from disk."""
    file_path = Path(path)
    text = file_path.read_text(encoding="utf-8")
    return parse_rules_text(text, source=str(file_path))
