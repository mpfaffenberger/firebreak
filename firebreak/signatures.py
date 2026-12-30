"""CPU reference payload signature matcher: literal, hex and regex scanning.

See docs/signatures.md for the signature file format and exact matching
semantics.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Iterator, Mapping

import yaml

from .packet import Packet, protocol_name
from .rules import (
    Cidr,
    PortRange,
    Rule,
    RuleError,
    _parse_cidr,
    _parse_port_range,
    _parse_protocol,
    _parse_tcp_flags,
)

KIND_CONTENT = "content"
KIND_HEX = "hex"
KIND_REGEX = "regex"
PATTERN_KINDS = (KIND_CONTENT, KIND_HEX, KIND_REGEX)
SEVERITIES = ("info", "low", "medium", "high", "critical")
DEFAULT_SEVERITY = "medium"

TOP_LEVEL_KEYS = {"version", "signatures"}
SIGNATURE_KEYS = {
    "name",
    "content",
    "hex",
    "regex",
    "nocase",
    "src",
    "dst",
    "protocol",
    "src_port",
    "dst_port",
    "tcp_flags",
    "severity",
    "description",
}


class SignatureError(ValueError):
    """Raised when a signature file cannot be parsed or fails validation."""


@dataclass(frozen=True)
class Signature:
    """One payload signature with optional packet header predicates.

    ``kind`` is one of ``content`` (literal UTF-8 bytes), ``hex`` (literal
    bytes decoded from a hex string), or ``regex`` (Python regex over
    bytes). Header predicates use the exact rule-format semantics via
    ``predicate``.
    """

    name: str
    kind: str
    pattern_text: str
    predicate: Rule
    literal: bytes | None = None
    literal_lower: bytes | None = None
    regex: re.Pattern[bytes] | None = None
    severity: str = DEFAULT_SEVERITY
    description: str = ""

    def header_matches(self, packet: Packet) -> bool:
        """Return True when the optional header predicates match the packet."""
        return self.predicate.matches(packet)

    def find(self, payload: bytes) -> tuple[int, int] | None:
        """Return the earliest non-empty ``(offset, length)`` match."""
        if not payload:
            return None
        if self.kind == KIND_REGEX:
            assert self.regex is not None
            position = 0
            while position <= len(payload):
                match = self.regex.search(payload, position)
                if match is None:
                    return None
                start, end = match.span()
                if end > start:
                    return start, end - start
                position = start + 1
            return None
        assert self.literal is not None
        if self.literal_lower is not None:
            index = payload.lower().find(self.literal_lower)
        else:
            index = payload.find(self.literal)
        if index < 0:
            return None
        return index, len(self.literal)


@dataclass(frozen=True)
class SignatureSet:
    signatures: tuple[Signature, ...] = ()
    version: int = 1

    def signature_names(self) -> tuple[str, ...]:
        return tuple(signature.name for signature in self.signatures)


@dataclass(frozen=True)
class SignatureMatch:
    """Earliest match of one signature inside one packet payload."""

    packet: Packet
    signature: str
    kind: str
    offset: int
    length: int


class SignatureScanner:
    """Scalar payload signature scanner over parsed packets.

    Every signature is evaluated for every parsed packet with a non-empty
    payload, in file order; matching has no first-match cutoff. Each
    signature reports at most one match per packet (its earliest occurrence).
    Unparsed packets and packets with no payload never match.
    """

    def __init__(self, signatures: SignatureSet) -> None:
        self.signatures = signatures
        self.packets = 0
        self.unparsed = 0
        self.packets_with_matches = 0
        self.total_matches = 0
        self.signature_hits = {
            signature.name: 0 for signature in signatures.signatures
        }

    def scan_packet(self, packet: Packet) -> list[SignatureMatch]:
        """Scan one packet and return its matches in signature file order."""
        self.packets += 1
        if not packet.parsed:
            self.unparsed += 1
            return []
        payload = packet.payload
        if not payload:
            return []
        matches: list[SignatureMatch] = []
        for signature in self.signatures.signatures:
            if not signature.header_matches(packet):
                continue
            span = signature.find(payload)
            if span is None:
                continue
            offset, length = span
            self.signature_hits[signature.name] += 1
            matches.append(
                SignatureMatch(
                    packet=packet,
                    signature=signature.name,
                    kind=signature.kind,
                    offset=offset,
                    length=length,
                )
            )
        if matches:
            self.packets_with_matches += 1
            self.total_matches += len(matches)
        return matches

    def scan(self, packets: Iterable[Packet]) -> Iterator[SignatureMatch]:
        """Yield every match across an iterable of packets."""
        for packet in packets:
            yield from self.scan_packet(packet)

    def summary(self) -> dict[str, Any]:
        return {
            "packets": self.packets,
            "unparsed": self.unparsed,
            "packets_with_matches": self.packets_with_matches,
            "total_matches": self.total_matches,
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


def _cidr(value: Any, field: str, where: str) -> Cidr:
    try:
        return _parse_cidr(value, field, where)
    except RuleError as exc:
        raise SignatureError(str(exc)) from exc


def _port_range(value: Any, field: str, where: str) -> PortRange:
    try:
        return _parse_port_range(value, field, where)
    except RuleError as exc:
        raise SignatureError(str(exc)) from exc


def _protocol(value: Any, where: str) -> int | None:
    try:
        return _parse_protocol(value, where)
    except RuleError as exc:
        raise SignatureError(str(exc)) from exc


def _tcp_flags(value: Any, where: str) -> int:
    try:
        return _parse_tcp_flags(value, where)
    except RuleError as exc:
        raise SignatureError(str(exc)) from exc


def _parse_content(value: Any, where: str) -> tuple[bytes, str]:
    if not isinstance(value, str):
        raise SignatureError(
            f"{where}: 'content' must be a string, got {value!r}"
        )
    data = value.encode("utf-8")
    if not data:
        raise SignatureError(f"{where}: 'content' must not be empty")
    return data, value


def _parse_hex(value: Any, where: str) -> tuple[bytes, str]:
    if not isinstance(value, str):
        raise SignatureError(
            f"{where}: 'hex' must be a string of hex bytes, got {value!r}"
        )
    compact = "".join(value.split())
    if not compact:
        raise SignatureError(f"{where}: 'hex' must not be empty")
    if len(compact) % 2 != 0:
        raise SignatureError(
            f"{where}: 'hex' must contain whole bytes "
            "(an even number of hex digits)"
        )
    try:
        data = bytes.fromhex(compact)
    except ValueError as exc:
        raise SignatureError(
            f"{where}: invalid 'hex' pattern {value!r}: {exc}"
        ) from exc
    return data, value


def _parse_regex(
    value: Any, nocase: bool, where: str
) -> tuple[re.Pattern[bytes], str]:
    if not isinstance(value, str):
        raise SignatureError(f"{where}: 'regex' must be a string, got {value!r}")
    if not value:
        raise SignatureError(f"{where}: 'regex' must not be empty")
    flags = re.IGNORECASE if nocase else 0
    try:
        compiled = re.compile(value.encode("utf-8"), flags)
    except re.error as exc:
        raise SignatureError(
            f"{where}: invalid 'regex' {value!r}: {exc}"
        ) from exc
    return compiled, value


def _parse_signature(raw: Any, index: int, source: str) -> Signature:
    if not isinstance(raw, Mapping):
        raise SignatureError(f"{source}: signatures[{index}] must be a mapping")
    unknown = sorted(set(raw) - SIGNATURE_KEYS)
    if unknown:
        raise SignatureError(
            f"{source}: signatures[{index}] has unknown key(s): "
            f"{', '.join(unknown)}"
        )
    name = raw.get("name")
    if not isinstance(name, str) or not name.strip():
        raise SignatureError(
            f"{source}: signatures[{index}] must have a non-empty string 'name'"
        )
    name = name.strip()
    where = f"{source}: signature '{name}'"

    present = [key for key in PATTERN_KINDS if key in raw]
    if not present:
        raise SignatureError(
            f"{where}: must define one of 'content', 'hex', or 'regex'"
        )
    if len(present) > 1:
        raise SignatureError(
            f"{where}: defines multiple patterns: {', '.join(present)}"
        )
    kind = present[0]

    nocase = raw.get("nocase", False)
    if not isinstance(nocase, bool):
        raise SignatureError(
            f"{where}: 'nocase' must be a boolean, got {nocase!r}"
        )
    if nocase and kind == KIND_HEX:
        raise SignatureError(f"{where}: 'nocase' cannot be combined with 'hex'")

    literal: bytes | None = None
    literal_lower: bytes | None = None
    regex: re.Pattern[bytes] | None = None
    if kind == KIND_CONTENT:
        literal, pattern_text = _parse_content(raw["content"], where)
        if nocase:
            literal_lower = literal.lower()
    elif kind == KIND_HEX:
        literal, pattern_text = _parse_hex(raw["hex"], where)
    else:
        regex, pattern_text = _parse_regex(raw["regex"], nocase, where)

    severity = raw.get("severity", DEFAULT_SEVERITY)
    if not isinstance(severity, str) or severity not in SEVERITIES:
        raise SignatureError(
            f"{where}: 'severity' must be one of {', '.join(SEVERITIES)}, "
            f"got {severity!r}"
        )
    description = raw.get("description", "")
    if not isinstance(description, str):
        raise SignatureError(
            f"{where}: 'description' must be a string, got {description!r}"
        )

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
    tcp_flags = (
        _tcp_flags(raw["tcp_flags"], where) if "tcp_flags" in raw else None
    )
    predicate = Rule(
        name=name,
        action="log",
        src=src,
        dst=dst,
        protocol=protocol,
        src_port=src_port,
        dst_port=dst_port,
        tcp_flags=tcp_flags,
    )
    return Signature(
        name=name,
        kind=kind,
        pattern_text=pattern_text,
        predicate=predicate,
        literal=literal,
        literal_lower=literal_lower,
        regex=regex,
        severity=severity,
        description=description,
    )


def parse_signatures_text(text: str, source: str = "<string>") -> SignatureSet:
    """Parse and validate a YAML signature document."""
    try:
        document = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise SignatureError(f"{source}: invalid YAML: {exc}") from exc
    if not isinstance(document, Mapping):
        raise SignatureError(f"{source}: top level must be a mapping")
    unknown = sorted(set(document) - TOP_LEVEL_KEYS)
    if unknown:
        raise SignatureError(
            f"{source}: unknown top-level key(s): {', '.join(unknown)}"
        )
    version = document.get("version", 1)
    if isinstance(version, bool) or not isinstance(version, int) or version != 1:
        raise SignatureError(
            f"{source}: unsupported signature format version {version!r} "
            "(expected 1)"
        )
    raw_signatures = document.get("signatures")
    if raw_signatures is None:
        raw_signatures = []
    if not isinstance(raw_signatures, list):
        raise SignatureError(f"{source}: 'signatures' must be a list")
    signatures: list[Signature] = []
    seen: set[str] = set()
    for index, raw_signature in enumerate(raw_signatures):
        signature = _parse_signature(raw_signature, index, source)
        if signature.name in seen:
            raise SignatureError(
                f"{source}: duplicate signature name {signature.name!r}"
            )
        seen.add(signature.name)
        signatures.append(signature)
    return SignatureSet(signatures=tuple(signatures), version=1)


def load_signatures_file(path: str | os.PathLike[str]) -> SignatureSet:
    """Read and parse a YAML signature file from disk."""
    file_path = Path(path)
    text = file_path.read_text(encoding="utf-8")
    return parse_signatures_text(text, source=str(file_path))


def signature_match_to_dict(match: SignatureMatch) -> dict[str, Any]:
    packet = match.packet
    return {
        "index": packet.index,
        "timestamp": packet.timestamp_text,
        "protocol": protocol_name(packet.protocol) if packet.parsed else "unparsed",
        "src": packet.src_ip_text,
        "src_port": packet.src_port,
        "dst": packet.dst_ip_text,
        "dst_port": packet.dst_port,
        "signature": match.signature,
        "kind": match.kind,
        "offset": match.offset,
        "length": match.length,
    }
