"""Alert records and output for payload signature matches.

See docs/signatures.md for signature severity/description metadata, the alert
record schema, and the JSON Lines alert log written by
``firebreak scan --alerts``.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

from .packet import protocol_name
from .signatures import (
    SEVERITIES,
    Signature,
    SignatureMatch,
    SignatureSet,
)


@dataclass(frozen=True)
class Alert:
    """One alert record for a signature match.

    ``alert_id`` is a 1-based sequential number assigned in scan order.
    ``severity``, ``description``, and ``pattern`` are copied from the
    matching signature.
    """

    alert_id: int
    match: SignatureMatch
    severity: str
    description: str
    pattern: str

    @property
    def signature(self) -> str:
        return self.match.signature


class AlertLog:
    """Turn signature matches into sequential alert records.

    Alerts are numbered 1, 2, 3, ... in match order and carry the matching
    signature's severity, description, and pattern text. Per-severity counts
    include all five levels, even when zero.
    """

    def __init__(self, signatures: SignatureSet) -> None:
        self._by_name: dict[str, Signature] = {
            signature.name: signature for signature in signatures.signatures
        }
        self.alerts: list[Alert] = []
        self.severity_counts: dict[str, int] = {
            level: 0 for level in SEVERITIES
        }

    def record(self, match: SignatureMatch) -> Alert:
        """Create and store one alert record for a signature match."""
        signature = self._by_name[match.signature]
        alert = Alert(
            alert_id=len(self.alerts) + 1,
            match=match,
            severity=signature.severity,
            description=signature.description,
            pattern=signature.pattern_text,
        )
        self.alerts.append(alert)
        self.severity_counts[alert.severity] += 1
        return alert

    def record_all(self, matches: Iterable[SignatureMatch]) -> list[Alert]:
        """Create alert records for every match, preserving match order."""
        return [self.record(match) for match in matches]

    def summary(self) -> dict[str, Any]:
        return {
            "alerts": len(self.alerts),
            "severities": dict(self.severity_counts),
        }


def alert_to_dict(alert: Alert) -> dict[str, Any]:
    """Convert an alert to its JSON record fields."""
    match = alert.match
    packet = match.packet
    return {
        "alert_id": alert.alert_id,
        "index": packet.index,
        "timestamp": packet.timestamp_text,
        "protocol": (
            protocol_name(packet.protocol) if packet.parsed else "unparsed"
        ),
        "src": packet.src_ip_text,
        "src_port": packet.src_port,
        "dst": packet.dst_ip_text,
        "dst_port": packet.dst_port,
        "signature": match.signature,
        "severity": alert.severity,
        "description": alert.description,
        "kind": match.kind,
        "pattern": alert.pattern,
        "offset": match.offset,
        "length": match.length,
    }


def write_alerts_jsonl(
    path: str | os.PathLike[str], alerts: Iterable[Alert]
) -> int:
    """Write alerts as JSON Lines (one compact object per line).

    Creates or truncates ``path`` and returns the number of alerts written.
    """
    count = 0
    with Path(path).open("w", encoding="utf-8", newline="\n") as handle:
        for alert in alerts:
            handle.write(
                json.dumps(alert_to_dict(alert), separators=(",", ":"))
            )
            handle.write("\n")
            count += 1
    return count
