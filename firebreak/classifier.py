"""Scalar CPU reference packet classifier."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable, Iterator

from .packet import Packet
from .rules import RuleSet


@dataclass(frozen=True)
class Verdict:
    index: int
    action: str
    rule: str | None
    packet: Packet
    generation: int | None = None


class Classifier:
    """First-match scalar classifier with per-rule and default counters."""

    def __init__(self, ruleset: RuleSet) -> None:
        self.ruleset = ruleset
        self.total = 0
        self.default_hits = 0
        self.rule_hits = {rule.name: 0 for rule in ruleset.rules}

    def classify_packet(self, packet: Packet) -> Verdict:
        self.total += 1
        if packet.parsed:
            for rule in self.ruleset.rules:
                if rule.matches(packet):
                    self.rule_hits[rule.name] += 1
                    return Verdict(packet.index, rule.action, rule.name, packet)
        self.default_hits += 1
        return Verdict(packet.index, self.ruleset.default_action, None, packet)

    def classify(self, packets: Iterable[Packet]) -> Iterator[Verdict]:
        for packet in packets:
            yield self.classify_packet(packet)

    def summary(self) -> dict[str, Any]:
        return {
            "packets": self.total,
            "default_action": self.ruleset.default_action,
            "default_hits": self.default_hits,
            "rules": [
                {
                    "name": rule.name,
                    "action": rule.action,
                    "hits": self.rule_hits[rule.name],
                }
                for rule in self.ruleset.rules
            ],
        }
