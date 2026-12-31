"""Double-buffered policy slots and reload semantics (Phase 2).

A running classifier keeps its rule set in one of two policy buffers. The
active buffer serves traffic; the inactive buffer is the staging area. A
reload is prepared off the fast path: ``stage`` runs any compile/upload hook
and writes the new rule set into the inactive buffer, leaving the active
policy untouched. ``activate`` swaps the buffers in one step at a packet or
batch boundary, so no packet is ever classified against a half-installed
policy and every verdict carries the policy generation that produced it.

See docs/rule-reload.md for the exact semantics.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass
from typing import Any, Callable, Iterable, Iterator

from .classifier import Classifier, Verdict
from .packet import Packet
from .rules import RuleSet


@dataclass(frozen=True)
class PolicySnapshot:
    """One immutable policy generation: rule set plus its source label."""

    generation: int
    ruleset: RuleSet
    source: str | None = None

    @property
    def rule_count(self) -> int:
        return len(self.ruleset.rules)

    @property
    def default_action(self) -> str:
        return self.ruleset.default_action


@dataclass(frozen=True)
class ReloadEvent:
    """Record of one activation, including where it took effect."""

    generation: int
    previous_generation: int
    rule_count: int
    default_action: str
    source: str | None = None
    activated_at: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "generation": self.generation,
            "previous_generation": self.previous_generation,
            "rule_count": self.rule_count,
            "default_action": self.default_action,
            "source": self.source,
            "activated_at": self.activated_at,
        }


@dataclass(frozen=True)
class PolicySlot:
    """One of the two policy buffers: host snapshot plus optional payload."""

    snapshot: PolicySnapshot
    payload: Any = None


def _snapshot_to_dict(snapshot: PolicySnapshot) -> dict[str, Any]:
    return {
        "generation": snapshot.generation,
        "source": snapshot.source,
        "default_action": snapshot.default_action,
        "rule_count": snapshot.rule_count,
        "rules": [rule.name for rule in snapshot.ruleset.rules],
    }


class DoubleBufferedPolicy:
    """Two policy buffers (active + staging) with atomic activation.

    The initial rule set is generation 1 in buffer 0 and is active. ``stage``
    builds the next generation in the inactive buffer, replacing any pending
    staged policy (counted in ``discarded_pending``). ``activate`` swaps the
    buffers and clears the old active buffer so it can be staged again.

    An optional ``prepare`` hook runs before anything is installed, so a
    compile/upload failure leaves both the active policy and any pending
    staged policy unchanged. Generation numbers are always
    ``active.generation + 1`` at stage time and become permanent on activation.
    """

    def __init__(
        self,
        ruleset: RuleSet,
        *,
        source: str | None = None,
        prepare: Callable[[RuleSet], Any] | None = None,
    ) -> None:
        self._prepare = prepare
        payload = prepare(ruleset) if prepare is not None else None
        snapshot = PolicySnapshot(generation=1, ruleset=ruleset, source=source)
        self._lock = threading.RLock()
        self._slots: list[PolicySlot | None] = [
            PolicySlot(snapshot=snapshot, payload=payload),
            None,
        ]
        self._active_index = 0
        self._history: list[PolicySnapshot] = [snapshot]
        self._events: list[ReloadEvent] = []
        self._reload_count = 0
        self._discarded_pending = 0

    def _active_slot_locked(self) -> PolicySlot:
        slot = self._slots[self._active_index]
        if slot is None:
            raise RuntimeError("active policy slot is missing")
        return slot

    @property
    def active_slot(self) -> PolicySlot:
        with self._lock:
            return self._active_slot_locked()

    @property
    def active(self) -> PolicySnapshot:
        return self.active_slot.snapshot

    @property
    def active_payload(self) -> Any:
        return self.active_slot.payload

    @property
    def staged_slot(self) -> PolicySlot | None:
        with self._lock:
            return self._slots[1 - self._active_index]

    @property
    def staged(self) -> PolicySnapshot | None:
        slot = self.staged_slot
        return None if slot is None else slot.snapshot

    @property
    def staged_payload(self) -> Any:
        slot = self.staged_slot
        return None if slot is None else slot.payload

    @property
    def active_buffer(self) -> int:
        with self._lock:
            return self._active_index

    @property
    def generation(self) -> int:
        return self.active.generation

    @property
    def reload_count(self) -> int:
        with self._lock:
            return self._reload_count

    @property
    def discarded_pending(self) -> int:
        with self._lock:
            return self._discarded_pending

    @property
    def reloads(self) -> tuple[ReloadEvent, ...]:
        with self._lock:
            return tuple(self._events)

    @property
    def history(self) -> tuple[PolicySnapshot, ...]:
        with self._lock:
            return tuple(self._history)

    def _prepare_payload(self, ruleset: RuleSet) -> Any:
        if self._prepare is None:
            return None
        return self._prepare(ruleset)

    def _install_staged_locked(
        self,
        ruleset: RuleSet,
        source: str | None,
        payload: Any,
    ) -> PolicySnapshot:
        active = self._active_slot_locked()
        staging_index = 1 - self._active_index
        if self._slots[staging_index] is not None:
            self._discarded_pending += 1
        snapshot = PolicySnapshot(
            generation=active.snapshot.generation + 1,
            ruleset=ruleset,
            source=source,
        )
        self._slots[staging_index] = PolicySlot(snapshot=snapshot, payload=payload)
        return snapshot

    def stage(
        self, ruleset: RuleSet, *, source: str | None = None
    ) -> PolicySnapshot:
        """Prepare the next rule set in the inactive buffer."""
        payload = self._prepare_payload(ruleset)
        with self._lock:
            return self._install_staged_locked(ruleset, source, payload)

    def _activate_locked(self, at: int | None) -> PolicySnapshot | None:
        staging_index = 1 - self._active_index
        staging = self._slots[staging_index]
        if staging is None:
            return None
        previous = self._active_slot_locked()
        self._slots[self._active_index] = None
        self._active_index = staging_index
        self._reload_count += 1
        self._history.append(staging.snapshot)
        self._events.append(
            ReloadEvent(
                generation=staging.snapshot.generation,
                previous_generation=previous.snapshot.generation,
                rule_count=staging.snapshot.rule_count,
                default_action=staging.snapshot.default_action,
                source=staging.snapshot.source,
                activated_at=at,
            )
        )
        return staging.snapshot

    def activate(self, *, at: int | None = None) -> PolicySnapshot | None:
        """Swap the staged policy into active; a no-op when nothing is staged."""
        with self._lock:
            return self._activate_locked(at)

    def reload(
        self,
        ruleset: RuleSet,
        *,
        source: str | None = None,
        at: int | None = None,
    ) -> PolicySnapshot:
        """Stage and activate a rule set in one call."""
        payload = self._prepare_payload(ruleset)
        with self._lock:
            self._install_staged_locked(ruleset, source, payload)
            snapshot = self._activate_locked(at)
            if snapshot is None:
                raise RuntimeError("staged policy vanished before activation")
            return snapshot

    def rollback(self, *, at: int | None = None) -> PolicySnapshot | None:
        """Re-activate the previously active rule set as a new generation.

        The previous rule set is the second-most-recent entry in
        ``history`` (the rules that were active before the current
        generation). It is staged in the inactive buffer with the prepare
        hook running again, then activated, so the new active generation has
        the old rules and a fresh generation number. Returns ``None`` without
        changing anything when no previous generation exists. A prepare
        failure leaves the active and any pending policy unchanged.
        """
        with self._lock:
            if len(self._history) < 2:
                return None
            previous = self._history[-2]
        payload = self._prepare_payload(previous.ruleset)
        with self._lock:
            self._install_staged_locked(
                previous.ruleset, previous.source, payload
            )
            snapshot = self._activate_locked(at)
            if snapshot is None:
                raise RuntimeError("staged policy vanished before activation")
            return snapshot

    def summary(self) -> dict[str, Any]:
        with self._lock:
            active = self._active_slot_locked()
            staged = self._slots[1 - self._active_index]
            return {
                "generation": active.snapshot.generation,
                "active_buffer": self._active_index,
                "active": _snapshot_to_dict(active.snapshot),
                "staged": None
                if staged is None
                else _snapshot_to_dict(staged.snapshot),
                "reload_count": self._reload_count,
                "discarded_pending": self._discarded_pending,
                "reloads": [event.to_dict() for event in self._events],
            }


class ReloadableClassifier:
    """Scalar classifier over a ``DoubleBufferedPolicy``.

    Counters are kept per policy generation so a reload starts fresh rule
    counters while earlier generations stay inspectable. Each ``Verdict``
    carries the generation that produced it.
    """

    def __init__(self, policy: DoubleBufferedPolicy) -> None:
        self.policy = policy
        self._lock = threading.RLock()
        self._classifiers: dict[int, Classifier] = {}

    def _classifier_for(self, snapshot: PolicySnapshot) -> Classifier:
        classifier = self._classifiers.get(snapshot.generation)
        if classifier is None:
            classifier = Classifier(snapshot.ruleset)
            self._classifiers[snapshot.generation] = classifier
        return classifier

    def classify_packet(self, packet: Packet) -> Verdict:
        with self._lock:
            snapshot = self.policy.active
            classifier = self._classifier_for(snapshot)
            verdict = classifier.classify_packet(packet)
            return Verdict(
                index=verdict.index,
                action=verdict.action,
                rule=verdict.rule,
                packet=verdict.packet,
                generation=snapshot.generation,
            )

    def classify(self, packets: Iterable[Packet]) -> Iterator[Verdict]:
        for packet in packets:
            yield self.classify_packet(packet)

    @property
    def total(self) -> int:
        with self._lock:
            return sum(
                classifier.total for classifier in self._classifiers.values()
            )

    def generation_summary(self, generation: int) -> dict[str, Any]:
        with self._lock:
            classifier = self._classifiers.get(generation)
            if classifier is None:
                snapshot = next(
                    (
                        item
                        for item in self.policy.history
                        if item.generation == generation
                    ),
                    None,
                )
                if snapshot is None:
                    raise KeyError(f"unknown policy generation {generation}")
                classifier = Classifier(snapshot.ruleset)
                self._classifiers[generation] = classifier
            summary = classifier.summary()
            summary["generation"] = generation
            return summary

    def summary(self) -> dict[str, Any]:
        with self._lock:
            generation = self.policy.generation
        return self.generation_summary(generation)

    def all_summaries(self) -> list[dict[str, Any]]:
        generations = [
            snapshot.generation for snapshot in self.policy.history
        ]
        return [self.generation_summary(gen) for gen in generations]
