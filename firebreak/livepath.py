"""Fail-closed verdict application for the live path (Phase 4).

Phase 4 adds live packet ingestion and enforcement. This module is the
platform-independent decision stage that sits between a classifier (the CPU
reference or the GPU fast path) and whatever eventually applies verdicts to a
NIC (AF_XDP/DPDK or an XDP action shim). It defines the fail-closed rules the
live path must follow and gives them a tested reference implementation:

- every frame in a batch gets a decision; nothing is silently skipped;
- rule actions map to explicit pass/drop enforcement plus log/mark side
  flags (``accept`` -> pass, ``drop`` -> drop, ``mark`` -> pass + mark,
  ``log`` -> pass + log);
- anything unexpected fails closed to drop: unknown or missing actions,
  classifier exceptions (the whole batch is dropped), missing or mis-indexed
  verdicts, and frames that did not parse as IPv4 (even when the rule
  default action is ``accept``);
- batches move through a bounded queue; when it is full ``submit`` returns
  ``False`` instead of growing or overwriting, so the producer sees
  backpressure and must drain before retrying;
- a classifier fault is contained to its batch and the path recovers on the
  next batch, with fault and recovery counters for metrics;
- an optional consecutive-fault threshold (``max_consecutive_faults``)
  latches the path into quarantine after that many faults in a row: every
  later batch is dropped fail-closed with reason ``quarantined`` without
  calling the classifier again, until an operator calls ``reset()``.

Real AF_XDP/DPDK ingestion and kernel enforcement remain follow-ups; see
docs/live-path.md.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from typing import Any, Sequence

from .classifier import Classifier
from .pcap import RawFrame, parse_frame
from .rules import RuleSet

PASS = "pass"
DROP = "drop"
ENFORCEMENT_ACTIONS = (PASS, DROP)
FAIL_CLOSED_ACTION = DROP

# rule action -> (enforcement action, log flag, mark flag)
ACTION_ENFORCEMENT: dict[str, tuple[str, bool, bool]] = {
    "accept": (PASS, False, False),
    "drop": (DROP, False, False),
    "mark": (PASS, False, True),
    "log": (PASS, True, False),
}

# Decision reasons in the order they are checked.
REASON_RULE = "rule"
REASON_DEFAULT = "default"
REASON_INVALID_ACTION = "invalid-action"
REASON_UNPARSED = "unparsed-frame"
REASON_MISSING_VERDICT = "missing-verdict"
REASON_MISMATCHED_VERDICT = "mismatched-verdict"
REASON_FAULT = "fault"
REASON_QUARANTINE = "quarantined"

DECISION_REASONS = (
    REASON_RULE,
    REASON_DEFAULT,
    REASON_INVALID_ACTION,
    REASON_UNPARSED,
    REASON_MISSING_VERDICT,
    REASON_MISMATCHED_VERDICT,
    REASON_FAULT,
    REASON_QUARANTINE,
)


@dataclass(frozen=True)
class EngineVerdict:
    """One classifier output, aligned by position with its input frame.

    ``action`` is the rule action label (``accept``/``drop``/``mark``/``log``)
    or ``None`` when the engine produced no usable action. ``parsed`` is False
    for frames the engine could not decode as IPv4.
    """

    index: int
    action: str | None
    rule: str | None = None
    generation: int | None = None
    parsed: bool = True


@dataclass(frozen=True)
class LiveDecision:
    """Fail-closed live enforcement decision for one frame.

    ``action`` is the enforcement action (``pass`` or ``drop``); ``log`` and
    ``mark`` are side flags. ``verdict_action`` keeps the classifier's raw
    action label for auditing, and ``reason`` says why the decision was made.
    """

    index: int
    action: str
    verdict_action: str | None = None
    rule: str | None = None
    generation: int | None = None
    log: bool = False
    mark: bool = False
    reason: str = REASON_DEFAULT

    @property
    def passed(self) -> bool:
        return self.action == PASS

    @property
    def dropped(self) -> bool:
        return self.action == DROP

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "action": self.action,
            "verdict_action": self.verdict_action,
            "rule": self.rule,
            "generation": self.generation,
            "log": self.log,
            "mark": self.mark,
            "reason": self.reason,
        }


def _fail_closed(
    index: int,
    reason: str,
    *,
    verdict_action: str | None = None,
    rule: str | None = None,
    generation: int | None = None,
) -> LiveDecision:
    return LiveDecision(
        index=index,
        action=FAIL_CLOSED_ACTION,
        verdict_action=verdict_action,
        rule=rule,
        generation=generation,
        log=True,
        mark=False,
        reason=reason,
    )


def decide_verdict(verdict: EngineVerdict) -> LiveDecision:
    """Turn one engine verdict into a fail-closed live decision."""
    if not verdict.parsed:
        return _fail_closed(
            verdict.index,
            REASON_UNPARSED,
            verdict_action=verdict.action,
            rule=verdict.rule,
            generation=verdict.generation,
        )
    mapped = (
        None
        if verdict.action is None
        else ACTION_ENFORCEMENT.get(verdict.action)
    )
    if mapped is None:
        return _fail_closed(
            verdict.index,
            REASON_INVALID_ACTION,
            verdict_action=verdict.action,
            rule=verdict.rule,
            generation=verdict.generation,
        )
    action, log, mark = mapped
    reason = REASON_RULE if verdict.rule is not None else REASON_DEFAULT
    return LiveDecision(
        index=verdict.index,
        action=action,
        verdict_action=verdict.action,
        rule=verdict.rule,
        generation=verdict.generation,
        log=log,
        mark=mark,
        reason=reason,
    )


def fault_decisions(frames: Sequence[RawFrame]) -> list[LiveDecision]:
    """Drop every frame in a batch after a classifier fault."""
    return [_fail_closed(frame.index, REASON_FAULT) for frame in frames]


class VerdictApplier:
    """Aligns engine verdicts to frames and applies fail-closed decisions.

    Verdicts are matched positionally. A frame with no verdict, a verdict
    whose index does not match its frame, or a verdict with an unknown action
    is dropped; verdicts beyond the frame count are counted and ignored.
    """

    def __init__(self) -> None:
        self.invalid_actions = 0
        self.unparsed_frames = 0
        self.missing_verdicts = 0
        self.mismatched_verdicts = 0
        self.extra_verdicts = 0

    def decide(self, verdict: EngineVerdict) -> LiveDecision:
        decision = decide_verdict(verdict)
        if decision.reason == REASON_INVALID_ACTION:
            self.invalid_actions += 1
        elif decision.reason == REASON_UNPARSED:
            self.unparsed_frames += 1
        return decision

    def apply_batch(
        self,
        frames: Sequence[RawFrame],
        verdicts: Sequence[EngineVerdict],
    ) -> list[LiveDecision]:
        decisions: list[LiveDecision] = []
        for position, frame in enumerate(frames):
            if position >= len(verdicts):
                self.missing_verdicts += 1
                decisions.append(
                    _fail_closed(frame.index, REASON_MISSING_VERDICT)
                )
                continue
            verdict = verdicts[position]
            if verdict.index != frame.index:
                self.mismatched_verdicts += 1
                decisions.append(
                    _fail_closed(
                        frame.index,
                        REASON_MISMATCHED_VERDICT,
                        verdict_action=verdict.action,
                        rule=verdict.rule,
                        generation=verdict.generation,
                    )
                )
                continue
            decisions.append(self.decide(verdict))
        if len(verdicts) > len(frames):
            self.extra_verdicts += len(verdicts) - len(frames)
        return decisions


class LivePath:
    """Bounded, backpressured, fail-closed live verdict application stage.

    ``classifier`` is any object with a ``classify_batch(frames)`` method that
    returns one ``EngineVerdict`` per frame in order (see
    ``CpuBatchClassifier`` and ``GpuBatchClassifier``), or raises on failure.

    Up to ``max_inflight_batches`` batches may be queued with ``submit``.
    When the queue is full ``submit`` records a backpressure event and returns
    ``False`` without queueing; the caller must ``drain`` and retry. ``drain``
    processes queued batches in FIFO order. A classifier exception drops the
    whole batch with reason ``fault``; later batches are processed normally
    and counted as recovered batches unless ``max_consecutive_faults`` is
    configured and reached. In that case the path latches into fail-closed
    quarantine: later batches are dropped with reason ``quarantined`` without
    calling the classifier until ``reset()`` is called. A successful batch
    resets the consecutive-fault counter. ``max_consecutive_faults=None``
    (the default) disables the latch.
    """

    def __init__(
        self,
        classifier: Any,
        *,
        max_inflight_batches: int = 4,
        max_consecutive_faults: int | None = None,
    ) -> None:
        if max_inflight_batches < 1:
            raise ValueError(
                "max_inflight_batches must be at least 1, got "
                f"{max_inflight_batches}"
            )
        if max_consecutive_faults is not None and max_consecutive_faults < 1:
            raise ValueError(
                "max_consecutive_faults must be at least 1 or None, got "
                f"{max_consecutive_faults}"
            )
        self.classifier = classifier
        self.max_inflight_batches = max_inflight_batches
        self.max_consecutive_faults = max_consecutive_faults
        self.applier = VerdictApplier()
        self._queue: deque[tuple[RawFrame, ...]] = deque()
        self._batches = 0
        self._packets = 0
        self._passed = 0
        self._dropped = 0
        self._logged = 0
        self._marked = 0
        self._fault_batches = 0
        self._fault_packets = 0
        self._recovered_batches = 0
        self._backpressure_events = 0
        self._faults: list[dict[str, Any]] = []
        self._consecutive_faults = 0
        self._quarantined = False
        self._quarantine_events = 0
        self._quarantine_batches = 0
        self._quarantine_packets = 0
        self._quarantine_resets = 0

    @property
    def pending_batches(self) -> int:
        return len(self._queue)

    @property
    def faults(self) -> tuple[dict[str, Any], ...]:
        return tuple(self._faults)

    @property
    def quarantined(self) -> bool:
        return self._quarantined

    @property
    def consecutive_faults(self) -> int:
        return self._consecutive_faults

    def reset(self) -> bool:
        """Clear a latched quarantine (operator recovery).

        Returns True when the path was quarantined before the reset. Also
        resets the consecutive-fault counter. The classifier is not tested
        by reset; the next batch is classified normally.
        """
        was_quarantined = self._quarantined
        self._quarantined = False
        self._consecutive_faults = 0
        if was_quarantined:
            self._quarantine_resets += 1
        return was_quarantined

    def submit(self, batch: Sequence[RawFrame]) -> bool:
        """Queue a batch; return False (backpressure) when the queue is full."""
        if len(self._queue) >= self.max_inflight_batches:
            self._backpressure_events += 1
            return False
        self._queue.append(tuple(batch))
        return True

    def drain(self) -> list[LiveDecision]:
        """Process every queued batch in FIFO order."""
        decisions: list[LiveDecision] = []
        while self._queue:
            decisions.extend(self.process_batch(self._queue.popleft()))
        return decisions

    def _record(self, decisions: Sequence[LiveDecision]) -> None:
        for decision in decisions:
            if decision.passed:
                self._passed += 1
            else:
                self._dropped += 1
            if decision.log:
                self._logged += 1
            if decision.mark:
                self._marked += 1

    def process_batch(self, batch: Sequence[RawFrame]) -> list[LiveDecision]:
        """Classify and apply one batch immediately, failing closed on faults."""
        frames = tuple(batch)
        if not frames:
            return []
        batch_number = self._batches
        self._batches += 1
        self._packets += len(frames)
        if self._quarantined:
            self._quarantine_batches += 1
            self._quarantine_packets += len(frames)
            decisions = [
                _fail_closed(frame.index, REASON_QUARANTINE)
                for frame in frames
            ]
            self._record(decisions)
            return decisions
        try:
            verdicts = list(self.classifier.classify_batch(frames))
        except Exception as exc:  # noqa: BLE001 - fail closed on any fault
            self._fault_batches += 1
            self._fault_packets += len(frames)
            self._consecutive_faults += 1
            self._faults.append(
                {
                    "batch": batch_number,
                    "error": type(exc).__name__,
                    "message": str(exc),
                }
            )
            if (
                not self._quarantined
                and self.max_consecutive_faults is not None
                and self._consecutive_faults >= self.max_consecutive_faults
            ):
                self._quarantined = True
                self._quarantine_events += 1
            decisions = fault_decisions(frames)
            self._record(decisions)
            return decisions
        self._consecutive_faults = 0
        if self._fault_batches:
            self._recovered_batches += 1
        decisions = self.applier.apply_batch(frames, verdicts)
        self._record(decisions)
        return decisions

    def metrics(self) -> dict[str, Any]:
        return {
            "batches": self._batches,
            "packets": self._packets,
            "passed": self._passed,
            "dropped": self._dropped,
            "logged": self._logged,
            "marked": self._marked,
            "fault_batches": self._fault_batches,
            "fault_packets": self._fault_packets,
            "recovered_batches": self._recovered_batches,
            "consecutive_faults": self._consecutive_faults,
            "max_consecutive_faults": self.max_consecutive_faults or 0,
            "quarantined": 1 if self._quarantined else 0,
            "quarantine_events": self._quarantine_events,
            "quarantine_batches": self._quarantine_batches,
            "quarantine_packets": self._quarantine_packets,
            "quarantine_resets": self._quarantine_resets,
            "invalid_action_packets": self.applier.invalid_actions,
            "unparsed_frames": self.applier.unparsed_frames,
            "missing_verdict_packets": self.applier.missing_verdicts,
            "mismatched_verdict_packets": self.applier.mismatched_verdicts,
            "extra_verdicts": self.applier.extra_verdicts,
            "backpressure_events": self._backpressure_events,
            "pending_batches": len(self._queue),
            "max_inflight_batches": self.max_inflight_batches,
            "faults": list(self._faults),
        }


class CpuBatchClassifier:
    """CPU reference engine adapter: parse frames and classify per frame."""

    def __init__(self, ruleset: RuleSet) -> None:
        self.ruleset = ruleset
        self.classifier = Classifier(ruleset)

    def classify_batch(
        self, frames: Sequence[RawFrame]
    ) -> list[EngineVerdict]:
        verdicts: list[EngineVerdict] = []
        for frame in frames:
            packet = parse_frame(
                frame.data,
                index=frame.index,
                ts_sec=frame.ts_sec,
                ts_frac=frame.ts_frac,
                ts_resolution=frame.ts_resolution,
                orig_len=frame.orig_len,
            )
            verdict = self.classifier.classify_packet(packet)
            verdicts.append(
                EngineVerdict(
                    index=verdict.index,
                    action=verdict.action,
                    rule=verdict.rule,
                    generation=verdict.generation,
                    parsed=packet.parsed,
                )
            )
        return verdicts


class GpuBatchClassifier:
    """GPU fast path adapter using double-buffered device rule tables."""

    def __init__(
        self, ruleset: RuleSet, *, threads_per_block: int = 256
    ) -> None:
        if threads_per_block < 1:
            raise ValueError(
                "threads_per_block must be at least 1, got "
                f"{threads_per_block}"
            )
        from .gpu import GpuRuleBuffers

        self.buffers = GpuRuleBuffers(ruleset)
        self.threads_per_block = threads_per_block

    @property
    def generation(self) -> int:
        return self.buffers.generation

    def classify_batch(
        self, frames: Sequence[RawFrame]
    ) -> list[EngineVerdict]:
        if not frames:
            return []
        batch = self.buffers.classify_frames(
            [frame.data for frame in frames],
            threads_per_block=self.threads_per_block,
        )
        generation = self.buffers.generation
        verdicts: list[EngineVerdict] = []
        for position, frame in enumerate(frames):
            verdicts.append(
                EngineVerdict(
                    index=frame.index,
                    action=batch.action_name(position),
                    rule=batch.rule_name(position),
                    generation=generation,
                    parsed=bool(batch.headers.parsed[position]),
                )
            )
        return verdicts


def run_live(
    path: LivePath,
    frames: Sequence[RawFrame],
    *,
    batch_size: int,
) -> list[LiveDecision]:
    """Feed frames through ``path`` in batches, honoring backpressure."""
    if batch_size < 1:
        raise ValueError(f"batch_size must be at least 1, got {batch_size}")
    decisions: list[LiveDecision] = []
    for start in range(0, len(frames), batch_size):
        batch = frames[start:start + batch_size]
        while not path.submit(batch):
            decisions.extend(path.drain())
    decisions.extend(path.drain())
    return decisions
