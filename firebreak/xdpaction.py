"""XDP verdict map and action shim reference model (Phase 4).

``firebreak.livepath`` maps classifier verdicts to fail-closed ``pass``/``drop``
decisions, and the AF_XDP/DPDK models enforce those decisions in userspace by
queueing a frame for TX or freeing its chunk. A kernel verdict-application
path has one more step: the XDP program running on the NIC applies the action
by looking up a verdict the userspace classifier published in a BPF map. This
module models that boundary in platform-independent Python so its fail-closed
rules can be tested offline on the CPU reference and the RTX 3090:

- ``XdpAction`` holds the Linux UAPI XDP action codes the shim can return
  (``XDP_ABORTED``=0, ``XDP_DROP``=1, ``XDP_PASS``=2, ``XDP_TX``=3,
  ``XDP_REDIRECT``=4).
- ``XdpVerdictEntry`` is one map value: an XDP action code, the frame index it
  was made for, the policy generation that produced it, and the log/mark side
  flags (``VERDICT_FLAG_LOG``/``VERDICT_FLAG_MARK``).
- ``XdpVerdictMap`` is a fixed-size array map keyed by ``frame_index % slots``.
  Userspace writes entries with ``put``; the kernel side reads them with
  ``get``.
- ``VerdictMapSink`` implements the ingest ``VerdictSink`` contract: it maps
  each live decision to a verdict entry (an unknown enforcement action fails
  closed to drop with the log flag) and publishes it into the map.
- ``XdpActionShim`` is the kernel-side emulation: for each frame it looks up
  the map entry for the active policy generation and returns ``XDP_PASS`` or
  ``XDP_DROP``. Anything unexpected fails closed to ``XDP_DROP`` with the log
  flag and never the mark flag: a missing entry, a slot holding another
  frame's entry (mismatch), an entry from another policy generation (stale),
  or an action code other than ``XDP_PASS``/``XDP_DROP`` (including
  ``XDP_TX``, ``XDP_REDIRECT`` and ``XDP_ABORTED``).
- ``run_xdp_actions`` replays frames through ``LivePath`` in contiguous
  batches, publishes each batch's decisions into the map, and applies the
  shim to that batch before the next batch can overwrite the slots.
- ``VerdictShimPath`` pairs a map, its publisher, and the shim to publish
  and apply one decision at a time, and ``verdict_shim_metrics`` names its
  counters; the AF_XDP and DPDK verdict sinks accept a ``VerdictShimPath``
  as an optional kernel-shim path.
- ``ShardedVerdictMap`` and ``ShardedActionShim`` shard the verdict map per
  RX queue for DPDK multi-queue ingestion so frames on different RX
  queues never share a slot namespace; an invalid or out-of-range queue
  fails closed with reason ``missing-shard``.

``firebreak xdp-apply`` replays a pcap through this stack (CPU or GPU engine).
This is a reference model: it makes no BPF syscalls and loads no XDP program;
real eBPF map and XDP program integration remains a Linux-host adapter. See
docs/xdp-actions.md.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum
from typing import Any, Sequence

from .ingest import DEFAULT_BATCH_SIZE
from .livepath import DROP, PASS, LiveDecision, LivePath
from .pcap import RawFrame

DEFAULT_MAP_SLOTS = 256

VERDICT_FLAG_LOG = 1 << 0
VERDICT_FLAG_MARK = 1 << 1
VERDICT_FLAGS = VERDICT_FLAG_LOG | VERDICT_FLAG_MARK

REASON_PASS = "pass"
REASON_DROP = "drop"
REASON_MISSING_VERDICT = "missing-verdict"
REASON_STALE_VERDICT = "stale-verdict"
REASON_MISMATCHED_VERDICT = "mismatched-verdict"
REASON_INVALID_ACTION = "invalid-action"
REASON_MISSING_SHARD = "missing-shard"


class XdpAction(IntEnum):
    """Linux UAPI ``enum xdp_action`` codes returned by an XDP program."""

    ABORTED = 0
    DROP = 1
    PASS = 2
    TX = 3
    REDIRECT = 4

    @property
    def label(self) -> str:
        """Return the Linux UAPI action name (``XDP_PASS``, ``XDP_DROP``)."""
        return f"XDP_{self.name}"


def _check_positive(name: str, value: int) -> None:
    if value < 1:
        raise ValueError(f"{name} must be at least 1, got {value}")


def _check_nonnegative(name: str, value: int) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{name} must be a non-negative integer, got {value!r}")


def _shard_in_range(queue: int, shards: int) -> bool:
    return (
        not isinstance(queue, bool)
        and isinstance(queue, int)
        and 0 <= queue < shards
    )


def _check_shard(queue: int, shards: int) -> None:
    if not _shard_in_range(queue, shards):
        raise IndexError(f"shard queue {queue!r} out of range 0..{shards - 1}")


@dataclass(frozen=True)
class XdpVerdictEntry:
    """One verdict map value published by userspace for the XDP shim.

    ``action`` is an XDP action code kept as an ``int`` so a corrupt or
    unsupported value can be modelled and rejected fail-closed. ``frame`` and
    ``generation`` let the shim prove the entry was made for the frame and
    policy generation being enforced.
    """

    action: int
    frame: int
    generation: int = 0
    flags: int = 0

    @property
    def log(self) -> bool:
        return bool(self.flags & VERDICT_FLAG_LOG)

    @property
    def mark(self) -> bool:
        return bool(self.flags & VERDICT_FLAG_MARK)


def entry_from_decision(
    decision: LiveDecision, generation: int = 0
) -> XdpVerdictEntry:
    """Map one live decision to a fail-closed verdict map entry.

    ``pass`` publishes ``XDP_PASS`` and ``drop`` publishes ``XDP_DROP`` with
    the decision's log/mark side flags. Any other enforcement action fails
    closed to ``XDP_DROP`` with the log flag and without the mark flag.
    """
    _check_nonnegative("generation", generation)
    _check_nonnegative("decision index", decision.index)
    flags = 0
    if decision.log:
        flags |= VERDICT_FLAG_LOG
    if decision.mark:
        flags |= VERDICT_FLAG_MARK
    if decision.action == PASS:
        action = int(XdpAction.PASS)
    elif decision.action == DROP:
        action = int(XdpAction.DROP)
    else:
        action = int(XdpAction.DROP)
        flags = (flags | VERDICT_FLAG_LOG) & ~VERDICT_FLAG_MARK
    return XdpVerdictEntry(
        action=action, frame=decision.index, generation=generation, flags=flags
    )


class XdpVerdictMap:
    """Fixed-size XDP verdict map keyed by ``frame_index % slots``.

    The kernel side only sees the slot, so each entry also records the frame
    index and policy generation it was made for; ``XdpActionShim`` rejects an
    entry whose slot, frame, or generation does not match the frame being
    enforced. Writes that land on an occupied slot count in ``overwrites``.
    """

    def __init__(self, slots: int = DEFAULT_MAP_SLOTS) -> None:
        _check_positive("slots", slots)
        self.slots = slots
        self._entries: list[XdpVerdictEntry | None] = [None] * slots
        self.published = 0
        self.overwrites = 0
        self._occupied = 0

    @property
    def occupied(self) -> int:
        return self._occupied

    def slot_for(self, frame_index: int) -> int:
        _check_nonnegative("frame index", frame_index)
        return frame_index % self.slots

    def put(self, entry: XdpVerdictEntry) -> int:
        """Publish ``entry`` into its frame's slot and return the slot."""
        if isinstance(entry.action, bool) or not isinstance(entry.action, int):
            raise ValueError(
                "verdict action must be an integer code, "
                f"got {entry.action!r}"
            )
        _check_nonnegative("frame", entry.frame)
        _check_nonnegative("generation", entry.generation)
        if isinstance(entry.flags, bool) or not isinstance(entry.flags, int):
            raise ValueError(
                f"verdict flags must be an integer, got {entry.flags!r}"
            )
        if entry.flags < 0 or entry.flags & ~VERDICT_FLAGS:
            raise ValueError(
                f"verdict flags must be a subset of {VERDICT_FLAGS:#x}, "
                f"got {entry.flags:#x}"
            )
        slot = self.slot_for(entry.frame)
        if self._entries[slot] is None:
            self._occupied += 1
        else:
            self.overwrites += 1
        self._entries[slot] = entry
        self.published += 1
        return slot

    def get(self, frame_index: int) -> XdpVerdictEntry | None:
        """Return the entry in ``frame_index``'s slot, or None if empty."""
        return self._entries[self.slot_for(frame_index)]

    def reset(self) -> None:
        """Clear every slot; the published/overwrite counters are kept."""
        self._entries = [None] * self.slots
        self._occupied = 0

    def stats(self) -> dict[str, int]:
        return {
            "slots": self.slots,
            "occupied": self._occupied,
            "published": self.published,
            "overwrites": self.overwrites,
        }


class ShardedVerdictMap:
    """Per-RX-queue sharded verdict maps for DPDK multi-queue ingestion.

    Holds one independent ``XdpVerdictMap`` per shard (RX queue) so frames
    arriving on different RX queues never share a slot namespace:
    ``put(queue, entry)`` and ``get(queue, frame_index)`` only touch the
    shard for ``queue``. Out-of-range or non-integer queues raise
    ``IndexError``. ``stats()`` returns the aggregate shard configuration and
    counters plus each shard's own ``XdpVerdictMap.stats()`` under
    ``per_shard``.
    """

    def __init__(
        self, shards: int, slots: int = DEFAULT_MAP_SLOTS
    ) -> None:
        _check_positive("shards", shards)
        _check_positive("slots", slots)
        self.shards = shards
        self.slots = slots
        self.maps = [XdpVerdictMap(slots) for _ in range(shards)]

    def map_for(self, queue: int) -> XdpVerdictMap:
        """Return the verdict map shard for RX queue ``queue``."""
        _check_shard(queue, self.shards)
        return self.maps[queue]

    def put(self, queue: int, entry: XdpVerdictEntry) -> int:
        """Publish ``entry`` into ``queue``'s shard and return its slot."""
        return self.map_for(queue).put(entry)

    def get(self, queue: int, frame_index: int) -> XdpVerdictEntry | None:
        """Return the entry in ``queue``'s shard for ``frame_index``."""
        return self.map_for(queue).get(frame_index)

    def reset(self) -> None:
        """Clear every shard; published/overwrite counters are kept."""
        for verdict_map in self.maps:
            verdict_map.reset()

    @property
    def occupied(self) -> int:
        return sum(verdict_map.occupied for verdict_map in self.maps)

    @property
    def published(self) -> int:
        return sum(verdict_map.published for verdict_map in self.maps)

    @property
    def overwrites(self) -> int:
        return sum(verdict_map.overwrites for verdict_map in self.maps)

    def stats(self) -> dict[str, Any]:
        return {
            "shards": self.shards,
            "slots_per_shard": self.slots,
            "map_slots": self.shards * self.slots,
            "occupied": self.occupied,
            "published": self.published,
            "overwrites": self.overwrites,
            "per_shard": [
                {"shard": queue, **verdict_map.stats()}
                for queue, verdict_map in enumerate(self.maps)
            ],
        }


class VerdictMapSink:
    """``VerdictSink`` that publishes live decisions into a verdict map.

    ``generation`` is the active policy generation stamped on each entry and
    may be updated when a rule reload activates a new policy. Decisions with
    an enforcement action other than ``pass``/``drop`` are published
    fail-closed (``XDP_DROP`` plus log, never mark) and counted in
    ``invalid_decisions``.
    """

    def __init__(
        self, verdict_map: XdpVerdictMap, generation: int = 0
    ) -> None:
        _check_nonnegative("generation", generation)
        self.verdict_map = verdict_map
        self.generation = generation
        self.invalid_decisions = 0

    def emit(self, decision: LiveDecision) -> None:
        if decision.action not in (PASS, DROP):
            self.invalid_decisions += 1
        entry = entry_from_decision(decision, self.generation)
        self.verdict_map.put(entry)

    def metrics(self) -> dict[str, int]:
        return {"xdp_action_invalid_decisions": self.invalid_decisions}


@dataclass(frozen=True)
class XdpActionResult:
    """One action applied by the XDP shim for a frame.

    ``action`` is always ``XDP_PASS`` or ``XDP_DROP``: the shim never returns
    another action code. ``flags`` carries the log/mark side flags as
    ``VERDICT_FLAG_*`` bits.
    """

    index: int
    action: XdpAction
    flags: int = 0
    reason: str = REASON_PASS

    @property
    def passed(self) -> bool:
        return self.action is XdpAction.PASS

    @property
    def dropped(self) -> bool:
        return self.action is XdpAction.DROP

    @property
    def log(self) -> bool:
        return bool(self.flags & VERDICT_FLAG_LOG)

    @property
    def mark(self) -> bool:
        return bool(self.flags & VERDICT_FLAG_MARK)

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "action": self.action.label,
            "action_code": int(self.action),
            "log": self.log,
            "mark": self.mark,
            "reason": self.reason,
        }


class XdpActionShim:
    """Kernel-side emulation of the XDP action shim over a verdict map.

    ``apply`` and ``apply_batch`` look up each frame's entry for the active
    policy ``generation`` and return the XDP action the BPF program would
    return. Missing entries, slots holding another frame's entry, stale
    entries from another policy generation, and action codes other than
    ``XDP_PASS``/``XDP_DROP`` fail closed to ``XDP_DROP`` with the log flag
    and without the mark flag. ``mark`` never upgrades a drop: a drop entry
    carrying the mark flag applies ``XDP_DROP`` and counts the ignored flag.
    """

    def __init__(self, verdict_map: XdpVerdictMap) -> None:
        self.verdict_map = verdict_map
        self.applied = 0
        self.passed = 0
        self.dropped = 0
        self.verdict_drops = 0
        self.fail_closed_drops = 0
        self.missing_verdicts = 0
        self.stale_verdicts = 0
        self.mismatched_verdicts = 0
        self.invalid_actions = 0
        self.logged = 0
        self.marked = 0
        self.mark_ignored = 0

    def _fail_closed(self, frame_index: int, reason: str) -> XdpActionResult:
        result = XdpActionResult(
            index=frame_index,
            action=XdpAction.DROP,
            flags=VERDICT_FLAG_LOG,
            reason=reason,
        )
        self.fail_closed_drops += 1
        self.dropped += 1
        self.logged += 1
        return result

    def apply(self, frame_index: int, generation: int) -> XdpActionResult:
        """Apply the verdict map entry for one frame to get its XDP action."""
        _check_nonnegative("frame index", frame_index)
        _check_nonnegative("generation", generation)
        self.applied += 1
        entry = self.verdict_map.get(frame_index)
        if entry is None:
            self.missing_verdicts += 1
            return self._fail_closed(frame_index, REASON_MISSING_VERDICT)
        if entry.frame != frame_index:
            self.mismatched_verdicts += 1
            return self._fail_closed(frame_index, REASON_MISMATCHED_VERDICT)
        if entry.generation != generation:
            self.stale_verdicts += 1
            return self._fail_closed(frame_index, REASON_STALE_VERDICT)
        if entry.action == int(XdpAction.PASS):
            result = XdpActionResult(
                index=frame_index,
                action=XdpAction.PASS,
                flags=entry.flags & VERDICT_FLAGS,
                reason=REASON_PASS,
            )
            self.passed += 1
            if result.log:
                self.logged += 1
            if result.mark:
                self.marked += 1
            return result
        if entry.action == int(XdpAction.DROP):
            if entry.flags & VERDICT_FLAG_MARK:
                self.mark_ignored += 1
            result = XdpActionResult(
                index=frame_index,
                action=XdpAction.DROP,
                flags=entry.flags & VERDICT_FLAG_LOG,
                reason=REASON_DROP,
            )
            self.verdict_drops += 1
            self.dropped += 1
            if result.log:
                self.logged += 1
            return result
        self.invalid_actions += 1
        return self._fail_closed(frame_index, REASON_INVALID_ACTION)

    def apply_batch(
        self, frame_indexes: Sequence[int], generation: int
    ) -> list[XdpActionResult]:
        """Apply the verdict map for every frame index in order."""
        return [self.apply(index, generation) for index in frame_indexes]

    def metrics(self) -> dict[str, int]:
        return {
            "xdp_action_applied": self.applied,
            "xdp_action_passed": self.passed,
            "xdp_action_dropped": self.dropped,
            "xdp_action_verdict_drops": self.verdict_drops,
            "xdp_action_fail_closed_drops": self.fail_closed_drops,
            "xdp_action_missing_verdicts": self.missing_verdicts,
            "xdp_action_stale_verdicts": self.stale_verdicts,
            "xdp_action_mismatched_verdicts": self.mismatched_verdicts,
            "xdp_action_invalid_actions": self.invalid_actions,
            "xdp_action_logged": self.logged,
            "xdp_action_marked": self.marked,
            "xdp_action_mark_ignored": self.mark_ignored,
        }


_SHIM_STAT_ATTRS = (
    "applied",
    "passed",
    "dropped",
    "verdict_drops",
    "fail_closed_drops",
    "missing_verdicts",
    "stale_verdicts",
    "mismatched_verdicts",
    "invalid_actions",
    "logged",
    "marked",
    "mark_ignored",
)


class ShardedActionShim:
    """Kernel-side action shim applying ``XdpActionShim`` per RX queue.

    One ``XdpActionShim`` is kept per shard of a ``ShardedVerdictMap`` so
    each RX queue enforces only the verdicts published into its own shard.
    ``apply(queue, frame_index, generation)`` fails closed (``XDP_DROP`` with
    the log flag and never the mark flag) with reason ``missing-shard`` and
    counts ``missing_shards`` when ``queue`` is not a valid shard index;
    otherwise it delegates to that shard's ``XdpActionShim``.
    """

    def __init__(self, verdict_map: ShardedVerdictMap) -> None:
        self.verdict_map = verdict_map
        self.shims = [
            XdpActionShim(shard_map) for shard_map in verdict_map.maps
        ]
        self.missing_shards = 0

    def apply(
        self, queue: int, frame_index: int, generation: int
    ) -> XdpActionResult:
        """Apply the verdict map shard for RX queue ``queue`` to one frame."""
        _check_nonnegative("frame index", frame_index)
        _check_nonnegative("generation", generation)
        if not _shard_in_range(queue, self.verdict_map.shards):
            self.missing_shards += 1
            return XdpActionResult(
                index=frame_index,
                action=XdpAction.DROP,
                flags=VERDICT_FLAG_LOG,
                reason=REASON_MISSING_SHARD,
            )
        return self.shims[queue].apply(frame_index, generation)

    def apply_batch(
        self, queue: int, frame_indexes: Sequence[int], generation: int
    ) -> list[XdpActionResult]:
        """Apply ``queue``'s shard for every frame index in order."""
        return [
            self.apply(queue, index, generation) for index in frame_indexes
        ]

    def stats(self) -> dict[str, int]:
        """Aggregate per-shard shim counters plus ``missing_shards``."""
        stats = {
            attr: sum(getattr(shim, attr) for shim in self.shims)
            for attr in _SHIM_STAT_ATTRS
        }
        missing = self.missing_shards
        stats["applied"] += missing
        stats["dropped"] += missing
        stats["fail_closed_drops"] += missing
        stats["logged"] += missing
        stats["missing_shards"] = missing
        return stats

    def metrics(self) -> dict[str, int]:
        return {
            f"xdp_action_{key}": value
            for key, value in self.stats().items()
        }


def xdp_action_metrics(
    verdict_map: XdpVerdictMap,
    sink: VerdictMapSink,
    shim: XdpActionShim,
) -> dict[str, Any]:
    """Flatten the verdict map, sink, and shim counters for reports."""
    metrics: dict[str, Any] = {
        "xdp_action_map_slots": verdict_map.slots,
        "xdp_action_map_occupied": verdict_map.occupied,
        "xdp_action_map_published": verdict_map.published,
        "xdp_action_map_overwrites": verdict_map.overwrites,
        "xdp_action_invalid_decisions": sink.invalid_decisions,
    }
    metrics.update(shim.metrics())
    return metrics


class VerdictShimPath:
    """Per-decision verdict-map publish plus kernel-shim apply path.

    Pairs an ``XdpVerdictMap``, its ``VerdictMapSink`` publisher, and an
    ``XdpActionShim`` so a live pump can route each decision through the same
    kernel-shim boundary ``firebreak xdp-apply`` models: publish the decision
    as a verdict entry stamped with ``generation`` (or the per-decision
    ``generation`` override passed to ``apply``) and immediately apply that
    frame's entry through the shim. Because each decision is applied right
    after it is published, a later frame reusing an earlier frame's slot
    cannot clobber an unapplied verdict: the map still counts the overwrite,
    but no frame fails closed for it. ``verdict_map`` and ``shim`` may be
    passed separately (for example a shim over a different map) to model
    corrupt or mismatched kernel state.
    """

    def __init__(
        self,
        verdict_map: XdpVerdictMap | None = None,
        shim: XdpActionShim | None = None,
        *,
        slots: int | None = None,
        generation: int = 0,
    ) -> None:
        if verdict_map is not None and slots is not None:
            raise ValueError("pass either verdict_map or slots, not both")
        _check_nonnegative("generation", generation)
        if verdict_map is None:
            verdict_map = XdpVerdictMap(
                DEFAULT_MAP_SLOTS if slots is None else slots
            )
        if shim is None:
            shim = XdpActionShim(verdict_map)
        self.verdict_map = verdict_map
        self.shim = shim
        self.publisher = VerdictMapSink(verdict_map, generation)
        self.generation = generation

    def apply(
        self, decision: LiveDecision, generation: int | None = None
    ) -> XdpActionResult:
        """Publish ``decision`` and apply its entry through the shim.

        ``generation`` overrides the path's configured generation for
        this decision (for example the policy generation that produced
        it); when omitted the path's ``generation`` is used.
        """
        active = self.generation if generation is None else generation
        _check_nonnegative("generation", active)
        self.publisher.generation = active
        self.publisher.emit(decision)
        return self.shim.apply(decision.index, active)

    def stats(self) -> dict[str, int]:
        """Flatten the map, publisher, and shim counters (unprefixed)."""
        return {
            "map_slots": self.verdict_map.slots,
            "map_overwrites": self.verdict_map.overwrites,
            "published": self.verdict_map.published,
            "invalid_decisions": self.publisher.invalid_decisions,
            "fail_closed_drops": self.shim.fail_closed_drops,
            "missing_verdicts": self.shim.missing_verdicts,
            "stale_verdicts": self.shim.stale_verdicts,
            "mismatched_verdicts": self.shim.mismatched_verdicts,
            "invalid_actions": self.shim.invalid_actions,
        }


_VERDICT_SHIM_STAT_KEYS = (
    "map_slots",
    "map_overwrites",
    "published",
    "invalid_decisions",
    "fail_closed_drops",
    "missing_verdicts",
    "stale_verdicts",
    "mismatched_verdicts",
    "invalid_actions",
)


def verdict_shim_metrics(
    prefix: str, path: VerdictShimPath | None
) -> dict[str, int]:
    """Prefix a ``VerdictShimPath``'s counters, or zeros when disabled."""
    stats = (
        path.stats()
        if path is not None
        else {key: 0 for key in _VERDICT_SHIM_STAT_KEYS}
    )
    return {
        f"{prefix}_verdict_{key}": stats[key]
        for key in _VERDICT_SHIM_STAT_KEYS
    }


_SHARDED_VERDICT_STAT_KEYS = (
    "shards",
    "slots_per_shard",
    "map_slots",
    "published",
    "map_overwrites",
    "invalid_decisions",
    "fail_closed_drops",
    "missing_verdicts",
    "stale_verdicts",
    "mismatched_verdicts",
    "invalid_actions",
    "missing_shards",
)


def sharded_verdict_metrics(
    prefix: str,
    verdict_map: ShardedVerdictMap | None,
    shim: ShardedActionShim | None,
    *,
    invalid_decisions: int = 0,
) -> dict[str, int]:
    """Prefix sharded verdict-map and shim counters, or zeros when disabled."""
    if verdict_map is None or shim is None:
        return {
            f"{prefix}_verdict_{key}": 0
            for key in _SHARDED_VERDICT_STAT_KEYS
        }
    map_stats = verdict_map.stats()
    shim_stats = shim.stats()
    stats = {
        "shards": map_stats["shards"],
        "slots_per_shard": map_stats["slots_per_shard"],
        "map_slots": map_stats["map_slots"],
        "published": map_stats["published"],
        "map_overwrites": map_stats["overwrites"],
        "invalid_decisions": invalid_decisions,
        "fail_closed_drops": shim_stats["fail_closed_drops"],
        "missing_verdicts": shim_stats["missing_verdicts"],
        "stale_verdicts": shim_stats["stale_verdicts"],
        "mismatched_verdicts": shim_stats["mismatched_verdicts"],
        "invalid_actions": shim_stats["invalid_actions"],
        "missing_shards": shim_stats["missing_shards"],
    }
    return {
        f"{prefix}_verdict_{key}": stats[key]
        for key in _SHARDED_VERDICT_STAT_KEYS
    }


def _active_generation(path: LivePath) -> int:
    generation = path.metrics().get("policy_generation", 0)
    return generation if isinstance(generation, int) else 0


def run_xdp_actions(
    path: LivePath,
    frames: Sequence[RawFrame],
    *,
    batch_size: int = DEFAULT_BATCH_SIZE,
    verdict_map: XdpVerdictMap | None = None,
    sink: VerdictMapSink | None = None,
    shim: XdpActionShim | None = None,
    generation: int | None = None,
) -> list[XdpActionResult]:
    """Replay frames through ``LivePath``, the verdict map, and the shim.

    Frames are processed in contiguous batches of ``batch_size``. For each
    batch the live path produces fail-closed decisions, the sink publishes
    them into the verdict map stamped with the active policy generation, and
    the shim applies that batch before the next batch can overwrite map
    slots. ``generation`` overrides the active policy generation (for example
    to test stale-entry handling); by default the generation reported by
    ``path.metrics()`` is used.
    """
    if batch_size < 1:
        raise ValueError(f"batch_size must be at least 1, got {batch_size}")
    if generation is not None:
        _check_nonnegative("generation", generation)
    if verdict_map is None:
        verdict_map = XdpVerdictMap()
    if sink is None:
        sink = VerdictMapSink(verdict_map)
    if shim is None:
        shim = XdpActionShim(verdict_map)
    results: list[XdpActionResult] = []
    frame_list = list(frames)
    for start in range(0, len(frame_list), batch_size):
        batch = frame_list[start:start + batch_size]
        decisions = path.process_batch(batch)
        active_generation = (
            generation if generation is not None else _active_generation(path)
        )
        sink.generation = active_generation
        for decision in decisions:
            sink.emit(decision)
        results.extend(
            shim.apply_batch([frame.index for frame in batch], active_generation)
        )
    return results
