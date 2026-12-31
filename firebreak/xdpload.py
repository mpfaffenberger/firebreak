"""End-to-end loader for the eBPF XDP verdict program (Phase 4).

``firebreak.xdpprogram`` builds the verdict program but leaves its
``BPF_PSEUDO_MAP_FD`` map reference as a placeholder, and
``firebreak.bpfexec`` executes a ``BPF_MAP_CREATE`` -> ``BPF_PROG_LOAD`` ->
``BPF_LINK_CREATE`` plan. This module connects them: after ``BPF_MAP_CREATE``
returns the real map fd, the verdict program is re-emitted (and the live
instruction buffer rewritten) with that fd before ``BPF_PROG_LOAD``, so the
kernel verifier sees a program that references the verdict map it just
created.

- :func:`build_program_load` builds the verdict program and its matching
  :class:`~firebreak.bpfabi.BpfXdpLoadPlan`.
- :func:`program_with_map_fd` re-emits a verdict program with a real map fd.
- :func:`load_xdp_program` runs the load through the injectable ``bpf()``
  syscall boundary and returns an :class:`XdpProgramSession`.
- :class:`XdpProgramSession` owns the open fds and publishes/reads 16-byte
  verdict entries in the loaded map; :meth:`evaluate` runs the loaded
  instruction bytes through the in-process interpreter over that live map.
- :func:`describe_xdp_program_load` renders the load and map-fd patch step
  without issuing syscalls, which is the ``firebreak xdp-load --dry-run``
  path.

The syscall boundary is injectable, so the loader is tested against a
simulated kernel on any host, including the Windows RTX 3090 host, which has
no Linux ``bpf()``. See docs/xdp-load.md.
"""

from __future__ import annotations

import errno as errno_module
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from .bpfabi import (
    DEFAULT_XDP_MAP_SLOTS,
    BpfSyscallCall,
    BpfXdpLoadPlan,
)
from .bpfexec import (
    BpfExecError,
    BpfLoadSession,
    BpfSyscallError,
    CloseFn,
    SyscallFn,
    describe_bpf_load,
    execute_bpf_load,
)
from .livepath import DROP, PASS, LiveDecision
from .xdpprogram import (
    MASK32,
    VERDICT_VALUE_SIZE,
    BpfHelperError,
    BpfInterpreter,
    BpfInterpreterError,
    BpfProgramError,
    XdpMd,
    XdpVerdictProgram,
    build_verdict_program,
    pack_verdict_value,
    pack_xdp_md,
    unpack_verdict_value,
)
from .xdpaction import (
    REASON_DROP,
    REASON_INVALID_ACTION,
    REASON_MISMATCHED_VERDICT,
    REASON_PASS,
    REASON_STALE_VERDICT,
    VERDICT_FLAG_LOG,
    VERDICT_FLAG_MARK,
    VERDICT_FLAGS,
    XdpAction,
    XdpActionResult,
    XdpVerdictEntry,
    entry_from_decision,
)
from .xdpverify import verify_verdict_program


def _check_uint32(name: str, value: int) -> None:
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or value < 0
        or value > MASK32
    ):
        raise ValueError(
            f"{name} must be an unsigned 32-bit integer, got {value!r}"
        )


@dataclass(frozen=True)
class XdpProgramLoad:
    """The verdict program template and its matching ``bpf()`` load plan."""

    program: XdpVerdictProgram
    plan: BpfXdpLoadPlan

    def __post_init__(self) -> None:
        if not isinstance(self.program, XdpVerdictProgram):
            raise ValueError(
                "program must be XdpVerdictProgram, got "
                f"{type(self.program).__name__}"
            )
        if not isinstance(self.plan, BpfXdpLoadPlan):
            raise ValueError(
                "plan must be BpfXdpLoadPlan, got "
                f"{type(self.plan).__name__}"
            )
        if self.plan.program != self.program.program:
            raise ValueError(
                "plan instruction bytes do not match the verdict program"
            )
        if self.plan.map_slots != self.program.map_slots:
            raise ValueError(
                f"plan has {self.plan.map_slots} slots, program was built "
                f"for {self.program.map_slots}"
            )
        if self.plan.value_size != VERDICT_VALUE_SIZE:
            raise ValueError(
                f"plan value size is {self.plan.value_size}, the verdict "
                f"program expects {VERDICT_VALUE_SIZE}"
            )


def build_program_load(
    ifindex: int = 1,
    *,
    map_slots: int = DEFAULT_XDP_MAP_SLOTS,
    generation: int = 0,
    map_flags: int = 0,
    map_name: str = "firebreak_vmap",
    license: str = "GPL",
    prog_name: str = "firebreak_xdp",
    prog_flags: int = 0,
) -> XdpProgramLoad:
    """Build the verdict program template and its ``bpf()`` load plan.

    The template program carries map fd ``0`` as a placeholder; the load
    replaces it with the fd ``BPF_MAP_CREATE`` returns.
    """
    program = build_verdict_program(
        map_fd=0, map_slots=map_slots, generation=generation
    )
    plan = BpfXdpLoadPlan(
        map_slots=map_slots,
        value_size=VERDICT_VALUE_SIZE,
        map_flags=map_flags,
        map_name=map_name,
        program=program.program,
        license=license,
        prog_name=prog_name,
        prog_flags=prog_flags,
        ifindex=ifindex,
    )
    return XdpProgramLoad(program=program, plan=plan)


def program_with_map_fd(
    program: XdpVerdictProgram, map_fd: int
) -> XdpVerdictProgram:
    """Re-emit ``program`` with its ``ld_map`` reference set to ``map_fd``."""
    if not isinstance(program, XdpVerdictProgram):
        raise ValueError(
            f"expected XdpVerdictProgram, got {type(program).__name__}"
        )
    if (
        isinstance(map_fd, bool)
        or not isinstance(map_fd, int)
        or map_fd < 0
    ):
        raise ValueError(
            f"map_fd must be a non-negative integer, got {map_fd!r}"
        )
    return build_verdict_program(
        map_fd=map_fd,
        map_slots=program.map_slots,
        generation=program.generation,
    )


class XdpProgramSession:
    """An open XDP verdict program load and its verdict map.

    ``program`` is the loaded verdict program with the real map fd patched
    into its ``ld_map`` instruction; ``load`` is the underlying
    :class:`~firebreak.bpfexec.BpfLoadSession`. The session publishes
    16-byte :class:`~firebreak.xdpaction.XdpVerdictEntry` values into the
    frame's masked slot, so a published entry only ever applies to the frame
    and policy generation it was made for. Every slot starts zero-filled,
    which the program treats as fail-closed ``XDP_DROP``.
    """

    def __init__(
        self, program: XdpVerdictProgram, load: BpfLoadSession
    ) -> None:
        if not isinstance(program, XdpVerdictProgram):
            raise ValueError(
                f"expected XdpVerdictProgram, got {type(program).__name__}"
            )
        if not isinstance(load, BpfLoadSession):
            raise ValueError(
                f"expected BpfLoadSession, got {type(load).__name__}"
            )
        if program.map_fd != load.map_fd:
            raise ValueError(
                f"program references map fd {program.map_fd}, loaded map is "
                f"fd {load.map_fd}"
            )
        if program.map_slots != load.plan.map_slots:
            raise ValueError(
                f"program has {program.map_slots} slots, loaded map has "
                f"{load.plan.map_slots}"
            )
        self.program = program
        self.load = load

    def __enter__(self) -> "XdpProgramSession":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> bool:
        self.close()
        return False

    @property
    def ifindex(self) -> int:
        return self.load.plan.ifindex

    @property
    def map_fd(self) -> int:
        return self.load.map_fd

    @property
    def prog_fd(self) -> int:
        return self.load.prog_fd

    @property
    def link_fd(self) -> int:
        return self.load.link_fd

    @property
    def fds(self) -> dict[str, int]:
        return self.load.fds

    @property
    def closed(self) -> bool:
        return self.load.closed

    @property
    def map_slots(self) -> int:
        return self.load.plan.map_slots

    @property
    def slot_mask(self) -> int:
        return self.load.plan.slot_mask

    @property
    def generation(self) -> int:
        return self.program.generation

    @property
    def calls(self) -> list[BpfSyscallCall]:
        return self.load.calls

    def close(self) -> list[int]:
        """Close the link, program, and map fds in reverse order."""
        return self.load.close()

    def slot_for(self, frame: int) -> int:
        """Return the verdict-map slot for ``frame`` (``frame & slot_mask``)."""
        _check_uint32("frame", frame)
        return frame & self.slot_mask

    def publish(
        self,
        frame: int,
        action: int | XdpAction,
        *,
        generation: int | None = None,
        flags: int = 0,
    ) -> BpfSyscallCall:
        """Write ``frame``'s verdict entry into its masked map slot.

        ``action`` is an XDP action code (or :class:`XdpAction`); anything
        other than ``XDP_PASS`` drops in the program. ``generation``
        defaults to the program's compiled policy generation, and ``flags``
        carries log/mark bits for consumers that inspect the map.
        """
        _check_uint32("frame", frame)
        if isinstance(action, XdpAction):
            action_code = int(action)
        else:
            action_code = action
            if (
                isinstance(action_code, bool)
                or not isinstance(action_code, int)
                or action_code < 0
                or action_code > MASK32
            ):
                raise ValueError(
                    "action must be an XDP action code, "
                    f"got {action!r}"
                )
        entry_generation = self.generation if generation is None else generation
        _check_uint32("generation", entry_generation)
        _check_uint32("flags", flags)
        entry = XdpVerdictEntry(
            action=action_code,
            frame=frame,
            generation=entry_generation,
            flags=flags,
        )
        slot = self.slot_for(frame)
        return self.load.update_slot(slot, pack_verdict_value(entry))

    def lookup(self, frame: int) -> XdpVerdictEntry | None:
        """Read ``frame``'s verdict entry, or ``None`` if absent.

        A zero-filled slot (never published, or :meth:`clear`ed) and a slot
        currently holding a different frame's entry both read as ``None``.
        """
        slot = self.slot_for(frame)
        try:
            raw = self.load.lookup_slot(slot)
        except BpfSyscallError as exc:
            if exc.errno == errno_module.ENOENT:
                return None
            raise
        if len(raw) != VERDICT_VALUE_SIZE:
            raise BpfProgramError(
                f"verdict map value is {len(raw)} bytes, expected "
                f"{VERDICT_VALUE_SIZE}"
            )
        if raw == b"\x00" * VERDICT_VALUE_SIZE:
            return None
        entry = unpack_verdict_value(raw)
        if entry.frame != frame:
            return None
        return entry

    def clear(self, frame: int) -> BpfSyscallCall:
        """Overwrite ``frame``'s slot with a zeroed fail-closed value.

        Array maps cannot delete entries, so clearing writes sixteen zero
        bytes; the program then drops the frame (action 0 is not
        ``XDP_PASS``).
        """
        slot = self.slot_for(frame)
        return self.load.update_slot(
            slot, b"\x00" * VERDICT_VALUE_SIZE
        )

    def _map_lookup(self, map_fd: int, key: int) -> bytes | None:
        if map_fd != self.program.map_fd:
            raise BpfHelperError(
                f"program referenced map fd {map_fd}, loaded map is"
                f" fd {self.program.map_fd}"
            )
        if (
            isinstance(key, bool)
            or not isinstance(key, int)
            or key < 0
            or key >= self.map_slots
        ):
            return None
        try:
            return self.load.lookup_slot(key)
        except BpfSyscallError as exc:
            if exc.errno == errno_module.ENOENT:
                return None
            raise

    def evaluate(self, frame_index: int) -> XdpAction:
        """Run the loaded instruction bytes over the live map for a frame.

        This is the in-process interpreter reading the same map entries
        published through :meth:`publish`; it returns the action the loaded
        program's bytecode produces (``XDP_PASS`` only for a matching pass
        entry, otherwise ``XDP_DROP``).
        """
        _check_uint32("frame_index", frame_index)
        ctx = pack_xdp_md(XdpMd(data_meta=frame_index))
        code = BpfInterpreter(
            self.program.instructions, map_lookup=self._map_lookup
        ).run(ctx)
        if code == int(XdpAction.PASS):
            return XdpAction.PASS
        if code == int(XdpAction.DROP):
            return XdpAction.DROP
        raise BpfProgramError(
            f"verdict program returned unexpected XDP action {code}"
        )

    def to_dict(self) -> dict[str, Any]:
        """Render the verdict program and its executed load as one document."""
        return {
            "ifindex": self.ifindex,
            "generation": self.generation,
            "map_fd": self.map_fd,
            "prog_fd": self.prog_fd,
            "link_fd": self.link_fd,
            "closed": self.closed,
            "program": self.program.to_dict(),
            "load": self.load.to_dict(),
        }


REASON_PROGRAM_ERROR = "program-error"


class ProgramVerdictPath:
    """Per-decision verdict-mapped publish plus loaded-program apply path.

    The counterpart of :class:`firebreak.xdpaction.VerdictShimPath` for the
    real emitted eBPF verdict program: each live decision is published into
    the loaded program session's verdict map stamped with the decision's
    policy generation and log/mark flags, then the loaded instruction bytes
    are evaluated over that live map with
    :meth:`XdpProgramSession.evaluate`. Enforcement follows the program's
    ``XDP_PASS``/``XDP_DROP`` result instead of the raw decision.

    Fail-closed behavior mirrors ``XdpActionShim``: decisions from another
    policy generation (``stale_verdicts``), invalid decisions
    (``invalid_decisions``, published fail-closed as drop+log), and a
    closed/failed map or program (``fail_closed_drops``, reason
    ``program-error``) drop the frame with the log flag and never the mark
    flag. ``stats()`` exposes the same keys as ``VerdictShimPath.stats()`` so
    ``verdict_shim_metrics`` and the adapter's existing ``adapter_verdict_*``
    telemetry keep working unchanged.
    """

    def __init__(
        self, session: XdpProgramSession, *, generation: int | None = None
    ) -> None:
        if not isinstance(session, XdpProgramSession):
            raise ValueError(
                "expected XdpProgramSession, got "
                f"{type(session).__name__}"
            )
        active = session.generation if generation is None else generation
        _check_uint32("generation", active)
        self.session = session
        self.generation = active
        self.applied = 0
        self.passed = 0
        self.dropped = 0
        self.verdict_drops = 0
        self.fail_closed_drops = 0
        self.missing_verdicts = 0
        self.stale_verdicts = 0
        self.mismatched_verdicts = 0
        self.invalid_actions = 0
        self.invalid_decisions = 0
        self.logged = 0
        self.marked = 0
        self.mark_ignored = 0
        self.published = 0
        self.map_overwrites = 0
        self._slot_occupied = [False] * session.map_slots

    @property
    def closed(self) -> bool:
        return self.session.closed

    def _fail_closed(
        self,
        frame_index: int,
        reason: str,
        *,
        count_reason: str | None = None,
    ) -> XdpActionResult:
        if count_reason == "stale":
            self.stale_verdicts += 1
        elif count_reason == "mismatched":
            self.mismatched_verdicts += 1
        elif count_reason == "invalid":
            self.invalid_actions += 1
        self.fail_closed_drops += 1
        self.dropped += 1
        self.logged += 1
        return XdpActionResult(
            index=frame_index,
            action=XdpAction.DROP,
            flags=VERDICT_FLAG_LOG,
            reason=reason,
        )

    def apply(
        self, decision: LiveDecision, generation: int | None = None
    ) -> XdpActionResult:
        """Publish ``decision`` and evaluate the loaded program's verdict."""
        if not isinstance(decision, LiveDecision):
            raise ValueError(
                f"expected LiveDecision, got {type(decision).__name__}"
            )
        active = self.generation if generation is None else generation
        _check_uint32("generation", active)
        entry = entry_from_decision(decision, active)
        slot = self.session.slot_for(entry.frame)
        self.applied += 1
        if decision.action not in (PASS, DROP):
            self.invalid_decisions += 1
        try:
            self.session.publish(
                entry.frame,
                entry.action,
                generation=entry.generation,
                flags=entry.flags,
            )
        except (BpfExecError, BpfInterpreterError):
            return self._fail_closed(decision.index, REASON_PROGRAM_ERROR)
        self.published += 1
        if self._slot_occupied[slot]:
            self.map_overwrites += 1
        self._slot_occupied[slot] = True
        try:
            action = self.session.evaluate(entry.frame)
        except (BpfExecError, BpfInterpreterError):
            return self._fail_closed(decision.index, REASON_PROGRAM_ERROR)
        if action is XdpAction.PASS:
            self.passed += 1
            result = XdpActionResult(
                index=decision.index,
                action=XdpAction.PASS,
                flags=entry.flags & VERDICT_FLAGS,
                reason=REASON_PASS,
            )
            if result.log:
                self.logged += 1
            if result.mark:
                self.marked += 1
            return result
        if active != self.session.generation:
            return self._fail_closed(
                decision.index, REASON_STALE_VERDICT, count_reason="stale"
            )
        if entry.action not in (
            int(XdpAction.PASS),
            int(XdpAction.DROP),
        ):
            return self._fail_closed(
                decision.index, REASON_INVALID_ACTION, count_reason="invalid"
            )
        if entry.action == int(XdpAction.DROP):
            if entry.flags & VERDICT_FLAG_MARK:
                self.mark_ignored += 1
            result = XdpActionResult(
                index=decision.index,
                action=XdpAction.DROP,
                flags=entry.flags & VERDICT_FLAG_LOG,
                reason=REASON_DROP,
            )
            self.verdict_drops += 1
            self.dropped += 1
            if result.log:
                self.logged += 1
            return result
        return self._fail_closed(
            decision.index,
            REASON_MISMATCHED_VERDICT,
            count_reason="mismatched",
        )

    def stats(self) -> dict[str, int]:
        """Flatten the program path counters (VerdictShimPath keys)."""
        return {
            "map_slots": self.session.map_slots,
            "map_overwrites": self.map_overwrites,
            "published": self.published,
            "invalid_decisions": self.invalid_decisions,
            "fail_closed_drops": self.fail_closed_drops,
            "missing_verdicts": self.missing_verdicts,
            "stale_verdicts": self.stale_verdicts,
            "mismatched_verdicts": self.mismatched_verdicts,
            "invalid_actions": self.invalid_actions,
        }


class ReloadableProgramVerdictPath:
    """Program-backed verdict path that reloads the verdict program per generation.

    ``loader(generation)`` must return a freshly loaded
    :class:`XdpProgramSession` for that policy generation (for example the
    callable returned by :func:`program_session_loader`). The initial session
    is loaded in the constructor. When :meth:`apply` receives a decision from
    a different generation, a new program and verdict map are loaded for that
    generation, the previous session is closed, and later decisions use the
    new :class:`ProgramVerdictPath`. A failed load fails closed (``XDP_DROP``
    with the log flag, reason ``program-error``) and is retried only when the
    generation changes again. ``stats()`` keeps the same keys as
    :class:`~firebreak.xdpaction.VerdictShimPath` by summing counters across
    all loaded generations, so ``verdict_shim_metrics`` and the adapter's
    ``adapter_verdict_*`` telemetry work unchanged.
    """

    def __init__(
        self,
        loader: Callable[[int], XdpProgramSession],
        *,
        generation: int,
    ) -> None:
        if not callable(loader):
            raise ValueError(
                f"loader must be callable, got {type(loader).__name__}"
            )
        _check_uint32("generation", generation)
        self.loader = loader
        self._paths: list[ProgramVerdictPath] = []
        self._sessions: list[XdpProgramSession] = []
        self.reloads = 0
        self.load_failures = 0
        self.close_failures = 0
        self.last_load_error: str | None = None
        self._failed_generation: int | None = None
        self._own_applied = 0
        self._extra_fail_closed = 0
        self._closed = False
        self._active = self._load(generation)

    def _load(self, generation: int) -> ProgramVerdictPath:
        session = self.loader(generation)
        if not isinstance(session, XdpProgramSession):
            raise ValueError(
                "loader must return XdpProgramSession, got "
                f"{type(session).__name__}"
            )
        try:
            if session.generation != generation:
                raise ValueError(
                    f"loader returned program generation "
                    f"{session.generation}, expected {generation}"
                )
            if self._sessions:
                first = self._sessions[0]
                if session.map_slots != first.map_slots:
                    raise ValueError(
                        f"loader returned {session.map_slots} map slots, "
                        f"expected {first.map_slots}"
                    )
                if session.ifindex != first.ifindex:
                    raise ValueError(
                        f"loader returned ifindex {session.ifindex}, "
                        f"expected {first.ifindex}"
                    )
        except BaseException:
            try:
                session.close()
            except BpfExecError:
                pass
            raise
        path = ProgramVerdictPath(session)
        self._sessions.append(session)
        self._paths.append(path)
        return path

    @property
    def session(self) -> XdpProgramSession:
        return self._active.session

    @property
    def generation(self) -> int:
        return self._active.generation

    @property
    def closed(self) -> bool:
        return self._closed or self._active.closed

    @property
    def sessions(self) -> tuple[XdpProgramSession, ...]:
        return tuple(self._sessions)

    @property
    def applied(self) -> int:
        return sum(path.applied for path in self._paths) + self._own_applied

    @property
    def passed(self) -> int:
        return sum(path.passed for path in self._paths)

    @property
    def verdict_drops(self) -> int:
        return sum(path.verdict_drops for path in self._paths)

    @property
    def dropped(self) -> int:
        return (
            sum(path.dropped for path in self._paths)
            + self._extra_fail_closed
        )

    @property
    def logged(self) -> int:
        return (
            sum(path.logged for path in self._paths)
            + self._extra_fail_closed
        )

    @property
    def marked(self) -> int:
        return sum(path.marked for path in self._paths)

    @property
    def mark_ignored(self) -> int:
        return sum(path.mark_ignored for path in self._paths)

    @property
    def published(self) -> int:
        return sum(path.published for path in self._paths)

    @property
    def map_overwrites(self) -> int:
        return sum(path.map_overwrites for path in self._paths)

    @property
    def fail_closed_drops(self) -> int:
        return (
            sum(path.fail_closed_drops for path in self._paths)
            + self._extra_fail_closed
        )

    def _switch(self, generation: int) -> bool:
        if self._failed_generation == generation:
            return False
        old = self._active
        try:
            new_path = self._load(generation)
        except (BpfExecError, ValueError, OSError) as exc:
            self.load_failures += 1
            self.last_load_error = str(exc)
            self._failed_generation = generation
            return False
        try:
            old.session.close()
        except BpfExecError as exc:
            self.close_failures += 1
            self.last_load_error = str(exc)
        self._active = new_path
        self.reloads += 1
        self._failed_generation = None
        return True

    def _fail_closed(self, index: int) -> XdpActionResult:
        self._own_applied += 1
        self._extra_fail_closed += 1
        return XdpActionResult(
            index=index,
            action=XdpAction.DROP,
            flags=VERDICT_FLAG_LOG,
            reason=REASON_PROGRAM_ERROR,
        )

    def apply(
        self, decision: LiveDecision, generation: int | None = None
    ) -> XdpActionResult:
        """Apply ``decision`` through the program for its policy generation."""
        if not isinstance(decision, LiveDecision):
            raise ValueError(
                f"expected LiveDecision, got {type(decision).__name__}"
            )
        active_generation = self.generation if generation is None else generation
        _check_uint32("generation", active_generation)
        if self._closed or self._active.closed:
            return self._fail_closed(decision.index)
        if active_generation != self._active.generation:
            if not self._switch(active_generation):
                return self._fail_closed(decision.index)
        return self._active.apply(decision, generation=active_generation)

    def stats(self) -> dict[str, int]:
        """Flatten the program path counters across all loaded generations."""
        return {
            "map_slots": self._active.session.map_slots,
            "map_overwrites": self.map_overwrites,
            "published": self.published,
            "invalid_decisions": sum(
                path.invalid_decisions for path in self._paths
            ),
            "fail_closed_drops": self.fail_closed_drops,
            "missing_verdicts": sum(
                path.missing_verdicts for path in self._paths
            ),
            "stale_verdicts": sum(
                path.stale_verdicts for path in self._paths
            ),
            "mismatched_verdicts": sum(
                path.mismatched_verdicts for path in self._paths
            ),
            "invalid_actions": sum(
                path.invalid_actions for path in self._paths
            ),
        }

    def close(self) -> list[int]:
        """Close every loaded session; idempotent and attempts all closes."""
        self._closed = True
        closed: list[int] = []
        errors: list[str] = []
        for session in self._sessions:
            if session.closed:
                continue
            try:
                closed.extend(session.close())
            except BpfExecError as exc:
                self.close_failures += 1
                errors.append(str(exc))
        if errors:
            raise BpfExecError(
                "failed to close loaded XDP program sessions: "
                + "; ".join(errors)
            )
        return closed

    def to_dict(self) -> dict[str, Any]:
        """Render the active program session plus per-generation history."""
        active = self._active.session
        document = active.to_dict()
        document.update(
            {
                "reloads": self.reloads,
                "load_failures": self.load_failures,
                "closed_sessions": sum(
                    1 for session in self._sessions if session.closed
                ),
                "last_load_error": self.last_load_error,
                "generations": [
                    {
                        "generation": session.generation,
                        "map_fd": session.map_fd,
                        "prog_fd": session.prog_fd,
                        "link_fd": session.link_fd,
                        "closed": session.closed,
                        "active": session is active,
                    }
                    for session in self._sessions
                ],
            }
        )
        return document


def load_xdp_program(
    ifindex: int = 1,
    *,
    map_slots: int = DEFAULT_XDP_MAP_SLOTS,
    generation: int = 0,
    map_flags: int = 0,
    map_name: str = "firebreak_vmap",
    license: str = "GPL",
    prog_name: str = "firebreak_xdp",
    prog_flags: int = 0,
    verify: bool = False,
    syscall: SyscallFn | None = None,
    close_fd: CloseFn | None = None,
) -> XdpProgramSession:
    """Load the XDP verdict program with the real verdict-map fd patched in.

    Runs ``BPF_MAP_CREATE`` -> patched ``BPF_PROG_LOAD`` ->
    ``BPF_LINK_CREATE`` through ``syscall`` (defaulting to the Linux
    ``bpf()`` syscall), and returns an :class:`XdpProgramSession` over the
    open fds. A patch or syscall failure rolls back every fd already opened.

    With ``verify=True`` the template program and the map-fd-patched program
    are checked with :func:`firebreak.xdpverify.verify_verdict_program`
    before each ``bpf()`` step; the patched bytes must reference the fd
    ``BPF_MAP_CREATE`` returned, so a bad patch fails before
    ``BPF_PROG_LOAD``.
    """
    load = build_program_load(
        ifindex,
        map_slots=map_slots,
        generation=generation,
        map_flags=map_flags,
        map_name=map_name,
        license=license,
        prog_name=prog_name,
        prog_flags=prog_flags,
    )

    if verify:
        verify_verdict_program(load.program, expect_map_fd=load.program.map_fd)

    def patch(map_fd: int) -> bytes:
        patched = program_with_map_fd(load.program, map_fd)
        if verify:
            verify_verdict_program(patched, expect_map_fd=map_fd)
        return patched.program

    session = execute_bpf_load(
        load.plan,
        program=load.program.program,
        program_for_map_fd=patch,
        syscall=syscall,
        close_fd=close_fd,
    )
    loaded_program = program_with_map_fd(load.program, session.map_fd)
    try:
        return XdpProgramSession(loaded_program, session)
    except BaseException:
        session.close()
        raise


def program_session_loader(
    ifindex: int = 1,
    *,
    map_slots: int = DEFAULT_XDP_MAP_SLOTS,
    map_flags: int = 0,
    map_name: str = "firebreak_vmap",
    license: str = "GPL",
    prog_name: str = "firebreak_xdp",
    prog_flags: int = 0,
    verify: bool = False,
    syscall: SyscallFn | None = None,
    close_fd: CloseFn | None = None,
) -> Callable[[int], XdpProgramSession]:
    """Return a ``loader(generation) -> XdpProgramSession`` for reloads.

    Every call runs :func:`load_xdp_program` with the same load parameters
    (and the same injected ``syscall``/``close_fd`` boundary, so simulated
    kernels share one fd table across generations).
    """

    def load(generation: int) -> XdpProgramSession:
        return load_xdp_program(
            ifindex,
            map_slots=map_slots,
            generation=generation,
            map_flags=map_flags,
            map_name=map_name,
            license=license,
            prog_name=prog_name,
            prog_flags=prog_flags,
            verify=verify,
            syscall=syscall,
            close_fd=close_fd,
        )

    return load


def describe_xdp_program_load(
    ifindex: int = 1,
    *,
    map_slots: int = DEFAULT_XDP_MAP_SLOTS,
    generation: int = 0,
    map_flags: int = 0,
    map_name: str = "firebreak_vmap",
    license: str = "GPL",
    prog_name: str = "firebreak_xdp",
    prog_flags: int = 0,
    verify: bool = False,
) -> dict[str, Any]:
    """Describe the verdict program load without issuing ``bpf()`` syscalls.

    With ``verify=True`` the document also carries a ``verification`` key:
    the :func:`firebreak.xdpverify.verify_verdict_program` result for the
    template program.
    """
    load = build_program_load(
        ifindex,
        map_slots=map_slots,
        generation=generation,
        map_flags=map_flags,
        map_name=map_name,
        license=license,
        prog_name=prog_name,
        prog_flags=prog_flags,
    )
    document = describe_bpf_load(load.plan, program=load.program.program)
    flow = list(document["fd_flow"])
    document["fd_flow"] = [
        flow[0],
        "patch map_fd into BPF_PSEUDO_MAP_FD instruction(s)",
        *flow[1:],
    ]
    document["generation"] = load.program.generation
    document["program"]["map_fd_placeholder"] = load.program.map_fd
    document["program"]["disassembly"] = load.program.disassembly
    document["map_fd_patch"] = {
        "mnemonic": "ld_map",
        "encoding": "BPF_PSEUDO_MAP_FD ldimm64",
        "placeholder": load.program.map_fd,
        "source": "BPF_MAP_CREATE -> map_fd",
    }
    if verify:
        document["verification"] = verify_verdict_program(
            load.program, expect_map_fd=load.program.map_fd
        ).to_dict()
    return document
