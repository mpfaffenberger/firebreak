"""AF_XDP pump adapter: ``XdpRingPump`` as ``FrameSource``/``VerdictSink`` (Phase 4).

``firebreak.xdppump`` drives the kernel-mapped FILL/RX/TX/COMPLETION rings of
an open AF_XDP socket, and ``firebreak.ingest`` defines the
``FrameSource`` -> ``IngestRing`` -> ``LivePath`` -> ``VerdictSink`` contract a
live adapter plugs into. This module is the glue between the two:

- :class:`XdpPumpSource` implements ``FrameSource`` over an
  :class:`~firebreak.xdppump.XdpRingPump`. Each ``receive`` recycles TX
  completions, tops up the FILL ring, polls the socket for readiness
  (raising :class:`XdpAdapterError` on ``POLLERR``/``POLLHUP``/``POLLNVAL``),
  consumes up to ``max_frames`` RX frames (single- or multi-buffer), and
  returns ``RawFrame``s with sequential indexes while tracking each frame's
  UMEM chunk segment list ``((addr, length), ...)`` in flight.
  ``idle_polls=N`` marks the source exhausted
  after ``N`` consecutive empty receives (offline/trace drain); ``None``
  keeps the live-socket semantics and leaves the bound to the loop.
- :class:`XdpPumpSink` implements ``VerdictSink``: a ``pass`` decision
  transmits the received frame's chunk(s) as one TX chain (multi-buffer
  chains carry ``XDP_PKT_CONTD``; recycling completions and retrying once
  when the TX ring is full, then failing closed by releasing every chunk), a
  ``drop`` releases every chunk, and unmatched decision indexes are counted and left
  in flight rather than guessed at. With an optional ``verdict_path``
  (``xdpaction.VerdictShimPath`` or ``xdpload.ProgramVerdictPath``) each
  matched decision is first published into the XDP verdict map stamped
  with its policy generation and applied either through the kernel-side
  action shim or through the loaded eBPF verdict program's instructions,
  and enforcement follows the resulting ``XDP_PASS``/``XDP_DROP`` result.
- :func:`run_xdp_adapter` drives a :class:`~firebreak.livepath.LivePath`
  over the adapter: pull a batch, honor ``LivePath.submit`` backpressure by
  draining and retrying, drain after each batch so decisions reach the sink
  and in-flight chunks stay bounded, apply optional staged rule reloads at
  adapter batch boundaries, then drain once more and return every decision
  in order.

The syscall boundary stays injectable, so the whole adapter runs offline on
any host (including the Windows RTX 3090 host) against a simulated kernel
with real ring and UMEM memory. See docs/xdp-adapter.md.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from .livepath import LiveDecision, LivePath
from .pcap import RawFrame
from .rules import RuleSet
from .xdpaction import VerdictShimPath, verdict_shim_metrics
from .xdpexec import XdpExecError
from .xdpload import ProgramVerdictPath, ReloadableProgramVerdictPath
from .xdpio import POLLIN, POLLOUT
from .xdppump import XdpRingPump

_POLL_EVENT_MASK = POLLIN | POLLOUT
_MAX_TIMEOUT_MS = 0x7FFFFFFF


class XdpAdapterError(XdpExecError):
    """The AF_XDP adapter or its socket cannot safely continue."""


def _positive_int(name: str, value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an integer, got {value!r}")
    if value < 1:
        raise ValueError(f"{name} must be at least 1, got {value}")
    return value


class XdpPumpSource:
    """``FrameSource`` that receives frames from a running ring pump.

    ``receive(max_frames)`` recycles completed TX chunks, posts free chunks on
    the FILL ring, polls the socket for ``poll_timeout_ms``, consumes up to
    ``max_frames`` RX frames, and returns them as :class:`RawFrame`s numbered
    sequentially from zero. Chunk ownership is recorded per frame index as a
    tuple of ``(addr, length)`` segments (one entry for single-buffer frames,
    several for ``XDP_USE_SG`` multi-buffer chains) so :class:`XdpPumpSink`
    can transmit or release every chunk after classification;
    ``take_in_flight(index)`` removes one entry.

    A closed session reads as exhausted. With ``idle_polls=N`` the source also
    turns ``exhausted`` after ``N`` consecutive receives that returned no
    frames, which gives a simulated kernel (a finite trace) an end-of-stream
    condition. ``idle_polls=None`` is the live-socket behavior: the source
    only stops when the session is closed, so the loop's ``max_polls`` bound
    (or the caller) decides when to stop. Frame timestamps are the fixed
    ``ts_sec``/``ts_resolution`` pair since AF_XDP descriptors carry no pcap
    timestamp.
    """

    def __init__(
        self,
        pump: XdpRingPump,
        *,
        poll_timeout_ms: int = 0,
        poll_events: int = POLLIN,
        idle_polls: int | None = None,
        ts_sec: int = 0,
        ts_resolution: int = 1_000_000,
    ) -> None:
        if not isinstance(pump, XdpRingPump):
            raise ValueError(
                f"expected XdpRingPump, got {type(pump).__name__}"
            )
        if (
            isinstance(poll_timeout_ms, bool)
            or not isinstance(poll_timeout_ms, int)
            or poll_timeout_ms < -1
            or poll_timeout_ms > _MAX_TIMEOUT_MS
        ):
            raise ValueError(
                "poll_timeout_ms must be -1 (block) or 0..2147483647, "
                f"got {poll_timeout_ms!r}"
            )
        if (
            isinstance(poll_events, bool)
            or not isinstance(poll_events, int)
            or poll_events < 0
            or poll_events & ~_POLL_EVENT_MASK
        ):
            raise ValueError(
                "poll_events may only request POLLIN and POLLOUT, "
                f"got {poll_events!r}"
            )
        if idle_polls is not None:
            _positive_int("idle_polls", idle_polls)
        if isinstance(ts_sec, bool) or not isinstance(ts_sec, int) or ts_sec < 0:
            raise ValueError(
                f"ts_sec must be a non-negative integer, got {ts_sec!r}"
            )
        if (
            isinstance(ts_resolution, bool)
            or not isinstance(ts_resolution, int)
            or ts_resolution < 1
        ):
            raise ValueError(
                "ts_resolution must be a positive integer, got "
                f"{ts_resolution!r}"
            )
        self.pump = pump
        self.poll_timeout_ms = poll_timeout_ms
        self.poll_events = poll_events
        self.idle_polls = idle_polls
        self.ts_sec = ts_sec
        self.ts_resolution = ts_resolution
        self._in_flight: dict[int, tuple[tuple[int, int], ...]] = {}
        self._next_index = 0
        self._exhausted = False
        self.receives = 0
        self.frames_received = 0
        self.segments_received = 0
        self.segmented_frames = 0
        self.empty_receives = 0
        self.idle_streak = 0
        self.poll_ready = 0
        self.fill_posted = 0
        self.completions_recycled = 0

    @property
    def exhausted(self) -> bool:
        return self._exhausted or self.pump.session.closed

    @property
    def in_flight(self) -> int:
        return len(self._in_flight)

    def take_in_flight(
        self, index: int
    ) -> tuple[tuple[int, int], ...] | None:
        """Remove and return the ``(addr, length)`` segments of a frame."""
        return self._in_flight.pop(index, None)

    def _poll_error(self, result: Any) -> XdpAdapterError | None:
        flags = [
            name
            for name, set_flag in (
                ("POLLERR", result.error),
                ("POLLHUP", result.hangup),
                ("POLLNVAL", result.invalid),
            )
            if set_flag
        ]
        if not flags:
            return None
        return XdpAdapterError(
            f"AF_XDP poll reported {', '.join(flags)} on fd {result.fd}"
        )

    def receive(self, max_frames: int) -> list[RawFrame]:
        _positive_int("max_frames", max_frames)
        if self.exhausted:
            self._exhausted = self._exhausted or self.pump.session.closed
            return []
        pump = self.pump
        self.receives += 1
        self.completions_recycled += pump.recycle_completions()
        self.fill_posted += pump.provide_fill(pump.fill.entries)
        result = pump.poll(
            timeout_ms=self.poll_timeout_ms, events=self.poll_events
        )
        error = self._poll_error(result)
        if error is not None:
            raise error
        if result.ready:
            self.poll_ready += 1
        frames: list[RawFrame] = []
        for rx in pump.consume_rx(max_frames):
            index = self._next_index
            self._next_index += 1
            frames.append(
                RawFrame(
                    index=index,
                    ts_sec=self.ts_sec,
                    ts_frac=0,
                    ts_resolution=self.ts_resolution,
                    orig_len=len(rx.data),
                    data=rx.data,
                )
            )
            segments = tuple(
                (segment.addr, segment.length)
                for segment in rx.all_segments
            )
            self._in_flight[index] = segments
            self.segments_received += len(segments)
            if len(segments) > 1:
                self.segmented_frames += 1
        self.frames_received += len(frames)
        if frames:
            self.idle_streak = 0
        else:
            self.empty_receives += 1
            self.idle_streak += 1
            if (
                self.idle_polls is not None
                and self.idle_streak >= self.idle_polls
            ):
                self._exhausted = True
        return frames

    def stats(self) -> dict[str, Any]:
        return {
            "receives": self.receives,
            "frames_received": self.frames_received,
            "segments_received": self.segments_received,
            "segmented_frames": self.segmented_frames,
            "empty_receives": self.empty_receives,
            "idle_streak": self.idle_streak,
            "idle_polls": self.idle_polls,
            "poll_timeout_ms": self.poll_timeout_ms,
            "poll_events": self.poll_events,
            "poll_ready": self.poll_ready,
            "fill_posted": self.fill_posted,
            "completions_recycled": self.completions_recycled,
            "in_flight": self.in_flight,
            "exhausted": self.exhausted,
            "closed": self.pump.session.closed,
        }


class XdpPumpSink:
    """``VerdictSink`` that applies live decisions to pump chunk ownership.

    A ``pass`` decision transmits the received frame's chunks on the TX ring
    (a single descriptor for a single-buffer frame, or one ``XDP_PKT_CONTD``
    chain for a multi-buffer frame); when that ring lacks room for the whole
    frame the sink recycles completions and retries once, and if it is still
    full the frame cannot be enforced so the sink fails closed: every chunk
    is released and counted in ``tx_full_drops``. A ``drop`` decision
    releases every chunk immediately. Decisions whose frame index is
    not in flight are counted in ``unmatched_decisions`` and otherwise
    ignored, so an unknown index never transmits or frees memory the pump
    does not own.

    With a ``verdict_path`` (``xdpaction.VerdictShimPath`` or
    ``xdpload.ProgramVerdictPath``) each matched decision is first
    published into an XDP verdict map stamped with the decision's policy
    generation (``decision.generation``, falling back to the path's
    configured generation) and applied through the kernel-side action shim
    or the loaded eBPF verdict program's instructions, and enforcement
    follows the resulting ``XDP_PASS``/``XDP_DROP`` result instead of the
    raw decision. A fail-closed result (missing, mismatched, or stale
    entry, an action other than ``XDP_PASS``/``XDP_DROP``, or a failed
    program evaluation) drops the frame, releases its UMEM chunk, sets the
    log flag (never mark), and is counted in the ``adapter_verdict_*``
    metrics; unmatched decisions are counted without being published.
    """

    def __init__(
        self,
        source: XdpPumpSource,
        verdict_path: (
            VerdictShimPath | ProgramVerdictPath
            | ReloadableProgramVerdictPath | None
        ) = None,
    ) -> None:
        if not isinstance(source, XdpPumpSource):
            raise ValueError(
                f"expected XdpPumpSource, got {type(source).__name__}"
            )
        if verdict_path is not None and not isinstance(
            verdict_path,
            (
                VerdictShimPath,
                ProgramVerdictPath,
                ReloadableProgramVerdictPath,
            ),
        ):
            raise ValueError(
                "expected VerdictShimPath, ProgramVerdictPath, or "
                "ReloadableProgramVerdictPath, got "
                f"{type(verdict_path).__name__}"
            )
        self.source = source
        self.pump = source.pump
        self.verdict_path = verdict_path
        self.transmitted = 0
        self.dropped_freed = 0
        self.tx_full_drops = 0
        self.unmatched_decisions = 0
        self.segmented_frames = 0
        self.logged = 0
        self.marked = 0

    def emit(self, decision: LiveDecision) -> None:
        entry = self.source.take_in_flight(decision.index)
        if entry is None:
            self.unmatched_decisions += 1
            return
        segments = entry
        addresses = [addr for addr, _length in segments]
        if len(segments) > 1:
            self.segmented_frames += 1
        passed = decision.passed
        log = decision.log
        mark = decision.mark
        if self.verdict_path is not None:
            result = self.verdict_path.apply(
                decision, generation=decision.generation
            )
            passed = result.passed
            log = result.log
            mark = result.mark
        if passed:
            sent = self._transmit(segments)
            if not sent:
                self.pump.recycle_completions()
                sent = self._transmit(segments)
            if sent:
                self.transmitted += 1
            else:
                self.tx_full_drops += 1
                self.pump.release_chunks(addresses)
        else:
            self.dropped_freed += 1
            self.pump.release_chunks(addresses)
        if log:
            self.logged += 1
        if mark:
            self.marked += 1

    def _transmit(self, segments: Sequence[tuple[int, int]]) -> bool:
        if len(segments) == 1:
            addr, length = segments[0]
            return self.pump.transmit(addr, length)
        return self.pump.transmit_chunks(segments)

    def metrics(self) -> dict[str, int]:
        metrics = {
            "adapter_transmitted": self.transmitted,
            "adapter_dropped_freed": self.dropped_freed,
            "adapter_tx_full_drops": self.tx_full_drops,
            "adapter_unmatched_decisions": self.unmatched_decisions,
            "adapter_segmented_frames": self.segmented_frames,
            "adapter_logged": self.logged,
            "adapter_marked": self.marked,
        }
        metrics.update(verdict_shim_metrics("adapter", self.verdict_path))
        return metrics


def _validate_reloads(
    reloads: Sequence[tuple[int, RuleSet, str | None]] | None,
) -> list[tuple[int, RuleSet, str | None]]:
    pending: list[tuple[int, RuleSet, str | None]] = []
    for entry in reloads or ():
        try:
            index, ruleset, source = entry
        except (TypeError, ValueError) as exc:
            raise ValueError(
                "each reload must be (packet_index, ruleset, source)"
            ) from exc
        if isinstance(index, bool) or not isinstance(index, int):
            raise ValueError(
                f"reload index must be an integer, got {index!r}"
            )
        if index < 0:
            raise ValueError(
                f"reload index must be non-negative, got {index}"
            )
        pending.append((index, ruleset, source))
    pending.sort(key=lambda item: item[0])
    return pending


def run_xdp_adapter(
    source: XdpPumpSource,
    sink: XdpPumpSink,
    path: LivePath,
    *,
    batch_size: int = 256,
    max_polls: int | None = 1000,
    reloads: Sequence[tuple[int, RuleSet, str | None]] | None = None,
) -> list[LiveDecision]:
    """Drive ``path`` from an AF_XDP pump adapter until the source stops.

    Each round pulls up to ``batch_size`` frames with ``source.receive``,
    submits them to ``path`` (draining and retrying when ``LivePath.submit``
    reports backpressure), and drains the path so decisions reach ``sink``
    right away: pass/drop decisions transmit or release their UMEM chunks and
    keep in-flight ownership bounded by one batch. The loop stops when the
    source is exhausted (closed session, or ``idle_polls`` consecutive empty
    receives) or when ``max_polls`` receives have run (``None`` means no
    bound). A final drain returns any queued decision first; every decision
    is returned in order.

    ``reloads`` is an optional sequence of ``(packet_index, ruleset, source)``
    entries applied in index order, mirroring ``livepath.run_live``: before a
    received batch is submitted, queued decisions are drained (so they keep
    the generation that produced them), then every reload whose
    ``packet_index`` is at or before the last frame of that batch is staged
    and activated, so the whole batch containing ``packet_index`` uses the
    newest rules. Multiple reloads in the same batch apply in order and the
    last one wins. Invalid reload indexes raise ``ValueError``; a reload that
    is never reached before the source stops raises ``ValueError`` after the
    remaining decisions are drained.
    """
    if not isinstance(source, XdpPumpSource):
        raise ValueError(
            f"expected XdpPumpSource, got {type(source).__name__}"
        )
    if not isinstance(sink, XdpPumpSink):
        raise ValueError(f"expected XdpPumpSink, got {type(sink).__name__}")
    if sink.source is not source:
        raise ValueError("sink must wrap the source passed to run_xdp_adapter")
    if not isinstance(path, LivePath):
        raise ValueError(f"expected LivePath, got {type(path).__name__}")
    _positive_int("batch_size", batch_size)
    if max_polls is not None:
        _positive_int("max_polls", max_polls)
    pending = _validate_reloads(reloads)

    decisions: list[LiveDecision] = []

    def emit(batch: list[LiveDecision]) -> None:
        for decision in batch:
            decisions.append(decision)
            sink.emit(decision)

    receives = 0
    received_frames = 0
    while not source.exhausted and (
        max_polls is None or receives < max_polls
    ):
        receives += 1
        frames = source.receive(batch_size)
        if not frames:
            continue
        received_frames += len(frames)
        due: list[tuple[int, RuleSet, str | None]] = []
        while pending and pending[0][0] <= frames[-1].index:
            due.append(pending.pop(0))
        if due:
            emit(path.drain())
            for _index, ruleset, reload_source in due:
                path.stage(ruleset, source=reload_source)
                path.activate()
        while not path.submit(frames):
            emit(path.drain())
        emit(path.drain())
    emit(path.drain())
    if pending:
        frame_label = "frame" if received_frames == 1 else "frames"
        raise ValueError(
            f"reload index {pending[0][0]} is out of range for "
            f"{received_frames} received {frame_label}"
        )
    return decisions
