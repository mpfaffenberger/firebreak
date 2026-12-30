"""Bounded packet ingress ring and pcap-backed source for the live path (Phase 4).

Phase 4 adds live packet ingestion. Real AF_XDP and DPDK backends hand frames
to the classifier through bounded RX descriptor rings: the NIC or driver fills
fixed-size slots, the consumer takes frames out in batches, and a full ring
signals backpressure instead of silently dropping frames or buffering without
limit. This module captures that contract in platform-independent form with a
single-threaded reference pump:

- ``FrameSource`` is what an AF_XDP socket or DPDK port adapter implements:
  ``receive(max_frames)`` returns up to that many frames in arrival order and
  ``exhausted`` turns true once no more frames will ever arrive.
- ``PcapSource`` is the offline reference source: it pulls classic pcap frames
  lazily in bounded chunks instead of loading the whole trace.
- ``IngestRing`` is the bounded FIFO between source and classifier. ``push``
  returns ``False`` and counts a full event when the ring is at capacity; it
  never grows and never overwrites queued frames.
- ``IngestLoop`` pumps source -> ring -> ``firebreak.livepath.LivePath`` ->
  ``VerdictSink``, honoring both ring backpressure (only pull what fits) and
  live-path batch-queue backpressure (drain and retry), and keeps ring and
  submission counters.

``firebreak ingest`` replays a pcap through this stage (CPU or GPU engine).
Real AF_XDP/DPDK socket adapters, UMEM/descriptor management, kernel verdict
application and threaded producer/consumer execution remain follow-ups; see
docs/ingest.md.
"""

from __future__ import annotations

import os
from collections import deque
from typing import Any, Iterable, Iterator, Protocol, Sequence

from .livepath import LiveDecision, LivePath
from .pcap import RawFrame, iter_pcap_frames_file

DEFAULT_RING_CAPACITY = 1024
DEFAULT_BATCH_SIZE = 256


class FrameSource(Protocol):
    """Source of raw frames for the ingress stage.

    An AF_XDP or DPDK adapter provides this interface. ``receive`` returns up
    to ``max_frames`` frames in arrival order and may return an empty list
    when no frames are currently available; ``exhausted`` is true only when
    no more frames will ever arrive (always false for a live socket).
    """

    @property
    def exhausted(self) -> bool:
        ...

    def receive(self, max_frames: int) -> list[RawFrame]:
        ...


class VerdictSink(Protocol):
    """Consumer of live decisions: the boundary where verdicts are enforced."""

    def emit(self, decision: LiveDecision) -> None:
        ...


def _check_positive(name: str, value: int) -> None:
    if value < 1:
        raise ValueError(f"{name} must be at least 1, got {value}")


class PcapSource:
    """Classic pcap replay source that reads frames lazily in bounded chunks."""

    def __init__(self, path: str | os.PathLike[str]) -> None:
        self.path = str(path)
        self._frames: Iterator[RawFrame] | None = None
        self._exhausted = False
        self.pulled = 0

    @property
    def exhausted(self) -> bool:
        return self._exhausted

    def receive(self, max_frames: int) -> list[RawFrame]:
        _check_positive("max_frames", max_frames)
        if self._exhausted:
            return []
        if self._frames is None:
            self._frames = iter(iter_pcap_frames_file(self.path))
        frames: list[RawFrame] = []
        while len(frames) < max_frames:
            try:
                frames.append(next(self._frames))
            except StopIteration:
                self._exhausted = True
                break
        self.pulled += len(frames)
        return frames


class ListSource:
    """In-memory frame source for tests, fuzzing, and synthetic bursts."""

    def __init__(self, frames: Iterable[RawFrame]) -> None:
        self._frames: deque[RawFrame] = deque(frames)
        self.pulled = 0

    @property
    def exhausted(self) -> bool:
        return not self._frames

    def receive(self, max_frames: int) -> list[RawFrame]:
        _check_positive("max_frames", max_frames)
        frames: list[RawFrame] = []
        while self._frames and len(frames) < max_frames:
            frames.append(self._frames.popleft())
        self.pulled += len(frames)
        return frames


class RecordingSink:
    """Verdict sink that keeps every decision in order (tests, inspection)."""

    def __init__(self) -> None:
        self.decisions: list[LiveDecision] = []

    def emit(self, decision: LiveDecision) -> None:
        self.decisions.append(decision)


class IngestRing:
    """Bounded FIFO ring of raw frames (the RX-ring contract for ingestion).

    ``push`` returns ``False`` and counts a full event when the ring is at
    capacity; the ring never grows past ``capacity`` and never overwrites a
    queued frame. ``pop_batch`` removes up to ``max_frames`` frames in FIFO
    order.
    """

    def __init__(self, capacity: int = DEFAULT_RING_CAPACITY) -> None:
        _check_positive("capacity", capacity)
        self.capacity = capacity
        self._queue: deque[RawFrame] = deque()
        self.enqueued = 0
        self.dequeued = 0
        self.full_events = 0
        self.peak_occupancy = 0

    @property
    def occupancy(self) -> int:
        return len(self._queue)

    @property
    def full(self) -> bool:
        return len(self._queue) >= self.capacity

    def push(self, frame: RawFrame) -> bool:
        if len(self._queue) >= self.capacity:
            self.full_events += 1
            return False
        self._queue.append(frame)
        self.enqueued += 1
        if len(self._queue) > self.peak_occupancy:
            self.peak_occupancy = len(self._queue)
        return True

    def push_many(self, frames: Sequence[RawFrame]) -> int:
        """Push frames in order until full; return how many were accepted."""
        accepted = 0
        for frame in frames:
            if not self.push(frame):
                break
            accepted += 1
        return accepted

    def pop_batch(self, max_frames: int) -> list[RawFrame]:
        _check_positive("max_frames", max_frames)
        count = min(max_frames, len(self._queue))
        batch = [self._queue.popleft() for _ in range(count)]
        self.dequeued += len(batch)
        return batch

    def clear(self) -> None:
        self._queue.clear()

    def stats(self) -> dict[str, int]:
        return {
            "capacity": self.capacity,
            "occupancy": self.occupancy,
            "peak_occupancy": self.peak_occupancy,
            "enqueued": self.enqueued,
            "dequeued": self.dequeued,
            "full_events": self.full_events,
        }


class IngestLoop:
    """Pump frames from a source through a bounded ring into the live path.

    ``ring`` defaults to a fresh ``IngestRing(ring_capacity)``. A batch is
    popped from the ring when it holds ``batch_size`` frames, when the ring is
    full (a ring smaller than ``batch_size`` flushes what it holds), when the
    source is exhausted, or when the source has no frames right now.

    Backpressure has two forms: the ring only accepts what fits, so the pump
    asks the source for at most the free slots, and ``LivePath.submit``
    returning ``False`` drains the live path and retries the same batch, so no
    frame is dropped or reordered. Decisions are passed to ``sink`` as they
    are produced (if one is given) and returned by ``run``.
    """

    def __init__(
        self,
        source: FrameSource,
        path: LivePath,
        *,
        ring: IngestRing | None = None,
        ring_capacity: int = DEFAULT_RING_CAPACITY,
        batch_size: int = DEFAULT_BATCH_SIZE,
        sink: VerdictSink | None = None,
    ) -> None:
        _check_positive("batch_size", batch_size)
        self.source = source
        self.path = path
        self.ring = ring if ring is not None else IngestRing(ring_capacity)
        self.batch_size = batch_size
        self.sink = sink
        self.source_frames = 0
        self.batches_submitted = 0
        self.frames_submitted = 0
        self.live_backpressure_retries = 0

    def _fill_ring(self) -> int:
        added = 0
        while not self.source.exhausted and not self.ring.full:
            free = self.ring.capacity - self.ring.occupancy
            frames = self.source.receive(free)
            if len(frames) > free:
                raise ValueError(
                    f"source returned {len(frames)} frames for "
                    f"{free} free ring slots"
                )
            if not frames:
                break
            for frame in frames:
                self.ring.push(frame)
            self.source_frames += len(frames)
            added += len(frames)
        return added

    def _emit(
        self,
        batch_decisions: Sequence[LiveDecision],
        decisions: list[LiveDecision],
    ) -> None:
        for decision in batch_decisions:
            decisions.append(decision)
            if self.sink is not None:
                self.sink.emit(decision)

    def _submit(
        self,
        batch: Sequence[RawFrame],
        decisions: list[LiveDecision],
    ) -> None:
        while not self.path.submit(batch):
            self.live_backpressure_retries += 1
            self._emit(self.path.drain(), decisions)
        self.batches_submitted += 1
        self.frames_submitted += len(batch)

    def run(self) -> list[LiveDecision]:
        """Pump the whole source through the ring and live path."""
        decisions: list[LiveDecision] = []
        while True:
            pulled = self._fill_ring()
            while self.ring.occupancy > 0:
                keep_filling = (
                    pulled > 0
                    and not self.source.exhausted
                    and not self.ring.full
                    and self.ring.occupancy < self.batch_size
                )
                if keep_filling:
                    break
                batch = self.ring.pop_batch(self.batch_size)
                self._submit(batch, decisions)
            if self.ring.occupancy == 0 and (self.source.exhausted or pulled == 0):
                break
        self._emit(self.path.drain(), decisions)
        return decisions

    def metrics(self) -> dict[str, Any]:
        return {
            "ring_capacity": self.ring.capacity,
            "ring_enqueued": self.ring.enqueued,
            "ring_dequeued": self.ring.dequeued,
            "ring_occupancy": self.ring.occupancy,
            "ring_peak_occupancy": self.ring.peak_occupancy,
            "ring_full_events": self.ring.full_events,
            "source_frames": self.source_frames,
            "batches_submitted": self.batches_submitted,
            "frames_submitted": self.frames_submitted,
            "live_backpressure_retries": self.live_backpressure_retries,
        }


def run_ingest(
    source: FrameSource,
    path: LivePath,
    *,
    ring_capacity: int = DEFAULT_RING_CAPACITY,
    batch_size: int = DEFAULT_BATCH_SIZE,
    sink: VerdictSink | None = None,
) -> list[LiveDecision]:
    """Convenience wrapper: pump ``source`` through a fresh ring into ``path``."""
    loop = IngestLoop(
        source,
        path,
        ring_capacity=ring_capacity,
        batch_size=batch_size,
        sink=sink,
    )
    return loop.run()
