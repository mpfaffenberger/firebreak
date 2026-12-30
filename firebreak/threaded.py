"""Threaded producer/consumer packet ingestion for the live path (Phase 4).

``firebreak.ingest`` defines the transport-independent ingestion contract
(``FrameSource -> IngestRing -> LivePath -> VerdictSink``) with a
single-threaded reference pump. This module runs the same contract on two
threads:

- a producer thread pulls frames from the source into the bounded, lock-guarded
  ``IngestRing`` and waits when the ring is full instead of dropping frames;
- a consumer thread pops batches (a full batch, a full ring, an exhausted or
  momentarily idle source, or a stop request), submits them to
  ``firebreak.livepath.LivePath``, drains decisions, and emits them to the
  verdict sink, retrying after live-path backpressure exactly like
  ``IngestLoop``;
- condition-variable wakeups hand off ring space and ring data with a bounded
  poll timeout (``poll_interval``) so a live source that is momentarily empty
  does not busy-spin and a stop request never waits indefinitely.

Decision order, fail-closed behavior, and counters match the single-threaded
reference pump; source errors and sink errors stop both threads and surface
from ``run()``. ``stop()`` asks for an early shutdown that still drains frames
already in the ring. Real AF_XDP/DPDK socket adapters and kernel verdict
application remain follow-ups; see docs/threaded-ingest.md.
"""

from __future__ import annotations

import threading
from typing import Any, Sequence

from .ingest import (
    DEFAULT_BATCH_SIZE,
    DEFAULT_RING_CAPACITY,
    FrameSource,
    IngestRing,
    VerdictSink,
    _check_positive,
)
from .livepath import LiveDecision, LivePath
from .pcap import RawFrame

DEFAULT_POLL_INTERVAL = 0.05


class ThreadedIngest:
    """Producer/consumer pump: source thread -> ring -> consumer -> live path.

    The producer thread owns ``source`` and fills ``ring`` with at most the
    ring's free slots per ``receive`` call. The consumer thread owns the
    ``LivePath``, the optional ``VerdictSink`` and the decision list. The
    ring itself is only touched while holding the internal condition lock;
    the source is only touched by the producer and the path/sink only by the
    consumer, so no other synchronization is required.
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
        poll_interval: float = DEFAULT_POLL_INTERVAL,
    ) -> None:
        _check_positive("batch_size", batch_size)
        if poll_interval <= 0:
            raise ValueError(
                f"poll_interval must be positive, got {poll_interval!r}"
            )
        self.source = source
        self.path = path
        self.ring = ring if ring is not None else IngestRing(ring_capacity)
        self.batch_size = batch_size
        self.sink = sink
        self.poll_interval = poll_interval
        self._cond = threading.Condition()
        self._stop = threading.Event()
        self._producer_done = False
        self._source_idle = False
        self._producer_error: BaseException | None = None
        self._consumer_error: BaseException | None = None
        self._started = False
        self._decisions: list[LiveDecision] = []
        self.source_frames = 0
        self.batches_submitted = 0
        self.frames_submitted = 0
        self.live_backpressure_retries = 0
        self.producer_waits = 0
        self.consumer_waits = 0
        self.idle_polls = 0
        self.stopped_early = False
        self.remaining_ring = 0

    def stop(self) -> None:
        """Request an early shutdown; frames already in the ring are drained."""
        self._stop.set()
        with self._cond:
            self._cond.notify_all()

    @property
    def stopped(self) -> bool:
        return self._stop.is_set()

    def _producer(self) -> None:
        try:
            while not self._stop.is_set():
                with self._cond:
                    if self.ring.full:
                        self.producer_waits += 1
                        self._cond.wait(timeout=self.poll_interval)
                        continue
                    free = self.ring.capacity - self.ring.occupancy
                    self._source_idle = False
                frames = self.source.receive(free)
                if len(frames) > free:
                    raise ValueError(
                        f"source returned {len(frames)} frames for "
                        f"{free} free ring slots"
                    )
                if frames:
                    with self._cond:
                        for frame in frames:
                            self.ring.push(frame)
                        self.source_frames += len(frames)
                        self._cond.notify_all()
                elif self.source.exhausted:
                    break
                else:
                    with self._cond:
                        self._source_idle = True
                        self.idle_polls += 1
                        self._cond.notify_all()
                        self._cond.wait(timeout=self.poll_interval)
                if self.source.exhausted:
                    break
        except BaseException as exc:  # noqa: BLE001 - re-raised by run()
            with self._cond:
                self._producer_error = exc
        finally:
            with self._cond:
                self._producer_done = True
                self._cond.notify_all()

    def _pop_batch(self) -> list[RawFrame]:
        with self._cond:
            while True:
                occupancy = self.ring.occupancy
                if occupancy == 0:
                    if self._producer_done:
                        return []
                    self.consumer_waits += 1
                    self._cond.wait(timeout=self.poll_interval)
                    continue
                if (
                    occupancy >= self.batch_size
                    or self.ring.full
                    or self._producer_done
                    or self._source_idle
                    or self._stop.is_set()
                ):
                    break
                self.consumer_waits += 1
                self._cond.wait(timeout=self.poll_interval)
            batch = self.ring.pop_batch(self.batch_size)
            self._cond.notify_all()
            return batch

    def _emit(self, batch_decisions: Sequence[LiveDecision]) -> None:
        for decision in batch_decisions:
            self._decisions.append(decision)
            if self.sink is not None:
                self.sink.emit(decision)

    def _submit(self, batch: Sequence[RawFrame]) -> None:
        while not self.path.submit(batch):
            with self._cond:
                self.live_backpressure_retries += 1
            self._emit(self.path.drain())
        with self._cond:
            self.batches_submitted += 1
            self.frames_submitted += len(batch)
        if self.path.pending_batches >= self.path.max_inflight_batches:
            self._emit(self.path.drain())

    def _consumer(self) -> None:
        try:
            while True:
                batch = self._pop_batch()
                if not batch:
                    break
                self._submit(batch)
            self._emit(self.path.drain())
        except BaseException as exc:  # noqa: BLE001 - re-raised by run()
            with self._cond:
                self._consumer_error = exc
            self.stop()
            try:
                self._emit(self.path.drain())
            except Exception:  # noqa: BLE001 - keep the first error
                pass

    def run(self) -> list[LiveDecision]:
        """Run the producer and consumer threads to completion."""
        if self._started:
            raise RuntimeError("ThreadedIngest.run() can only be called once")
        self._started = True
        producer = threading.Thread(
            target=self._producer,
            name="firebreak-producer",
            daemon=True,
        )
        consumer = threading.Thread(
            target=self._consumer,
            name="firebreak-consumer",
            daemon=True,
        )
        producer.start()
        consumer.start()
        producer.join()
        consumer.join()
        self.remaining_ring = self.ring.occupancy
        if self._stop.is_set() and not self.source.exhausted:
            self.stopped_early = True
        error = self._producer_error or self._consumer_error
        if error is not None:
            raise error
        return list(self._decisions)

    def metrics(self) -> dict[str, Any]:
        with self._cond:
            return {
                "threaded": True,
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
                "producer_waits": self.producer_waits,
                "consumer_waits": self.consumer_waits,
                "idle_polls": self.idle_polls,
                "stopped_early": self.stopped_early,
                "remaining_ring": self.remaining_ring,
            }


def run_threaded_ingest(
    source: FrameSource,
    path: LivePath,
    *,
    ring_capacity: int = DEFAULT_RING_CAPACITY,
    batch_size: int = DEFAULT_BATCH_SIZE,
    sink: VerdictSink | None = None,
    poll_interval: float = DEFAULT_POLL_INTERVAL,
) -> list[LiveDecision]:
    """Convenience wrapper: pump ``source`` on two threads into ``path``."""
    pipeline = ThreadedIngest(
        source,
        path,
        ring_capacity=ring_capacity,
        batch_size=batch_size,
        sink=sink,
        poll_interval=poll_interval,
    )
    return pipeline.run()
