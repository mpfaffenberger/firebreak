# Threaded ingestion: producer/consumer pump (Phase 4)

Phase 4's ingestion contract (`FrameSource -> IngestRing -> LivePath ->
VerdictSink`, see [ingest.md](ingest.md)) ships a single-threaded
`IngestLoop` reference pump. `firebreak.threaded` runs the same contract on
two threads so reading frames from the source overlaps with classifying and
enforcing them:

```
producer thread                    consumer thread
FrameSource.receive(free)  ->  IngestRing  ->  pop_batch  ->  LivePath  ->  VerdictSink
       ^                            |                          |
       +---- condition wakeups -----+---- drain/retry ---------+
```

The source is only touched by the producer thread: it is pulled at most the
ring's free slots per call, exactly like `IngestLoop`, and pushed into the
bounded `IngestRing` under a condition lock. The `LivePath`, the optional
`VerdictSink`, and the decision list are only touched by the consumer
thread, so neither the CPU reference classifier nor the double-buffered GPU
rule tables are called concurrently.

## Pipeline semantics

`ThreadedIngest(source, path, ring=None, ring_capacity=1024,
batch_size=256, sink=None, poll_interval=0.05)` runs two threads and returns
the decisions in frame order:

- **Producer.** While not stopped, it waits when the ring is full (counting
  `producer_waits`), asks the source for at most the free ring slots, pushes
  the frames, and wakes the consumer. An overfilling source raises
  `ValueError` just like `IngestLoop`. When the source returns no frames it is
  not exhausted yet, so the producer marks the source momentarily idle, wakes
  the consumer to flush a partial batch, and waits up to `poll_interval`
  before polling again.
- **Consumer.** It pops a batch when the ring holds `batch_size` frames, when
  the ring is full (a ring smaller than `batch_size` flushes what it holds),
  when the producer is done, when the source is momentarily idle, or when
  `stop()` was requested. It submits batches to `LivePath`, drains the path
  when the batch queue reaches `max_inflight_batches`, and drains and retries
the same batch if `LivePath.submit` reports backpressure. Decisions are
  emitted to `sink` in frame order and returned by `run()`.
- **Wakeups.** Ring pushes, pops, idle signals, producer completion, and stop
  requests notify the condition variable; the consumer also re-checks every
  `poll_interval` so an externally blocked source cannot deadlock shutdown.
  No busy-waiting.
- **Errors.** A source error (for example `PcapError` or `OSError` from
  `PcapSource`) stops the producer, lets the consumer drain the frames already
  in the ring, and is re-raised by `run()`. A sink error stops the producer,
  records the frames left in the ring in `remaining_ring`, and is re-raised.
  Classifier faults keep the existing fail-closed batch-drop and recovery
  behavior from `LivePath`.
- **Early stop.** `stop()` asks the producer to stop pulling frames and
  wakes both threads; the consumer still drains everything already in the
  ring, so no received frame is silently dropped. `stopped_early` is true when
  the run was stopped before the source was exhausted.
- `run()` can only be called once per pipeline; `run_threaded_ingest(...)` is
  a one-shot convenience wrapper that builds a fresh pipeline and runs it.

## Metrics

`ThreadedIngest.metrics()` includes every counter from `IngestLoop.metrics()`
(the ring capacity/enqueued/dequeued/occupancy/peak/full events, source
frames, batches/frames submitted, live backpressure retries) plus:

| Key | Meaning |
| --- | --- |
| `threaded` | Always `True` for the threaded pipeline |
| `producer_waits` | Times the producer waited because the ring was full |
| `consumer_waits` | Times the consumer waited for a ready batch or more frames |
| `idle_polls` | Empty source polls that marked the source momentarily idle |
| `stopped_early` | Whether `stop()` ended the run before source exhaustion |
| `remaining_ring` | Frames left in the ring after the threads joined |

`LivePath.metrics()` reports the classification, enforcement, fault, and
backpressure counters described in [live-path.md](live-path.md).

## CLI

`firebreak ingest --pipeline threaded` replays a pcap through
`PcapSource -> IngestRing -> LivePath` on the producer/consumer threads;
`--pipeline serial` (the default) keeps the single-threaded `IngestLoop`:

```
firebreak ingest --rules RULES.yaml --pipeline threaded [--engine cpu|gpu]
    [--batch-size N] [--ring-capacity N] [--max-inflight N]
    [--quarantine-after N] [--threads N] [--json] PCAP
```

Text output adds a threaded summary line after the ring line:

```
Threaded: producer waited 2 times, consumer waited 3 times, idle polls 0, stopped early no, frames left in ring 0
```

With `--json`, the document adds `pipeline`, `threaded`, and the threaded
counters alongside the existing ingest and live-path metrics; decisions match
`--pipeline serial` and `live-apply` exactly. Exit codes are unchanged
(`0` success, `1` file I/O error, `2` invalid rules/pcap/GPU or usage error).

## Testing

- `tests/test_threaded.py` covers decision parity with `IngestLoop` and
  `run_live` across ring/batch shapes, ring-full producer waiting, live-path
  backpressure retry, transient empty sources, source/sink error propagation,
  early stop and ring draining, source overfill rejection, and CLI text/JSON
  parity with serial replay.
- `tests/test_gpu_threaded.py` runs the threaded pipeline with
  `GpuBatchClassifier` on the NVIDIA GeForce RTX 3090 and checks decisions,
  live-path metrics, ring counters, and CLI JSON/text output against the CPU
  reference.

`firebreak ingest --pipeline threaded` accepts `--prometheus FILE`,
`--dashboard FILE`, and `--otlp-file FILE`; `ingest_metrics` exports the
threaded producer/consumer families alongside the ring and live-path
counters when `threaded` is true (see [telemetry.md](telemetry.md)).

## Blood port

`blood/threaded.blood` ports the producer/consumer pipeline to Blood:
`new_threaded_ingest` builds a `ThreadedIngest` over the ported `IngestSource`,
`IngestRing` and `LivePath`, `threaded_ingest_run` runs the producer and
consumer tasks under one mutex-guarded state and returns a `ThreadedRun`
(`decisions`, `path`, `counters`), and `threaded_ingest_request_stop` requests
an early stop whose already-ringed frames are still drained. The CLI
`firebreak ingest --pipeline threaded` prints the same decision lines, live
metrics block, `Ring:` line and additional `Threaded:` line, and `--json` adds
`"pipeline": "threaded"`, `"threaded": true` and the five threaded counters in
Python key order; Prometheus/dashboard/OTLP exports include the five
`firebreak_ingest_*` threaded families.

The intra-run counters `producer_waits`, `consumer_waits`, `idle_polls` and
`ring_peak_occupancy` depend on task scheduling in both implementations, so the
Blood/Python parity checks compare them as integers rather than byte-for-byte;
every other field, decision and export sample matches the Python reference.
The optional verdict sink and the GPU engine remain Python-only.

## Follow-ups

- Real AF_XDP/DPDK socket adapters feeding `ThreadedIngest`: `XdpSource` and
  `DpdkSource` already implement `FrameSource`; wiring them to kernel sockets
  remains open (see [xdp.md](xdp.md) and [dpdk.md](dpdk.md)).
- Kernel verdict application in `VerdictSink`: the offline XDP verdict map
  and action shim are in `firebreak.xdpaction` / [xdp-actions.md](xdp-actions.md).
- Live rule reload wiring inside `LivePath`.
