# Packet ingestion: bounded ring and pcap source (Phase 4)

Phase 4 adds live packet ingestion. `firebreak.ingest` defines the
transport-independent ingestion contract that AF_XDP or DPDK adapters plug
into, and ships an offline reference implementation over `firebreak.livepath`:

```
FrameSource -> IngestRing -> LivePath (Cpu/Gpu classifier) -> VerdictSink
```

The contract mirrors an RX descriptor ring: the source hands over frames in
bounded batches, the ring has a fixed capacity, and backpressure is signalled
explicitly instead of dropping frames or buffering without limit. The
AF_XDP UMEM and descriptor-ring model lives in [xdp.md](xdp.md), and the
DPDK mbuf/burst-port model lives in [dpdk.md](dpdk.md), and the XDP verdict
map and action shim model lives in [xdp-actions.md](xdp-actions.md); real
AF_XDP/DPDK socket adapters and real eBPF/XDP program integration remain
open; see [Follow-ups](#follow-ups).

The contract can be driven by the single-threaded `IngestLoop` or by the
threaded producer/consumer pipeline in `firebreak.threaded`
(`firebreak ingest --pipeline threaded`), which fills the ring on a producer
thread and classifies/enforces batches on a consumer thread; see
[threaded-ingest.md](threaded-ingest.md).

## Interfaces

- `FrameSource` (protocol): `receive(max_frames) -> list[RawFrame]` returns up
to `max_frames` frames in arrival order, and `exhausted` is true only when no
more frames will ever arrive. Returning `[]` while not exhausted means no
frames are available right now; a live socket adapter always has
`exhausted == False`. A source must never return more frames than requested
(`IngestLoop` rejects an overfill with `ValueError`).
- `PcapSource(path)`: classic pcap replay reference source. Frames are read
lazily from the file as the ring has room, never loaded all at once; `pulled`
counts frames read. Pcap and I/O errors surface unchanged from `receive`.
- `ListSource(frames)`: in-memory source for tests and synthetic bursts.
- `VerdictSink` (protocol): `emit(decision) -> None`, the boundary where a
future NIC/kernel adapter would apply `pass`/`drop`/`mark`/`log` decisions.
`RecordingSink` keeps decisions in order for inspection.

## Bounded ring

`IngestRing(capacity=1024)` is a fixed-capacity FIFO of raw frames:

- `push(frame)` returns `True` and enqueues the frame, or returns `False` and
  increments `full_events` when the ring is at capacity. It never grows past
  `capacity` and never overwrites a queued frame.
- `push_many(frames)` pushes in order until full and returns how many frames
  were accepted.
- `pop_batch(max_frames)` removes up to `max_frames` frames in FIFO order,
  decrementing occupancy and incrementing `dequeued`.
- `occupancy`, `full`, `peak_occupancy`, `stats()`, and `clear()` expose ring
  state.

## Ingest loop

`IngestLoop(source, path, ring=None, ring_capacity=1024, batch_size=256,
sink=None)` pumps a source through a ring into a `LivePath`:

- It asks the source for at most the ring's free slots (`min` of capacity minus
  occupancy), so a well-behaved source never hits a full ring.
- A batch is popped when the ring holds `batch_size` frames, when the ring is
  full (a ring smaller than `batch_size` flushes what it holds), when the
  source is exhausted, or when the source currently has no frames.
- `LivePath.submit(batch)` returning `False` (the batch queue is full) drains
  the live path and retries the same batch, so backpressure never drops or
  reorders frames. `live_backpressure_retries` counts those retries.
- When the source returns no frames and is not exhausted, the pump flushes what
the ring holds and returns; the caller can call `run()` again later.
- Decisions are passed to `sink` as they are produced and returned by `run()`
in frame order. The same fail-closed rules as `live-apply` apply (unparsed
frames drop, classifier faults drop their batch and recover).

`run_ingest(source, path, ring_capacity=..., batch_size=..., sink=None)` is a
convenience wrapper around one loop.

## Metrics

`IngestLoop.metrics()` returns:

| Key | Meaning |
| --- | --- |
| `ring_capacity` | Ring capacity in frames |
| `ring_enqueued`, `ring_dequeued` | Frames pushed into and popped from the ring |
| `ring_occupancy`, `ring_peak_occupancy` | Current and high-water ring depth |
| `ring_full_events` | `push` calls rejected because the ring was full |
| `source_frames` | Frames received from the source |
| `batches_submitted`, `frames_submitted` | Batches/frames accepted by `LivePath` |
| `live_backpressure_retries` | Retries after `LivePath.submit` returned `False` |

`LivePath.metrics()` reports the classification, enforcement, fault and
backpressure counters described in [live-path.md](live-path.md).

## CLI

```
firebreak ingest --rules RULES.yaml [--engine cpu|gpu] [--batch-size N]
    [--ring-capacity N] [--max-inflight N] [--quarantine-after N]
    [--threads N] [--json] [--serve [HOST:]PORT [--serve-seconds N]] PCAP
```

Defaults: `--engine cpu`, `--batch-size 256`, `--ring-capacity 1024`,
`--max-inflight 4`, `--quarantine-after` disabled, `--threads 256`. The CLI
replays a pcap through
`PcapSource -> IngestRing -> LivePath` and prints one line per decision (same
format as `live-apply`), the live metrics lines, then a ring line:

```
Ring: capacity 1024, 5 enqueued, 5 dequeued, peak occupancy 5, full events 0, live backpressure retries 0
```

With `--json`, a single JSON document is printed with `engine`, `gpu`, `pcap`,
`rules`, `batch_size`, every ingest metric, every live-path metric, and
`decisions`. With `--engine gpu`, a `GPU: <device>` line is printed and the
JSON `engine` is `gpu-live`; see [gpu-environment.md](gpu-environment.md) for
the RTX 3090 verification.

The pipeline metric samples can also be served over HTTP with `--serve [HOST:]PORT`
(and `--serve-seconds N`), using the same `/metrics`, `/`, and `/healthz` routes as
`live-apply --serve`; see [telemetry.md](telemetry.md).

Exit codes: `0` success, `1` file I/O error, `2` invalid rules, invalid pcap,
GPU unavailable, or usage error.

## AF_XDP/DPDK adapter contract

An AF_XDP or DPDK ingestion adapter only needs to:

1. Implement `FrameSource`: pull frames from the RX ring into `RawFrame`
   records (index, timestamp, captured bytes) in arrival order, return at most
   `max_frames` per call, and report `exhausted` as `False` while the socket or
   port is open.
2. Feed `IngestLoop` with a `LivePath` using the CPU or GPU classifier.
3. Implement `VerdictSink.emit` to write decisions back to the enforcement
   point (XDP action / AF_XDP TX / DPDK mbuf release), dropping on `drop`.

Because `IngestLoop` pulls only what fits and drains on live-path backpressure,
a real adapter can map ring full and submit failures onto the same signals
without silently losing frames.

`firebreak ingest` accepts `--prometheus FILE`, `--dashboard FILE`, and
`--otlp-file FILE` to export the live-path counters together with the
`ingest_metrics` families (ring, source, submission, and, with `--pipeline
threaded`, the threaded producer/consumer counters); see
[telemetry.md](telemetry.md).

## Follow-ups

- AF_XDP or DPDK socket adapters implementing `FrameSource` (the offline
  AF_XDP model is in `firebreak.xdp` / [xdp.md](xdp.md), the offline DPDK
  model is in `firebreak.dpdk` / [dpdk.md](dpdk.md), and the offline AF_XDP
  pump adapter is in `firebreak.xdpadapter` /
  [xdp-adapter.md](xdp-adapter.md); real sockets, zero-copy RX, and TX
  completion remain open).
- Kernel verdict application implementing `VerdictSink`: the offline XDP
  verdict map and action shim are in `firebreak.xdpaction` /
  `firebreak xdp-apply` ([xdp-actions.md](xdp-actions.md)); real eBPF/XDP
  program integration remains open.
- Threaded producer/consumer execution is implemented in `firebreak.threaded`
  (`firebreak ingest --pipeline threaded`); see
  [threaded-ingest.md](threaded-ingest.md). Real socket-backed producers remain
  open.
- Live rule reload wiring inside `LivePath`.
