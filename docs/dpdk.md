# DPDK ingestion model: mempool and RX/TX burst ports (Phase 4)

Phase 4's next unchecked item is AF_XDP or DPDK ingestion. `firebreak.xdp`
models the AF_XDP socket side; `firebreak.dpdk` models the DPDK side in
platform-independent Python: a fixed-size mbuf pool with optional
multi-segment chains for jumbo frames, RX/TX descriptor rings
with burst semantics, a simulated NIC/PMD peer, and an ingest adapter that
plugs into `firebreak.ingest.FrameSource` / `VerdictSink`. It runs offline on
the same CPU reference and RTX 3090 GPU engines as the rest of the project.

This is a reference model, not a DPDK application: it does not link EAL, map
hugepages, bind a NIC, or touch real mbufs. A real DPDK PMD adapter remains
Linux-host work and is listed under [Follow-ups](#follow-ups).

## Mbuf pool

`MbufPool(mbuf_size=2048, pool_size=256)` is the packet buffer pool. Mbuf `i`
has address `i * mbuf_size`; `addr(i)` and `index_of(addr)` convert between
the two and reject non-boundary addresses. Unlike AF_XDP UMEM chunks, mbufs
are explicitly allocated from and freed back to the pool:

- `alloc()` returns an mbuf index, or `None` when the pool is dry (incrementing
  `alloc_failures`).
- `free(index)` returns an allocated mbuf; double-free or an out-of-range
  index raises.
- `write(index, payload)` / `read(index, length)` only work on an allocated
  mbuf and reject payloads or lengths outside `mbuf_size`.
- `is_allocated(index)` and `stats()` expose ownership and counters
  (`in_use`, `free_mbufs`, `allocated`, `freed`, `alloc_failures`).

Mbufs can also form multi-segment chains for jumbo frames:

- `alloc_chain(segments)` allocates all segments atomically; if fewer than
  `segments` mbufs are free it returns `None`, increments `alloc_failures`,
  and allocates nothing.
- `link(head, tail)` links an allocated tail (a single mbuf or chain) after
  an allocated head; it rejects unallocated indexes, self-links, a head that
  already has a next segment, and cycles.
- `chain(head)` returns the mbuf indexes in the chain, while
  `chain_length(head)` and `capacity(head)` report segment count and total
  payload bytes.
- `write_chain(head, payload)` and `read_chain(head, length)` write and read
  across segment boundaries with capacity validation.
- `free_chain(head)` clears links and frees every segment. Calling `free()`
  on a chain head raises so a head cannot leak its tails.

## Descriptor rings

`DpdkRxRing(size, name)` and `DpdkTxRing(size, name)` are fixed-size descriptor
rings with free-running `head`/`tail` indexes and slot wraparound
(`index & (size - 1)`), so `size` must be a power of two (`ValueError`
otherwise). Descriptors are `DpdkDescriptor(mbuf, length)`.

`DpdkRxRing` is the driver-producer / userspace-consumer side:

- `refill(mbufs)` appends empty descriptors for the given mbufs and returns
  how many fit; `available` counts refilled descriptors (ready or not),
  `free` counts slots available for refill, and `empty` counts refilled
  descriptors that do not yet hold a frame.
- `next_empty_mbuf()` returns the mbuf of the earliest empty descriptor.
- `mark_ready(length)` fills that descriptor with the payload length and marks
  it ready, returning its mbuf. Ready descriptors are always the prefix at
  `tail`, so `consume(max_count)` returns up to `max_count` ready descriptors
  and frees their slots for refill.

`DpdkTxRing` is the userspace-producer / driver-consumer side:

- `enqueue(descriptors)` accepts the prefix that fits and returns the accepted
  count, matching `rte_eth_tx_burst`. A short burst increments
  `short_bursts`; a burst that accepted nothing also increments
  `full_events`. Unaccepted descriptors stay with the caller, which must
  retry or free their mbufs instead of leaking them.
- `dequeue(max_count)` returns up to `max_count` descriptors for the driver.

`stats()` on either ring reports `size`, `head`, `tail`, `available`, `free`,
and the ring's counters.

## Port and peer

`DpdkPort(mbuf_size=2048, pool_size=256, rx_desc_size=64, tx_desc_size=64,
max_segments=1)` pairs one `MbufPool` with an RX ring and a TX ring.
`max_segments` caps how many mbufs a single frame may chain, so the maximum
frame size is `mbuf_size * max_segments` (`max_frame_bytes`); the default
`1` keeps the single-mbuf behavior.

- `refill_rx(count)` allocates up to `count` pool mbufs into empty RX
  descriptors (the PMD refill path); a request that cannot be satisfied from
  an empty pool increments `refill_shortfalls`.
- `rx_burst(max_packets)` returns up to that many ready RX descriptors,
  matching `rte_eth_rx_burst`.
- `tx_burst(descriptors)` validates that every mbuf is allocated, its chain
  does not exceed `max_segments`, and the length fits the chain capacity,
  then enqueues the prefix that fits and returns the accepted count.

`DpdkPeer(port, frames, capture_tx=False)` simulates the NIC/PMD side. Offered
frames wait until `deliver(max_frames=None)` can refill an RX descriptor, write
the payload into its mbuf, and mark it ready. A frame needs
`ceil(len(data) / mbuf_size)` segments; `deliver` allocates the extra tail
segments from the shared pool, links them behind the descriptor's head mbuf,
writes across the chain, and counts `segmented_frames` when the frame spans
more than one mbuf. If the RX ring is full of ready descriptors, `deliver`
increments `rx_missed` and stops; if the mempool is dry (including for the
extra segments of a chain), it increments `rx_nombuf` and stops without
dropping the pending frame. Replay metadata (frame index, timestamps) is keyed
by the head mbuf index so `DpdkSource` can rebuild the original `RawFrame`;
without metadata it builds a synthetic frame and counts
`dpdk_synthetic_metadata`. Frames larger than `max_frame_bytes` are rejected
by `offer` with `ValueError`. `poll_tx(max_frames=None)` consumes TX
descriptors, reads and records transmitted payloads when `capture_tx` is set,
and frees each whole chain back to the pool.

## Ingest adapter and fail-closed sink

`DpdkSource(port, peer)` implements `firebreak.ingest.FrameSource`. Each
`receive(max_frames)` call pumps the peer (drain TX descriptors, freeing their
mbufs, then deliver pending frames into RX), takes up to `max_frames`
descriptors with `rx_burst`, reads payload bytes across each descriptor's mbuf
chain, and records `(head mbuf, length)` ownership per in-flight frame index.
Duplicate in-flight indexes raise `ValueError`. `exhausted` is true once the
peer has no pending frames and RX has no ready descriptors. When in-flight
frames hold every mbuf (or a chain cannot allocate its extra segments),
`receive` returns `[]` while not exhausted; the caller runs `IngestLoop` again
after the live path drains.

`DpdkVerdictSink(source)` implements `firebreak.ingest.VerdictSink`:

- `pass`: burst the frame onto TX for reinjection.
- `drop`: free the whole mbuf chain immediately.
- TX ring full: backpressure first. The sink drains queued TX descriptors
  through the peer (freeing their mbufs) and retries the burst once.
- Still full: fail closed. The whole mbuf chain is freed and the decision is
  counted in `tx_full_drops`; it is never transmitted.
- Decisions whose frame index is not in flight are counted in
  `unmatched_decisions` and closed; `dpdk_logged`/`dpdk_marked` count log/mark
  flags.

With a `verdict_path` (`firebreak.xdpaction.VerdictShimPath`), each matched
decision is first published into an XDP verdict map and applied through the
kernel-side action shim, and enforcement follows the shim's `XDP_PASS` /
`XDP_DROP` result instead of the raw decision. A shim fail-closed result
(missing, stale, or mismatched entry, or a non-pass/drop action) drops the
frame (freeing its whole mbuf chain) with the log flag and is counted in
`dpdk_verdict_fail_closed_drops` and the matching reason counter; decisions
with unknown actions are published fail-closed (counted in
`dpdk_verdict_invalid_decisions`) and unmatched decisions are counted without
being published. Because the path publishes and applies one decision at a
time, any slot count is safe: a frame that reuses an earlier frame's slot
only bumps `dpdk_verdict_map_overwrites`.

`pump_dpdk(loop, source)` runs `IngestLoop.run()` until the source is
exhausted, repeating after temporary mbuf starvation, then drains queued TX
descriptors so every transmitted mbuf chain returns to the pool. After
shutdown all mbufs are free: `dpdk_mbufs_in_use == 0`, RX and TX rings are
empty, and `allocated == freed`.

## CLI

```
firebreak dpdk-replay --rules RULES.yaml [--engine cpu|gpu] [--batch-size N]
    [--ring-capacity N] [--max-inflight N] [--quarantine-after N]
    [--mbuf-size N] [--mbuf-segments N] [--pool-size N]
    [--verdict-map-slots N]
    [--rx-desc-size N] [--tx-desc-size N] [--tx-free-thresh N]
    [--threads N] [--json]
    [--serve [HOST:]PORT [--serve-seconds N]] PCAP
```

Defaults: `--engine cpu`, `--batch-size 256`, `--ring-capacity 1024`,
`--max-inflight 4`, `--quarantine-after` disabled, `--mbuf-size 2048`,
`--mbuf-segments 1`, `--pool-size 256`,
`--rx-desc-size 64`, `--tx-desc-size 64`, `--tx-free-thresh 0`,
`--threads 256`,
`--verdict-map-slots` disabled. Descriptor sizes
must be powers of two; all sizes/counts must be positive.
`--tx-free-thresh N` must be smaller than the TX ring size and keeps TX
headroom: before a passed frame is enqueued, when the TX ring has at most
`N` free descriptors, queued TX descriptors are drained through the peer
first (counting `tx_headroom_drains`) so the ring never reaches zero free
slots; `0` disables the drain (reactive full-ring retry only).
`--mbuf-segments N`
allows jumbo frames up to `N * mbuf-size` bytes by chaining up to `N` mbufs;
the default `1` rejects larger frames. The CLI loads the
pcap into a `DpdkPeer`, runs `DpdkSource -> IngestRing -> LivePath ->
DpdkVerdictSink`, and prints the same decision lines and live metrics as
`firebreak live-apply`, the ingest ring line, then a DPDK line:

```
DPDK: 5 received, 3 transmitted, 2 dropped, 0 tx-full drops, 0 of 8 x 256-byte mbufs in use
```

When any frame was delivered as a multi-segment chain, the line ends with
`, N segmented`; when TX headroom draining ran, it ends with
`, N tx headroom drains`. With `--verdict-map-slots N`, decisions also
pass through
the verdict map and action shim and a second summary line is printed after
the DPDK line:

```
Verdict shim: 256 slots, 5 published, 0 overwrites, 0 invalid decisions, 0 fail-closed drops (0 missing, 0 stale, 0 mismatched, 0 invalid actions)
```

With `--json`, one document is printed with `engine`, `gpu`, `pcap`, `rules`,
`batch_size`, every `dpdk_*` counter, every ingest metric, every live-path
metric, and `decisions` (the CPU and GPU engines share the same decision
schema, with `generation` only on GPU decisions). With `--engine gpu`, a
`GPU: <device>` line is printed and the JSON `engine` is `gpu-live`.

The pipeline metric samples can also be served over HTTP with `--serve [HOST:]PORT`
(and `--serve-seconds N`), using the same `/metrics`, `/`, and `/healthz` routes as
`live-apply --serve`; see [telemetry.md](telemetry.md).

Exit codes: `0` success, `1` file I/O error, `2` invalid rules, invalid pcap,
invalid ring/pool/mbuf settings, a frame larger than the configured mbuf
capacity, GPU
unavailable, or usage error.

## Metrics

`dpdk_metrics(port, peer, source, sink)` flattens the model counters:

| Key | Meaning |
| --- | --- |
| `dpdk_mbuf_size`, `dpdk_mbuf_segments`, `dpdk_pool_size` | Mbuf pool and chain configuration |
| `dpdk_rx_desc_size`, `dpdk_tx_desc_size` | Descriptor ring sizes |
| `dpdk_frames_received` | Frames received by `DpdkSource` |
| `dpdk_segmented_frames` | Frames delivered as multi-segment mbuf chains |
| `dpdk_frames_in_flight` | Received frames still awaiting a verdict |
| `dpdk_synthetic_metadata` | Frames rebuilt without peer metadata |
| `dpdk_mbufs_in_use`, `dpdk_mbufs_free` | Current mbuf ownership |
| `dpdk_mbufs_allocated`, `dpdk_mbufs_freed` | Mbuf allocations/frees |
| `dpdk_mbuf_alloc_failures` | `MbufPool.alloc()` calls with an empty pool |
| `dpdk_rx_refilled`, `dpdk_rx_consumed` | RX descriptors refilled/consumed |
| `dpdk_tx_enqueued`, `dpdk_tx_dequeued` | TX descriptors enqueued/dequeued |
| `dpdk_tx_short_bursts`, `dpdk_tx_full_events` | Partial/full TX bursts |
| `dpdk_refill_shortfalls` | RX refill mbufs unavailable |
| `dpdk_rx_burst_packets`, `dpdk_tx_burst_packets` | Packets through port bursts |
| `dpdk_peer_offered`, `dpdk_peer_delivered`, `dpdk_peer_pending` | Frames offered/delivered/pending in the peer |
| `dpdk_peer_tx_consumed`, `dpdk_peer_tx_bytes` | TX descriptors the peer consumed and payload bytes |
| `dpdk_peer_rx_missed`, `dpdk_peer_rx_nombuf` | RX ring-full and no-mbuf delivery stalls |
| `dpdk_enforced_passed`, `dpdk_enforced_dropped` | Frames sent on TX / mbufs freed on drop |
| `dpdk_tx_full_drops` | Passed frames dropped because TX stayed full after backpressure |
| `dpdk_tx_headroom_drains` | Passed frames that drained TX headroom before enqueueing |
| `dpdk_unmatched_decisions` | Decisions with no in-flight mbuf |
| `dpdk_logged`, `dpdk_marked` | Decisions carrying log/mark flags |
| `dpdk_verdict_map_slots`, `dpdk_verdict_map_overwrites`, `dpdk_verdict_published` | Verdict shim path map configuration and publish counters (slots 0 when disabled) |
| `dpdk_verdict_invalid_decisions` | Decisions with an unknown enforcement action mapped fail-closed |
| `dpdk_verdict_fail_closed_drops` | Frames the verdict shim dropped fail-closed (sum of the next four) |
| `dpdk_verdict_missing_verdicts`, `dpdk_verdict_stale_verdicts`, `dpdk_verdict_mismatched_verdicts`, `dpdk_verdict_invalid_actions` | Fail-closed drop reasons of the verdict shim path |

## Verification

- `tests/test_dpdk.py` covers mbuf pool alloc/free bounds and stats, RX/TX
  ring refill/mark/consume and partial-burst wraparound, ring/port validation,
  peer RX-missed/no-mbuf stalls, TX capture and mbuf release, synthetic and
  duplicate-index handling, TX-full retry and fail-closed fallback, TX
  free-threshold headroom draining, unmatched
  decisions, mbuf-chain allocation/linking/read/write/free and atomic
  allocation failure, multi-segment delivery/TX/drop and oversize rejection,
  and the full pipeline against `run_live` on the CPU reference across small
  pool and ring configurations, verdict shim path parity with the direct
  sink, small-map overwrites, every shim fail-closed reason (including a
  multi-segment chain freed on fail-closed drop), invalid/unmatched
  decisions, plus CLI text/JSON/validation paths including `--mbuf-segments`
  and `--verdict-map-slots`. TX headroom draining (validation,
  drain-before-full behavior, JSON/text/Prometheus CLI, and error paths) is
  covered in `tests/test_dpdk_headroom.py`.
- `tests/test_gpu_dpdk.py` runs the same pipeline and `firebreak dpdk-replay
  --engine gpu` on the NVIDIA GeForce RTX 3090 and compares decisions, live
  metrics, DPDK counters, transmitted payloads, and mbuf ownership with the
  CPU reference, including a multi-segment jumbo-frame pipeline and CLI run
  and the verdict shim path (`--verdict-map-slots`) (8 passed on 2026-12-30,
  GPU: NVIDIA GeForce RTX 3090).

`firebreak dpdk-replay` accepts `--prometheus FILE`, `--dashboard FILE`, and
`--otlp-file FILE` to export the live-path, ingest, and `dpdk_model_metrics`
families (see [telemetry.md](telemetry.md)); `tests/test_telemetry_pipeline.py`
and `tests/test_gpu_pipeline_export.py` cover the exports on the CPU
reference and the RTX 3090.

## Follow-ups

- A real DPDK/EAL adapter on a Linux host: create the mbuf pool and port,
  configure RX/TX queues, and drive `DpdkSource`/`DpdkVerdictSink` with
  `rte_eth_rx_burst`/`rte_eth_tx_burst` instead of `DpdkPeer`.
- Multi-queue RSS ingress is modelled in `firebreak.dpdkqueue` /
  `firebreak dpdk-mq-replay`, including multi-segment mbuf chains via
  `DpdkQueuePort(max_segments=...)` and `dpdk-mq-replay --mbuf-segments N`
  (see [dpdk-multiqueue.md](dpdk-multiqueue.md)); offload flags and hardware
  RX/TX descriptor status remain open; kernel
  verdict application is modelled offline in
  `firebreak.xdpaction` / [xdp-actions.md](xdp-actions.md), and the
  single-queue sink can route decisions through it with
  `--verdict-map-slots`.
- Threaded producer/consumer execution is in `firebreak.threaded` /
  `firebreak ingest --pipeline threaded` (see
  [threaded-ingest.md](threaded-ingest.md)); feeding `DpdkSource` from a
  threaded pipeline stays compatible with the same `FrameSource` contract.
- Multi-segment mbuf chains cover jumbo frames; a larger `--mbuf-size` still
  avoids the extra segment links and pool allocations.
