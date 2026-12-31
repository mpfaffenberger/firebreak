# DPDK ingestion model: mempool and RX/TX burst ports (Phase 4)

Phase 4's next unchecked item is AF_XDP or DPDK ingestion. `firebreak.xdp`
models the AF_XDP socket side; `firebreak.dpdk` models the DPDK side in
platform-independent Python: a fixed-size mbuf pool, RX/TX descriptor rings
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

`DpdkPort(mbuf_size=2048, pool_size=256, rx_desc_size=64, tx_desc_size=64)`
pairs one `MbufPool` with an RX ring and a TX ring.

- `refill_rx(count)` allocates up to `count` pool mbufs into empty RX
  descriptors (the PMD refill path); a request that cannot be satisfied from
  an empty pool increments `refill_shortfalls`.
- `rx_burst(max_packets)` returns up to that many ready RX descriptors,
  matching `rte_eth_rx_burst`.
- `tx_burst(descriptors)` validates that every mbuf is allocated and the
  length fits, then enqueues the prefix that fits and returns the accepted
  count.

`DpdkPeer(port, frames, capture_tx=False)` simulates the NIC/PMD side. Offered
frames wait until `deliver(max_frames=None)` can refill an RX descriptor, write
the payload into its mbuf, and mark it ready. If the RX ring is full of ready
descriptors, `deliver` increments `rx_missed` and stops; if the mempool is dry,
it increments `rx_nombuf` and stops without dropping the pending frame. Replay
metadata (frame index, timestamps) is keyed by mbuf index so `DpdkSource` can
rebuild the original `RawFrame`; without metadata it builds a synthetic frame
and counts `dpdk_synthetic_metadata`. Frames larger than `mbuf_size` are
rejected by `offer` with `ValueError`. `poll_tx(max_frames=None)` consumes TX
descriptors, records transmitted payloads when `capture_tx` is set, and frees
each mbuf back to the pool.

## Ingest adapter and fail-closed sink

`DpdkSource(port, peer)` implements `firebreak.ingest.FrameSource`. Each
`receive(max_frames)` call pumps the peer (drain TX descriptors, freeing their
mbufs, then deliver pending frames into RX), takes up to `max_frames`
descriptors with `rx_burst`, copies payload bytes out of the pool, and records
`(mbuf, length)` ownership per in-flight frame index. Duplicate in-flight
indexes raise `ValueError`. `exhausted` is true once the peer has no pending
frames and RX has no ready descriptors. When in-flight frames hold every mbuf,
`receive` returns `[]` while not exhausted; the caller runs `IngestLoop` again
after the live path drains.

`DpdkVerdictSink(source)` implements `firebreak.ingest.VerdictSink`:

- `pass`: burst the frame onto TX for reinjection.
- `drop`: free the mbuf immediately.
- TX ring full: backpressure first. The sink drains queued TX descriptors
  through the peer (freeing their mbufs) and retries the burst once.
- Still full: fail closed. The mbuf is freed and the decision is counted in
  `tx_full_drops`; it is never transmitted.
- Decisions whose frame index is not in flight are counted in
  `unmatched_decisions` and closed; `dpdk_logged`/`dpdk_marked` count log/mark
  flags.

`pump_dpdk(loop, source)` runs `IngestLoop.run()` until the source is
exhausted, repeating after temporary mbuf starvation, then drains queued TX
descriptors so every transmitted mbuf returns to the pool. After shutdown all
mbufs are free: `dpdk_mbufs_in_use == 0`, RX and TX rings are empty, and
`allocated == freed`.

## CLI

```
firebreak dpdk-replay --rules RULES.yaml [--engine cpu|gpu] [--batch-size N]
    [--ring-capacity N] [--max-inflight N] [--quarantine-after N]
    [--mbuf-size N] [--pool-size N]
    [--rx-desc-size N] [--tx-desc-size N] [--threads N] [--json]
    [--serve [HOST:]PORT [--serve-seconds N]] PCAP
```

Defaults: `--engine cpu`, `--batch-size 256`, `--ring-capacity 1024`,
`--max-inflight 4`, `--quarantine-after` disabled, `--mbuf-size 2048`,
`--pool-size 256`,
`--rx-desc-size 64`, `--tx-desc-size 64`, `--threads 256`. Descriptor sizes
must be powers of two; all sizes/counts must be positive. The CLI loads the
pcap into a `DpdkPeer`, runs `DpdkSource -> IngestRing -> LivePath ->
DpdkVerdictSink`, and prints the same decision lines and live metrics as
`firebreak live-apply`, the ingest ring line, then a DPDK line:

```
DPDK: 5 received, 3 transmitted, 2 dropped, 0 tx-full drops, 0 of 8 x 256-byte mbufs in use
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
invalid ring/pool/mbuf settings, a frame larger than the mbuf, GPU
unavailable, or usage error.

## Metrics

`dpdk_metrics(port, peer, source, sink)` flattens the model counters:

| Key | Meaning |
| --- | --- |
| `dpdk_mbuf_size`, `dpdk_pool_size` | Mbuf pool configuration |
| `dpdk_rx_desc_size`, `dpdk_tx_desc_size` | Descriptor ring sizes |
| `dpdk_frames_received` | Frames received by `DpdkSource` |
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
| `dpdk_unmatched_decisions` | Decisions with no in-flight mbuf |
| `dpdk_logged`, `dpdk_marked` | Decisions carrying log/mark flags |

## Verification

- `tests/test_dpdk.py` covers mbuf pool alloc/free bounds and stats, RX/TX
  ring refill/mark/consume and partial-burst wraparound, ring/port validation,
  peer RX-missed/no-mbuf stalls, TX capture and mbuf release, synthetic and
  duplicate-index handling, TX-full retry and fail-closed fallback, unmatched
  decisions, and the full pipeline against `run_live` on the CPU reference
  across small pool and ring configurations, plus CLI text/JSON/error paths.
- `tests/test_gpu_dpdk.py` runs the same pipeline and `firebreak dpdk-replay
  --engine gpu` on the NVIDIA GeForce RTX 3090 and compares decisions, live
  metrics, DPDK counters, transmitted payloads, and mbuf ownership with the
  CPU reference.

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
  `firebreak dpdk-mq-replay` (see [dpdk-multiqueue.md](dpdk-multiqueue.md));
  multi-segment mbufs, offload flags, and hardware RX/TX descriptor status
  remain open; kernel verdict application is modelled offline in
  `firebreak.xdpaction` / [xdp-actions.md](xdp-actions.md).
- Threaded producer/consumer execution is in `firebreak.threaded` /
  `firebreak ingest --pipeline threaded` (see
  [threaded-ingest.md](threaded-ingest.md)); feeding `DpdkSource` from a
  threaded pipeline stays compatible with the same `FrameSource` contract.
- Jumbo frames via larger `--mbuf-size`.
