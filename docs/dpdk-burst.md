# DPDK runtime burst path (`firebreak.dpdkburst`)

Phase 4 ("Add AF_XDP or DPDK ingestion") brings the DPDK story past offline
port bring-up: after `firebreak.dpdkexec` starts a modelled ethdev port, the
same `DpdkRuntime` boundary now exposes the per-packet calls a real PMD uses
-- `rte_eth_rx_burst`, `rte_eth_tx_burst`, TX completion drain, and
`rte_pktmbuf_free` -- and `firebreak.dpdkburst` wires those calls into the
ingestion contract (`FrameSource` -> `IngestLoop` / `LivePath` ->
`VerdictSink`).

## Runtime boundary (`firebreak.dpdkexec`)

`DpdkRuntime` adds six methods:

- `eth_rx_burst(port_id, queue_id, nb_pkts) -> list[DpdkBurstPacket]`:
  returns up to `nb_pkts` frames from one RX queue. Each `DpdkBurstPacket`
  carries an opaque runtime `handle`, the frame `index`, payload `data`,
  timestamps/`orig_len`, and the RX queue is implied by the call. In the
  simulated runtime it first drains completed TX and delivers pending
  offered frames (RSS-steered, with multi-segment mbufs when configured).
- `eth_tx_burst(port_id, queue_id, handles) -> int`: enqueues in-flight
  handles on a TX queue and returns how many the ring accepted (0 on a full
  ring, partial counts for short bursts). Accepted handles are consumed;
  unaccepted handles stay owned by the caller. Duplicate, foreign, or
  already-consumed handles raise `DpdkRuntimeError(EINVAL)`.
- `eth_tx_drain(port_id) -> int`: completes queued TX, freeing its mbufs and
  returning how many frames were consumed.
- `pktmbuf_free(handles) -> int`: releases in-flight handles (whole mbuf
  chains) on drop or fail-closed paths.
- `eth_rx_pending(port_id) -> int`: pending + RX-ring-ready frames, used by
  the replay source as `exhausted`.
- `eth_burst_metrics(port_id) -> dict[str, int]`: port configuration, peer,
  pool, ring, burst, and handle-ownership counters.

`SimulatedDpdkRuntime` builds the burst data plane on `eth_dev_start` from
the plan's mempool and queue configuration: mbuf payload capacity is
`data_room_size - 128` (headroom), pool size is the mempool's `num_mbufs`,
rings use each queue's configured descriptor size, RSS uses
`DpdkRss` with the port's key or the default key, and `max_segments`
(`SimulatedDpdkRuntime(..., max_segments=N)` / `--mbuf-segments N`) sets
the single-mbuf capacity or jumbo chain limit. `offer_rx_frame(port_id,
frame)` is a simulation-only injection helper; frames larger than
`mbuf_size * max_segments` fail with `EINVAL` (exit 2 in the CLI).
`eth_dev_stop` discards the burst state and invalidates in-flight handles
(they are counted as `stale_handles`, and later TX/free calls are
fail-closed `EINVAL` errors). Ports not started, wrong queue ids, bad
handle types or duplicates, and oversized frames all raise
`DpdkRuntimeError`; `rte_eth_rx_burst`, `rte_eth_tx_burst`, and
`rte_pktmbuf_free` are also accepted by `--fault OP[:ERRNO]`.

## Source, sink, and pump (`firebreak.dpdkburst`)

`DpdkBurstSource(runtime, port_id, rx_queues=N)` implements `FrameSource`.
Each `receive(max_frames)` polls RX queues round-robin through
`runtime.eth_rx_burst(port_id, queue, remaining)`, advancing past the last
queue that returned frames, and records each in-flight frame as
`(rx_queue, handle, length)` keyed by frame index (duplicate indexes fail
closed with `ValueError`). `exhausted` is
`runtime.eth_rx_pending(port_id) == 0`; `take_in_flight(index)` hands the
entry to the sink.

`DpdkBurstVerdictSink(source, tx_queues=N)` implements `VerdictSink`:

- `pass`: lets the live path's grading choose, then bursts the handle on
the queue-affine TX queue `rx_queue % tx_queues`. If the ring returns 0
accepted, it drains completed TX via `eth_tx_drain` and retries the same
handle once. A still-full ring frees the handle fail-closed and counts
`tx_full_drops`; any runtime error frees it and counts
`tx_error_drops` + `runtime_errors`.
- `drop`: frees the handle with `pktmbuf_free` and counts
`enforced_dropped`.
- Decisive log/mark flags increment `logged`/`marked` after enforcement.
- Decisions with no in-flight frame are closed and counted in
`unmatched_decisions`; free failures count `free_errors`.

`pump_dpdk_burst(loop, source)` runs `IngestLoop` until the runtime reports
no pending frames, restarting when `loop.run()` returns with frames still
in flight (pool pressure) and stopping if a pass neither receives a frame
nor releases an in-flight frame; it finally drains completed TX so every
transmitted mbuf returns to the pool. `dpdk_burst_metrics(runtime, source,
sink)` flattens the port configuration, runtime, source, and sink counters
under `dpdk_burst_*` keys (per-queue transmit/drop arrays stay on the sink
for tests/tools).

## CLI

```
firebreak dpdk-burst --rules rules.yaml [--engine cpu|gpu] \
  --pcap sample.pcap [--port 0] [--rx-queues 2] [--tx-queues 2] \
  [--rx-desc 64] [--tx-desc 64] [--mbufs 32] [--mbuf-cache 0] \
  [--data-room 2304] [--mbuf-segments 1] [--rss --rss-hash tcp-ipv4,udp-ipv4] \
  [--batch-size 256] [--ring-capacity 1024] [--max-inflight 4] \
  [--quarantine-after N] [--threads 256] [--fault OP[:ERRNO]] [--json] \
  [--prometheus FILE] [--dashboard FILE] [--otlp-file FILE] [--serve]
```

The command builds the same `DpdkInitPlan` as `firebreak dpdk-exec`, runs
bring-up against `SimulatedDpdkRuntime` (deriving the simulated port
count from the plan unless `--avail-ports` is given), offers every pcap
frame to the started port, and pumps `LivePath` through the burst source
and sink. Text output keeps the decision lines, live metrics, ingest ring
line, and adds `DPDK-BURST: port N: ...`; `--json` emits `engine`, `gpu`,
`pcap`, `rules`, `batch_size`, all `dpdk_burst_*`, ingest and live
metrics, and the decisions. Telemetry exports the live, ingest, and
`dpdk_burst_model_metrics` families with the `cpu-live`/`gpu-live` engine
label. Exit codes: `0` success, `2` invalid input/plan/fault or oversized
frame, `1` runtime/bring-up/teardown failure from `--fault` or teardown.

## Tests

- `tests/test_dpdkburst.py` (9 tests): runtime burst round-trip with
  metadata/handle/pool invariants; validation and stop invalidating
  handles; multi-segment jumbo frames and runtime argument checks; source
  and sink end-to-end parity with the `DpdkQueueSource` /
  `DpdkQueueVerdictSink` model (decisions, live/ingest metrics, transmitted
  bytes, captured payloads, RSS steering); telemetry spec coverage and
  fail-closed paths (TX full, TX error, free error, unmatched, log/mark);
  source constructor/duplicate-index validation; CLI JSON/text/Prometheus
  parity against `firebreak ingest` plus error paths including
  `--mbuf-segments` jumbo replay.
- `tests/test_gpu_dpdkburst.py` (5 tests, RTX 3090): GPU-vs-CPU burst
  pipeline parity (decisions, generation, captured TX payloads, live and
  burst metrics), CLI JSON/text parity with the `gpu-live` label, jumbo
  multi-segment frames, and GPU-unavailable error handling. Last run on
  2026-12-31 on NVIDIA GeForce RTX 3090 (CUDA 12.6 Numba toolchain):
  5 passed. CPU suite: 9 passed. Full suite and `flake8 firebreak tests`
  are run before pushing.

## Limits and follow-ups

- The burst runtime is the in-process simulated runtime; a real Linux
  `libdpdk` ctypes runtime implementing `DpdkRuntime` (including the six
  burst methods) remains the follow-up. No AF_XDP/DPDK hardware, kernel
  bypass, or real NIC transmit is involved yet.
- The simulated TX path captures and frees payloads in process; a real
  runtime will need descriptor-status handling and PMD queue/offload
  configuration (hardware VLAN/RSS/checksum offloads) beyond this model.
- A live (blocking) adapter loop instead of pcap replay, sharded verdict
  maps for the burst sink, and `rte_eth_dev_info` capability probes remain
  open. Verdict-map/DPDK adapter work from `dpdk-mq-replay` is separate
  from this runtime boundary.
