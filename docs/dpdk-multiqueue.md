# DPDK multi-queue RSS port model

`firebreak.dpdkqueue` extends the single-ring DPDK reference model in
`firebreak.dpdk` to a port with multiple RX and TX queues. It is a
platform-independent reference model: it makes no DPDK/EAL calls and touches no
real NIC queues, but it makes the queue-level semantics explicit and testable
against the CPU reference and the RTX 3090 GPU engine.

The matching CLI is `firebreak dpdk-mq-replay`.

## RSS and RETA

`DpdkRss(queues, key=..., reta=...)` selects an RX queue per frame:

- `key` is a 40-byte RSS key. The default is DPDK's sample/testpmd key
  (`0x6d5a` repeated 20 times).
- `toeplitz_hash(key, data)` implements the 32-bit Toeplitz hash over the key
  bit matrix in network byte order.
- Parsed IPv4 frames hash a 13-byte input: source IPv4 (4), destination IPv4
  (4), source port (2, big-endian), destination port (2, big-endian), and IP
  protocol (1). Missing ports (ICMP, other protocols) are encoded as 0.
- The low `log2(len(reta))` bits of the hash index the redirection table
  (`reta`). The default RETA has 128 entries and assigns bucket `i` to RX
  queue `i % queues`; custom RETAs must be non-empty, power-of-two length, and
  contain only valid RX queue indexes.
- Non-IPv4 or unparsed frames fall back to RX queue 0 and increment
  `fallbacks`; parsed IPv4 frames increment `steered`. Both counters are
  reported as `dpdk_mq_rss_steered` and `dpdk_mq_rss_fallbacks`.

## Port, peer, source, and sink

- `DpdkQueuePort(mbuf_size, pool_size, rx_queues, rx_desc_size, tx_queues, tx_desc_size, max_segments=1)`
  owns one shared `MbufPool` and per-queue `DpdkRxRing`/`DpdkTxRing` lists.
  `refill_rx(queue, count)` draws from the shared pool and records
  `refill_shortfalls[queue]`; `rx_burst(queue, max_packets)` consumes ready RX
  descriptors; `tx_burst(queue, descriptors)` validates ownership, chain length
  (`max_segments`), and length against the chain capacity, and returns how many
  descriptors fit. RX queue `q` maps to TX queue `q % tx_queues`
  (`tx_queue_for_rx`). `max_segments` (default 1) caps how many mbufs a frame
  may chain, so `max_frame_bytes = mbuf_size * max_segments`.
- `DpdkQueuePeer(port, frames, rss=..., capture_tx=...)` simulates the NIC/PMD.
  Frames are hashed once when offered and queued for their RX queue; a frame
  larger than `max_frame_bytes` is rejected with `ValueError`. `deliver` moves
  the head pending frame into its RX ring when a descriptor and an mbuf are
  available; a full RX queue counts `rx_missed[queue]` and a dry pool counts
  `rx_nombuf[queue]`, leaving that frame pending (head-of-line blocking, like a
  stopped queue). Frames spanning more than one mbuf allocate and link extra
  tail segments from the shared pool, write the payload across the chain, and
  increment `segmented_frames` and `segmented_frames_by_queue[queue]`; a chain
  allocation shortfall counts `rx_nombuf[queue]` and leaves the frame pending.
  `poll_tx` drains TX queues round-robin, captures payloads when requested,
  reads and frees whole transmitted mbuf chains, and records per-queue TX
  traffic.
- `DpdkQueueSource` implements the ingest `FrameSource` contract. Each
  `receive(max_frames)` drains TX, delivers pending frames, then bursts ready
  descriptors round-robin across RX queues; payloads are read across mbuf
  chains. In-flight ownership is tracked as `(rx_queue, mbuf, length)` per frame
  index (the head mbuf identifies the chain). `exhausted` means no frame is
  pending and every RX queue is empty. Frames received can arrive in RX poll
  order, which is not necessarily pcap order once more than one RX queue is in
  use.
- `DpdkQueueVerdictSink` implements `VerdictSink` with queue affinity. A `pass`
  decision attempts a TX burst on the RX queue's mapped TX queue; if that TX
  ring is full it drains queued TX descriptors through the peer and retries
  once, then frees the whole mbuf chain fail-closed and increments
  `tx_full_drops` if still blocked. With `tx_free_thresh` (default 0,
  disabled) a passed frame that finds at most that many free slots on its
  TX ring first drains queued TX descriptors through the peer and increments
  `tx_headroom_drains` (`dpdk_mq_tx_headroom_drains`), keeping TX headroom.
  A `drop` decision frees the whole mbuf chain
  immediately. Decisions with no in-flight frame are closed and counted as
  `unmatched_decisions`. An optional sharded `verdict_map`
  (`xdpaction.ShardedVerdictMap`, one shard per RX queue) with an
  optional `shim` (`xdpaction.ShardedActionShim`) and `generation`
  publishes each matched decision into its RX queue's shard and
  enforces the sharded shim result instead; every shim fail-closed
  reason frees the mbuf chain with the log flag and never the mark
  flag, exposed as `dpdk_mq_verdict_*` counters (zeros when disabled).
  See [xdp-actions.md](xdp-actions.md).
- `pump_dpdk_queues(loop, source)` runs `IngestLoop` until the source is
  exhausted and then drains every TX queue so all mbufs return to the pool.

`dpdk_queue_metrics(port, peer, source, sink)` flattens configuration and
counters as `dpdk_mq_*` keys, including `dpdk_mq_mbuf_segments` (the port's
`max_segments`) and `dpdk_mq_segmented_frames`; `queue_metrics(port, peer,
source)` returns per-RX-queue and per-TX-queue dictionaries for reports and
JSON output, with a per-RX-queue `segmented` counter.

Multi-segment chains let jumbo frames traverse the RSS multi-queue path
without copying: each frame holds one mbuf per `mbuf_size` chunk from the
shared pool, so pool and ring pressure scale with frame size. With the
default `max_segments=1` the model's behavior is unchanged.

## CLI

```powershell
firebreak dpdk-mq-replay --rules rules.yaml \
  --rx-queues 4 --tx-queues 2 --rx-desc-size 64 --tx-desc-size 64 \
  --mbuf-size 2048 --pool-size 256 sample.pcap
firebreak dpdk-mq-replay --rules rules.yaml \
  --mbuf-size 512 --mbuf-segments 3 --pool-size 256 jumbo.pcap
firebreak dpdk-mq-replay --rules rules.yaml --engine gpu --json sample.pcap
firebreak dpdk-mq-replay --rules rules.yaml --verdict-map-slots 64 sample.pcap
firebreak dpdk-mq-replay --rules rules.yaml \
  --tx-desc-size 64 --tx-free-thresh 8 sample.pcap
```

The command shares `--batch-size`, `--ring-capacity`, `--max-inflight`,
`--quarantine-after`, `--threads`, and `--engine cpu|gpu` with the other replay
commands, and `--mbuf-segments N` (default 1) sets the port's `max_segments`.
`--tx-free-thresh N` (default 0; must be smaller than the TX ring size)
drains queued TX descriptors before enqueueing a passed frame whenever its
queue-affine TX ring has at most `N` free slots.
Text output prints decisions, live-path metrics, the ingest ring line,
and a `DPDK-MQ:` summary such as:

```
DPDK-MQ: 5 received, 3 transmitted, 2 dropped, 0 tx-full drops, 0 of 8 x 256-byte mbufs in use, 2 RX / 2 TX queues, 1 RSS fallbacks
```

When any frame was delivered as a multi-segment chain, the line ends with
`, N segmented`; when TX headroom draining ran, it ends with
`, N tx headroom drains`:

```
DPDK-MQ: 2 received, 1 transmitted, 1 dropped, 0 tx-full drops, 0 of 12 x 64-byte mbufs in use, 2 RX / 2 TX queues, 0 RSS fallbacks, 2 segmented
```

`--json` emits one document with the engine/GPU name, replay settings, every
`dpdk_mq_*` metric, ingest and live-path metrics, `queues` (`rx` and `tx`
per-queue counter lists), and the decisions. Decisions can be in RX poll order,
so compare by `index` rather than position.

`--verdict-map-slots N` enables per-RX-queue sharded verdict maps with N
slots per shard (`ShardedVerdictMap`, `ShardedActionShim`); by default the
path is disabled and every `dpdk_mq_verdict_*` counter is 0. Text output
then prints a `Sharded verdict map:` line after the `DPDK-MQ:` line:

```
Sharded verdict map: 2 shards x 64 slots, 5 published, 0 overwrites, 0 invalid decisions, 0 fail-closed drops (0 missing, 0 stale, 0 mismatched, 0 invalid actions, 0 missing shards)
```

The `dpdk_mq_verdict_*` counters (`shards`, `slots_per_shard`,
`map_slots`, `published`, `map_overwrites`, `invalid_decisions`,
`fail_closed_drops`, `missing_verdicts`, `stale_verdicts`,
`mismatched_verdicts`, `invalid_actions`, `missing_shards`) are included in
`--json` and exported as `firebreak_dpdk_mq_verdict_*` through
`dpdk_queue_model_metrics` and `--prometheus`/`--dashboard`/`--otlp-file`.

The command also takes `--prometheus FILE`, `--dashboard FILE`,
`--otlp-file FILE`, and `--serve [HOST:]PORT [--serve-seconds N]` and writes
or serves the live-path, ingest, and `dpdk_queue_model_metrics`
(`firebreak_dpdk_mq_*`) samples labeled with the classifier engine in one
export, like the other pipeline commands; see [telemetry.md](telemetry.md).
With `--serve` the same combined samples are served over HTTP on `/metrics`,
`/`, `/dashboard`, and `/healthz`, and the scrape URL is printed to stderr so
`--json` stdout stays one JSON document.

## Tests and limits

- `tests/test_dpdkqueue.py` covers Toeplitz hashing and RETA validation,
  RSS fallback steering, shared-pool refill shortfalls, per-queue RX stalls,
  dry-pool stalls, round-robin RX bursts, synthetic metadata, queue-affine TX,
  TX-full drain/retry and fail-closed drops, unmatched decisions, shutdown
  ownership, multi-segment chains (capacity validation, shared-pool chain
  allocation, jumbo delivery/read/TX round-trip, pool exhaustion mid-chain,
  chain freeing on drop and TX-full, jumbo pipeline parity with `run_live`,
  and `--mbuf-segments` CLI text/JSON/error paths), TX free-threshold
  headroom draining (validation, drain-before-full behavior, JSON/text/
  Prometheus CLI, and error paths in `tests/test_dpdk_headroom.py`),
  sharded per-RX-queue
  verdict maps (parity with the plain sink, one-slot overwrite counting,
  shim fail-closed enforcement, invalid/unmatched decisions, wiring
  validation, and `--verdict-map-slots` CLI text/JSON/Prometheus/error
  paths), and the CLI text/JSON/error paths on the CPU reference;
  `tests/test_telemetry_pipeline.py` covers `dpdk_queue_model_metrics`,
  CLI Prometheus/dashboard/OTLP exports, and export error paths;
  `tests/test_pipeline_serve.py` covers `dpdk-mq-replay --serve` (flag
  validation, bind errors, combined `firebreak_dpdk_mq_*` scrape, clean
  `--json` stdout, `--prometheus` parity, and ephemeral-port CLI).
- `tests/test_gpu_dpdkqueue.py` runs the same stack and CLI on the RTX 3090
  with the GPU engine and checks decisions, queue counters, transmitted
  payloads, and mbuf ownership match the CPU reference, including
  multi-segment jumbo frames, `--mbuf-segments` CLI parity, and sharded
  verdict-map enforcement (8 passed on 2026-12-31, GPU: NVIDIA GeForce
  RTX 3090), and
  `tests/test_gpu_pipeline_export.py`
  checks GPU/CPU export parity for the `firebreak_dpdk_mq_*` family, and
  `tests/test_gpu_pipeline_serve.py` covers `dpdk-mq-replay --engine gpu
  --serve` with the `gpu-live` label, `firebreak_live_gpu_info`, and clean
  `--json` stdout.
- The offline direct pump adapter over this port is
  `firebreak.dpdkadapter` / `firebreak dpdk-adapter` (see
  [dpdk-adapter.md](dpdk-adapter.md)): `DpdkPumpAdapter` drives
  `LivePath` over `DpdkQueueSource`/`DpdkQueueVerdictSink` with staged
  reloads at batch boundaries, backpressure retry, stall detection, and
  `dpdk_adapter_*` telemetry; `tests/test_dpdkadapter.py` and
  `tests/test_gpu_dpdkadapter.py` cover CPU and RTX 3090 runs.
- Still open: a real DPDK/EAL adapter with real queues, hardware
  offload/descriptor-status flags, and this model
  (`dpdk_model_metrics` does not yet include `dpdk_mq_*`). Programming a
  real NIC's redirection table is planned in [dpdk-reta.md](dpdk-reta.md).
  The post-bring-up runtime burst boundary (`rte_eth_rx_burst` /
  `rte_eth_tx_burst`) is implemented in `firebreak.dpdkburst` / `firebreak
  dpdk-burst` over the simulated runtime; see [dpdk-burst.md](dpdk-burst.md).
