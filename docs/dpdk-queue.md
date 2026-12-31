# Multi-queue DPDK RSS port model

`firebreak.dpdkqueue` extends the single-queue DPDK reference model in
[dpdk.md](dpdk.md) to the multi-queue layout a real poll-mode port uses: one
shared mbuf pool, several RX and TX descriptor rings per port, RSS (Receive
Side Scaling) steering into RX queues, and queue-affine TX for passed frames.
It plugs into the same `FrameSource` / `VerdictSink` ingest contract and is
exercised end to end by `firebreak dpdk-mq-replay`. This is a reference model,
not a DPDK/EAL application.

## RSS: Toeplitz hash and RETA

`RssConfig(num_queues=N, key=..., reta=..., reta_size=...)` holds a 40-byte
Toeplitz key (the DPDK testpmd default key unless overridden) and a RETA
redirection table of `reta_size` entries (a power of two, default 64).

- `toeplitz_hash(key, data)` computes the 32-bit Toeplitz hash: data bits are
  consumed MSB-first, and each set bit XORs the 32-bit key window starting at
  that bit position. `key` must be 40 bytes and `data` at most 36 bytes.
- `flow_hash(src_ip, dst_ip, src_port, dst_port, protocol)` hashes the IPv4
  5-tuple as 13 bytes in big-endian order: source address, destination
  address, source port, destination port, protocol. Absent ports (ICMP, later
  fragments) hash as 0.
- `queue_for_hash(h)` indexes the RETA with the low hash bits:
  `reta[h & (reta_size - 1)]`, matching DPDK's low-bit RETA indexing.
- `queue_for_frame(data)` parses the frame and returns `(rx_queue, hashed)`.
  Frames that are not parsed IPv4 (ARP, malformed, truncated) fall back to RX
  queue 0 with `hashed=False`; the peer counts them in `rss_fallbacks`.

By default the RETA spreads hash buckets round-robin across the RX queues.

## Port, peer, source, sink

- `DpdkQueuePort` owns one shared `MbufPool` plus `num_queues` `DpdkRxRing`s
  and `num_queues` `DpdkTxRing`s, each sized by `rx_desc_size` /
  `tx_desc_size` (powers of two). `tx_queue_map` maps each RX queue to the TX
  queue used for reinjection (identity by default). `refill_rx(count, queue)`
  allocates mbufs from the shared pool into one queue's empty descriptors and
  records shortfalls in `refill_shortfalls`; `rx_burst`/`tx_burst` count
  per-queue burst packets.
- `DpdkQueuePeer` simulates the multi-queue PMD/NIC side. `offer(frame)`
  steers each frame to its RSS RX queue and counts `steered[queue]` (and
  `rss_fallbacks` for fallback frames). `deliver()` round-robins over RX
  queues with pending frames, taking an empty descriptor on that queue
  (refilling it from the shared pool when needed), writing the payload, and
  marking it ready. A queue whose RX ring is full counts `rx_missed` for that
  queue without blocking the other queues; an exhausted shared pool counts
  `rx_nombuf` once and stops delivery. `poll_tx()` drains TX descriptors
  round-robin across TX queues (or one queue with `queue=`) and frees their
  mbufs; with `capture_tx=True` it records payloads in `captured_tx` and
  `captured_tx_by_queue`.
- `DpdkQueueSource` implements `FrameSource`. Each `receive(max_frames)` calls
  `peer.poll_tx()` then `peer.deliver()`, then pulls ready descriptors one at a
  time from the RX queues in round-robin order until `max_frames` or every
  queue is empty. In-flight ownership is recorded per frame index as
  `(mbuf, length, rx_queue)`. `exhausted` means no pending frames and no ready
  descriptors on any RX queue. Like `DpdkSource`, frames delivered without
  replay metadata get synthetic indexes and increment `synthetic_metadata`,
  and duplicate in-flight frame indexes raise `ValueError`.
- `DpdkQueueVerdictSink` implements fail-closed `VerdictSink` with
  queue-affine TX. A `pass` decision bursts the mbuf onto
  `tx_queue_map[rx_queue]`; if that TX ring is full, queued TX descriptors are
  drained through the peer (freeing their mbufs) and the burst is retried once;
  if it still cannot be enqueued the mbuf is freed and counted in
  `tx_full_drops`. A `drop` decision frees the mbuf immediately. A decision
  with no in-flight mbuf counts `unmatched_decisions`.

`pump_dpdk(loop, source)` from `firebreak.dpdk` drives the whole loop until
`source.exhausted` and drains TX, so the shared pool returns to all-free.
Because frames are pulled round-robin across RX queues, decision order can
differ from pcap arrival order (per-queue order is preserved); frame indexes
still identify each decision.

## Per-queue statistics

`dpdk_mq_queue_stats(port, peer, source, sink)` returns one entry per RX queue
with `queue`, mapped `tx_queue`, `steered`, `received`, `transmitted`,
`dropped`, `tx_full_drops`, `rx_ready`/`rx_refilled`/`rx_consumed`,
`rx_burst_packets`, `peer_delivered`, `rx_missed`, and the mapped TX ring's
`tx_enqueued`/`tx_dequeued`/`tx_short_bursts`/`tx_full_events`,
`tx_burst_packets`, and `peer_tx_consumed`. `dpdk_mq_metrics` flattens these
into:

| Metric | Meaning |
| --- | --- |
| `dpdk_mq_num_queues`, `dpdk_mq_reta_size`, `dpdk_mq_mbuf_size`, `dpdk_mq_pool_size`, `dpdk_mq_rx_desc_size`, `dpdk_mq_tx_desc_size` | Model configuration |
| `dpdk_mq_frames_received`, `dpdk_mq_frames_in_flight`, `dpdk_mq_synthetic_metadata` | Frames pulled from RX, held in flight, and rebuilt without metadata |
| `dpdk_mq_mbufs_in_use`, `dpdk_mq_mbufs_free`, `dpdk_mq_mbufs_allocated`, `dpdk_mq_mbufs_freed`, `dpdk_mq_mbuf_alloc_failures` | Shared pool ownership counters |
| `dpdk_mq_refill_shortfalls` | RX descriptors requested but not refilled because the pool was dry |
| `dpdk_mq_peer_offered`, `dpdk_mq_peer_delivered`, `dpdk_mq_peer_pending` | Frames offered/delivered/pending in the peer |
| `dpdk_mq_peer_tx_consumed`, `dpdk_mq_peer_tx_bytes` | TX descriptors consumed and payload bytes |
| `dpdk_mq_peer_rx_missed`, `dpdk_mq_peer_rx_nombuf` | Per-queue RX ring-full stalls (total) and shared-pool exhaustion |
| `dpdk_mq_rss_fallbacks` | Non-IPv4/unparsed frames steered to RX queue 0 |
| `dpdk_mq_enforced_passed`, `dpdk_mq_enforced_dropped` | Frames sent on their mapped TX queue / mbufs freed on drop |
| `dpdk_mq_tx_full_drops` | Passed frames dropped because the mapped TX queue stayed full |
| `dpdk_mq_unmatched_decisions`, `dpdk_mq_logged`, `dpdk_mq_marked` | Decisions with no in-flight mbuf, and log/mark flag counts |
| `dpdk_mq_per_queue` | List of per-RX-queue entries from `dpdk_mq_queue_stats` |

## CLI

```powershell
python -m firebreak dpdk-mq-replay --rules path\to\rules.yaml --num-queues 2 --reta-size 64 path\to\trace.pcap
python -m firebreak dpdk-mq-replay --engine gpu --rules path\to\rules.yaml --json path\to\trace.pcap
```

Flags: `--rules`, `--engine cpu|gpu`, `--batch-size`, `--ring-capacity`,
`--max-inflight`, `--quarantine-after`, `--num-queues` (default 2),
`--reta-size` (default 64, power of two), `--mbuf-size` (2048), `--pool-size`
(256), `--rx-desc-size` (64, power of two), `--tx-desc-size` (64, power of
two), `--threads` (CUDA threads per block for `--engine gpu`), and `--json`.
Text output prints live decisions, live metrics (with the GPU name when
`--engine gpu` runs on a CUDA device), the ingest ring line, a `DPDK-MQ:`
total line, and one `DPDK-MQ queue <rx> -> tx <tx>:` line per RX queue. JSON
output emits one document with the engine, GPU name, configuration, every
`dpdk_mq_*` counter including `dpdk_mq_per_queue`, ingest ring metrics, live
metrics, and all decisions. Invalid configuration (non-power-of-two ring or
RETA size, RETA or TX-map entries out of range, frames larger than the mbuf)
exits with status 2; unreadable rules/pcap files exit with status 1.

## Verification

- `tests/test_dpdkqueue.py` covers the Toeplitz hash vectors and validation,
  RETA low-bit indexing and defaults, IPv4 hashing vs. non-IPv4/unparsed
  fallback to queue 0, port/queue/RETA/TX-map validation and shared-pool
  refills, RSS steering and per-queue delivery, round-robin pulling across RX
  queues, per-queue RX-ring stalls, shared-pool exhaustion and recovery,
  synthetic metadata and duplicate-index handling, queue-affine TX (including
  a swapped `tx_queue_map`), TX-full drain-and-retry and fail-closed drop with
  mbuf free, per-queue TX isolation, and the full pipeline against `run_live`
  across small shared-pool/ring configurations, plus CLI text/JSON/error
  paths.
- `tests/test_gpu_dpdkqueue.py` runs the same pipeline and
  `firebreak dpdk-mq-replay --engine gpu` on the NVIDIA GeForce RTX 3090 and
  compares decisions, live metrics, per-queue DPDK metrics, payloads per TX
  queue, and mbuf ownership with the CPU reference.

## Follow-ups

- A real DPDK/EAL adapter: configure multiple RX/TX queues per port, set the
  RSS key and RETA with `rte_eth_dev_rss_hash_update` /
  `rte_eth_dev_rss_reta_update`, and drive one `DpdkQueueSource` per queue
  with `rte_eth_rx_burst` / `rte_eth_tx_burst`.
- Telemetry export (`--prometheus`/`--dashboard`/`--otlp-file`) for the
  `dpdk_mq_*` counters, and hardware RSS offloads / flow directives that
  override the Toeplitz RETA.
- Multi-segment mbufs and jumbo frames; kernel verdict application is
  modelled offline in `firebreak.xdpaction` / [xdp-actions.md](xdp-actions.md).
