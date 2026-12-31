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

- `DpdkQueuePort(mbuf_size, pool_size, rx_queues, rx_desc_size, tx_queues, tx_desc_size)`
  owns one shared `MbufPool` and per-queue `DpdkRxRing`/`DpdkTxRing` lists.
  `refill_rx(queue, count)` draws from the shared pool and records
  `refill_shortfalls[queue]`; `rx_burst(queue, max_packets)` consumes ready RX
  descriptors; `tx_burst(queue, descriptors)` validates ownership and returns
  how many descriptors fit. RX queue `q` maps to TX queue
  `q % tx_queues` (`tx_queue_for_rx`).
- `DpdkQueuePeer(port, frames, rss=..., capture_tx=...)` simulates the NIC/PMD.
  Frames are hashed once when offered and queued for their RX queue. `deliver`
  moves the head pending frame into its RX ring when a descriptor and an mbuf
  are available; a full RX queue counts `rx_missed[queue]` and a dry pool counts
  `rx_nombuf[queue]`, leaving that frame pending (head-of-line blocking, like a
  stopped queue). `poll_tx` drains TX queues round-robin, captures payloads when
  requested, frees transmitted mbufs, and records per-queue TX traffic.
- `DpdkQueueSource` implements the ingest `FrameSource` contract. Each
  `receive(max_frames)` drains TX, delivers pending frames, then bursts ready
  descriptors round-robin across RX queues. In-flight ownership is tracked as
  `(rx_queue, mbuf, length)` per frame index. `exhausted` means no frame is
  pending and every RX queue is empty. Frames received can arrive in RX poll
  order, which is not necessarily pcap order once more than one RX queue is in
  use.
- `DpdkQueueVerdictSink` implements `VerdictSink` with queue affinity. A `pass`
  decision attempts a TX burst on the RX queue's mapped TX queue; if that TX
  ring is full it drains queued TX descriptors through the peer and retries
  once, then frees the mbuf fail-closed and increments `tx_full_drops` if still
  blocked. A `drop` decision frees the mbuf immediately. Decisions with no
  in-flight frame are closed and counted as `unmatched_decisions`.
- `pump_dpdk_queues(loop, source)` runs `IngestLoop` until the source is
  exhausted and then drains every TX queue so all mbufs return to the pool.

`dpdk_queue_metrics(port, peer, source, sink)` flattens configuration and
counters as `dpdk_mq_*` keys; `queue_metrics(port, peer, source)` returns
per-RX-queue and per-TX-queue dictionaries for reports and JSON output.

## CLI

```powershell
firebreak dpdk-mq-replay --rules rules.yaml \
  --rx-queues 4 --tx-queues 2 --rx-desc-size 64 --tx-desc-size 64 \
  --mbuf-size 2048 --pool-size 256 sample.pcap
firebreak dpdk-mq-replay --rules rules.yaml --engine gpu --json sample.pcap
```

The command shares `--batch-size`, `--ring-capacity`, `--max-inflight`,
`--quarantine-after`, `--threads`, and `--engine cpu|gpu` with the other replay
commands. Text output prints decisions, live-path metrics, the ingest ring line,
and a `DPDK-MQ:` summary such as:

```
DPDK-MQ: 5 received, 3 transmitted, 2 dropped, 0 tx-full drops, 0 of 8 x 256-byte mbufs in use, 2 RX / 2 TX queues, 1 RSS fallbacks
```

`--json` emits one document with the engine/GPU name, replay settings, every
`dpdk_mq_*` metric, ingest and live-path metrics, `queues` (`rx` and `tx`
per-queue counter lists), and the decisions. Decisions can be in RX poll order,
so compare by `index` rather than position.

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
  ownership, and the CLI text/JSON/error paths on the CPU reference;
  `tests/test_telemetry_pipeline.py` covers `dpdk_queue_model_metrics`,
  CLI Prometheus/dashboard/OTLP exports, and export error paths;
  `tests/test_pipeline_serve.py` covers `dpdk-mq-replay --serve` (flag
  validation, bind errors, combined `firebreak_dpdk_mq_*` scrape, clean
  `--json` stdout, `--prometheus` parity, and ephemeral-port CLI).
- `tests/test_gpu_dpdkqueue.py` runs the same stack and CLI on the RTX 3090
  with the GPU engine and checks decisions, queue counters, transmitted
  payloads, and mbuf ownership match the CPU reference (4 passed on 2026-12-30,
  GPU: NVIDIA GeForce RTX 3090), and `tests/test_gpu_pipeline_export.py`
  checks GPU/CPU export parity for the `firebreak_dpdk_mq_*` family, and
  `tests/test_gpu_pipeline_serve.py` covers `dpdk-mq-replay --engine gpu
  --serve` with the `gpu-live` label, `firebreak_live_gpu_info`, and clean
  `--json` stdout.
- Still open: a real DPDK/EAL adapter with real queues, multi-segment mbufs,
  hardware offload/descriptor-status flags, and this model
  (`dpdk_model_metrics` does not yet include `dpdk_mq_*`).
