# DPDK multi-queue pump adapter

Phase 4's DPDK multi-queue model (`firebreak.dpdkqueue`) ends at the
`FrameSource`/`VerdictSink` contract: `DpdkQueueSource` receives frames from a
simulated port and `DpdkQueueVerdictSink` enforces decisions with queue
affinity. `firebreak.dpdkadapter` adds the direct pump adapter that wires that
port to `LivePath`, the DPDK counterpart of the AF_XDP pump adapter
([xdp-adapter.md](xdp-adapter.md)).

Like the rest of the model, it runs offline against `DpdkQueuePeer` (the PMD
stand-in) on any host, including the Windows RTX 3090 host.

## `DpdkPumpAdapter`

```python
from firebreak.dpdkadapter import DpdkPumpAdapter

adapter = DpdkPumpAdapter(
    source,                 # DpdkQueueSource
    sink,                   # DpdkQueueVerdictSink wrapping the same source
    path,                   # LivePath
    batch_size=256,
    max_polls=None,
    reloads=[(2, reload_rules, "reload.yaml")],
)
decisions = adapter.run()
```

Unlike `pump_dpdk_queues` (which drives an `IngestLoop` through a bounded
`IngestRing`), each adapter round is one receive/submit/drain turn:

1. `source.receive(batch_size)` polls TX queues, delivers pending frames to
their RSS queues, and bursts ready RX descriptors round-robin.
2. Staged rule reloads that have become due are applied at the adapter batch
   boundary: decisions queued before the reload are drained first so they keep
the generation that produced them, then each due reload is `stage`d and
   `activate`d in index order.
3. The batch is submitted to `LivePath`. If `LivePath.submit` reports
   backpressure, the path is drained and the same batch is retried, so no
   frame is dropped or reordered.
4. The path is drained immediately: pass decisions enter their queue-affine TX
   ring, drops free their mbuf chains, and in-flight ownership stays bounded
   by one batch.

The loop stops when the source is exhausted, when `max_polls` receives have
run, or when a receive returns no frames while frames are still pending (a
stalled port, reported as `stopped_by="stalled"` instead of spinning). A final
drain emits any remaining decisions, and every TX queue is polled through the
peer so transmitted mbufs return to the shared pool.

`run()` returns every decision in enforcement order and can be called only
once. `stats()` returns the flat `dpdk_adapter_*` counters; `to_dict()` adds
the stop reason, the `max_polls` bound, and the applied reload indexes.

### Reloads across multiple RX queues

Multi-queue RX poll order need not match pcap order. `reloads` entries are
`(packet_index, ruleset, source)` and are applied once the highest frame index
received so far reaches the reload index; the whole batch containing that
frame uses the newest rules. This is the same batch-boundary rule as
`run_xdp_adapter`, generalized to out-of-order RX delivery.

A reload index greater than the number of frames received by the time the
adapter stops raises `ValueError` after decisions have been drained (the same
out-of-range behavior as `run_xdp_adapter`).

## Counters and telemetry

`DpdkPumpAdapter.stats()` returns:

| Key | Prometheus metric | Type |
| --- | --- |
| `dpdk_adapter_batch_size` | `firebreak_dpdk_adapter_batch_size` | gauge |
| `dpdk_adapter_receives` | `firebreak_dpdk_adapter_receives_total` | counter |
| `dpdk_adapter_frames_received` | `firebreak_dpdk_adapter_frames_received_total` | counter |
| `dpdk_adapter_empty_receives` | `firebreak_dpdk_adapter_empty_receives_total` | counter |
| `dpdk_adapter_batches` | `firebreak_dpdk_adapter_batches_total` | counter |
| `dpdk_adapter_submit_retries` | `firebreak_dpdk_adapter_submit_retries_total` | counter |
| `dpdk_adapter_reloads_applied` | `firebreak_dpdk_adapter_reloads_applied_total` | counter |
| `dpdk_adapter_decisions` | `firebreak_dpdk_adapter_decisions_total` | counter |
| `dpdk_adapter_tx_drained` | `firebreak_dpdk_adapter_tx_drained_total` | counter |
| `dpdk_adapter_frames_in_flight` | `firebreak_dpdk_adapter_frames_in_flight` | gauge |
| `dpdk_adapter_mbufs_in_use` | `firebreak_dpdk_adapter_mbufs_in_use` | gauge |
| `dpdk_adapter_exhausted` | `firebreak_dpdk_adapter_exhausted` | gauge |
| `dpdk_adapter_stalled` | `firebreak_dpdk_adapter_stalled` | gauge |

`telemetry.dpdk_adapter_metrics(summary, *, engine=..., version=None,
include_build_info=True)` turns that mapping into `Metric` samples labeled
with the classifier engine, validating every key (`ValueError`) and exporting
the boolean `exhausted`/`stalled` flags as 0/1 gauges.

## `firebreak dpdk-adapter` CLI

```
firebreak dpdk-adapter --rules RULES.yaml [--engine cpu|gpu]
    [--batch-size N] [--max-polls N] [--max-inflight N]
    [--reload INDEX=FILE]... [--quarantine-after N]
    [--verdict-map-slots N] [--mbuf-size N] [--mbuf-segments N]
    [--pool-size N] [--rx-queues N] [--tx-queues N]
    [--rx-desc-size N] [--tx-desc-size N] [--tx-free-thresh N]
    [--threads N] [--json]
    [--prometheus FILE] [--dashboard FILE] [--otlp-file FILE]
    [--serve [HOST:]PORT [--serve-seconds N]] PCAP
```

Defaults match `dpdk-mq-replay` (256-byte mbufs, 256-mbuf pool, 2 RX / 2 TX
queues, 64-descriptor rings) plus `--batch-size 256`, no `--max-polls` bound
(run until the source is exhausted), and no reloads. `--reload INDEX=FILE`
is repeatable and sorted by index before the run; an index outside the pcap
is rejected before replay. `--verdict-map-slots N` routes decisions through
per-RX-queue sharded verdict maps and action shims; `--tx-free-thresh N`
enables the DPDK sink's TX headroom drain; `--quarantine-after N` latches
fail-closed quarantine on repeated classifier faults.

Text output prints every decision (`pass`/`drop`, verdict action, rule,
optional `log`/`mark`/`reason`/`generation`), then the live-path metric lines,
an `Adapter:` summary line (frames received, receives, batches, backpressure
retries, reloads applied, frames in flight, stop reason), the `DPDK-MQ:` model
line, and the sharded verdict map line when enabled.

`--json` emits one document with the engine, GPU name, pcap/rules paths,
`batch_size`/`max_polls`, the flat `dpdk_mq_*` and live-path metrics, an
`adapter` sub-document (`DpdkPumpAdapter.to_dict()`), `queues` (per-RX/TX
counters), and `decisions`.

`--prometheus`, `--dashboard`, `--otlp-file`, and `--serve` combine the
live-path families with `dpdk_adapter_metrics` and `dpdk_queue_model_metrics`
(`firebreak_live_*`, `firebreak_dpdk_adapter_*`, `firebreak_dpdk_mq_*`),
labeled with the classifier engine (`cpu-live` or `gpu-live`).

## Tests and limits

- `tests/test_dpdkadapter.py` covers adapter parity with the
  `IngestLoop`/`pump_dpdk_queues` reference (decisions, transmitted
  payloads, counters, pool ownership), staged reloads at batch boundaries
  (single, multiple in one batch, last-wins ordering, out-of-range errors,
  multi-queue highest-index triggering), submit backpressure drain/retry,
  `--max-polls` early stop, stall detection without spinning, constructor
  validation and single-run guard, sharded verdict-map parity, and CLI
  text/JSON/reload/max-polls/sharded/Prometheus/error paths.
- `tests/test_gpu_dpdkadapter.py` runs the adapter and CLI on the RTX 3090
  with `GpuBatchClassifier` and checks decisions, generations, transmitted
  payloads, adapter counters, reload metrics, verdict-map enforcement, and
  mbuf ownership match the CPU reference (see below).

On the Windows RTX 3090 host (`Aureole`, NVIDIA GeForce RTX 3090, driver
556.12), `python -m pytest tests/test_gpu_dpdkadapter.py -v` passes both
real GPU tests.

## Out of scope

`DpdkPumpAdapter` still runs over the simulated `DpdkQueuePeer` port, not a
Linux `libdpdk`/EAL runtime: a real DPDK/EAL adapter loop with live queues,
real NIC RSS, and hardware offloads remains open, as does a live Linux
AF_XDP socket loop.
