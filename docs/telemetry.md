# Telemetry: Prometheus, dashboard, HTTP scrape, and OTLP export (Phase 5)

Phase 5 adds optional dashboards and telemetry exporters. `firebreak.telemetry`
turns the `LivePath.metrics()` dictionary and the stage `summary()` dictionaries
into a small, stable metric model and exports it in several ways:

- **Prometheus text exposition format** for Prometheus or any
  OpenMetrics-compatible collector (`--prometheus FILE`);
- a **self-contained static HTML dashboard** with inline CSS and no scripts or
external assets (`--dashboard FILE`);
- an **HTTP scrape endpoint** (`MetricsHttpServer`) that serves the same
  Prometheus text at `/metrics`, the dashboard at `/`, and an `ok` liveness
  probe at `/healthz`;
- an **OTLP/HTTP JSON metrics exporter** (`otlp_metrics_request`,
  `render_otlp_json`, `write_otlp`, `OtlpHttpExporter`, `--otlp-file`,
  `--otlp-endpoint`) for pushing the same samples to an OpenTelemetry
  collector;
- **stage metric families** for the flow table, NAT stage, payload signature
  scanner, and TCP stream scanner (`flow_table_metrics`, `nat_metrics`,
  `signature_metrics`, `stream_metrics`), exported by `firebreak flows`,
  `firebreak nat`, `firebreak scan`, and `firebreak stream-scan` with the same
  writers;
- **pipeline metric families** for the bounded ingress ring, threaded
  pipeline, AF_XDP model, AF_XDP pump adapter, DPDK model, and multi-queue
  DPDK RSS model (`ingest_metrics`, `xdp_model_metrics`,
  `xdp_adapter_metrics`, `dpdk_model_metrics`, `dpdk_queue_model_metrics`,
  `dpdk_adapter_metrics`),
  exported by `firebreak ingest`, `firebreak xdp-replay`, `firebreak
  xdp-adapter`, `firebreak dpdk-replay`, `firebreak dpdk-mq-replay`, and
  `firebreak dpdk-adapter`, and served over HTTP from `firebreak ingest`,
  `firebreak xdp-replay`, `firebreak xdp-apply`, `firebreak xdp-adapter`,
  `firebreak dpdk-replay`, `firebreak dpdk-mq-replay`, and `firebreak
  dpdk-adapter` with `--serve [HOST:]PORT`.

All exports are generated from the same metric samples, so the numbers in the
dashboard, the scraped file, and the HTTP endpoint always agree.

## Metric model

`Metric` is a frozen dataclass with `name`, `value` (int or float), `kind`
(`counter` or `gauge`), `help_text`, and ordered `labels` (`(name, value)`
pairs). `live_path_metrics(metrics, engine="cpu-live", gpu=None, version=None)`
builds the sample list from a `LivePath.metrics()` mapping and raises
`ValueError` if any expected live-path key is missing.

Every live-path sample carries an `engine` label (`cpu-live` or `gpu-live`).
Two info gauges are added on top of the live-path families:

| Metric | Labels | Meaning |
| --- | --- | --- |
| `firebreak_build_info` | `version` | Always `1`; identifies the Firebreak version |
| `firebreak_live_gpu_info` | `engine`, `gpu` | Only when the GPU engine named a device; always `1` |

The per-fault and per-reload record lists (`faults`, `reloads`) are not
numeric metrics and are not exported; `fault_batches`, `fault_packets`,
and the policy metrics carry the counts.

## Live-path metric names

Counters always end in `_total`; gauges do not.

| `LivePath.metrics()` key | Prometheus metric | Type |
| --- | --- | --- |
| `batches` | `firebreak_live_batches_total` | counter |
| `packets` | `firebreak_live_packets_total` | counter |
| `passed` | `firebreak_live_passed_total` | counter |
| `dropped` | `firebreak_live_dropped_total` | counter |
| `logged` | `firebreak_live_logged_total` | counter |
| `marked` | `firebreak_live_marked_total` | counter |
| `fault_batches` | `firebreak_live_fault_batches_total` | counter |
| `fault_packets` | `firebreak_live_fault_packets_total` | counter |
| `recovered_batches` | `firebreak_live_recovered_batches_total` | counter |
| `consecutive_faults` | `firebreak_live_consecutive_faults` | gauge |
| `max_consecutive_faults` | `firebreak_live_max_consecutive_faults` | gauge |
| `quarantined` | `firebreak_live_quarantined` | gauge |
| `quarantine_events` | `firebreak_live_quarantine_events_total` | counter |
| `quarantine_batches` | `firebreak_live_quarantine_batches_total` | counter |
| `quarantine_packets` | `firebreak_live_quarantine_packets_total` | counter |
| `quarantine_resets` | `firebreak_live_quarantine_resets_total` | counter |
| `invalid_action_packets` | `firebreak_live_invalid_action_packets_total` | counter |
| `unparsed_frames` | `firebreak_live_unparsed_frames_total` | counter |
| `missing_verdict_packets` | `firebreak_live_missing_verdict_packets_total` | counter |
| `mismatched_verdict_packets` | `firebreak_live_mismatched_verdict_packets_total` | counter |
| `extra_verdicts` | `firebreak_live_extra_verdicts_total` | counter |
| `backpressure_events` | `firebreak_live_backpressure_events_total` | counter |
| `pending_batches` | `firebreak_live_pending_batches` | gauge |
| `max_inflight_batches` | `firebreak_live_max_inflight_batches` | gauge |
| `policy_generation` | `firebreak_live_policy_generation` | gauge |
| `policy_reloads` | `firebreak_live_policy_reloads_total` | counter |
| `policy_rollbacks` | `firebreak_live_policy_rollbacks_total` | counter |
| `staged_policy` | `firebreak_live_staged_policy` | gauge |

See [live-path.md](live-path.md) for what each counter means. Metric semantics
match the `LivePath.metrics()` values exactly; the exporter never adds or
derives counts.

## Stage metric families

The flow table, NAT, payload signature, and TCP stream stages each publish a
`summary()` dictionary. Four builders mirror `live_path_metrics`: they
validate their input (`ValueError` naming every missing key or non-numeric
value), tag every sample with an `engine` label, add
`firebreak_build_info{version=...}` (pass `include_build_info=False` to skip
it when combining families into one scrape), and return the same `Metric`
samples accepted by every exporter above.

### Flow table

`flow_table_metrics(summary, *, engine="cpu-flow-table", version=None,
include_build_info=True)` builds samples from `FlowTable.summary()`:

| Summary key | Prometheus metric | Type |
| --- | --- | --- |
| `packets` | `firebreak_flow_packets_total` | counter |
| `unparsed` | `firebreak_flow_unparsed_total` | counter |
| `flows_created` | `firebreak_flow_created_total` | counter |
| `flows_expired` | `firebreak_flow_expired_total` | counter |
| `flows_closed` | `firebreak_flow_closed_total` | counter |
| `flows_active` | `firebreak_flow_active` | gauge |
| `active_states[state]` | `firebreak_flow_state_active{engine=...,state=...}` | gauge |

### NAT

`nat_metrics(summary, *, engine="cpu-nat", version=None,
include_build_info=True)` builds samples from `NatTable.summary()`:

| Summary key | Prometheus metric | Type |
| --- | --- | --- |
| `packets` | `firebreak_nat_packets_total` | counter |
| `unparsed` | `firebreak_nat_unparsed_total` | counter |
| `translated` | `firebreak_nat_translated_total` | counter |
| `forward` | `firebreak_nat_forward_total` | counter |
| `reverse` | `firebreak_nat_reverse_total` | counter |
| `passthrough` | `firebreak_nat_passthrough_total` | counter |
| `exhausted` | `firebreak_nat_exhausted_total` | counter |
| `mappings_created` | `firebreak_nat_mappings_created_total` | counter |
| `mappings_active` | `firebreak_nat_mappings_active` | gauge |
| `mappings_expired` | `firebreak_nat_mappings_expired_total` | counter |
| `rules[].translations` | `firebreak_nat_rule_translations_total{engine=...,rule=...,action=...}` | counter |

### Payload signatures

`signature_metrics(summary, *, alerts=None, engine="cpu-signatures",
version=None, include_build_info=True)` builds samples from
`SignatureScanner.summary()`:

| Summary key | Prometheus metric | Type |
| --- | --- | --- |
| `packets` | `firebreak_ids_packets_total` | counter |
| `unparsed` | `firebreak_ids_unparsed_total` | counter |
| `packets_with_matches` | `firebreak_ids_packets_with_matches_total` | counter |
| `total_matches` | `firebreak_ids_matches_total` | counter |
| `signatures[].matches` | `firebreak_ids_signature_matches_total{engine=...,signature=...,kind=...,severity=...}` | counter |

When `alerts` is an `AlertLog.summary()` mapping
(`{"alerts": N, "severities": {level: count}}`), each severity becomes a
`firebreak_ids_alerts_total{engine=...,severity=...}` counter (all five
severity levels are present, including zeros).

### TCP streams

`stream_metrics(summary, *, alerts=None, engine="cpu-stream-signatures",
version=None, include_build_info=True)` builds samples from
`StreamScanner.summary()`:

| Summary key | Prometheus metric | Type |
| --- | --- | --- |
| `packets` | `firebreak_stream_packets_total` | counter |
| `unparsed` | `firebreak_stream_unparsed_total` | counter |
| `ignored` | `firebreak_stream_ignored_total` | counter |
| `tracked_packets` | `firebreak_stream_tracked_packets_total` | counter |
| `streams` | `firebreak_stream_streams` | gauge |
| `streams_with_matches` | `firebreak_stream_streams_with_matches` | gauge |
| `total_matches` | `firebreak_stream_matches_total` | counter |
| `reassembly.payload_packets` | `firebreak_stream_payload_packets_total` | counter |
| `reassembly.out_of_order_segments` | `firebreak_stream_out_of_order_segments_total` | counter |
| `reassembly.retransmitted_segments` | `firebreak_stream_retransmitted_segments_total` | counter |
| `reassembly.overlap_bytes` | `firebreak_stream_overlap_bytes_total` | counter |
| `reassembly.duplicate_bytes` | `firebreak_stream_duplicate_bytes_total` | counter |
| `reassembly.reassembled_bytes` | `firebreak_stream_reassembled_bytes_total` | counter |
| `reassembly.buffered_bytes` | `firebreak_stream_buffered_bytes` | gauge |
| `reassembly.buffered_segments` | `firebreak_stream_buffered_segments` | gauge |
| `reassembly.streams_with_gaps` | `firebreak_stream_streams_with_gaps` | gauge |
| `signatures[].matches` | `firebreak_stream_signature_matches_total{engine=...,signature=...,kind=...,severity=...}` | counter |

An `AlertLog.summary()` mapping adds
`firebreak_stream_alerts_total{engine=...,severity=...}` counters.

### Benchmark suite

`bench_suite_metrics(result, *, engine="bench-suite", version=None,
include_build_info=True)` builds samples from a `SuiteResult` (as returned by
evaluate_suite) or its `suite_result_to_dict` mapping. Every sample carries
`engine="bench-suite"` and a `suite` label, and `firebreak_build_info` is
included unless `include_build_info=False`.

Suite-level gauges:

| Result field | Prometheus metric | Type |
| --- | --- | --- |
| `passed` | `firebreak_bench_suite_passed` (1/0) | gauge |
| `checks` | `firebreak_bench_suite_checks` | gauge |
| `failed` | `firebreak_bench_suite_failed` | gauge |

Per-check gauges (labels `engine`, `suite`, `check`, `benchmark_engine`, where
`benchmark_engine` is the candidate report's engine, `cpu-reference` or
`gpu-classifier`):

| Check field | Prometheus metric | Type |
| --- | --- | --- |
| `passed` | `firebreak_bench_suite_check_passed` (1/0) | gauge |
| `failures` | `firebreak_bench_suite_check_failures` (count) | gauge |
| `counters_match` | `firebreak_bench_suite_check_counters_match` (1/0) | gauge |
| `baseline.packets_per_second` | `firebreak_bench_suite_check_baseline_packets_per_second` | gauge |
| `candidate.packets_per_second` | `firebreak_bench_suite_check_candidate_packets_per_second` | gauge |
| `baseline.mean_total_seconds` | `firebreak_bench_suite_check_baseline_mean_total_seconds` | gauge |
| `candidate.mean_total_seconds` | `firebreak_bench_suite_check_candidate_mean_total_seconds` | gauge |
| `throughput_change_fraction` | `firebreak_bench_suite_check_throughput_change_fraction` | gauge |
| `latency_change_fraction` | `firebreak_bench_suite_check_latency_change_fraction` | gauge |

Change fractions are signed (negative means slower throughput, positive means
slower latency) and omitted when the baseline was zero and the fraction is
`null` in the JSON result. Non-mapping results, missing fields, non-boolean
flags, and non-numeric values raise `ValueError`.

### Ingestion pipelines (Phase 4)

`ingest_metrics(summary, *, engine="cpu-live", version=None,
include_build_info=True)` builds samples from an `IngestLoop.metrics()`
mapping. Ring, source, and submission counters all carry the classifier
`engine` label. A `ThreadedIngest.metrics()` mapping (`threaded: true`)
also requires and emits the threaded producer/consumer families.

| Summary key | Prometheus metric | Type |
| --- | --- | --- |
| `ring_capacity` | `firebreak_ingest_ring_capacity` | gauge |
| `ring_enqueued` | `firebreak_ingest_ring_enqueued_total` | counter |
| `ring_dequeued` | `firebreak_ingest_ring_dequeued_total` | counter |
| `ring_occupancy` | `firebreak_ingest_ring_occupancy` | gauge |
| `ring_peak_occupancy` | `firebreak_ingest_ring_peak_occupancy` | gauge |
| `ring_full_events` | `firebreak_ingest_ring_full_events_total` | counter |
| `source_frames` | `firebreak_ingest_source_frames_total` | counter |
| `batches_submitted` | `firebreak_ingest_batches_submitted_total` | counter |
| `frames_submitted` | `firebreak_ingest_frames_submitted_total` | counter |
| `live_backpressure_retries` | `firebreak_ingest_live_backpressure_retries_total` | counter |

Threaded additions (`ThreadedIngest.metrics()` with `threaded: true`):

| Summary key | Prometheus metric | Type |
| --- | --- | --- |
| `producer_waits` | `firebreak_ingest_producer_waits_total` | counter |
| `consumer_waits` | `firebreak_ingest_consumer_waits_total` | counter |
| `idle_polls` | `firebreak_ingest_idle_polls_total` | counter |
| `stopped_early` | `firebreak_ingest_stopped_early` | gauge |
| `remaining_ring` | `firebreak_ingest_remaining_ring` | gauge |

`xdp_model_metrics(summary, *, engine="cpu-live", version=None,
include_build_info=True)` builds samples from an `xdp_metrics()` mapping
(UMEM configuration, source, simulated peer, and fail-closed verdict sink):

| Summary key | Prometheus metric | Type |
| --- | --- | --- |
| `xdp_chunk_size` | `firebreak_xdp_chunk_size` | gauge |
| `xdp_chunk_count` | `firebreak_xdp_chunk_count` | gauge |
| `xdp_fill_ring_size` | `firebreak_xdp_fill_ring_size` | gauge |
| `xdp_rx_ring_size` | `firebreak_xdp_rx_ring_size` | gauge |
| `xdp_tx_ring_size` | `firebreak_xdp_tx_ring_size` | gauge |
| `xdp_completion_ring_size` | `firebreak_xdp_completion_ring_size` | gauge |
| `xdp_frames_received` | `firebreak_xdp_frames_received_total` | counter |
| `xdp_frames_in_flight` | `firebreak_xdp_frames_in_flight` | gauge |
| `xdp_synthetic_metadata` | `firebreak_xdp_synthetic_metadata_total` | counter |
| `xdp_umem_chunks_in_use` | `firebreak_xdp_umem_chunks_in_use` | gauge |
| `xdp_umem_free_chunks` | `firebreak_xdp_umem_free_chunks` | gauge |
| `xdp_umem_allocated` | `firebreak_xdp_umem_allocated_total` | counter |
| `xdp_umem_freed` | `firebreak_xdp_umem_freed_total` | counter |
| `xdp_umem_alloc_failures` | `firebreak_xdp_umem_alloc_failures_total` | counter |
| `xdp_fill_posted` | `firebreak_xdp_fill_posted_total` | counter |
| `xdp_rx_consumed` | `firebreak_xdp_rx_consumed_total` | counter |
| `xdp_tx_submitted` | `firebreak_xdp_tx_submitted_total` | counter |
| `xdp_completions_recycled` | `firebreak_xdp_completions_recycled_total` | counter |
| `xdp_fill_reserve_failures` | `firebreak_xdp_fill_reserve_failures_total` | counter |
| `xdp_rx_reserve_failures` | `firebreak_xdp_rx_reserve_failures_total` | counter |
| `xdp_tx_reserve_failures` | `firebreak_xdp_tx_reserve_failures_total` | counter |
| `xdp_completion_reserve_failures` | `firebreak_xdp_completion_reserve_failures_total` | counter |
| `xdp_peer_offered` | `firebreak_xdp_peer_offered_total` | counter |
| `xdp_peer_delivered` | `firebreak_xdp_peer_delivered_total` | counter |
| `xdp_peer_pending` | `firebreak_xdp_peer_pending` | gauge |
| `xdp_peer_tx_consumed` | `firebreak_xdp_peer_tx_consumed_total` | counter |
| `xdp_peer_tx_bytes` | `firebreak_xdp_peer_tx_bytes_total` | counter |
| `xdp_peer_completions_posted` | `firebreak_xdp_peer_completions_posted_total` | counter |
| `xdp_peer_pending_completions` | `firebreak_xdp_peer_pending_completions` | gauge |
| `xdp_enforced_passed` | `firebreak_xdp_enforced_passed_total` | counter |
| `xdp_enforced_dropped` | `firebreak_xdp_enforced_dropped_total` | counter |
| `xdp_tx_full_drops` | `firebreak_xdp_tx_full_drops_total` | counter |
| `xdp_unmatched_decisions` | `firebreak_xdp_unmatched_decisions_total` | counter |
| `xdp_logged` | `firebreak_xdp_logged_total` | counter |
| `xdp_marked` | `firebreak_xdp_marked_total` | counter |
| `xdp_verdict_map_slots` | `firebreak_xdp_verdict_map_slots` | gauge |
| `xdp_verdict_published` | `firebreak_xdp_verdict_published_total` | counter |
| `xdp_verdict_map_overwrites` | `firebreak_xdp_verdict_map_overwrites_total` | counter |
| `xdp_verdict_invalid_decisions` | `firebreak_xdp_verdict_invalid_decisions_total` | counter |
| `xdp_verdict_fail_closed_drops` | `firebreak_xdp_verdict_fail_closed_drops_total` | counter |
| `xdp_verdict_missing_verdicts` | `firebreak_xdp_verdict_missing_verdicts_total` | counter |
| `xdp_verdict_stale_verdicts` | `firebreak_xdp_verdict_stale_verdicts_total` | counter |
| `xdp_verdict_mismatched_verdicts` | `firebreak_xdp_verdict_mismatched_verdicts_total` | counter |
| `xdp_verdict_invalid_actions` | `firebreak_xdp_verdict_invalid_actions_total` | counter |

`dpdk_model_metrics(summary, *, engine="cpu-live", version=None,
include_build_info=True)` builds samples from a `dpdk_metrics()` mapping
(mbuf pool/ring configuration, source, simulated peer, and sink):

| Summary key | Prometheus metric | Type |
| --- | --- | --- |
| `dpdk_mbuf_size` | `firebreak_dpdk_mbuf_size` | gauge |
| `dpdk_mbuf_segments` | `firebreak_dpdk_mbuf_segments` | gauge |
| `dpdk_pool_size` | `firebreak_dpdk_pool_size` | gauge |
| `dpdk_rx_desc_size` | `firebreak_dpdk_rx_desc_size` | gauge |
| `dpdk_tx_desc_size` | `firebreak_dpdk_tx_desc_size` | gauge |
| `dpdk_frames_received` | `firebreak_dpdk_frames_received_total` | counter |
| `dpdk_segmented_frames` | `firebreak_dpdk_segmented_frames_total` | counter |
| `dpdk_frames_in_flight` | `firebreak_dpdk_frames_in_flight` | gauge |
| `dpdk_synthetic_metadata` | `firebreak_dpdk_synthetic_metadata_total` | counter |
| `dpdk_mbufs_in_use` | `firebreak_dpdk_mbufs_in_use` | gauge |
| `dpdk_mbufs_free` | `firebreak_dpdk_mbufs_free` | gauge |
| `dpdk_mbufs_allocated` | `firebreak_dpdk_mbufs_allocated_total` | counter |
| `dpdk_mbufs_freed` | `firebreak_dpdk_mbufs_freed_total` | counter |
| `dpdk_mbuf_alloc_failures` | `firebreak_dpdk_mbuf_alloc_failures_total` | counter |
| `dpdk_rx_refilled` | `firebreak_dpdk_rx_refilled_total` | counter |
| `dpdk_rx_consumed` | `firebreak_dpdk_rx_consumed_total` | counter |
| `dpdk_tx_enqueued` | `firebreak_dpdk_tx_enqueued_total` | counter |
| `dpdk_tx_dequeued` | `firebreak_dpdk_tx_dequeued_total` | counter |
| `dpdk_tx_short_bursts` | `firebreak_dpdk_tx_short_bursts_total` | counter |
| `dpdk_tx_full_events` | `firebreak_dpdk_tx_full_events_total` | counter |
| `dpdk_refill_shortfalls` | `firebreak_dpdk_refill_shortfalls_total` | counter |
| `dpdk_rx_burst_packets` | `firebreak_dpdk_rx_burst_packets_total` | counter |
| `dpdk_tx_burst_packets` | `firebreak_dpdk_tx_burst_packets_total` | counter |
| `dpdk_peer_offered` | `firebreak_dpdk_peer_offered_total` | counter |
| `dpdk_peer_delivered` | `firebreak_dpdk_peer_delivered_total` | counter |
| `dpdk_peer_pending` | `firebreak_dpdk_peer_pending` | gauge |
| `dpdk_peer_tx_consumed` | `firebreak_dpdk_peer_tx_consumed_total` | counter |
| `dpdk_peer_tx_bytes` | `firebreak_dpdk_peer_tx_bytes_total` | counter |
| `dpdk_peer_rx_missed` | `firebreak_dpdk_peer_rx_missed_total` | counter |
| `dpdk_peer_rx_nombuf` | `firebreak_dpdk_peer_rx_nombuf_total` | counter |
| `dpdk_enforced_passed` | `firebreak_dpdk_enforced_passed_total` | counter |
| `dpdk_enforced_dropped` | `firebreak_dpdk_enforced_dropped_total` | counter |
| `dpdk_tx_full_drops` | `firebreak_dpdk_tx_full_drops_total` | counter |
| `dpdk_tx_headroom_drains` | `firebreak_dpdk_tx_headroom_drains_total` | counter |
| `dpdk_unmatched_decisions` | `firebreak_dpdk_unmatched_decisions_total` | counter |
| `dpdk_logged` | `firebreak_dpdk_logged_total` | counter |
| `dpdk_marked` | `firebreak_dpdk_marked_total` | counter |
| `dpdk_verdict_map_slots` | `firebreak_dpdk_verdict_map_slots` | gauge |
| `dpdk_verdict_published` | `firebreak_dpdk_verdict_published_total` | counter |
| `dpdk_verdict_map_overwrites` | `firebreak_dpdk_verdict_map_overwrites_total` | counter |
| `dpdk_verdict_invalid_decisions` | `firebreak_dpdk_verdict_invalid_decisions_total` | counter |
| `dpdk_verdict_fail_closed_drops` | `firebreak_dpdk_verdict_fail_closed_drops_total` | counter |
| `dpdk_verdict_missing_verdicts` | `firebreak_dpdk_verdict_missing_verdicts_total` | counter |
| `dpdk_verdict_stale_verdicts` | `firebreak_dpdk_verdict_stale_verdicts_total` | counter |
| `dpdk_verdict_mismatched_verdicts` | `firebreak_dpdk_verdict_mismatched_verdicts_total` | counter |
| `dpdk_verdict_invalid_actions` | `firebreak_dpdk_verdict_invalid_actions_total` | counter |

`dpdk_queue_model_metrics(summary, *, engine="cpu-live", version=None,
include_build_info=True)` builds samples from a `dpdk_queue_metrics()`
mapping (the multi-queue DPDK RSS port model: shared mbuf pool, RSS
steering, multi-segment mbuf chains for jumbo frames, queue-affine TX).
Every sample carries the `engine` label; the
command `firebreak dpdk-mq-replay` exports this family with the
live-path and ingest families (`--prometheus`, `--dashboard`,
`--otlp-file`, and `--serve`).

| Summary key | Prometheus metric | Type |
| --- | --- | --- |
| `dpdk_mq_mbuf_size` | `firebreak_dpdk_mq_mbuf_size` | gauge |
| `dpdk_mq_mbuf_segments` | `firebreak_dpdk_mq_mbuf_segments` | gauge |
| `dpdk_mq_pool_size` | `firebreak_dpdk_mq_pool_size` | gauge |
| `dpdk_mq_rx_queues` | `firebreak_dpdk_mq_rx_queues` | gauge |
| `dpdk_mq_tx_queues` | `firebreak_dpdk_mq_tx_queues` | gauge |
| `dpdk_mq_rx_desc_size` | `firebreak_dpdk_mq_rx_desc_size` | gauge |
| `dpdk_mq_tx_desc_size` | `firebreak_dpdk_mq_tx_desc_size` | gauge |
| `dpdk_mq_reta_size` | `firebreak_dpdk_mq_reta_size` | gauge |
| `dpdk_mq_frames_in_flight` | `firebreak_dpdk_mq_frames_in_flight` | gauge |
| `dpdk_mq_mbufs_in_use` | `firebreak_dpdk_mq_mbufs_in_use` | gauge |
| `dpdk_mq_mbufs_free` | `firebreak_dpdk_mq_mbufs_free` | gauge |
| `dpdk_mq_peer_pending` | `firebreak_dpdk_mq_peer_pending` | gauge |
| `dpdk_mq_rss_steered` | `firebreak_dpdk_mq_rss_steered_total` | counter |
| `dpdk_mq_rss_fallbacks` | `firebreak_dpdk_mq_rss_fallbacks_total` | counter |
| `dpdk_mq_peer_offered` | `firebreak_dpdk_mq_peer_offered_total` | counter |
| `dpdk_mq_peer_delivered` | `firebreak_dpdk_mq_peer_delivered_total` | counter |
| `dpdk_mq_segmented_frames` | `firebreak_dpdk_mq_segmented_frames_total` | counter |
| `dpdk_mq_peer_tx_consumed` | `firebreak_dpdk_mq_peer_tx_consumed_total` | counter |
| `dpdk_mq_peer_tx_bytes` | `firebreak_dpdk_mq_peer_tx_bytes_total` | counter |
| `dpdk_mq_peer_rx_missed` | `firebreak_dpdk_mq_peer_rx_missed_total` | counter |
| `dpdk_mq_peer_rx_nombuf` | `firebreak_dpdk_mq_peer_rx_nombuf_total` | counter |
| `dpdk_mq_frames_received` | `firebreak_dpdk_mq_frames_received_total` | counter |
| `dpdk_mq_synthetic_metadata` | `firebreak_dpdk_mq_synthetic_metadata_total` | counter |
| `dpdk_mq_mbufs_allocated` | `firebreak_dpdk_mq_mbufs_allocated_total` | counter |
| `dpdk_mq_mbufs_freed` | `firebreak_dpdk_mq_mbufs_freed_total` | counter |
| `dpdk_mq_mbuf_alloc_failures` | `firebreak_dpdk_mq_mbuf_alloc_failures_total` | counter |
| `dpdk_mq_rx_refilled` | `firebreak_dpdk_mq_rx_refilled_total` | counter |
| `dpdk_mq_rx_consumed` | `firebreak_dpdk_mq_rx_consumed_total` | counter |
| `dpdk_mq_tx_enqueued` | `firebreak_dpdk_mq_tx_enqueued_total` | counter |
| `dpdk_mq_tx_dequeued` | `firebreak_dpdk_mq_tx_dequeued_total` | counter |
| `dpdk_mq_tx_short_bursts` | `firebreak_dpdk_mq_tx_short_bursts_total` | counter |
| `dpdk_mq_tx_full_events` | `firebreak_dpdk_mq_tx_full_events_total` | counter |
| `dpdk_mq_refill_shortfalls` | `firebreak_dpdk_mq_refill_shortfalls_total` | counter |
| `dpdk_mq_rx_burst_packets` | `firebreak_dpdk_mq_rx_burst_packets_total` | counter |
| `dpdk_mq_tx_burst_packets` | `firebreak_dpdk_mq_tx_burst_packets_total` | counter |
| `dpdk_mq_enforced_passed` | `firebreak_dpdk_mq_enforced_passed_total` | counter |
| `dpdk_mq_enforced_dropped` | `firebreak_dpdk_mq_enforced_dropped_total` | counter |
| `dpdk_mq_tx_full_drops` | `firebreak_dpdk_mq_tx_full_drops_total` | counter |
| `dpdk_mq_tx_headroom_drains` | `firebreak_dpdk_mq_tx_headroom_drains_total` | counter |
| `dpdk_mq_unmatched_decisions` | `firebreak_dpdk_mq_unmatched_decisions_total` | counter |
| `dpdk_mq_logged` | `firebreak_dpdk_mq_logged_total` | counter |
| `dpdk_mq_marked` | `firebreak_dpdk_mq_marked_total` | counter |

`dpdk_adapter_metrics(summary, *, engine="cpu-live", version=None,
include_build_info=True)` builds samples from a
`DpdkPumpAdapter.stats()` mapping (the multi-queue DPDK pump adapter).
Every sample carries the `engine` label, boolean `exhausted`/`stalled`
flags become 0/1 gauges, and `firebreak dpdk-adapter` exports this
family with the live-path and `dpdk_mq_*` families (`--prometheus`,
`--dashboard`, `--otlp-file`, and `--serve`).

| Summary key | Prometheus metric | Type |
| --- | --- | --- |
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

### DPDK runtime burst path (`dpdk_burst_model_metrics`)

`firebreak.dpdkburst.dpdk_burst_metrics(runtime, source, sink)` returns the
`dpdk_burst_*` summary consumed by `dpdk_burst_model_metrics(summary,
engine=..., include_build_info=...)` and exported by `firebreak dpdk-burst`
alongside the live-path and ingest families. Configuration gauges (mbuf
size/segments, pool, queues, descriptor sizes, RETA), RSS steering, peer and
pool counters, RX/TX burst and drain counters, handle ownership/stale
handles, source frames, and fail-closed sink counters all carry the
`cpu-live`/`gpu-live` `engine` label:

| Metric | Kind | Meaning |
| --- | --- | --- |
| `firebreak_dpdk_burst_port_id` | gauge | Ethdev port id used by the runtime burst path. |
| `firebreak_dpdk_burst_mbuf_size` | gauge | Mbuf payload size in bytes (data room minus headroom). |
| `firebreak_dpdk_burst_mbuf_segments` | gauge | Maximum mbuf segments chained per frame. |
| `firebreak_dpdk_burst_pool_size` | gauge | Mbuf pool size created by the bring-up plan. |
| `firebreak_dpdk_burst_rx_queues` | gauge | RX queues on the burst port. |
| `firebreak_dpdk_burst_tx_queues` | gauge | TX queues on the burst port. |
| `firebreak_dpdk_burst_rx_desc_size` | gauge | RX descriptor ring size per queue. |
| `firebreak_dpdk_burst_tx_desc_size` | gauge | TX descriptor ring size per queue. |
| `firebreak_dpdk_burst_reta_size` | gauge | RSS redirection table (RETA) entries. |
| `firebreak_dpdk_burst_rss_steered_total` | counter | Frames steered to an RX queue by RSS. |
| `firebreak_dpdk_burst_rss_fallbacks_total` | counter | Non-IPv4 or unparsed frames falling back to RX queue 0. |
| `firebreak_dpdk_burst_peer_offered_total` | counter | Frames offered into the simulated runtime RX path. |
| `firebreak_dpdk_burst_peer_delivered_total` | counter | Frames delivered into RX descriptors. |
| `firebreak_dpdk_burst_peer_pending` | gauge | Frames still waiting for delivery into RX descriptors. |
| `firebreak_dpdk_burst_peer_tx_consumed_total` | counter | TX frames completed and freed by the runtime. |
| `firebreak_dpdk_burst_peer_tx_bytes_total` | counter | Bytes transmitted through the runtime TX path. |
| `firebreak_dpdk_burst_peer_rx_missed_total` | counter | RX delivery stalls caused by full RX rings. |
| `firebreak_dpdk_burst_peer_rx_nombuf_total` | counter | RX delivery stalls caused by an empty mbuf pool. |
| `firebreak_dpdk_burst_segmented_frames_total` | counter | Frames delivered as multi-segment mbuf chains. |
| `firebreak_dpdk_burst_synthetic_metadata_total` | counter | RX frames given synthetic metadata (no offered frame). |
| `firebreak_dpdk_burst_pool_in_use` | gauge | Mbufs currently in use. |
| `firebreak_dpdk_burst_pool_free` | gauge | Mbufs currently free. |
| `firebreak_dpdk_burst_pool_allocated_total` | counter | Mbufs allocated from the burst pool. |
| `firebreak_dpdk_burst_pool_freed_total` | counter | Mbufs freed back to the burst pool. |
| `firebreak_dpdk_burst_pool_alloc_failures_total` | counter | Mbuf allocation failures. |
| `firebreak_dpdk_burst_rx_bursts_total` | counter | rte_eth_rx_burst calls issued by the source. |
| `firebreak_dpdk_burst_rx_burst_packets_total` | counter | Packets returned by rte_eth_rx_burst calls. |
| `firebreak_dpdk_burst_rx_pending` | gauge | Frames pending or ready in the simulated RX path. |
| `firebreak_dpdk_burst_tx_bursts_total` | counter | rte_eth_tx_burst calls issued by the sink. |
| `firebreak_dpdk_burst_tx_burst_requests_total` | counter | Mbuf handles submitted to rte_eth_tx_burst. |
| `firebreak_dpdk_burst_tx_burst_accepted_total` | counter | Mbuf handles accepted by rte_eth_tx_burst. |
| `firebreak_dpdk_burst_tx_short_bursts_total` | counter | TX bursts that accepted fewer handles than requested. |
| `firebreak_dpdk_burst_tx_full_events_total` | counter | TX bursts that accepted no handles because the ring was full. |
| `firebreak_dpdk_burst_tx_drains_total` | counter | TX completion drains requested through the runtime. |
| `firebreak_dpdk_burst_tx_drained_total` | counter | Completed TX frames consumed by drains. |
| `firebreak_dpdk_burst_handles_in_flight` | gauge | Runtime mbuf handles not yet transmitted or freed. |
| `firebreak_dpdk_burst_freed_handles_total` | counter | Mbuf handles released with rte_pktmbuf_free. |
| `firebreak_dpdk_burst_stale_handles_total` | counter | In-flight handles invalidated by stopping the port. |
| `firebreak_dpdk_burst_frames_received_total` | counter | Frames received by the burst source. |
| `firebreak_dpdk_burst_frames_in_flight` | gauge | Frames classified but not yet enforced. |
| `firebreak_dpdk_burst_enforced_passed_total` | counter | Passed frames accepted by rte_eth_tx_burst. |
| `firebreak_dpdk_burst_transmitted_bytes_total` | counter | Frame bytes accepted by rte_eth_tx_burst. |
| `firebreak_dpdk_burst_enforced_dropped_total` | counter | Dropped frames whose handle was freed. |
| `firebreak_dpdk_burst_tx_full_drops_total` | counter | Fail-closed drops after a TX ring stayed full after a drain. |
| `firebreak_dpdk_burst_tx_error_drops_total` | counter | Fail-closed drops after a runtime TX error. |
| `firebreak_dpdk_burst_unmatched_decisions_total` | counter | Decisions with no in-flight frame to enforce. |
| `firebreak_dpdk_burst_runtime_errors_total` | counter | Runtime call failures handled fail-closed by the sink. |
| `firebreak_dpdk_burst_free_errors_total` | counter | rte_pktmbuf_free failures or unexpected free counts. |
| `firebreak_dpdk_burst_logged_total` | counter | Enforced decisions with the log flag set. |
| `firebreak_dpdk_burst_marked_total` | counter | Enforced decisions with the mark flag set. |

`xdp_action_model_metrics(summary, *, engine="cpu-live", version=None,
include_build_info=True)` builds samples from an `xdp_action_metrics()`
mapping (XDP verdict map configuration, userspace publish counters, and
kernel-side XDP action shim counters):

| Summary key | Prometheus metric | Type |
| --- | --- | --- |
| `xdp_action_map_slots` | `firebreak_xdp_action_map_slots` | gauge |
| `xdp_action_map_occupied` | `firebreak_xdp_action_map_occupied` | gauge |
| `xdp_action_map_published` | `firebreak_xdp_action_map_published_total` | counter |
| `xdp_action_map_overwrites` | `firebreak_xdp_action_map_overwrites_total` | counter |
| `xdp_action_invalid_decisions` | `firebreak_xdp_action_invalid_decisions_total` | counter |
| `xdp_action_applied` | `firebreak_xdp_action_applied_total` | counter |
| `xdp_action_passed` | `firebreak_xdp_action_passed_total` | counter |
| `xdp_action_dropped` | `firebreak_xdp_action_dropped_total` | counter |
| `xdp_action_verdict_drops` | `firebreak_xdp_action_verdict_drops_total` | counter |
| `xdp_action_fail_closed_drops` | `firebreak_xdp_action_fail_closed_drops_total` | counter |
| `xdp_action_missing_verdicts` | `firebreak_xdp_action_missing_verdicts_total` | counter |
| `xdp_action_stale_verdicts` | `firebreak_xdp_action_stale_verdicts_total` | counter |
| `xdp_action_mismatched_verdicts` | `firebreak_xdp_action_mismatched_verdicts_total` | counter |
| `xdp_action_invalid_actions` | `firebreak_xdp_action_invalid_actions_total` | counter |
| `xdp_action_logged` | `firebreak_xdp_action_logged_total` | counter |
| `xdp_action_marked` | `firebreak_xdp_action_marked_total` | counter |
| `xdp_action_mark_ignored` | `firebreak_xdp_action_mark_ignored_total` | counter |

All four builders validate their input (`ValueError` naming every missing
key or non-numeric value; `stopped_early` must be a boolean), tag every
sample with the `engine` label, and add `firebreak_build_info` unless
`include_build_info=False`.

`xdp_adapter_metrics(source, sink, pump, kernel, *, engine="cpu-live",
version=None, include_build_info=True)` builds samples from the AF_XDP pump
adapter's `XdpPumpSource.stats()`, `XdpPumpSink.metrics()`,
`XdpRingPump.stats()`, and `SimulatedXdpKernel.to_dict()` mappings (the
dotted summary keys below map into those four argument mappings).
Configuration and UMEM chunk gauges plus source, sink, verdict shim, pump,
and simulated-kernel counters carry the classifier `engine` label (the
`sink.adapter_verdict_*` keys are populated the same way whether the adapter
uses `VerdictShimPath` or the program-backed `ProgramVerdictPath`); boolean
flags (`exhausted`, `closed`) are exported as 0/1 gauges and missing or
non-numeric inputs raise `ValueError`. `firebreak xdp-adapter` exports this
family with the live-path families (there is no ingest ring on this path)
using `--prometheus`, `--dashboard`, `--otlp-file`, and `--serve`.

| Summary key | Prometheus metric | Type |
| --- | --- | --- |
| `pump.chunk_size` | `firebreak_xdp_adapter_chunk_size` | gauge |
| `pump.chunk_count` | `firebreak_xdp_adapter_chunk_count` | gauge |
| `pump.free_chunks` | `firebreak_xdp_adapter_umem_free_chunks` | gauge |
| `pump.owned_chunks` | `firebreak_xdp_adapter_umem_owned_chunks` | gauge |
| `source.receives` | `firebreak_xdp_adapter_source_receives_total` | counter |
| `source.frames_received` | `firebreak_xdp_adapter_frames_received_total` | counter |
| `source.segments_received` | `firebreak_xdp_adapter_source_segments_received_total` | counter |
| `source.segmented_frames` | `firebreak_xdp_adapter_source_segmented_frames_total` | counter |
| `source.empty_receives` | `firebreak_xdp_adapter_source_empty_receives_total` | counter |
| `source.poll_ready` | `firebreak_xdp_adapter_source_poll_ready_total` | counter |
| `source.fill_posted` | `firebreak_xdp_adapter_source_fill_posted_total` | counter |
| `source.completions_recycled` | `firebreak_xdp_adapter_source_completions_recycled_total` | counter |
| `source.in_flight` | `firebreak_xdp_adapter_frames_in_flight` | gauge |
| `source.exhausted` | `firebreak_xdp_adapter_source_exhausted` | gauge |
| `source.closed` | `firebreak_xdp_adapter_source_closed` | gauge |
| `sink.adapter_transmitted` | `firebreak_xdp_adapter_transmitted_total` | counter |
| `sink.adapter_dropped_freed` | `firebreak_xdp_adapter_dropped_freed_total` | counter |
| `sink.adapter_tx_full_drops` | `firebreak_xdp_adapter_tx_full_drops_total` | counter |
| `sink.adapter_unmatched_decisions` | `firebreak_xdp_adapter_unmatched_decisions_total` | counter |
| `sink.adapter_segmented_frames` | `firebreak_xdp_adapter_segmented_frames_total` | counter |
| `sink.adapter_logged` | `firebreak_xdp_adapter_logged_total` | counter |
| `sink.adapter_marked` | `firebreak_xdp_adapter_marked_total` | counter |
| `sink.adapter_verdict_map_slots` | `firebreak_xdp_adapter_verdict_map_slots` | gauge |
| `sink.adapter_verdict_published` | `firebreak_xdp_adapter_verdict_published_total` | counter |
| `sink.adapter_verdict_map_overwrites` | `firebreak_xdp_adapter_verdict_map_overwrites_total` | counter |
| `sink.adapter_verdict_invalid_decisions` | `firebreak_xdp_adapter_verdict_invalid_decisions_total` | counter |
| `sink.adapter_verdict_fail_closed_drops` | `firebreak_xdp_adapter_verdict_fail_closed_drops_total` | counter |
| `sink.adapter_verdict_missing_verdicts` | `firebreak_xdp_adapter_verdict_missing_verdicts_total` | counter |
| `sink.adapter_verdict_stale_verdicts` | `firebreak_xdp_adapter_verdict_stale_verdicts_total` | counter |
| `sink.adapter_verdict_mismatched_verdicts` | `firebreak_xdp_adapter_verdict_mismatched_verdicts_total` | counter |
| `sink.adapter_verdict_invalid_actions` | `firebreak_xdp_adapter_verdict_invalid_actions_total` | counter |
| `pump.fill_posted` | `firebreak_xdp_adapter_pump_fill_posted_total` | counter |
| `pump.rx_consumed` | `firebreak_xdp_adapter_pump_rx_consumed_total` | counter |
| `pump.rx_frames` | `firebreak_xdp_adapter_pump_rx_frames_total` | counter |
| `pump.rx_segmented_frames` | `firebreak_xdp_adapter_pump_rx_segmented_frames_total` | counter |
| `pump.rx_bytes` | `firebreak_xdp_adapter_pump_rx_bytes_total` | counter |
| `pump.tx_submitted` | `firebreak_xdp_adapter_pump_tx_submitted_total` | counter |
| `pump.tx_frames` | `firebreak_xdp_adapter_pump_tx_frames_total` | counter |
| `pump.tx_segmented_frames` | `firebreak_xdp_adapter_pump_tx_segmented_frames_total` | counter |
| `pump.tx_bytes` | `firebreak_xdp_adapter_pump_tx_bytes_total` | counter |
| `pump.completions_recycled` | `firebreak_xdp_adapter_pump_completions_recycled_total` | counter |
| `pump.chunks_freed` | `firebreak_xdp_adapter_pump_chunks_freed_total` | counter |
| `pump.alloc_failures` | `firebreak_xdp_adapter_pump_alloc_failures_total` | counter |
| `pump.kicks` | `firebreak_xdp_adapter_pump_kicks_total` | counter |
| `pump.polls` | `firebreak_xdp_adapter_pump_polls_total` | counter |
| `pump.timed_out_polls` | `firebreak_xdp_adapter_pump_timed_out_polls_total` | counter |
| `pump.poll_ready` | `firebreak_xdp_adapter_pump_poll_ready_total` | counter |
| `kernel.frames_queued` | `firebreak_xdp_adapter_kernel_frames_queued_total` | counter |
| `kernel.frames_pending` | `firebreak_xdp_adapter_kernel_frames_pending` | gauge |
| `kernel.delivered` | `firebreak_xdp_adapter_kernel_delivered_total` | counter |
| `kernel.rx_segments_delivered` | `firebreak_xdp_adapter_kernel_rx_segments_delivered_total` | counter |
| `kernel.segmented_frames` | `firebreak_xdp_adapter_kernel_segmented_frames_total` | counter |
| `kernel.tx_consumed` | `firebreak_xdp_adapter_kernel_tx_consumed_total` | counter |
| `kernel.tx_segmented_frames` | `firebreak_xdp_adapter_kernel_tx_segmented_frames_total` | counter |
| `kernel.completions_posted` | `firebreak_xdp_adapter_kernel_completions_posted_total` | counter |
| `kernel.captured_tx_frames` | `firebreak_xdp_adapter_kernel_captured_tx_frames` | gauge |
| `kernel.captured_tx_bytes` | `firebreak_xdp_adapter_kernel_captured_tx_bytes` | gauge |
| `kernel.kicks` | `firebreak_xdp_adapter_kernel_kicks_total` | counter |
| `kernel.polls` | `firebreak_xdp_adapter_kernel_polls_total` | counter |
| `kernel.poll_timeouts` | `firebreak_xdp_adapter_kernel_poll_timeouts_total` | counter |
| `kernel.closed` | `firebreak_xdp_adapter_kernel_closed` | gauge |

### Stage CLI exports

`firebreak flows`, `firebreak nat`, `firebreak scan`, and `firebreak
stream-scan` accept the same export flags:

```
firebreak flows [--json] [--prometheus FILE] [--dashboard FILE] [--otlp-file FILE] [--serve [HOST:]PORT [--serve-seconds N]] PCAP
firebreak nat --nat FILE [--json] [--prometheus FILE] [--dashboard FILE] [--otlp-file FILE] [--serve [HOST:]PORT [--serve-seconds N]] PCAP
firebreak scan --signatures FILE [--alerts FILE] [--json] [--prometheus FILE] [--dashboard FILE] [--otlp-file FILE] [--serve [HOST:]PORT [--serve-seconds N]] PCAP
firebreak stream-scan --signatures FILE [--alerts FILE] [--json] [--prometheus FILE] [--dashboard FILE] [--otlp-file FILE] [--serve [HOST:]PORT [--serve-seconds N]] PCAP
firebreak bench-suite --suite FILE [--json] [--prometheus FILE] [--dashboard FILE] [--otlp-file FILE]
```

`firebreak ingest`, `firebreak xdp-replay`, `firebreak xdp-apply`,
`firebreak xdp-adapter`, `firebreak dpdk-replay`, `firebreak
dpdk-mq-replay`, and `firebreak dpdk-adapter` accept the same export flags:

```
firebreak ingest --rules FILE [--pipeline serial|threaded] [--json] [--prometheus FILE] [--dashboard FILE] [--otlp-file FILE] [--serve [HOST:]PORT [--serve-seconds N]] PCAP
firebreak xdp-replay --rules FILE [--verdict-map-slots N] [--json] [--prometheus FILE] [--dashboard FILE] [--otlp-file FILE] [--serve [HOST:]PORT [--serve-seconds N]] PCAP
firebreak xdp-apply --rules FILE [--json] [--prometheus FILE] [--dashboard FILE] [--otlp-file FILE] [--serve [HOST:]PORT [--serve-seconds N]] PCAP
firebreak xdp-adapter --rules FILE [--verdict-map-slots N] [--verdict-program] [--json] [--prometheus FILE] [--dashboard FILE] [--otlp-file FILE] [--serve [HOST:]PORT [--serve-seconds N]] PCAP
firebreak dpdk-replay --rules FILE [--verdict-map-slots N] [--json] [--prometheus FILE] [--dashboard FILE] [--otlp-file FILE] [--serve [HOST:]PORT [--serve-seconds N]] PCAP
firebreak dpdk-mq-replay --rules FILE [--rx-queues N] [--tx-queues N] [--json] [--prometheus FILE] [--dashboard FILE] [--otlp-file FILE] [--serve [HOST:]PORT [--serve-seconds N]] PCAP
firebreak dpdk-adapter --rules FILE [--engine cpu|gpu] [--reload INDEX=FILE]... [--json] [--prometheus FILE] [--dashboard FILE] [--otlp-file FILE] [--serve [HOST:]PORT [--serve-seconds N]] PCAP
```

A pipeline export combines the live-path families (so
`firebreak_live_gpu_info` and one `firebreak_build_info` are included when
relevant) with the ingest families (every pipeline command except
`xdp-adapter`, which has no ingest ring), plus the XDP, XDP action shim,
XDP pump adapter, DPDK, or DPDK multi-queue families for the model
commands, all labeled with the classifier `engine` (`cpu-live` or
`gpu-live`).

### Pipeline HTTP scrape endpoint

`firebreak ingest`, `firebreak xdp-replay`, `firebreak xdp-apply`,
`firebreak xdp-adapter`, `firebreak dpdk-replay`, `firebreak
dpdk-mq-replay`, and `firebreak dpdk-adapter` also accept
`--serve [HOST:]PORT` and `--serve-seconds N`
and serve the same combined samples (including the model family for the
model commands, such as `firebreak_dpdk_mq_*` or
`firebreak_xdp_adapter_*`) over HTTP with the `MetricsHttpServer` routes:
`/metrics` (Prometheus text), `/` and `/dashboard` (HTML dashboard), and
`/healthz` (`ok`). The served bytes at
`/metrics` match the `--prometheus FILE` export for the same run, and the
flags combine freely with the file exports and with `--json` or text output.

- After replay, the command starts the endpoint and prints
  `metrics scrape endpoint: http://HOST:PORT/metrics` to stderr before the
  normal stdout output, so `--json` stdout stays one JSON document.
- Without `--serve-seconds` the command blocks until Ctrl+C; with
  `--serve-seconds N` it serves for N seconds and exits `0`.
- `--serve-seconds` without `--serve` prints
  `error: --serve-seconds requires --serve` to stderr and exits `2`.
- A bind failure prints `error: cannot serve metrics on HOST:PORT: ...` to
  stderr, prints nothing to stdout, and exits `1`.

Example:

```
firebreak ingest --rules rules.yaml --serve 127.0.0.1:9105 --serve-seconds 5 trace.pcap
```

### Stage HTTP scrape endpoint

`firebreak flows`, `firebreak nat`, `firebreak scan`, and `firebreak
stream-scan` also accept `--serve [HOST:]PORT` and `--serve-seconds N` and
serve the same samples their `--prometheus`/`--dashboard`/`--otlp-file`
exports write over HTTP with the `MetricsHttpServer` routes: `/metrics`
(Prometheus text), `/` and `/dashboard` (HTML dashboard), and `/healthz`
(`ok`). The served bytes at `/metrics` match the `--prometheus FILE` export
for the same run, including the flow-table, NAT, signature, and stream
engine labels and the `firebreak_ids_alerts_*`/`firebreak_stream_alerts_*`
severity samples. The flags combine freely with the file exports and with
`--json` or text output.

- After treating the pcap, the command starts the endpoint and prints
  `metrics scrape endpoint: http://HOST:PORT/metrics` to stderr before the
  normal stdout output, so `--json` stdout stays one JSON document.
- Without `--serve-seconds` the command blocks until Ctrl+C; with
  `--serve-seconds N` it serves for N seconds and exits `0`.
- `--serve-seconds` without `--serve` prints
  `error: --serve-seconds requires --serve` to stderr and exits `2`.
- A bind failure prints `error: cannot serve metrics on HOST:PORT: ...` to
  stderr, prints nothing to stdout, and exits `1`.

Example:

```
firebreak flows --serve 127.0.0.1:9105 --serve-seconds 5 trace.pcap
firebreak scan --signatures signatures.yaml --engine gpu --serve 127.0.0.1:9105 --serve-seconds 5 trace.pcap
```

`firebreak bench-suite` writes the `bench_suite_metrics` samples for the
gate result with the same flags. A failed suite still writes its exports
(with `firebreak_bench_suite_passed` at `0`) before exiting `1`.

Exports are written before the normal text or `--json` output. The error
messages and exit codes match `live-apply`: an unwritable `--prometheus`,
`--dashboard`, or `--otlp-file` destination prints `error: cannot write
metrics file ...`, `error: cannot write dashboard file ...`, or `error:
cannot write OTLP file ...` to stderr, prints nothing to stdout, and exits
`1`.

Example (`firebreak flows --prometheus flows.prom trace.pcap`):

```
# HELP firebreak_flow_packets_total Packets processed by the flow table.
# TYPE firebreak_flow_packets_total counter
firebreak_flow_packets_total{engine="cpu-flow-table"} 5
# HELP firebreak_flow_state_active Active flows in each flow state.
# TYPE firebreak_flow_state_active gauge
firebreak_flow_state_active{engine="cpu-flow-table",state="new"} 0
firebreak_flow_state_active{engine="cpu-flow-table",state="established"} 1
...
```

## Prometheus text format

`render_prometheus(metrics, timestamp_ms=None)` follows the Prometheus text
exposition format 0.0.4:

- samples are grouped by metric name in first-seen order; each family emits one
  `# HELP` line and one `# TYPE` line, then its samples;
- a family may have several samples (different label values) but they must
  share the same `kind` and help text, or `ValueError` is raised;
- label values escape `\`, newline, and `"`; help text escapes `\` and newline;
- integer values print as integers, integer-valued floats print without a
  decimal point, other floats print with `repr`; booleans, NaN, and infinities
  are rejected with `ValueError`;
- when `timestamp_ms` (non-negative integer milliseconds since the epoch) is
  given, it is appended to every sample line; otherwise samples carry no
  timestamp;
- metric and label names are validated (`[a-zA-Z_:][a-zA-Z0-9_:]*` for metric
  names, `[a-zA-Z_][a-zA-Z0-9_]*` for label names, no duplicate labels).

`write_prometheus(path, metrics, timestamp_ms=None)` writes the rendered text
with UTF-8 and `\n` line endings and returns the number of samples written.

Example (`firebreak live-apply --rules rules.yaml --batch-size 2 --max-inflight 1`):

```
# HELP firebreak_live_batches_total Batches processed by the live path.
# TYPE firebreak_live_batches_total counter
firebreak_live_batches_total{engine="cpu-live"} 3
# HELP firebreak_live_packets_total Frames submitted to the live path.
# TYPE firebreak_live_packets_total counter
firebreak_live_packets_total{engine="cpu-live"} 5
...
# HELP firebreak_build_info Firebreak build information.
# TYPE firebreak_build_info gauge
firebreak_build_info{version="0.1.0"} 1
```

With `--engine gpu` on the RTX 3090 host the samples carry
`engine="gpu-live"` and the export ends with:

```
# HELP firebreak_live_gpu_info GPU device backing the live path.
# TYPE firebreak_live_gpu_info gauge
firebreak_live_gpu_info{engine="gpu-live",gpu="NVIDIA GeForce RTX 3090"} 1
```

The file can be scraped directly by a custom collector or dropped into the
`node_exporter` textfile collector directory.

## HTML dashboard

`render_dashboard(metrics, title="Firebreak live path", generated_at=None)`
returns one self-contained HTML page:

- no scripts and no external assets; all CSS is inline;
- one row per metric sample with the metric name, kind badge, help text,
  labels, value, and a bar relative to the largest absolute value in the
  snapshot (0% when every value is zero);
- all text (title, metric names, help, labels) is HTML-escaped;
- `generated_at` is optional; when given, it is rendered in UTC as
  `YYYY-MM-DD HH:MM:SS UTC` (naive datetimes are treated as UTC).

`write_dashboard(path, metrics, title=..., generated_at=None)` writes the page
with UTF-8 and `\n` line endings and returns the number of metric rows.

## HTTP scrape endpoint

`MetricsHttpServer(metrics, *, host="127.0.0.1", port=0,
title="Firebreak live path", include_timestamps=False)` serves the metric
model over HTTP using only the standard library:

| Route | Response |
| --- | --- |
| `GET /metrics` | `200`, `text/plain; version=0.0.4; charset=utf-8`, same bytes as `render_prometheus` (per-scrape millisecond timestamps when `include_timestamps=True`) |
| `GET /` and `GET /dashboard` | `200`, `text/html; charset=utf-8`, the HTML dashboard with a fresh `generated_at` |
| `GET /healthz` | `200`, `text/plain; charset=utf-8`, `ok` |
| any other path | `404`, `not found` |
| any other method | `405`, `method not allowed`, with `Allow: GET, HEAD` |

`HEAD` returns the same headers with no body, query strings are ignored when
routing, and `405` responses close the connection. `metrics` is either a fixed
iterable of `Metric` samples or a callable returning samples; a callable is
re-sampled on every scrape so a running live path can be scraped while it
works (sampling is serialized across concurrent requests). If the provider
raises or returns an invalid sample, the scrape returns `500 internal server
error` and the server keeps serving. Invalid constructor arguments (empty
host, out-of-range port, invalid static metric) raise `ValueError`.

`start()` binds the socket (port `0` picks an ephemeral port; read it from
`port`, `metrics_url`, or `dashboard_url`) and serves on a daemon thread;
`stop()` shuts down and closes the socket and is safe to call twice;
`serve_forever()` blocks until `stop()` or `KeyboardInterrupt`; the server is
also a context manager. `running` reports whether it is started. IPv6 hosts
use an IPv6 socket automatically. Request logging is suppressed.

## OTLP/HTTP JSON export

`otlp_metrics_request(metrics, *, time_unix_nano=None,
start_time_unix_nano=None, service_name="firebreak", service_version=None,
scope_name="firebreak.telemetry", scope_version=None,
resource_attributes=None)` builds an OTLP `ExportMetricsServiceRequest`
JSON structure from the same `Metric` sample list:

- one resource with `service.name` (`firebreak` by default),
  `service.version` (the package version), and any `resource_attributes`
  overrides;
- one instrumentation scope (default name `firebreak.telemetry`);
- one metric per distinct metric name, in first-seen order: counters become a
  `sum` with `aggregationTemporality: 2` (cumulative) and `isMonotonic: true`,
  gauges become a `gauge`;
- one data point per sample: labels become point `attributes` (`key` /
  `stringValue`), integer values (and whole-number floats) encode as `asInt`
  strings, other floats as `asDouble`; counters carry `startTimeUnixNano` and
  every point carries `timeUnixNano` in nanoseconds since the Unix epoch;
- `time_unix_nano` defaults to the current time and `start_time_unix_nano`
  defaults to `time_unix_nano`;
- mixed kinds or help texts within one family, invalid metric names, boolean
  or non-finite values, and negative or non-integer timestamps raise
  `ValueError`.

`render_otlp_json(...)` returns the compact JSON text (no extra whitespace).
`write_otlp(path, metrics, ...)` writes it as UTF-8 with `
` line endings
and a trailing newline and returns the number of samples written. Metric
values match the Prometheus and dashboard exports exactly.

`OtlpHttpExporter(endpoint, *, headers=None, timeout=10.0,
service_name=..., service_version=None, scope_name=..., scope_version=None,
resource_attributes=None, transport=None, clock=None)` POSTs the request body
to a full OTLP/HTTP collector URL (for example
`http://127.0.0.1:4318/v1/metrics`) using only the standard library:

- `endpoint` must be an absolute `http://` or `https://` URL with a host
  (`validate_otlp_endpoint`); anything else raises `ValueError`;
- every request sends `Content-Type: application/json` plus any extra
  `headers` (an explicit `Content-Type` header is ignored, and header names
  and values must be single-line);
- `timeout` is a positive number of seconds; `transport` can replace the
  network call with a callable `(url, body, headers, timeout) -> (status,
  response_body)` for tests; `clock` returns the export timestamp in
  nanoseconds and defaults to `time.time_ns`;
- `export(metrics)` returns the number of samples sent and records the HTTP
  status on `last_status`; transport errors and non-2xx responses raise
  `OtlpExportError` (including the status and up to 200 characters of
  response body) and never report a successful export.

## CLI

```
firebreak live-apply --rules RULES.yaml [--engine cpu|gpu] [--batch-size N]
    [--max-inflight N] [--quarantine-after N] [--reload INDEX=FILE]...
    [--threads N] [--json] [--prometheus FILE] [--dashboard FILE]
    [--otlp-file FILE] [--otlp-endpoint URL] [--otlp-header NAME=VALUE]...
    [--serve [HOST:]PORT [--serve-seconds N]] PCAP
```

- `--prometheus FILE` writes the Prometheus text export to `FILE`.
- `--dashboard FILE` writes the HTML dashboard to `FILE` (with the current
  UTC time as `generated_at`).
- `--otlp-file FILE` writes the OTLP/HTTP JSON request body to `FILE`.
- `--otlp-endpoint URL` POSTs the OTLP/HTTP JSON request body to `URL` and
  prints `otlp export: N samples to URL (HTTP STATUS)` to stderr.
- `--otlp-header NAME=VALUE` adds an HTTP header to `--otlp-endpoint`
  (repeatable). Without `--otlp-endpoint` the command prints
  `error: --otlp-header requires --otlp-endpoint` to stderr and exits `2`;
  invalid `--otlp-endpoint` or `--otlp-header` values fail argument parsing
  with exit `2`.
- `--serve [HOST:]PORT` starts the metrics HTTP endpoint with the run's final
  metric snapshot, prints `metrics scrape endpoint:
  http://HOST:PORT/metrics` to stderr, and blocks until Ctrl+C after the
  normal output is written. `HOST` defaults to `127.0.0.1`; port `0` picks a
  free port (the printed URL carries it); IPv6 literals use brackets
  (`[::1]:9105`).
- `--serve-seconds N` limits the endpoint lifetime to `N` seconds instead of
  waiting for Ctrl+C; it requires `--serve` (otherwise the command prints
  `error: --serve-seconds requires --serve` to stderr and exits `2`).

All flags are optional and combine freely with each other and with the
existing text or `--json` output. Exports are written before the normal
output is printed. If an export file cannot be written, the command prints
`error: cannot write metrics file ...`, `error: cannot write dashboard file
...`, or `error: cannot write OTLP file ...` to stderr, prints nothing to
stdout, and exits `1`. If an OTLP POST fails, the command prints `error:
cannot export OTLP metrics to URL: ...` to stderr, prints nothing to stdout,
and exits `1`. If the scrape
endpoint cannot bind, the command prints `error: cannot serve metrics on
HOST:PORT: ...` to stderr, prints nothing to stdout, and exits `1`. The
endpoint line always goes to stderr so `--json` stdout stays one JSON
document. Invalid rules, pcap, or GPU usage still exit `2` as in
[live-path.md](live-path.md).

## Python API

```python
from firebreak.livepath import LivePath, CpuBatchClassifier, run_live
from firebreak.telemetry import (
    OtlpHttpExporter,
    live_path_metrics,
    render_dashboard,
    render_otlp_json,
    render_prometheus,
    write_otlp,
    write_prometheus,
)

path = LivePath(CpuBatchClassifier(ruleset))
run_live(path, frames, batch_size=256)
samples = live_path_metrics(path.metrics(), engine="cpu-live")
text = render_prometheus(samples)
page = render_dashboard(samples)
otlp_body = render_otlp_json(samples)
write_otlp("metrics.otlp.json", samples)
OtlpHttpExporter(
    "http://127.0.0.1:4318/v1/metrics",
    headers={"Authorization": "Bearer token"},
).export(samples)
```

Helpers: `format_metric_value`, `escape_label_value`, `escape_help_text`.

Serving the same samples over HTTP:

```python
from firebreak.telemetry import MetricsHttpServer

server = MetricsHttpServer(samples, host="127.0.0.1", port=9105).start()
print(server.metrics_url)  # http://127.0.0.1:9105/metrics
# ... scrape with Prometheus or curl ...
server.stop()
```

## Follow-ups

- A background exporter process that scrapes a pipeline while it is still
  running (the replay and stage commands serve their final snapshot with
  `--serve`).
- StatsD shipping and multi-run time-series history.
- Grafana dashboard JSON built on the metric names above.
