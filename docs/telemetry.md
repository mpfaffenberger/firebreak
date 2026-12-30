# Telemetry: Prometheus exporter and HTML dashboard (Phase 5)

Phase 5 adds optional dashboards and telemetry exporters. `firebreak.telemetry`
turns the `LivePath.metrics()` dictionary into a small, stable metric model and
renders it two ways:

- **Prometheus text exposition format** for Prometheus or any
  OpenMetrics-compatible collector (`--prometheus FILE`);
- a **self-contained static HTML dashboard** with inline CSS and no scripts or
external assets (`--dashboard FILE`).

Both exports are generated from the same metric samples, so the numbers in the
dashboard and the scraped file always agree.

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

The per-fault record list (`faults`) is not a numeric metric and is not
exported; `fault_batches` and `fault_packets` carry the counts.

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
| `invalid_action_packets` | `firebreak_live_invalid_action_packets_total` | counter |
| `unparsed_frames` | `firebreak_live_unparsed_frames_total` | counter |
| `missing_verdict_packets` | `firebreak_live_missing_verdict_packets_total` | counter |
| `mismatched_verdict_packets` | `firebreak_live_mismatched_verdict_packets_total` | counter |
| `extra_verdicts` | `firebreak_live_extra_verdicts_total` | counter |
| `backpressure_events` | `firebreak_live_backpressure_events_total` | counter |
| `pending_batches` | `firebreak_live_pending_batches` | gauge |
| `max_inflight_batches` | `firebreak_live_max_inflight_batches` | gauge |

See [live-path.md](live-path.md) for what each counter means. Metric semantics
match the `LivePath.metrics()` values exactly; the exporter never adds or
derives counts.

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

## CLI

```
firebreak live-apply --rules RULES.yaml [--engine cpu|gpu] [--batch-size N]
    [--max-inflight N] [--threads N] [--json]
    [--prometheus FILE] [--dashboard FILE] PCAP
```

- `--prometheus FILE` writes the Prometheus text export to `FILE`.
- `--dashboard FILE` writes the HTML dashboard to `FILE` (with the current
  UTC time as `generated_at`).

Both flags are optional and combine freely with each other and with the
existing text or `--json` output. Exports are written before the normal
output is printed. If an export file cannot be written, the command prints
`error: cannot write metrics file ...` or `error: cannot write dashboard file
...` to stderr, prints nothing to stdout, and exits `1`. Invalid rules, pcap,
or GPU usage still exit `2` as in [live-path.md](live-path.md).

## Python API

```python
from firebreak.livepath import LivePath, CpuBatchClassifier, run_live
from firebreak.telemetry import (
    live_path_metrics,
    render_dashboard,
    render_prometheus,
    write_prometheus,
)

path = LivePath(CpuBatchClassifier(ruleset))
run_live(path, frames, batch_size=256)
samples = live_path_metrics(path.metrics(), engine="cpu-live")
text = render_prometheus(samples)
page = render_dashboard(samples)
```

Helpers: `format_metric_value`, `escape_label_value`, `escape_help_text`.

## Follow-ups

- An HTTP `/metrics` scrape endpoint or background exporter process.
- OTLP / StatsD shipping and multi-run time-series history.
- Metric families for other stages (flow table, NAT, signature alerts, rule
  generations, benchmark suite) following the same exporter model.
- Grafana dashboard JSON built on the metric names above.
