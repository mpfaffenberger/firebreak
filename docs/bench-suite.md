# Benchmark suite and regression thresholds

`firebreak bench-suite` turns the JSON reports from `firebreak bench --json`
(CPU reference) and `firebreak gpu-bench --json` (GPU classifier) into a
repeatable pass/fail gate. A small YAML suite manifest pairs each baseline
report with a candidate report and the thresholds that candidate must stay
within.

The manifest validation, report evaluation and text/`--json` output are also
ported to Blood (`blood/benchsuite.blood`, `firebreak bench-suite --suite FILE
[--json]`); the `bench-suite` telemetry exports remain Python-only for now.

## Suite manifest

```yaml
version: 1
name: firebreak-baseline
description: CPU replay and RTX 3090 GPU classify thresholds
defaults:
  max_throughput_regression: 0.10
  max_latency_regression: 0.10
checks:
  - name: cpu-replay
    baseline: reports/cpu-baseline.json
    candidate: reports/cpu-candidate.json
    max_throughput_regression: 0.05
    min_packets_per_second: 1000
  - name: gpu-classify-1024
    baseline: reports/gpu-baseline.json
    candidate: reports/gpu-candidate.json
    batch_size: 1024
```

Top-level keys:

- `version` (optional, default `1`): only `1` is supported.
- `name` (required): non-empty suite name.
- `description` (optional): free-text summary.
- `defaults` (optional): threshold values inherited by every check.
- `checks` (required): non-empty list of checks.

Each check accepts:

- `name` (required): unique non-empty check name.
- `baseline` (required): path to the baseline JSON report. Relative paths are
  resolved against the suite file's directory; absolute paths are used as-is.
- `candidate` (required): path to the candidate JSON report, resolved the same
  way.
- `max_throughput_regression` (optional, default `0.10`): largest allowed
  throughput drop as a fraction of the baseline (`0.10` = 10%).
- `max_latency_regression` (optional, default `0.10`): largest allowed
  increase in mean total latency as a fraction of the baseline.
- `min_packets_per_second` (optional, default `0`): absolute throughput floor;
  `0` disables the floor check.
- `batch_size` (optional): GPU sweep to compare. When omitted, GPU reports
  select the sweep named by `best_batch_size` in the report, falling back to
  the sweep with the highest throughput. CPU reports ignore this field
  (`baseline` and `candidate` must both be the same engine).

Unknown top-level, defaults or check keys, non-numeric or negative
thresholds, non-positive `batch_size`, and duplicate check names are rejected
as invalid manifests.

## Reports

Any JSON document with `engine` set to `cpu-reference` (`firebreak bench
--json`) or `gpu-classifier` (`firebreak gpu-bench --json`) is accepted. The
suite reads:

- `packets`, `rules`, `pcap`, `rules_count`, and `counters` from the report;
- `throughput.packets_per_second` and `timings_seconds.total.mean` for
  `cpu-reference` reports;
- the selected sweep's `throughput.packets_per_second` and
  `timings_seconds.total.mean` for `gpu-classifier` reports, plus the report's
  `gpu` device name.

Invalid JSON, unsupported engines, missing or non-numeric metrics, and GPU
reports that lack the requested `batch_size` sweep are rejected with an error.

## Evaluation

Each check evaluates independently and records every failure:

1. **Engine and batch size**: candidate engine must match the baseline, and the
   selected GPU batch size must match between baseline and candidate.
2. **Counters**: the candidate's classification counters must equal the
   baseline's exactly. Any difference fails the check, so performance numbers
   are only accepted when they still classify identically.
3. **Throughput**: if the baseline throughput is positive, candidate throughput
   must be at least `baseline * (1 - max_throughput_regression)`. When the
   baseline throughput is zero (for example an empty pcap), the relative check
   is skipped and the change fraction is reported as `null`.
4. **Latency**: if the baseline mean total time is positive, candidate mean
   total time must be at most `baseline * (1 + max_latency_regression)`.
5. **Throughput floor**: with `min_packets_per_second` above zero, candidate
   throughput must be at least that floor.

Regression fractions are reported as `throughput_change_fraction`
(`(candidate - baseline) / baseline`, negative means slower) and
`latency_change_fraction` (positive means slower).

## Usage

```powershell
python -m firebreak bench --rules rules.yaml --json trace.pcap > cpu-baseline.json
python -m firebreak bench --rules rules.yaml --json trace.pcap > cpu-candidate.json
python -m firebreak bench-suite --suite bench-suite.yaml
python -m firebreak bench-suite --suite bench-suite.yaml --json
python -m firebreak bench-suite --suite bench-suite.yaml --prometheus bench-suite.prom
python -m firebreak bench-suite --suite bench-suite.yaml --dashboard bench-suite.html
python -m firebreak bench-suite --suite bench-suite.yaml --otlp-file bench-suite.otlp.json
```

Exit codes:

- `0`: every check passed.
- `1`: at least one check failed a threshold or correctness gate.
- `2`: invalid suite manifest, invalid report, or unreadable file.

Text output prints one line per check with throughput and latency deltas and
counter status, indented lines for each failure, and a final summary:

```
Suite: firebreak-baseline (2 checks)
Description: CPU replay and RTX 3090 GPU classify thresholds
PASS cpu-replay (cpu-reference): throughput 9122 -> 9500 packets/s (+4.1%), latency 0.438 -> 0.421 ms (-3.9%), counters match
FAIL gpu-classify-1024 (gpu-classifier, batch 1024, NVIDIA GeForce RTX 3090): throughput 120000 -> 96000 packets/s (-20.0%), latency 0.020 -> 0.024 ms (+20.0%), counters match
  - throughput regression 20.0% exceeds limit 10.0%
  - mean latency regression 20.0% exceeds limit 10.0%

Suite failed: 1/2 checks passed
```

With `--json`, one JSON document is printed:

```json
{
  "suite": "firebreak-baseline",
  "description": "CPU replay and RTX 3090 GPU classify thresholds",
  "path": "bench-suite.yaml",
  "passed": false,
  "checks": 2,
  "failed": 1,
  "results": [
    {
      "name": "gpu-classify-1024",
      "passed": false,
      "baseline_path": "reports/gpu-baseline.json",
      "candidate_path": "reports/gpu-candidate.json",
      "batch_size": 1024,
      "thresholds": {
        "max_throughput_regression": 0.1,
        "max_latency_regression": 0.1,
        "min_packets_per_second": 0.0
      },
      "baseline": {
        "engine": "gpu-classifier",
        "pcap": "trace.pcap",
        "rules": "rules.yaml",
        "packets": 4,
        "rules_count": 2,
        "batch_size": 1024,
        "gpu": "NVIDIA GeForce RTX 3090",
        "packets_per_second": 120000.0,
        "mean_total_seconds": 0.02,
        "counters": {"packets": 4, "default_action": "drop", "default_hits": 2, "rules": []}
      },
      "candidate": {
        "engine": "gpu-classifier",
        "pcap": "trace.pcap",
        "rules": "rules.yaml",
        "packets": 4,
        "rules_count": 2,
        "batch_size": 1024,
        "gpu": "NVIDIA GeForce RTX 3090",
        "packets_per_second": 96000.0,
        "mean_total_seconds": 0.024,
        "counters": {"packets": 4, "default_action": "drop", "default_hits": 2, "rules": []}
      },
      "throughput_change_fraction": -0.2,
      "latency_change_fraction": 0.2,
      "counters_match": true,
      "failures": [
        "throughput regression 20.0% exceeds limit 10.0%",
        "mean latency regression 20.0% exceeds limit 10.0%"
      ]
    }
  ]
}
```

## Telemetry export

`firebreak bench-suite` accepts the same export flags as the stage commands:

- `--prometheus FILE` writes the gate metrics in Prometheus text format;
- `--dashboard FILE` writes the self-contained HTML dashboard;
- `--otlp-file FILE` writes the OTLP/HTTP JSON metrics request body.

The metrics come from `firebreak.telemetry.bench_suite_metrics(result)` and are
labeled `engine="bench-suite"` and `suite="<suite name>"`: suite-level
`firebreak_bench_suite_passed` (1/0), `firebreak_bench_suite_checks`, and
`firebreak_bench_suite_failed`; per-check gauges (also labeled `check` and
`benchmark_engine`, the candidate report's engine) for passed (1/0), failure
count, counters match (1/0), baseline/candidate throughput and mean total
seconds, and the signed `throughput_change_fraction`/`latency_change_fraction`
(omitted when the baseline was zero). See [telemetry.md](telemetry.md) for the
full metric table.

Exports are written before the text or `--json` output, and a failing suite
still writes its metrics (`firebreak_bench_suite_passed 0`) before exiting `1`.
An unwritable export path prints `error: cannot write metrics file ...`,
`error: cannot write dashboard file ...`, or `error: cannot write OTLP file
...` to stderr, prints nothing to stdout, and exits `1`.

## Scope and next steps

- The suite compares reports; it does not run benchmarks itself. Generate both
  reports first with `firebreak bench` / `firebreak gpu-bench`, then run the
  gate in CI or a scheduled job.
- Timings are host- and load-dependent, so baseline and candidate reports
  should come from the same machine and comparable runs; thresholds exist to
  absorb normal jitter.
- Possible follow-ups: a command to record baselines and repeated-run
  aggregation with variance. Gate results can already be exported as
  Prometheus/dashboard/OTLP metrics with `--prometheus`, `--dashboard`, and
  `--otlp-file` (see [telemetry.md](telemetry.md)).
