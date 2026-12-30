# CPU replay benchmark harness

`firebreak bench` measures end-to-end offline replay through the CPU reference
engine. It is the baseline harness for later GPU comparisons: the CLI and JSON
report already carry the common fields (fixture identity, rule-set size,
timings, throughput, counters, and environment fingerprint) that the Phase 1
GPU benchmark will extend with batch size, transfer time, kernel time, and host
overhead.

## What is measured

Each timed run replays the whole pcap from scratch through the same path as
`firebreak pcap`:

1. **parse** — open the pcap file, read every record, and decode each frame
   into its `Packet` representation (`iter_pcap_file`).
2. **classify** — run the scalar first-match `Classifier` over the decoded
   packets, including verdict objects and per-rule/default counters.
3. **total** — wall-clock time for parse + classify, measured with
   `time.perf_counter`.

`--warmup N` runs are executed first and discarded. `--repeat N` timed runs are
recorded individually, and the report aggregates mean, min, and max for each
stage. Every timed run must produce identical classification counters; a
mismatch aborts the benchmark instead of reporting untrustworthy numbers.

Throughput is derived from the **mean** total replay time:

- `packets_per_second` = packets / mean total seconds (0 for an empty pcap)
- `nanoseconds_per_packet` = mean total seconds / packets × 1e9 (0 for an empty pcap)
- `pcap_bytes_per_second` = pcap file size / mean total seconds

`pcap_bytes` is the file size on disk, including pcap headers and record
headers, not the on-wire byte count.

The environment block records the Firebreak version, Python version and
implementation, OS platform, machine, processor string, logical CPU count, and
GPU identity from `nvidia-smi` when available (`name`, `driver_version`,
`compute_capability`); `gpu` is `null` when `nvidia-smi` is missing or fails.

## Usage

```powershell
python -m firebreak bench --rules path\to\rules.yaml path\to\trace.pcap
python -m firebreak bench --rules path\to\rules.yaml --repeat 5 --warmup 2 path\to\trace.pcap
python -m firebreak bench --rules path\to\rules.yaml --json path\to\trace.pcap
```

Defaults are `--repeat 3` and `--warmup 1`. `--repeat` must be at least 1 and
`--warmup` must be zero or more. Exit codes match `firebreak pcap`: `0` success,
`1` file I/O error, `2` invalid rules, invalid pcap, or usage error.

Text output prints one line per timed run, then mean timings, derived
throughput, and the classification counters:

```
Engine: cpu-reference
Pcap: trace.pcap (4 packets, 268 bytes)
Rules: rules.yaml (2 rules, default drop)
Repeats: 2 (warmup 1)

Run 0: 0.454 ms (parse 0.423 ms, classify 0.031 ms) 8807 packets/s
Run 1: 0.423 ms (parse 0.396 ms, classify 0.027 ms) 9461 packets/s

Mean: total 0.438 ms (parse 0.410 ms, classify 0.029 ms)
Throughput: 9122 packets/s, 109625 ns/packet, 0.583 MiB/s
Counters: 4 packets, default (drop) 2
Rule allow-web (accept): 1
Rule log-icmp (log): 1
```

## JSON output

With `--json`, one JSON document is printed:

```json
{
  "engine": "cpu-reference",
  "pcap": "trace.pcap",
  "rules": "rules.yaml",
  "packets": 4,
  "pcap_bytes": 268,
  "rules_count": 2,
  "default_action": "drop",
  "repeats": 2,
  "warmup": 1,
  "environment": {
    "firebreak_version": "0.1.0",
    "python_version": "3.12.4",
    "python_implementation": "CPython",
    "platform": "Windows-11-10.0.22631-SP0",
    "machine": "AMD64",
    "processor": "AMD64 Family 25 Model 33 Stepping 0, AuthenticAMD",
    "cpu_count": 32,
    "gpu": {
      "name": "NVIDIA GeForce RTX 3090",
      "driver_version": "556.12",
      "compute_capability": "8.6"
    }
  },
  "timings_seconds": {
    "parse": {"mean": 0.000412, "min": 0.000396, "max": 0.000423},
    "classify": {"mean": 0.000029, "min": 0.000027, "max": 0.000031},
    "total": {"mean": 0.000438, "min": 0.000423, "max": 0.000454}
  },
  "throughput": {
    "packets_per_second": 9122.0,
    "nanoseconds_per_packet": 109625.0,
    "pcap_bytes_per_second": 611000.0
  },
  "runs": [
    {
      "parse_seconds": 0.000423,
      "classify_seconds": 0.000031,
      "total_seconds": 0.000454
    }
  ],
  "counters": {
    "packets": 4,
    "default_action": "drop",
    "default_hits": 2,
    "rules": [
      {"name": "allow-web", "action": "accept", "hits": 1},
      {"name": "log-icmp", "action": "log", "hits": 1}
    ]
  }
}
```

`counters` is the same structure emitted in the summary of `firebreak pcap`.

## Scope and next steps

- The Phase 5 regression gate (`firebreak bench-suite`, see
  [bench-suite.md](bench-suite.md)) compares baseline and candidate reports
  from `firebreak bench --json` and `firebreak gpu-bench --json` against
  throughput, latency, and counter-equality thresholds.
- This command measures the CPU reference baseline. The Phase 1 GPU companion
  is `firebreak gpu-bench`: see [gpu-benchmarking.md](gpu-benchmarking.md) for
  batch-size sweeps, kernel time, PCIe transfer overhead, and the JSON report
  schema; the top-level `engine` field and `runs` list remain the extension
  points.
- Timings are wall-clock and include Python overhead, so treat small fixture
  results as smoke checks rather than steady-state throughput. Use a realistic
  pcap and several repeats for meaningful comparisons, and compare results only
  on the same host and Python environment.
- Throughput here is end-to-end single-threaded Python replay, not line-rate
  packet processing.
