# GPU classification benchmark: batch-size sweeps and PCIe overhead

`firebreak gpu-bench` measures the Phase 1 GPU parse + classify pipeline over
a classic pcap while sweeping batch sizes. It separates GPU kernel time from
host packing, host-to-device upload, device-to-host download, and residual
host/launch overhead, so the batch-size report shows whether a run is
kernel-bound or transfer-bound. It is the GPU companion to the CPU baseline in
[benchmarking.md](benchmarking.md) and the last Phase 1 roadmap item.

## Pipeline and measured stages

Each pass replays the whole pcap in consecutive batches of the selected size
(the last batch may be smaller). For every batch the same path as
`classify_frames_gpu` runs: pack frames, upload the padded frame matrix and
lengths, run the parse kernel, run the classify kernel on the same device
arrays, copy results back, and accumulate counters on the host with
`numpy.bincount`. Stage timings are summed over all batches in a pass:

| Stage | What it covers |
| --- | --- |
| `pack` | Host `pack_frames`: zero-pad frames into a `(count, width)` `uint8` matrix and an `int32` length array |
| `h2d` | Host-to-device upload of the frame matrix and lengths, device allocations for all outputs, and `cuda.synchronize()` |
| `kernel` | Device execution time of the parse + classify kernels, measured with CUDA events around the two launches |
| `d2h` | Copying all outputs back to the host: `parsed`, `src_ip`, `dst_ip`, `protocol`, `src_port`, `dst_port`, `tcp_flags`, `rule_index`, `action`, `flow_hash` |
| `host` | Residual wall time: `total - pack - h2d - kernel - d2h` (clamped at 0), i.e. kernel launch latency, per-batch Python overhead and host counter aggregation |
| `transfer` | `h2d + d2h`; reported as a fraction of `total` |
| `total` | Wall-clock time (`time.perf_counter`) for the whole pass |

Because `host` is the residual, the reported stage times sum to `total` for
every pass. The rule table is uploaded once before any pass (control-plane
work) and its one-time upload time and size are reported at the top level,
not per batch.

### Transfer byte accounting

Per batch, upload bytes are `count * width + count * 4` (padded frame matrix
plus `int32` lengths) and download bytes are `count * 35`
(`HEADER_BYTES_PER_PACKET = 22` plus `VERDICT_BYTES_PER_PACKET = 13`). Because
`width` is the longest frame *in that batch*, padding makes upload bytes
slightly larger for small batch sizes when frame lengths vary.

## Sweep, warmup, and correctness guard

- `--batch-sizes` accepts a comma-separated list of positive batch sizes
  (default `256,1024,4096`); sweeps are reported in the order given.
- Before timing, the CUDA context is initialized, the rule table is uploaded,
  and both kernels are compiled/loaded with one throwaway frame so JIT compile
  time is never reported as kernel time.
- `--warmup N` (default 1) runs N untimed full passes per batch size;
  `--repeat N` (default 3) records N timed passes and reports mean, min, and
  max per stage.
- Every pass (warmup and timed) is checked against the CPU reference
  `firebreak.classifier.Classifier` counters. Any mismatch aborts the
  benchmark with an error instead of reporting untrustworthy numbers.

Throughput is derived from the mean total pass time:
`packets_per_second = packets / mean total seconds` and
`nanoseconds_per_packet = mean total seconds / packets * 1e9` (0 for an empty
pcap). `transfer_overhead_fraction` and `kernel_fraction` divide the mean
`transfer` and `kernel` times by the mean `total`. `best_batch_size` picks the
batch size with the highest mean throughput.

## Usage

```powershell
python -m firebreak gpu-bench --rules path\to\rules.yaml path\to\trace.pcap
python -m firebreak gpu-bench --rules path\to\rules.yaml --batch-sizes 64,256,1024,4096 --repeat 3 --warmup 1 path\to\trace.pcap
python -m firebreak gpu-bench --rules path\to\rules.yaml --json path\to\trace.pcap
```

Options: `--rules/-r` (required), `--batch-sizes` (default `256,1024,4096`),
`--threads` (default 256), `--repeat` (default 3, at least 1), `--warmup`
(default 1, zero or more), `--json`. Exit codes match the other subcommands:
`0` success, `1` file I/O error, `2` invalid rules, invalid pcap, usage error,
or unavailable GPU toolchain.

## Example text output

From a real RTX 3090 run over a synthetic 4096-packet fixture (3 rules,
traffic split across TCP port 80, UDP port 53, ICMP, an unmatched TCP flow,
and unparsed ARP frames; 256 threads/block, repeat 3, warmup 1):

```
Engine: gpu-classifier
GPU: NVIDIA GeForce RTX 3090
Pcap: firebreak-demo.pcap (4096 packets, 265648 bytes)
Rules: firebreak-demo.yaml (3 rules, default drop)
Threads per block: 256
Repeats: 3 (warmup 1)
Rule table upload: 0.712 ms (288 bytes)

Batch size 64: 64 batches/run, mean 274.123 ms, 14942 packets/s (66924 ns/packet)
  pack 15.353 ms, h2d 146.322 ms, kernel 28.670 ms, d2h 59.537 ms, host 24.240 ms, transfer 205.859 ms
  transfer 75.1% of total, kernel 10.5% of total, bytes/run upload 237568, download 143360

Batch size 256: 16 batches/run, mean 78.821 ms, 51966 packets/s (19243 ns/packet)
  pack 14.047 ms, h2d 36.361 ms, kernel 8.806 ms, d2h 15.132 ms, host 4.475 ms, transfer 51.493 ms
  transfer 65.3% of total, kernel 11.2% of total, bytes/run upload 237568, download 143360

Batch size 1024: 4 batches/run, mean 29.862 ms, 137164 packets/s (7291 ns/packet)
  pack 13.978 ms, h2d 8.754 ms, kernel 1.868 ms, d2h 3.825 ms, host 1.437 ms, transfer 12.579 ms
  transfer 42.1% of total, kernel 6.3% of total, bytes/run upload 237568, download 143360

Batch size 4096: 1 batches/run, mean 17.680 ms, 231670 packets/s (4316 ns/packet)
  pack 13.941 ms, h2d 1.977 ms, kernel 0.515 ms, d2h 0.965 ms, host 0.282 ms, transfer 2.942 ms
  transfer 16.6% of total, kernel 2.9% of total, bytes/run upload 237568, download 143360

Best batch size by throughput: 4096

Counters: 4096 packets, default (drop) 1029
Rule allow-web (accept): 1707
Rule log-icmp (log): 577
Rule dns-udp (accept): 783
```

On the same fixture and host, `firebreak bench` measured the CPU reference at
about 81 ms per replay (50k packets/s, 19.8 us/packet). The sweep makes the
tradeoff explicit: at batch size 64 most of the wall time is per-batch PCIe
and allocation overhead (75% transfer + launch/host), while at 4096 the
kernel is under 3% and host packing dominates. These are smoke-scale numbers,
not production claims.

## JSON output

With `--json`, one JSON document is printed. Top-level fields mirror
`firebreak bench` (`engine`, `pcap`, `rules`, `packets`, `pcap_bytes`,
`rules_count`, `default_action`, `repeats`, `warmup`, `environment`,
`counters`) and add `gpu`, `threads_per_block`, `rule_table_upload_bytes`,
`rule_table_upload_seconds`, `best_batch_size`, and `sweeps`. Each sweep has
`batch_size`, `batches_per_run`, `packets`, `timings_seconds` (mean/min/max for
`pack`, `h2d`, `kernel`, `d2h`, `host`, `transfer`, `total`), `throughput`,
`transfer_bytes` (`upload`, `download`, `total`),
`transfer_overhead_fraction`, `kernel_fraction`, and `counters`:

```json
{
  "engine": "gpu-classifier",
  "pcap": "firebreak-demo.pcap",
  "rules": "firebreak-demo.yaml",
  "packets": 4096,
  "pcap_bytes": 265648,
  "rules_count": 3,
  "default_action": "drop",
  "gpu": "NVIDIA GeForce RTX 3090",
  "threads_per_block": 256,
  "repeats": 1,
  "warmup": 1,
  "rule_table_upload_bytes": 288,
  "rule_table_upload_seconds": 0.000588,
  "best_batch_size": 4096,
  "environment": {
    "firebreak_version": "0.1.0",
    "python_version": "3.12.4",
    "python_implementation": "CPython",
    "platform": "Windows-11-10.0.22631-SP0",
    "machine": "AMD64",
    "cpu_count": 32,
    "gpu": {
      "name": "NVIDIA GeForce RTX 3090",
      "driver_version": "556.12",
      "compute_capability": "8.6"
    }
  },
  "sweeps": [
    {
      "batch_size": 4096,
      "batches_per_run": 1,
      "packets": 4096,
      "timings_seconds": {
        "pack": {"mean": 0.013906, "min": 0.013906, "max": 0.013906},
        "h2d": {"mean": 0.002005, "min": 0.002005, "max": 0.002005},
        "kernel": {"mean": 0.000589, "min": 0.000589, "max": 0.000589},
        "d2h": {"mean": 0.001010, "min": 0.001010, "max": 0.001010},
        "host": {"mean": 0.000214, "min": 0.000214, "max": 0.000214},
        "transfer": {"mean": 0.003015, "min": 0.003015, "max": 0.003015},
        "total": {"mean": 0.017723, "min": 0.017723, "max": 0.017723}
      },
      "throughput": {
        "packets_per_second": 231113.4,
        "nanoseconds_per_packet": 4326.9
      },
      "transfer_bytes": {"upload": 237568, "download": 143360, "total": 380928},
      "transfer_overhead_fraction": 0.1701,
      "kernel_fraction": 0.0332,
      "counters": {
        "packets": 4096,
        "default_action": "drop",
        "default_hits": 1029,
        "rules": [
          {"name": "allow-web", "action": "accept", "hits": 1707},
          {"name": "log-icmp", "action": "log", "hits": 577},
          {"name": "dns-udp", "action": "accept", "hits": 783}
        ]
      }
    }
  ],
  "counters": {
    "packets": 4096,
    "default_action": "drop",
    "default_hits": 1029,
    "rules": [
      {"name": "allow-web", "action": "accept", "hits": 1707},
      {"name": "log-icmp", "action": "log", "hits": 577},
      {"name": "dns-udp", "action": "accept", "hits": 783}
    ]
  }
}
```

## Testing on the RTX 3090

```powershell
python -m pytest tests/test_gpu_bench.py -v
```

`tests/test_gpu_bench.py` covers batch splitting and `--batch-sizes` parsing,
parameter validation, missing-GPU and CLI error paths without a GPU, JSON
schema/derived-metric checks on synthetic results, and (on the RTX 3090) a
four-batch-size sweep whose counters must match the CPU reference on every
pass, exact transfer byte accounting, empty-pcap handling, and `gpu-bench`
text/JSON output compared with `firebreak pcap --json`.

## Scope and follow-ups

- Every batch allocates fresh device arrays; `h2d`/`d2h` include those
  allocations and synchronizations. Reusing preallocated buffers per batch
  size (and pinned host memory) is the obvious next optimization, and this
  harness can measure it directly.
- Timings are wall-clock on a single stream; CUDA graphs and async pipelining
  across batches are not measured yet.
- Use realistic captures and several repeats for tuning decisions. Small
  fixture numbers are smoke checks.
