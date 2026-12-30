# GPU flow hashing and rule classifier (Phase 1)

`firebreak.gpu` now carries the full offline GPU fast path: pack frames,
parse headers on the device (see [gpu-header-parser.md](gpu-header-parser.md)),
then run a second Numba CUDA kernel that hashes each packet's 5-tuple and
evaluates the compiled rule table in file order. The classifier mirrors the
CPU reference `firebreak.classifier.Classifier` exactly: ordered first-match
verdicts, the same CIDR/port/flag/protocol semantics from
[rule-format.md](rule-format.md), unparsed frames always taking the default
action, and per-rule plus default counters.

Only one host-to-device upload and one device-to-host copy are needed per
batch: the parse kernel and the classify kernel run back to back on the same
device arrays.

## Pipeline

1. `pack_frames` pads the batch into a `(count, width)` `uint8` matrix plus an
   `int32` length array and uploads both (same as the header parser stage).
2. The parse kernel fills device arrays `parsed`, `src_ip`, `dst_ip`,
   `protocol`, `src_port`, `dst_port`, `tcp_flags`.
3. The classify kernel (one thread per packet, 256 threads/block by default)
   computes the 5-tuple flow hash and scans the rule table in order, writing
   `rule_index` (`-1` for default) and `action` (index into
   `accept, drop, mark, log`).
4. Device results are copied back once; per-rule hit counts are accumulated on
   the host with `numpy.bincount` over non-negative `rule_index` values.

## Rule table

`compile_rule_table(ruleset)` turns a `RuleSet` into an `int64` matrix of shape
`(rule_count, 12)`, one row per rule in file order:

| Column | Constant | Meaning |
| --- | --- | --- |
| 0 | `COL_ACTION` | Action index into `VALID_ACTIONS` |
| 1 | `COL_PREDICATES` | Predicate presence bitmask |
| 2-3 | `COL_SRC_NETWORK`, `COL_SRC_MASK` | Source CIDR network and mask |
| 4-5 | `COL_DST_NETWORK`, `COL_DST_MASK` | Destination CIDR network and mask |
| 6 | `COL_PROTOCOL` | IPv4 protocol number |
| 7-8 | `COL_SRC_PORT_LO`, `COL_SRC_PORT_HI` | Inclusive source port range |
| 9-10 | `COL_DST_PORT_LO`, `COL_DST_PORT_HI` | Inclusive destination port range |
| 11 | `COL_TCP_FLAGS` | Required TCP flag bits |

Predicate bits: `SRC_PREDICATE=1`, `DST_PREDICATE=2`, `PROTOCOL_PREDICATE=4`,
`SRC_PORT_PREDICATE=8`, `DST_PORT_PREDICATE=16`, `TCP_FLAGS_PREDICATE=32`.
Absent predicates leave their bit clear and their columns at zero. CIDR
matching is `(addr & mask) == network`, which is the same masked compare the
CPU `Cidr.matches` uses; port ranges are inclusive and never match a packet
whose port is absent (`-1`); `tcp_flags` requires TCP (`protocol == 6`) with a
parsed flag byte and checks `(flags & mask) == mask`.

## Flow hash

`firebreak.flow.flow_hash(src_ip, dst_ip, protocol, src_port, dst_port)` is a
64-bit FNV-1a hash over five 32-bit words mixed in that order. Addresses are
unsigned 32-bit values, the protocol is its 8-bit number, and ports are
16-bit values with absent ports encoded as `0xFFFFFFFF` (the parser's `-1`
sentinel). Each word is XORed into the state and multiplied by the FNV-1a
prime modulo 2^64. The hash is directional, so request and response directions
of the same connection hash differently, and every frame — including
unparsed ones — gets a hash. `flow_hash_packet(packet)` is the CPU reference
for a decoded `Packet`.

## API

```python
from firebreak.gpu import classify_frames_gpu
from firebreak.rules import load_rules_file

ruleset = load_rules_file("rules.yaml")
batch = classify_frames_gpu(frames, ruleset)   # parse + hash + classify
print(batch.action_name(0), batch.rule_name(0), hex(int(batch.flow_hash[0])))
```

- `compile_rule_table(ruleset)` returns a `RuleTable` (`meta` matrix and
  `rule_names`); it is pure NumPy and works without a GPU.
- `classify_frames_gpu(frames, ruleset, threads_per_block=256)` returns a
  `VerdictBatch`. An empty batch returns empty arrays without touching the GPU;
  a non-empty batch on a host without CUDA raises `GpuUnavailableError`.
- `VerdictBatch` fields: `count`, `headers` (the same `HeaderBatch` as the
  parser stage), `rule_names`, `rule_index` (`int32`, `-1` for default),
  `action` (`uint8`, index into `VALID_ACTIONS`), `flow_hash` (`uint64`),
  `rule_hits` (`int64`, one count per rule), and `default_hits`. Helpers
  `action_name(i)` and `rule_name(i)` decode a row.

## CLI

`firebreak gpu-classify --rules RULES.yaml PCAP [--threads N] [--json]` runs
the GPU parser and classifier over a classic pcap and prints one verdict line
per packet in the same format as `firebreak pcap`, plus the GPU name and the
same counters:

```
0 1700000000.000001 tcp 10.1.2.3:40000 -> 192.168.1.10:443 accept allow-web
1 1700000000.000002 udp 10.0.0.1:5353 -> 8.8.8.8:53 accept dns-udp
2 1700000000.000003 icmp 10.0.0.1 -> 8.8.8.8 log log-icmp
3 1700000000.000004 unparsed - -> - drop default

GPU: NVIDIA GeForce RTX 3090
Packets: 4
Default (drop): 1
Rule allow-web (accept): 1
Rule log-icmp (log): 1
Rule dns-udp (accept): 1
Rule syn-only (mark): 0
Rule catch-all (mark): 0
```

With `--json`, one JSON document is printed. It has the same `packets`,
`default_action`, `default_hits`, `rules` and `verdicts` shape as
`firebreak pcap --json`, plus `engine` (`"gpu-classifier"`), `gpu`, and a
`flow_hash` field (16-digit lowercase hex string) on every verdict:

```json
{
  "engine": "gpu-classifier",
  "gpu": "NVIDIA GeForce RTX 3090",
  "packets": 4,
  "default_action": "drop",
  "default_hits": 1,
  "rules": [
    {"name": "allow-web", "action": "accept", "hits": 1}
  ],
  "verdicts": [
    {
      "index": 0,
      "timestamp": "1700000000.000001",
      "parsed": true,
      "protocol": "tcp",
      "src": "10.1.2.3",
      "src_port": 40000,
      "dst": "192.168.1.10",
      "dst_port": 443,
      "tcp_flags": 18,
      "action": "accept",
      "rule": "allow-web",
      "flow_hash": "0x9fd17f5180c013ff"
    }
  ]
}
```

Exit codes match the other subcommands: `0` success, `1` file I/O error, `2`
invalid rules, invalid pcap, usage error, or unavailable GPU toolchain.

## Testing on the RTX 3090

```powershell
python -m pytest tests/test_gpu_classifier.py -v
```

`tests/test_gpu_classifier.py` covers the rule-table layout (without a GPU),
the flow-hash reference vectors, empty-batch and missing-GPU error paths, a
21-frame fixture covering every rule predicate and value shape, explicit
CIDR/port/flag boundary cases, an empty ruleset, a 1100-frame multi-block
batch, a seeded differential fuzz run (12 random rulesets over 600 generated
and mutated frames, including unparsed traffic), and `gpu-classify` text/JSON
output compared against `firebreak pcap`. Every GPU case compares verdicts,
counters, headers and flow hashes against the CPU reference exactly.

Verified on 2026-12-30 on the RTX 3090 host
(`NVIDIA GeForce RTX 3090`, compute capability 8.6):

```
17 passed in 5.06s  (tests/test_gpu_classifier.py)
127 passed in 6.92s (full suite)
```
