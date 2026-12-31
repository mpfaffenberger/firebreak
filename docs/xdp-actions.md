# XDP action shim: verdict map and kernel verdict application (Phase 4)

Phase 4's live path (`firebreak.livepath`) maps classifier verdicts to
fail-closed `pass`/`drop` decisions with `log`/`mark` side flags, and the
AF_XDP/DPDK models enforce those decisions in userspace (`XdpVerdictSink`,
`DpdkVerdictSink`). The kernel verdict-application boundary is one step
further out: the XDP program running on the NIC looks up the verdict the
userspace classifier published in a BPF map and returns an XDP action.
`firebreak.xdpaction` models that boundary in platform-independent Python so
its fail-closed rules can be tested offline on the CPU reference and the RTX
3090, matching the offline-model approach used in [xdp.md](xdp.md) and
[dpdk.md](dpdk.md).

This is a reference model: it makes no BPF syscalls and loads no XDP
program. The emitted eBPF verdict program and its in-process
interpreter are modelled in `firebreak.xdpprogram` / `firebreak
xdp-program` (see [xdp-program.md](xdp-program.md)); loading maps and
attaching the program on a Linux host remains open, see
[Follow-ups](#follow-ups). `firebreak xdp-apply` replays a pcap through
`LivePath` -> verdict map -> action shim with the CPU reference or the GPU
engine.

## Model

### Actions and verdict entries

`XdpAction` uses the Linux UAPI `enum xdp_action` codes:

| Action | Code | Meaning |
| --- | --- | --- |
| `XDP_ABORTED` | 0 | abort processing with a trace point (drop) |
| `XDP_DROP` | 1 | drop the frame |
| `XDP_PASS` | 2 | pass the frame up the stack |
| `XDP_TX` | 3 | transmit the frame back out the same port |
| `XDP_REDIRECT` | 4 | redirect the frame to another port/cpumap |

The shim only ever returns `XDP_PASS` or `XDP_DROP`; the other codes exist in
the model so corrupt or unsupported map values can be rejected fail-closed.

`XdpVerdictEntry` is one verdict map value:

- `action`: an XDP action code kept as an `int` so invalid values can be
  modelled and rejected;
- `frame`: the frame index the entry was made for;
- `generation`: the policy generation that produced the entry;
- `flags`: `VERDICT_FLAG_LOG` (1) and `VERDICT_FLAG_MARK` (2) side flags.

`entry_from_decision(decision, generation=0)` maps one `LiveDecision`:
`pass` publishes `XDP_PASS`, `drop` publishes `XDP_DROP`, and the decision's
`log`/`mark` flags are copied. Any other enforcement action fails closed to
`XDP_DROP` with the log flag and without the mark flag.

### Verdict map

`XdpVerdictMap(slots=256)` is a fixed-size array map keyed by
`frame_index % slots`. `put(entry)` validates the entry (integer action code,
`frame >= 0`, `generation >= 0`, flags subset of `VERDICT_FLAG_LOG |
VERDICT_FLAG_MARK`), writes it into its frame's slot, and counts `published`
and `overwrites` (writes that replaced an occupied slot). `get(frame_index)`
returns the slot's entry or `None`; `reset()` clears the slots; `stats()`
returns `slots`, `occupied`, `published`, and `overwrites`.

Because frames `i`, `i + slots`, ... share a slot, every entry carries its
frame index and policy generation so the kernel side can prove the entry was
made for the frame and policy it is enforcing. A map with fewer slots than
frames in a batch therefore cannot silently apply one frame's verdict to
another: the overwritten frames fail closed (see below).

### Userspace sink

`VerdictMapSink(verdict_map, generation=0)` implements the ingest
`VerdictSink` contract (`emit(decision)`): it maps each live decision to a
verdict entry stamped with the active policy generation and publishes it into
the map. Set `sink.generation` when a rule reload activates a new policy.
Decisions whose enforcement action is neither `pass` nor `drop` are published
fail-closed (`XDP_DROP` + log, never mark) and counted in
`invalid_decisions`. Upstream decision semantics are in
[live-path.md](live-path.md).

### Kernel-side action shim

`XdpActionShim(verdict_map)` emulates the BPF program: `apply(frame_index,
generation)` and `apply_batch(frame_indexes, generation)` return
`XdpActionResult(index, action, flags, reason)` for each frame. Lookups are
checked in this order, and every failed check applies `XDP_DROP` with the
log flag and never the mark flag:

| Check | Reason | Result |
| --- | --- | --- |
| slot is empty | `missing-verdict` | `XDP_DROP`, log |
| slot holds entry for another frame | `mismatched-verdict` | `XDP_DROP`, log |
| entry generation != active generation | `stale-verdict` | `XDP_DROP`, log |
| action is not `XDP_PASS`/`XDP_DROP` | `invalid-action` | `XDP_DROP`, log |
| `XDP_PASS` entry | `pass` | `XDP_PASS`, recorded log/mark flags |
| `XDP_DROP` entry | `drop` | `XDP_DROP`, recorded log flag only |

Invalid action codes include `XDP_TX`, `XDP_REDIRECT`, `XDP_ABORTED`, and any
unknown integer. `mark` never upgrades a drop: a `XDP_DROP` entry that carries
the mark flag still drops, the mark flag is stripped from the result, and the
shim counts it in `mark_ignored`. Fail-closed results always have `log=True`
and `mark=False`. A negative frame index or generation raises `ValueError`
(API misuse; the kernel side never sees negative indices).

`XdpActionResult` exposes `passed`, `dropped`, `log`, and `mark` properties and
`to_dict()` (`index`, `action` as `XDP_PASS`/`XDP_DROP`, `action_code`, `log`,
`mark`, `reason`).

## Batch application

`run_xdp_actions(path, frames, *, batch_size=256, verdict_map=None,
sink=None, shim=None, generation=None)` drives the whole pipeline:

1. frames are processed in contiguous batches of `batch_size` through
   `LivePath.process_batch`;
2. the live decisions are published through the sink into the verdict map,
   stamped with the active policy generation (`path.metrics()`
   `policy_generation`, or the `generation=` override);
3. the shim applies that batch before the next batch writes into the map, so
   slots can be reused across batches when `slots >= batch_size` without
   mismatches;
4. one `XdpActionResult` per frame is returned in input order.

Consequences:

- With `slots >= batch_size`, actions match `run_live` decisions (`pass` ->
  `XDP_PASS`, `drop` -> `XDP_DROP`, log/mark preserved). Fail-closed live
  decisions (unparsed frames, classifier faults, quarantined batches) are
  published as `XDP_DROP` + log entries, so the shim applies `XDP_DROP` with
  the log flag and reason `drop`.
- With `slots < batch_size`, later frames overwrite earlier frames' slots in
  the same batch; the clobbered frames fail closed with `mismatched-verdict`.
- Applying a batch under a newer policy generation without republishing its
  entries fails closed with `stale-verdict`.
- Empty input returns an empty list.

## Kernel-shim path in the AF_XDP and DPDK pumps

`VerdictShimPath(verdict_map=None, shim=None, *, slots=None, generation=0)`
in `firebreak.xdpaction` pairs an `XdpVerdictMap`, its `VerdictMapSink`
publisher, and an `XdpActionShim` for per-decision use inside the live pumps.
`apply(decision, generation=None)` publishes the decision stamped with
`generation` (or the per-decision override) and
immediately applies that frame's entry through the shim, returning the
`XdpActionResult`; because each decision is applied right after it is
published, a later frame reusing a slot counts a map overwrite but never
clobbers an unapplied verdict, so any slot count is safe. `stats()` exposes
the unprefixed map/publisher/shim counters, and `verdict_shim_metrics(prefix,
path)` prefixes them (`xdp_verdict_*`, `dpdk_verdict_*`, or
`adapter_verdict_*`) or returns zeros when the path is disabled.

`XdpVerdictSink(source, verdict_path=None)`,
`DpdkVerdictSink(source, verdict_path=None)` and
`XdpPumpSink(source, verdict_path=None)` (`firebreak.xdpadapter`, which
stamps each published entry with `decision.generation`) accept an optional
`VerdictShimPath`. With it set, each matched decision is published into the
map and applied through the shim, and enforcement follows the shim result
(`XDP_PASS` -> TX reinjection, `XDP_DROP` -> free the UMEM chunk or mbuf
chain); shim fail-closed drops use the log flag, never the mark flag, and
are counted. Unmatched decisions are counted without being published. With
the path disabled every `*_verdict_*` counter is 0 and behavior is unchanged.

`firebreak xdp-replay --verdict-map-slots N` and `firebreak dpdk-replay
--verdict-map-slots N` enable the path with N map slots (default off), print
a `Verdict shim:` summary line in text output, include the `xdp_verdict_*` /
`dpdk_verdict_*` counters in `--json`, and export them through the existing
`xdp_model_metrics` / `dpdk_model_metrics` families:

| Counter | Meaning |
| --- | --- |
| `*_verdict_map_slots` | Verdict map slots (0 when disabled) |
| `*_verdict_published` | Decisions published into the map |
| `*_verdict_map_overwrites` | Writes that replaced an occupied slot |
| `*_verdict_invalid_decisions` | Decisions mapped fail-closed by the publisher |
| `*_verdict_fail_closed_drops` | Frames the shim dropped fail-closed |
| `*_verdict_missing_verdicts` | `missing-verdict` fail-closed drops |
| `*_verdict_stale_verdicts` | `stale-verdict` fail-closed drops |
| `*_verdict_mismatched_verdicts` | `mismatched-verdict` fail-closed drops |
| `*_verdict_invalid_actions` | `invalid-action` fail-closed drops |

Example:

```
firebreak xdp-replay --rules rules.yaml --verdict-map-slots 64 trace.pcap
firebreak dpdk-replay --rules rules.yaml --verdict-map-slots 64 trace.pcap

Verdict shim: 64 slots, 5 published, 0 overwrites, 0 invalid decisions, 0 fail-closed drops (0 missing, 0 stale, 0 mismatched, 0 invalid actions)
```

## Sharded verdict maps for DPDK multi-queue ingestion

DPDK multi-queue RSS steering sends the frames of a flow to a fixed RX
queue, but an unsharded verdict map would still let a frame on RX queue 0
overwrite the slot of a frame on RX queue 1. `ShardedVerdictMap(shards,
slots=256)` keeps one independent `XdpVerdictMap` per shard (RX queue), so
`put(queue, entry)` and `get(queue, frame_index)` only touch that queue's
map and frames on different RX queues never share a slot namespace. Queues
outside `0..shards - 1` (or non-integer queues) raise `IndexError` from
`map_for`, `put`, and `get`. `stats()` returns the aggregate configuration
and counters (`shards`, `slots_per_shard`, `map_slots`, `occupied`,
`published`, `overwrites`) plus each shard's `XdpVerdictMap.stats()` under
`per_shard`; `reset()` clears every shard.

`ShardedActionShim(verdict_map)` keeps one `XdpActionShim` per shard and
delegates `apply(queue, frame_index, generation)` and `apply_batch(queue,
frame_indexes, generation)` to the shard for `queue`. An invalid or
out-of-range queue fails closed to `XDP_DROP` with the log flag (never
mark) and reason `missing-shard`, counted in `missing_shards`. All other
lookup checks are the per-shard `XdpActionShim` rules: missing, mismatched,
stale generation, invalid action, and `XDP_PASS`/`XDP_DROP` handling.
`stats()` aggregates the per-shard counters plus `missing_shards`, and
`metrics()` returns them as `xdp_action_*` keys (including
`xdp_action_missing_shards`).

`DpdkQueueVerdictSink(source, verdict_map=None, shim=None, *, generation=0)`
accepts an optional `ShardedVerdictMap` with one shard per RX queue (a
mismatched shard count, a shim without a map, or a negative/non-integer
generation raises `ValueError`; a shim is created over the map when not
given). With it enabled each matched decision is published into its RX
queue's shard stamped with `generation` and immediately enforced through
the shim; `pass` vs `drop` (and the log/mark flags) follow the shim result,
so every shim fail-closed reason frees the mbuf chain with the log flag and
never the mark flag. Enforcement actions other than `pass`/`drop` are
counted in `invalid_decisions`; unmatched decisions are counted without
being published. `sharded_verdict_metrics(prefix, verdict_map, shim,
invalid_decisions=...)` prefixes the counters, or returns zeros when the
map is disabled:

| Counter (`dpdk_mq_*` via `DpdkQueueVerdictSink.metrics()`) | Meaning |
| --- | --- |
| `dpdk_mq_verdict_shards` | RX-queue shards (0 when disabled) |
| `dpdk_mq_verdict_slots_per_shard` | Slots per shard (0 when disabled) |
| `dpdk_mq_verdict_map_slots` | Total slots across shards (0 when disabled) |
| `dpdk_mq_verdict_published` | Decisions published into their shard |
| `dpdk_mq_verdict_map_overwrites` | Shard writes that replaced an occupied slot |
| `dpdk_mq_verdict_invalid_decisions` | Matched decisions mapped fail-closed |
| `dpdk_mq_verdict_fail_closed_drops` | Frames the sharded shim dropped fail-closed |
| `dpdk_mq_verdict_missing_verdicts` | `missing-verdict` fail-closed drops |
| `dpdk_mq_verdict_stale_verdicts` | `stale-verdict` fail-closed drops |
| `dpdk_mq_verdict_mismatched_verdicts` | `mismatched-verdict` fail-closed drops |
| `dpdk_mq_verdict_invalid_actions` | `invalid-action` fail-closed drops |
| `dpdk_mq_verdict_missing_shards` | `missing-shard` fail-closed drops |

`firebreak dpdk-mq-replay --verdict-map-slots N` enables the sharded map
with N slots per RX-queue shard (default off, existing behavior and zeroed
counters unchanged), prints a `Sharded verdict map:` summary line after the
`DPDK-MQ:` line in text output, includes every `dpdk_mq_verdict_*` key in
`--json`, and exports them as `firebreak_dpdk_mq_verdict_*` in the
`dpdk_queue_model_metrics` family:

```
firebreak dpdk-mq-replay --rules rules.yaml --rx-queues 2 --verdict-map-slots 64 trace.pcap

DPDK-MQ: 5 received, 3 transmitted, 2 dropped, 0 tx-full drops, 0 of 256 x 2048-byte mbufs in use, 2 RX / 2 TX queues, 1 RSS fallbacks
Sharded verdict map: 2 shards x 64 slots, 5 published, 0 overwrites, 0 invalid decisions, 0 fail-closed drops (0 missing, 0 stale, 0 mismatched, 0 invalid actions, 0 missing shards)
```

## CLI: `firebreak xdp-apply`

```
firebreak xdp-apply --rules RULES.yaml [--engine cpu|gpu] [--batch-size N]
    [--map-slots N] [--max-inflight N] [--quarantine-after N] [--threads N]
    [--json] [--prometheus FILE] [--dashboard FILE] [--otlp-file FILE]
    [--otlp-endpoint URL] [--otlp-header NAME=VALUE]...
    [--serve [HOST:]PORT [--serve-seconds N]] PCAP
```

`--rules`, `--engine`, `--batch-size`, `--max-inflight`,
`--quarantine-after`, and `--threads` behave exactly as in
`firebreak live-apply`. `--map-slots` sets the verdict map size (default
256; keep it at least `--batch-size`). `--serve [HOST:]PORT` and
`--serve-seconds N` serve the combined live-path and XDP action metric
samples over HTTP; see [telemetry.md](telemetry.md). Exit codes match the
other pipeline commands: `0` success, `1` unreadable input or metric file, `2` rules, pcap,
argument, or GPU unavailability errors.

Text output prints one line per applied action
(`index XDP_ACTION reason [log] [mark]`), a blank line, the live metrics
lines (including `GPU:` for `--engine gpu`), then three summary lines:

```
0 XDP_PASS pass
1 XDP_DROP drop
2 XDP_PASS pass mark
3 XDP_PASS pass log
4 XDP_DROP drop log

Packets: 5 (3 passed, 2 dropped); ...
XDP actions: 5 applied (3 passed, 2 dropped: 2 verdict, 0 fail-closed; 2 logged, 1 marked, 0 mark ignored on drop)
XDP fail-closed: 0 missing, 0 stale, 0 mismatched, 0 invalid actions
Verdict map: 256 slots, 5 occupied, 5 published, 0 overwrites, 0 invalid decisions
```

With `--map-slots 2 --batch-size 5` the first three frames collide and print
`XDP_DROP mismatched-verdict log` with
`XDP fail-closed: 0 missing, 0 stale, 3 mismatched, 0 invalid actions`.

`--json` emits one document with `engine`, `gpu`, `pcap`, `rules`,
`batch_size`, every `xdp_action_*` counter from `xdp_action_metrics()`, every
live-path metric, and an `actions` list of `XdpActionResult.to_dict()`
entries. `--prometheus`/`--dashboard`/`--otlp-file`/`--otlp-endpoint` write
exports before the normal output, combining the live-path families with the
`xdp_action_model_metrics` families under one `firebreak_build_info`.

## Metrics

`xdp_action_metrics(verdict_map, sink, shim)` flattens the verdict map, sink,
and shim counters into one mapping; `firebreak.telemetry.xdp_action_model_metrics`
translates it into the exporter family below, labeled with the classifier
`engine` (`cpu-live` or `gpu-live`):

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

`xdp_action_dropped` always equals `xdp_action_verdict_drops +
xdp_action_fail_closed_drops`, and `xdp_action_fail_closed_drops` equals the
sum of the missing, stale, mismatched, and invalid-action counters.
`xdp_action_logged` counts applied results carrying the log flag (including
all fail-closed drops); `xdp_action_marked` counts applied results carrying
the mark flag (only `XDP_PASS` results can carry mark). Exporter wiring is
described in [telemetry.md](telemetry.md).

## Verification

`tests/test_xdpaction.py` covers the CPU reference: Linux action codes,
decision-to-entry mapping (including unknown enforcement fail-closed), map
slot/overwrite/validation rules, shim pass/drop/flags, every fail-closed
reason (missing, mismatched, stale, invalid actions including `XDP_TX`,
`XDP_REDIRECT`, `XDP_ABORTED`, and unknown codes), sink generation and
invalid-decision handling, end-to-end `run_xdp_actions` parity with
`run_live`, batch-before-slot-reuse isolation, small-map collisions,
unrepublished generation staleness, classifier-fault/quarantine propagation,
and CLI text/JSON/parity/export/error behavior.

`tests/test_gpu_xdpaction.py` runs the same pipeline and CLI on the RTX 3090
(`GpuBatchClassifier`, `--engine gpu`) and checks exact differential parity of
actions and metrics against the CPU reference.

```powershell
python -m pytest tests/test_xdpaction.py tests/test_gpu_xdpaction.py -q
python -m flake8 firebreak tests
```

On the Windows RTX 3090 host (`Aureole`) all 24 new tests pass (20 CPU + 4
GPU) and flake8 is clean.

The kernel-shim path is covered by `tests/test_xdp.py`,
`tests/test_dpdk.py`, and `tests/test_xdpaction.py` (parity with the direct
sink, small-map overwrites, every shim fail-closed reason, invalid and
unmatched decisions, generation validation, and CLI text/JSON/validation)
plus RTX 3090 differential tests in `tests/test_gpu_xdp.py` and
`tests/test_gpu_dpdk.py`. The pump adapter's shim path is covered by
`tests/test_xdpadapter.py` (parity with direct enforcement, small-map
overwrites, every fail-closed reason, generation stamping and live policy
reload) and RTX 3090 `tests/test_gpu_xdpadapter.py`.

Sharded per-RX-queue verdict maps are covered by `tests/test_xdpaction.py`
(shard isolation, validation, missing-shard/stale/invalid-action
fail-closed drops, small-slot overwrite drops, prefixed counters) and
`tests/test_dpdkqueue.py` (parity with the unsharded sink, overwrite
counting with one-slot shards, shim fail-closed enforcement through the
sink, invalid/unmatched decisions, wiring validation, and CLI
text/JSON/Prometheus/validation), with RTX 3090 differential tests in
`tests/test_gpu_dpdkqueue.py` (8 passed on 2026-12-31, GPU: NVIDIA
GeForce RTX 3090).

## Follow-ups

- Real eBPF map loading and XDP program attachment (`libbpf`/`bcc` or an
  AF_XDP TX path) on a Linux host; this model stays syscall-free. The
  emitted program is produced by `firebreak.xdp-program --output FILE`
  and accepted by `bpf-plan`/`bpf-exec --program FILE`; see
  [xdp-program.md](xdp-program.md).
