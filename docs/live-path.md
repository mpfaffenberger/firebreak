# Live path: fail-closed verdict application (Phase 4)

Phase 4 adds live packet ingestion and enforcement. `firebreak.livepath` is the
platform-independent decision stage that sits between a classifier (the CPU
reference or the GPU fast path) and whatever eventually applies verdicts to a
NIC (AF_XDP/DPDK or an XDP action shim). It freezes and tests the fail-closed
semantics the live path must follow, so the ingestion adapter only has to be a
thin transport layer.

Real AF_XDP/DPDK ingestion and real eBPF/XDP program integration are still
open; the kernel verdict-application boundary is modelled offline in
`firebreak.xdpaction` / `firebreak xdp-apply` (see
[xdp-actions.md](xdp-actions.md)). See [Follow-ups](#follow-ups).
`firebreak live-apply` replays a pcap through this stage for inspection and
makes no changes to real traffic.

## Action mapping

Every rule action maps to an explicit enforcement action (`pass` or `drop`)
plus optional `log` and `mark` side flags:

| Rule action | Enforcement | `log` | `mark` | Reason |
| --- | --- | --- | --- | --- |
| `accept` | `pass` | no | no | `rule` or `default` |
| `drop` | `drop` | no | no | `rule` or `default` |
| `mark` | `pass` | no | yes | `rule` or `default` |
| `log` | `pass` | yes | no | `rule` or `default` |

`reason` is `rule` when a rule matched and `default` when the rule default
applied. `verdict_action` keeps the classifier's raw action label for auditing.

## Fail-closed rules

Anything unexpected drops the affected frame. Every fail-closed decision sets
`log` and never sets `mark`.

| Situation | Enforcement | Reason |
| --- | --- | --- |
| Frame did not parse as IPv4 (ARP, IPv6, malformed, truncated) | `drop` | `unparsed-frame` |
| Verdict action is absent or not one of the four rule actions | `drop` | `invalid-action` |
| Classifier raised any exception while classifying the batch | `drop` for the whole batch | `fault` |
| Frame has no corresponding verdict | `drop` | `missing-verdict` |
| Verdict index does not match its frame index | `drop` | `mismatched-verdict` |
| Path is latched in quarantine after repeated classifier faults | `drop` | `quarantined` |

Notes:

- Unparsed frames are dropped even when the rules file has
  `default_action: accept`. Offline replay still reports the default action
  (rule-format rule 7); the live path never passes traffic it could not
  classify.
- Verdicts are aligned positionally with the input frames. Verdicts beyond the
  frame count are counted (`extra_verdicts`) and ignored; a frame is never
  matched to a verdict by scanning.
- By default a fault is contained to its batch. The next successful batch is
  processed normally and counted in `recovered_batches`; there is no sticky
  failure state unless the opt-in quarantine threshold is configured.

## Classifier fault quarantine

`LivePath(..., max_consecutive_faults=N)` latches the path into quarantine when
classifier faults persist, so a broken classifier is not retried forever:

- Every classifier exception increments `consecutive_faults`; a successful
  batch resets it to 0.
- When `consecutive_faults` reaches `N`, the path sets `quarantined` and
  increments `quarantine_events`.
- While quarantined, `process_batch` and `drain` do not call the classifier:
  every frame is dropped fail-closed with `log` set and reason `quarantined`,
  counted in `quarantine_batches` and `quarantine_packets`.
- `reset()` clears the latch and the consecutive-fault counter and returns
  whether the path had been quarantined; each cleared latch increments
  `quarantine_resets`. The next batch is classified normally.
- `N` must be at least 1. The default `None` disables the latch and keeps the
  per-batch recovery behavior above.

## Bounded queue and backpressure

`LivePath` queues batches in a FIFO up to `max_inflight_batches` (default 4).

- `submit(batch)` returns `True` when the batch was queued.
- When the queue is full, `submit` increments `backpressure_events` and returns
  `False` without queueing, growing the queue, or overwriting a pending batch.
  The producer must `drain()` and retry; ignoring the signal would be a bug.
- `drain()` processes queued batches in order and returns their decisions.
- `process_batch(batch)` classifies and applies one batch immediately,
  bypassing the queue.
- `run_live(path, frames, batch_size=N)` splits frames into batches, submits
  them, drains on backpressure, and returns all decisions in order.

## Live rule reload

The classifier engines keep their rules in a double-buffered policy
(`firebreak.policy.DoubleBufferedPolicy`; `GpuRuleBuffers` for the GPU
engine). `LivePath` drives it through four control-plane methods:

- `stage(ruleset, source=...)` prepares the next generation in the inactive
  buffer without changing traffic; a compile/upload failure raises and
  leaves the active and any pending staged policy untouched.
- `activate()` swaps a staged policy in at the current batch boundary,
  recording a reload event (`activated_at` is the number of batches already
  processed). It returns `None` when nothing is staged.
- `reload(ruleset, source=...)` is `stage` followed by `activate`.
- `rollback()` re-activates the previous generation's rule set as a new
  generation (see [rule-reload.md](rule-reload.md)); it returns `None` when
  there is no previous generation.

Each `classify_batch` takes the active snapshot once, so a batch is always
classified against a single generation even if a reload is activated while
it runs, and every verdict (and therefore every decision with a verdict)
carries that generation. Fail-closed decisions without a verdict (`fault`,
`quarantined`) have `generation: null`. `LivePath.policy_generation` exposes
the active generation for callers that load a fixed-generation artifact (such
as the verdict program in [xdp-program-path.md](xdp-program-path.md)) against
the path. Calling the reload methods on a
classifier that does not support them raises `TypeError`. The GPU engine
stages into the inactive device table, so the active table is untouched
until activation.

`run_live(path, frames, batch_size=N, reloads=[(index, ruleset, source), ...])`
applies reloads in index order: before a batch is submitted, queued batches
are drained, then every reload whose `index` is at or before the last frame
of that batch is staged and activated, so earlier batches keep the old
policy and the whole batch containing `index` uses the newest one (with
`batch_size=1` the switch is exact at `index`). Multiple reloads in the same
batch apply in order and the last one wins for that batch. `index` must
refer to an existing frame.

The AF_XDP pump adapter applies the same staged reload contract at adapter
batch boundaries: `run_xdp_adapter(..., reloads=[(index, ruleset, source), ...])`
and `firebreak xdp-adapter --reload INDEX=FILE` drain queued decisions, then
stage and activate before submitting the batch containing the index (see
[xdp-adapter.md](xdp-adapter.md)).

## Metrics

`LivePath.metrics()` returns:

| Key | Meaning |
| --- | --- |
| `batches`, `packets` | Batches and frames processed |
| `passed`, `dropped` | Enforcement outcomes |
| `logged`, `marked` | Decisions with the `log` / `mark` flag set (includes fail-closed drops) |
| `fault_batches`, `fault_packets` | Batches/frames dropped because the classifier raised |
| `recovered_batches` | Successful batches processed after the first fault |
| `consecutive_faults` | Consecutive classifier faults since the last successful batch |
| `max_consecutive_faults` | Configured quarantine threshold (`0` when disabled) |
| `quarantined` | `1` while latched in quarantine, otherwise `0` |
| `quarantine_events` | Times the path latched into quarantine |
| `quarantine_batches`, `quarantine_packets` | Batches/frames dropped because the path was quarantined |
| `quarantine_resets` | Times `reset()` cleared a latched quarantine |
| `invalid_action_packets` | Fail-closed drops from unknown/missing actions |
| `unparsed_frames` | Fail-closed drops from unparsed frames |
| `missing_verdict_packets` | Fail-closed drops from missing verdicts |
| `mismatched_verdict_packets` | Fail-closed drops from index-mismatched verdicts |
| `extra_verdicts` | Verdicts beyond the frame count (ignored) |
| `backpressure_events` | `submit` calls rejected because the queue was full |
| `pending_batches`, `max_inflight_batches` | Queue depth and capacity |
| `policy_generation` | Active rule generation (`0` when the classifier reports none) |
| `policy_reloads` | Policy activations performed through `LivePath` (`activate`/`reload`) |
| `policy_rollbacks` | Policy rollbacks performed through `LivePath.rollback()` |
| `staged_policy` | `1` while a staged policy waits for activation, otherwise `0` |
| `reloads` | One `ReloadEvent` dictionary per activation (`generation`, `previous_generation`, `rule_count`, `default_action`, `source`, `activated_at`) |
| `faults` | One `{batch, error, message}` record per fault |

## Engines

Both engines implement `classify_batch(frames)` returning one `EngineVerdict`
per frame in order:

- `CpuBatchClassifier(ruleset, source=None)` parses each frame with
  `firebreak.pcap.parse_frame` and classifies it with the CPU reference
  `Classifier`; its rule set lives in a `DoubleBufferedPolicy`.
- `GpuBatchClassifier(ruleset, threads_per_block=256, source=None)`
  classifies raw frames with `firebreak.gpu.GpuRuleBuffers` (double-buffered
  device rule tables) and stamps each verdict with the generation of the
  table that classified it.

Both engines expose `stage`/`activate`/`rollback`/`reload`, `generation`,
and `reloads`.

Differential tests on the RTX 3090 check that GPU and CPU live decisions and
counters match exactly (including the unparsed-frame fail-closed rule with a
`default_action: accept` ruleset), and that a simulated GPU fault drops its
batch and recovers on the next one. Live reload and rollback parity (per-batch
generation switches, staged policies staying inactive until `activate`, and a
multi-reload stream) is checked in `tests/test_gpu_live_reload.py`. See
[gpu-environment.md](gpu-environment.md) for the verified run.

## CLI

```
firebreak live-apply --rules RULES.yaml [--engine cpu|gpu] [--batch-size N]
    [--max-inflight N] [--quarantine-after N] [--reload INDEX=FILE]...
    [--threads N] [--json] [--prometheus FILE] [--dashboard FILE] PCAP
```

Defaults: `--engine cpu`, `--batch-size 256`, `--max-inflight 4`,
`--quarantine-after` disabled, no `--reload`, `--threads 256`. Text output
prints one line
per frame, then metrics:

```
0 pass accept allow-web
1 drop drop -
2 pass mark dns-mark mark
3 pass log log-icmp log
4 drop drop - log reason=unparsed-frame

Packets: 5 (3 passed, 2 dropped; 2 logged, 1 marked)
Batches: 1 (queue limit 4, backpressure events 0)
Faults: 0 batches, 0 packets dropped (0 batches processed after faults)
Quarantine: clear (threshold 0, consecutive faults 0, events 0, 0 batches / 0 packets dropped, 0 resets)
Fail-closed: 0 invalid actions, 1 unparsed frames, 0 missing verdicts, 0 mismatched verdicts
Policy: generation 1 (reloads 0, rollbacks 0, staged no)
```

A quarantined decision prints with enforcement `drop`, verdict label
`quarantined`, `log`, and `reason=quarantined`. `--quarantine-after N` sets
`max_consecutive_faults=N` for the replay; the JSON document records
`quarantine_after` alongside the metrics.

`--reload INDEX=FILE` (repeatable) mirrors `firebreak pcap --reload`: the file
is parsed and validated up front, must refer to an existing packet index, and
is staged and activated at the batch boundary containing `INDEX`, so the whole
batch that contains `INDEX` uses the new rules (with `--batch-size 1` the
switch is exact). Multiple reloads apply in index order; those in the same
batch apply in order with the last one winning. With `--reload`, text decision
lines get a ` generation=N` suffix (when the decision has a generation) and
the JSON document adds `reloads` plus the `policy_*`/`staged_policy` metrics,
and each decision carries its `generation`.

Line format: `index enforcement verdict-action rule [log] [mark] [reason=...]`,
where `reason` is printed only for non-`rule`/`default` decisions, `rule` is
`-` for default decisions, and `generation=N` is appended with `--reload`.
With `--engine gpu` a `GPU: <device>` line is added
to the text output and the JSON `engine` is `gpu-live` (otherwise `cpu-live`).

With `--json`, a single JSON document is printed with `engine`, `gpu`, `pcap`,
`rules`, `batch_size`, every metrics key, and `decisions` (each decision's
`to_dict()`).

Exit codes: `0` success, `1` file I/O error, `2` invalid rules, invalid pcap,
GPU unavailable, or usage error. Error messages go to stderr.

`--prometheus FILE` and `--dashboard FILE` write the live-path metrics as
Prometheus text and as a static HTML dashboard before the text/JSON output;
see [telemetry.md](telemetry.md). A failed export write prints an error to
stderr, prints nothing to stdout, and exits `1`.

## Follow-ups

- AF_XDP or DPDK ingestion feeding `LivePath` batches. The bounded ring and
  source contract they plug into is in [ingest.md](ingest.md)
  (`firebreak.ingest`, `firebreak ingest`); real socket adapters remain open.
- Kernel verdict application with these decisions (`pass`/`drop`/`mark`/`log`)
  is modelled offline in `firebreak.xdpaction` / `firebreak xdp-apply`
  ([xdp-actions.md](xdp-actions.md)); real eBPF/XDP program integration
  remains open.
- Threaded producer/consumer execution is in `firebreak.threaded` (see
  [threaded-ingest.md](threaded-ingest.md)).
- HTTP `/metrics` scrape endpoint and OTLP shipping; the Prometheus text
  and HTML dashboard exporters are in [telemetry.md](telemetry.md).
