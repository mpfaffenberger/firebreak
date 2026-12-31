# Double-buffered rule reload

Phase 2 adds `firebreak.policy`, the CPU reference for hot rule reloads, and
`firebreak.gpu.GpuRuleBuffers`, the matching double buffer for the GPU rule
table. A running policy has two buffers: the **active** buffer serves
classification and the **inactive** buffer is the staging area. Reloading is
two steps:

1. `stage(ruleset, source=...)` prepares generation `active.generation + 1` in
   the inactive buffer. Parsing and validation happen before the call (see
   `parse_rules_text` / `load_rules_file`); any compile or upload hook supplied
   to `DoubleBufferedPolicy` runs here, off the fast path. If it raises, the
   active policy and any pending staged policy are unchanged.
2. `activate(at=...)` swaps the buffers in one step at a packet or batch
   boundary. The next packet uses the new policy, the old active buffer is
   cleared, and a `ReloadEvent` records the generation, previous generation,
   rule count, default action, source, and optional `activated_at` boundary
   marker.

`reload(ruleset, ...)` is the convenience form that stages and activates in one
call. Activating with nothing staged is a no-op returning `None` and does not
increment `reload_count`.

`rollback(at=...)` re-activates the rule set that was active before the
current generation (the second-most-recent entry in `history`) as a fresh
generation: it runs the prepare hook again, stages the old rule set,
activates it, and records a `ReloadEvent`. It returns `None` without changing
anything when there is no previous generation, and a prepare failure leaves
the active and any pending staged policy unchanged. Calling `rollback()` twice
returns to the rule set you rolled back from, as a new generation each time.

## Generations and counters

Generation 1 is the rule set passed to `DoubleBufferedPolicy` at construction.
Each activation increments the generation by one. `history` lists every
activated `PolicySnapshot` in order; `reloads` lists the `ReloadEvent`s.

`ReloadableClassifier` wraps a policy and keeps one `Classifier` (and
therefore its rule/default counters) per generation. `classify_packet` takes
the active snapshot under the policy lock, classifies the whole packet against
that snapshot, and stamps the returned `Verdict` with `generation`.
`summary()` reports the active generation's counters (same shape as
`Classifier.summary()` plus `generation`); `generation_summary(n)` reports any
known generation, and `all_summaries()` reports every activated generation in
order, including generations that have not seen packets yet.

A stage that replaces an already pending policy discards the pending one and
increments `discarded_pending`; the generation number stays
`active.generation + 1`. Double buffering means one active and at most one
staged policy: multi-version history lives in `history`/`reloads`, not in
extra slots. A policy can be staged and classified concurrently: readers never
observe a half-installed policy.

## GPU rule table double buffer

`GpuRuleBuffers` subclasses `DoubleBufferedPolicy` and compiles each staged
rule set with `compile_rule_table` plus `cuda.to_device` into the inactive
device buffer. `classify_frames(frames)` grabs the active slot and runs the
existing parse + classify kernels against its pre-uploaded `int64` rule table,
so staging a reload does not touch the active device table and an in-flight
batch keeps its table reference until it finishes. `activate()` swaps the
slots on the host; the next batch uses the new table. Device compilation and
upload happen in `stage`/`reload` (control plane), not per batch.
`classify_frames_for_slot(slot, frames)` classifies against a slot the caller
already grabbed, so `GpuBatchClassifier` stamps a whole batch with the
generation of the table that classified it even if a reload is activated
concurrently.

## CLI

`firebreak pcap` accepts repeatable `--reload INDEX=FILE` options. Files are
parsed and validated up front (a bad or missing rules file exits before any
verdict is printed) and must refer to an existing packet index
`0 <= INDEX < packets`. Before classifying packet `INDEX`, the CLI stages and
activates that rules file. Multiple reloads at the same index apply in order.

```powershell
python -m firebreak pcap --rules base.yaml --reload 2=strict.yaml trace.pcap
python -m firebreak pcap --rules base.yaml --reload 2=strict.yaml --json trace.pcap
```

Without `--reload`, `firebreak pcap` output is unchanged. With `--reload`,
text verdict lines get a ` generation=N` suffix and the summary is printed per
generation:

```text
2 1700000000.000003 udp 10.0.0.1:5353 -> 10.0.0.2:53 accept allow-dns-b generation=2

Packets: 4
Generation 1 (1 rule, default drop, base.yaml): 2 packets, default (drop) 1
  Rule allow-web-a (accept): 1
Generation 2 (1 rule, default log, strict.yaml): 2 packets, default (log) 1
  Rule allow-dns-b (accept): 1
```

With `--reload`, `--json` emits the usual document plus:

- `packets`: total packets replayed,
- `generation`: active generation at the end,
- `default_action`, `default_hits`, `rules`: counters for the active generation,
- `generations`: one entry per activated generation with `generation`,
  `packets`, `default_action`, `default_hits`, `rules`, and `source`,
- `reloads`: `ReloadEvent` dictionaries (`generation`, `previous_generation`,
  `rule_count`, `default_action`, `source`, `activated_at`),
- each verdict includes `generation`.

## Scope and follow-ups

Stateful matching against flow state and NAT are still open Phase 2 items.
The live loop wiring (`LivePath.stage`/`activate`/`rollback`,
`run_live(..., reloads=...)`, and `firebreak live-apply --reload INDEX=FILE`)
is documented in [live-path.md](live-path.md); both the CPU reference and the
GPU rule tables support it, with rollback tested on the RTX 3090.
