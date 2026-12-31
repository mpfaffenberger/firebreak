# Program-backed XDP verdict path

`firebreak.xdpload.ProgramVerdictPath` connects the AF_XDP pump adapter to the
loaded eBPF XDP verdict program: each live decision is published into the
loaded program's verdict map with its policy generation and log/mark flags,
then the loaded instruction bytes are evaluated over that live map and the
resulting `XDP_PASS`/`XDP_DROP` action drives TX or chunk release. Together
with `firebreak xdp-adapter --verdict-program` and the reusable simulated
`bpf()` kernel (`firebreak.bpfsim.SimulatedBpfKernel`) this closes the offline
Phase 4 loop on any host, including the Windows RTX 3090 host:

`classifier` -> `LivePath` -> `ProgramVerdictPath` -> loaded verdict program
bytecode + verdict map -> `XdpPumpSink` TX/release.

The Python kernel-shim path (`firebreak.xdpaction.VerdictShimPath`) remains
the reference model; the program path exercises the real emitted bytecode
(23 instructions, map-fd patched after `BPF_MAP_CREATE`) and the same
16-byte verdict map value layout.

## `SimulatedBpfKernel`

`firebreak.bpfsim.SimulatedBpfKernel(*, fail_on=None, missing_error=False,
first_fd=100)` is the reusable simulated Linux `bpf()` kernel, the `bpf()`
counterpart of `firebreak.xdpsim.SimulatedXdpKernel`:

- it is callable as `syscall(command, payload) -> int` and exposes
  `close_fd(fd)` for the `firebreak.bpfexec` / `firebreak.xdpload` boundary;
- it decodes every `union bpf_attr` payload with `firebreak.bpfabi` and
  returns fake fds for `BPF_MAP_CREATE`, `BPF_PROG_LOAD`, and
  `BPF_LINK_CREATE`, recording the attrs, the program instruction bytes and
  license read through the payload pointers, and the link attrs;
- map element updates, lookups, and deletes copy through the real userspace
  key/value buffers referenced by the payload, so pointer plumbing and
  slot-level verdict entries are exercised in-process;
- `missing_error=True` makes lookups/deletes of absent keys raise `ENOENT`
  (the loader reads that as `None`), and `fail_on={command: errno}` injects
  syscall failures to exercise rollback;
- `map_values(map_fd)` returns a copy of one map's stored slot values;
  `stats()` and `to_dict()` report call counts, failed calls, map/program/
  link counts, open/closed fds, call names, fd lists, and failure details.

`close_fd` rejects unknown or already-closed fds with `EBADF`.

## `ProgramVerdictPath`

`ProgramVerdictPath(session, *, generation=None)` wraps an open
`XdpProgramSession`. `generation` defaults to the session's compiled policy
generation. `apply(decision, generation=None)` mirrors
`VerdictShimPath.apply`:

1. validate the `LiveDecision` and the active generation (uint32), and map the
decision to a fail-closed `XdpVerdictEntry` with `entry_from_decision` (an
unknown enforcement action becomes `XDP_DROP` with the log flag and without
mark);
2. publish the entry into the frame's masked slot with the active generation
and flags;
3. evaluate the loaded program's instruction bytes for that frame with
`XdpProgramSession.evaluate`;
4. return an `XdpActionResult` (index, action, flags, reason) matching the
program's result: `XDP_PASS` preserves the entry's log/mark flags and returns
reason `pass`; a verdict drop returns `XDP_DROP` with the log flag only
(mark ignored, counted in `mark_ignored`) and reason `drop`.

Fail-closed behavior:

| Situation | Result | Counter |
| --- | --- | --- |
| Decision policy generation differs from the program's compiled generation | `XDP_DROP`, log flag, reason `stale-verdict` | `stale_verdicts`, `fail_closed_drops` |
| Closed session or publish/evaluate failure | `XDP_DROP`, log flag, reason `program-error` | `fail_closed_drops` |
| Unknown decision action | published as `XDP_DROP` + log, returns verdict drop | `invalid_decisions` |
| Published pass but program returned drop | `XDP_DROP`, log flag, reason `mismatched-verdict` | `mismatched_verdicts`, `fail_closed_drops` |
| Entry action outside `XDP_PASS`/`XDP_DROP` | `XDP_DROP`, log flag, reason `invalid-action` | `invalid_actions`, `fail_closed_drops` |

`stats()` returns exactly the `VerdictShimPath.stats()` keys (`map_slots`,
`map_overwrites`, `published`, `invalid_decisions`, `fail_closed_drops`,
`missing_verdicts`, `stale_verdicts`, `mismatched_verdicts`,
`invalid_actions`), so `verdict_shim_metrics("adapter", path)` and the
existing `adapter_verdict_*` telemetry keep working unchanged for either
path. The `missing_verdicts` and `invalid_actions` keys stay in the shape
(the program path publishes each decision immediately before evaluating it,
so a missing entry or a raw non-pass/drop map action cannot arise through
`apply`). Slot overwrites are tracked like the verdict map: a publish that
reuses an occupied slot increments `map_overwrites` but does not fail the
frame, because each decision is applied right after it is published.

## Adapter integration

`XdpPumpSink(source, verdict_path=None)` accepts either
`VerdictShimPath` or `ProgramVerdictPath` (anything else raises
`ValueError`). With a program path, `emit` passes the decision's generation
to `apply`, so entries are stamped with the producing policy generation; the
sink enforces the returned action (TX on pass, release on drop), sets the
returned log/mark flags, and exposes the same `adapter_verdict_*` counters.

A loaded program pins one compiled generation: if `LivePath` activates a new
policy generation behind it (for example via `run_xdp_adapter(...,
reloads=...)`), entries from the new generation are stale and the program
fails those frames closed (drop + log, counted in `stale_verdicts`).
`LivePath.policy_generation` exposes the active generation for callers that
load a program against a path.

## `firebreak xdp-adapter --verdict-program`

```
firebreak xdp-adapter --rules FILE --verdict-program [--verdict-map-slots N]
  [--engine cpu|gpu] [--batch-size N] [--chunk-size N] [--chunks N]
  [--rx-ring-size N] [--tx-ring-size N] [--json] PCAP
```

With `--verdict-program` the CLI:

- builds the `LivePath` first and reads its initial `policy_generation`;
- loads and verifies the verdict program through
  `load_xdp_program(ifindex=1, map_slots=slots, generation=policy_generation,
  verify=True, syscall=SimulatedBpfKernel(...), close_fd=...)`, where `slots`
  is `--verdict-map-slots` or the default 256;
- routes sink decisions through `ProgramVerdictPath(program_session)` instead
  of `VerdictShimPath`;
- closes the program session (link, program, map fds) alongside the AF_XDP
  session;
- prints a `Verdict program: ...` text line (slots, slot mask, generation,
  fds, published and fail-closed counts, closed flag) instead of the
  `Verdict shim:` line, and adds a `verdict_program` object to the `--json`
  document (`XdpProgramSession.to_dict()` nested with a `bpf_kernel`
  `SimulatedBpfKernel.to_dict()`).

`--verdict-program` cannot be combined with `--reload`: a loaded verdict
program pins one policy generation, and reloading would fail every later
frame closed. The CLI rejects the combination with exit `2` before loading
rules (`error: --verdict-program cannot be combined with --reload ...`).
Reloading/recompiling the verdict program per generation is a follow-up.

## Testing on the RTX 3090 host

- `tests/test_bpfsim.py` (CPU) covers the simulated `bpf()` kernel load
  lifecycle, program/license bytes read through payload pointers, map element
  update/lookup/delete through real buffers, `missing_error`, `EBADF`/`EINVAL`
  handling, close/fd stats and `to_dict`, and rollback on injected
  `BPF_PROG_LOAD` failure.
- `tests/test_xdpverdictpath.py` (CPU) covers `ProgramVerdictPath` publish +
  evaluate pass/drop/log/mark behavior, verdict entry contents, slot
  overwrites, stale generation fail-closed, invalid decisions, closed-map
  `program-error`, stats/metrics compatibility with `VerdictShimPath`, adapter
  parity with the direct and shim paths, stale-generation behavior after a
  staged reload, and the `xdp-adapter --verdict-program` CLI JSON/text/default
  slots/reload-rejection paths.
- `tests/test_gpu_xdpverdictpath.py` runs real RTX 3090 tests: GPU
  `GpuBatchClassifier` decisions run through `ProgramVerdictPath` and the
  adapter with identical decisions, captured TX payloads, sink and program
  counters, and verdict-map entries as the CPU reference, plus an end-to-end
  `xdp-adapter --engine gpu --verdict-program` JSON and text run compared with
  the CPU CLI.

```
python -m pytest tests/test_bpfsim.py tests/test_xdpverdictpath.py -q
python -m pytest tests/test_gpu_xdpverdictpath.py -v
```

## Out of scope

Real Linux kernel attach and a live AF_XDP packet loop wired to the loaded
program, kernel verifier behavior beyond `firebreak.xdpverify`, recompiling
or reloading the verdict program on policy generation changes, and routing
the DPDK or sharded multi-queue sinks through the loaded program.
