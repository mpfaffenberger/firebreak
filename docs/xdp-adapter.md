# AF_XDP pump adapter

`firebreak.xdpadapter` wires the AF_XDP ring packet pump (`firebreak.xdppump`)
into the ingestion contract (`firebreak.ingest`: `FrameSource` -> `IngestRing`
-> `LivePath` -> `VerdictSink`). It is the glue between the kernel-mapped
rings and the fail-closed live path, and the syscall-facing counterpart of
the `firebreak.xdp` adapter pair (`XdpSource`/`XdpVerdictSink`).

The adapter also ships with a reusable simulated AF_XDP kernel
(`firebreak.xdpsim`) and a `firebreak xdp-adapter` replay CLI, so the whole
adapter loop runs offline on any host, including the Windows RTX 3090 host.

## `XdpPumpSource`

`XdpPumpSource(pump, *, poll_timeout_ms=0, poll_events=POLLIN, idle_polls=None,
 ts_sec=0, ts_resolution=1_000_000)` implements `FrameSource` over an
`XdpRingPump`. Each `receive(max_frames)`:

1. recycles TX completions from the COMPLETION ring,
2. tops up the FILL ring with free UMEM chunks,
3. polls the socket fd through `XdpRingPump.poll` for `poll_timeout_ms`,
   raising `XdpAdapterError` if `poll()` reports `POLLERR`, `POLLHUP`, or
   `POLLNVAL`,
4. consumes up to `max_frames` RX frames (grouping multi-buffer
   `XDP_PKT_CONTD` chains) and returns them as `RawFrame` records with
   sequential indexes (AF_XDP descriptors carry no pcap timestamp, so the
   fixed `ts_sec`/`ts_resolution` pair is used; `orig_len` is the total
   frame length),
5. records each frame's UMEM chunk segment list `((addr, length), ...)` as
   in flight for the sink.

A closed session reads as `exhausted` and `receive` returns `[]` without
touching the socket. `idle_polls=N` marks the source exhausted after `N`
consecutive receives that returned no frames, which gives a finite simulated
kernel an end-of-stream condition; the default `idle_polls=None` keeps the
live-socket behavior (only closing the session exhausts the source), so
`max_polls` on the loop bounds a run. `take_in_flight(index)` removes one
segment-list entry and `stats()` reports receives, frames received,
segments received, segmented frames, empty receives, idle streak, poll
readiness, FILL posts, recycled completions, in-flight frames, and
exhaustion/closed flags.

## `XdpPumpSink`

`XdpPumpSink(source, verdict_path=None)` implements `VerdictSink` over
the same pump:

- `pass` transmits the received frame on the TX ring: one descriptor for a
  single-buffer frame, or one `XDP_PKT_CONTD` chain for a multi-buffer
  frame. When the ring lacks room for the whole chain the sink recycles
  completions and retries once; if it is still full the frame cannot be
  enforced, so the sink fails closed: every chunk is released and the
  frame is counted in `tx_full_drops`.
- `drop` releases every chunk of the frame back to the free pool.
- A decision whose frame index is not in flight is counted in
  `unmatched_decisions` and ignored, so a stray or duplicate decision never
  transmits or frees memory the pump does not own.
- With an optional `verdict_path` (`xdpaction.VerdictShimPath` or
  `xdpload.ProgramVerdictPath`) each matched decision is first published into
  the XDP verdict map and applied through the kernel-side action shim or the
  loaded eBPF verdict program's bytecode, and enforcement follows the
  resulting `XDP_PASS`/`XDP_DROP` result instead of the raw decision. Entries
  are stamped with the policy generation that produced the decision
  (`LiveDecision.generation`, falling back to the path's configured
  generation), so entries stay consistent across live rule reloads. A
  fail-closed result drops the frame, releases its UMEM chunk, and sets the
  log flag (never mark); unmatched decisions are counted and never
  published. The program path (`ProgramVerdictPath`) publishes into the
  loaded program's map, evaluates the loaded bytecode, and pins one compiled
  generation, so decisions from a later generation fail closed as stale; see
  [xdp-program-path.md](xdp-program-path.md).
- `log`/`mark` side flags and transmitted/dropped/freed counts are exposed by
  `metrics()` as `adapter_*` counters (including
  `adapter_segmented_frames` for matched multi-buffer frames), plus the
  `adapter_verdict_*`
  map/shim counters (`verdict_shim_metrics("adapter", ...)`), which are
  zero when the path is disabled.

## `run_xdp_adapter`

`run_xdp_adapter(source, sink, path, *, batch_size=256, max_polls=1000,
reloads=None)` drives
a `LivePath` from the adapter. Each round pulls up to `batch_size` frames with
`source.receive`, submits them to the path (draining and retrying when
`LivePath.submit` reports backpressure), and drains the path so decisions
reach the sink immediately: pass/drop decisions transmit or release their
UMEM chunks, keeping in-flight ownership bounded by one batch. The loop stops
when the source is exhausted or `max_polls` receives have run (`None` means
no bound); a final drain collects queued decisions, and every decision is
returned in order. `sink` must wrap the same `source`.

`reloads` is an optional sequence of `(packet_index, ruleset, source)` entries
applied in index order with the same staged semantics as `run_live`
(`docs/live-path.md`): before a received batch is submitted, queued decisions
are drained (so they keep the generation that produced them), then every
reload whose `packet_index` is at or before the last frame of that batch is
staged and activated, so the whole batch containing `packet_index` uses the
newest rules. Multiple reloads in the same batch apply in order with the last
one winning; with `batch_size=1` the switch is exact at `packet_index`. Invalid
reload indexes raise `ValueError`; a reload never reached before the source
stops raises `ValueError` after the remaining decisions are drained.

## Simulated AF_XDP kernel

`firebreak.xdpsim.SimulatedXdpKernel(plan, frames=(), *, offsets=None,
segment_bytes=None)` is the reusable offline reference model of the Linux
AF_XDP kernel boundary:

- It implements the `firebreak.xdpexec` setup boundary (`socket`,
  `setsockopt`, `getsockopt`, `mmap`, `munmap`, `bind`, `close`) and the
  `firebreak.xdpio` packet I/O boundary (`poll`, `sendto`). Setup runs into
  real allocated `ctypes` UMEM and four ring buffers at the kernel-reported
  offsets; `poll` reports RX/completion readiness.
- Each `sendto` kick services the rings the way libxdp does: TX descriptors
  are consumed into captured payloads and completions, and FILL addresses are
  turned into RX descriptors carrying pending frames. `auto_service=False`
  stops automatic servicing until `service()` is called.
- The constructor validates the plan and rejects non-bytes frames or a frame
  larger than the plan's UMEM chunk (`ValueError`). With
  `segment_bytes=N` (1..chunk_size, requires `XDP_USE_SG`) each frame is
  delivered across consecutive chunks of at most `N` bytes with
  `XDP_PKT_CONTD` on all but the last descriptor, only when enough FILL
  addresses and RX slots fit the whole chain; TX reassembles chains into
  one captured payload and posts one completion per descriptor, raising
  `ValueError` on incomplete chains or continuation without `XDP_USE_SG`.
  `stats()` reports queued, pending, `segment_bytes`, delivered,
  `rx_segments_delivered`, `segmented_frames`, TX-consumed,
  `tx_segmented_frames`, completion, kick, and poll counters plus the fd,
  closed flag, UMEM range, and call count; `to_dict()` adds the call names
  for JSON reports.

The pump/adapter tests import this class as `FakeRingKernel`, and the
`firebreak xdp-adapter` CLI builds it directly.

## `firebreak xdp-adapter` CLI

```
firebreak xdp-adapter --rules FILE [--engine cpu|gpu] [--batch-size N]
  [--max-polls N] [--idle-polls N] [--max-inflight N]
  [--reload INDEX=FILE]... [--quarantine-after N] [--verdict-map-slots N]
  [--verdict-program]
  [--chunk-size N] [--chunks N] [--rx-ring-size N] [--tx-ring-size N]
  [--segment-bytes N] [--threads N] [--json] [--prometheus FILE] [--dashboard FILE]
  [--otlp-file FILE] [--serve [HOST:]PORT [--serve-seconds N]] PCAP
```

The CLI loads the YAML rules and classic pcap, plans one AF_XDP socket
(`XdpSocketPlan`), executes it with
`execute_xdp_socket(plan, syscall=SimulatedXdpKernel(...))`, builds an
`XdpRingPump` / `XdpPumpSource` / `XdpPumpSink` (with `VerdictShimPath` when
`--verdict-map-slots` is set), and runs `run_xdp_adapter` through a `LivePath`
using the CPU reference or `GpuBatchClassifier` (`--engine gpu`). It closes
the session after the run to exercise teardown. `--segment-bytes N` sets
`XDP_USE_SG` in the plan and splits each RX frame into UMEM chunks of at
most `N` bytes (see [xdp-multibuffer.md](xdp-multibuffer.md)); without it
the plan stays single-buffer.

With `--verdict-program`, the `LivePath` is built first and its initial
`policy_generation` is loaded into a verdict program through
`program_session_loader(ifindex=1, map_slots=slots, verify=True,
syscall=SimulatedBpfKernel(...), close_fd=...)` and
`ReloadableProgramVerdictPath(loader, generation=path.policy_generation)` with
`--verdict-map-slots` as the map size (default 256); sink decisions are routed
through the reloadable path instead of `VerdictShimPath`, every loaded program
session is closed with the AF_XDP session, and with `--reload` each new
policy generation loads and verifies a fresh program/map and closes the
previous session at the adapter batch boundary.

With `--reload INDEX=FILE` (repeatable), the reload rule files are loaded and
validated up front and every index must refer to an existing pcap frame (an
out-of-range index exits `2`). `run_xdp_adapter` applies each reload at the
adapter receive-batch boundary containing the frame, so earlier batches keep
the old policy and the whole batch containing `INDEX` uses the new one.

Text output prints one decision line per frame (with a ` generation=N`
suffix when `--reload` is set), the live-path metrics
(`Packets`, `Batches`, `Faults`, `Quarantine`, `Fail-closed`, `Policy`), then:

- `Adapter: ...` — frames received, transmitted, dropped/freed, tx-full drops,
  receives, and in-flight frames;
- `Pump: ...` — RX consumed, TX submitted, completions recycled, chunks freed,
  and free/owned chunks;
- `Segments: ...` when `--segment-bytes` is enabled or segmented frames were
  seen — segment size, RX/TX frame counts, and segmented frame counts;
- `Simulated kernel: ...` — delivered, TX consumed, completions posted, kicks,
  polls, and closed flag;
- `Verdict shim: ...` when `--verdict-map-slots` is enabled;
- `Verdict program: ...` when `--verdict-program` is enabled (slots, slot
  mask, active generation, fds, published and fail-closed counts, closed flag,
  plus reload/load-failure counts when nonzero).

`--json` emits one document with `engine`, `gpu`, `pcap`, `rules`,
`batch_size`, `max_polls`, `idle_polls`, `segment_bytes`, `closed`, nested
`source` / `sink` / `pump` / `kernel` counters, the flattened live-path
metrics, and
`decisions`. With `--reload`, the flattened live-path metrics include
`policy_generation`, `policy_reloads`, and the `reloads` event list, and every
decision carries its `generation`. With `--verdict-program` the document also
carries `verdict_program` (`ReloadableProgramVerdictPath.to_dict()` plus a
`bpf_kernel` `SimulatedBpfKernel.to_dict()`, including `reloads`,
`load_failures`, and the per-generation `generations` list). Invalid rules,
socket configuration, or oversized frames exit
`2` with `error: ...` on stderr; a missing pcap or a runtime/teardown failure
exits `1`.

With `--prometheus FILE`, `--dashboard FILE`, `--otlp-file FILE`, or
`--serve [HOST:]PORT` the CLI builds live-path samples
(`live_path_metrics(live_metrics, engine=engine, gpu=gpu_name)`) plus the
AF_XDP adapter family (`xdp_adapter_metrics(source_stats, sink_metrics,
pump_stats, kernel_stats, engine=engine, include_build_info=False)`), with
one `firebreak_build_info` in the combined export. Export files are written
before stdout output; `--serve` serves the same final snapshot over HTTP on
`/metrics`, `/`, `/dashboard`, and `/healthz` and prints the scrape URL to
stderr so `--json` stdout stays one JSON document. `--serve-seconds` without
`--serve` exits `2`; bind/write failures exit `1` with `error: ...` and no
stdout output. The exported family is documented in
[telemetry.md](telemetry.md).

## Testing on the RTX 3090 host

The syscall boundary stays injectable, so the adapter runs offline on Windows
against the simulated kernel whose UMEM and four ring regions are real
allocated `ctypes` buffers:

- `tests/test_xdppump.py` drives the ring pump against `SimulatedXdpKernel`
  (imported there as `FakeRingKernel`), covering FILL/RX/TX/completion ring
  ownership, partial TX, validation errors, and poll/kick wakeups.
- `tests/test_xdpadapter.py` runs the whole loop through `LivePath` with
  `CpuBatchClassifier` and compares decisions, captured TX payloads, and
  verdict flags with the `firebreak.xdp` reference model (`XdpSource` /
  `XdpVerdictSink` / `pump_xdp`) on the same trace. It also covers idle-polls
  exhaustion, the live (never-exhausted) source with a `max_polls` bound,
  closed sessions, `POLLERR` raising `XdpAdapterError`, TX-ring-full
  fail-closed release, completion recycling plus the single transmit retry,
  unmatched/duplicate decisions, a classifier fault dropping every frame,
  live-path backpressure retry, argument validation, and the kernel
  verdict-shim path (direct-vs-shimmed parity, small-map overwrite
  harmlessness, every shim fail-closed result, invalid and unmatched
  decisions, per-decision generation stamping, and following a live policy
  reload), and staged `run_xdp_adapter` reloads at adapter batch boundaries
  (reload before frame 0, multiple reloads in one batch, verdict-map
  generation tagging, invalid/unreached indexes, and non-reloadable
  classifiers).
- `tests/test_xdpsim.py` covers the simulated kernel (validation, ring
  service, close, `to_dict`, bad boundary calls) and the `firebreak
  xdp-adapter` CLI: text and JSON output, decision parity with `xdp-replay`,
  the verdict-shim flag, `--reload` text/JSON output and multiple same-batch
  reloads, an empty pcap, and reload/error exit codes.
- `tests/test_telemetry_xdp_adapter.py` covers the adapter metric family
  (spec names/kinds, value mapping, boolean gauges, validation, renderers)
  and the `xdp-adapter` `--prometheus`/`--dashboard`/`--otlp-file` exports
  and error paths; `tests/test_pipeline_serve.py` covers serving it and
  `--prometheus`/`--serve` byte parity.
- `tests/test_xdpverdictpath.py` and `tests/test_bpfsim.py` cover the
  program-backed verdict path and the simulated `bpf()` kernel, including
  adapter parity, the `xdp-adapter --verdict-program` CLI, and
  `--verdict-program --reload` generation switching.
- `tests/test_gpu_xdpadapter.py` classifies the adapter-received frames on the
  RTX 3090 with `GpuBatchClassifier` and asserts the same decisions, captured
  TX payloads, sink counters, chunk state, and live-path metrics as the CPU
  reference, both with and without the kernel verdict shim enabled, plus an
  end-to-end `xdp-adapter --engine gpu` CLI run compared with the CPU CLI,
  plus GPU-vs-CPU reload parity through the verdict-shim path and
  `xdp-adapter --engine gpu --reload`; `tests/test_gpu_pipeline_export.py`
  and `tests/test_gpu_pipeline_serve.py` add real RTX 3090 adapter export and
  scrape tests.

```
python -m pytest tests/test_xdpsim.py tests/test_xdpadapter.py -q
python -m pytest tests/test_bpfsim.py tests/test_xdpverdictpath.py -q
python -m pytest tests/test_telemetry_xdp_adapter.py tests/test_pipeline_serve.py -q
python -m pytest tests/test_gpu_xdpadapter.py tests/test_gpu_pipeline_export.py tests/test_gpu_pipeline_serve.py -v
```

## Out of scope

Real Linux AF_XDP syscalls against a NIC, multi-queue socket groups with
`XDP_SHARED_UMEM` (open issue #105), a live blocking adapter loop, the DPDK
runtime behind `firebreak.dpdkexec`, and a real kernel program load/swap for
the emitted verdict program.
