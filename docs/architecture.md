# Firebreak architecture (working draft)

Firebreak is an experimental GPU-accelerated packet classifier and intrusion-detection engine. The first goal is not a production router; it is a clear, testable fast path that can be benchmarked against a CPU reference.

## Goals

- Exact, deterministic rule semantics shared by CPU and GPU paths.
- Batch-oriented GPU execution with reproducible benchmarks.
- Offline pcap replay first, then a live AF_XDP/DPDK path.
- Fail-closed behavior on any live path.
- Clear CPU/GPU boundary: the CPU owns control and I/O; the GPU owns per-packet classification work.

## Non-goals (for now)

- Replacing Linux netfilter on day one.
- Line-rate 100G inline filtering.
- Full TCP stream reassembly in v0.
- A kernel module or custom NIC firmware.

## Components

### Rule model and compiler

- Human-readable rule file (format TBD; likely YAML or a small DSL).
- Ordered first-match rules with a default action.
- Initial match fields: source/destination IPv4 CIDR, protocol, source/destination port, TCP flags, and action (`accept`, `drop`, `mark`, `log`).
- IPv6, ranges, ICMP types, and payload signatures come later.
- The compiler validates rules, builds lookup tables, and emits metadata for the CPU reference and GPU kernels.

### CPU reference engine

- Scalar implementation of the exact same rule semantics.
- Golden output for every fixture and fuzz case.
- Slow is fine; clarity and correctness are the point.

### GPU fast path

- Receives packet batches in pinned host memory and copies them to device memory.
- Per-packet stages: parse L2/L3/L4 headers → hash 5-tuple → CIDR/LPM lookup → port/flag match → policy verdict.
- Later stages: stateful flow table, rule-update double buffering, payload/signature scanning.
- Every batch emits verdicts and per-rule counters; no live side effects in replay mode.

### Packet I/O

- **v0:** pcap replay; deterministic, repeatable, easy to inspect.
- **Later:** AF_XDP or DPDK rings for live traffic, with an XDP/eBPF or AF_XDP action shim for verdict application.
- **Phase 4 contract:** `firebreak.ingest` defines what a live adapter implements
  (`FrameSource` -> `IngestRing` -> `LivePath` -> `VerdictSink`), with a
  lazily-read `PcapSource` and the single-threaded `IngestLoop` reference pump;
  see [ingest.md](ingest.md).
- **Phase 4 threaded pump:** `firebreak.threaded` runs the same
  `FrameSource` -> `IngestRing` -> `LivePath` -> `VerdictSink` contract with a
  producer thread filling the lock-guarded ring and a consumer thread
  classifying and draining under condition wakeups; see
  [threaded-ingest.md](threaded-ingest.md).
- **Phase 4 model:** `firebreak.xdp` models the AF_XDP UMEM and
  FILL/RX/TX/COMPLETION rings, `XdpPeer` plays the kernel/NIC side, and
  `XdpSource`/`XdpVerdictSink` plug into the ingest contract with
  fail-closed TX handling; `firebreak xdp-replay` replays a pcap through
  it; see [xdp.md](xdp.md).
- **Phase 4 model:** `firebreak.dpdk` models the DPDK mbuf pool and RX/TX
  burst descriptor rings (with multi-segment mbuf chains for jumbo frames),
  `DpdkPeer` plays the PMD/NIC side, and
  `DpdkSource`/`DpdkVerdictSink` plug into the ingest contract with
  fail-closed TX handling; `firebreak dpdk-replay` replays a pcap through
  it; see [dpdk.md](dpdk.md).
- **Phase 4 model:** `firebreak.xdpaction` models kernel verdict application:
  userspace publishes verdict entries (XDP action code, frame index, policy
  generation, log/mark flags) into a fixed-size verdict map via
  `VerdictMapSink`, and `XdpActionShim` applies `XDP_PASS`/`XDP_DROP` with
  fail-closed drops (log only) for missing, mismatched, stale, or
  non-pass/drop entries; `run_xdp_actions`/`firebreak xdp-apply` replay a pcap
  through it; the AF_XDP and DPDK verdict sinks also accept an optional
  `VerdictShimPath` (`xdp-replay`/`dpdk-replay --verdict-map-slots N`) to
  publish and apply each decision through the map and shim before
  enforcement; see [xdp-actions.md](xdp-actions.md).
- **Phase 4 multi-queue model:** `firebreak.dpdkqueue` extends that model
  to multiple RX/TX queues sharing one pool, Toeplitz RSS/RETA steering,
  per-queue stalls, multi-segment mbuf chains for jumbo frames,
  queue-affine fail-closed TX, and `firebreak dpdk-mq-replay`
  (`--mbuf-segments`, telemetry exports and `--serve`); see
  [dpdk-multiqueue.md](dpdk-multiqueue.md).

### Live verdict application

- Phase 4 reference: `firebreak.livepath` maps rule verdicts to fail-closed
  pass/drop decisions (plus log/mark flags), drops any frame it cannot
  classify or whose verdict is missing or malformed, queues batches in a
  bounded buffer that signals backpressure instead of growing, and counts
  faults and recovery; see [live-path.md](live-path.md). An opt-in
  `max_consecutive_faults` threshold latches repeated classifier faults into
  quarantine (`reason=quarantined`) without calling the classifier until
  `reset()`; the state and counters are exported by telemetry. Rule reloads
  are staged into the inactive buffer and activated at a batch boundary
  (`LivePath.stage`/`activate`/`rollback`, `run_live(..., reloads=...)`,
  `live-apply --reload INDEX=FILE`), so a batch is classified against one
  generation and every decision records it; policy generation, reload,
  rollback, and staged-policy metrics are exported by telemetry.
- Phase 4 kernel verdict-application reference: `firebreak.xdpaction`
  models a fixed XDP verdict map (entry = XDP action code, frame index,
  policy generation, log/mark flags) with a userspace `VerdictMapSink` and a
  kernel-side `XdpActionShim` that only returns `XDP_PASS`/`XDP_DROP` and
  fails closed (log, never mark) on missing, mismatched, stale, or
  non-pass/drop entries; `run_xdp_actions`/`firebreak xdp-apply` replay a
  pcap through it; see [xdp-actions.md](xdp-actions.md).
- Phase 4 AF_XDP I/O reference: `firebreak.xdpio` adds the `poll()`
  readiness and `sendto()` wakeup syscall layer on top of
  `XdpSocketSession` (`XdpSocketIo`, `LinuxXdpIoSyscall`), attaches
  `XdpRingBuffer` views to the mapped rings, and decodes poll results with
  `XDP_RING_NEED_WAKEUP`-aware kicks; see [xdp-io.md](xdp-io.md).
- Phase 4 AF_XDP ring packet pump: `firebreak.xdppump` (`XdpRingPump`)
  pumps FILL/RX/TX/COMPLETION over the `firebreak.xdpio` rings with UMEM
  chunk ownership, TX backpressure, fail-closed descriptor validation, and
  differential CPU/RTX 3090 tests; see [xdp-pump.md](xdp-pump.md).
- `firebreak.xdpprogram` models the eBPF verdict program the kernel would
  run: 8-byte instruction codecs, a label-resolving assembler and
  disassembler, the 16-byte verdict map value, the 23-instruction program
  mirroring `XdpActionShim`, and an in-process interpreter; see
  [xdp-program.md](xdp-program.md).
- Phase 4 XDP verdict program loader: `firebreak.xdpload` (`firebreak
  xdp-load`) builds the verdict program plus `BpfXdpLoadPlan`, patches the
  real map fd from `BPF_MAP_CREATE` into the live instruction buffer through
  `execute_bpf_load(program_for_map_fd=...)` before `BPF_PROG_LOAD`, and
  returns `XdpProgramSession` for verdict publishing, lookup, fail-closed
  clearing, in-process evaluation of the loaded bytecode, and dry-run
  documents; see [xdp-load.md](xdp-load.md).
- Phase 4 program-backed verdict path:
  `firebreak.xdpload.ProgramVerdictPath`, `ReloadableProgramVerdictPath`,
  and `firebreak.bpfsim.SimulatedBpfKernel` publish adapter decisions into
  the loaded verdict program's map, evaluate its loaded bytecode, and
  enforce `XDP_PASS`/`XDP_DROP` fail-closed
  (`firebreak xdp-adapter --verdict-program`, reloading the program per
  policy generation with `--reload`); see
  [xdp-program-path.md](xdp-program-path.md).
- Phase 4 AF_XDP pump adapter: `firebreak.xdpadapter` wires the pump to
  the ingest contract with `XdpPumpSource` (`FrameSource`: completion
  recycling, FILL top-up, socket poll, RX consumption, per-frame chunk
  tracking), `XdpPumpSink` (`VerdictSink`: TX with one completion-recycle
  retry then fail-closed chunk release, drop release, unmatched-decision
  counting, and an optional `verdict_path` that publishes each decision
  into the XDP verdict map stamped with its policy generation and applies
  it through the kernel action shim), and `run_xdp_adapter` (drives
  `LivePath` with backpressure retry, per-batch drain, and optional staged
  rule reloads at adapter batch boundaries); see
  [xdp-adapter.md](xdp-adapter.md).
- A live Linux AF_XDP socket beyond that offline adapter, a real DPDK
  runtime, and running the verdict program loader or a program swap
  against a real Linux kernel remain open.

### Telemetry

- Phase 5 reference: `firebreak.telemetry` exports live-path metrics as
  Prometheus text (`live-apply --prometheus FILE`), a self-contained HTML
  dashboard (`live-apply --dashboard FILE`), serves the same samples over HTTP
  via `MetricsHttpServer` / `live-apply --serve [HOST:]PORT` (`/metrics`,
  dashboard at `/`, `ok` at `/healthz`), and exports them as OTLP/HTTP JSON
  (`otlp_metrics_request`/`render_otlp_json`/`write_otlp`,
  `live-apply --otlp-file`; `OtlpHttpExporter`,
  `live-apply --otlp-endpoint/--otlp-header`); stage metric families for the
  flow table, NAT stage, payload signature scanner, and TCP stream scanner
  (`flow_table_metrics`, `nat_metrics`, `signature_metrics`, `stream_metrics`)
  export through the same writers from `firebreak flows`/`nat`/`scan`/
  `stream-scan` (`--prometheus`/`--dashboard`/`--otlp-file`); see
  [telemetry.md](telemetry.md). Benchmark-suite metric families add
  `bench_suite_metrics` and `firebreak bench-suite
  --prometheus/--dashboard/--otlp-file` treating the suite, check, and
  benchmark-engine labels as first-class exporter series (decision 27); see
  [telemetry.md](telemetry.md) and [bench-suite.md](bench-suite.md). The
  pipeline commands `ingest`, `xdp-replay`, `xdp-apply`, `xdp-adapter`,
  `dpdk-replay`, and `dpdk-mq-replay` serve their combined samples over HTTP
  with `--serve [HOST:]PORT` / `--serve-seconds N` (decision 32), and the stage
  commands `flows`, `nat`, `scan`, and `stream-scan` serve their stage
  metric families the same way (decision 33).

### IDS path

- Phase 3 reference: YAML literal/hex/regex signatures over extracted packet payloads (`firebreak.signatures`, `firebreak scan`), signature severity/description metadata, and sequential alert records (`firebreak.alerts`, `firebreak scan --alerts`); see [signatures.md](signatures.md).
- Stream-level reference: directional TCP stream reassembly by sequence number and stream-level signature scanning (`firebreak.streams`, `firebreak stream-scan`); see [streams.md](streams.md).
- GPU literal-signature fast path: content/hex signatures scan in `firebreak.gpusignatures` / `firebreak scan --engine gpu`, differentially tested against the CPU reference on the RTX 3090; regex stays CPU-only. See [gpu-signatures.md](gpu-signatures.md).
- Later: alert transport/shipping and flow-level alerts.
- Start with header classification; payload matching is added as a separate CPU reference stage before a GPU kernel.

## Data flow

### Offline replay

`pcap → batch reader → pinned host buffer → GPU classifier → verdict stream → summary/counters`

### Live path (later)

`NIC ring (AF_XDP/DPDK) → batch → GPU classifier → verdict → accept/drop/mark`

## Benchmarks

The Phase 0 harness (`firebreak bench`, see [benchmarking.md](benchmarking.md)) records the CPU baseline, fixture and rule-set size, counters, and an environment fingerprint (including GPU identity via `nvidia-smi`). Phase 1 adds the GPU companion (`firebreak gpu-bench`, see [gpu-benchmarking.md](gpu-benchmarking.md)), which sweeps batch sizes and reports pack, host-to-device upload, CUDA-event kernel time, device-to-host download, residual host/launch overhead, transfer bytes and overhead fraction, and throughput, with every pass checked against the CPU reference counters.

The Phase 5 regression gate (`firebreak bench-suite`, see [bench-suite.md](bench-suite.md)) compares baseline and candidate reports from both harnesses and fails on throughput or latency regressions, counter mismatches, or a throughput floor.

Record for every run:

- Packets per second and nanoseconds per packet for CPU vs GPU.
- Batch sizes, PCIe transfer time, kernel time, and host overhead.
- GPU model, driver version, compute capability, and CUDA/toolchain version.
- Rule-set size and pcap fixture.

The initial target machine is Windows `Aureole` with an NVIDIA GeForce RTX 3090 (24 GB, compute capability 8.6, driver 556.12). The CUDA toolkit is not assumed to be preinstalled; document whatever stack is provisioned.

## Correctness and testing

- Fixture pcaps with expected verdicts and counters.
- Differential tests: CPU reference vs GPU output must match exactly.
- Property/fuzz tests for CIDR boundaries, port ranges, TCP flags, first-match precedence, and default-action behavior.
- Rule reload tests once live updates exist.

## Open questions

1. Rule format: YAML, JSON, or a small `.fire` DSL?
2. Initial implementation stack: Python + Numba/CuPy/CUDA C++? What is fastest to iterate on the 3090 host?
3. IPv4 only for v0, or dual-stack from the start?
4. How should CIDR matching be represented: binary trie, range buckets, or bitmap lookup?
5. What is the first live I/O target: AF_XDP on Linux later, or stay offline-only through Phase 2?
6. How much packet metadata should be copied to the GPU: headers only vs full payload?

## Decision log

1. **Rule format (v1): YAML.** Ordered first-match rules with a required default
   action; initial fields are IPv4 src/dst CIDR, protocol, src/dst port, TCP
   flags, and action (`accept`, `drop`, `mark`, `log`). Exact semantics live in
   [rule-format.md](rule-format.md). PyYAML keeps parsing/validation small; a
   custom DSL can replace it later if config volume justifies it.
2. **CPU reference engine: Python 3.12 package + `firebreak pcap` CLI.** The
   scalar classifier and classic pcap reader (Ethernet linktype, IPv4,
   TCP/UDP/ICMP) are written for clarity as the golden implementation and run
   with pytest. IP addresses/ports are kept as integers so GPU kernels can use
   the same compact representation.
3. **GPU stack for Phase 1: Python + Numba CUDA.** Provisioned on the RTX 3090
   host with `cuda-nvvm` and `cuda-cudart` conda packages from the `nvidia`
   channel; no full CUDA Toolkit or `nvcc` is required for Numba CUDA kernels.
   See [gpu-environment.md](gpu-environment.md).
4. **v0 packet scope.** Classic pcap only (no pcapng), DLT_EN10MB only, IPv4
   only, 802.1Q/802.1ad VLAN tags skipped, TCP/UDP ports and TCP flag byte
   parsed, ICMP without ports. Non-first IPv4 fragments match IP/protocol-only
   rules; malformed, truncated, or non-IPv4 frames never match rules and
   receive the default action.
5. **Phase 1 input stage: padded `uint8` frame matrix + Numba CUDA header
   parser.** `firebreak.gpu` packs frames into a zero-padded `(count, width)`
   `uint8` matrix plus an `int32` length array, uploads both to the device, runs
   one thread per packet (256 threads/block by default), and copies back
   parallel arrays: `parsed` (`uint8`), `src_ip`/`dst_ip` (`uint32`),
   `protocol` (`uint8`), and `src_port`/`dst_port`/`tcp_flags` (`int32`, `-1`
   when absent). The kernel mirrors `parse_frame` exactly and is checked by
   CPU-vs-GPU differential tests, including a seeded mutation fuzz corpus.
   `firebreak gpu-parse` runs this stage over a classic pcap for inspection.
6. **Phase 1 classify stage: compiled int64 rule table + flow-hash/match
   kernel.** `compile_rule_table` flattens each rule into a 12-column `int64`
   row (action index, predicate bitmask, CIDR network/mask pairs, protocol,
   inclusive port ranges, TCP flag mask). A second kernel runs right after the
   header parser on the same device arrays: it hashes each packet's 5-tuple
   with 64-bit FNV-1a (`firebreak.flow.flow_hash`, directional, absent ports
   as `0xFFFFFFFF`) and scans the table in file order, emitting `rule_index`,
   action and flow hash per packet; per-rule hits are counted on the host with
   `bincount`. `firebreak gpu-classify` runs the full parse + classify path and
   matches the CPU classifier's verdicts and counters exactly in differential
   fixture, boundary and fuzz tests. Linear rule-table scans target small rule
   sets; an LPM/prefix-table acceleration for large rule sets stays a
   follow-up alongside the batch-size benchmark report.
7. **Phase 1 benchmark: `firebreak gpu-bench` batch-size sweep.**
   `firebreak.gpubench` replays a pcap in consecutive batches for each requested
   batch size and reports mean/min/max for `pack`, `h2d`, `kernel`, `d2h`,
   residual `host`, `transfer` (`h2d + d2h`), and `total`, plus transfer bytes
   (upload = padded matrix + lengths, download = the same header and verdict
   outputs `classify_frames_gpu` copies back, 35 bytes/packet), transfer
   overhead and kernel fractions, throughput, and counters. Kernel time is
   measured with CUDA events around the parse + classify launches; `h2d`
   includes device output allocations and sync; `host` is the residual
   `total - pack - h2d - kernel - d2h`. The rule table is uploaded once outside
   per-pass timings and both kernels are compiled with one throwaway frame
   before timing; `--warmup`/`--repeat` default to 1/3 and `--batch-sizes` to
   `256,1024,4096`. Every pass must match the CPU reference counters or the
   benchmark aborts. Outputs are text plus a JSON report. Reusing preallocated
   device buffers and pinned host memory is the noted follow-up for removing
   per-batch allocation overhead from the transfer timings.

8. **Phase 2 start: CPU reference flow table (`firebreak.flowtable`, `firebreak flows`).**
   Canonical bidirectional 5-tuple keys (protocol plus endpoints ordered by IP and
   port, with absent ports for ICMP and non-first fragments) reuse the frozen
   `flow_hash`. The table tracks flow state (`new`, `established`, `closing`,
   `closed`, `expired`), a lightweight TCP state (`syn_sent`, `syn_received`,
   `established`, `fin_wait`, `closed`), per-direction packet/byte counters, and
   idle timeouts per protocol/state (TCP new 60s, established 300s, closing 30s,
   closed 10s; UDP/ICMP/other 30s). Expiration is lazy and driven by packet
   timestamps before each tracked packet; a fresh SYN on a closed key starts a
   new flow entry. Full semantics are in [flow-table.md](flow-table.md). There is
   no GPU flow table yet; that is a follow-up to check against this reference.

9. **Phase 2 TCP state tracking: full initiator-side TCP state machine + TIME_WAIT timeout.**
   `firebreak.flowtable` now tracks ten `tcp_state` values (`syn_sent`,
   `syn_received`, `established`, `fin_wait_1`, `fin_wait_2`, `close_wait`,
   `closing`, `last_ack`, `time_wait`, `closed`) driven by packet direction
   and FIN/SYN/ACK/RST flags, with the flow-level `state` derived from the
   TCP state (`new`, `established`, `closing`, `closed`). `time_wait` has its
   own `tcp_time_wait` idle timeout (default 120s); the other teardown states
   share `tcp_closing` (30s) and `closed` keeps `tcp_closed` (10s).
   `FlowTimeouts.timeout_for` takes an optional `tcp_state`; two-argument
   calls keep the old behavior. Fresh SYNs on a closed or `time_wait` key
   still start a new flow entry. Exact transitions and timeout semantics are
   in [flow-table.md](flow-table.md).

10. **Phase 2 rule reload: double-buffered policy slots with generations.**
    `firebreak.policy` keeps two policy buffers (active + staging) around an
    immutable `PolicySnapshot` (rule set, source, generation). `stage` builds
    the next generation in the inactive buffer and runs any compile/upload
    hook before installing anything, so a failed prepare leaves the active and
    pending policies untouched; `activate` swaps the buffers at a packet or
    batch boundary and records a `ReloadEvent` with an optional boundary
    marker. `ReloadableClassifier` keeps counters per generation and stamps
    verdicts with the generation. `firebreak.gpu.GpuRuleBuffers` uses the same
    core to precompile and upload an inactive device `int64` rule table and
    swap it at a batch boundary; the active device table is never mutated.
    `firebreak pcap --reload INDEX=FILE` demonstrates staged reloads in
    replay. Exact semantics are in [rule-reload.md](rule-reload.md); rollback
    and live-loop integration remain follow-ups.

11. **Phase 2 NAT: separate stateful SNAT/DNAT stage (`firebreak.nat`, `firebreak nat`).**
    Ordered first-match YAML NAT rules (`snat` with an optional translated
    port pool, `dnat` with an optional fixed port) feed a mapping table
    keyed by directional 5-tuple. Forward packets create or reuse a mapping
    and translate their endpoints; reply packets match the reverse key and
    are translated back. SNAT port allocation prefers the original source
    port inside the pool and then the lowest free port, rejecting collisions
    with active reverse keys; when no mapping can be allocated the packet is
    left unchanged with status `exhausted` so a live path can fail closed.
    Idle mappings expire on packet timestamps with per-protocol timeouts
    (TCP 300s, UDP 30s, ICMP 30s). The stage rewrites parsed header fields
    only; raw frame bytes, checksum recomputation, and a GPU NAT kernel are
    follow-ups. Exact semantics are in [nat.md](nat.md).

12. **Phase 3 start: CPU reference payload signature matcher (`firebreak.signatures`,
    `firebreak scan`).** `Packet.payload` now exposes captured payload bytes: TCP
    bytes after the TCP header, UDP bytes after the 8-byte header, and bytes after
    the IPv4 header for ICMP, other protocols, and non-first fragments (empty for
    unparsed or payload-less packets). A YAML signature file (`version: 1`,
    `signatures:` list) defines each signature as exactly one of literal `content`
    (UTF-8, optional ASCII `nocase`), `hex` byte patterns, or Python `regex` over
    bytes, plus optional rule-format header predicates. `SignatureScanner` checks
    every signature in file order for each parsed packet with a non-empty payload,
    reports at most one match per signature per packet (earliest non-empty match
    with byte offset and length), and keeps per-signature counters; zero-length
    regex matches are skipped. Regex scanning is Python `re` on the CPU reference
    only; a GPU literal-signature kernel, stream reassembly, and alert pipeline
    remain follow-ups. Exact semantics are in [signatures.md](signatures.md).

13. **Phase 3 alert output: signature severity/description metadata and sequential alert records (`firebreak.alerts`, `firebreak scan --alerts`).**
    YAML signatures accept optional `severity` (`info`, `low`, `medium`, `high`,
    `critical`; default `medium`) and `description`. `AlertLog` numbers matches
    sequentially (`alert_id` starting at 1), attaches severity/description/pattern
    from the signature, and counts alerts per severity; `alert_to_dict` defines
    the record schema and `write_alerts_jsonl` writes one compact JSON object per
    line. `firebreak scan` text and JSON output include match severities, an
    `Alerts:` summary, `total_alerts`/`severity_counts`, and the full alert list;
    `--alerts FILE` writes the JSON Lines alert log. Alert transport/shipping and
    GPU signature scanning remain follow-ups. Exact semantics are in
    [signatures.md](signatures.md).

14. **Phase 3 stream reassembly: CPU reference directional TCP reassembler and
    stream scanner (`firebreak.streams`, `firebreak stream-scan`).**
    `Packet.tcp_seq` exposes the TCP sequence number. `TcpReassembler` tracks
    each direction of a TCP connection as an independent stream keyed by the
    directional 4-tuple: the first packet anchors stream offset 0 (`seq + 1`
    for SYN, otherwise the packet sequence number), out-of-order segments are
    buffered until gaps fill, retransmissions and overlaps keep first-seen
    bytes, and offsets use signed 32-bit sequence distances so wrap-around
    works. `StreamScanner` scans the reassembled bytes of every tracked stream
    with the existing signature set, treats signature header predicates as
    stream-level eligibility (matching any tracked packet in that direction),
    reports at most one earliest match per signature per stream with stream
    offsets, and attributes each match to the packet that delivered its first
    byte so the existing alert pipeline works unchanged. `firebreak stream-scan`
    adds text/JSON output and `--alerts FILE` JSON Lines. GPU stream scanning,
    stream eviction, and IP defragmentation remain follow-ups. Exact semantics
    are in [streams.md](streams.md).

15. **Phase 4 start: fail-closed live verdict application (`firebreak.livepath`,
    `firebreak live-apply`).** A batch of frames is classified by either the CPU
    reference (`CpuBatchClassifier`) or the double-buffered GPU rule tables
    (`GpuBatchClassifier`), and each verdict maps to an explicit enforcement
    action: `accept` → pass, `drop` → drop, `mark` → pass + mark,
    `log` → pass + log. Anything unexpected fails closed to drop with `log`
    set: unknown or absent verdict actions, missing or mis-indexed verdicts,
    classifier exceptions (the whole batch is dropped and recorded as a fault),
    and unparsed frames even when the rule default is `accept`. Batches queue
    in a bounded FIFO; `submit` returns `False` and increments
    `backpressure_events` when full instead of growing or overwriting. Faults
    are contained to their batch and later batches are counted as recovered.
    Metrics cover pass/drop/log/mark counts, faults, recovery and backpressure.
    Exact semantics are in [live-path.md](live-path.md); AF_XDP/DPDK ingestion,
    kernel verdict application and reload wiring remain follow-ups.

16. **Phase 5 start: rule packs (`firebreak.rulepacks`, `firebreak rulepack`).**
    A rule pack is a directory with a `pack.yaml` manifest (`version`, `name`,
    `description`, optional relative `rules` and `signatures` paths) plus the
    files it references; at least one of rules or signatures is required.
    Packs are validated as a unit with the existing rule and signature loaders,
    reject unknown keys, non-relative or escaping paths, duplicate names, and
    missing or invalid files, and expose `RulePack` summaries.
    `firebreak rulepack list|show|validate` inspects a packs directory (default
    `examples/rulepacks`, which ships `web-baseline` and `dns-guard`). Exact
    semantics are in [rule-packs.md](rule-packs.md).

17. **Phase 5 benchmark suite: regression thresholds (`firebreak.benchsuite`,
    `firebreak bench-suite`).** A YAML suite manifest pairs baseline and
    candidate JSON reports from `firebreak bench` (`cpu-reference`) or
    `firebreak gpu-bench` (`gpu-classifier`) and applies per-check limits:
    classification counters must match exactly, throughput may not drop by
    more than `max_throughput_regression`, mean total latency may not rise by
    more than `max_latency_regression`, and candidate throughput must clear an
    optional `min_packets_per_second` floor. GPU checks select a `batch_size`
    sweep or default to the report's best batch size. The CLI reports deltas
    as text or JSON and exits `0` on pass, `1` on regression, `2` on invalid
    manifest/report input. Exact semantics are in
    [bench-suite.md](bench-suite.md).

18. **Phase 5 telemetry: Prometheus text exporter and static HTML dashboard (`firebreak.telemetry`, `firebreak live-apply --prometheus/--dashboard`).**
    `live_path_metrics` maps every `LivePath.metrics()` counter and gauge to
    a `firebreak_live_*` metric (`*_total` for counters, an `engine` label
    on every sample), adds `firebreak_build_info{version=...}`, and adds
    `firebreak_live_gpu_info{engine=...,gpu=...}` when the GPU engine names a
    device; the per-fault record list stays in JSON output only.
    `render_prometheus` emits the Prometheus text exposition format 0.0.4
    (one HELP/TYPE per family, escaped labels/help, validated names,
    optional millisecond timestamps); `render_dashboard` emits a
    self-contained HTML page with inline CSS, escaped text, and relative
    bars. `firebreak live-apply --prometheus FILE --dashboard FILE` writes
    both exports alongside the existing text/JSON output. Exact semantics
    are in [telemetry.md](telemetry.md). `MetricsHttpServer` and
    `firebreak live-apply --serve [HOST:]PORT` serve the same Prometheus text
    at `/metrics` (plus the dashboard at `/` and `ok` at `/healthz`) over HTTP
    so Prometheus can scrape a run while it is live. OTLP shipping and metric
    families for other stages remain follow-ups.

19. **Phase 4 ingestion contract: bounded ring, pcap source, and reference pump (`firebreak.ingest`, `firebreak ingest`).**
    `FrameSource` is the interface an AF_XDP/DPDK adapter implements:
    `receive(max_frames)` returns up to that many `RawFrame`s in arrival order
    and `exhausted` reports whether more frames will ever arrive.
    `IngestRing(capacity)` is a fixed-capacity FIFO: `push` returns `False` and
    counts `full_events` at capacity instead of growing or overwriting, and
    `pop_batch` pops up to `max_frames` in FIFO order. `PcapSource` reads a
    classic pcap lazily as the ring has room, `ListSource` backs tests, and
    `VerdictSink.emit` is the enforcement boundary (`RecordingSink` for
    inspection). `IngestLoop` pulls only free ring slots, pops batches of
    `batch_size` (or a partial batch when the ring is full, the source is
    exhausted, or it has no frames right now), drains and retries when
    `LivePath.submit` reports backpressure, and exposes ring/submission
    counters. `firebreak ingest` replays a pcap through this stage with the
    CPU or GPU engine. Exact semantics are in [ingest.md](ingest.md);
    AF_XDP/DPDK socket adapters, UMEM/descriptor management, and kernel verdict
    application remain follow-ups; threaded execution is in `firebreak.threaded`
    (see [threaded-ingest.md](threaded-ingest.md)).

20. **Phase 5 packaging: host self-check and 3090 setup guide (`firebreak.setupcheck`,
    `firebreak doctor`).** `run_checks` verifies Python >= 3.10, the firebreak
    package and whether it is installed or run from a source tree, host info,
    the required PyYAML dependency, the optional `gpu` (NumPy/Numba) and `dev`
    (pytest) extras, and the Numba CUDA device name and compute capability.
    Missing required pieces fail; missing optional pieces warn with setup hints;
    `--require-gpu` turns an unavailable GPU into a failure. `render_report`
    prints aligned `[ok]`/`[warn]`/`[fail]` lines, `--json` emits the same
    report, and the exit code is 0 when there are no failures and 1 otherwise.
    `docs/setup.md` documents the editable install, conda CUDA libraries, wheel
    build, verification, and troubleshooting. Exact semantics are in
    [setup.md](setup.md).

21. **Phase 4 AF_XDP model: UMEM, descriptor rings, and fail-closed verdict
    sink (`firebreak.xdp`, `firebreak xdp-replay`).** `Umem` allocates and
    frees fixed-size chunks addressed by byte offset with alignment
    validation. `XdpRing` implements single-producer/single-consumer
    descriptor rings with AF_XDP index semantics: power-of-two sizing,
    free-running producer/consumer indexes with slot wraparound,
    `reserve`/`write`/`submit` and `peek`/`read`/`release`, and
    full-ring reserve-failure counters. `XdpSocket` pairs the UMEM with
    FILL/RX (sized `rx_ring_size`) and TX/COMPLETION (sized
    `tx_ring_size`) rings; `XdpPeer` simulates the kernel/NIC side
    (FILL -> RX descriptors, TX -> COMPLETION); `XdpSource` implements
    `FrameSource` over RX and tracks chunk ownership per in-flight frame;
    `XdpVerdictSink` implements `VerdictSink`: `pass` queues TX, `drop`
    frees the chunk, a full TX ring drains completions and retries, and a
    still-full TX ring fails closed (chunk freed, counted in
    `tx_full_drops`). `pump_xdp` runs `IngestLoop` until the source is
    exhausted and recycles TX completions. `firebreak xdp-replay`
    replays a pcap through this path with the CPU or GPU engine and
    emits the decision lines, live metrics, ingest ring line, and an XDP
    summary line, with `--json` adding every `xdp_*` counter. Exact
    semantics are in [xdp.md](xdp.md); real Linux AF_XDP sockets, kernel
    verdict application, and DPDK remain open; threaded execution is in
    `firebreak.threaded` (see [threaded-ingest.md](threaded-ingest.md)).

22. **Phase 4 DPDK model: mbuf pool, RX/TX burst ports, and fail-closed verdict
    sink (`firebreak.dpdk`, `firebreak dpdk-replay`).** `MbufPool` owns
    fixed-size mbufs addressed by index with explicit alloc/free and size
    validation. `DpdkRxRing` refills descriptors from the pool and marks the
    ready prefix at the tail; `DpdkTxRing` accepts partial bursts and returns
    the accepted count. `DpdkPort` pairs a pool with both rings; `DpdkPeer`
    simulates the PMD side (RX refill/delivery with RX-missed/no-mbuf
    stalls, TX consumption and mbuf free); `DpdkSource` implements
    `FrameSource` and tracks mbuf ownership per in-flight frame;
    `DpdkVerdictSink` implements `VerdictSink` (TX retry then fail-closed
    free; drop frees immediately). `pump_dpdk` runs `IngestLoop` until
    exhausted and drains TX so the pool returns to all-free.
    `firebreak dpdk-replay` replays a pcap with the CPU or GPU engine and
    emits decisions, live/ingest/DPDK metrics; `--json` adds every `dpdk_*`
    counter. Exact semantics are in [dpdk.md](dpdk.md); multi-queue RSS
    ingress is covered by decision 31, while real DPDK/EAL adapters,
    offload flags, hardware descriptor status, and kernel verdict application
    remain open; threaded execution is in `firebreak.threaded` (see
    [threaded-ingest.md](threaded-ingest.md)).

23. **Phase 4 threaded ingestion: producer/consumer pipeline (`firebreak.threaded`,
    `firebreak ingest --pipeline threaded`).** `ThreadedIngest` fills the bounded
    `IngestRing` on a producer thread and classifies/drains batches into
    `LivePath` on a consumer thread, handing off ring space, ring data, idle
    polls, completion, and stop requests with a condition variable plus a
    bounded `poll_interval`. The producer asks the source for at most the free
    ring slots and waits when the ring is full; the consumer pops a batch on a
    full batch, a full ring, producer completion, a momentarily idle source, or
    stop, drains the path at `max_inflight_batches`, and drains and retries on
    `LivePath.submit` backpressure, preserving decision order and fail-closed
    semantics. Source errors and sink errors stop both threads and surface from
    `run()`; `stop()` drains frames already in the ring and marks
    `stopped_early`. Metrics extend the ingest counters with `producer_waits`,
    `consumer_waits`, `idle_polls`, `stopped_early`, and `remaining_ring`; the
    CLI adds `--pipeline serial|threaded` and a threaded summary line, tested
    against the CPU reference and the RTX 3090 GPU engine. Exact semantics are
    in [threaded-ingest.md](threaded-ingest.md); real socket adapters and kernel
    verdict application remain follow-ups.

24. **Phase 4 safety: classifier fault quarantine latch (`firebreak.livepath`).**
    `LivePath(..., max_consecutive_faults=N)` tracks consecutive classifier
    faults and latches into fail-closed quarantine once the threshold is
    reached: later batches drop every frame with reason `quarantined` and
    `log` set without calling the classifier, until `reset()` clears the latch
    and the consecutive-fault counter. A successful batch resets the streak;
    `None` (the default) keeps the existing per-batch recovery behavior.
    Metrics expose `quarantined`, `consecutive_faults`,
    `max_consecutive_faults`, `quarantine_events`, `quarantine_batches`,
    `quarantine_packets`, and `quarantine_resets`, with matching Prometheus
    and dashboard families, and `--quarantine-after N` is available on
    `live-apply`, `ingest`, `xdp-replay`, and `dpdk-replay`. Tested on the CPU
    reference and the RTX 3090 GPU engine. Exact semantics are in
    [live-path.md](live-path.md).

25. **Phase 4 live rule reload (`firebreak.livepath`, `firebreak.policy`).**
    `DoubleBufferedPolicy.rollback()` re-activates the previous generation's
    rule set as a new generation (prepare hook runs first; failures leave the
    active and pending policies untouched). `CpuBatchClassifier` now uses a
    `DoubleBufferedPolicy` too, and both batch engines share
    `stage`/`activate`/`rollback`/`reload`, `generation`, and `reloads`.
    `LivePath` exposes those control-plane methods, records reload events with
    the processed-batch count as `activated_at`, and adds
    `policy_generation`, `policy_reloads`, `policy_rollbacks`, `staged_policy`,
    and `reloads` to its metrics (exported as Prometheus/dashboard families).
    Batch classification grabs the active snapshot once, so a batch never mixes
    generations. `run_live(..., reloads=[(index, ruleset, source), ...])` drains
    queued batches and applies each reload at the batch boundary containing
    `index`; `firebreak live-apply --reload INDEX=FILE` mirrors `pcap --reload`.
    Tested on the CPU reference and differentially on the RTX 3090 GPU engine
    (`tests/test_gpu_live_reload.py`). See [live-path.md](live-path.md) and
    [rule-reload.md](rule-reload.md).

26. **Phase 5 telemetry: stage metric families for flow, NAT, and IDS stages.**
    `flow_table_metrics`, `nat_metrics`, `signature_metrics`, and
    `stream_metrics` map the `summary()` dictionaries of `firebreak.flowtable`,
    `firebreak.nat`, `firebreak.signatures`, and `firebreak.streams` onto the
    existing `Metric` model (`firebreak_flow_*`, `firebreak_nat_*`,
    `firebreak_ids_*`, `firebreak_stream_*`, per-state/per-rule/per-signature/
    per-severity labels, an `engine` label on every sample, and
    `firebreak_build_info` with an `include_build_info` opt-out). Builders
    validate inputs and raise `ValueError` for missing keys or non-numeric
    values. `firebreak flows`, `firebreak nat`, `firebreak scan`, and
    `firebreak stream-scan` gain `--prometheus`, `--dashboard`, and
    `--otlp-file` exports with the same error/exit-code behavior as
    `live-apply`. Exact semantics are in [telemetry.md](telemetry.md).
    Benchmark-suite metric families are covered by decision 27.

27. **Phase 5 telemetry: benchmark-suite metric families (`firebreak.telemetry`,
    `firebreak bench-suite`).** `bench_suite_metrics(result)` turns a
    `SuiteResult` (or its `suite_result_to_dict` mapping) into gauge samples
    labeled `engine="bench-suite"` and `suite`: suite-level passed (1/0), check
    count, and failed count; per-check samples add `check` and
    `benchmark_engine` labels for passed (1/0), failure count, counters match
    (1/0), baseline/candidate throughput and mean total seconds, and signed
    throughput/latency change fractions (omitted when the baseline was zero).
    `firebreak bench-suite` gains `--prometheus`, `--dashboard`, and
    `--otlp-file` exports with the same error/exit-code behavior as the stage
    commands; a failed suite still writes its metrics before exiting `1`. See
    [telemetry.md](telemetry.md) and [bench-suite.md](bench-suite.md).

28. **Phase 4/5 telemetry: pipeline metric families (`firebreak.telemetry`,
    `firebreak ingest`, `firebreak xdp-replay`, `firebreak dpdk-replay`).**
    `ingest_metrics` maps an `IngestLoop.metrics()` mapping (ring capacity,
    enqueued/dequeued, occupancy/peak, full events, source and submission
    counters, live backpressure retries) to `firebreak_ingest_*` samples and,
    when `threaded` is true, adds the threaded producer/consumer families
    (`producer_waits`, `consumer_waits`, `idle_polls`, `stopped_early`,
    `remaining_ring`). `xdp_model_metrics` and `dpdk_model_metrics` map
    `xdp_metrics()` / `dpdk_metrics()` to `firebreak_xdp_*` and
    `firebreak_dpdk_*` families covering ring/mbuf configuration gauges and
    source, simulated peer, and fail-closed verdict sink counters. Every
    sample carries the classifier `engine` label; builders validate input
    and accept `include_build_info=False` for combined scrapes. The three
    CLI commands gain `--prometheus`/`--dashboard`/`--otlp-file` exports that
    combine live-path, ingest, and XDP/DPDK samples with a single
    `firebreak_build_info`. Tested on the CPU reference and the RTX 3090
    (`tests/test_telemetry_pipeline.py`, `tests/test_gpu_pipeline_export.py`).
    Exact semantics are in [telemetry.md](telemetry.md).

29. **Phase 3 GPU literal payload signature scanner (`firebreak.gpusignatures`,
    `firebreak scan --engine gpu`).** `compile_literal_signatures` compiles a
    signature set's literal `content`/`hex` signatures into a zero-padded
    `uint8` pattern matrix, pattern lengths, `nocase` flags, and header
    predicates in the same 12-column `int64` rule-table layout as the GPU
    classifier; regex signatures raise `GpuSignatureError` and stay CPU-only.
    `GpuSignatureScanner` extracts payloads with the CPU reference parser (so
    `Packet.payload` bytes and IPv4 total-length trimming match exactly),
    uploads the signature table once, and per batch uploads a padded payload
    matrix plus parsed packet fields. One CUDA thread per (packet, signature)
    checks the header predicates and searches for the earliest literal match
    with ASCII case folding for `nocase`; unparsed or payload-less packets
    never match, and each signature reports at most its earliest offset.
    Matches, counters, and `summary()` match `SignatureScanner` exactly in
    differential tests on the RTX 3090 (`tests/test_gpu_signatures.py`,
    including a seeded randomized corpus). `firebreak scan --engine gpu`
    (`--batch-size`, `--threads`) plugs into the existing text/JSON/alerts/
    telemetry outputs with `engine="gpu-signatures"`; regex signatures exit 2.
    Exact semantics are in [gpu-signatures.md](gpu-signatures.md).

30. **Phase 4 kernel verdict application: XDP verdict map and action shim
    (`firebreak.xdpaction`, `firebreak xdp-apply`).** `XdpAction` holds the
    Linux UAPI XDP action codes; `XdpVerdictEntry` stores an action code as
    an `int` (so corrupt values can be rejected), the frame index, the policy
    generation, and `VERDICT_FLAG_LOG`/`VERDICT_FLAG_MARK` side flags.
    `XdpVerdictMap(slots)` is a fixed array map keyed by
    `frame_index % slots`; `VerdictMapSink` publishes each fail-closed
    `LiveDecision` (unknown enforcement action -> `XDP_DROP` + log, never
    mark) stamped with the active policy generation. `XdpActionShim.apply`
    checks missing, mismatched-frame, stale-generation, and
    invalid-action (anything other than `XDP_PASS`/`XDP_DROP`, including
    `XDP_TX`/`XDP_REDIRECT`/`XDP_ABORTED`) entries and returns `XDP_DROP`
    with the log flag and never the mark flag, counting each fail-closed
    reason; mark on a drop entry is stripped and counted. `run_xdp_actions`
    drives `LivePath.process_batch` in contiguous batches, publishes each
    batch into the map, and applies that batch before the next batch reuses
    slots. `xdp_action_metrics`/`xdp_action_model_metrics` export the map and
    shim counters through `firebreak xdp-apply --prometheus/--dashboard/
    --otlp-file`. Tested on the CPU reference and the RTX 3090
    (`tests/test_xdpaction.py`, `tests/test_gpu_xdpaction.py`). Exact
    semantics are in [xdp-actions.md](xdp-actions.md).
31. **Phase 4 DPDK multi-queue RSS port model (`firebreak.dpdkqueue`,
    `firebreak dpdk-mq-replay`).** `toeplitz_hash` hashes the 13-byte IPv4
    5-tuple under a 40-byte key, and `DpdkRss` maps the low RETA bits to an RX
    queue (default 128-entry round-robin RETA; unparsed/non-IPv4 traffic falls
    back to queue 0 and is counted). `DpdkQueuePort` shares one `MbufPool`
    across `rx_queues` RX rings and `tx_queues` TX rings with per-queue
    refill/burst accounting and `tx_queue_for_rx = rx % tx_queues` affinity.
    `DpdkQueuePeer` hashes each offered frame once, delivers head-of-line into
    its RX ring with per-queue `rx_missed`/`rx_nombuf` stalls, and drains TX
    round-robin while freeing mbufs. `DpdkQueuePort(max_segments=...)`,
    `DpdkQueuePeer` chain allocation/counting, `DpdkQueueSource` chained
    reads, and whole-chain TX/drop freeing extend the model to jumbo frames.
    `DpdkQueueSource` bursts RX queues
    round-robin and tracks `(rx_queue, mbuf, length)` ownership;
    `DpdkQueueVerdictSink` transmits passes on the queue-affine TX ring with one
    drain/retry then fail-closed free, frees drops, and closes unmatched
    decisions. `pump_dpdk_queues` drains the live path until exhausted and
    drains TX so the pool returns all-free. `firebreak dpdk-mq-replay` exposes
    `--rx-queues`, `--tx-queues`, `--rx-desc-size`, `--tx-desc-size`,
    `--mbuf-segments`, and
    text/JSON output with `dpdk_mq_*` metrics and per-queue stats, plus
    `--prometheus`/`--dashboard`/`--otlp-file` exports and `--serve`
    HTTP metrics; tested on the CPU reference and differentially on the
    RTX 3090 (`tests/test_dpdkqueue.py`, `tests/test_gpu_dpdkqueue.py`,
    `tests/test_pipeline_serve.py`, `tests/test_gpu_pipeline_serve.py`).
    Exact semantics are in [dpdk-multiqueue.md](dpdk-multiqueue.md).
32. **Phase 4 pipeline HTTP metrics endpoint (`--serve` on `ingest`,
    `xdp-replay`, `xdp-apply`, `dpdk-replay`, `dpdk-mq-replay`).** The five
    pipeline commands accept `--serve [HOST:]PORT` and `--serve-seconds N`
    and serve the same combined metric samples their
    `--prometheus`/`--dashboard`/`--otlp-file` exports write through the
    existing `MetricsHttpServer`: `/metrics`
    (Prometheus text identical to the `--prometheus` file), the HTML
    dashboard at `/` and `/dashboard`, and `ok` at `/healthz`, all labeled
    with the classifier `engine` (`cpu-live`/`gpu-live`) and carrying
    `firebreak_live_gpu_info` on the GPU engine. The endpoint URL is printed
    to stderr before stdout output so `--json` stays one JSON document; a
    bind failure exits `1` with `error: cannot serve metrics on ...` and no
    stdout, and `--serve-seconds` without `--serve` exits `2`. Tested in
    `tests/test_pipeline_serve.py` on the CPU reference and
    `tests/test_gpu_pipeline_serve.py` on the RTX 3090. See
    [telemetry.md](telemetry.md).
33. **Phase 5 stage HTTP metrics endpoint (`--serve` on `flows`, `nat`,
    `scan`, `stream-scan`).** The four stage commands accept
    `--serve [HOST:]PORT` and `--serve-seconds N` and serve the same stage
    metric samples (`flow_table_metrics`, `nat_metrics`,
    `signature_metrics`, `stream_metrics`, including alert severity samples)
    their `--prometheus`/`--dashboard`/`--otlp-file` exports write through
    `MetricsHttpServer`: `/metrics`, the HTML dashboard at `/` and
    `/dashboard`, and `ok` at `/healthz`, with the stage `engine` labels
    (`cpu-flow-table`, `cpu-nat`, `cpu-signatures`/`gpu-signatures`,
    `cpu-stream-signatures`). The scrape URL goes to stderr before stdout so
    `--json` stays one JSON document; bind failures exit `1`, and
    `--serve-seconds` without `--serve` exits `2`. Tested in
    `tests/test_stage_serve.py` on the CPU reference and
    `tests/test_gpu_stage_serve.py` on the RTX 3090 (`scan --engine gpu
    --serve`). See [telemetry.md](telemetry.md).

34. **Phase 4 DPDK multi-queue multi-segment mbuf chains
    (`firebreak.dpdkqueue`, `firebreak dpdk-mq-replay --mbuf-segments`).**
    `DpdkQueuePort` accepts `max_segments` (default 1) with
    `max_frame_bytes = mbuf_size * max_segments`; `tx_burst` validates chain
    length and chain capacity. `DpdkQueuePeer.offer` rejects frames larger than
    `max_frame_bytes`; `deliver` allocates and links extra tail segments from the
    shared pool (a shortfall counts per-queue `rx_nombuf` and leaves the frame
    pending), writes across the chain, and counts `segmented_frames` and
    `segmented_frames_by_queue`. `DpdkQueueSource` reads payloads across chains,
    `DpdkQueuePeer.poll_tx` reads and frees whole chains, and
    `DpdkQueueVerdictSink` frees whole chains on drop and TX-full fail-closed
    drops. `dpdk_queue_metrics` adds `dpdk_mq_mbuf_segments` and
    `dpdk_mq_segmented_frames`; per-RX-queue stats add `segmented`. The CLI adds
    `--mbuf-segments N` and a `, N segmented` text suffix when any frame was
    segmented (default behavior unchanged). Tested in `tests/test_dpdkqueue.py`
    and differentially on the RTX 3090 in `tests/test_gpu_dpdkqueue.py`. See
    [dpdk-multiqueue.md](dpdk-multiqueue.md).
35. **Phase 4 AF_XDP UAPI ABI layer and socket setup plan
    (`firebreak.xdpabi`, `firebreak xdp-config`).** Implements the
    `include/uapi/linux/if_xdp.h` boundary a real AF_XDP adapter needs without
    making syscalls, so it is testable on the Windows RTX 3090 host. Byte-exact
    codecs cover `xdp_umem_reg` (24-byte v1 and 32-byte v2 with flags/tx metadata,
    decoding shorter buffers as v1 like the kernel), `xdp_ring_offset` /
    `xdp_mmap_offsets` (96-byte v1 and 128-byte v2 with per-ring flags, version
    picked from the returned length), `sockaddr_xdp` (rejects non-AF_XDP family),
    and `xdp_desc`. `XdpSocketPlan` validates ifindex, page/chunk/ring sizes,
    UMEM alignment and headroom, bind flags (COPY/ZEROCOPY exclusive, SHARED_UMEM
    fd coupling), UMEM flags, and tx metadata length; it produces the five
    ordered `SOL_XDP` setsockopt payloads (`XDP_UMEM_REG`, FILL/COMPLETION/RX/TX
    ring sizes), the `XDP_MMAP_OFFSETS` getsockopt length, page-aligned ring
    `mmap` regions (offsets `XDP_PGOFF_*`, pgoff, length from kernel-reported
    desc offsets, FILL sized like RX and COMPLETION like TX), and the bind
    `sockaddr_xdp`. `XdpRingBuffer` is a byte-level view of a kernel-mapped ring:
    producer/consumer counters, optional ring flags, and 16-byte desc or 8-byte
    UMEM-address slots at the kernel-reported offsets, with `XdpRing`-style
    reserve/write/submit, repeatable peek/read/partial release, dual-view
    simulation, backpressure counters, and inconsistent-counter checks.
    `firebreak xdp-config` prints the plan as text or `--json` (payload hex,
    reference offsets labeled `reference-v2`, mmap regions), exiting `2` with
    `error: ...` on stderr for invalid configs. Tested in
    `tests/test_xdpabi.py` (51 tests); the full suite and RTX 3090 GPU tests
    also pass. See [xdp-abi.md](xdp-abi.md).

36. **Phase 4 DPDK TX free-threshold headroom draining
    (`firebreak.dpdk`, `firebreak.dpdkqueue`).** `DpdkVerdictSink` and
    `DpdkQueueVerdictSink` accept `tx_free_thresh` (default 0, disabled;
    validated as a non-negative int smaller than the TX ring size). When
    set, a passed frame that finds at most that many free slots on its TX
    ring first drains queued TX descriptors through the peer and increments
    `tx_headroom_drains`, so the ring keeps headroom instead of hitting zero
    free descriptors and relying on the reactive full-ring retry. New
    metrics `dpdk_tx_headroom_drains` and `dpdk_mq_tx_headroom_drains`
    (`firebreak_dpdk_tx_headroom_drains_total`,
    `firebreak_dpdk_mq_tx_headroom_drains_total`) are exported by
    `dpdk_model_metrics`/`dpdk_queue_model_metrics`; `dpdk-replay` and
    `dpdk-mq-replay` add `--tx-free-thresh N` and a `, N tx headroom drains`
    text suffix when nonzero. Tested in `tests/test_dpdk_headroom.py`.
    See [dpdk.md](dpdk.md) and [dpdk-multiqueue.md](dpdk-multiqueue.md).

37. **Phase 4 Linux `bpf()` syscall ABI layer and XDP load plan
    (`firebreak.bpfabi`, `firebreak bpf-plan`).** Implements the
    `include/uapi/linux/bpf.h` boundary the XDP verdict path needs without
    making syscalls, so it is testable on the Windows RTX 3090 host.
    Little-endian, byte-exact `union bpf_attr` codecs cover `BPF_MAP_CREATE`
    (72 bytes through `map_extra`), the map element commands
    (`BPF_MAP_LOOKUP_ELEM`/`BPF_MAP_UPDATE_ELEM`/`BPF_MAP_DELETE_ELEM`,
    32 bytes), `BPF_PROG_LOAD` (72 bytes through `expected_attach_type`), and
    `BPF_LINK_CREATE` (16-byte XDP link attr carrying the target ifindex);
    decoders accept zero trailing bytes like `bpf_check_uarg_tail_zero`.
    `BpfXdpLoadPlan` validates the power-of-two slot count and slot mask,
    value size, map/program names (15 chars of `[A-Za-z0-9_.]`), license,
    instruction count or raw program bytes (8 bytes per instruction), map and
    program flags, addresses, and ifindex, and emits the ordered
    `BPF_MAP_CREATE` -> `BPF_PROG_LOAD` -> `BPF_LINK_CREATE` plan with the
    encoded payload for each call; `map_update_call`/`map_lookup_call`/
    `map_delete_call` wrap the element syscalls. `firebreak bpf-plan` prints
    the plan as text or `--json` (payload hex), exiting `2` with `error: ...`
    for invalid configs and `1` for an unreadable `--program` file. Tested in
    `tests/test_bpfabi.py` (51 tests); no GPU code changed, and the RTX 3090
    smoke test was run separately. See [bpf-abi.md](bpf-abi.md).

38. **Phase 4 Linux `bpf()` syscall executor (`firebreak.bpfexec`,
    `firebreak bpf-exec`).** Executes a `BpfXdpLoadPlan` instead of only
    encoding it: allocates the instruction and NUL-terminated license
    buffers, patches their real addresses into the `BPF_PROG_LOAD` attr, and
    issues `BPF_MAP_CREATE` -> `BPF_PROG_LOAD` -> `BPF_LINK_CREATE` with the
    real fds; any failure closes the fds already opened in reverse order
    before re-raising. `LinuxBpfSyscall` wraps libc
    `syscall(__NR_bpf, cmd, attr, len)` (x86_64 321, aarch64 280) with errno
    translation into `BpfSyscallError` and refuses non-Linux hosts with
    `BpfPlatformError`; the syscall boundary is injectable, so a simulated
    kernel exercises buffer pointer patching, fd flow, rollback, and map
    element round-trips on the Windows RTX 3090 host. `BpfLoadSession`
    owns `map_fd`/`prog_fd`/`link_fd`, closes them in reverse order,
    and provides bounds-checked `update_slot`/`lookup_slot`/`delete_slot`
    calls over the verdict map. `firebreak bpf-exec --program FILE` executes
    on Linux (closing the fds on exit) or, with `--dry-run`, resolves the
    load and buffers on any host; text or `--json`. Tested in
    `tests/test_bpfexec.py` (28 tests); no GPU code changed, and the RTX
    3090 smoke test was run separately. See [bpf-exec.md](bpf-exec.md).

39. **Phase 4 Linux AF_XDP socket setup executor (`firebreak.xdpexec`,
    `firebreak xdp-exec`).** Executes an `XdpSocketPlan` instead of only
    planning it: allocates a page-aligned UMEM buffer when `umem_addr` is
    zero (optionally seeded with `umem_data`) and patches its address into
    the `xdp_umem_reg` payload, opens `socket(AF_XDP, SOCK_RAW, 0)`, issues
    the ordered `SOL_XDP` setsockopt calls, requests and decodes the
    kernel's `XDP_MMAP_OFFSETS` (v1 or v2), `mmap`s the RX, TX, FILL, and
    COMPLETION rings at the reported byte offsets, and binds `sockaddr_xdp`;
    any failure unmaps the regions mapped so far in reverse order and closes
    the fd before re-raising. `LinuxXdpSocketSyscall` wraps libc `socket`/
    `setsockopt`/`getsockopt`/`mmap`/`munmap`/`bind`/`close` with errno
    translation into `XdpSyscallError` and refuses non-Linux hosts with
    `XdpPlatformError`; the boundary is injectable, so a simulated kernel
    tests the setup, rollback, and cleanup on the Windows RTX 3090 host.
    `XdpSocketSession` owns the fd, UMEM allocation, offsets, mappings, and
    call records; `close()` unmaps every ring and closes the fd, attempting
    every cleanup; `to_dict()` renders the session. `firebreak xdp-exec`
    shares the `xdp-config` socket options and runs the setup on Linux
    (closing on exit) or, with `--dry-run`, resolves it with reference
    offsets on any host; text or `--json`. Tested in `tests/test_xdpexec.py`
    (33 tests); no GPU code changed, and the RTX 3090 GPU tests were run
    separately. See [xdp-exec.md](xdp-exec.md).

40. **Phase 4 DPDK EAL/mempool/port bring-up plan (`firebreak.dpdkinit`,
    `firebreak dpdk-plan`).** Models the configuration a real DPDK adapter
    performs before `DpdkSource`/`DpdkVerdictSink` pump bursts, without
    calling EAL or ethdev, so it is testable on the Windows RTX 3090 host.
    `DpdkEalConfig` validates lcores, channels, socket memory, file prefix,
    IOVA mode, hugepage dir, allow/block PCI BDFs, vdevs, `--no-huge`, and
    log level and renders the `rte_eal_init` argv list. `DpdkMempoolConfig`
    validates `rte_pktmbuf_pool_create` parameters (name, mbufs, cache,
    data room, priv size, socket id) and estimates mbuf area bytes.
    `DpdkPortConfig` validates port id, MTU, promiscuous mode, modelled
    `rte_ethdev.h` RX/TX offload subsets, RSS key/hash flags, queue counts,
    and power-of-two ring descriptor sizes. `DpdkInitPlan` cross-validates
    unique mempools, unique ports, and port mempool references, and renders
    the ordered steps (`rte_eal_init`, `rte_eth_dev_count_avail`,
    `rte_pktmbuf_pool_create`, `rte_eth_dev_configure`, `rte_eth_dev_set_mtu`,
    per-queue `rte_eth_rx_queue_setup`/`rte_eth_tx_queue_setup`,
    `rte_eth_dev_start`, optional `rte_eth_promiscuous_enable`) as a
    JSON-friendly document. `firebreak dpdk-plan` prints the plan as text or
    `--json`, exiting `2` with `error: ...` on invalid configs. Tested in
    `tests/test_dpdkinit.py` (29 tests); no GPU code changed, and the RTX
    3090 smoke test was run separately. See [dpdk-init.md](dpdk-init.md).

40. **Phase 4 AF_XDP statistics/options queries (`firebreak.xdpabi`,
    `firebreak.xdpexec`, `firebreak xdp-exec`).** Adds the
    `XDP_STATISTICS`/`XDP_OPTIONS` UAPI codecs: `XdpStatistics` holds the six
    little-endian `u64` counters (`rx_dropped`, `rx_invalid_descs`,
    `tx_invalid_descs`, `rx_ring_full`, `rx_fill_ring_empty_descs`,
    `tx_ring_empty_descs`) and `unpack_statistics` zero-fills counters from
    shorter payloads sent by older kernels; `XdpOptions` carries the `u32`
    flags with `XDP_OPTIONS_ZEROCOPY` (`zerocopy`) and preserves unknown
    future bits (`unknown_flags`). `XdpSocketSession.statistics()` and
    `options()` issue `getsockopt(SOL_XDP, XDP_STATISTICS/XDP_OPTIONS)`
    through the injectable boundary, decode the result, append an
    `XdpCallRecord`, cache it in `statistics_result`/`options_result`, and
    render it in `to_dict()`; querying a closed session raises. `firebreak
    xdp-exec --query-statistics --query-options` queries after bind on Linux
    and previews the two getsockopt steps (`queries` + `sequence`) on
    `--dry-run`. Tested in `tests/test_xdpabi.py` and
    `tests/test_xdpexec.py` with the simulated kernel on the RTX 3090 host;
    no GPU code changed. See [xdp-abi.md](xdp-abi.md) and
    [xdp-exec.md](xdp-exec.md).

41. **Phase 4 AF_XDP `poll()`/`sendto()` wakeup I/O layer
    (`firebreak.xdpio`).** Adds the I/O syscall pair a real AF_XDP pump needs
    on top of `XdpSocketSession`: `pack_pollfd`/`unpack_pollfd` encode 8-byte
    `struct pollfd`, `XdpPollResult` decodes
    `POLLIN`/`POLLOUT`/`POLLERR`/`POLLHUP`/`POLLNVAL`, and `XdpSocketIo`
    issues the AF_XDP wakeup `sendto(fd, NULL, 0, MSG_DONTWAIT, NULL, 0)`
    (`kick`), calls `poll()` with decoded results and counters, attaches
    `XdpRingBuffer` views over the session's mapped `rx`/`tx`/`fill`/
    `completion` rings (`ring`), and kicks only when
    `XDP_RING_NEED_WAKEUP` is set (`kick_if_needed`). `LinuxXdpIoSyscall`
    extends `LinuxXdpSocketSyscall` with libc `poll()`/`sendto()` wrappers
    and errno translation; the injectable boundary lets tests exercise real
    allocated ring buffers and a simulated kernel on the Windows RTX 3090
    host. Closed sessions reject I/O operations. Tested in
    `tests/test_xdpio.py` (18 tests); no GPU code changed, and the RTX 3090
    smoke test was run separately. See [xdp-io.md](xdp-io.md).

42. **Phase 4 DPDK RSS RETA programming plan (`firebreak.dpdkreta`,
    `firebreak dpdk-reta`).** Plans the `rte_eth_dev_rss_reta_update`
    control-plane call without calling DPDK, bridging the bring-up plan
    (`firebreak.dpdkinit`) and the modeled multi-queue steering
    (`firebreak.dpdkqueue`). `RetaGroup`, `encode_reta_conf`, and
    `decode_reta_conf` model the little-endian 136-byte
    `rte_eth_rss_reta_entry64` groups (`u64 mask` plus 64 `u16` queue
    indexes, 64 entries per group, up to 512 entries) for full, padded,
    and partially masked tables. `default_reta` matches `DpdkRss`'s
    round-robin table and `weighted_reta` spreads entries by weight with
    deterministic smooth weighted round-robin. `DpdkRetaPlan` validates
    the port id, RX queue count, power-of-two table size, entries or
    weights, and optional per-group masks, renders the update step with
    its packed payload and JSON document, and `build_rss` returns the
    matching `DpdkRss` selector for steering cross-checks.
    `firebreak dpdk-reta` prints text or `--json`, exiting `2` on invalid
    tables or arguments. Tested in `tests/test_dpdkreta.py` (33 tests);
    no GPU code changed, and the RTX 3090 GPU tests were run separately.
    See [dpdk-reta.md](dpdk-reta.md).

43. **Phase 4 DPDK bring-up executor, rollback, and teardown session
    (`firebreak.dpdkexec`).** Executes `DpdkInitPlan.steps()` in order over
    an injectable `DpdkRuntime` boundary (`eal_init`,
    `eth_dev_count_avail`, `pktmbuf_pool_create`, `eth_dev_configure`,
    `eth_dev_set_mtu`, `eth_rx_queue_setup`, `eth_tx_queue_setup`,
    `eth_dev_start`, `eth_promiscuous_enable`, `eth_dev_stop`,
    `eth_dev_close`, `mempool_free`). `DpdkRuntimeError` carries the DPDK
    operation, negative errno code, and Linux errno name on any host;
    `execute_dpdk_plan` records completed calls as `DpdkCallRecord`s,
    checks `rte_eth_dev_count_avail` against the plan's expected ports, and
    on failure rolls back created resources in reverse order (stop started
    ports, close configured ports, free mempools), recording cleanup
    failures in `session.rollback_errors` before re-raising with
    `exc.session` attached. `DpdkInitSession` owns the plan, runtime, pool
    names, configured/started ports, and per-port queue ids; `close()`
    tears down in reverse order, attempts every cleanup even after a
    failure, raises `DpdkExecError` listing failures, returns cleaned
    labels, is idempotent, and works as a context manager; `to_dict()` adds
    the `execution` document to the plan. `SimulatedDpdkRuntime` is an
    in-process reference ethdev state machine (EAL/configure/queue/start
    ordering, offload/RSS capability masks, descriptor and mempool checks,
    per-port state, event log, per-function fault injection) so every path
    is testable on any host, including the Windows RTX 3090 host. Tested in
    `tests/test_dpdkexec.py` (30 tests); no GPU code changed, and the full
    suite (including the RTX 3090 GPU tests) passes. See
    [dpdk-exec.md](dpdk-exec.md).

44. **Phase 4 AF_XDP ring packet pump (`firebreak.xdppump`).** Adds
    `XdpRingPump(session, io=None)` over an open `XdpSocketSession` and its
    `XdpSocketIo` ring views. `provide_fill` posts free UMEM chunks on the
    FILL ring and kicks (`reason="fill"`); `consume_rx` validates, copies,
    and releases RX descriptors as `XdpRxFrame`s; `alloc_chunk` /
    `write_chunk` / `transmit` queue app- or RX-owned TX descriptors
    (kicking with `reason="tx"`, returning `False` on a full TX ring);
    `release_chunk` returns dropped chunks; `recycle_completions` frees
    completed TX chunks; `poll` returns the decoded `XdpPollResult`. Chunk
    ownership (free, `fill`, `rx`, `app`, `tx`) is validated before memory
    is touched: a malformed RX/completion batch discards the peeked
    descriptors, keeps its chunks out of the free pool, and raises
    `ValueError`; closed sessions raise `XdpExecError`. Tested in
    `tests/test_xdppump.py` (CPU, including a differential run against the
    `firebreak.xdp` reference model with equal decisions, captured TX
    payloads, chunk state, and counters, plus a fail-closed
    classifier-fault run) and `tests/test_gpu_xdppump.py` (RTX 3090,
    `GpuBatchClassifier` matching the CPU reference); full suite green. See
    [xdp-pump.md](xdp-pump.md).

45. **Phase 4 `firebreak dpdk-exec` CLI (`firebreak.cli`).** Wires the
    DPDK bring-up executor to the command line, sharing the `dpdk-plan`
    EAL/mempool/port options through a common parser helper
    (`_add_dpdk_bringup_arguments`) and plan builder
    (`_build_dpdk_init_plan`). `firebreak dpdk-exec` executes the plan
    against `SimulatedDpdkRuntime` (or a runtime sized by `--avail-ports`
    and faulted by `--fault OP[:ERRNO]` using the exported
    `DPDK_OPERATIONS` and `DPDK_ERRNO_NAMES` tables), prints the completed
    calls and resulting pools/ports/queues, closes the session to exercise
    teardown, and reports the teardown labels. `--dry-run` previews the
    plan; `--json` emits the plan + `execution` document, including on a
    rolled-back bring-up or partial teardown; exit codes are `0` success,
    `2` invalid config/fault spec, `1` bring-up or teardown failure. Tested
    in `tests/test_dpdkexec.py` (51 tests); no GPU code changed, and the
    full suite including the RTX 3090 GPU tests passes. See
    [dpdk-exec.md](dpdk-exec.md).
46. **Phase 4 eBPF XDP verdict program model and interpreter
    (`firebreak.xdpprogram`, `firebreak xdp-program`).** Adds the bytecode
    layer between the reference action shim (`firebreak.xdpaction`) and the
    Linux `bpf()` load path (`firebreak.bpfabi`/`bpfexec`).
    `BpfInstruction` plus `pack_instruction`/`unpack_instruction` and
    `pack_program`/`unpack_program` encode and decode the 8-byte
    little-endian eBPF instruction subset (`<BBhi`: code, dst/src nibbles,
    signed 16-bit offset, signed 32-bit immediate). `assemble_bpf` is a small
    assembler with labels, comments, `ld_map` two-slot pseudo-map-fd loads,
    and line-numbered `BpfAssemblyError`s; `disassemble_bpf` renders numbered
    `pc: mnemonic` lines with absolute jump targets. `pack_verdict_value` /
    `unpack_verdict_value` encode `XdpVerdictEntry` as the 16-byte
    little-endian value (action, frame, generation, flags), and `XdpMd` /
    `pack_xdp_md` model the 24-byte `xdp_md` context with the frame key in
    `data_meta` at offset 8. `build_verdict_program(map_fd, map_slots,
    generation)` emits the 23-instruction (184-byte) XDP program mirroring
    `XdpActionShim`: null context pointer, missing map entry, mismatched
    frame (slot collision), stale generation, `XDP_DROP`, and every invalid
    action code fail closed to `XDP_DROP`; only a matching `XDP_PASS` entry
    returns `XDP_PASS`. `BpfInterpreter` executes the emitted bytes in process
    against a `bpf_map_lookup_elem` callback (`verdict_map_lookup`), modelling
    registers `r0`..`r10`, the 512-byte stack, `xdp_md` context, map value
    regions, callee-saved registers across helper calls, and a step limit;
    out-of-bounds accesses, unknown helpers/opcodes, division by zero, and
    uninitialized-register reads raise `BpfMemoryError`, `BpfHelperError`,
    or `BpfProgramError` instead of returning garbage. `firebreak xdp-program`
    prints program size, map fd, slot mask, generation, and disassembly in
    text or `--json`, and `--output FILE` writes raw instruction bytes for
    `firebreak bpf-plan`/`bpf-exec --program`. Tested in
    `tests/test_xdpprogram.py` (34 tests, including differential tests against
    `XdpActionShim` and CLI/bpf-plan integration) and
    `tests/test_gpu_xdpprogram.py` (3 real RTX 3090 tests feeding
    `GpuBatchClassifier` decisions through the verdict map into the emitted
    program); no GPU kernel code changed, and the full suite including GPU
    tests passes. See [xdp-program.md](xdp-program.md).

47. **Phase 4 AF_XDP pump adapter (`firebreak.xdpadapter`).** Adds
    `XdpPumpSource(pump, poll_timeout_ms, poll_events, idle_polls, ts_sec,
    ts_resolution)` implementing `FrameSource` over an `XdpRingPump`: each
    `receive` recycles completions, tops up the FILL ring, polls the socket
    (raising `XdpAdapterError` on `POLLERR`/`POLLHUP`/`POLLNVAL`), consumes
    RX descriptors into sequentially indexed `RawFrame`s, and records each
    frame's UMEM chunk `(addr, length)` in flight. A closed session reads as
    exhausted; `idle_polls=N` exhausts after N consecutive empty receives
    for finite simulated traces, while `idle_polls=None` keeps live-socket
    semantics. `XdpPumpSink` implements `VerdictSink`: `pass` transmits the
    chunk (one completion-recycle retry, then fail closed by releasing the
    chunk and counting `tx_full_drops`), `drop` releases it, unmatched or
    duplicate decision indexes are counted and ignored. `run_xdp_adapter`
    drives `LivePath` with submit-backpressure retry and a drain after each
    batch so in-flight chunks stay bounded by one batch. The syscall
    boundary stays injectable, so it runs offline on the Windows host
    against a simulated kernel with real ring/UMEM memory. Tested in
    `tests/test_xdpadapter.py` (11 tests, including a differential run
    against the `firebreak.xdp` reference model, TX-full fail-closed,
    retry, fault, and backpressure paths) and `tests/test_gpu_xdpadapter.py`
    (RTX 3090 `GpuBatchClassifier` matching the CPU reference); full suite
    green. See [xdp-adapter.md](xdp-adapter.md).

51. **Phase 4 AF_XDP pump adapter telemetry exports (`xdp_adapter_metrics`).**
    Adds `XDP_ADAPTER_METRIC_SPECS` and `xdp_adapter_metrics(source, sink,
    pump, kernel, *, engine="cpu-live", version=None, include_build_info=True)`
    mapping the `XdpPumpSource.stats()`, `XdpPumpSink.metrics()`,
    `XdpRingPump.stats()`, and `SimulatedXdpKernel.to_dict()` mappings to
    `firebreak_xdp_adapter_*` source, sink, verdict shim, pump UMEM/ring, and
    simulated-kernel samples with the classifier `engine` label; boolean
    `exhausted`/`closed` flags become 0/1 gauges, missing or non-numeric
    inputs raise `ValueError`, and `include_build_info=False` combines with
    `live_path_metrics`. `firebreak xdp-adapter` gains the standard
    `--prometheus`/`--dashboard`/`--otlp-file`/`--serve`/`--serve-seconds`
    flags, writes files before stdout, serves one combined snapshot over
    HTTP with clean `--json` stdout, and follows the shared exit codes
    (`2` for flag mistakes, `1` for write/bind failures). Tested in
    `tests/test_telemetry_xdp_adapter.py`, `tests/test_pipeline_serve.py`
    (serving, `--prometheus`/`--serve` byte parity, ephemeral port), and
    real RTX 3090 export/serve tests in `tests/test_gpu_pipeline_export.py`
    and `tests/test_gpu_pipeline_serve.py`; full suite green. See
    [telemetry.md](telemetry.md) and [xdp-adapter.md](xdp-adapter.md).

48. **Phase 4 XDP verdict program loader (`firebreak.xdpload`).** Adds
    `build_program_load(ifindex, map_slots, generation, ...)` returning the
    verdict program template (`map_fd=0`) plus its matching
    `BpfXdpLoadPlan`, `program_with_map_fd(program, map_fd)` to re-emit the
    program's `ld_map` immediate, and `load_xdp_program(...)` which runs the
    load through the injectable `bpf()` boundary with
    `execute_bpf_load(program_for_map_fd=...)`: the callback receives the
    `map_fd` from `BPF_MAP_CREATE`, its bytes are length-checked and copied
    into the live instruction buffer before `BPF_PROG_LOAD`, and a callback
    error rolls back the map fd. `XdpProgramSession` publishes packed
    16-byte `XdpVerdictEntry` values into the frame's masked slot
    (`publish(frame, action, generation=..., flags=...)`), reads entries
    (`lookup`, zero-filled/ENOENT/mismatched-frame slots read as `None`),
    clears a slot fail-closed by writing zero bytes (`clear`, since array
    maps cannot delete), and `evaluate(frame_index)` runs the loaded
    instruction bytes through `BpfInterpreter` over the live map with the
    helper's map fd checked against the loaded fd. `describe_xdp_program_load`
    is the dry-run document (map-fd patch step in the fd flow, syscalls,
    placeholder disassembly), and `firebreak xdp-load` exposes it with
    `--ifindex`, `--map-slots`, `--generation`, `--map-flags`, `--map-name`,
    `--license`, `--prog-name`, `--prog-flags`, `--dry-run`, and `--json`;
    non-Linux hosts without `--dry-run` exit 2. Tested in
    `tests/test_xdpload.py` (simulated `bpf()` kernel reading the patched
    instruction buffer through the payload pointer, rollback, publish/
    lookup/clear/evaluate, slot collisions, stale generations, close error
    aggregation, dry-run, and CLI paths) and `tests/test_gpu_xdpload.py`
    (3 real RTX 3090 tests feeding `GpuBatchClassifier` decisions into a
    loaded session and matching the CPU reference, with stale-generation
    and two-slot collision fail-closed cases); full suite green. See
    [xdp-load.md](xdp-load.md).

49. **Phase 4 AF_XDP pump adapter kernel verdict-shim path (`firebreak.xdpadapter`).**
    `XdpPumpSink(source, verdict_path=None)` accepts the same
    `xdpaction.VerdictShimPath` the AF_XDP model and DPDK sinks take. With it
    set, each matched decision is published into the XDP verdict map and
    applied through the kernel-side `XdpActionShim` before TX/release, and
    enforcement follows the shim's `XDP_PASS`/`XDP_DROP` result; a shim
    fail-closed result drops the frame, releases its UMEM chunk, keeps the
    log flag (never mark), and is counted in `adapter_verdict_*`. Unmatched
    decisions are counted and never published. `VerdictShimPath.apply` gains
    an optional per-decision `generation` override, and the adapter sink
    stamps each entry with `decision.generation` (falling back to the path's
    configured generation), so entries track the policy generation across
    `LivePath` stage/activate reloads. `metrics()` always includes the
    `verdict_shim_metrics("adapter", ...)` counters (zeros when disabled).
    Tested in `tests/test_xdpadapter.py` (21 tests, 10 new: direct-vs-shimmed
    parity, small-map overwrite harmlessness, every fail-closed shim reason,
    invalid and unmatched decisions, generation stamping, live policy reload)
    and `tests/test_gpu_xdpadapter.py` (RTX 3090 `GpuBatchClassifier`
    differential with the shim enabled); full suite green. See
    [xdp-adapter.md](xdp-adapter.md).

53. **Phase 4 program-backed AF_XDP verdict path (`firebreak.xdpload`,
    `firebreak.bpfsim`, `firebreak xdp-adapter --verdict-program`).**
    Adds the reusable simulated Linux `bpf()` kernel
    `SimulatedBpfKernel` (`firebreak.bpfsim`: `syscall`/`close_fd`
    boundary, `union bpf_attr` decode, fake map/program/link fds, real
    buffer map element update/lookup/delete, `fail_on` injection,
    `missing_error`, `map_values`, `stats`/`to_dict`) and
    `ProgramVerdictPath(session, generation=None)` in `firebreak.xdpload`:
    each `LiveDecision` is published into the loaded verdict program's
    map with its policy generation and log/mark flags, the loaded
    instruction bytes are evaluated, and the returned `XdpActionResult`
    follows `XDP_PASS`/`XDP_DROP`; stale generations, invalid decisions,
    and a closed/failed map fail closed to drop+log (never mark), with
    `VerdictShimPath`-identical `stats()` keys so `adapter_verdict_*`
    metrics and telemetry stay unchanged. `XdpPumpSink` accepts a
    `VerdictShimPath`, `ProgramVerdictPath`, or
    `ReloadableProgramVerdictPath`; `ReloadableProgramVerdictPath(loader,
    generation=...)` (with `program_session_loader(...)`) reloads and
    re-verifies a fresh program and verdict map when the requested policy
    generation changes, closes the previous session, remembers failed
    generations to fail closed without retry storms, sums counters across
    generations, and reports reload history in `to_dict()`. `LivePath.
    policy_generation` exposes the active generation, and `firebreak
    xdp-adapter --verdict-program` loads via the reloadable path through
    `SimulatedBpfKernel`, supports `--reload` at adapter batch boundaries,
    closes every loaded program session, prints a `Verdict program:` line
    (plus reload counts when nonzero), and adds a `verdict_program` JSON
    object. Tested in `tests/test_bpfsim.py`,
    `tests/test_xdpverdictpath.py` (program path pass/drop/log/mark,
    overwrites, stale generation, invalid decisions, closed-map
    fail-closed, adapter parity, stale-Path vs reloadable behavior,
    generation switches, failed loads, loader validation, close errors,
    CLI text/JSON/default-slots/reload paths), and
    `tests/test_gpu_xdpverdictpath.py` (3 real RTX 3090 tests: GPU
    decisions through the program path and adapter matching the CPU
    reference, GPU-vs-CPU `xdp-adapter --verdict-program` CLI, and
    GPU-vs-CPU `xdp-adapter --verdict-program --reload` CLI); full suite
    green. See [xdp-program-path.md](xdp-program-path.md).

50. **Phase 4 simulated AF_XDP kernel and `firebreak xdp-adapter` CLI
    (`firebreak.xdpsim`).** Promotes the simulated AF_XDP kernel boundary to a
    reusable production reference model and exposes the pump adapter as a
    replay CLI. `SimulatedXdpKernel(plan, frames=(), *, offsets=None)`
    implements the `xdpexec` setup syscalls and the `xdpio` `poll`/`sendto`
    boundary over real allocated `ctypes` UMEM and ring buffers, validates
    frame sizes against the UMEM chunk, services TX/completions/RX/FILL on
    each kick, and exposes `stats()`/`to_dict()`. `firebreak xdp-adapter`
    accepts `--rules`, `--engine cpu|gpu`, `--batch-size`, `--max-polls`,
    `--idle-polls`, `--max-inflight`, `--quarantine-after`,
    `--verdict-map-slots`, `--chunk-size`, `--chunks`, `--rx-ring-size`,
    `--tx-ring-size`, `--threads`, `--json`, and a pcap path; it plans and
    executes one AF_XDP socket against the simulated kernel, runs
    `run_xdp_adapter` through `LivePath`, closes the session, and reports
    decisions plus live, source, sink, pump, and kernel counters in text or
    JSON (exit `2` for invalid rules/config/frames, `1` for read/runtime/
    teardown failures). The pump tests now use the production simulator as
    `FakeRingKernel`. Tested in `tests/test_xdpsim.py` (8 CPU tests: kernel
    validation/service/close, CLI text/JSON, `xdp-replay` parity, verdict
    shim, empty pcap, error exits) and `tests/test_gpu_xdpadapter.py` (new
    real RTX 3090 CLI test comparing GPU and CPU documents); full suite
    green. See [xdp-adapter.md](xdp-adapter.md).

51. **Phase 4 static XDP verdict program verifier (`firebreak.xdpverify`).**
    `verify_xdp_program(program, *, value_size=16, allowed_returns=None,
    max_insns=BPF_MAXINSNS, expect_map_fd=None)` statically explores every
    reachable path of a program (raw bytes, `BpfInstruction` list, or
    `XdpVerdictProgram`) with an abstract interpreter tracking scalar
    constants, context/stack/map-value/map-reference pointer kinds, and
    initialized stack bytes; joins at merge points degrade constants to
    unknown, pointers to unknown offsets, and uninitialized on any path.
    It rejects invalid encodings, out-of-subset opcodes, registers above
    r10 or writes to r10, uninitialized register reads, loops and backward
    or out-of-range jumps, jumps into an `ldimm64` continuation slot,
    falling off the end, misaligned or out-of-bounds context reads (24-byte
    `xdp_md`, read-only), stack accesses (bounds, alignment, initialized
    bytes), map-value accesses (bounds, alignment, null check against 0
    after the lookup), invalid `bpf_map_lookup_elem` helper arguments (r1
    map fd, r2 4-byte aligned initialized stack key), non-scalar exits and
    exits whose action is not provably in `allowed_returns`;
    `expect_map_fd` pins every `ld_map` and the helper's map reference.
    `verify_verdict_program` applies the fail-closed `{XDP_DROP, XDP_PASS}`
    contract and returns an `XdpVerifyResult` (reachable/unreachable
    instruction indexes, exit pcs/actions, helper calls, map fds, stack
    bytes); violations raise `XdpVerifyError` with `pc`, stable `reason`,
    and `to_dict()`. `load_xdp_program` and `describe_xdp_program_load`
    gain `verify=False`, which verifies the template (map fd 0) before
    `BPF_MAP_CREATE` and the patched program (map fd from `BPF_MAP_CREATE`)
    before `BPF_PROG_LOAD`, so a bad patch fails before program load and
    fds roll back. `firebreak xdp-verify` verifies a raw program file or
    the generated standard program with `--map-fd`, `--map-slots`,
    `--generation`, `--expect-map-fd`, `--value-size`, `--max-insns`,
    `--allow-return` (default `pass,drop`, or `any`), and `--json`
    (exit 0 verified, 2 invalid program/option, 1 unreadable file);
    `firebreak xdp-load --verify` enables the load-time check. Tested in
    `tests/test_xdpverify.py` (96 tests: emitted verdict program across
    map fd/slot/generation combinations, custom/folded programs, every
    rejection reason, action-list parsing, CLI text/JSON/error paths, and
    `xdp-load --verify` integration) and `tests/test_gpu_xdpverify.py`
    (2 real RTX 3090 tests: re-verifying loaded GPU-published program bytes
    with the patched map fd, 10- and 40-frame GPU batches matching the CPU
    reference, tampered exit rejected); full suite green. See
    [xdp-verify.md](xdp-verify.md).

52. **Phase 4 AF_XDP pump adapter staged rule reloads (`firebreak.xdpadapter`,
    `firebreak xdp-adapter`).** Adds optional
    `reloads=[(packet_index, ruleset, source), ...]` to `run_xdp_adapter` and
    repeatable `--reload INDEX=FILE` to `firebreak xdp-adapter`. Before
    submitting a received batch, queued decisions are drained and every reload
    whose index is at or before the batch's last frame is staged and activated
    through `LivePath`, matching `run_live`: earlier batches keep the old
    generation, the whole batch containing the index uses the newest rules,
    and multiple reloads in one batch apply in order with the last winning.
    Invalid or unreached indexes raise `ValueError`; the CLI validates reload
    files and indexes up front. Text output adds `generation=N` when
    `--reload` is set; JSON carries `reloads`/`policy_*` metrics and
    per-decision generations, and the verdict-shim path tags map entries with
    the producing generation across reloads. Tested in
    `tests/test_xdpadapter.py` (staged reloads, reload before frame 0,
    multiple same-batch reloads, verdict-map generations, validation,
    non-reloadable classifier), `tests/test_xdpsim.py` (CLI
    text/JSON/multiple/error paths), and `tests/test_gpu_xdpadapter.py` (real
    RTX 3090 GPU-vs-CPU reload parity through the verdict shim and
    `--engine gpu --reload`); full suite green. See
    [xdp-adapter.md](xdp-adapter.md).

54. **Phase 4 AF_XDP multi-buffer frames (`XDP_USE_SG` / `XDP_PKT_CONTD`).**
    Adds scatter-gather frames to `firebreak.xdppump`, `firebreak.xdpsim`,
    `firebreak.xdpadapter`, and `firebreak xdp-adapter`. `XdpRxFrame` carries
    `segments: tuple[XdpRxSegment, ...]` (also `all_segments`,
    `segment_count`, `chunk_addrs()`, and JSON `segments`), with `addr`,
    `length`, `options`, and `data` keeping single-buffer compatibility.
    `consume_rx(max_frames)` counts frames, peeks descriptors individually,
    groups chains until a descriptor without `XDP_PKT_CONTD`, and leaves extra
    descriptors on the RX ring; unsupported RX options, continuation without
    `XDP_USE_SG`, duplicate/foreign chunks, and incomplete chains fail closed.
    `transmit_chunks`/`transmit_frame` reserve a whole TX chain atomically and
    write `XDP_PKT_CONTD` on all but the last descriptor;
    `release_chunks` validates before freeing. `SimulatedXdpKernel(...)
    segment_bytes=N` splits RX frames across chunks and reassembles TX chains,
    validating chunk/RX-ring capacity; the CLI adds `--segment-bytes N` (sets
    `XDP_USE_SG`), a `Segments:` text line, JSON `segment_bytes`, and new
    source/sink/pump/kernel segment metrics exported through
    `xdp_adapter_metrics`. Tested in `tests/test_xdppump.py`,
    `tests/test_xdpsim.py`, `tests/test_xdpadapter.py`, and on the RTX 3090 in
    `tests/test_gpu_xdpadapter.py` (GPU-vs-CPU multi-buffer loop and CLI
    parity); full suite green. See [xdp-multibuffer.md](xdp-multibuffer.md).

55. **Phase 4 DPDK RSS hash configuration plan (`firebreak.dpdkrss`,
    `firebreak dpdk-rss`).** Plans the standalone
    `rte_eth_dev_rss_hash_update` / `rte_eth_dev_rss_hash_conf_get` calls
    next to `firebreak.dpdkreta`'s redirection table. `pack_rss_conf` /
    `unpack_rss_conf` model the 24-byte 64-bit `struct rte_eth_rss_conf`;
    `derive_rss_key` (SHA-256 counter mode) and `random_rss_key`
    (`secrets.token_bytes`) produce 40-byte keys; `DpdkRssHashPlan`
    validates the port, key length, `rss_hf` bits, and optional port
    `rss_hash_caps`, renders the update and read-back steps plus a JSON
    document, and `build_rss` returns the matching `DpdkRss` selector.
    Tested in `tests/test_dpdkrss.py` (17 tests); full suite green on the
    RTX 3090 host. See [dpdk-rss.md](dpdk-rss.md).

56. **Phase 4 DPDK port statistics and link health (`firebreak.dpdkstats`,
    `firebreak dpdk-stats`).** Adds the read side next to the bring-up and
    RSS plans. `EthStats` models the 704-byte little-endian
    `struct rte_eth_stats` (eight u64 scalars plus five 16-entry per-queue
    arrays) with `pack_eth_stats`/`unpack_eth_stats`, validation,
    `error_total`/`drop_total`, JSON `to_dict`, and `stats_delta` rejecting
    counters that decreased; `EthLink` models the 8-byte
    `struct rte_eth_link` (u32 speed, duplex/autoneg/status bitfield) over
    the known `RTE_ETH_SPEED_NUM_*` speeds. `DpdkStatsPlan` validates the
    port id and renders `rte_eth_stats_reset` (optional),
    `rte_eth_stats_get`, and `rte_eth_link_get`/`rte_eth_link_get_nowait`
    as `DpdkInitStep` records. `PortHealthMonitor` folds polled snapshots
    into a fail-closed verdict (`up` only when the link is up and matches
    `expected_speed`/`require_full_duplex`, else `degraded`/`down`), counts
    link/speed/duplex/autoneg transitions, diffs stats (recording and
    re-arming on `stats-reset` instead of raising), and keeps a poll-indexed
    event log; `describe_dpdk_stats` and the CLI render the plan plus
    decoded `--stats-hex`/`--stats-prev-hex`/`--link-hex` blobs as text or
    JSON. No GPU code changed; `tests/test_dpdkstats.py` (38 tests) and the
    full suite including `tests/test_gpu_smoke.py` passed on the RTX 3090
    host. See [dpdk-stats.md](dpdk-stats.md).

57. **Phase 4 DPDK runtime burst path (`rte_eth_rx_burst` /
    `rte_eth_tx_burst`).** Extends `firebreak.dpdkexec.DpdkRuntime` and
    `SimulatedDpdkRuntime` with the post-bring-up burst boundary:
    `eth_rx_burst` returns `DpdkBurstPacket` handles carrying metadata and
    payload bytes, `eth_tx_burst` accepts handles up to the TX ring and
    consumes accepted ones, `eth_tx_drain` completes queued TX and frees its
    mbufs, `pktmbuf_free` releases chains on drop/fail-closed paths, and
    `eth_rx_pending`/`eth_burst_metrics` report replay state and counters.
    `SimulatedDpdkRuntime` builds the burst data plane on `eth_dev_start`
    from the plan's mempool and queue configuration (`mbuf_size =
    data_room_size - 128`, per-queue descriptor sizes, RSS key, optional
    `max_segments` jumbo chains) and invalidates in-flight handles on stop.
    New `firebreak.dpdkburst` adds `DpdkBurstSource` (round-robin RX burst
    polling), `DpdkBurstVerdictSink` (queue-affine TX burst with a single
    drain-and-retry and fail-closed `tx_full_drops`/`tx_error_drops`/
    `free_errors`), `pump_dpdk_burst` (pool-pressure restart plus final TX
    drain), and `dpdk_burst_metrics`; `firebreak dpdk-burst` wires bring-up,
    pcap replay, LivePath, telemetry (`dpdk_burst_model_metrics`), and fault
    injection. Tested in `tests/test_dpdkburst.py` (9 tests) and on the RTX
    3090 in `tests/test_gpu_dpdkburst.py` (5 tests); full suite green. See
    [dpdk-burst.md](dpdk-burst.md).

58. **Phase 4 BPF object info queries and bpffs pinning (`firebreak.bpfinfo`,
    `firebreak bpf-info`).** Implements the `BPF_OBJ_GET_INFO_BY_FD`,
    `BPF_OBJ_PIN`, and `BPF_OBJ_GET` side of the
    `include/uapi/linux/bpf.h` boundary without making syscalls.
    Little-endian, byte-exact codecs cover the 16-byte `union bpf_attr`
    payloads (`BpfObjInfoAttr`, `BpfObjPinAttr`) and the 88-byte
    `struct bpf_map_info` / 232-byte `struct bpf_prog_info` records
    (`BpfMapInfo`, `BpfProgInfo`, `pack_*`/`unpack_*`, `to_dict()`).
    `check_verdict_identity`/`require_verdict_identity` fail closed on any
    map type/key size/value size/slot count/flags/name or program
    type/name/xlated-size mismatch against `BpfXdpLoadPlan`.
    `BpfObjectQuery` issues the calls over the injectable `bpf()` syscall
    boundary (ctypes info buffers, NUL-terminated bpffs path buffers,
    recorded `BpfSyscallCall`s, errno surfacing via `BpfSyscallError`),
    keeping userspace buffers alive; `validate_bpf_pin_path` rejects
    relative, NUL/control-character, over-long, root, and `.`/`..`
    paths. `firebreak bpf-info` decodes hex map/program info, verifies
    identity, and plans `--pin-map`/`--pin-prog`/`--get-path` calls,
    exiting `2` on invalid input or an identity mismatch. Tested in
    `tests/test_bpfinfo.py` (32 tests); full suite including
    `tests/test_gpu_smoke.py` passed on the RTX 3090 host.
    See [bpf-info.md](bpf-info.md).
