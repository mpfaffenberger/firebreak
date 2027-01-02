# Firebreak roadmap

Each phase should leave something runnable, testable, and benchmarked.

## Phase 0 — Foundations

- [x] Pick and document the initial rule format and exact matching semantics.
- [x] Build a CPU reference rule parser and scalar classifier.
- [x] Add a pcap reader (or deterministic pcap fixture generator).
- [x] Add a `firebreak pcap` CLI that emits per-packet verdicts and per-rule counters.
- [x] Add fixture tests for CIDR boundaries, port ranges, TCP flags, first-match order, and default action.
- [x] Add a benchmark harness skeleton comparing CPU replay throughput.

## Phase 1 — GPU fast path

- [x] Provision and document a working GPU build/test environment on the RTX 3090 host.
- [x] Implement batch upload and a GPU packet header parser (Ethernet/IPv4/TCP/UDP first).
- [x] Implement GPU 5-tuple hashing and CIDR/LPM matching.
- [x] Implement GPU port/flag matching and policy verdict emission.
- [x] Add CPU-vs-GPU differential tests on pcap fixtures and fuzz cases.
- [x] Add a benchmark report with batch-size sweeps and PCIe transfer overhead.

## Phase 2 — Stateful firewall

- [x] Add a flow table and connection tracking model.
- [x] Add TCP state tracking and timeouts.
- [x] Add rule reload/double-buffered updates.
- [x] Add NAT as a separate, well-tested stage.

## Phase 3 — IDS and payload matching

- [x] Add payload signature/regex matching.
- [x] Add alert output and per-signature counters.
- [x] Add stream-level matching and reassembly only if needed.

Phase 3 note: literal `content`/`hex` signatures also run on the GPU via
`firebreak.gpusignatures` / `firebreak scan --engine gpu`, differentially
tested against the CPU reference on the RTX 3090 (see
[gpu-signatures.md](gpu-signatures.md)); regex signatures and stream-level
matching remain CPU references.

## Phase 4 — Live packet path

- [ ] Add AF_XDP or DPDK ingestion.
- [ ] Apply verdicts safely with fail-closed defaults.
- [ ] Add live metrics, backpressure, and recovery tests.

Phase 4 note: fail-closed decision semantics (action mapping, unparsed-frame
and malformed-verdict drops, classifier-fault batch drops), a bounded
backpressure queue, live counters, and fault/recovery tests are implemented
and tested in `firebreak.livepath` / `firebreak live-apply` with both the CPU
reference and the RTX 3090 GPU rule tables. The bounded ingress ring and
pcap-backed source contract for AF_XDP/DPDK adapters is implemented and tested
in `firebreak.ingest` / `firebreak ingest` (see [ingest.md](ingest.md)).
The AF_XDP UMEM and descriptor-ring reference model (FILL/RX/TX/COMPLETION
rings, chunk ownership, TX backpressure, fail-closed verdict sink) is
implemented and tested offline in `firebreak.xdp` / `firebreak xdp-replay`
against the CPU reference and the RTX 3090 GPU engine (see [xdp.md](xdp.md)).
The DPDK mbuf pool and RX/TX burst-port reference model (descriptor refill,
partial TX bursts, TX free-threshold headroom draining, mbuf ownership,
multi-segment mbuf chains for jumbo frames, fail-closed verdict sink) is
implemented
and tested offline in `firebreak.dpdk` / `firebreak dpdk-replay` against the
CPU reference and the RTX 3090 GPU engine (see [dpdk.md](dpdk.md)).
Multi-queue RSS ingress with a shared mbuf pool, per-queue RX/TX rings,
multi-segment mbuf chains for jumbo frames (`DpdkQueuePort(max_segments=...)`,
`dpdk-mq-replay --mbuf-segments N`), TX free-threshold headroom draining
(`--tx-free-thresh N`), and queue-affine fail-closed TX is
implemented and tested in
`firebreak.dpdkqueue` / `firebreak dpdk-mq-replay` (see
[dpdk-multiqueue.md](dpdk-multiqueue.md)). The DPDK multi-queue pump
adapter is implemented in `firebreak.dpdkadapter` / `firebreak
dpdk-adapter` (see [dpdk-adapter.md](dpdk-adapter.md)): it drives
`LivePath` directly over `DpdkQueueSource`/`DpdkQueueVerdictSink` with
staged rule reloads at adapter batch boundaries (multi-queue aware),
submit backpressure drain/retry, immediate drain to queue-affine TX,
stall detection, and `dpdk_adapter_*` telemetry, tested on the CPU
reference and the RTX 3090.
Threaded producer/consumer ingestion is implemented in `firebreak.threaded` /
`firebreak ingest --pipeline threaded` (see
[threaded-ingest.md](threaded-ingest.md)). An opt-in consecutive-fault
quarantine latch in `firebreak.livepath` (`max_consecutive_faults`,
`live-apply --quarantine-after N`) halts repeated classifier faults and drops
quarantined batches fail-closed until `reset()`. The live path also wires
double-buffered rule reloads (`LivePath.stage`/`activate`/`rollback`,
`run_live(..., reloads=...)`, `live-apply --reload INDEX=FILE`): staged
policies take effect only at a batch boundary, every decision carries the
generation that produced it, and policy generation/reload/rollback/staged
metrics are exported; tested on the CPU reference and the RTX 3090.
Ingestion pipeline metric families (`ingest_metrics`, `xdp_model_metrics`,
`dpdk_model_metrics`, `dpdk_queue_model_metrics`, `xdp_action_model_metrics`)
and `--prometheus`/`--dashboard`/`--otlp-file` exports on `ingest`,
`xdp-replay`, `xdp-apply`, `dpdk-replay`, and `dpdk-mq-replay` expose the
ring, threaded, AF_XDP, DPDK, and XDP action counters through the same
telemetry writers (see [telemetry.md](telemetry.md)). The kernel verdict-application boundary
is modelled offline in `firebreak.xdpaction` / `firebreak xdp-apply` (a
fixed XDP verdict map tagged with frame identity and policy generation plus
a fail-closed action shim that applies `XDP_PASS`/`XDP_DROP`; see
[xdp-actions.md](xdp-actions.md)), tested against the CPU reference and the
RTX 3090 and opt-in wired into the AF_XDP/DPDK sinks as a kernel-shim path
(`VerdictShimPath`, `xdp-replay`/`dpdk-replay --verdict-map-slots N`).
Per-RX-queue sharded verdict maps for DPDK multi-queue ingestion are
implemented in `ShardedVerdictMap`/`ShardedActionShim` and opt-in wired
into `DpdkQueueVerdictSink` (`dpdk-mq-replay --verdict-map-slots N`),
tested on the CPU reference and the RTX 3090. `ingest`, `xdp-replay`, `xdp-apply`, `dpdk-replay`, and `dpdk-mq-replay` also serve
their combined metric samples over HTTP with `--serve [HOST:]PORT` /
`--serve-seconds N` (the same `/metrics`, `/`, and `/healthz` routes as
`live-apply --serve`; see [telemetry.md](telemetry.md)). The AF_XDP UAPI ABI layer and socket setup planner is implemented in
`firebreak.xdpabi` / `firebreak xdp-config` (see [xdp-abi.md](xdp-abi.md)):
`if_xdp.h` structure codecs, a validated plan of ordered setsockopt
payloads, kernel-reported ring offsets, page-aligned ring mmap regions and
the bind sockaddr, plus `XdpRingBuffer` for byte-level access to
kernel-mapped rings. The Linux `bpf()` syscall ABI layer and XDP load planner
are implemented in `firebreak.bpfabi` / `firebreak bpf-plan` (see
[bpf-abi.md](bpf-abi.md)): `union bpf_attr` codecs for verdict map creation,
map element access, XDP program load, and XDP link attach, plus a validated
`BPF_MAP_CREATE` -> `BPF_PROG_LOAD` -> `BPF_LINK_CREATE` plan carrying the
verdict-map slot mask. The Linux `bpf()` syscall executor is implemented in
`firebreak.bpfexec` / `firebreak bpf-exec` (see
[bpf-exec.md](bpf-exec.md)): it allocates the instruction and license
buffers, patches their real addresses into the plan, chains the map,
program, and link fds (rolling back opened fds on failure), and exposes
slot-level verdict map updates on the open session. The kernel-visible read side and bpffs persistence hook for the loaded
XDP verdict objects is implemented in `firebreak.bpfinfo` /
`firebreak bpf-info` (see [bpf-info.md](bpf-info.md)):
`BPF_OBJ_GET_INFO_BY_FD` codecs for `bpf_map_info`/`bpf_prog_info`,
fail-closed identity checks against `BpfXdpLoadPlan`, and
`BPF_OBJ_PIN`/`BPF_OBJ_GET` calls to pin and reopen the verdict map
and program. The Linux AF_XDP socket
setup executor is implemented in `firebreak.xdpexec` / `firebreak xdp-exec`
(see [xdp-exec.md](xdp-exec.md)): it allocates a page-aligned UMEM buffer when
none is supplied and patches its address into `xdp_umem_reg`, issues the
ordered `setsockopt` calls, decodes the kernel's `XDP_MMAP_OFFSETS`, maps the
four ring regions, and binds, rolling back on failure; `close()` unmaps the
rings and closes the fd. The open session can also query `XDP_STATISTICS`
counters and `XDP_OPTIONS` flags (`XdpSocketSession.statistics()`/`options()`,
`xdp-exec --query-statistics --query-options`). The DPDK EAL/mempool/port
bring-up planner is
implemented in `firebreak.dpdkinit` / `firebreak dpdk-plan` (see
[dpdk-init.md](dpdk-init.md)): validated `rte_eal_init` argv, mempool sizing,
port offload/RSS/queue configuration, and the ordered ethdev setup steps up to
`rte_eth_dev_start`. The DPDK RSS redirection-table programming plan is
implemented in `firebreak.dpdkreta` / `firebreak dpdk-reta` (see
[dpdk-reta.md](dpdk-reta.md)): `rte_eth_rss_reta_entry64` codecs,
round-robin and weighted RETA builders, optional per-group masks, and the
`rte_eth_dev_rss_reta_update` step packed for a real adapter. The DPDK RSS
hash configuration plan is implemented in `firebreak.dpdkrss` /
`firebreak dpdk-rss` (see [dpdk-rss.md](dpdk-rss.md)): the 24-byte
`rte_eth_rss_conf` codec, deterministic and random 40-byte key generation,
port hash-cap validation, and the `rte_eth_dev_rss_hash_update` /
`rte_eth_dev_rss_hash_conf_get` steps. The DPDK port statistics and
link-status read side is implemented in `firebreak.dpdkstats` /
`firebreak dpdk-stats` (see [dpdk-stats.md](dpdk-stats.md)): the 704-byte
`rte_eth_stats` and 8-byte `rte_eth_link` codecs, the `rte_eth_stats_get` /
`rte_eth_stats_reset` / `rte_eth_link_get(_nowait)` read plan, stats deltas,
and a fail-closed `PortHealthMonitor` for link flaps and stats resets. The AF_XDP
`poll()`/`sendto()` wakeup and readiness I/O layer is implemented in
`firebreak.xdpio` (see [xdp-io.md](xdp-io.md)): `XdpSocketIo` wraps an open
socket session with `kick()` (`sendto` wakeup), `poll()` readiness decoding,
`ring(name)` views over the kernel-mapped ring memory, and
`kick_if_needed()` for `XDP_RING_NEED_WAKEUP`. The bring-up executor is implemented in
`firebreak.dpdkexec` (see [dpdk-exec.md](dpdk-exec.md)): it runs the plan
steps over an injectable ethdev runtime boundary with a
`SimulatedDpdkRuntime` reference model for tests, records completed calls,
rolls back created ports and mempools in reverse order when a step fails, and
returns a session whose idempotent `close()` stops started ports, closes
configured ports, and frees mempools while attempting every cleanup.
`firebreak dpdk-exec` runs the plan, rollback, and teardown from the CLI
against the simulated runtime (`--dry-run`, `--fault OP[:ERRNO]`,
`--avail-ports N`, `--json`). The AF_XDP ring packet pump loop is
implemented in `firebreak.xdppump` (see [xdp-pump.md](xdp-pump.md)) over the
`firebreak.xdpio` I/O layer. The AF_XDP pump adapter in
`firebreak.xdpadapter` (see [xdp-adapter.md](xdp-adapter.md)) wires the pump
into the ingest contract (`XdpPumpSource`/`XdpPumpSink`/
`run_xdp_adapter`), tested against the `firebreak.xdp` reference model and
on the RTX 3090; `XdpPumpSink` can also route decisions through the kernel
verdict shim (`verdict_path=...`, generation-tagged entries,
`adapter_verdict_*` counters). `run_xdp_adapter(..., reloads=...)` and
`firebreak xdp-adapter --reload INDEX=FILE` also apply staged rule reloads at
adapter batch boundaries, with per-decision generations and generation-tagged
verdict-map entries. The adapter can also be replayed from the CLI over the reusable simulated
kernel (`firebreak.xdpsim.SimulatedXdpKernel`, `firebreak xdp-adapter`)
against the CPU reference and the RTX 3090, and exports live-path plus
`xdp_adapter_metrics(source, sink, pump, kernel)` families with
`--prometheus`/`--dashboard`/`--otlp-file` and serves them with `--serve`. The ring pump, simulated kernel, pump adapter, and `firebreak xdp-adapter --segment-bytes N` also model AF_XDP multi-buffer frames (`XDP_USE_SG` / `XDP_PKT_CONTD`) spanning several UMEM chunks on RX and TX (jumbo frames and bounded segment sizes), with atomic TX chain reservation, fail-closed incomplete-chain validation, per-segment ownership accounting, and CPU/RTX 3090 tests (see [xdp-multibuffer.md](xdp-multibuffer.md)).
The eBPF instruction model for the verdict
program is implemented in `firebreak.xdpprogram` / `firebreak xdp-program`
(see [xdp-program.md](xdp-program.md)): 8-byte rBPF/eBPF instruction codecs,
a label-resolving assembler and disassembler, the 16-byte verdict map value,
the 23-instruction XDP verdict program mirroring `XdpActionShim`, and an
in-process interpreter with fail-closed safety errors;
`firebreak xdp-program --output FILE` writes bytes for `bpf-plan`/
`bpf-exec --program`. The end-to-end verdict program loader is
implemented in `firebreak.xdpload` / `firebreak xdp-load` (see
[xdp-load.md](xdp-load.md)): it builds the verdict program and its `bpf()`
load plan, patches the real map fd returned by `BPF_MAP_CREATE` into the
instruction buffer before `BPF_PROG_LOAD` (via the new
`execute_bpf_load(program_for_map_fd=...)` hook), and returns an
`XdpProgramSession` that publishes/reads 16-byte verdict entries, clears
slots fail-closed, and evaluates the loaded bytecode over the live map;
tested with a simulated `bpf()` kernel and on the RTX 3090. The pre-load
verifier model is implemented in `firebreak.xdpverify` /
`firebreak xdp-verify` (see [xdp-verify.md](xdp-verify.md)): it statically
verifies the emitted verdict program over the interpreter's instruction
subset (register kinds, stack initialization, context/map-value bounds and
null checks, helper arguments, forward-only jump targets, map fd pinning)
and proves every reachable exit returns `XDP_DROP` or `XDP_PASS`, with
`xdp-load --verify` checking the template and map-fd-patched program
before `BPF_PROG_LOAD`; tested on the RTX 3090. The program-backed verdict
path (`firebreak.xdpload.ProgramVerdictPath`,
`firebreak xdp-adapter --verdict-program`) publishes each adapter decision
into the loaded verdict program's verdict map, evaluates its loaded
bytecode, and enforces its `XDP_PASS`/`XDP_DROP` result, failing closed on
stale generations, invalid decisions, and a closed map, using the
reusable simulated `bpf()` kernel
`firebreak.bpfsim.SimulatedBpfKernel`; tested on the CPU reference and the
RTX 3090 (see [xdp-program-path.md](xdp-program-path.md)). The reloadable
verdict program path is implemented in
`firebreak.xdpload.ReloadableProgramVerdictPath` /
`program_session_loader` and wired into `firebreak xdp-adapter
--verdict-program --reload`: each new policy generation loads and verifies a
fresh verdict program and map, closes the previous session, fails closed on
load failures without retrying the same generation, and aggregates counters
across generations; tested on the CPU reference and the RTX 3090 (see
[xdp-program-path.md](xdp-program-path.md)). A live Linux
socket beyond
that offline adapter, a real Linux `libdpdk` runtime behind the DPDK
executor's bring-up and burst boundary (`firebreak.dpdkexec` /
`firebreak.dpdkburst` carry the simulated post-bring-up burst path tested on
the RTX 3090, including `firebreak dpdk-burst`), a live Linux `libdpdk`
packet pump beyond the offline `dpdk-adapter` model, and running the loader
and its verifier against a real Linux kernel remain open.

## Phase 5 — Ecosystem

- [x] Rule packs and examples.
- [x] Benchmark suite and regression thresholds.
- [x] Packaging and setup docs for the 3090 host.
- [x] Optional dashboards and telemetry exporters.

Phase 5 note: live-path telemetry exporters are implemented in
`firebreak.telemetry` / `firebreak live-apply
--prometheus/--dashboard/--serve/--otlp-file/--otlp-endpoint` (Prometheus text
export, a self-contained HTML dashboard, an HTTP scrape endpoint serving
`/metrics`, the dashboard at `/`, and `/healthz`, and an OTLP/HTTP JSON metrics
exporter for pushing the same samples to an OpenTelemetry collector; see
[telemetry.md](telemetry.md)). Stage metric families for the flow table, NAT,
payload signature scanner, and TCP stream scanner are exported through
`flow_table_metrics`/`nat_metrics`/`signature_metrics`/`stream_metrics` and the
`--prometheus`/`--dashboard`/`--otlp-file` flags on `firebreak flows`,
`firebreak nat`, `firebreak scan`, and `firebreak stream-scan`; see
[telemetry.md](telemetry.md). Benchmark-suite metric families are implemented in
`firebreak.telemetry.bench_suite_metrics` and exported by
`firebreak bench-suite --prometheus/--dashboard/--otlp-file`: suite and check
pass/fail gauges, counter-match, baseline/candidate throughput and latency,
and signed change fractions labeled with `suite`, `check`, and
`benchmark_engine`; see [telemetry.md](telemetry.md). Stage commands
`flows`, `nat`, `scan`, and `stream-scan` also serve their metric families
over HTTP with `--serve [HOST:]PORT` / `--serve-seconds N` (see
[telemetry.md](telemetry.md)).

Packaging and setup docs for the 3090 host are in
[setup.md](setup.md), with the `firebreak doctor` environment self-check
in `firebreak.setupcheck` / `firebreak doctor`.

## Blood rewrite

Firebreak is being ported from Python to Blood slice by slice; the Python
implementation remains the differential oracle until parity. See
[blood-rewrite.md](blood-rewrite.md) for toolchain details, parity notes and
follow-ups.

- [x] Blood 0.0.28 toolchain on the RTX 3090 Windows host (clang/lld-link,
      MSVC Build-Tools, Windows SDK).
- [x] Phase 0 slice 1: v1 YAML rule model and parser in `blood/`.
- [x] Classic pcap reader and Ethernet/stacked-VLAN/IPv4/TCP/UDP/ICMP frame
      parser in `blood/`.
- [x] CPU first-match classifier with per-rule/default counters in `blood/`.
- [x] `firebreak pcap` text CLI output and Python differential fixtures
      (`blood/fixtures/`, `tests/test_blood_port.py`).
- [x] Double-buffered rule reload: generations, rollback and `pcap --reload
      INDEX=FILE` (text and `--json` documents) with per-generation summaries
      in `blood/`.
- [x] `flows --json` output parity in `blood/main.blood` (Python differential
      fixtures and in-memory Blood tests).
- [x] Phase 3: CPU payload signature scanner in `blood/signatures.blood`
      (YAML model/parser/validation, literal `content`/`hex` and byte-regex
      matching, header predicates, scanner counters/summary) with Python-oracle
      parity tests.
- [x] Payload capture on the core `Packet` and the CPU `firebreak scan`
      text/`--json`/`--alerts` JSON Lines CLI with alert records
      (`blood/alerts.blood`) and scan fixtures.
- [x] Phase 3 CPU TCP stream reassembly and stream-level signature matching
      (`blood/streams.blood`) with the `firebreak stream-scan` text CLI,
      Python-oracle parity fixtures and in-memory Blood tests.
- [x] `scan --prometheus FILE` metrics export (`blood/telemetry.blood`,
      Python-oracle parity fixtures and in-memory Blood tests).
- [x] `stream-scan --json` document and `--alerts` JSON Lines output parity
      in `blood/main.blood` (Python differential fixtures and in-memory Blood
      tests).
- [x] `stream-scan --prometheus FILE` metrics export (`blood/telemetry.blood`,
      Python-oracle parity fixtures and in-memory Blood tests).
- [x] `scan --dashboard` and `--otlp-file` telemetry exports
      (`blood/telemetry.blood`, Python-oracle parity fixtures and in-memory
      Blood tests).
- [x] `flows --prometheus` / `--dashboard` / `--otlp-file` telemetry exports
      (`blood/telemetry.blood`, Python-oracle parity fixtures and in-memory
      Blood tests).
- [x] `firebreak bench-suite` benchmark regression gate in
      `blood/benchsuite.blood` (YAML suite manifests, `cpu-reference` /
      `gpu-classifier` report parsing, sweep selection, threshold and
      counter evaluation, text and `--json` output) with Python differential
      fixtures and in-memory Blood tests.
- [x] `bench-suite --prometheus` / `--dashboard` / `--otlp-file` telemetry
      exports and float metric values (`blood/telemetry.blood`, Python-oracle
      parity fixtures and in-memory Blood tests).
- [x] `stream-scan --dashboard` / `--otlp-file` telemetry exports
      (`blood/telemetry.blood`, Python-oracle parity fixtures and in-memory
      Blood tests).
- [x] `scan --engine` / `--batch-size` / `--threads` CLI option surface
      (CPU parity, `--engine gpu` out-of-scope error) in `blood/main.blood`
      with `tests/test_blood_scan_gpu_options.py` parity tests.
- [ ] `scan --engine gpu`, `--serve` / `--otlp-endpoint` exporter modes.
- [x] `nat --prometheus` / `--dashboard` / `--otlp-file` telemetry exports
      (`blood/telemetry.blood`, Python-oracle parity fixtures and in-memory
      Blood tests).
- [x] Phase 1: flow hash, flow table / TCP conntrack, idle-timeout expiry and
      `firebreak flows` text CLI in `blood/`.
- [x] Phase 2: CPU reference NAT stage in `blood/nat.blood` (SNAT/DNAT
      YAML rule parsing/validation, stateful mapping table with SNAT port
      pools and idle expiry, `firebreak nat` text/JSON CLI) with Python-oracle
      parity tests.
- [x] `firebreak bench` CPU reference replay benchmark (`blood/bench.blood`:
      warmup + repeated timed replays, parse/classify/total stage stats,
      throughput, counter-stability check, environment fingerprint, text and
      `--json` reports) with Python-oracle parity tests in
      `tests/test_blood_bench.py` and `blood/bench_tests.blood`.
- [x] Live path (fail-closed decisions, bounded batch queue with
      backpressure, fault quarantine/reset, batch-boundary reloads) and the
      CPU `firebreak live-apply` text/`--json` CLI in `blood/livepath.blood`
      with Python-oracle parity fixtures and in-memory Blood tests.
- [x] `firebreak dpdk-rss` DPDK RSS hash update planner in
      `blood/dpdkrss.blood` (RSS flag parsing/formatting, `rte_eth_rss_conf`
      pack/unpack, deterministic and OS-random keys, plan validation,
      text/`--json` output) with Python differential fixtures and in-memory
      Blood tests.
- [x] `firebreak bpf-plan` Linux `bpf()` syscall ABI codecs and XDP load
      plan in `blood/bpfabi.blood` (union `bpf_attr` pack/unpack for
      `BPF_MAP_CREATE`, map element commands, `BPF_PROG_LOAD` and
      `BPF_LINK_CREATE`, flag parse/render helpers, `BpfXdpLoadPlan` text
      and `--json` output) with Python differential fixtures and in-memory
      Blood tests.
- [x] AF_XDP UAPI codecs (`firebreak.xdpabi`) and the `firebreak xdp-config`
      socket setup plan in `blood/xdpabi.blood` with Python-oracle parity
      fixtures and in-memory Blood tests.
- [x] `firebreak dpdk-reta` DPDK RSS redirection-table planner in
      `blood/dpdkreta.blood` (round-robin/weighted RETA builders, 136-byte
      `rte_eth_rss_reta_entry64` codecs, group masks, plan validation,
      text/`--json` output) with Python differential fixtures and in-memory
      Blood tests.
- [x] `firebreak dpdk-stats` DPDK port statistics and link-status model in
      `blood/dpdkstats.blood` (704-byte `rte_eth_stats` and 8-byte
      `rte_eth_link` codecs, ordered stats/link read plan, stats deltas
      with reset detection, fail-closed `PortHealthMonitor`, text/`--json`
      output) with Python differential fixtures and in-memory Blood tests.
- [x] `firebreak dpdk-plan` DPDK EAL/mempool/port bring-up planner in
      `blood/dpdkinit.blood` (EAL argv and validation, mempool sizing,
      offload/RSS flag parse/format, ordered bring-up steps, text/`--json`
      output) with Python differential fixtures and in-memory Blood tests.
- [x] `firebreak dpdk-exec` DPDK bring-up executor in `blood/dpdkexec.blood`
      (simulated ethdev runtime with capability checks and per-operation
      fault injection, rollback/teardown session with aggregated errors,
      ordered call log, text/`--json` output) with Python differential
      fixtures and in-memory Blood tests.
- [x] `firebreak bpf-exec --dry-run` XDP load description in
      `blood/bpfexec.blood` (`describe_bpf_load`: `bpf_attr` sizes,
      slot mask, license/instruction buffer sizes, `fd_flow`, ordered
      `BPF_MAP_CREATE`/`BPF_PROG_LOAD`/`BPF_LINK_CREATE` syscall preview,
      text/`--json` output) with Python differential fixtures and
      in-memory Blood tests.
- [x] `live-apply` Prometheus/dashboard/OTLP telemetry exports in
      `blood/telemetry.blood` (`live_path_metrics`) and `blood/main.blood` with
      Python-oracle parity fixtures and in-memory Blood tests.
- [x] `firebreak xdp-program` eBPF XDP verdict program builder in
      `blood/xdpprogram.blood` (8-byte instruction codecs, label-resolving
      assembler and disassembler, `XdpVerdictProgram` validation and
      deterministic builder, text/`--json`/`--output` output) with Python
      differential fixtures and in-memory Blood tests.
- [x] `firebreak ingest` CPU ingress ring pump in `blood/ingest.blood` and
      `blood/main.blood` (`IngestRing`, `IngestSource`, `IngestLoop`
      batching/backpressure retries, ring counters, `ingest` text/`--json`
      output and Prometheus/dashboard/OTLP exports) with Python-oracle
      parity fixtures and in-memory Blood tests.
- [x] `firebreak bpf-info` BPF object identity and bpffs pinning dry-run
      planner in `blood/bpfinfo.blood` (`bpf_map_info`/`bpf_prog_info`
      codecs, hex parsers, fail-closed verdict identity checks, pin path
      validation, ordered pin/get call plan, text/`--json` output) with
      Python differential fixtures and in-memory Blood tests.
- [x] `firebreak xdp-verify` static eBPF XDP verifier in
      `blood/xdpverify.blood` (register/stack abstract state with branch
      joins, 32/64-bit ALU constant folding, forward-jump and null-pointer
      narrowing, context/stack/map-value bounds and alignment checks,
      map-lookup helper checks, `allowed_returns` / `expect_map_fd`
      contracts, `XdpVerifyResult` summary and text/`--json` output) with
      Python differential fixtures and in-memory Blood tests.
- [x] `firebreak xdp-exec --dry-run` AF_XDP socket setup description in
      `blood/xdpexec.blood` (`describe_xdp_socket` sequence, ring mmaps,
      `XDP_STATISTICS`/`XDP_OPTIONS` queries, text and `--json` output) with
      Python differential fixtures and in-memory Blood tests; real AF_XDP
      syscalls stay Python-only.
- [x] `firebreak xdp-load --dry-run` XDP verdict program load planner in
      `blood/xdpload.blood` (`build_program_load` template + `BpfXdpLoadPlan`,
      `describe_xdp_program_load` with inserted map-fd patch fd-flow step,
      disassembly, `map_fd_patch` record and optional verifier summary,
      text/`--json` output) with Python differential fixtures and in-memory
      Blood tests; live `bpf()` loading stays Python-only.
- [x] `firebreak xdp-apply` offline XDP verdict map and fail-closed action shim in
      `blood/xdpaction.blood` (`XdpVerdictMap`, `VerdictMapSink`,
      `XdpActionShim`, `run_xdp_actions`, `xdp_action_model_metrics` Prometheus/
      dashboard/OTLP family, text/`--json` and export CLI) with Python
      differential fixtures and in-memory Blood tests; sharded map, pump
      wiring and the GPU engine stay Python-only.
- [x] `firebreak ingest --pipeline threaded` producer/consumer pipeline in
      `blood/threaded.blood` and `blood/main.blood` (`ThreadedIngest` bounded
      ring handoff with producer wait/idle-poll, live-path backpressure and
      early-stop drain counters, text/`--json` output and threaded
      Prometheus/dashboard/OTLP families) with in-memory Blood tests and live
      Python-reference CLI/export parity checks.
- [x] AF_XDP ring buffer view and `poll()`/`pollfd` codecs in
      `blood/xdpring.blood` (`XdpRingBuffer` desc/addr ring kinds with
      `XDP_MMAP_OFFSETS` counters/flags, reserve/write/submit/peek/read/
      release, `pack_pollfd`/`unpack_pollfd`/`poll_flag_names`/
      `XdpPollResult`) with a Python oracle transcript fixture and
      in-memory Blood tests; `XdpSocketIo`/`SimulatedXdpKernel` were
      ported next and the libc syscall boundary stays Python-only.
- [x] `firebreak dpdk-replay` modelled DPDK data plane in `blood/dpdkport.blood` (`MbufPool`, `DpdkRxRing`, `DpdkTxRing`, `DpdkPort`, `DpdkPeer`, `DpdkSource`, `DpdkVerdictSink`, `DpdkLoop` and `dpdk_pump`, `dpdk_model_counters` text and `--json` output, `firebreak_dpdk_*` Prometheus/dashboard/OTLP family, `VerdictShimPath` in `blood/xdpaction.blood`, `RawFrame` / `parse_pcap_frames` in `blood/pcap.blood`) with Python differential fixtures and in-memory Blood tests; `dpdk-mq-replay`, `dpdk-burst`, `dpdk-adapter` and live `dpdk-exec` stay Python-only for now.
- [x] `firebreak xdp-replay` AF_XDP UMEM/ring/socket peer replay in
      `blood/xdp.blood` (`XdpRing`, `XdpUmem`, `XdpSocket`, `XdpPeer`,
      `XdpSource`, `XdpVerdictSink`, `VerdictShimPath`, `XdpLoop`,
      `pump_xdp`, xdp metrics/formatting and text/`--json` CLI), plus the
      `xdp_model_metrics` Prometheus/dashboard/OTLP telemetry exports in
      `blood/telemetry.blood` and `blood/main.blood`; the GPU engine and
      `--serve`/`--otlp-endpoint` exporters stay Python-only.
- [x] `firebreak dpdk-mq-replay` multi-queue DPDK RSS port model in
      `blood/dpdkqueue_model.blood`, `blood/dpdkqueue_rings.blood`,
      `blood/dpdkqueue_peer.blood`, `blood/dpdkqueue_source.blood`,
      `blood/dpdkqueue_sink.blood`, `blood/dpdkqueue_loop.blood`,
      `blood/dpdkqueue_metrics.blood`, `blood/dpdkqueue_render.blood`,
      `blood/dpdkqueue_json.blood` and `blood/dpdkqueue_cli.blood`, plus
      `ShardedVerdictMap` / `ShardedActionShim` in `blood/xdpsharded.blood`
      with Python-oracle text/`--json`/`--verdict-map-slots` parity fixtures,
      in-memory Blood tests and Prometheus/dashboard/OTLP telemetry exports
      (`--prometheus`/`--dashboard`/`--otlp-file`); `--serve` for
      `dpdk-mq-replay` stays a follow-up.
- [x] `firebreak dpdk-adapter` DPDK multi-queue pump adapter (`blood/dpdkadapter.blood`,
      `blood/dpdkadapter_render.blood`, `blood/dpdkadapter_cli.blood`): batch receive,
      batch-boundary staged reloads with generation bumps, submit backpressure retries,
      per-batch verdict-sink drains, `exhausted`/`max_polls`/`stalled` stop reasons and
      final TX drain, with Python-oracle text/`--json`/reload/export parity fixtures and
      the `dpdk_adapter_*` + `dpdk_mq_*` telemetry families in `blood/telemetry.blood`.
- [x] `firebreak dpdk-burst` runtime burst path and pump in
      `blood/dpdkexec.blood`, `blood/dpdkburst.blood` and
      `blood/dpdkburst_cli.blood` (`offer_rx_frame`, `eth_rx_burst`,
      `eth_tx_burst`, `eth_tx_drain`, `pktmbuf_free`, `eth_rx_pending`,
      `eth_burst_metrics`, `DpdkBurstSource`, `DpdkBurstVerdictSink`,
      `pump_dpdk_burst`, 50 `firebreak_dpdk_burst_*` telemetry series,
      exports and `--serve`) with Python-oracle text/`--json`/export
      parity fixtures and in-memory Blood tests.
- [x] Simulated `bpf()` kernel, in-process eBPF verdict interpreter, executed XDP load session and `ProgramVerdictPath` in `blood/bpfsim.blood`, `blood/xdpprogram.blood` and `blood/xdpload.blood` (`SimBpfKernel`, `bpf_interpreter_run`, `load_xdp_program`, `XdpProgramSession`, `ProgramVerdictPath`) with Python-oracle parity tests generated by `blood/parity/check_program_path_parity.py`; real `bpf()` syscalls stay Python-only for now.
- [ ] Live-path telemetry exports (`--prometheus`/`--dashboard`/`--otlp-file`/
      `--serve`), `ingest --serve` / `--engine gpu` / threaded pipeline,
      executor models and the GPU batch path.
- [ ] `live-apply --serve` / `--otlp-endpoint` exporters, executor models and
      the GPU batch path.
- [x] `--serve` HTTP metrics endpoint for the nine ported stage CLIs in
      `blood/serve.blood` and `blood/main.blood` (`flows`, `nat`, `scan`,
      `stream-scan`, `live-apply`, `ingest`, `xdp-apply`, `dpdk-replay`,
      `xdp-replay`: `--serve [HOST:]PORT` / `--serve-seconds N` in both flag
      forms, `/healthz`, `/metrics`, `/`/`/dashboard`, 404/405/HEAD framing,
      `metrics scrape endpoint:` stderr line) with Python differential
      CLI/HTTP tests and in-memory Blood tests; `--otlp-endpoint` and the
      not-yet-ported CLIs stay Python-only.
- [x] AF_XDP `poll()`/`sendto()` wakeup I/O layer in `blood/xdpio.blood`
      (`XdpSocketIo` kick/poll/ring/kick_if_needed/stats over the
      `xdpring` ring view, `XdpWakeupRecord`, `XdpPollResult` JSON, modeled
      `XdpIoSession` and scripted `XdpIoBoundary`) with a Python oracle
      transcript fixture (`blood/fixtures/xdp-io.expected.txt`) and
      in-memory Blood tests; the libc `LinuxXdpIoSyscall` boundary stays
      Python-only.
- [x] AF_XDP ring packet pump in `blood/xdppump.blood` (`XdpRingPump` FILL
      posting, RX frame consumption with `XDP_PKT_CONTD` chains, app TX
      allocation/write/transmit, chunk release, completion recycling,
      poll/kick, stats JSON and frame helpers over `xdpring`/`xdpio`) with a
      Python oracle transcript fixture (`blood/fixtures/xdp-pump.expected.txt`)
      and in-memory Blood tests; `firebreak.xdpadapter` / `firebreak.xdpsim`
      and the `xdp-adapter` CLI stay Python-only.
- [ ] Live-path telemetry exports (`--prometheus`/`--dashboard`/`--otlp-file`),
      `ingest --engine gpu`, executor models and the GPU batch path.
- [x] OTLP/HTTP `--otlp-endpoint` exporter and `live-apply --otlp-header`
      in `blood/otlp.blood` and `blood/main.blood` (`validate_otlp_endpoint`
      and `urlsplit`-style endpoint parts, `OtlpHttpExporter` POST over
      `std.sys.Net`, `otlp export: N samples to URL (HTTP STATUS)` stderr
      line and the Python `OtlpExportError` messages) with Python differential
      collector-stub tests and in-memory Blood tests; `https://` delivery,
      executor models and the GPU batch path stay Python-only.
- [ ] Executor models and the GPU batch path.
- [x] `--serve [HOST:]PORT` / `--serve-seconds N` for `dpdk-mq-replay` and
      `dpdk-adapter` in `blood/dpdkqueue_cli.blood` and
      `blood/dpdkadapter_cli.blood` (both flag forms, combined live-path +
      ingest/adapter + mq metric snapshot scraped over HTTP, `--serve-seconds`
      without `--serve` exit 2, bind error stderr, stdout kept clean) with
      Python differential CLI/HTTP tests in `tests/test_blood_serve.py`.

- [x] `firebreak doctor` environment self-check in `blood/doctor.blood` and
      `blood/main.blood` (`DoctorCheck`/`DoctorGpuProbe`/`DoctorReport`,
      `module_check`, `gpu_check`, text/`--json` rendering and exit codes
      byte-matched to `firebreak.setupcheck` via Python-generated fixtures in
      `blood/doctor_parity_tests.blood`; Blood-host checks for the `blood`
      toolchain version, `firebreak` package, host OS/arch, bundled yaml/regex
      self-tests and nvidia-smi GPU probe) with live CLI tests in
      `tests/test_blood_doctor.py`.
- [x] GPU header-parser and classifier kernel model plus `firebreak gpu-parse`
      and `firebreak gpu-classify` in `blood/gpu.blood` and
      `blood/gpu_cli.blood` (int64 12-column rule table, padded frame matrix,
      deterministic host models of the Numba CUDA parse/classify kernels,
      first-match predicates, FNV-1a flow hashes and hit counters; text and
      `--json` output byte-matched to `python -m firebreak`) with a Python
      CUDA-oracle transcript fixture in `blood/gpu_parity_tests.blood` and CLI
      parity tests in `tests/test_blood_gpu.py`; the `--engine gpu` paths
      stay Python-only.

- [x] `firebreak gpu-bench` batch-size sweep report in `blood/gpubench.blood`
      (batch-size parsing/splitting, pack/h2d/kernel/d2h/host stage timings over
      the host GPU kernel model, throughput/transfer/kernel fractions and best
      batch size, CPU-reference counter guard on every pass, Python-identical
      text and `--json` deterministic fields and layout) with Python-generated
      render fixtures in `blood/gpubench_fixture_tests.blood`, Blood unit tests
      in `blood/gpubench_tests.blood` and differential CLI tests in
      `tests/test_blood_gpu_bench.py` (timings are host-model measurements; the
      `--engine gpu` paths stay Python-only).

- [x] Reloadable XDP verdict program path in `blood/xdpreload.blood`
      (`program_session_loader` / `ProgramSessionLoader` and
      `ReloadableProgramVerdictPath` generation switching with fail-closed
      reload errors, no-retry failed-generation cache, old-session close
      failure handling, close error aggregation, counters/stats, lookup and
      session accessors, and the `to_dict()` JSON document) with a Python
      oracle transcript fixture (`blood/fixtures/xdp-reload.expected.txt`)
      generated by `blood/parity/make_xdp_reload_fixtures.py` and Blood tests
      in `blood/xdp_reload_parity_tests.blood` / `blood/xdp_reload_tests.blood`;
      the `xdp-adapter` CLI and `firebreak.xdpsim` simulated kernel stay
      Python-only.

- [x] GPU literal payload signature scanner and `firebreak scan --engine gpu`
      in `blood/gpusignatures.blood` and `blood/main.blood`
      (`LiteralSignatureTable` padded literal matrix/lengths/nocase rows,
      regex-signature rejection message, host model of the CUDA kernel's
      header-predicate and earliest literal-offset matching with ASCII case
      folding, `GpuSignatureScanner` batch loop/counters/summary, device probe
      only for non-empty batches, `engine: "gpu-signatures"` JSON and metric
      label) with Python-generated CLI goldens (`blood/fixtures/gpu-scan-*`), a
      `GpuSignatureScanner` oracle transcript in
      `blood/gpu_scan_parity_tests.blood` (both generated by
      `blood/parity/make_gpu_scan_fixtures.py`) and Python differential tests
      in `tests/test_blood_gpu_scan.py`; `stream-scan --engine gpu`
      and the other `--engine gpu` commands stay Python-only.

## First three tasks

1. Choose the rule format and implement the CPU reference classifier + pcap replay.
2. Document the 3090 GPU environment and prove a trivial GPU kernel runs there.
3. Add the first GPU batch header parser and differential test against the CPU reference.
