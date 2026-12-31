# Firebreak

> A GPU-accelerated firewall/IDS fast path.

Firebreak puts packet classification, policy lookup, and eventually payload signature scanning on the GPU while leaving control-plane work and I/O orchestration on the CPU. It starts as an offline pcap replay and benchmark engine, then works toward live AF_XDP/DPDK paths.

## Why GPU?

- Packet classification is mostly independent work per packet: 5-tuple hashing, CIDR/LPM lookup, port/flag masks, rule bitmaps, and signature matching.
- GPUs are great batch engines. The hard part is the NIC → PCIe → GPU → CPU round trip, so measure everything.
- Offline replay first gives exact correctness and honest benchmarks before there is any live-network safety risk.

## Stack

| Layer | Responsibility |
| --- | --- |
| Rule compiler | Parse policy rules, validate them, build lookup tables and optional GPU kernels |
| CPU reference | Scalar matcher used as the golden implementation |
| GPU fast path | Batch header parsing, flow hashing, CIDR/port/flag matching, verdicts |
| Packet I/O | pcap replay first; AF_XDP/DPDK later |
| IDS path | Payload signatures, regex/signature scanning, alerts |
| Benchmarks | CPU vs GPU throughput, latency, PCIe transfer, batch-size sweeps |

## Status

Phase 0 offline replay is runnable: parse a YAML rules file, replay a classic pcap through the CPU reference classifier, and emit per-packet verdicts plus per-rule and default counters. See [docs/rule-format.md](docs/rule-format.md) for the rule format and exact matching semantics. `firebreak bench` measures CPU replay throughput as the baseline harness for later GPU comparisons.

Phase 1 has started with the GPU batch upload, packet header parser (`firebreak.gpu`, `firebreak gpu-parse`), and the GPU 5-tuple flow hash plus first-match rule classifier (`firebreak gpu-classify`), all differentially tested against the CPU references on the RTX 3090. `firebreak gpu-bench` (`firebreak.gpubench`) sweeps batch sizes and reports kernel time versus PCIe transfer overhead.

Phase 2 has started with the CPU reference flow table and connection tracking model (`firebreak.flowtable`, `firebreak flows`): canonical bidirectional 5-tuple keys, a full initiator-side TCP state machine (`syn_sent` through `fin_wait_1`/`fin_wait_2`/`close_wait`/`closing`/`last_ack`/`time_wait`), per-state idle timeouts, and per-flow counters. Rule reload is covered by double-buffered policy slots (`firebreak.policy`, `firebreak pcap --reload`): a staged rule set is validated and compiled into the inactive buffer and atomically activated at a packet or batch boundary, with per-generation counters and matching double-buffered GPU rule tables (`firebreak.gpu.GpuRuleBuffers`). The NAT stage (`firebreak.nat`, `firebreak nat`) adds ordered SNAT/DNAT rules with a stateful mapping table: deterministic source-port allocation, reverse translation for return traffic, and per-protocol idle timeout expiry. Phase 3 has started with the CPU reference payload
signature matcher (`firebreak.signatures`, `firebreak scan`): a YAML signature format
for literal `content`, `hex`, and `regex` patterns with optional rule-format header
predicates, payload extraction on `Packet.payload`, earliest-match offsets, and
per-signature counters with text and JSON CLI output. Signatures also carry
optional `severity`/`description` metadata, and `firebreak.alerts` turns
matches into sequential alert records with per-severity counters
(`firebreak scan --alerts FILE` writes them as JSON Lines). See
[docs/signatures.md](docs/signatures.md). TCP stream reassembly and
stream-level signature scanning (`firebreak.streams`, `firebreak stream-scan`)
stitch directional TCP payloads by sequence number (handling out-of-order
segments, retransmissions/overlaps, and sequence wrap) and scan the
reassembled streams, catching signatures that span segment boundaries; see
[docs/streams.md](docs/streams.md). Literal `content`/`hex` signatures
can also run on the GPU (`firebreak.gpusignatures`,
`firebreak scan --engine gpu`), differentially tested against the CPU
reference on the RTX 3090; see [docs/gpu-signatures.md](docs/gpu-signatures.md).

Phase 4 has started with the fail-closed live verdict application stage
(`firebreak.livepath`, `firebreak live-apply`): rule verdicts map to explicit
pass/drop enforcement plus log/mark flags, anything unexpected (unknown
actions, unparsed frames, missing or mis-indexed verdicts, classifier faults)
drops, batches move through a bounded queue that signals backpressure instead
of growing, and fault/recovery counters are exposed. An opt-in
consecutive-fault threshold (`max_consecutive_faults`, `--quarantine-after N`)
latches persistent classifier failures into fail-closed quarantine until
`reset()`. Both the CPU reference
and the GPU rule tables can back the stage, and rules can be reloaded live
at batch boundaries (`LivePath.stage`/`activate`/`rollback`,
`live-apply --reload INDEX=FILE`) with per-decision generations and policy
metrics. The bounded ingress ring and
pcap source contract (`firebreak.ingest`, `firebreak ingest`) defines what
an AF_XDP/DPDK adapter plugs into and exercises it end to end. The
AF_XDP UMEM and descriptor-ring reference model (`firebreak.xdp`,
`firebreak xdp-replay`) adds the FILL/RX/TX/COMPLETION rings, UMEM
chunk ownership, a simulated peer, and a fail-closed verdict sink,
differentially tested with the CPU reference and the RTX 3090 GPU
engine. The DPDK mbuf-pool and RX/TX burst-port reference model
(`firebreak.dpdk`, `firebreak dpdk-replay`) models DPDK descriptor rings,
mbuf ownership, multi-segment mbuf chains for jumbo frames
(`--mbuf-segments`), partial TX bursts, TX free-threshold headroom
draining (`--tx-free-thresh`), and a fail-closed verdict sink, also
differentially tested with the CPU reference and the RTX 3090 GPU engine.
The DPDK multi-queue RSS port model (`firebreak.dpdkqueue`,
`firebreak dpdk-mq-replay`) adds multiple RX/TX rings sharing one mbuf
pool, Toeplitz RSS/RETA queue steering, per-queue stalls, multi-segment
mbuf chains for jumbo frames (`--mbuf-segments`), TX headroom draining
(`--tx-free-thresh`), and queue-affine
fail-closed TX, also differentially tested on the RTX 3090; see
[docs/dpdk-multiqueue.md](docs/dpdk-multiqueue.md). The DPDK
multi-queue pump adapter (`firebreak.dpdkadapter`,
`firebreak dpdk-adapter`) pumps that port directly through
`LivePath` (`DpdkPumpAdapter`): receive, staged rule reloads at batch
boundaries, submit with backpressure drain/retry, immediate drain to
queue-affine TX, stall detection, `dpdk_adapter_*` counters and
telemetry, tested on the CPU reference and the RTX 3090; see
[docs/dpdk-adapter.md](docs/dpdk-adapter.md).
The DPDK bring-up executor's runtime boundary also carries the post-bring-up
burst path (`firebreak.dpdkburst`, `firebreak dpdk-burst`): after a port
starts, `eth_rx_burst` / `eth_tx_burst` / `eth_tx_drain` / `pktmbuf_free`
move opaque mbuf handles between the simulated runtime and a `FrameSource` /
`VerdictSink` pair, replaying a pcap through `LivePath` with fail-closed TX
drops, multi-segment jumbo frames, RSS steering, and pool-pressure
backpressure; tested against the CPU reference and the RTX 3090; see
[docs/dpdk-burst.md](docs/dpdk-burst.md).
Threaded producer/consumer ingestion (`firebreak.threaded`, `firebreak ingest
--pipeline threaded`) fills the bounded ingress ring on a producer thread and
classifies/enforces batches on a consumer thread with condition wakeups,
matching the single-threaded pump's decision order and fail-closed behavior
on both the CPU reference and the RTX 3090 GPU engine; see
[docs/threaded-ingest.md](docs/threaded-ingest.md).
The XDP verdict map and action shim reference model (`firebreak.xdpaction`,
`firebreak xdp-apply`) models the kernel verdict-application boundary:
userspace decisions are published into a fixed-size verdict map tagged with
frame identity and policy generation, and the kernel-side shim applies
`XDP_PASS`/`XDP_DROP` while failing closed (log, never mark) on missing,
mismatched, stale, or non-pass/drop entries; see
[docs/xdp-actions.md](docs/xdp-actions.md). The verdict map and action
shim can also be opt-in wired into the AF_XDP and DPDK sinks as a
kernel-shim path (`VerdictShimPath`, `xdp-replay`/`dpdk-replay
--verdict-map-slots N`). The DPDK multi-queue verdict sink can also
shard its verdict map and action shim per RX queue
(`ShardedVerdictMap`, `ShardedActionShim`,
`dpdk-mq-replay --verdict-map-slots N`). `ingest`, `xdp-replay`,
`xdp-apply`, `xdp-adapter`, `dpdk-replay`, `dpdk-mq-replay`, and
`dpdk-adapter`, and `dpdk-burst` can serve
their combined metric families over HTTP with `--serve [HOST:]PORT` /
`--serve-seconds N` (the same `/metrics`, `/`, and `/healthz` routes as
`live-apply --serve`), and `flows`, `nat`, `scan`, and `stream-scan` do the
same for their stage metric families.
The AF_XDP UAPI ABI layer (`firebreak.xdpabi`, `firebreak xdp-config`)
encodes and decodes the `if_xdp.h` structures, validates and plans a socket
setup (ordered setsockopt payloads, kernel-reported ring offsets,
page-aligned ring mmap regions, bind sockaddr), and provides
`XdpRingBuffer`, a byte-level view of a kernel-mapped ring at the offsets
the kernel reports; see [docs/xdp-abi.md](docs/xdp-abi.md). The Linux
`bpf()` syscall ABI layer (`firebreak.bpfabi`, `firebreak bpf-plan`)
encodes and decodes the `union bpf_attr` payloads for verdict map creation,
map element access, XDP program load, and XDP link attach, and plans the
ordered load syscalls with the verdict-map slot mask; see
[docs/bpf-abi.md](docs/bpf-abi.md). The Linux syscall executor
(`firebreak.bpfexec`, `firebreak bpf-exec`) loads that plan: it allocates the
instruction and license buffers, patches their real addresses into the plan,
chains the map/program/link fds and rolls back on failure, and exposes
slot-level verdict map updates on the open session; see
[docs/bpf-exec.md](docs/bpf-exec.md). The eBPF instruction model for the
verdict program (`firebreak.xdpprogram`, `firebreak xdp-program`) encodes
and decodes the 8-byte rBPF/eBPF subset the shim needs, assembles and
disassembles it, encodes the 16-byte verdict map value, emits the
23-instruction XDP verdict program mirroring `XdpActionShim`, and runs it
in an in-process interpreter differentially tested against the shim;
`--output FILE` writes bytes that `bpf-plan`/`bpf-exec --program` accept;
see [docs/xdp-program.md](docs/xdp-program.md). The end-to-end verdict
program loader (`firebreak.xdpload`, `firebreak xdp-load`) builds the
verdict program and its `bpf()` load plan, patches the real map fd from
`BPF_MAP_CREATE` into the instruction buffer before `BPF_PROG_LOAD`, and
returns a session that publishes/reads verdict entries and evaluates the
loaded bytecode over the live map; see [docs/xdp-load.md](docs/xdp-load.md).
The static pre-load verifier for that bytecode is `firebreak.xdpverify` /
`firebreak xdp-verify` (see [docs/xdp-verify.md](docs/xdp-verify.md)): it
models the kernel verifier over the emitted instruction subset, rejects
uninitialized registers, bad stack/context/map-value accesses, invalid
helper arguments, unchecked null map values, bad jump targets and
unprovable exit actions, pins the expected map fd, and integrates with
`xdp-load --verify` before `BPF_PROG_LOAD`.
The program-backed verdict path (`firebreak.xdpload.ProgramVerdictPath`,
`firebreak xdp-adapter --verdict-program`) routes AF_XDP pump adapter
decisions through the loaded eBPF verdict program over the reusable
simulated `bpf()` kernel (`firebreak.bpfsim.SimulatedBpfKernel`): each
decision is published into the loaded program's verdict map with its
policy generation and log/mark flags, the loaded instruction bytes are
evaluated over the live map, and the resulting `XDP_PASS`/`XDP_DROP`
action drives TX or chunk release, failing closed on stale generations,
invalid decisions, and a closed map with the same `adapter_verdict_*`
metrics as the Python shim path; `ReloadableProgramVerdictPath` and
`firebreak xdp-adapter --verdict-program --reload` load and verify a fresh
program and verdict map for each new policy generation, close the previous
session, and aggregate counters across generations; see
[docs/xdp-program-path.md](docs/xdp-program-path.md).
The Linux AF_XDP socket setup executor
(`firebreak.xdpexec`, `firebreak xdp-exec`) runs that socket plan: it allocates
a page-aligned UMEM buffer when none is supplied and patches its address into
`xdp_umem_reg`, opens the `AF_XDP` socket, issues the ordered `setsockopt`
calls, decodes the kernel's `XDP_MMAP_OFFSETS`, maps the four ring regions,
and binds, rolling back on failure; the open session also queries
`XDP_STATISTICS` counters and `XDP_OPTIONS` flags
(`XdpSocketSession.statistics()`/`options()`,
`xdp-exec --query-statistics --query-options`); see
[docs/xdp-exec.md](docs/xdp-exec.md).
The AF_XDP `poll()`/`sendto()` wakeup and readiness I/O layer
(`firebreak.xdpio`) wraps that session with `kick()` wakeups, decoded
`poll()` readiness, `XdpRingBuffer` views over the mapped rings, and
`XDP_RING_NEED_WAKEUP`-aware kicks; see [docs/xdp-io.md](docs/xdp-io.md).
The AF_XDP ring packet pump (`firebreak.xdppump`) drives those rings: FILL
posting and RX consumption with UMEM chunk copies, app-owned or forwarded TX
frames with backpressure, completion recycling, fail-closed descriptor
validation, and `kick()`/`poll()` through `XdpSocketIo`; see
[docs/xdp-pump.md](docs/xdp-pump.md). The AF_XDP pump adapter
(`firebreak.xdpadapter`) wires that pump into the ingest contract:
`XdpPumpSource` implements `FrameSource` (completion recycling, FILL
top-up, socket poll with error flags, RX consumption and per-frame
chunk tracking), `XdpPumpSink` implements `VerdictSink` (pass
transmits with one completion-recycle retry then fails closed, drop
releases the chunk), and `run_xdp_adapter` drives `LivePath` over
them; `XdpPumpSink` can also route each decision through the kernel
verdict map and action shim (`verdict_path=...`, `adapter_verdict_*`
counters); the adapter can also be replayed from the CLI over a reusable
simulated kernel (`firebreak.xdpsim.SimulatedXdpKernel`, `firebreak
xdp-adapter`) with CPU or RTX 3090 GPU classification, plus live-path and
adapter metric exports (`--prometheus`/`--dashboard`/`--otlp-file`) and
`--serve`; the adapter also applies staged rule reloads at adapter batch
boundaries (`run_xdp_adapter(..., reloads=...)`,
`xdp-adapter --reload INDEX=FILE`) with per-decision generations and
generation-tagged verdict map entries; see
[docs/xdp-adapter.md](docs/xdp-adapter.md). The AF_XDP multi-buffer data path (`XDP_USE_SG` / `XDP_PKT_CONTD`) is implemented in the ring pump, simulated kernel, pump adapter, and `xdp-adapter --segment-bytes N`: a frame can span several UMEM chunks on RX and TX (jumbo frames or bounded segment sizes), with atomic TX chain reservation, fail-closed incomplete-chain validation, per-segment ownership accounting, and CPU/RTX 3090 tests; see [docs/xdp-multibuffer.md](docs/xdp-multibuffer.md).
The DPDK bring-up planner (`firebreak.dpdkinit`, `firebreak dpdk-plan`)
validates EAL argv, mempool sizing, port offloads/RSS/queues, and renders the
ordered ethdev bring-up steps; see [docs/dpdk-init.md](docs/dpdk-init.md).
The DPDK bring-up executor (`firebreak.dpdkexec`) runs that plan over an
injectable ethdev runtime boundary: it creates pools, configures ports, sets
MTUs, sets up queues, starts ports and enables promiscuous mode, records each
completed call, rolls back created resources in reverse order on failure, and
returns a session whose idempotent `close()` stops ports, closes them, and
frees mempools; a `SimulatedDpdkRuntime` reference model exercises every path
on any host. `firebreak dpdk-exec` runs the same plan and teardown from the
CLI against that simulator (`--dry-run`, `--fault OP[:ERRNO]`,
`--avail-ports N`, `--json`); see [docs/dpdk-exec.md](docs/dpdk-exec.md).
The DPDK RSS redirection-table plan (`firebreak.dpdkreta`, `firebreak dpdk-reta`)
builds, validates, and packs the `rte_eth_rss_reta_entry64` array for
`rte_eth_dev_rss_reta_update` (round-robin or weighted tables, optional
per-group masks) and returns the matching `DpdkRss` selector for steering
checks; see [docs/dpdk-reta.md](docs/dpdk-reta.md).
The DPDK RSS hash configuration plan (`firebreak.dpdkrss`, `firebreak dpdk-rss`)
models `rte_eth_rss_conf` and plans `rte_eth_dev_rss_hash_update` /
`rte_eth_dev_rss_hash_conf_get` for post-bring-up key rotation or hash-function
changes (deterministic or random 40-byte keys, optional port hash caps); see
[docs/dpdk-rss.md](docs/dpdk-rss.md).
The DPDK port statistics and link-status read side (`firebreak.dpdkstats`,
`firebreak dpdk-stats`) models `struct rte_eth_stats` and
`struct rte_eth_link`, plans `rte_eth_stats_get` / `rte_eth_stats_reset` /
`rte_eth_link_get(_nowait)`, diffs counter snapshots, and folds polled
snapshots into a fail-closed `PortHealthMonitor`; see
[docs/dpdk-stats.md](docs/dpdk-stats.md).
A live Linux AF_XDP adapter loop wired to a real socket beyond the offline
pump adapter, a real DPDK/EAL packet pump loop beyond the offline
`dpdk-adapter` model, a real Linux `libdpdk` runtime behind the DPDK
bring-up and burst boundary (the simulated burst path and `firebreak
dpdk-burst` are implemented offline), and loading the emitted eBPF
verdict program into a real kernel from this host (beyond the injectable
`firebreak.xdpload` boundary) remain open. See
[docs/live-path.md](docs/live-path.md),
[docs/ingest.md](docs/ingest.md), [docs/xdp.md](docs/xdp.md),
[docs/xdp-abi.md](docs/xdp-abi.md), [docs/dpdk.md](docs/dpdk.md),
[docs/xdp-actions.md](docs/xdp-actions.md),
[docs/bpf-exec.md](docs/bpf-exec.md), [docs/xdp-exec.md](docs/xdp-exec.md),
[docs/xdp-io.md](docs/xdp-io.md), [docs/xdp-pump.md](docs/xdp-pump.md),
[docs/dpdk-init.md](docs/dpdk-init.md), [docs/dpdk-exec.md](docs/dpdk-exec.md),
[docs/dpdk-burst.md](docs/dpdk-burst.md),
[docs/xdp-adapter.md](docs/xdp-adapter.md),
[docs/dpdk-adapter.md](docs/dpdk-adapter.md),
[docs/xdp-program.md](docs/xdp-program.md),
[docs/xdp-load.md](docs/xdp-load.md),
[docs/xdp-verify.md](docs/xdp-verify.md), and
[docs/xdp-program-path.md](docs/xdp-program-path.md).

Phase 5 has started with rule packs (`firebreak.rulepacks`, `firebreak rulepack`):
a `pack.yaml` manifest bundles a named rules file with an optional signature file,
validated as a unit, with example packs under `examples/rulepacks/`; see
[docs/rule-packs.md](docs/rule-packs.md). Benchmark suite regression checks
(`firebreak.benchsuite`, `firebreak bench-suite`) compare baseline and
candidate CPU/GPU benchmark JSON reports against throughput, latency, and
correctness thresholds; see [docs/bench-suite.md](docs/bench-suite.md).
Phase 5 also adds live-path telemetry exporters
(`firebreak.telemetry`, `firebreak live-apply --prometheus FILE --dashboard FILE --otlp-file FILE --otlp-endpoint URL`):
a Prometheus text exporter for the fail-closed live-path counters, a
self-contained HTML dashboard built from the same metric samples, an HTTP
scrape endpoint (`MetricsHttpServer`, `live-apply --serve [HOST:]PORT`)
serving `/metrics`, the dashboard at `/`, and `/healthz`, and an OTLP/HTTP JSON
metrics exporter (`otlp_metrics_request`/`write_otlp`/`OtlpHttpExporter`,
`live-apply --otlp-file`/`--otlp-endpoint`/`--otlp-header`) for pushing the
same samples to an OpenTelemetry collector; see
[docs/telemetry.md](docs/telemetry.md). Stage metric families
(`flow_table_metrics`, `nat_metrics`, `signature_metrics`, `stream_metrics`)
export the flow table, NAT, payload signature, and TCP stream stage summaries
with the same writers from `firebreak flows`, `firebreak nat`, `firebreak
scan`, and `firebreak stream-scan` (`--prometheus`/`--dashboard`/`--otlp-file`).
Benchmark-suite metric families (`bench_suite_metrics`, `firebreak bench-suite
--prometheus/--dashboard/--otlp-file`) export the regression gate's pass/fail,
counter-match, throughput/latency, and signed change-fraction gauges labeled
with the suite, check, and benchmark engine. Pipeline metric families
(`ingest_metrics`, `xdp_model_metrics`, `xdp_action_model_metrics`,
`xdp_adapter_metrics`, `dpdk_model_metrics`, `dpdk_queue_model_metrics`,
`dpdk_adapter_metrics`, `dpdk_burst_model_metrics`) export the bounded
ingress ring, threaded pipeline, AF_XDP, AF_XDP pump adapter, DPDK, DPDK
multi-queue, DPDK multi-queue pump adapter, DPDK runtime burst path, and XDP
action shim counters through `firebreak ingest`, `firebreak xdp-replay`,
`firebreak xdp-apply`, `firebreak xdp-adapter`, `firebreak dpdk-replay`,
`firebreak dpdk-mq-replay`, `firebreak dpdk-adapter`, and `firebreak
dpdk-burst` (`--prometheus`/`--dashboard`/`--otlp-file`/`--serve`),
combining them with the live-path samples. Environment and packaging checks
(`firebreak.setupcheck`, `firebreak doctor`) plus the RTX 3090 setup and
packaging guide round out Phase 5. See [docs/setup.md](docs/setup.md).

## Quick start

```powershell
python -m pytest
python -m firebreak doctor --require-gpu
python -m firebreak pcap --rules path\to\rules.yaml path\to\trace.pcap
python -m firebreak pcap --rules path\to\rules.yaml --json path\to\trace.pcap
python -m firebreak pcap --rules path\to\rules.yaml --reload 2=path\to\strict.yaml path\to\trace.pcap
python -m firebreak bench --rules path\to\rules.yaml path\to\trace.pcap
python -m firebreak flows path\to\trace.pcap
python -m firebreak nat --nat path\to\nat.yaml path\to\trace.pcap
python -m firebreak scan --signatures path\to\signatures.yaml path\to\trace.pcap
python -m firebreak scan --signatures path\to\signatures.yaml --engine gpu path\to\trace.pcap
python -m firebreak scan --signatures path\to\signatures.yaml --alerts path\to\alerts.jsonl path\to\trace.pcap
python -m firebreak stream-scan --signatures path\to\signatures.yaml path\to\trace.pcap
python -m firebreak stream-scan --signatures path\to\signatures.yaml --alerts path\to\stream-alerts.jsonl path\to\trace.pcap
python -m firebreak flows --prometheus flows.prom path\to\trace.pcap
python -m firebreak flows --serve 127.0.0.1:9105 --serve-seconds 5 path\to\trace.pcap
python -m firebreak scan --signatures path\to\signatures.yaml --prometheus scan.prom path\to\trace.pcap
python -m firebreak scan --signatures path\to\signatures.yaml --serve 127.0.0.1:9105 --serve-seconds 5 path\to\trace.pcap
python -m firebreak live-apply --rules path\to\rules.yaml path\to\trace.pcap
python -m firebreak live-apply --rules path\to\rules.yaml --reload 2=path\to\strict.yaml path\to\trace.pcap
python -m firebreak live-apply --engine gpu --rules path\to\rules.yaml path\to\trace.pcap
python -m firebreak live-apply --rules path\to\rules.yaml --prometheus metrics.prom --dashboard dashboard.html path\to\trace.pcap
python -m firebreak live-apply --rules path\to\rules.yaml --otlp-endpoint http://127.0.0.1:4318/v1/metrics path\to\trace.pcap
python -m firebreak live-apply --rules path\to\rules.yaml --serve 127.0.0.1:9105 path\to\trace.pcap
python -m firebreak ingest --rules path\to\rules.yaml --ring-capacity 1024 path\to\trace.pcap
python -m firebreak ingest --rules path\to\rules.yaml --pipeline threaded path\to\trace.pcap
python -m firebreak xdp-replay --rules path\to\rules.yaml --chunk-size 2048 path\to\trace.pcap
python -m firebreak xdp-apply --rules path\to\rules.yaml path\to\trace.pcap
python -m firebreak xdp-apply --engine gpu --rules path\to\rules.yaml --map-slots 256 path\to\trace.pcap
python -m firebreak xdp-adapter --rules path\to\rules.yaml --reload 2=path\to\strict.yaml path\to\trace.pcap
python -m firebreak xdp-adapter --rules path\to\rules.yaml --segment-bytes 512 path\to\trace.pcap
python -m firebreak xdp-config --rx-ring-size 128 --tx-ring-size 32
python -m firebreak bpf-plan --ifindex 2 --map-slots 256 --value-size 24
python -m firebreak bpf-exec --program prog.bin --ifindex 2 --dry-run
python -m firebreak xdp-load --ifindex 2 --map-slots 64 --generation 1 --dry-run
python -m firebreak xdp-load --ifindex 2 --map-slots 64 --generation 1 --dry-run --verify
python -m firebreak xdp-verify --map-fd 7 --map-slots 64 --generation 1 --json
python -m firebreak xdp-exec --ifindex 2 --rx-ring-size 128 --tx-ring-size 32 --dry-run
python -m firebreak xdp-exec --ifindex 2 --query-statistics --query-options --dry-run
python -m firebreak ingest --rules path\to\rules.yaml --serve 127.0.0.1:9105 --serve-seconds 5 path\to\trace.pcap
python -m firebreak dpdk-replay --rules path\to\rules.yaml --mbuf-size 2048 path\to\trace.pcap
python -m firebreak dpdk-plan --rx-queues 2 --tx-queues 2 --rss --rx-offloads ipv4-csum,udp-csum,rss-hash --rss-hash tcp-ipv4,udp-ipv4 --json
python -m firebreak dpdk-exec --fault rte_eth_dev_start:ENODEV --json
python -m firebreak dpdk-reta --port 0 --rx-queues 2 --reta-size 128 --weights 3,1 --json
python -m firebreak dpdk-rss --port 0 --rss-hash tcp-ipv4,udp-ipv4 --json
python -m firebreak dpdk-stats --port 0 --reset-stats --json
python -m firebreak dpdk-replay --rules path\to\rules.yaml --mbuf-size 2048 --mbuf-segments 4 path\to\trace.pcap
python -m firebreak xdp-replay --rules path\to\rules.yaml --verdict-map-slots 64 path\to\trace.pcap
python -m firebreak dpdk-replay --rules path\to\rules.yaml --verdict-map-slots 64 path\to\trace.pcap
python -m firebreak dpdk-mq-replay --rules path\to\rules.yaml --verdict-map-slots 64 path\to\trace.pcap
python -m firebreak dpdk-mq-replay --rules path\to\rules.yaml --serve 127.0.0.1:9105 --serve-seconds 5 path\to\trace.pcap
python -m firebreak dpdk-adapter --rules path\to\rules.yaml --reload 2=path\to\strict.yaml path\to\trace.pcap
python -m firebreak dpdk-adapter --rules path\to\rules.yaml --serve 127.0.0.1:9105 --serve-seconds 5 path\to\trace.pcap
python -m firebreak xdp-adapter --rules path\to\rules.yaml --serve 127.0.0.1:9105 --serve-seconds 5 path\to\trace.pcap
python -m firebreak rulepack list --packs examples\rulepacks
python -m firebreak rulepack show web-baseline --packs examples\rulepacks
python -m firebreak rulepack validate --packs examples\rulepacks
python -m firebreak gpu-parse path\to\trace.pcap
python -m firebreak gpu-classify --rules path\to\rules.yaml path\to\trace.pcap
python -m firebreak gpu-bench --rules path\to\rules.yaml --batch-sizes 64,256,1024,4096 path\to\trace.pcap
python -m firebreak bench-suite --suite path\to\bench-suite.yaml
python -m firebreak bench-suite --suite path\to\bench-suite.yaml --prometheus bench-suite.prom
```

Optional editable install: `python -m pip install -e .[dev]` (provides the `firebreak` console script); add the `gpu` extra (`.[dev,gpu]`, NumPy + Numba) for the GPU path.

## Repository guide

- [Architecture](docs/architecture.md) — control plane, data plane, safety, and benchmark plan.
- [Roadmap](docs/roadmap.md) — phases and first tasks.
- [Rule format](docs/rule-format.md) — v1 YAML rule format, exact matching semantics, pcap scope, and CLI output.
- [Benchmarking](docs/benchmarking.md) — CPU replay benchmark harness and JSON report format.
- [Benchmark suite](docs/bench-suite.md) — Phase 5 benchmark suite manifest, regression thresholds, and `firebreak bench-suite`.
- [Flow table](docs/flow-table.md) — Phase 2 CPU reference flow table, full TCP state tracking, per-state timeouts, and `firebreak flows`.
- [NAT](docs/nat.md) — Phase 2 CPU reference SNAT/DNAT stage, mapping table, port allocation, and `firebreak nat`.
- [Rule reload](docs/rule-reload.md) — Phase 2 double-buffered rule reload, generations, per-generation counters, rollback, and `firebreak pcap --reload`.
- [Payload signatures](docs/signatures.md) — Phase 3 CPU reference literal/hex/regex payload matcher, payload extraction, severity metadata, alert records, and `firebreak scan`.
- [GPU signatures](docs/gpu-signatures.md) — Phase 3 GPU literal content/hex signature scanner, `firebreak.gpusignatures`, and `firebreak scan --engine gpu`.
- [TCP streams](docs/streams.md) — Phase 3 CPU reference directional TCP stream reassembly (out-of-order segments, retransmissions/overlaps, sequence wrap) and stream-level signature scanning with `firebreak stream-scan`.
- [Rule packs](docs/rule-packs.md) — Phase 5 rule/signature packs, `pack.yaml`
  manifest validation, example packs, and `firebreak rulepack`.
- [Telemetry](docs/telemetry.md) — Phase 5 live-path Prometheus text exporter,
  static HTML dashboard, HTTP `/metrics` scrape endpoint, OTLP/HTTP JSON
  metrics export, metric names/labels, stage metric families for the flow
  table, NAT, payload signatures, TCP streams, and the benchmark suite, and
  `live-apply`/`flows`/`nat`/`scan`/`stream-scan`/`bench-suite` and the
  pipeline commands (`ingest`, `xdp-replay`, `xdp-apply`, `xdp-adapter`,
  `dpdk-replay`, `dpdk-mq-replay`, `dpdk-burst`) `--prometheus`/
  `--dashboard`/`--serve`/
  `--otlp-*`.
- [Live path](docs/live-path.md) — Phase 4 fail-closed verdict application,
  action mapping, fail-closed drop rules, backpressure, live rule reload,
  metrics, and `firebreak live-apply`.
- [Ingest](docs/ingest.md) — Phase 4 bounded ingress ring, pcap source,
  AF_XDP/DPDK adapter contract, and `firebreak ingest`.
- [Threaded ingestion](docs/threaded-ingest.md) — Phase 4 producer/consumer
  ingestion pipeline, wakeups, backpressure, metrics, and
  `firebreak ingest --pipeline threaded`.
- [AF_XDP model](docs/xdp.md) — Phase 4 AF_XDP UMEM and descriptor-ring
  reference model, chunk ownership, fail-closed verdict sink, and
  `firebreak xdp-replay`.
- [AF_XDP ABI](docs/xdp-abi.md) — Phase 4 AF_XDP UAPI structure
  codecs, socket setup plan, kernel-layout ring buffer view, and
  `firebreak xdp-config`.
- [BPF syscall ABI](docs/bpf-abi.md) — Phase 4 `bpf()` `union bpf_attr`
  codecs, XDP verdict map and program load plan, and `firebreak bpf-plan`.
- [BPF syscall executor](docs/bpf-exec.md) — Phase 4 Linux `bpf()` load
  executor, fd session with rollback, verdict map slot updates, and
  `firebreak bpf-exec`.
- [eBPF XDP verdict program](docs/xdp-program.md) — Phase 4 eBPF
  instruction codecs, label-resolving assembler and disassembler, 16-byte
  verdict map value, emitted XDP verdict program matching `XdpActionShim`,
  in-process interpreter, and `firebreak xdp-program`.
- [XDP verdict program loader](docs/xdp-load.md) — Phase 4 end-to-end
  XDP verdict program load: real map-fd patching after `BPF_MAP_CREATE`,
  verdict entry publish/lookup/clear, in-process evaluation of the loaded
  bytecode, dry-run documents, and `firebreak xdp-load`.
- [XDP verdict program verifier](docs/xdp-verify.md) — Phase 4 static
  pre-load verifier over the emitted verdict-program instruction subset:
  abstract register/stack/pointer tracking, helper and map-fd checks,
  fail-closed exit-action proof, `firebreak xdp-verify`, and
  `xdp-load --verify`.
- [AF_XDP socket executor](docs/xdp-exec.md) — Phase 4 Linux AF_XDP socket
  setup executor: page-aligned UMEM allocation patched into `xdp_umem_reg`,
  ordered setsockopt calls, `XDP_MMAP_OFFSETS` decode, ring mmaps, bind,
  rollback and close, `XDP_STATISTICS`/`XDP_OPTIONS` session queries, and
  `firebreak xdp-exec`.
- [AF_XDP I/O layer](docs/xdp-io.md) — Phase 4 AF_XDP `poll()` readiness
  and `sendto()` wakeup I/O around the socket session: `XdpSocketIo` kicks
  and poll results, `XdpRingBuffer` views over mapped rings, and
  `kick_if_needed()` for `XDP_RING_NEED_WAKEUP`.
- [AF_XDP ring pump](docs/xdp-pump.md) — Phase 4 `XdpRingPump` packet pump
  over the mapped FILL/RX/TX/COMPLETION rings: UMEM chunk ownership, TX
  backpressure, fail-closed descriptor validation, `kick()`/`poll()` via
  `firebreak.xdpio`, and CPU/RTX 3090 tests.
- [AF_XDP pump adapter](docs/xdp-adapter.md) — Phase 4 `XdpPumpSource` /
  `XdpPumpSink` / `run_xdp_adapter`: wiring the ring pump to the ingest
  `FrameSource`/`VerdictSink` contract and `LivePath`, with TX fail-closed
  handling, an optional kernel verdict-shim path, CPU/RTX 3090 tests, the
  simulated kernel, and the `firebreak xdp-adapter` CLI with metric
  exports and `--serve`.
- [Program-backed verdict path](docs/xdp-program-path.md) — Phase 4
  `ProgramVerdictPath` publishing adapter decisions into the loaded verdict
  program's map and enforcing via its loaded bytecode, the reusable
  simulated `bpf()` kernel (`firebreak.bpfsim.SimulatedBpfKernel`),
  `firebreak xdp-adapter --verdict-program`, fail-closed stale-generation
  behavior, `ReloadableProgramVerdictPath` / `--reload` per-generation
  program reloads, and CPU/RTX 3090 tests.
- [AF_XDP multi-buffer](docs/xdp-multibuffer.md) — Phase 4 AF_XDP
  `XDP_USE_SG` / `XDP_PKT_CONTD` multi-chunk frames in the ring pump,
  simulated kernel, adapter, and `xdp-adapter --segment-bytes`, with
  CPU/RTX 3090 tests.
- [DPDK model](docs/dpdk.md) — Phase 4 DPDK mbuf pool, RX/TX burst
  descriptor rings, partial bursts, fail-closed verdict sink, and
  `firebreak dpdk-replay`.
- [DPDK bring-up plan](docs/dpdk-init.md) — Phase 4 DPDK EAL argv,
  mempool sizing, port offload/RSS/queue validation, and ordered ethdev
  bring-up steps with `firebreak dpdk-plan`.
- [DPDK bring-up executor](docs/dpdk-exec.md) — Phase 4 DPDK bring-up
  execution over an injectable ethdev runtime: ordered plan steps, rollback
  on failure, a teardown session with `firebreak.dpdkexec`, and
  `firebreak dpdk-exec`.
- [DPDK runtime burst path](docs/dpdk-burst.md) — Phase 4 post-bring-up
  `rte_eth_rx_burst`/`rte_eth_tx_burst`/TX-drain/mbuf-free runtime boundary,
  the `DpdkBurstSource`/`DpdkBurstVerdictSink` adapters, fail-closed TX
  drops, multi-segment jumbo frames, and `firebreak dpdk-burst` with
  `dpdk_burst_*` telemetry.
- [DPDK RETA plan](docs/dpdk-reta.md) — Phase 4 DPDK RSS redirection
  table builders, `rte_eth_rss_reta_entry64` codec, the
  `rte_eth_dev_rss_reta_update` step, and `firebreak dpdk-reta`.
- [DPDK RSS hash plan](docs/dpdk-rss.md) — Phase 4 DPDK RSS hash key and
  hash-function update plan, `rte_eth_rss_conf` codec, key derivation,
  `rte_eth_dev_rss_hash_update`/`rte_eth_dev_rss_hash_conf_get` steps, and
  `firebreak dpdk-rss`.
- [DPDK port stats and link health](docs/dpdk-stats.md) — Phase 4 DPDK
  `rte_eth_stats`/`rte_eth_link` codecs, stats/link query plan,
  `PortHealthMonitor` with fail-closed health verdicts, and
  `firebreak dpdk-stats`.
- [DPDK multi-queue pump adapter](docs/dpdk-adapter.md) — Phase 4
  `DpdkPumpAdapter`: direct `LivePath` pump over the multi-queue DPDK
  port with staged reloads at batch boundaries, backpressure retry,
  stall detection, `dpdk_adapter_*` metrics, and `firebreak dpdk-adapter`.
- [XDP action shim](docs/xdp-actions.md) — Phase 4 XDP verdict map,
  kernel-side action shim with fail-closed lookup rules and log/mark flag
  handling, `firebreak xdp-apply`, the opt-in kernel-shim path in the
  AF_XDP/DPDK sinks, and per-RX-queue sharded verdict maps for the DPDK
  multi-queue sink (`--verdict-map-slots`).
- [Setup](docs/setup.md) — packaging, RTX 3090 host setup, editable
  installs, wheel builds, and `firebreak doctor`.
- [GPU environment](docs/gpu-environment.md) — provisioned RTX 3090 test toolchain and smoke test.
- [GPU header parser](docs/gpu-header-parser.md) — Phase 1 batch upload, CUDA header parser, and `firebreak gpu-parse`.
- [GPU flow hashing and classifier](docs/gpu-classifier.md) — Phase 1 5-tuple hash, rule table, CUDA first-match classifier, and `firebreak gpu-classify`.
- [GPU benchmark](docs/gpu-benchmarking.md) — Phase 1 batch-size sweeps, stage timings, PCIe transfer overhead, and `firebreak gpu-bench`.

## Development target

- GPU test host: Windows `Aureole` with NVIDIA GeForce RTX 3090 (24 GB, compute capability 8.6, driver 556.12).
- GPU toolchain: Numba CUDA with NVVM and CUDA runtime libraries from the `nvidia` conda channel; setup and verified smoke test in [docs/gpu-environment.md](docs/gpu-environment.md).
- Start with a CPU reference implementation so GPU kernels can be checked against exact expected outputs.

## Principles

1. Reference CPU implementation first; GPU results must match it exactly.
2. Live paths fail closed, never open.
3. PCIe transfer and batch size are first-class performance metrics.
4. Correctness before speed: fixtures, edge cases, and differential tests.
5. No production-router claims until measured.

## License

TBD.
