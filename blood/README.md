# Firebreak — Blood port

This directory is the Blood workspace for the Firebreak rewrite. The Python package at the repository root remains the **reference oracle** until the Blood port reaches parity; do not add new Python features here.

## What is ported (Phases 0–4)

| Python module | Blood file | Status |
| --- | --- | --- |
| `firebreak.rules` | `rules.blood`, `rules_yaml.blood` | v1 YAML rule model, validation, CIDR / port-range / protocol / TCP-flag parsing |
| `firebreak.pcap` | `pcap.blood` | classic pcap reader (all four magics, little/big endian, us/ns timestamps) + Ethernet / stacked VLAN / IPv4 / TCP / UDP / ICMP frame parser, including captured transport payload bytes on `Packet` |
| `firebreak.classifier` | `classifier.blood` | CPU first-match classifier with per-rule and default counters |
| `firebreak.cli` (`pcap`/`flows`/`nat`/`scan` text + `--json` modes, `scan --alerts` JSONL, `scan --prometheus`/`--dashboard`/`--otlp-file`, `stream-scan` text/`--json`/`--alerts`/`--prometheus`/`--dashboard`/`--otlp-file`, `flows` and `nat` `--prometheus`/`--dashboard`/`--otlp-file`) | `main.blood` | `pcap --rules RULES.yaml [--json] PCAPFILE` text output (verdict lines + counters) and JSON verdict document; `flows [--json] [--prometheus FILE] [--dashboard FILE] [--otlp-file FILE] PCAPFILE` text output (update lines, counters, active states, flows), JSON flow-table document (`engine`, `pcap`, counters, `active_states`, `updates`, `flows`) and Prometheus/dashboard/OTLP telemetry exports; `nat --nat NAT.yaml [--json] [--prometheus FILE] [--dashboard FILE] [--otlp-file FILE] PCAPFILE` text output (outcome lines, counters, rules, mappings), JSON NAT document (`engine`, `pcap`, `nat`, counters, `rules`, `outcomes`, `mappings`) and Prometheus/dashboard/OTLP telemetry exports; `scan --signatures SIG.yaml [--engine cpu|gpu] [--batch-size N] [--threads N] [--json] [--alerts FILE] [--prometheus FILE] [--dashboard FILE] [--otlp-file FILE] PCAPFILE` text output (alert lines, packet/match/alert counters, per-signature summary), JSON scan document (`engine`, `pcap`, `signature_file`, counters, `severity_counts`, `signatures`, `matches`, `alerts`), JSON Lines alert log, Prometheus text metrics export, HTML dashboard and OTLP/HTTP JSON metrics request body; `stream-scan --signatures SIG.yaml [--json] [--alerts FILE] [--prometheus FILE] [--dashboard FILE] [--otlp-file FILE] PCAPFILE` text output (stream match lines, packet/stream/match/alert counters, per-signature summary), JSON stream-scan document, JSON Lines alert log, Prometheus text metrics export, HTML dashboard and OTLP/HTTP JSON metrics request body |
| `firebreak.alerts` | `alerts.blood` | alert records for signature matches: sequential ids, copied signature metadata, per-severity counts over all five levels, parsed/src/dst/port fields for `alert_to_dict`, alert line formatting |
| `firebreak.flow` | `flow.blood` | 64-bit FNV-1a 5-tuple flow hash |
| `firebreak.flowtable` | `flowtable.blood` | bidirectional flow table, TCP state machine, idle-timeout expiry |
| `firebreak.nat` | `nat.blood` | CPU reference SNAT/DNAT stage: YAML rule parsing/validation, ordered first-match rules, stateful mapping table with SNAT port pools and idle expiry, `nat` text/JSON report |
| `firebreak.rulepacks` | `rulepacks.blood` | rule pack discovery and loading: `pack.yaml`/`pack.yml` manifest parsing and validation (unknown keys, version, name, description, relative `rules`/`signatures` paths, escape checks), rules/signatures loading through the existing parsers, duplicate-name detection and `validate` entries |
| `firebreak.signatures` | `signatures.blood` | signature YAML model/parser/validation, literal `content`/`hex` and byte-regex matching with `nocase`, header predicates, scanner counters and summary; verified against Python `firebreak.signatures` by unit + generated parity tests |
| `firebreak.streams` | `streams.blood` | CPU directional TCP stream reassembly (SYN anchor, 32-bit sequence wrap, out-of-order buffering, first-seen-wins overlap/retransmission trimming, gap/counter summary) and stream-level signature scanning (per-stream header eligibility, earliest match per signature, packet attribution) |
| `firebreak.telemetry` (flow, NAT, signature, stream, bench-suite, live-path and ingest stages) | `telemetry.blood` | Prometheus metric model with integer samples plus Python float values (`float_value`, used by the bench-suite checks), value/label/HELP formatting (`format_float_metric_value` mirrors Python `format_metric_value`, including integral floats as integers), `flow_table_metrics` / `nat_metrics` / `signature_metrics` / `stream_metrics` / `bench_suite_metrics` / `live_path_metrics` / `ingest_metrics` samples, `render_prometheus` family grouping, `render_dashboard` HTML dashboard (escaping, relative bars from `abs(value)`, `%` ties-to-even formatting) and `render_otlp_json` compact OTLP/HTTP JSON body (`asInt` for integers and integral floats, `asDouble` for other floats) for the CPU flow, NAT, scan, stream, bench-suite, live-path and ingest stages (Prometheus, dashboard, OTLP) |
| `firebreak.telemetry` (flow, NAT, signature + stream stages) | `telemetry.blood` | integer Prometheus metric model, value/label/HELP formatting, `flow_table_metrics` / `nat_metrics` / `signature_metrics` / `stream_metrics` samples, `render_prometheus` family grouping, `render_dashboard` HTML dashboard (escaping, relative bars, `%` ties-to-even formatting) and `render_otlp_json` compact OTLP/HTTP JSON body for the CPU flow, NAT, scan and stream stages (Prometheus, dashboard, OTLP) |
| `firebreak.livepath` | `livepath.blood` | fail-closed live decision stage: action mapping, unparsed/invalid fail-closed, verdict alignment counters, bounded batch queue with backpressure, fault batch drops + quarantine/reset, batch-boundary reloads, `run_live` and text/`--json` renderers |
| `firebreak.ingest` | `ingest.blood`, `threaded.blood` | CPU ingress ring pump and threaded producer/consumer pipeline: bounded FIFO `IngestRing` (capacity, full events, peak occupancy), pcap-style lazy `IngestSource`, `IngestLoop` batching and live-path backpressure retries, `ThreadedIngest` producer/consumer tasks with wait/idle-poll and early-stop drain counters, ring/threaded counters, and `ingest` text/`--json` renderers |
| `firebreak.threaded` | `threaded.blood` | threaded producer/consumer pipeline (`new_threaded_ingest`, `threaded_ingest_run`, `run_threaded_ingest`, `threaded_ingest_request_stop`): bounded ring handoff, producer/consumer wait and idle-poll counters, live-path backpressure retries, early-stop drain reporting, text/JSON renderers and threaded ingest metric families |
| `firebreak.policy` | `policy.blood` | double-buffered policy: active/staging generations, `stage`/`activate`/`reload`/`rollback`, reload events, per-generation summaries and `ReloadableClassifier` counters |
| `firebreak.cli` (`live-apply` CPU engine, text + `--json`, telemetry exports) | `main.blood` | `live-apply --rules RULES.yaml [--engine cpu] [--batch-size N] [--max-inflight N] [--quarantine-after N] [--reload INDEX=FILE]... [--json] [--prometheus FILE] [--dashboard FILE] [--otlp-file FILE] PCAPFILE` text output (decision lines, optional generation suffix, packets/batches/faults/quarantine/fail-closed/policy counters), JSON live-path document and Prometheus/dashboard/OTLP telemetry exports |
| `firebreak.cli` (`ingest` CPU serial pipeline, text + `--json`, telemetry exports) | `main.blood` | `ingest --rules RULES.yaml [--engine cpu] [--batch-size N] [--ring-capacity N] [--max-inflight N] [--quarantine-after N] [--pipeline serial|threaded] [--threads N] [--json] [--prometheus FILE] [--dashboard FILE] [--otlp-file FILE] PCAPFILE` text output (decision lines, live-path metrics block, `Ring:` summary line), JSON ingest document (Python key order, plus `"pipeline": "threaded"`, `"threaded": true` and the threaded counters for `--pipeline threaded`), the `Threaded:` summary line and Prometheus/dashboard/OTLP telemetry exports including the five threaded ingest families |
| `firebreak.cli` (`rulepack list` / `show` / `validate`, text + `--json`) | `main.blood` | `rulepack list [--packs DIR] [--json]`, `rulepack show NAME [--packs DIR] [--json]` and `rulepack validate [--packs DIR] [--json]` text output and JSON documents (`packs_dir`, `count` / `valid` / `validated`, `packs` with `rule_pack_to_dict` fields) |
| `firebreak.cli` (`pcap --reload`, text + `--json`) | `main.blood` | `--reload INDEX=FILE` (repeatable) sorted by index, staged/activated at packet boundaries, ` generation=N` verdict suffix and per-generation summary block in text mode; reload JSON document (`generation`, `generations`, `reloads`, per-verdict `generation`) with `--json` |
| `firebreak.bpfabi` | `bpfabi.blood` | Linux `bpf()` syscall ABI codecs (`union bpf_attr` payloads for `BPF_MAP_CREATE`, map element commands, `BPF_PROG_LOAD` and `BPF_LINK_CREATE`, object-name/license validation, trailing-zero decode rules), flag parse/format helpers, `BpfXdpLoadPlan` validation and ordered `BPF_MAP_CREATE` -> `BPF_PROG_LOAD` -> `BPF_LINK_CREATE` syscall plan, and `firebreak bpf-plan` text/`--json` output |
| `firebreak.bpfexec` (`--dry-run`) | `bpfexec.blood` | `firebreak bpf-exec --dry-run` XDP load description: map/program/link `bpf_attr` sizes from the `bpfabi` plan, slot mask, license size, instruction buffer size, `fd_flow`, ordered `BPF_MAP_CREATE` -> `BPF_PROG_LOAD` -> `BPF_LINK_CREATE` syscall preview and text/`--json` output; real or simulated `bpf()` syscall execution stays Python-only |
| `firebreak.benchsuite` | `benchsuite.blood` | `bench-suite --suite FILE [--json] [--prometheus FILE] [--dashboard FILE] [--otlp-file FILE]`: YAML suite manifest validation (version, defaults, per-check thresholds, unknown/duplicate keys, `batch_size`), `cpu-reference` and `gpu-classifier` report parsing with sweep selection, engine/batch/counter checks, throughput and latency regression limits, `min_packets_per_second` floor, text summary and `--json` document, Prometheus/dashboard/OTLP telemetry exports, Python parity |
| `firebreak.dpdkrss` | `dpdkrss.blood` | DPDK RSS hash update planner: RSS hash flag parse/format, 24-byte `rte_eth_rss_conf` pack/unpack, SHA-256 derived and OS-random keys, `DpdkRssHashPlan` validation, steps, text/`--json` report; verified against Python by unit and CLI differential tests |
| `firebreak.cli` (`dpdk-rss`, text + `--json`) | `main.blood` | `dpdk-rss [--port N] [--rss-key HEX | --key-seed TEXT | --random-key] [--rss-hash FLAGS] [--rss-caps FLAGS] [--json]` text report and JSON document with Python key order and `indent=2` layout |
| `firebreak.xdpabi.XdpRingBuffer` + `firebreak.xdpio` poll codecs | `xdpring.blood` | AF_XDP ring buffer view: `XdpRingBuffer` desc/addr rings over mapped byte buffers with le32 producer/consumer/flags at `XDP_MMAP_OFFSETS`, reserve/write/submit/peek/read/release, stats, plus `pack_pollfd`/`unpack_pollfd`/`poll_flag_names`/`XdpPollResult` |
| `firebreak.xdpio` (socket I/O layer) | `xdpio.blood` | modeled `XdpSocketIo` wakeup/readiness layer over the ported ring view: `kick`/`kick_default` (`sendto` wakeup record), `poll`/`poll_default` (POLLIN/POLLOUT checks, timeout range, revents decode, kick/poll/timed-out/error counters), `ring(name)` attachment plus ring pass-through ops, `kick_if_needed` (`XDP_RING_NEED_WAKEUP`), `stats` JSON, `XdpIoSession` and scripted `XdpIoBoundary`; `LinuxXdpIoSyscall` stays Python-only |
| `firebreak.xdppump` (ring packet pump) | `xdppump.blood` | modeled `XdpRingPump` over the ported ring/io view: FILL posting, RX frame consumption with multi-buffer `XDP_PKT_CONTD` chains and descriptor validation, app chunk allocation / `write_chunk` / `transmit` / `transmit_chunks` / `transmit_frame`, `release_chunk` / `release_chunks`, `recycle_completions`, `poll` / `kick`, chunk ownership tracking, `stats` JSON, frame helpers and modeled-kernel UMEM hooks; the UMEM is an owned byte buffer and `plan.umem_addr` is the modeled UMEM base |
| `firebreak.xdpabi` | `xdpabi.blood` | AF_XDP UAPI ABI layer: `if_xdp.h` constants, little-endian struct codecs (`xdp_umem_reg` v1/v2, `xdp_ring_offset`, `xdp_mmap_offsets`, `sockaddr_xdp`, `xdp_desc`, `xdp_statistics`, `xdp_options`), flag parse/format, `XdpSocketPlan` validation, ordered `setsockopt` call plan, ring `mmap` regions and `xdp-config` text/`--json` documents |
| `firebreak.xdpexec` (`--dry-run`) | `xdpexec.blood` | AF_XDP socket setup executor dry-run description: `describe_xdp_socket` ordered socket/setsockopt (patched `xdp_umem_reg.addr`, ring sizes)/`XDP_MMAP_OFFSETS`/ring mmap/bind `sequence` with `umem.allocated` and optional `XDP_STATISTICS`/`XDP_OPTIONS` queries, text and `--json` outputs for `firebreak xdp-exec --dry-run`; live AF_XDP syscall execution stays Python-only |
| `firebreak.dpdkstats` | `dpdkstats.blood` | DPDK port statistics and link-status model: 704-byte `rte_eth_stats` and 8-byte `rte_eth_link` codecs, `stats_delta` with decrease rejection, ordered stats/link read plan, fail-closed `PortHealthMonitor` / `PortObservation`, and the `firebreak dpdk-stats` text/`--json` output |
| `firebreak.dpdkinit` | `dpdkinit.blood` | DPDK EAL/mempool/port bring-up planner: lcores/BDF/vdev validation, EAL argv rendering, mempool sizing, RX/TX offload and RSS flag parse/format, port validation, ordered bring-up steps, and the `firebreak dpdk-plan` text/`--json` output |
| `firebreak.dpdkexec` | `dpdkexec.blood` | DPDK bring-up executor: simulated ethdev runtime (capability masks, ordered events, per-operation fault injection), rollback/teardown session with aggregated errors, call log, and the `firebreak dpdk-exec` text/`--json` output, plus the runtime burst data plane (`offer_rx_frame`, `eth_rx_burst`, `eth_tx_burst`, `eth_tx_drain`, `pktmbuf_free`, `eth_rx_pending`, `eth_burst_metrics`) |
| `firebreak.xdpprogram` | `xdpprogram.blood` | eBPF XDP verdict program model: 8-byte `BpfInstruction` codecs, label-resolving assembler and disassembler, `XdpVerdictProgram` validation and deterministic 23-instruction builder, and the `firebreak xdp-program` text/`--json`/`--output` CLI |
| `firebreak.xdpverify` | `xdpverify.blood` | static eBPF XDP program verifier: register/stack abstract state with branch joins, 32/64-bit ALU constant folding, forward-jump and null-pointer narrowing, context/stack/map-value bounds and alignment checks, `bpf_map_lookup_elem` argument checks, `allowed_returns` / `expect_map_fd` contracts, `XdpVerifyResult` summary and the `firebreak xdp-verify` text/`--json` CLI |
| `firebreak.bpfinfo` | `bpfinfo.blood` | BPF object identity and bpffs pinning dry-run planner: `BpfObjInfoAttr`/`BpfObjPinAttr` 16-byte `union bpf_attr` codecs, 88-byte `bpf_map_info` and 232-byte `bpf_prog_info` pack/unpack/hex parsers, fail-closed verdict `check_verdict_identity`/`require_verdict_identity`, pin path validation, ordered `pin-map`/`pin-prog`/`get` call plan, and `firebreak bpf-info` text/`--json` output; live `BpfObjectQuery` syscalls stay Python-only |
| `firebreak.dpdkburst` + `firebreak.cli` (`dpdk-burst`) | `dpdkburst.blood`, `dpdkburst_cli.blood` | DPDK burst data-plane source and verdict sink (`DpdkBurstSource`, `DpdkBurstVerdictSink`, `DpdkBurstLoop`, `pump_dpdk_burst`), burst metrics document, 50 `firebreak_dpdk_burst_*` telemetry series, and the `firebreak dpdk-burst` CLI with exports and `--serve` |
| `firebreak.telemetry` (`MetricsHttpServer`) + `firebreak.cli` (`--serve` / `--serve-seconds`) | `serve.blood` | HTTP metrics scrape server for `flows`, `nat`, `scan`, `stream-scan`, `live-apply`, `ingest`, `xdp-apply`, `dpdk-replay`, `dpdk-burst`, `xdp-replay`: `--serve [HOST:]PORT` / `--serve-seconds N` in both flag forms, `firebreak.cli._serve_endpoint` / `_url_host` parsing and error strings, `/healthz`, `/metrics`, `/`/`/dashboard` HTML, 404/405 (`Allow: GET, HEAD`) and HEAD framing, `metrics scrape endpoint:` stderr line; served `/metrics` and dashboard share the export sample snapshot; `--otlp-endpoint` stays Python-only |
| `firebreak.dpdkadapter` | `dpdkadapter.blood` | DPDK multi-queue pump adapter over the Blood queue model and `LivePath`: `DpdkPumpAdapter` batch receive, stable-sorted staged reloads applied at batch boundaries with generation bumps, submit backpressure retries, per-batch/reload/retry verdict-sink decision drains, `exhausted` / `max_polls` / `stalled` stop reasons, end-of-run TX drain, out-of-range reload errors and the `dpdk_adapter_*` counters |
| `firebreak.cli` (`dpdk-adapter`, text + `--json` + telemetry exports) | `dpdkadapter_cli.blood`, `dpdkadapter_render.blood`, `telemetry.blood` | `dpdk-adapter --rules RULES.yaml [--engine cpu] [--batch-size N] [--max-polls N] [--max-inflight N] [--quarantine-after N] [--reload INDEX=FILE]... [--verdict-map-slots N] [--mbuf-size N] [--mbuf-segments N] [--pool-size N] [--rx-queues N] [--tx-queues N] [--rx-desc-size N] [--tx-desc-size N] [--tx-free-thresh N] [--threads N] [--json] [--prometheus FILE] [--dashboard FILE] [--otlp-file FILE] PCAPFILE` text output (decision lines with `generation=N` when `--reload` is used, live metrics block, `Adapter:` summary line, `format_dpdk_mq_line`, optional `Sharded verdict map:` line), JSON document with Python key order and the nested `adapter` counters, and Prometheus/dashboard/OTLP telemetry exports including the 13 `firebreak_dpdk_adapter_*` and 54 `firebreak_dpdk_mq_*` series |
| `firebreak.xdpsim` + `firebreak.xdpadapter` | `xdpsim.blood`, `xdpadapter.blood` | Simulated AF_XDP kernel attached to the Blood `XdpSocketIo` (session-owned UMEM, auto-serviced kick, ring-derived poll readiness, TX drain with completions, RX delivery split by `segment_bytes`, setup call log, stats/`to_dict` JSON) and the fused pump adapter (`XdpPumpAdapter` receive/emit/take_in_flight, in-flight segment accounting, idle-polls exhaustion, verdict shim apply, `run_xdp_adapter` with stable reloads, submit backpressure and source/sink stats JSON); verified against Python `firebreak.xdpsim` / `firebreak.xdpadapter` by a parity transcript fixture and `tests/test_blood_xdp_adapter.py` |
| `firebreak.cli` (`xdp-adapter`) + `firebreak.telemetry` (`xdp_adapter_*`) | `xdpadapter_cli.blood`, `xdpadapter_telemetry.blood` | `firebreak xdp-adapter` CPU replay over the simulated AF_XDP kernel (`--engine cpu`, `--batch-size`, `--max-polls`, `--idle-polls`, `--max-inflight`, `--quarantine-after`, `--reload INDEX=FILE`, `--verdict-map-slots`, `--chunk-size`, `--chunks`, `--rx-ring-size`, `--tx-ring-size`, `--segment-bytes`, `--threads`, `--json`, `--prometheus`/`--dashboard`/`--otlp-file`, `--serve`), with text and pretty `--json` output matching Python (including the pump ring `entries_produced`/`entries_consumed` userspace-only counters), the 61-series `firebreak_xdp_adapter_*` telemetry family and parity tests in `tests/test_blood_xdp_adapter_cli.py`; `--engine gpu` and `--verdict-program` return the ported exit-2 "not available in the Blood port" error |
| `firebreak.setupcheck` + `firebreak doctor` | `doctor.blood`, `main.blood` | `DoctorCheck`/`DoctorGpuProbe`/`DoctorReport` report model, `module_check`/`gpu_check`, `render_doctor_report` and `doctor_report_json` matching `firebreak.setupcheck` text/JSON/exit codes (Python-generated parity fixtures in `doctor_parity_tests.blood`), and Blood-host checks for the `blood` toolchain version (`blood --version` / `BLOOD_BIN`, >= 0.0.28), `firebreak` package, host OS/arch, bundled yaml/regex self-tests and the nvidia-smi GPU probe; `firebreak doctor [--json] [--require-gpu]` |
| `firebreak.gpu` (header parser + classifier kernels) + `firebreak.cli` (`gpu-parse`, `gpu-classify`) | `gpu.blood`, `gpu_cli.blood` | int64 12-column rule table (`compile_rule_table`), padded frame matrix (`pack_frames`), deterministic host models of the Numba CUDA `_parse_headers_kernel` / `_classify_kernel` (`gpu_parse_frames`, `gpu_classify_frames`, first-match predicates, FNV-1a flow hashes, per-rule/default hits), and `firebreak gpu-parse [--threads N] [--json] PCAPFILE` / `firebreak gpu-classify --rules RULES.yaml [--threads N] [--json] PCAPFILE` text and JSON output; the GPU identity comes from nvidia-smi (`detect_gpu`) and the kernels execute as the Blood host model |
| `firebreak.gpusignatures` | `gpusignatures.blood` | host model of the CUDA literal payload signature scanner: `LiteralSignatureTable` compilation (padded literal matrix, lengths, nocase rows, regex rejection message), per-packet header predicate / earliest literal-offset kernel model with ASCII case folding, `GpuSignatureScanner` batch loop/counters/summary, and `scan --engine gpu` CLI wiring (`engine: "gpu-signatures"`, device probe only for non-empty batches, GPU-unavailable error); verified against Python `firebreak.gpusignatures` on the RTX 3090 by generated parity tests and CLI goldens |
| `firebreak.gpubench` + `firebreak.cli` (`gpu-bench`) | `gpubench.blood`, `gpu.blood` | batch-size sweep benchmark report over the GPU kernel model: `parse_batch_sizes` / batch splitting, per-batch padded pack (`gpu_pack_frame_range`), h2d/kernel/d2h/host stage timings, transfer byte accounting (`count * width + count * 4` upload, `count * 35` download), warmup/repeat sweeps with `TimingStats`, throughput/transfer/kernel fractions, `best_batch_size`, CPU-reference `Classifier.summary()` counter guard on every pass, and `firebreak gpu-bench --rules RULES.yaml [--batch-sizes N,N,...] [--threads N] [--repeat N] [--warmup N] [--json] PCAPFILE` text/`--json` output (host-model timings; deterministic fields match `python -m firebreak gpu-bench`) |

Not ported yet: the `xdp-adapter --verdict-program` adapter wiring (the reloadable verdict-program path is ported in `xdpreload.blood`, while the CPU `xdp-adapter` CLI with `--reload`, `--verdict-map-slots`, telemetry exports and `--serve` is ported in `xdpadapter_cli.blood`/`xdpadapter_telemetry.blood`), the Python `prepare` reload hook, `--otlp-endpoint` / `--otlp-header` exporters (and `--serve` on the not-yet-ported CLIs), stream `--dashboard` / `--otlp-file`, `live-apply --engine gpu`, `ingest --engine gpu`, stream/GPU slices, `bench`, the `bpf-exec` non-dry-run `bpf()` executor and the non-dry-run `xdp-exec` AF_XDP executor, the `bpf-info` live `BpfObjectQuery` syscall boundary (`BPF_OBJ_GET_INFO_BY_FD` / `BPF_OBJ_PIN` / `BPF_OBJ_GET`), the remaining DPDK/XDP planner CLIs (`xdp-load`, ...), the live AF_XDP syscall boundary (`LinuxXdpIoSyscall`), and the rest of the CLI. The Blood policy model is single-threaded (the threaded ingest pipeline runs its producer/consumer tasks around that single-threaded live path). See [`docs/blood-rewrite.md`](../docs/blood-rewrite.md) for the phase plan and follow-ups.
`blood-lint.json` allows `unwired_export`: the binary wires the `pcap --reload` path, while the rest of the ported `firebreak.policy` API (rollback, generation summaries, `reloadable_reload`) is exercised by `blood test`.

## Run it

Blood 0.0.28 was used to check, test and build this package on the Windows RTX 3090 host (`Aureole`, host id `d2389ccd`).

```powershell
# One-time toolchain on Windows: Blood installer from anomalyco/blood,
# Scoop LLVM (clang + lld-link), MSVC Build-Tools and the Windows SDK.
$env:Path = "$env:LOCALAPPDATA\Programs\Blood\bin;C:\Users\mpfaffenberger\scoop\apps\llvm\current\bin;$env:Path"

cd blood
blood check
blood test
blood lint
blood build firebreak.main -o firebreak.exe
firebreak.exe pcap --rules fixtures/rules.yaml fixtures/sample-us.pcap
firebreak.exe flows fixtures/sample-us.pcap
firebreak.exe flows --json fixtures/sample-us.pcap
firebreak.exe nat --nat fixtures/nat-snat.yaml fixtures/nat-sample.pcap
firebreak.exe scan --signatures fixtures/signatures.yaml fixtures/scan-sample.pcap
firebreak.exe scan --signatures fixtures/signatures.yaml --json fixtures/scan-sample.pcap
firebreak.exe scan --signatures fixtures/signatures.yaml --alerts alerts.jsonl fixtures/scan-sample.pcap
firebreak.exe stream-scan --signatures fixtures/signatures.yaml fixtures/stream-sample.pcap
firebreak.exe stream-scan --signatures fixtures/signatures.yaml --prometheus stream.prom fixtures/stream-sample.pcap
firebreak.exe stream-scan --signatures fixtures/signatures.yaml --dashboard stream.html --otlp-file stream.otlp.json fixtures/stream-sample.pcap
firebreak.exe bench-suite --suite fixtures/bench-suite.yaml
firebreak.exe bench-suite --suite fixtures/bench-suite.yaml --prometheus bench.prom --dashboard bench.html --otlp-file bench.otlp.json
firebreak.exe scan --signatures fixtures/signatures.yaml --prometheus scan.prom fixtures/scan-sample.pcap
firebreak.exe scan --signatures fixtures/signatures.yaml --dashboard dashboard.html --otlp-file scan.otlp.json fixtures/scan-sample.pcap
firebreak.exe flows --prometheus flows.prom --dashboard flows.html --otlp-file flows.otlp.json fixtures/sample-us.pcap
firebreak.exe nat --nat fixtures/nat-snat.yaml --prometheus nat.prom --dashboard nat.html --otlp-file nat.otlp.json fixtures/nat-sample.pcap
firebreak.exe rulepack list --packs ../examples/rulepacks
firebreak.exe rulepack show dns-guard --packs ../examples/rulepacks --json
firebreak.exe rulepack validate --packs ../examples/rulepacks
firebreak.exe bpf-plan --ifindex 2 --map-slots 256
firebreak.exe bpf-plan --json --program fixtures/bpf-program.bpf
firebreak.exe bpf-exec --dry-run --program fixtures/bpf-exec.program16.bin
firebreak.exe bpf-exec --dry-run --json --program fixtures/bpf-exec.program24.bin --ifindex 7 --map-slots 32 --value-size 24 --map-name mymap --prog-name myprog --license MIT
firebreak.exe live-apply --rules fixtures/rules.yaml fixtures/sample-us.pcap
firebreak.exe live-apply --rules fixtures/rules.yaml --json --batch-size 4 --max-inflight 1 --reload 9=fixtures/reload-rules-b.yaml fixtures/sample-us.pcap
firebreak.exe live-apply --rules fixtures/rules.yaml --prometheus live.prom --dashboard live.html --otlp-file live.otlp.json fixtures/sample-us.pcap
firebreak.exe dpdk-adapter --rules fixtures/xdp-apply-rules.yaml --batch-size 2 --verdict-map-slots 8 --json fixtures/xdp-apply-sample.pcap
firebreak.exe dpdk-adapter --rules fixtures/xdp-apply-rules.yaml --reload 2=fixtures/reload-rules-b.yaml --prometheus adapter.prom --dashboard adapter.html --otlp-file adapter.otlp.json fixtures/xdp-apply-sample.pcap
firebreak.exe ingest --rules fixtures/rules.yaml --batch-size 4 --ring-capacity 8 fixtures/sample-us.pcap
firebreak.exe ingest --rules fixtures/rules.yaml --batch-size 4 --ring-capacity 8 --pipeline threaded fixtures/sample-us.pcap
firebreak.exe ingest --rules fixtures/rules.yaml --batch-size 4 --ring-capacity 8 --pipeline threaded --json --prometheus out.prom fixtures/sample-us.pcap
firebreak.exe ingest --rules fixtures/rules.yaml --batch-size 4 --ring-capacity 8 --json fixtures/sample-us.pcap
firebreak.exe ingest --rules fixtures/rules.yaml --prometheus ingest.prom --dashboard ingest.html --otlp-file ingest.otlp.json fixtures/sample-us.pcap
firebreak.exe dpdk-rss --port 2 --key-seed rotate-2026 --json
firebreak.exe dpdk-stats --port 3 --reset-stats --link-nowait --json
firebreak.exe dpdk-stats --stats-hex <704-byte HEX> --stats-prev-hex <HEX> --link-hex 1027000007000000 --expected-speed 10000 --json
firebreak.exe dpdk-rss --port 3 --rss-hash tcp-ipv4,tcp-ipv6 --rss-caps tcp-ipv4,tcp-ipv6 --json
firebreak.exe dpdk-plan --json --rss --rss-hash tcp-ipv4 --promiscuous
firebreak.exe dpdk-exec --rss --rss-hash tcp-ipv4 --promiscuous --json
firebreak.exe dpdk-exec --fault rte_eth_dev_start:ENODEV --json
firebreak.exe xdp-config
firebreak.exe xdp-config --json --ifindex 2 --bind-flags shared-umem,sg --shared-umem-fd 7 --umem-flags tx-metadata --tx-metadata-len 32
firebreak.exe xdp-exec --dry-run
firebreak.exe xdp-exec --dry-run --json --ifindex 2 --bind-flags shared-umem,sg --shared-umem-fd 7 --umem-flags tx-metadata --tx-metadata-len 32
firebreak.exe xdp-exec --dry-run --query-statistics --query-options
firebreak.exe xdp-program --map-fd 7 --map-slots 64 --generation 9
firebreak.exe xdp-program --json --map-fd 7 --map-slots 64 --generation 9
firebreak.exe xdp-program --map-fd 3 --map-slots 8 --output xdp-program.bpf
firebreak.exe xdp-verify
firebreak.exe xdp-verify --json --map-fd 7 --map-slots 64 --generation 9
firebreak.exe xdp-verify --program xdp-program.bpf --expect-map-fd 3 --allow-return pass,drop
firebreak.exe xdp-verify
firebreak.exe xdp-verify --json --map-fd 7 --map-slots 64 --generation 9
firebreak.exe xdp-verify --program xdp-program.bpf --expect-map-fd 3 --allow-return pass,drop
firebreak.exe bpf-info --map-info-hex <176-char HEX> --prog-info-hex <464-char HEX> --pin-map /sys/fs/bpf/fb/map --json
firebreak.exe bpf-info --pin-prog /sys/fs/bpf/fb/prog --get-path /sys/fs/bpf/fb/old
```

The `yaml` dependency is pinned to Blood `v0.0.28` in `package.lock`. On non-Windows hosts install Blood from https://github.com/anomalyco/blood and the platform toolchain per its `docs/`.

## Differential testing

`fixtures/` holds the shared rules, pcaps, and Python-generated expected text:

- `fixtures/rules.yaml` — all v1 predicates (CIDR, port ranges, flags, protocol, actions)
- `fixtures/sample-us.pcap` — 18 packets: DNS, TCP SYN to :443, ACK+PSH, admin-range source, ICMP, RST, ARP, double VLAN, non-first fragment, IPv4 options, truncated TCP, other protocols, IPv6, tiny frame, first-match tie
- `fixtures/sample-ns-be.pcap` — big-endian nanosecond-timestamp pcap
- `fixtures/*.expected.txt` — exact Python `firebreak pcap` text output (LF-normalized)
- `fixtures/*.flows.expected.txt` — exact Python `firebreak flows` text output (LF-normalized)
- `fixtures/*.flows.expected.json` — exact Python `firebreak flows --json` output (LF-normalized)
- `fixtures/*.flows.expected.prom` — exact Python `firebreak flows --prometheus` Prometheus text metrics (LF-normalized)
- `fixtures/*.flows.expected.html` — exact Python `firebreak flows --dashboard` HTML dashboard output with the wall-clock stamp replaced by `at __GENERATED_AT__` (LF-normalized)
- `fixtures/*.flows.expected.otlp.json` — exact Python `firebreak flows --otlp-file` OTLP JSON body with nanosecond timestamps replaced by `__TIME_UNIX_NANO__` (LF-normalized)
- `fixtures/*.expected.json` — exact Python `firebreak pcap --json` output (LF-normalized)
- `fixtures/reload-rules-a.yaml`, `fixtures/reload-rules-b.yaml` — alternate rule sets for `--reload` runs
- `fixtures/*.reload*.expected.txt` / `*.reload*.expected.json` — exact Python `firebreak pcap --reload` text and `--json` output (out-of-order reloads, reload at packet 0, big-endian ns pcap)
- `fixtures/nat-snat.yaml`, `fixtures/nat-dnat.yaml` — NAT rule fixtures matching `SNAT_RULES`/`DNAT_RULES` in `tests/test_nat.py`
- `fixtures/nat-sample.pcap` — SNAT/DNAT forward and reverse traffic, port-pool allocation and exhaustion, idle expiry and port reuse, ICMP, ARP passthrough
- `fixtures/nat-*.expected.txt` / `fixtures/nat-*.expected.json` — exact Python `firebreak nat` text and `--json` output (LF-normalized)
- `fixtures/*.nat.expected.prom` — exact Python `firebreak nat --prometheus` Prometheus text metrics (LF-normalized)
- `fixtures/*.nat.expected.html` — exact Python `firebreak nat --dashboard` HTML dashboard output with the wall-clock stamp replaced by `at __GENERATED_AT__` (LF-normalized)
- `fixtures/*.nat.expected.otlp.json` — exact Python `firebreak nat --otlp-file` OTLP JSON body with nanosecond timestamps replaced by `__TIME_UNIX_NANO__` (LF-normalized)
- `fixtures/signatures.yaml` — content / hex / regex signatures with nocase, severity, description and header predicates
- `fixtures/scan-sample.pcap` — 8 packets exercising TCP (with options) / UDP / ICMP payloads, an empty payload SYN, a non-first fragment and an unparsed ARP frame
- `fixtures/*.scan.expected.txt` — exact Python `firebreak scan --signatures fixtures/signatures.yaml` text output (LF-normalized)
- `fixtures/*.scan.expected.json` — exact Python `firebreak scan --signatures fixtures/signatures.yaml --json` output (LF-normalized)
- `fixtures/scan-sample.alerts.expected.jsonl` — exact Python `firebreak scan --alerts` JSON Lines alert log (LF-normalized)
- `fixtures/stream-sample.pcap` — TCP stream reassembly fixture: in-order split request, reply direction, out-of-order + retransmission + partial overlap on :443, sequence wrap across 2^32, mid-stream anchor with a permanent gap, ignored UDP and unparsed ARP
- `fixtures/*.stream.expected.txt` — exact Python `firebreak stream-scan --signatures fixtures/signatures.yaml` text output (LF-normalized)
- `fixtures/*.stream.expected.prom` — exact Python `firebreak stream-scan --prometheus` Prometheus text metrics (LF-normalized)
- `fixtures/*.stream.expected.html` — exact Python `firebreak stream-scan --dashboard` HTML dashboard output with the wall-clock stamp replaced by `at __GENERATED_AT__` (LF-normalized)
- `fixtures/*.stream.expected.otlp.json` — exact Python `firebreak stream-scan --otlp-file` OTLP JSON body with nanosecond timestamps replaced by `__TIME_UNIX_NANO__` (LF-normalized)
- `fixtures/scan-empty.pcap` — header-only pcap for zero-match scan fixtures
- `fixtures/*.scan.expected.prom` — exact Python `firebreak scan --prometheus` Prometheus text metrics (LF-normalized)
- `fixtures/*.scan.expected.html` — exact Python `firebreak scan --dashboard` HTML dashboard output with the wall-clock stamp replaced by `at __GENERATED_AT__` (LF-normalized)
- `fixtures/*.scan.expected.otlp.json` — exact Python `firebreak scan --otlp-file` OTLP JSON body with nanosecond timestamps replaced by `__TIME_UNIX_NANO__` (LF-normalized)
- `fixtures/*.live*.expected.txt` / `fixtures/*.live*.expected.json` — exact Python `firebreak live-apply` text and `--json` output for the default, batch/backpressure/quarantine and `--reload` cases (LF-normalized)
- `fixtures/*.live*.expected.prom` / `fixtures/*.live*.expected.html` / `fixtures/*.live*.expected.otlp.json` — exact Python `firebreak live-apply --prometheus` / `--dashboard` / `--otlp-file` telemetry exports (LF-normalized, wall-clock stamp replaced by `at __GENERATED_AT__`, timestamps by `__TIME_UNIX_NANO__`)
- `fixtures/rulepack-*.expected.txt` / `fixtures/rulepack-*.expected.json` — exact Python `firebreak rulepack list|show|validate [--json]` output on `examples/rulepacks` (LF-normalized, path separators folded to `/`)
- `fixtures/bench-suite.yaml`, `fixtures/bench-cpu-*.json`, `fixtures/bench-gpu-*.json` — bench-suite manifest and `cpu-reference` / `gpu-classifier` report fixtures (passing, regressing, floor, explicit-batch, auto-batch and engine-swap checks)
- `fixtures/bench-suite.text.expected.txt` / `fixtures/bench-suite.json.expected.json` — exact Python `firebreak bench-suite` text and `--json` output (LF-normalized)
- `fixtures/bench-suite.expected.prom` / `fixtures/bench-suite.expected.html` / `fixtures/bench-suite.expected.otlp.json` — exact Python `firebreak bench-suite --prometheus` / `--dashboard` / `--otlp-file` telemetry exports (LF-normalized, wall-clock stamp replaced by `at __GENERATED_AT__`, timestamps by `__TIME_UNIX_NANO__`)
- `fixtures/xdp-config.{default,shared-txmeta,v1}.text.expected.txt` / `.json.expected.json` — exact Python `firebreak xdp-config` text and `--json` output (LF-normalized)
- `fixtures/xdp-exec.{default,custom,flags,v1,queries}.{text.expected.txt,json.expected.json}` - exact Python `firebreak xdp-exec --dry-run` text and `--json` output (LF-normalized)
- `fixtures/dpdk-rss.{default,seed,caps,key}.{text.expected.txt,json.expected.json}` — exact Python `firebreak dpdk-rss` text and `--json` output (LF-normalized)
- `fixtures/dpdk-stats.{default,plan,snapshot,degraded,down}.{text.expected.txt,json.expected.json}` — exact Python `firebreak dpdk-stats` text and `--json` output (LF-normalized)
- `fixtures/dpdk-plan.{default,full,rss,multi}.{text.expected.txt,json.expected.json}` — exact Python `firebreak dpdk-plan` text and `--json` output (LF-normalized)
- `fixtures/dpdk-exec.{default,full,rss,multi}.{text.expected.txt,json.expected.json}` and `fixtures/dpdk-exec.{rollback-promisc,rollback-start,teardown-close,count-fail}.{json.expected.json,stderr.expected.txt}` - exact Python `firebreak dpdk-exec` success and failure outputs (LF-normalized)
- `fixtures/bpf-program.bpf` — three raw eBPF `exit` instructions (24 bytes) for `bpf-plan --program`
- `fixtures/bpf-plan*.expected.txt` / `fixtures/bpf-plan*.expected.json` — exact Python `firebreak bpf-plan` default, custom and `--program` text and `--json` output (LF-normalized)
- `fixtures/bpf-exec.program16.bin`, `fixtures/bpf-exec.program24.bin` — raw eBPF instruction buffers for `bpf-exec --dry-run`
- `fixtures/bpf-exec.{default,flags,flags-only,wide}.{text.expected.txt,json.expected.json}` — exact Python `firebreak bpf-exec` text and `--json` output (LF-normalized)
- `fixtures/xdp-program.{default,custom,single}.{text.expected.txt,json.expected.json}` — exact Python `firebreak xdp-program` text and `--json` output (LF-normalized)
- `fixtures/xdp-program.bpf` — 184-byte raw verdict program for `--map-fd 3 --map-slots 8 --generation 2`, compared against `--output`
- `fixtures/xdp-verify-*.bpf` — raw programs for `xdp-verify --program`: the map-fd-5 standard verdict program, a map-lookup/stack/branch program with an unreachable tail, an `XDP_TX` exit, an unknown-scalar exit, a context read, and empty/truncated inputs
- `fixtures/xdp-verify-cases.json` — the `firebreak xdp-verify` parity manifest (arguments, exit code and expected stdout/stderr file per case)
- `fixtures/xdp-verify.*.expected` / `fixtures/xdp-verify.*.expected.err` — exact Python `firebreak xdp-verify` text, `--json` and `error:` stderr output for the default/custom/`--allow-return any`/raw-file cases and verification/validation failures
- `fixtures/bpf-map-info*.hex`, `fixtures/bpf-prog-info*.hex` — hex-encoded matching, mismatching and custom `bpf_map_info` / `bpf_prog_info` buffers for `bpf-info`
- `fixtures/bpf-info-*.{text.expected.txt,json.expected.json}` — exact Python `firebreak bpf-info` combined, custom, map-only and pin/get-only text and `--json` output (LF-normalized)
- `fixtures/dpdk-adapter.{default,multi-queue,reload,max-polls,jumbo,long,equals,tx-pressure}.{text.expected.txt,json.expected.json}` — exact Python `firebreak dpdk-adapter` text and `--json` output (LF-normalized)
- `fixtures/gpu-scan-signatures.yaml` — literal-only signature set (content / nocase content / hex / header predicates / overlapping run / long padding literal)
- `fixtures/gpu-scan-sample.pcap` — 16 crafted frames covering header predicate edges, nocase, hex, overlapping runs, VLAN, fragment, IPv6 ethertype and unparsed frames
- `fixtures/gpu-scan-sample.gpu-scan.expected.{txt,json,prom,html,otlp.json}` / `fixtures/gpu-scan-sample.gpu-scan.alerts.expected.jsonl` — exact Python `firebreak scan --engine gpu` outputs (dashboard stamp and OTLP times normalized)
- `fixtures/<pcap>.gpu-scan.expected.{txt,json}` — exact Python `firebreak scan --engine gpu` outputs on `scan-sample.pcap`, `sample-us.pcap`, `sample-ns-be.pcap` and `scan-empty.pcap`
- `fixtures/gpu-scan-regex.expected.err` — exact Python `firebreak scan --engine gpu` regex-signature rejection error (exit 2)

With Blood installed, `python -m pytest tests/test_blood_port.py tests/test_blood_dpdk_plan.py tests/test_blood_bpfexec.py tests/test_blood_xdpexec.py -q` runs `blood check`/`test`/`lint`, builds the binary, and compares its output against the Python oracle. Set `BLOOD_BIN` if `blood` is not on `PATH`.

`--pipeline threaded` output and exports are compared live against the Python reference (no frozen fixture): decisions, key order, ring/live counters and all 44 Prometheus samples match; the four scheduling-dependent values (`producer_waits`, `consumer_waits`, `idle_polls`, `ring_peak_occupancy`) are compared structurally.

The NAT fixtures and expected outputs are generated from the Python reference (`firebreak.nat`) by `blood/parity/make_nat_fixtures.py`; regenerate with `python blood/parity/make_nat_fixtures.py` from the repo root.

`signatures_parity_tests.blood` is generated from the Python reference (`firebreak.signatures`) by `blood/parity/check_signatures_parity.py`; regenerate with `python blood/parity/check_signatures_parity.py` from the repo root.

`fixtures/scan-sample.pcap`, `fixtures/signatures.yaml`, the `*.scan.expected.txt` / `*.scan.expected.json` files and `fixtures/scan-sample.alerts.expected.jsonl` are generated by `blood/parity/make_scan_fixtures.py`; regenerate with `python blood/parity/make_scan_fixtures.py` from the repo root.

`fixtures/stream-sample.pcap` and the `*.stream.expected.txt` files are generated from the Python reference (`firebreak stream-scan`) by `blood/parity/make_stream_fixtures.py`; regenerate with `python blood/parity/make_stream_fixtures.py` from the repo root.

`fixtures/*.stream.expected.prom` are generated from the Python reference (`firebreak.telemetry`) by `blood/parity/make_stream_prom_fixtures.py`; regenerate with `python blood/parity/make_stream_prom_fixtures.py` from the repo root.

`fixtures/*.scan.expected.prom` are generated from the Python reference (`firebreak.telemetry`) by `blood/parity/make_scan_prom_fixtures.py`; regenerate with `python blood/parity/make_scan_prom_fixtures.py` from the repo root.
`fixtures/*.flows.expected.prom`, `*.flows.expected.html` and `*.flows.expected.otlp.json` are generated from the Python reference CLI by `blood/parity/make_flows_telemetry_fixtures.py`; regenerate with `python blood/parity/make_flows_telemetry_fixtures.py` from the repo root.
`fixtures/*.nat.expected.prom`, `*.nat.expected.html` and `*.nat.expected.otlp.json` are generated from the Python reference CLI by `blood/parity/make_nat_telemetry_fixtures.py`; regenerate with `python blood/parity/make_nat_telemetry_fixtures.py` from the repo root.
`fixtures/*.scan.expected.html` and `fixtures/*.scan.expected.otlp.json` are generated from the Python reference CLI by `blood/parity/make_scan_dashboard_fixtures.py`; regenerate with `python blood/parity/make_scan_dashboard_fixtures.py` from the repo root.
`fixtures/*.stream.expected.html` and `fixtures/*.stream.expected.otlp.json` are generated from the Python reference CLI by `blood/parity/make_stream_dashboard_fixtures.py`; regenerate with `python blood/parity/make_stream_dashboard_fixtures.py` from the repo root.
`fixtures/rulepack-*.expected.txt` / `fixtures/rulepack-*.expected.json` are generated by `blood/parity/make_rulepack_fixtures.py`; regenerate with `python blood/parity/make_rulepack_fixtures.py` from the repo root.
`fixtures/*.live*.expected.txt` / `fixtures/*.live*.expected.json` are generated from the Python reference CLI by `blood/parity/make_livepath_fixtures.py`; regenerate with `python blood/parity/make_livepath_fixtures.py` from the repo root.
`fixtures/*.live*.expected.prom`, `*.live*.expected.html` and `*.live*.expected.otlp.json` are generated from the Python reference CLI by `blood/parity/make_live_telemetry_fixtures.py`; regenerate with `python blood/parity/make_live_telemetry_fixtures.py` from the repo root.

`fixtures/bench-suite.*.expected.*` (text, `--json`, Prometheus, dashboard and OTLP exports) are generated from the Python reference (`firebreak bench-suite`) by `blood/parity/make_bench_suite_fixtures.py`; regenerate with `python blood/parity/make_bench_suite_fixtures.py` from the repo root.
`fixtures/bpf-program.bpf` and `fixtures/bpf-plan*.expected.*` are generated from the Python reference ('firebreak bpf-plan') by `blood/parity/make_bpf_plan_fixtures.py`; regenerate with `python blood/parity/make_bpf_plan_fixtures.py` from the repo root.
`fixtures/bpf-exec.program*.bin` and `fixtures/bpf-exec.*.expected.*` are generated from the Python reference (`firebreak bpf-exec`) by `blood/parity/make_bpf_exec_fixtures.py`; regenerate with `python blood/parity/make_bpf_exec_fixtures.py` from the repo root.

`fixtures/dpdk-rss.*.expected.*` are generated from the Python reference (`firebreak dpdk-rss`) by `blood/parity/make_dpdk_rss_fixtures.py`; regenerate with `python blood/parity/make_dpdk_rss_fixtures.py` from the repo root.

`fixtures/dpdk-stats.*.expected.*` are generated from the Python reference (`firebreak dpdk-stats`) by `blood/parity/make_dpdk_stats_fixtures.py`; regenerate with `python blood/parity/make_dpdk_stats_fixtures.py` from the repo root.

`fixtures/dpdk-plan.*.expected.*` are generated from the Python reference (`firebreak dpdk-plan`) by `blood/parity/make_dpdk_plan_fixtures.py`; regenerate with `python blood/parity/make_dpdk_plan_fixtures.py` from the repo root.

`fixtures/dpdk-exec.*.expected.*` are generated from the Python reference (`firebreak dpdk-exec`) by `blood/parity/make_dpdk_exec_fixtures.py`; regenerate with `python blood/parity/make_dpdk_exec_fixtures.py` from the repo root.

`fixtures/xdp-verify-*.bpf` and `fixtures/xdp-verify.*.expected*` (with `fixtures/xdp-verify-cases.json`) are generated from the Python reference (`firebreak xdp-verify` and `firebreak xdp-program`) by `blood/parity/make_xdp_verify_fixtures.py`; regenerate with `python blood/parity/make_xdp_verify_fixtures.py` from the repo root.

`fixtures/xdp-program.*.expected.*` and `fixtures/xdp-program.bpf` are generated from the Python reference (`firebreak xdp-program`) by `blood/parity/make_xdp_program_fixtures.py`; regenerate with `python blood/parity/make_xdp_program_fixtures.py` from the repo root.

`fixtures/bpf-map-info*.hex`, `fixtures/bpf-prog-info*.hex` and `fixtures/bpf-info-*.expected.*` are generated from the Python reference (`firebreak bpf-info`) by `blood/parity/make_bpf_info_fixtures.py`; regenerate with `python blood/parity/make_bpf_info_fixtures.py` from the repo root.

`fixtures/xdp-config.{default,shared-txmeta,v1}.{text.expected.txt,json.expected.json}` are generated from the Python reference CLI by `blood/parity/make_xdp_config_fixtures.py`; regenerate with `python blood/parity/make_xdp_config_fixtures.py` from the repo root.

`fixtures/xdp-exec.{default,custom,flags,v1,queries}.{text.expected.txt,json.expected.json}` are generated from the Python reference CLI by `blood/parity/make_xdp_exec_fixtures.py`; regenerate with `python blood/parity/make_xdp_exec_fixtures.py` from the repo root.

`fixtures/dpdk-adapter.*.expected.*` are generated from the Python reference (`firebreak dpdk-adapter`) by `blood/parity/make_dpdk_adapter_fixtures.py`; regenerate with `python blood/parity/make_dpdk_adapter_fixtures.py` from the repo root.

`fixtures/gpu-scan-*` and `gpu_scan_parity_tests.blood` are generated from the Python reference (`firebreak.gpusignatures` and `firebreak scan --engine gpu` on the RTX 3090) by `blood/parity/make_gpu_scan_fixtures.py`; regenerate with `python blood/parity/make_gpu_scan_fixtures.py`.

Blood's `*_tests.blood` files are pure in-memory tests and embed the same golden fixture, so `blood test` passes without a filesystem or Python.
