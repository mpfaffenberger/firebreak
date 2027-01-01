<div align="center">

# 🔥 FIREBREAK

### The GPU-accelerated firewall / IDS fast path

**Packets in. Verdicts out. Never fail open.**

[![Status](https://img.shields.io/badge/status-pre--alpha-ff4d00?style=for-the-badge)](#status)
[![Tests](https://img.shields.io/badge/tests-1%2C400%2B%20passing-00c853?style=for-the-badge)](#status)
[![GPU](https://img.shields.io/badge/GPU-RTX%203090%20verified-76b900?style=for-the-badge&logo=nvidia&logoColor=white)](#benchmarks)
[![Blood](https://img.shields.io/badge/rewrite-Blood%20in%20progress-ff1744?style=for-the-badge)](https://blood-lang.org)
[![Python](https://img.shields.io/badge/Python-3.12-3776ab?style=for-the-badge&logo=python&logoColor=white)](#quickstart)

**Aura farming, but make it systems engineering.**

</div>

---

## What is Firebreak?

Firebreak is an experimental packet-classification and intrusion-detection engine that moves the hot path onto the GPU: 5-tuple hashing, CIDR/LPM policy lookup, port/flag matching, payload signature scanning, and flow-aware verdicts. The CPU keeps control and I/O; the GPU does the batch work.

It starts with deterministic **pcap replay**, grows into **AF_XDP / DPDK / eBPF live-path models**, and is now being **rewritten in [Blood](https://blood-lang.org)**.

## Why it goes hard

- **GPU batch classifier** — 5-tuple hashing, CIDR/port/flag first-match rules, and CPU ↔ GPU differential tests on a real RTX 3090.
- **Fail-closed by construction** — unknown actions, unparsed frames, missing verdicts, and classifier faults drop. Persistent faults latch into quarantine until reset.
- **Real I/O models** — AF_XDP UMEM/rings, DPDK multi-queue RSS/mbufs, eBPF verdict program + verifier, kernel object-info queries and bpffs pinning, syscall executors, and simulated kernels.
- **Live rule reloads** — stage, activate, roll back, and tag every decision with its policy generation at batch boundaries.
- **Telemetry that ships** — Prometheus, OTLP/HTTP JSON, HTTP `/metrics`, dashboards, and benchmark regression suites.
- **Blood rewrite in progress** — porting the Python reference implementation to Blood, one verified slice at a time.

## Architecture

```mermaid
flowchart LR
    A[pcap replay] --> B[Ingest ring]
    X[AF_XDP] --> B
    D[DPDK] --> B
    B --> C[GPU batch classifier]
    C --> V[Fail-closed LivePath]
    V --> O[pass / drop / mark / log]
    V --> T[Prometheus / OTLP / HTTP dashboard]
    C -. differential oracle .-> R[CPU reference]
```

## Benchmarks

Real numbers from the RTX 3090 host (`Aureole`, NVIDIA GeForce RTX 3090 24 GB, compute capability 8.6, driver 556.12), 4,096-packet synthetic fixture:

| Path | Batch | Throughput | Transfer overhead |
| --- | ---: | ---: | ---: |
| RTX 3090 GPU | 64 | 14,942 pps | 75.1% |
| RTX 3090 GPU | 4,096 | **231,670 pps** | 16.6% |
| CPU reference | — | ~58.8k pps | — |

Small batches are PCIe-bound. Big batches are the whole point.

## Quickstart

```bash
python -m pip install -e ".[dev,gpu]"
python -m firebreak doctor --require-gpu
python -m firebreak pcap --rules rules.yaml trace.pcap
python -m firebreak gpu-classify --rules rules.yaml trace.pcap
python -m firebreak gpu-bench --rules rules.yaml --batch-sizes 64,256,1024,4096 trace.pcap
```

## Status

| Phase | What's there |
| --- | --- |
| 0–1 | CPU reference + GPU batch upload, header parser, classifier, and batch benchmark |
| 2 | Flow table / conntrack, full TCP states, NAT, double-buffered rule reloads |
| 3 | Payload signatures, GPU literal scanner, TCP stream reassembly and scanning |
| 4 | Fail-closed live path, AF_XDP/DPDK models and executors, eBPF verdict program and verifier, adapters |
| 5 | Telemetry (Prometheus / OTLP / HTTP), dashboards, rule packs, benchmark suites, setup doctor |
| Next | **Blood rewrite** — port the Python reference to Blood, slice by slice |

## The Blood rewrite

Firebreak is being rewritten from Python into [Blood](https://blood-lang.org) — a fast, memory-safe, effect-typed language with no GC. The Python implementation stays as the differential oracle while each slice gets ported, tested, and merged.

<<<<<<< HEAD
**Landed:** the Phase 0 core path in [`blood/`](blood/) — v1 YAML rule model/parser, classic pcap reader, Ethernet/VLAN/IPv4/TCP/UDP/ICMP frame parser, CPU first-match classifier, `firebreak pcap` text and `--json` output, and `pcap --reload INDEX=FILE` (text and `--json`) with double-buffered rule generations and per-generation summaries — plus the Phase 1 flow table: FNV-1a flow hashing, TCP connection tracking with idle timeouts, and `firebreak flows` text and `--json` output, and the Phase 2 CPU reference NAT stage (`blood/nat.blood`: SNAT/DNAT YAML rules, stateful mapping table with SNAT port pools and idle expiry, `firebreak nat` text and `--json` output), all verified against the Python reference on the shared fixtures, and the Phase 3 CPU payload signature scanner (`blood/signatures.blood`) verified against `firebreak.signatures`, and payload capture plus the CPU `firebreak scan` CLI (text, `--json` and `--alerts` JSON Lines, with alert output in `blood/alerts.blood`) verified against `python -m firebreak scan`, the CPU `scan --prometheus`, `--dashboard` and `--otlp-file` telemetry exports (`blood/telemetry.blood`) verified against `firebreak.telemetry`, the CPU `stream-scan --prometheus`, `--dashboard` and `--otlp-file` telemetry exports (`blood/telemetry.blood`) verified against `firebreak.telemetry`, the CPU `flows --prometheus`, `--dashboard` and `--otlp-file` telemetry exports (`blood/telemetry.blood`) verified against `firebreak.telemetry`, the CPU `nat --prometheus`, `--dashboard` and `--otlp-file` telemetry exports (`blood/telemetry.blood`) verified against `firebreak.telemetry`, and CPU TCP stream reassembly plus the `firebreak stream-scan` text, `--json` and `--alerts` JSON Lines CLI (`blood/streams.blood`) verified against `python -m firebreak stream-scan`, and the `firebreak rulepack` list/show/validate CLI (`blood/rulepacks.blood`) verified against `python -m firebreak rulepack`, and the `firebreak bench` CPU reference replay benchmark (`blood/bench.blood`) verified against `python -m firebreak bench`, and the `firebreak bench-suite` benchmark regression gate (`blood/benchsuite.blood`: YAML suite manifests, `cpu-reference`/`gpu-classifier` report parsing, threshold and counter evaluation, text, `--json` and Prometheus/dashboard/OTLP telemetry exports) verified against `python -m firebreak bench-suite`, and the fail-closed live path plus CPU `firebreak live-apply` text/`--json` CLI (`blood/livepath.blood`) verified against `python -m firebreak live-apply`, and the `firebreak dpdk-rss` DPDK RSS hash update planner (`blood/dpdkrss.blood`: RSS flag lists, `rte_eth_rss_conf` pack/unpack, seeded and OS-random keys, text and `--json` output) verified against `python -m firebreak dpdk-rss`, and the `firebreak bpf-plan` Linux `bpf()` syscall ABI codecs and XDP load plan (`blood/bpfabi.blood`) verified against `python -m firebreak bpf-plan`, and the AF_XDP UAPI codec layer plus the `firebreak xdp-config` socket setup plan (`blood/xdpabi.blood`) verified against `python -m firebreak xdp-config`, and the `firebreak dpdk-reta` DPDK RSS redirection-table planner (`blood/dpdkreta.blood`: `rte_eth_rss_reta_entry64` codecs, round-robin and smooth weighted RETA builders, per-group masks, text and `--json` output) verified against `python -m firebreak dpdk-reta`, and the `firebreak dpdk-stats` DPDK port statistics and link-status model (`blood/dpdkstats.blood`: 704-byte `rte_eth_stats` and 8-byte `rte_eth_link` codecs, `rte_eth_stats_get`/`reset`/`rte_eth_link_get(_nowait)` read plan, stats deltas with reset detection and the fail-closed `PortHealthMonitor`, text and `--json` output) verified against `python -m firebreak dpdk-stats`, and the `firebreak dpdk-plan` DPDK EAL/mempool/port bring-up planner (`blood/dpdkinit.blood`: EAL argv and validation, mempool sizing, offload/RSS flag lists, ordered `rte_eal_init` to `rte_eth_dev_start` steps, text and `--json` output) verified against `python -m firebreak dpdk-plan`, and the `firebreak bpf-exec --dry-run` XDP load description (`blood/bpfexec.blood`: `bpf_attr` sizes, slot mask, license/instruction buffer sizes, `fd_flow`, ordered `BPF_MAP_CREATE`/`BPF_PROG_LOAD`/`BPF_LINK_CREATE` syscall preview, text and `--json` output, with real `bpf()` execution still Python-only) verified against `python -m firebreak bpf-exec --dry-run`, and the CPU `live-apply --prometheus`, `--dashboard` and `--otlp-file` telemetry exports (`blood/telemetry.blood`) verified against `firebreak.telemetry`, and the `firebreak xdp-program` eBPF XDP verdict program builder (`blood/xdpprogram.blood`: 8-byte instruction codecs, label-resolving assembler, disassembler, deterministic 23-instruction verdict program and raw `--output` bytes, text and `--json` output) verified against `python -m firebreak xdp-program`, and the CPU ingress ring pump plus the `firebreak ingest` text/`--json` CLI and Prometheus/dashboard/OTLP telemetry exports (`blood/ingest.blood`, `blood/telemetry.blood`) verified against `python -m firebreak ingest`, and the `firebreak bpf-info` BPF object identity and bpffs pinning dry-run planner (`blood/bpfinfo.blood`: `bpf_map_info`/`bpf_prog_info` codecs, hex parsers, fail-closed verdict identity checks, pin path validation, ordered pin/get call plan, text and `--json` output) verified against `python -m firebreak bpf-info`, and the `firebreak xdp-exec --dry-run` AF_XDP socket setup description (`blood/xdpexec.blood`: `describe_xdp_socket` ordered `setsockopt`/ring `mmap`/bind sequence with `umem.allocated` and optional `XDP_STATISTICS`/`XDP_OPTIONS` queries, text and `--json` output, with real AF_XDP syscalls still Python-only) verified against `python -m firebreak xdp-exec --dry-run`, and the `firebreak xdp-verify` static eBPF XDP verifier (`blood/xdpverify.blood`: register/stack abstract state with branch joins, 32/64-bit ALU folding, forward-jump and null-pointer narrowing, context/stack/map-value bounds and alignment checks, map-lookup helper checks, `allowed_returns` / `expect_map_fd` contracts, `XdpVerifyResult` summary and text/`--json` output) verified against `python -m firebreak xdp-verify`, and the `firebreak xdp-load --dry-run` XDP verdict program load planner (`blood/xdpload.blood`: verdict template + `BpfXdpLoadPlan`, inserted map-fd patch fd-flow step, disassembly, `map_fd_patch` record, optional verifier summary, text and `--json` output, with live `bpf()` loading still Python-only) verified against `python -m firebreak xdp-load --dry-run`, and the offline XDP verdict map and fail-closed action shim plus the `firebreak xdp-apply` CPU replay CLI with Prometheus/dashboard/OTLP exports (`blood/xdpaction.blood`, `blood/telemetry.blood`) verified against `python -m firebreak xdp-apply`, and the AF_XDP ring buffer view plus `poll()`/`pollfd` codecs (`blood/xdpring.blood`: `XdpRingBuffer` desc/addr rings over mapped byte buffers, le32 producer/consumer and optional flags at `XDP_MMAP_OFFSETS`, reserve/write/submit/peek/read/release with wraparound and stats, plus `pack_pollfd`/`unpack_pollfd`/`poll_flag_names`/`XdpPollResult`) with a Python oracle transcript fixture and in-memory Blood tests. See [docs/blood-rewrite.md](docs/blood-rewrite.md) for scope, parity notes and the next slices.
=======
**Landed:** the Phase 0 core path in [`blood/`](blood/) — v1 YAML rule model/parser, classic pcap reader, Ethernet/VLAN/IPv4/TCP/UDP/ICMP frame parser, CPU first-match classifier, `firebreak pcap` text and `--json` output, and `pcap --reload INDEX=FILE` (text and `--json`) with double-buffered rule generations and per-generation summaries — plus the Phase 1 flow table: FNV-1a flow hashing, TCP connection tracking with idle timeouts, and `firebreak flows` text and `--json` output, and the Phase 2 CPU reference NAT stage (`blood/nat.blood`: SNAT/DNAT YAML rules, stateful mapping table with SNAT port pools and idle expiry, `firebreak nat` text and `--json` output), all verified against the Python reference on the shared fixtures, and the Phase 3 CPU payload signature scanner (`blood/signatures.blood`) verified against `firebreak.signatures`, and payload capture plus the CPU `firebreak scan` CLI (text, `--json` and `--alerts` JSON Lines, with alert output in `blood/alerts.blood`) verified against `python -m firebreak scan`, the CPU `scan --prometheus`, `--dashboard` and `--otlp-file` telemetry exports (`blood/telemetry.blood`) verified against `firebreak.telemetry`, the CPU `stream-scan --prometheus`, `--dashboard` and `--otlp-file` telemetry exports (`blood/telemetry.blood`) verified against `firebreak.telemetry`, the CPU `flows --prometheus`, `--dashboard` and `--otlp-file` telemetry exports (`blood/telemetry.blood`) verified against `firebreak.telemetry`, the CPU `nat --prometheus`, `--dashboard` and `--otlp-file` telemetry exports (`blood/telemetry.blood`) verified against `firebreak.telemetry`, and CPU TCP stream reassembly plus the `firebreak stream-scan` text, `--json` and `--alerts` JSON Lines CLI (`blood/streams.blood`) verified against `python -m firebreak stream-scan`, and the `firebreak rulepack` list/show/validate CLI (`blood/rulepacks.blood`) verified against `python -m firebreak rulepack`, and the `firebreak bench` CPU reference replay benchmark (`blood/bench.blood`) verified against `python -m firebreak bench`, and the `firebreak bench-suite` benchmark regression gate (`blood/benchsuite.blood`: YAML suite manifests, `cpu-reference`/`gpu-classifier` report parsing, threshold and counter evaluation, text, `--json` and Prometheus/dashboard/OTLP telemetry exports) verified against `python -m firebreak bench-suite`, and the fail-closed live path plus CPU `firebreak live-apply` text/`--json` CLI (`blood/livepath.blood`) verified against `python -m firebreak live-apply`, and the `firebreak dpdk-rss` DPDK RSS hash update planner (`blood/dpdkrss.blood`: RSS flag lists, `rte_eth_rss_conf` pack/unpack, seeded and OS-random keys, text and `--json` output) verified against `python -m firebreak dpdk-rss`, and the `firebreak bpf-plan` Linux `bpf()` syscall ABI codecs and XDP load plan (`blood/bpfabi.blood`) verified against `python -m firebreak bpf-plan`, and the AF_XDP UAPI codec layer plus the `firebreak xdp-config` socket setup plan (`blood/xdpabi.blood`) verified against `python -m firebreak xdp-config`, and the `firebreak dpdk-reta` DPDK RSS redirection-table planner (`blood/dpdkreta.blood`: `rte_eth_rss_reta_entry64` codecs, round-robin and smooth weighted RETA builders, per-group masks, text and `--json` output) verified against `python -m firebreak dpdk-reta`, and the `firebreak dpdk-stats` DPDK port statistics and link-status model (`blood/dpdkstats.blood`: 704-byte `rte_eth_stats` and 8-byte `rte_eth_link` codecs, `rte_eth_stats_get`/`reset`/`rte_eth_link_get(_nowait)` read plan, stats deltas with reset detection and the fail-closed `PortHealthMonitor`, text and `--json` output) verified against `python -m firebreak dpdk-stats`, and the `firebreak dpdk-plan` DPDK EAL/mempool/port bring-up planner (`blood/dpdkinit.blood`: EAL argv and validation, mempool sizing, offload/RSS flag lists, ordered `rte_eal_init` to `rte_eth_dev_start` steps, text and `--json` output) verified against `python -m firebreak dpdk-plan`, and the `firebreak bpf-exec --dry-run` XDP load description (`blood/bpfexec.blood`: `bpf_attr` sizes, slot mask, license/instruction buffer sizes, `fd_flow`, ordered `BPF_MAP_CREATE`/`BPF_PROG_LOAD`/`BPF_LINK_CREATE` syscall preview, text and `--json` output, with real `bpf()` execution still Python-only) verified against `python -m firebreak bpf-exec --dry-run`, and the CPU `live-apply --prometheus`, `--dashboard` and `--otlp-file` telemetry exports (`blood/telemetry.blood`) verified against `firebreak.telemetry`, and the `firebreak xdp-program` eBPF XDP verdict program builder (`blood/xdpprogram.blood`: 8-byte instruction codecs, label-resolving assembler, disassembler, deterministic 23-instruction verdict program and raw `--output` bytes, text and `--json` output) verified against `python -m firebreak xdp-program`, and the CPU ingress ring pump plus the `firebreak ingest` text/`--json` CLI and Prometheus/dashboard/OTLP telemetry exports (`blood/ingest.blood`, `blood/telemetry.blood`) verified against `python -m firebreak ingest`, and the `firebreak bpf-info` BPF object identity and bpffs pinning dry-run planner (`blood/bpfinfo.blood`: `bpf_map_info`/`bpf_prog_info` codecs, hex parsers, fail-closed verdict identity checks, pin path validation, ordered pin/get call plan, text and `--json` output) verified against `python -m firebreak bpf-info`, and the `firebreak xdp-exec --dry-run` AF_XDP socket setup description (`blood/xdpexec.blood`: `describe_xdp_socket` ordered `setsockopt`/ring `mmap`/bind sequence with `umem.allocated` and optional `XDP_STATISTICS`/`XDP_OPTIONS` queries, text and `--json` output, with real AF_XDP syscalls still Python-only) verified against `python -m firebreak xdp-exec --dry-run`, and the `firebreak xdp-verify` static eBPF XDP verifier (`blood/xdpverify.blood`: register/stack abstract state with branch joins, 32/64-bit ALU folding, forward-jump and null-pointer narrowing, context/stack/map-value bounds and alignment checks, map-lookup helper checks, `allowed_returns` / `expect_map_fd` contracts, `XdpVerifyResult` summary and text/`--json` output) verified against `python -m firebreak xdp-verify`, and the `firebreak xdp-load --dry-run` XDP verdict program load planner (`blood/xdpload.blood`: verdict template + `BpfXdpLoadPlan`, inserted map-fd patch fd-flow step, disassembly, `map_fd_patch` record, optional verifier summary, text and `--json` output, with live `bpf()` loading still Python-only) verified against `python -m firebreak xdp-load --dry-run`, and the `firebreak dpdk-exec` DPDK bring-up executor (`blood/dpdkexec.blood`: simulated ethdev runtime with capability checks and per-operation fault injection, rollback/teardown session with aggregated errors, text and `--json` output, with the `dpdkqueue`-backed burst data plane still Python-only) verified against `python -m firebreak dpdk-exec`. See [docs/blood-rewrite.md](docs/blood-rewrite.md) for scope, parity notes and the next slices.
>>>>>>> 3dca7ad (blood: port DPDK bring-up executor and dpdk-exec CLI (firebreak.dpdkexec))

## Docs

- [Architecture](docs/architecture.md) · [Roadmap](docs/roadmap.md) · [Rule format](docs/rule-format.md)
- [Blood rewrite](docs/blood-rewrite.md)
- [Live path](docs/live-path.md) · [AF_XDP](docs/xdp.md) · [DPDK](docs/dpdk.md)
- [Telemetry](docs/telemetry.md) · [Benchmark suite](docs/bench-suite.md) · [Setup](docs/setup.md)
- [GPU environment](docs/gpu-environment.md) · [Rule packs](docs/rule-packs.md)
- [BPF object info and pinning](docs/bpf-info.md) · [eBPF verdict program](docs/xdp-program.md)

## Design principles

1. Reference CPU implementation first; GPU results must match it bit-for-bit.
2. Live paths fail closed, never open.
3. PCIe transfer and batch size are first-class performance metrics.
4. No fake benchmarks, no fake badges, no production-router claims until measured.
5. Every layer ships with tests, docs, and a demo.

## License

TBD.
