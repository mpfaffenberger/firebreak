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

Design phase. The first milestone is an offline `firebreak pcap` engine: parse a small rule file, replay a pcap, and emit per-packet verdicts and per-rule counters.

## Repository guide

- [Architecture](docs/architecture.md) — control plane, data plane, safety, and benchmark plan.
- [Roadmap](docs/roadmap.md) — phases and first tasks.

## Development target

- GPU test host: Windows `Aureole` with NVIDIA GeForce RTX 3090 (24 GB, compute capability 8.6, driver 556.12).
- Start with a CPU reference implementation so GPU kernels can be checked against exact expected outputs.

## Principles

1. Reference CPU implementation first; GPU results must match it exactly.
2. Live paths fail closed, never open.
3. PCIe transfer and batch size are first-class performance metrics.
4. Correctness before speed: fixtures, edge cases, and differential tests.
5. No production-router claims until measured.

## License

TBD.
