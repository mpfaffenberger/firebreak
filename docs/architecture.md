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

### IDS path

- Later: regex/signature sets, payload scanning, flow-level alerts.
- Start with header classification; add payload matching only after the reward model and memory layout are understood.

## Data flow

### Offline replay

`pcap → batch reader → pinned host buffer → GPU classifier → verdict stream → summary/counters`

### Live path (later)

`NIC ring (AF_XDP/DPDK) → batch → GPU classifier → verdict → accept/drop/mark`

## Benchmarks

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

No decisions frozen yet. Add entries here as the project commits to choices.
