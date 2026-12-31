# AF_XDP ingestion model: UMEM and descriptor rings (Phase 4)

Phase 4's next unchecked item is AF_XDP or DPDK ingestion. A real AF_XDP
socket adapter has to manage a user memory area (UMEM) and four descriptor
rings, and most AF_XDP bugs live in that index math and chunk ownership rather
than in classification. `firebreak.xdp` models those pieces in
platform-independent Python so the rules can be tested offline on the same CPU
reference and RTX 3090 GPU engines as the rest of the project.

This is a reference model, not a Linux AF_XDP socket: it makes no
`AF_XDP`/`XDP` syscalls, needs no privileges or XDP-capable NIC, and has no
zero-copy mapping. Real socket adapters and real eBPF/XDP program integration
remain open; the kernel verdict-application boundary (verdict map + XDP
action shim) is modelled in [xdp-actions.md](xdp-actions.md) and can be
wired into the pump as an opt-in verdict shim path
(`xdp-replay --verdict-map-slots N`). See [Follow-ups](#follow-ups).

## UMEM chunks

`Umem(chunk_size=2048, chunk_count=256)` is the fixed-size chunk storage
registered with a socket. Chunk `i` has address `i * chunk_size`, which is the
`addr` field a ring descriptor carries (`struct xdp_desc` in AF_XDP is
`{u64 addr; u32 len; u32 options;}`; here it is `XdpDescriptor(addr, length,
options)`).

- `alloc()` returns a chunk address or `None` when the pool is empty and
  increments `alloc_failures`.
- `free(addr)` returns an allocated chunk; freeing an unallocated chunk or
  using a non-boundary address raises `ValueError`.
- `write(addr, payload)` / `read(addr, length)` copy bytes for an allocated
  chunk; a payload larger than `chunk_size` raises `ValueError`.
- `stats()` exposes `in_use`, `free_chunks`, `allocated`, `freed`, and
  `alloc_failures`.

## Ring semantics

`XdpRing(size, name)` is a single-producer/single-consumer descriptor ring
with the AF_XDP producer/consumer index rules:

- Indexes are free-running counters; entry `i` lives in slot
  `i & (size - 1)`, so `size` must be a power of two (`ValueError` otherwise).
- Producer: `reserve(count)` returns the start index or `None` when fewer than
  `count` slots are free (incrementing `reserve_failures`, AF_XDP's `ENOBUFS`);
  `write(start, entries)` fills the reservation; `submit(count)` publishes it.
  One reservation must be published before the next `reserve`.
- Consumer: `peek(max_count)` reserves up to `max_count` published entries and
  returns `(start, count)`; `read(start, count)` reads peeked entries;
  `release(count)` returns the slots to the producer.
- `push(entries)` and `pop(max_count)` combine those steps. `stats()` reports
  `producer`, `consumer`, `available` (published, not peeked), `free`
  (reservable), counters, and `reserve_failures`.

## Socket rings and ownership

`XdpSocket(chunk_size=2048, chunk_count=256, rx_ring_size=64,
 tx_ring_size=64)` pairs a `Umem` with the four AF_XDP rings. As in libbpf's
`xsk_socket_config`, `fill` and `rx` are sized by `rx_ring_size`; `tx` and
`completion` by `tx_ring_size`.

| Ring | Producer | Consumer | Entry |
| --- | --- | --- | --- |
| `fill` | userspace `provide_fill` | peer `kernel_take_fill` | UMEM chunk address |
| `rx` | peer `kernel_push_rx` | userspace `consume_rx` | `XdpDescriptor` |
| `tx` | userspace `transmit` | peer `kernel_take_tx` | `XdpDescriptor` |
| `completion` | peer `kernel_push_completion` | userspace `recycle_completions` | completed chunk address |

A chunk moves through the socket like this:

1. Userspace allocates a chunk and posts its address on FILL
   (`provide_fill(count)` returns how many were posted, limited by free FILL
   slots and free chunks).
2. The peer takes a FILL address, writes the packet into the chunk, and posts
   an RX descriptor with the payload length.
3. `XdpSource` consumes RX descriptors, copies the payload into a `RawFrame`,
   and records the chunk address/length for that frame index until the verdict
   arrives.
4. A `pass` verdict queues a TX descriptor; the peer consumes it, reads the
   transmitted payload, and posts the chunk address on COMPLETION, where
   `recycle_completions()` frees it back to the UMEM pool. A `drop` verdict
   frees the chunk immediately.

`XdpPeer(socket, frames, capture_tx=False)` is the simulated kernel/NIC side.
It keeps offered `RawFrame` metadata (index, timestamps) keyed by chunk address
so `XdpSource` can rebuild the original frame; a real adapter would take that
metadata from the driver or supply its own. If no metadata is stored,
`XdpSource` builds a synthetic frame (incrementing index, zero timestamps) and
counts it in `xdp_synthetic_metadata`. Frames larger than `chunk_size` are
rejected by `offer` with `ValueError`.

## Ingest adapter and fail-closed sink

`XdpSource(socket, peer)` implements `firebreak.ingest.FrameSource`. Each
`receive(max_frames)` call pumps the model first: recycle completions, poll TX
(the peer posts completions), recycle again, post free chunks to FILL, deliver
pending frames to RX. It then consumes up to `max_frames` RX descriptors,
rebuilds `RawFrame`s, and rejects duplicate in-flight frame indexes with
`ValueError`. `exhausted` is true once the peer has no pending frames and RX
is empty. When the chunk pool is temporarily held by in-flight frames,
`receive` returns `[]` while not exhausted; `IngestLoop.run` then stops and can
be called again after the live path drains.

`XdpVerdictSink(source)` implements `firebreak.ingest.VerdictSink`:

- `pass`: queue the frame on TX for reinjection.
- `drop`: free the chunk immediately.
- TX ring full: backpressure first. The sink drains queued TX descriptors,
  recycles their completions, and retries the transmit (like `IngestLoop`
  draining `LivePath` on submit backpressure).
- Still full: fail closed. The chunk is freed and the decision is counted in
  `tx_full_drops`; it is never transmitted.
- Decisions whose frame index is not in flight are counted in
  `unmatched_decisions` and closed. `xdp_logged`/`xdp_marked` count decisions
  carrying the log/mark flags.

With a `verdict_path` (`firebreak.xdpaction.VerdictShimPath`), each matched
decision is first published into an XDP verdict map and applied through the
kernel-side action shim, and enforcement follows the shim's `XDP_PASS` /
`XDP_DROP` result instead of the raw decision. A shim fail-closed result
(missing, stale, or mismatched entry, or a non-pass/drop action) drops the
frame with the log flag and is counted in `xdp_verdict_fail_closed_drops` and
the matching reason counter; decisions with unknown actions are published
fail-closed (counted in `xdp_verdict_invalid_decisions`) and unmatched
decisions are counted without being published. Because the path publishes and
applies one decision at a time, any slot count is safe: a frame that reuses
an earlier frame's slot only bumps `xdp_verdict_map_overwrites`.

`pump_xdp(loop, source)` drives `IngestLoop.run()` until the source is
exhausted (repeating after temporary chunk starvation), then drains the TX
ring and recycles completions so every transmitted chunk returns to the UMEM
pool. Chunks posted on FILL stay allocated for the next receive; the invariant
after shutdown is `umem.in_use == fill.available` and
`umem.in_use + umem.free_chunks == chunk_count`.

## CLI

```
firebreak xdp-replay --rules RULES.yaml [--engine cpu|gpu] [--batch-size N]
    [--ring-capacity N] [--max-inflight N] [--quarantine-after N]
    [--chunk-size N] [--chunks N] [--verdict-map-slots N]
    [--rx-ring-size N] [--tx-ring-size N] [--threads N] [--json]
    [--serve [HOST:]PORT [--serve-seconds N]] PCAP
```

Defaults: `--engine cpu`, `--batch-size 256`, `--ring-capacity 1024`,
`--max-inflight 4`, `--quarantine-after` disabled, `--chunk-size 2048`,
`--chunks 256`, `--rx-ring-size 64`,
`--tx-ring-size 64`, `--threads 256`, `--verdict-map-slots` disabled. Ring
sizes must be powers of two; ring sizes, chunk size, and chunk count must be
positive. The CLI loads the pcap
into an `XdpPeer`, runs `XdpSource -> IngestRing -> LivePath ->
XdpVerdictSink`, and prints the same decision lines and live metrics as
`firebreak live-apply`, the ingest ring line, then an XDP line:

```
XDP: 5 received, 3 transmitted, 2 dropped, 0 tx-full drops, 3 completions recycled, 4 of 8 x 256-byte chunks in use
```

With `--verdict-map-slots N`, decisions also pass through the verdict map and
action shim and a second summary line is printed after the XDP line:

```
Verdict shim: 256 slots, 5 published, 0 overwrites, 0 invalid decisions, 0 fail-closed drops (0 missing, 0 stale, 0 mismatched, 0 invalid actions)
```

With `--json`, one document is printed with `engine`, `gpu`, `pcap`, `rules`,
`batch_size`, every XDP metric, every ingest metric, every live-path metric,
and `decisions` (the CPU and GPU engines share the same decision schema, with
`generation` only on GPU decisions). With `--engine gpu`, a `GPU: <device>`
line is printed and the JSON `engine` is `gpu-live`.

The pipeline metric samples can also be served over HTTP with `--serve [HOST:]PORT`
(and `--serve-seconds N`), using the same `/metrics`, `/`, and `/healthz` routes as
`live-apply --serve`; see [telemetry.md](telemetry.md).

Exit codes: `0` success, `1` file I/O error, `2` invalid rules, invalid pcap,
invalid ring/chunk settings, a frame larger than the UMEM chunk, GPU
unavailable, or usage error.

## Metrics

`xdp_metrics(socket, peer, source, sink)` flattens the model counters:

| Key | Meaning |
| --- | --- |
| `xdp_chunk_size`, `xdp_chunk_count` | UMEM configuration |
| `xdp_fill_ring_size`, `xdp_rx_ring_size`, `xdp_tx_ring_size`, `xdp_completion_ring_size` | Ring sizes |
| `xdp_frames_received` | Frames received by `XdpSource` |
| `xdp_frames_in_flight` | Received frames still awaiting a verdict |
| `xdp_synthetic_metadata` | Frames rebuilt without peer metadata |
| `xdp_umem_chunks_in_use`, `xdp_umem_free_chunks` | Current chunk ownership |
| `xdp_umem_allocated`, `xdp_umem_freed` | Chunk allocations/frees |
| `xdp_umem_alloc_failures` | `Umem.alloc()` calls with an empty pool |
| `xdp_fill_posted` | Addresses posted on FILL |
| `xdp_rx_consumed` | RX descriptors consumed |
| `xdp_tx_submitted` | TX descriptors submitted |
| `xdp_completions_recycled` | Completion addresses freed |
| `xdp_fill_reserve_failures`, `xdp_rx_reserve_failures`, `xdp_tx_reserve_failures`, `xdp_completion_reserve_failures` | Full-ring reserve failures per ring |
| `xdp_peer_offered`, `xdp_peer_delivered`, `xdp_peer_pending` | Frames offered/delivered/pending in the peer |
| `xdp_peer_tx_consumed`, `xdp_peer_tx_bytes` | TX descriptors the peer consumed and their payload bytes |
| `xdp_peer_completions_posted`, `xdp_peer_pending_completions` | Completion entries posted/waiting |
| `xdp_enforced_passed`, `xdp_enforced_dropped` | Frames queued on TX / chunks freed on drop |
| `xdp_tx_full_drops` | Passed frames dropped because TX stayed full after backpressure |
| `xdp_unmatched_decisions` | Decisions with no in-flight chunk |
| `xdp_logged`, `xdp_marked` | Decisions carrying log/mark flags |
| `xdp_verdict_map_slots`, `xdp_verdict_map_overwrites`, `xdp_verdict_published` | Verdict shim path map configuration and publish counters (slots 0 when disabled) |
| `xdp_verdict_invalid_decisions` | Decisions with an unknown enforcement action mapped fail-closed |
| `xdp_verdict_fail_closed_drops` | Frames the verdict shim dropped fail-closed (sum of the next four) |
| `xdp_verdict_missing_verdicts`, `xdp_verdict_stale_verdicts`, `xdp_verdict_mismatched_verdicts`, `xdp_verdict_invalid_actions` | Fail-closed drop reasons of the verdict shim path |

## Verification

- `tests/test_xdp.py` covers ring index math and wraparound, reserve failures
  and validation, UMEM alloc/free bounds, socket ring round trips, peer
  capacity limits, TX-full backpressure and fail-closed fallback, unmatched
  decisions, chunk starvation with repeated `pump_xdp` runs, and the full
  pipeline against `run_live` on the CPU reference, verdict shim path parity
  with the direct sink, small-map overwrites, every shim fail-closed reason,
  invalid/unmatched decisions, and CLI text/JSON/validation paths including
  `--verdict-map-slots`.
- `tests/test_gpu_xdp.py` runs the same pipeline and `firebreak xdp-replay
  --engine gpu` on the NVIDIA GeForce RTX 3090 and compares decisions, live
  metrics, XDP counters, and transmitted payloads with the CPU reference,
  including the verdict shim path (`--verdict-map-slots`).

`firebreak xdp-replay` accepts `--prometheus FILE`, `--dashboard FILE`, and
`--otlp-file FILE` to export the live-path, ingest, and `xdp_model_metrics`
families (see [telemetry.md](telemetry.md)); `tests/test_telemetry_pipeline.py`
and `tests/test_gpu_pipeline_export.py` cover the exports on the CPU
reference and the RTX 3090.

## Follow-ups

- A real AF_XDP socket adapter on a Linux host: create the socket, register
  UMEM, `mmap` the four rings, and drive `XdpSource`/`XdpVerdictSink` from
  `poll()`/`recvfrom()` instead of `XdpPeer`. The UAPI structure codecs,
  validated socket setup plan, and kernel-layout ring view for that adapter
  are in `firebreak.xdpabi` / [xdp-abi.md](xdp-abi.md).
- Kernel verdict application (XDP action shim or AF_XDP TX) and zero-copy
  UMEM sharing; the XDP verdict map and action shim reference model is in
  `firebreak.xdpaction` / [xdp-actions.md](xdp-actions.md) and the sink can
  route decisions through it with `--verdict-map-slots`, but real BPF/XDP
  program attachment remains open.
- A real DPDK adapter on a Linux host; the DPDK mbuf/ring ownership rules
  are now modelled in `firebreak.dpdk` (see [dpdk.md](dpdk.md)).
- Threaded producer/consumer execution is in `firebreak.threaded` /
  `firebreak ingest --pipeline threaded` (see
  [threaded-ingest.md](threaded-ingest.md)); feeding `XdpSource` from a
  threaded pipeline stays compatible with the same `FrameSource` contract.
- Jumbo frames via larger `--chunk-size`.
