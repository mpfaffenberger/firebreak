# AF_XDP multi-buffer frames (`XDP_USE_SG` / `XDP_PKT_CONTD`)

`firebreak.xdppump` and `firebreak.xdpadapter` model the Linux AF_XDP
multi-buffer (scatter-gather) data path. A frame can span several UMEM chunks,
so it is no longer limited to one chunk and can carry jumbo or otherwise
chunk-sized payloads through the simulated kernel, the ring pump, the live
adapter, and the `xdp-adapter` CLI.

## Semantics

- A socket plan opts in with `XDP_USE_SG` in `bind_flags`. Without that flag
the pump keeps the single-buffer behavior and fails closed on descriptors
carrying continuation options.
- An RX or TX descriptor with `XDP_PKT_CONTD` in `options` says the frame
continues in the next descriptor. Every descriptor of a frame except the last
sets the bit; the last descriptor has it clear. Other option bits are not
accepted on RX descriptors.
- Each descriptor still names its own UMEM chunk `(addr, length)`. FILL and
COMPLETION ring traffic remains per chunk: the kernel takes one FILL address
per descriptor, and TX completion posts one address per transmitted chunk.
- A multi-buffer TX frame is reserved atomically: if the TX ring lacks room for
the whole chain, no descriptor is written and chunk ownership is unchanged so
the caller can recycle completions and retry once, then fail closed.

## Ring pump

`XdpRxFrame` now carries `segments: tuple[XdpRxSegment, ...]` (or exposes a
single implicit segment through `all_segments`), `segment_count`, and
`chunk_addrs()`. Its existing fields stay compatible: `addr` is the first
chunk's address, `length` is the total frame length, `options` are the first
descriptor's options, and `data` is the concatenated payload. `to_dict()` adds
`segment_count` and a `segments` list.

`XdpRingPump.consume_rx(max_frames)` counts frames, not descriptors. It peeks
one descriptor at a time, validates options/length/address/ownership, groups a
continuation chain until the final descriptor, and stops after `max_frames`
complete frames so extra descriptors stay on the RX ring. A chain whose last
available descriptor still sets `XDP_PKT_CONTD`, an unknown option bit, a
duplicate chunk, or a chunk not owned by `fill` raises `ValueError`, discards
the peeked descriptors, and leaves chunks out of the free pool (fail closed).

New TX methods:

- `transmit_chunks([(addr, length), ...])` queues one single- or multi-chunk
  frame, writes `XDP_PKT_CONTD` on all but the last descriptor, and returns
  `False` without side effects when the TX ring is too small for the chain.
- `transmit_frame(frame)` is the shorthand for an `XdpRxFrame`.
- `release_chunks([addr, ...])` validates every address before freeing any, so
  a bad address leaves chunk ownership untouched.

`transmit(addr, length, options=0)` stays the raw single-descriptor call; it
writes `options` verbatim and counts one descriptor/frame, so callers using
multi-buffer TX should prefer `transmit_chunks`/`transmit_frame`.

New counters: `use_sg`, `rx_frames`, `rx_segmented_frames`, `tx_frames`,
`tx_descriptors`, and `tx_segmented_frames`. `rx_consumed` and `tx_submitted`
continue to count descriptors, so `rx_consumed == rx_frames` only for
single-buffer traffic.

## Simulated kernel

`SimulatedXdpKernel(plan, frames, *, offsets=None, segment_bytes=None)` accepts
`segment_bytes` from 1 through `chunk_size` and requires `XDP_USE_SG`. It
splits each pending frame into consecutive chunks of at most `segment_bytes`
(or the whole chunk when unset, which keeps the old single-buffer behavior and
rejects oversized frames), sets `XDP_PKT_CONTD` on all but the last RX
descriptor, and only delivers a frame when enough FILL addresses and RX ring
slots are available for the whole chain. On TX it reassembles consecutive
`XDP_PKT_CONTD` descriptors into one captured payload, queues a completion per
descriptor, and raises `ValueError` on an incomplete chain or a continuation
descriptor without `XDP_USE_SG`.

The kernel validates that a frame needs no more UMEM chunks than the plan has,
and no more RX descriptors than `rx_ring_size`. Stats add `segment_bytes`,
`rx_segments_delivered`, `segmented_frames`, and `tx_segmented_frames`.

## Adapter and CLI

`XdpPumpSource` tracks each frame's `((addr, length), ...)` segment list in
flight and reports `segments_received` and `segmented_frames`; `XdpPumpSink`
transmits or releases every segment of the frame, keeping the single-chunk path
through `pump.transmit` so existing pump subclasses keep working. Its metrics
add `adapter_segmented_frames`.

```
firebreak xdp-adapter --rules rules.yaml --segment-bytes 512 trace.pcap
```

`--segment-bytes N` sets `XDP_USE_SG` in the plan and splits RX frames into at
most `N` bytes per UMEM chunk; without it the CLI keeps single-buffer plans.
The JSON document adds `segment_bytes`, and text output prints a `Segments: ...`
line when multi-buffer mode is active or segmented frames were seen. Telemetry
exports the new segment/frame counters (see [telemetry.md](telemetry.md)).

## Tests

- `tests/test_xdppump.py` covers multi-buffer RX grouping and TX chains over
  real simulated UMEM/rings, atomic TX backpressure, extra chains left on the
  RX ring, invalid options/chains/ownership, and release validation.
- `tests/test_xdpsim.py` covers kernel `segment_bytes` validation, chunk-boundary
  splitting of jumbo frames, TX reassembly, bad chain errors, and the
  `xdp-adapter --segment-bytes` CLI text/JSON/prometheus/error paths.
- `tests/test_xdpadapter.py` runs multi-buffer frames through the adapter loop
  and verdict shim and checks chunk accounting against the reference model.
- `tests/test_gpu_xdpadapter.py` runs the same multi-buffer adapter and CLI
  flows on the RTX 3090 with `GpuBatchClassifier`, comparing decisions and all
  source/sink/pump/kernel counters with the CPU reference.

## Out of scope

Multi-queue AF_XDP shared UMEM, `XDP_TX_METADATA` payload parsing/checksum
offload semantics, and a live Linux kernel/NIC path remain follow-ups.
