# AF_XDP ring packet pump

`firebreak.xdppump` is the userspace packet pump loop over the kernel-mapped
AF_XDP rings (Phase 4). It sits on the Linux socket session from
`firebreak.xdpexec` and the `poll()`/`sendto()` wakeup layer from
`firebreak.xdpio`, and is the syscall-facing counterpart of the
`firebreak.xdp` reference model: the same FILL/RX/TX/COMPLETION ring and
UMEM chunk-ownership rules over the real mapped ring memory instead of the
in-process model.

## `XdpRingPump`

`XdpRingPump(session, io=None)` wraps an open `XdpSocketSession` and an
`XdpSocketIo` (by default one over `session.syscall`). It builds the four
ring views through `XdpSocketIo.ring()` at the kernel-reported offsets with
the plan's ring sizes (`rx_ring_size` for FILL/RX, `tx_ring_size` for
TX/COMPLETION) and tracks every UMEM chunk through its owner:

| Owner | Meaning |
| --- | --- |
| (free pool) | not in use; available to `alloc_chunk()` or `provide_fill()` |
| `fill` | posted on the FILL ring; owned by the kernel |
| `rx` | handed to the caller by `consume_rx()` |
| `app` | allocated with `alloc_chunk()` for a TX frame |
| `tx` | queued on the TX ring, waiting for its completion |

Chunk addresses are UMEM byte offsets (`xdp_desc.addr`) and must be chunk
boundaries (`0`, `chunk_size`, ...). Payload bytes are copied from and into
the UMEM at `session.umem_addr + addr`.

### RX / FILL

- `provide_fill(count)` posts up to `count` free chunk addresses on the FILL
  ring (limited by free FILL slots and free chunks), kicks the kernel with
  `XdpSocketIo.kick(reason="fill")`, and returns how many were posted.
- `consume_rx(max_frames)` peeks, validates, copies, and releases up to
  `max_frames` RX frames. Descriptors are grouped into frames: with
  `XDP_USE_SG` and `XDP_PKT_CONTD` set on a descriptor, the frame
  continues in the next descriptor until one arrives without the flag.
  Each returned `XdpRxFrame` carries `addr` (first chunk), `length`
  (total frame bytes), `options` (first descriptor), the copied `data`
  bytes, and `segments` (`XdpRxSegment(addr, length, options)` per
  chunk, also via `all_segments`, `segment_count`, and
  `chunk_addrs()`). Every chunk moves from `fill` to `rx`. Extra
  descriptors beyond the `max_frames` completed frame stay on the RX
  ring for the next call.
- `poll(timeout_ms=0, events=POLLIN)` waits on the socket fd through
  `XdpSocketIo.poll()` and returns the decoded `XdpPollResult`.

### TX / COMPLETION

- `alloc_chunk()` takes one free chunk for an application-owned TX frame
  (`None` when the pool is empty; counted in `alloc_failures`).
  `write_chunk(addr, payload)` copies payload bytes into an `app` or `rx`
  chunk.
- `transmit(addr, length, options=0)` queues one raw descriptor for an
  `app` or `rx` chunk on the TX ring, kicks the kernel with
  `XdpSocketIo.kick(reason="tx")`, and returns `True`. When the TX ring is
  full it returns `False` and leaves the chunk with the caller for retry.
- `transmit_chunks([(addr, length), ...])` queues one single- or
  multi-buffer TX frame, writing `XDP_PKT_CONTD` on every descriptor
  except the last. The whole chain is reserved atomically: when the TX
  ring lacks room, nothing is written, chunk ownership is unchanged, and
  `False` is returned. Multi-chunk frames require `XDP_USE_SG`.
  `transmit_frame(frame)` calls it for an `XdpRxFrame`.
- `release_chunk(addr)` returns a dropped `app` or `rx` chunk to the free
  pool (backpressure and fail-closed drops). `release_chunks([addr, ...])`
  validates every address first, then frees a multi-buffer frame's
  chunks together.
- `recycle_completions()` frees every address on the COMPLETION ring back to
  the pool and returns how many were recycled.

### Validation and fail-closed batch handling

Every descriptor is validated before its memory is touched: the address
must be a chunk boundary inside UMEM, the length must fit the chunk, the
address must not repeat in the batch, the chunk must be owned by the
side the descriptor names (`fill` for RX descriptors, `tx` for
completions), and RX options may only carry `XDP_PKT_CONTD` (which
requires `XDP_USE_SG`). An incomplete multi-buffer RX chain (last
descriptor still sets `XDP_PKT_CONTD` with no continuation) fails closed
like any malformed batch. A malformed batch raises `ValueError`, discards the peeked
descriptors so the ring stays usable, and leaves the named chunks out of
the free pool instead of recycling or copying unknown memory. Calls on a
closed session raise `XdpExecError`; syscall failures surface as
`XdpSyscallError` from the I/O layer.

### Counters

`stats()` flattens the pump configuration (`chunk_size`, `chunk_count`,
`umem_addr`, `use_sg`), chunk ownership (`free_chunks`, `owned_chunks`),
packet counters (`fill_posted`, `rx_consumed`, `rx_frames`,
`rx_segmented_frames`, `rx_bytes`, `tx_submitted`, `tx_descriptors`,
`tx_frames`, `tx_segmented_frames`, `tx_bytes`, `completions_recycled`,
`chunks_freed`, `alloc_failures`), the I/O counters (`kicks`, `polls`,
`timed_out_polls`, `poll_ready`), and the per-ring
`XdpRingBuffer.stats()`. `rx_consumed` and `tx_submitted` count
descriptors; `rx_frames` and `tx_frames` count assembled/submitted
frames.

## Testing on the RTX 3090 host

The syscall boundary is injectable, so the pump is tested on Windows
against a simulated kernel whose UMEM and four ring regions are real
allocated `ctypes` buffers:

- `tests/test_xdppump.py` drives the pump over that memory: catalog of
  chunks on FILL/RX/TX/COMPLETION, TX backpressure with a stalled kernel,
  allocation exhaustion, argument and descriptor validation (including
  discarded malformed RX/completion batches), syscall failure surfacing,
  and a differential run against the `firebreak.xdp` reference model
  (same decisions, captured TX payloads, chunk state, and counters). A
  classifier fault through `LivePath` drops every frame through the pump
  and returns every chunk to the free pool. Multi-buffer tests cover RX
  grouping, TX chains, atomic TX backpressure, extra chains left on the
  RX ring, and invalid options/chains/ownership (see
  [xdp-multibuffer.md](xdp-multibuffer.md)).
- `tests/test_gpu_xdppump.py` classifies the pump-received frames on the
  RTX 3090 with `GpuBatchClassifier` and asserts the same decisions,
  captured TX payloads, counters, and chunk state as the CPU reference.

```
python -m pytest tests/test_xdppump.py -q
python -m pytest tests/test_gpu_xdppump.py -v
```

## Adapter

`firebreak.xdpadapter` wires this pump into the ingest contract
(`XdpPumpSource`/`XdpPumpSink` over `FrameSource`/`VerdictSink`, driven by
`run_xdp_adapter`); see [xdp-adapter.md](xdp-adapter.md).

## Out of scope

Running against a real Linux kernel/NIC from the Windows 3090 host (there
is none), kernel verdict application on the adapter, multi-queue sockets
with `XDP_SHARED_UMEM`, and the DPDK runtime behind `firebreak.dpdkexec`;
the eBPF instruction model/interpreter is in
[xdp-program.md](xdp-program.md).
