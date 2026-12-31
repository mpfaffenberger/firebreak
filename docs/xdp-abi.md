# AF_XDP UAPI ABI and socket setup plan (Phase 4)

`firebreak.xdp` models what an AF_XDP socket *does* (UMEM chunk ownership,
FILL/RX/TX/COMPLETION rings, TX backpressure, fail-closed verdict sink).
`firebreak.xdpabi` is the ABI layer that sits between that model and a real
Linux AF_XDP socket: it encodes and decodes the `include/uapi/linux/if_xdp.h`
structures, validates and plans a socket setup, and gives userspace a
byte-level view of the ring regions the kernel maps.

No syscalls are made in `firebreak.xdpabi`, which is why it can be tested on
any host (including the Windows RTX 3090 host, which has no AF_XDP support).
A Linux adapter issues the planned calls and wraps its real `mmap` regions in
`XdpRingBuffer`.

## UAPI constants and structures

The module carries the UAPI constants from Linux `if_xdp.h`:

| Item | Value |
| --- | --- |
| `AF_XDP` / `PF_XDP` | 44 |
| `SOL_XDP` | 283 |
| socket options | `XDP_MMAP_OFFSETS=1`, `XDP_RX_RING=2`, `XDP_TX_RING=3`, `XDP_UMEM_REG=4`, `XDP_UMEM_FILL_RING=5`, `XDP_UMEM_COMPLETION_RING=6`, `XDP_STATISTICS=7`, `XDP_OPTIONS=8` |
| bind flags | `XDP_SHARED_UMEM=1`, `XDP_COPY=2`, `XDP_ZEROCOPY=4`, `XDP_USE_NEED_WAKEUP=8`, `XDP_USE_SG=16` |
| UMEM flags | `XDP_UMEM_UNALIGNED_CHUNK_FLAG=1`, `XDP_UMEM_TX_SW_CSUM=2`, `XDP_UMEM_TX_METADATA_LEN=4` |
| ring flag | `XDP_RING_NEED_WAKEUP=1` |
| ring mmap offsets | RX `0`, TX `0x80000000`, FILL `0x100000000`, COMPLETION `0x180000000` |
| `XDP_UMEM_MIN_CHUNK_SIZE` | 2048 |

Struct codecs (all little-endian, matching the kernel ABI):

- `xdp_umem_reg`: v1 is 24 bytes (`addr`, `len`, `chunk_size`, `headroom`);
v2 is 32 bytes and adds `flags` and `tx_metadata_len`. `pack_umem_reg(reg,
version)` and `unpack_umem_reg(data)` handle both; the decoder treats a
buffer shorter than 32 bytes as v1, matching the kernel's compatibility
handling of older callers, and ignores trailing bytes. A v1 encode rejects
non-zero flags/metadata because the v1 struct has no fields for them.
- `xdp_ring_offset`: v1 is 24 bytes (`producer`, `consumer`, `desc`); v2 is
32 bytes and adds `flags`. `XdpRingOffset` validates that the three or four
fields are distinct, non-overlapping 4-byte slots, and that `desc` follows
them.
- `xdp_mmap_offsets`: four ring offsets (96 bytes v1, 128 bytes v2).
`pack_mmap_offsets`/`unpack_mmap_offsets` pick the version from the length
(96..127 bytes decodes as v1, 128+ as v2) and `XdpMmapOffsets.version`
reports which one was decoded.
- `sockaddr_xdp`: 16 bytes (`family`, `flags`, `ifindex`, `queue_id`,
`shared_umem_fd`). `unpack_sockaddr_xdp` rejects any family other than
`AF_XDP` (44).
- `xdp_desc`: 16 bytes (`addr`, `len`, `options`), via `pack_xdp_desc` /
`unpack_xdp_desc` and `firebreak.xdp.XdpDescriptor`.
- `xdp_statistics`: six little-endian `u64` counters in order `rx_dropped`,
`rx_invalid_descs`, `tx_invalid_descs`, `rx_ring_full`,
`rx_fill_ring_empty_descs`, `tx_ring_empty_descs` (48 bytes).
`XdpStatistics` validates each field as a `u64`, `pack_statistics` always
encodes all six counters, and `unpack_statistics` accepts shorter payloads
from older kernels (24..40 bytes): counters the kernel did not report
decode as zero and bytes past the sixth counter are ignored; fewer than
`XDP_STATISTICS_MIN_SIZE` (24) bytes is rejected.
- `xdp_options`: a `u32` `flags` word (4 bytes) via `XdpOptions`,
`pack_options`, and `unpack_options`. `XDP_OPTIONS_ZEROCOPY` is `1 << 0`;
`XdpOptions.zerocopy` reports it, `flag_names` formats the known bits
(`zerocopy`), and `unknown_flags` keeps bits from future kernels instead of
rejecting the payload.

## Socket setup plan

`XdpSocketPlan(ifindex=1, queue_id=0, chunk_size=2048, chunk_count=256,
rx_ring_size=64, tx_ring_size=64, headroom=0, umem_addr=0,
bind_flags=XDP_COPY, shared_umem_fd=0, umem_flags=0, tx_metadata_len=0,
page_size=4096)` validates the configuration and exposes the setup sequence
a Linux adapter runs:

1. `setsockopt_calls(umem_reg_version=2)` returns the five
`socket(AF_XDP, SOCK_RAW, 0)` setup calls in order: `XDP_UMEM_REG` (the
encoded `xdp_umem_reg` payload), `XDP_UMEM_FILL_RING` and
`XDP_UMEM_COMPLETION_RING` (each a 4-byte `u32` ring size), then `XDP_RX_RING`
and `XDP_TX_RING`. FILL is sized like RX and COMPLETION like TX, matching
`xsk_socket_config` and the `firebreak.xdp` model.
2. `getsockopt(XDP_MMAP_OFFSETS)` reads the kernel's ring offsets. Decode
the returned bytes with `unpack_mmap_offsets`; `getsockopt_length(offsets)`
reports 96 or 128 bytes.
3. `mmap_regions(offsets)` returns an `XdpMmapRegion` per ring with the byte
`offset` (`XDP_PGOFF_*`), `pgoff = offset // page_size`, and page-aligned
`length = page_align(desc_offset + entries * entry_size)` where descriptor
rings use 16-byte entries and FILL/COMPLETION use 8-byte UMEM addresses.
4. `bind_bytes()`/`bind_address()` produce the `sockaddr_xdp` for
`bind()`.

Validation matches the kernel's hard requirements: `ifindex >= 1`;
`chunk_size` a power of two in `[2048, page_size]`; `chunk_count >= 1`;
`headroom < chunk_size`; `umem_addr` page aligned; ring sizes powers of two;
`bind_flags` known bits with `XDP_COPY` and `XDP_ZEROCOPY` mutually exclusive;
`XDP_SHARED_UMEM` requires a positive `shared_umem_fd` (and a non-zero fd
requires the flag); known UMEM flag bits; and `XDP_UMEM_TX_METADATA_LEN`
requires `tx_metadata_len` in 16..248 in steps of 8 (and zero otherwise).

The kernel additionally caps headroom at `chunk_size - XDP_PACKET_HEADROOM -
skb_shared_info - 128`; the planner leaves that arch-dependent ceiling to the
kernel. `to_dict(...)` returns the JSON-ready plan: UMEM summary and
`xdp_umem_reg` hex, rings, setsockopt payloads/hex, getsockopt length,
bind sockaddr/hex, and (when offsets are supplied) decoded offsets and mmap
regions.

`reference_mmap_offsets(version)` provides a simulated x86_64 reference
layout (`producer=0`, `consumer=128`, `flags=196`, `desc=320` on 64-byte
cache lines) for rendering plans and tests. Real adapters must always use
the offsets the kernel reports via `XDP_MMAP_OFFSETS`; the ring view never
hardcodes them.

## Kernel-layout ring view

`XdpRingBuffer(buffer, entries, offsets, kind="desc"|"addr", name="ring")`
wraps the writable bytes of one mapped ring region and operates in place at
the kernel-reported offsets:

- producer/consumer counters are little-endian `u32` free-running counters
at `offsets.producer` / `offsets.consumer`;
- optional `ring_flags` live at `offsets.flags` (v2 layouts only;
`needs_wakeup` reads `XDP_RING_NEED_WAKEUP`, and v1 returns `None`/`False`);
- descriptor slots start at `offsets.desc`; slot index is `index &
(entries - 1)`, with 16-byte `xdp_desc` entries for RX/TX rings and 8-byte
u64 UMEM addresses for FILL/COMPLETION rings.

Producer and consumer calls mirror `firebreak.xdp.XdpRing`: `reserve(count)`
(returns `None` and increments `reserve_failures` when full), `write_descs` /
`write_addrs`, `submit(count)`; `peek(max_count)` (repeatable, returns a
start index and count), `read_descs` / `read_addrs`, and partial or full
`release(count)`. Two `XdpRingBuffer` views can wrap the same buffer to model
the kernel side and userspace side of a ring in tests; the counter setters
simulate the opposite side advancing a counter and reject invalid states
(producer more than `entries` ahead of consumer, writes outside a reservation,
reads outside the peeked window). `stats()` reports counters, occupancy, free
and available space, ring flags, and reserve failures.

## CLI

```powershell
python -m firebreak xdp-config
python -m firebreak xdp-config --ifindex 2 --queue 1 --chunk-size 4096 --chunks 512
python -m firebreak xdp-config --rx-ring-size 256 --tx-ring-size 64 --bind-flags copy,need-wakeup
python -m firebreak xdp-config --bind-flags shared-umem,sg --shared-umem-fd 7
python -m firebreak xdp-config --umem-flags tx-metadata --tx-metadata-len 32
python -m firebreak xdp-config --json
```

The text output lists the UMEM summary, ordered setsockopt calls, the
getsockopt length, decoded reference ring offsets, the bind sockaddr, and
the four ring mmap regions with byte offsets and pgoffs. `--json` emits the
same plan as one JSON document (including payload hex). Invalid
configurations exit `2` with `error: ...` on stderr and nothing on stdout.

## Tests

`tests/test_xdpabi.py` covers byte-exact UAPI layouts and struct sizes,
v1/v2 round trips and compatibility, sockaddr/descriptor codecs, plan
validation and boundary cases, ordered setsockopt payloads, mmap region and
pgoff math with custom kernel offsets and page sizes, the JSON document, and
the CLI text/JSON/error paths. `XdpRingBuffer` is exercised with descriptor
and address rings, kernel/userspace dual views over one buffer, wraparound,
partial peeks/releases, full-ring backpressure, flag offsets, inconsistent
counters, and error paths. The full suite and GPU tests (`tests/test_gpu_smoke.py`
and the GPU differential tests) also pass on the RTX 3090 host; this module
itself is host-agnostic and does not use the GPU.

## Follow-ups

- Real AF_XDP socket adapter on a Linux host: the socket setup half is
implemented in [xdp-exec.md](xdp-exec.md) (`firebreak.xdpexec`,
`firebreak xdp-exec`: socket, setsockopt calls, `XDP_MMAP_OFFSETS`, ring
mmaps, bind, rollback/close). Still open: pump `XdpRingBuffer` +
`XdpSource`/`XdpVerdictSink` on `poll()`/`sendto()`.
- Multi-queue AF_XDP (one socket per queue id with `XDP_SHARED_UMEM`) once
the single-socket adapter is live. The `XDP_STATISTICS`/`XDP_OPTIONS`
decoders are implemented and queried through the session in
[xdp-exec.md](xdp-exec.md).
- Real DPDK EAL/port bring-up plan in the same style for the DPDK side.
