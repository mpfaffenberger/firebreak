# GPU batch upload and header parser (Phase 1)

`firebreak.gpu` is the input stage of the GPU fast path. It packs a batch of
raw Ethernet frames into a padded `uint8` matrix, uploads the batch to the
device, parses headers in a Numba CUDA kernel, and copies the compact integer
fields back to the host. The parser mirrors the Phase 0 CPU reference
(`firebreak.pcap.parse_frame`) field for field, including VLAN tags, IPv4
options and total-length trimming, fragments, and unparsed fallbacks; the frame
grammar is documented in [rule-format.md](rule-format.md).

Requires NumPy and Numba CUDA with a working CUDA device on the host (see
[gpu-environment.md](gpu-environment.md)). Numba is imported lazily so the CPU
path still works without it.

## API

```python
from firebreak.gpu import pack_frames, parse_headers_gpu

frames = [raw_eth_frame_1, raw_eth_frame_2]
batch = parse_headers_gpu(frames)          # upload, kernel, copy back
print(batch.parsed_count, batch.src_port[0])
```

- `pack_frames(frames)` returns `(matrix, lengths)`. `matrix` is a C-contiguous
  `uint8` array of shape `(count, width)` where `width` is the longest frame
  (at least one column); rows are zero-padded past each frame's length.
  `lengths` is `int32` with the true byte length of every frame. Empty batches
  give shape `(0, 1)`.
- `parse_headers_gpu(frames, threads_per_block=256)` returns a `HeaderBatch`.
  It uploads `matrix` and `lengths`, launches the kernel with one thread per
  frame (1D grid of `ceil(count / threads_per_block)` blocks), synchronizes,
  and copies every result array back to the host. An empty batch returns empty
  arrays without touching the GPU; a non-empty batch on a host without CUDA
  raises `GpuUnavailableError`.
- `gpu_available()` reports whether Numba CUDA sees a usable device;
  `gpu_device_name()` returns the current device name or `None`.

`HeaderBatch` fields (all NumPy arrays, one entry per input frame):

| Field | Dtype | Meaning |
| --- | --- | --- |
| `parsed` | `uint8` | `1` when the frame decoded as IPv4, else `0` |
| `src_ip`, `dst_ip` | `uint32` | IPv4 addresses as host-order integers |
| `protocol` | `uint8` | IPv4 protocol number (`0` when unparsed) |
| `src_port`, `dst_port` | `int32` | TCP/UDP ports, `-1` when absent |
| `tcp_flags` | `int32` | TCP flag byte, `-1` when absent |

For unparsed frames, `src_ip`, `dst_ip`, and `protocol` are `0` and the port
and TCP flag arrays are `-1`, matching the nullable fields on the CPU `Packet`.
`batch.width` records the padded matrix width and `batch.count` the frame count.

## Kernel scope

The kernel parses the same grammar as the CPU reference:

- Ethernet II headers with stacked 802.1Q (`0x8100`) / 802.1ad (`0x88a8`) VLAN
  tags; only EtherType `0x0800` (IPv4) is classified.
- IPv4 header length (`IHL`) and options, IPv4 total length trimming Ethernet
  padding, and `total_length == 0` using the captured length.
- First fragments expose TCP/UDP headers; non-first fragments are parsed with
  IPv4 fields and protocol only.
- TCP requires 20 bytes and data offset >= 20, exposing ports and the classic
  flag byte. UDP requires 8 bytes. ICMP and other protocols have no ports.
- Truncated, malformed, or non-IPv4 frames return `parsed = 0`.

## CLI

`firebreak gpu-parse PCAP [--threads N] [--json]` runs the GPU header parser
over a classic pcap and prints the decoded fields:

```
0 1700000000.000001 tcp 10.0.0.1:1234 -> 10.0.0.2:80 flags=0x02
1 1700000000.000002 udp 10.0.0.1:5353 -> 10.0.0.2:53
2 1700000000.000003 icmp 10.0.0.1 -> 10.0.0.2
3 1700000000.000004 unparsed - -> -

GPU: NVIDIA GeForce RTX 3090
Packets: 4
Parsed: 3
Unparsed: 1
```

With `--json`, one JSON document is printed:

```json
{
  "engine": "gpu-header-parser",
  "gpu": "NVIDIA GeForce RTX 3090",
  "packets": 4,
  "parsed": 3,
  "unparsed": 1,
  "headers": [
    {
      "index": 0,
      "timestamp": "1700000000.000001",
      "parsed": true,
      "protocol": "tcp",
      "src": "10.0.0.1",
      "src_port": 1234,
      "dst": "10.0.0.2",
      "dst_port": 80,
      "tcp_flags": 2
    }
  ]
}
```

Exit codes match the other subcommands: `0` success, `1` file I/O error, `2`
invalid pcap, usage error, or unavailable GPU toolchain.

## Testing on the RTX 3090

```powershell
python -c "from firebreak.gpu import gpu_available, gpu_device_name; print(gpu_available(), gpu_device_name())"
python -m pytest tests/test_gpu_parser.py -v
```

`tests/test_gpu_parser.py` covers batch packing, the empty batch, missing-GPU
error paths, fixture frames covering every parse branch, a seeded 400-frame
mutation fuzz corpus, raw pcap frame iteration, a 1100-frame multi-block batch,
and the `gpu-parse` CLI text/JSON output. Every GPU case runs only when CUDA is
available and compares each field against `parse_frame` exactly.

Verified on 2026-12-30 on the RTX 3090 host
(`NVIDIA GeForce RTX 3090`, compute capability 8.6):

```
13 passed in 3.03s  (tests/test_gpu_parser.py)
110 passed in 5.02s (full suite)
```