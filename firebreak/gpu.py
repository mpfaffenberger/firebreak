"""GPU batch upload and packet header parser (Phase 1).

The GPU parser implements the same frame grammar as the CPU reference
``firebreak.pcap.parse_frame`` (Ethernet II, 802.1Q/802.1ad VLAN tags, IPv4
with options, TCP/UDP ports and TCP flags) and emits the same compact integer
fields. It is the input stage of the GPU fast path; later stages match rules
on these arrays.

Requires NumPy and Numba CUDA with a working CUDA device (see
``docs/gpu-environment.md``). Numba is imported lazily so the rest of the
package works without it.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Sequence

import numpy as np


class GpuUnavailableError(RuntimeError):
    """Raised when the GPU path is requested without a working CUDA device."""


@dataclass(frozen=True)
class HeaderBatch:
    """Parsed header fields for a batch, one entry per input frame.

    ``parsed`` is 1 for frames that decoded as IPv4 and 0 otherwise. For
    unparsed frames the address and protocol arrays are 0 and the port and TCP
    flag arrays are -1.
    """

    count: int
    width: int
    parsed: np.ndarray
    src_ip: np.ndarray
    dst_ip: np.ndarray
    protocol: np.ndarray
    src_port: np.ndarray
    dst_port: np.ndarray
    tcp_flags: np.ndarray

    @property
    def parsed_count(self) -> int:
        return int(np.count_nonzero(self.parsed))


def gpu_available() -> bool:
    """Return True when Numba CUDA can see a usable device."""
    try:
        from numba import cuda
    except Exception:
        return False
    try:
        return bool(cuda.is_available())
    except Exception:
        return False


def gpu_device_name() -> str | None:
    """Return the current CUDA device name, or None when unavailable."""
    if not gpu_available():
        return None
    from numba import cuda

    try:
        name = cuda.get_current_device().name
    except Exception:
        return None
    if isinstance(name, bytes):
        name = name.decode("utf-8", "replace")
    return str(name)


def pack_frames(frames: Sequence[bytes]) -> tuple[np.ndarray, np.ndarray]:
    """Pack variable-length frames into a padded uint8 matrix and length array.

    The matrix has shape ``(count, width)`` where ``width`` is the longest
    frame (at least one column) and rows are zero-padded past each frame's
    length. ``lengths`` holds the true byte length of each frame as int32.
    """
    count = len(frames)
    if count == 0:
        return np.zeros((0, 1), dtype=np.uint8), np.zeros((0,), dtype=np.int32)
    width = max(1, max(len(frame) for frame in frames))
    matrix = np.zeros((count, width), dtype=np.uint8)
    lengths = np.zeros(count, dtype=np.int32)
    for index, frame in enumerate(frames):
        data = bytes(frame)
        if data:
            matrix[index, : len(data)] = np.frombuffer(data, dtype=np.uint8)
        lengths[index] = len(data)
    return matrix, lengths


_KERNEL = None


def _parse_headers_kernel():
    """Return the (cached) Numba CUDA header parser kernel."""
    global _KERNEL
    if _KERNEL is not None:
        return _KERNEL
    from numba import cuda

    @cuda.jit
    def kernel(
        frames,
        lengths,
        parsed,
        src_ip,
        dst_ip,
        protocol,
        src_port,
        dst_port,
        tcp_flags,
    ):
        row = cuda.grid(1)
        if row >= frames.shape[0]:
            return

        parsed[row] = 0
        src_ip[row] = 0
        dst_ip[row] = 0
        protocol[row] = 0
        src_port[row] = -1
        dst_port[row] = -1
        tcp_flags[row] = -1

        n = int(lengths[row])
        if n < 14:
            return
        ethertype = (int(frames[row, 12]) << 8) | int(frames[row, 13])
        offset = 14
        while ethertype == 0x8100 or ethertype == 0x88A8:
            if n < offset + 4:
                return
            ethertype = (int(frames[row, offset + 2]) << 8) | int(
                frames[row, offset + 3]
            )
            offset += 4
        if ethertype != 0x0800:
            return
        ip_len = n - offset
        if ip_len < 20:
            return
        first = int(frames[row, offset])
        if (first >> 4) != 4:
            return
        ihl = (first & 0x0F) * 4
        if ihl < 20 or ip_len < ihl:
            return
        total_length = (int(frames[row, offset + 2]) << 8) | int(
            frames[row, offset + 3]
        )
        if total_length != 0 and total_length < ihl:
            return
        if total_length >= ihl:
            ip_bytes_len = total_length if total_length < ip_len else ip_len
        else:
            ip_bytes_len = ip_len
        l4_len = ip_bytes_len - ihl
        proto = int(frames[row, offset + 9])
        frag_field = (int(frames[row, offset + 6]) << 8) | int(
            frames[row, offset + 7]
        )
        frag_offset = (frag_field & 0x1FFF) * 8

        sport = -1
        dport = -1
        flags = -1
        if frag_offset == 0:
            l4 = offset + ihl
            if proto == 6:
                if l4_len < 20:
                    return
                data_offset = (int(frames[row, l4 + 12]) >> 4) * 4
                if data_offset < 20:
                    return
                sport = (int(frames[row, l4]) << 8) | int(frames[row, l4 + 1])
                dport = (int(frames[row, l4 + 2]) << 8) | int(
                    frames[row, l4 + 3]
                )
                flags = int(frames[row, l4 + 13])
            elif proto == 17:
                if l4_len < 8:
                    return
                sport = (int(frames[row, l4]) << 8) | int(frames[row, l4 + 1])
                dport = (int(frames[row, l4 + 2]) << 8) | int(
                    frames[row, l4 + 3]
                )

        parsed[row] = 1
        protocol[row] = proto
        src_port[row] = sport
        dst_port[row] = dport
        tcp_flags[row] = flags
        src_ip[row] = (
            (int(frames[row, offset + 12]) << 24)
            | (int(frames[row, offset + 13]) << 16)
            | (int(frames[row, offset + 14]) << 8)
            | int(frames[row, offset + 15])
        )
        dst_ip[row] = (
            (int(frames[row, offset + 16]) << 24)
            | (int(frames[row, offset + 17]) << 16)
            | (int(frames[row, offset + 18]) << 8)
            | int(frames[row, offset + 19])
        )

    _KERNEL = kernel
    return kernel


def parse_headers_gpu(
    frames: Sequence[bytes],
    *,
    threads_per_block: int = 256,
) -> HeaderBatch:
    """Upload a frame batch, parse headers on the GPU, and copy fields back."""
    if threads_per_block < 1:
        raise ValueError(
            f"threads_per_block must be at least 1, got {threads_per_block}"
        )
    count = len(frames)
    matrix, lengths = pack_frames(frames)
    width = int(matrix.shape[1])
    if count == 0:
        return HeaderBatch(
            count=0,
            width=width,
            parsed=np.zeros(0, dtype=np.uint8),
            src_ip=np.zeros(0, dtype=np.uint32),
            dst_ip=np.zeros(0, dtype=np.uint32),
            protocol=np.zeros(0, dtype=np.uint8),
            src_port=np.zeros(0, dtype=np.int32),
            dst_port=np.zeros(0, dtype=np.int32),
            tcp_flags=np.zeros(0, dtype=np.int32),
        )
    if not gpu_available():
        raise GpuUnavailableError(
            "no CUDA device or Numba CUDA toolchain available; "
            "see docs/gpu-environment.md"
        )
    from numba import cuda

    kernel = _parse_headers_kernel()
    d_frames = cuda.to_device(matrix)
    d_lengths = cuda.to_device(lengths)
    d_parsed = cuda.device_array(count, dtype=np.uint8)
    d_src_ip = cuda.device_array(count, dtype=np.uint32)
    d_dst_ip = cuda.device_array(count, dtype=np.uint32)
    d_protocol = cuda.device_array(count, dtype=np.uint8)
    d_src_port = cuda.device_array(count, dtype=np.int32)
    d_dst_port = cuda.device_array(count, dtype=np.int32)
    d_tcp_flags = cuda.device_array(count, dtype=np.int32)
    blocks = (count + threads_per_block - 1) // threads_per_block
    kernel[blocks, threads_per_block](
        d_frames,
        d_lengths,
        d_parsed,
        d_src_ip,
        d_dst_ip,
        d_protocol,
        d_src_port,
        d_dst_port,
        d_tcp_flags,
    )
    cuda.synchronize()
    return HeaderBatch(
        count=count,
        width=width,
        parsed=d_parsed.copy_to_host(),
        src_ip=d_src_ip.copy_to_host(),
        dst_ip=d_dst_ip.copy_to_host(),
        protocol=d_protocol.copy_to_host(),
        src_port=d_src_port.copy_to_host(),
        dst_port=d_dst_port.copy_to_host(),
        tcp_flags=d_tcp_flags.copy_to_host(),
    )
