"""GPU literal payload signature scanner (Phase 3 IDS fast path).

The GPU scanner mirrors the CPU reference ``firebreak.signatures`` for
literal ``content`` and ``hex`` signatures (including ``nocase`` and
optional header predicates) with exact earliest-match semantics. Regex
signatures stay CPU-only and are rejected with ``GpuSignatureError``.

Packet payloads are extracted by the CPU reference parser and uploaded per
batch as a padded ``uint8`` matrix; the CUDA kernel checks each signature's
header predicate against the packet fields and then searches the payload for
the earliest literal occurrence. Results are differentially tested against
``SignatureScanner`` on the RTX 3090.

Requires NumPy and Numba CUDA with a working CUDA device (see
``docs/gpu-environment.md``). Numba is imported lazily so importing this
module does not require a working GPU.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable, Iterator, Sequence

import numpy as np

from .gpu import (
    RULE_META_COLUMNS,
    GpuUnavailableError,
    RuleTable,
    compile_rule_table,
    gpu_available,
    pack_frames,
)
from .packet import Packet
from .rules import RuleSet
from .signatures import (
    KIND_REGEX,
    Signature,
    SignatureMatch,
    SignatureSet,
)


class GpuSignatureError(ValueError):
    """Raised when a signature set cannot run on the GPU literal scanner."""


@dataclass(frozen=True)
class LiteralSignatureTable:
    """Device-ready table for the literal signatures in a signature set.

    ``patterns`` is a zero-padded ``uint8`` matrix of shape
    ``(signature_count, max_pattern_length)``; ``nocase`` patterns are stored
    lowercased so the kernel can fold input bytes to ASCII lowercase.
    ``rule_table`` holds the compiled header predicates in the same 12-column
    ``int64`` layout as ``firebreak.gpu.compile_rule_table``.
    """

    signatures: tuple[Signature, ...]
    patterns: np.ndarray
    lengths: np.ndarray
    nocase: np.ndarray
    rule_table: RuleTable

    @property
    def signature_count(self) -> int:
        return len(self.signatures)

    @property
    def names(self) -> tuple[str, ...]:
        return tuple(signature.name for signature in self.signatures)


def compile_literal_signatures(signatures: SignatureSet) -> LiteralSignatureTable:
    """Compile literal signatures into padded pattern and predicate tables.

    Raises ``GpuSignatureError`` when the set contains a regex signature,
    because regex matching is only implemented in the CPU reference.
    """
    regex_names = [
        signature.name
        for signature in signatures.signatures
        if signature.kind == KIND_REGEX
    ]
    if regex_names:
        raise GpuSignatureError(
            "GPU signature scanning supports only literal 'content'/'hex' "
            "signatures; regex signatures are CPU-only: "
            + ", ".join(regex_names)
        )
    literals = tuple(signatures.signatures)
    count = len(literals)
    max_len = max((len(signature.literal or b"") for signature in literals), default=1)
    max_len = max(1, max_len)
    patterns = np.zeros((count, max_len), dtype=np.uint8)
    lengths = np.zeros(count, dtype=np.int32)
    nocase = np.zeros(count, dtype=np.uint8)
    for index, signature in enumerate(literals):
        if signature.literal is None:
            raise GpuSignatureError(
                f"signature {signature.name!r} has no literal pattern"
            )
        if signature.kind == "content" and signature.literal_lower is not None:
            data = signature.literal_lower
            nocase[index] = 1
        else:
            data = signature.literal
        patterns[index, : len(data)] = np.frombuffer(data, dtype=np.uint8)
        lengths[index] = len(data)
    rule_table = compile_rule_table(
        RuleSet(
            default_action="log",
            rules=tuple(signature.predicate for signature in literals),
        )
    )
    return LiteralSignatureTable(
        signatures=literals,
        patterns=patterns,
        lengths=lengths,
        nocase=nocase,
        rule_table=rule_table,
    )


@dataclass(frozen=True)
class _GpuLiteralPayload:
    table: LiteralSignatureTable
    device_meta: Any
    device_patterns: Any
    device_lengths: Any
    device_nocase: Any


_MATCH_KERNEL = None


def _literal_match_kernel():
    """Return the (cached) Numba CUDA literal signature matching kernel."""
    global _MATCH_KERNEL
    if _MATCH_KERNEL is not None:
        return _MATCH_KERNEL
    from numba import cuda

    @cuda.jit
    def kernel(
        payloads,
        payload_lengths,
        parsed,
        src_ip,
        dst_ip,
        protocol,
        src_port,
        dst_port,
        tcp_flags,
        sig_meta,
        patterns,
        pattern_lengths,
        nocase,
        out_offsets,
    ):
        row = cuda.grid(1)
        sig_count = sig_meta.shape[0]
        total = payloads.shape[0] * sig_count
        if sig_count == 0 or row >= total:
            return
        pkt = row // sig_count
        sig = row - pkt * sig_count
        out_offsets[pkt, sig] = -1
        if parsed[pkt] == 0:
            return
        pat_len = int(pattern_lengths[sig])
        pay_len = int(payload_lengths[pkt])
        if pat_len <= 0 or pay_len < pat_len:
            return

        s_addr = np.int64(src_ip[pkt])
        d_addr = np.int64(dst_ip[pkt])
        proto = np.int64(protocol[pkt])
        sport = np.int64(src_port[pkt])
        dport = np.int64(dst_port[pkt])
        flags = np.int64(tcp_flags[pkt])
        predicates = int(sig_meta[sig, 1])
        if (predicates & 1) != 0 and (
            s_addr & sig_meta[sig, 3]
        ) != sig_meta[sig, 2]:
            return
        if (predicates & 2) != 0 and (
            d_addr & sig_meta[sig, 5]
        ) != sig_meta[sig, 4]:
            return
        if (predicates & 4) != 0 and proto != sig_meta[sig, 6]:
            return
        if (predicates & 8) != 0:
            if (
                sport < 0
                or sport < sig_meta[sig, 7]
                or sport > sig_meta[sig, 8]
            ):
                return
        if (predicates & 16) != 0:
            if (
                dport < 0
                or dport < sig_meta[sig, 9]
                or dport > sig_meta[sig, 10]
            ):
                return
        if (predicates & 32) != 0:
            flag_mask = sig_meta[sig, 11]
            if proto != 6 or flags < 0 or (flags & flag_mask) != flag_mask:
                return

        use_nocase = nocase[sig] != 0
        limit = pay_len - pat_len
        for off in range(limit + 1):
            matched = True
            for j in range(pat_len):
                a = int(payloads[pkt, off + j])
                b = int(patterns[sig, j])
                if use_nocase and a >= 65 and a <= 90:
                    a += 32
                if a != b:
                    matched = False
                    break
            if matched:
                out_offsets[pkt, sig] = off
                return

    _MATCH_KERNEL = kernel
    return kernel


def _packet_header_arrays(
    packets: Sequence[Packet],
) -> tuple[np.ndarray, ...]:
    """Build the device header arrays for a packet batch."""
    count = len(packets)
    parsed = np.zeros(count, dtype=np.uint8)
    src_ip = np.zeros(count, dtype=np.uint32)
    dst_ip = np.zeros(count, dtype=np.uint32)
    protocol = np.zeros(count, dtype=np.uint8)
    src_port = np.full(count, -1, dtype=np.int32)
    dst_port = np.full(count, -1, dtype=np.int32)
    tcp_flags = np.full(count, -1, dtype=np.int32)
    for position, packet in enumerate(packets):
        if not packet.parsed:
            continue
        parsed[position] = 1
        src_ip[position] = packet.src_ip or 0
        dst_ip[position] = packet.dst_ip or 0
        protocol[position] = packet.protocol or 0
        if packet.src_port is not None:
            src_port[position] = packet.src_port
        if packet.dst_port is not None:
            dst_port[position] = packet.dst_port
        if packet.tcp_flags is not None:
            tcp_flags[position] = packet.tcp_flags
    return parsed, src_ip, dst_ip, protocol, src_port, dst_port, tcp_flags


class GpuSignatureScanner:
    """GPU literal payload signature scanner over parsed packets.

    Mirrors ``firebreak.signatures.SignatureScanner`` for literal
    ``content``/``hex`` signatures: every signature is evaluated for every
    parsed packet with a non-empty payload, each signature reports at most its
    earliest match per packet, and per-signature counters and ``summary()``
    use the same shape as the CPU reference.
    """

    def __init__(
        self,
        signatures: SignatureSet,
        *,
        threads_per_block: int = 256,
        batch_size: int = 256,
    ) -> None:
        if threads_per_block < 1:
            raise ValueError(
                f"threads_per_block must be at least 1, got {threads_per_block}"
            )
        if batch_size < 1:
            raise ValueError(f"batch_size must be at least 1, got {batch_size}")
        self.signatures = signatures
        self.table = compile_literal_signatures(signatures)
        self.threads_per_block = threads_per_block
        self.batch_size = batch_size
        self.packets = 0
        self.unparsed = 0
        self.packets_with_matches = 0
        self.total_matches = 0
        self.batches = 0
        self.signature_hits = {
            signature.name: 0 for signature in signatures.signatures
        }
        self._device: _GpuLiteralPayload | None = None

    def _ensure_device(self) -> _GpuLiteralPayload:
        if self._device is not None:
            return self._device
        if not gpu_available():
            raise GpuUnavailableError(
                "no CUDA device or Numba CUDA toolchain available; "
                "see docs/gpu-environment.md"
            )
        from numba import cuda

        table = self.table
        if table.rule_table.meta.shape[1] != RULE_META_COLUMNS:
            raise GpuSignatureError("signature predicate table has unexpected layout")
        self._device = _GpuLiteralPayload(
            table=table,
            device_meta=cuda.to_device(table.rule_table.meta),
            device_patterns=cuda.to_device(table.patterns),
            device_lengths=cuda.to_device(table.lengths),
            device_nocase=cuda.to_device(table.nocase),
        )
        return self._device

    def _scan_batch(self, packets: Sequence[Packet]) -> list[SignatureMatch]:
        count = len(packets)
        sig_count = self.table.signature_count
        if count == 0 or sig_count == 0:
            self.packets += count
            self.unparsed += sum(1 for packet in packets if not packet.parsed)
            return []
        device = self._ensure_device()
        from numba import cuda

        payload_matrix, payload_lengths = pack_frames(
            [packet.payload for packet in packets]
        )
        (
            parsed,
            src_ip,
            dst_ip,
            protocol,
            src_port,
            dst_port,
            tcp_flags,
        ) = _packet_header_arrays(packets)
        d_payloads = cuda.to_device(payload_matrix)
        d_payload_lengths = cuda.to_device(payload_lengths)
        d_parsed = cuda.to_device(parsed)
        d_src_ip = cuda.to_device(src_ip)
        d_dst_ip = cuda.to_device(dst_ip)
        d_protocol = cuda.to_device(protocol)
        d_src_port = cuda.to_device(src_port)
        d_dst_port = cuda.to_device(dst_port)
        d_tcp_flags = cuda.to_device(tcp_flags)
        d_offsets = cuda.device_array((count, sig_count), dtype=np.int32)

        kernel = _literal_match_kernel()
        threads = self.threads_per_block
        blocks = (count * sig_count + threads - 1) // threads
        kernel[blocks, threads](
            d_payloads,
            d_payload_lengths,
            d_parsed,
            d_src_ip,
            d_dst_ip,
            d_protocol,
            d_src_port,
            d_dst_port,
            d_tcp_flags,
            device.device_meta,
            device.device_patterns,
            device.device_lengths,
            device.device_nocase,
            d_offsets,
        )
        cuda.synchronize()
        offsets = d_offsets.copy_to_host()

        self.batches += 1
        self.packets += count
        self.unparsed += int(np.count_nonzero(parsed == 0))
        matches: list[SignatureMatch] = []
        for position, packet in enumerate(packets):
            packet_matched = False
            for sig_index, signature in enumerate(self.table.signatures):
                offset = int(offsets[position, sig_index])
                if offset < 0:
                    continue
                length = int(self.table.lengths[sig_index])
                self.signature_hits[signature.name] += 1
                self.total_matches += 1
                packet_matched = True
                matches.append(
                    SignatureMatch(
                        packet=packet,
                        signature=signature.name,
                        kind=signature.kind,
                        offset=offset,
                        length=length,
                    )
                )
            if packet_matched:
                self.packets_with_matches += 1
        return matches

    def scan_packets(self, packets: Sequence[Packet]) -> list[SignatureMatch]:
        """Scan a sequence of packets in GPU batches."""
        matches: list[SignatureMatch] = []
        for start in range(0, len(packets), self.batch_size):
            batch = packets[start : start + self.batch_size]
            matches.extend(self._scan_batch(batch))
        return matches

    def scan(self, packets: Iterable[Packet]) -> Iterator[SignatureMatch]:
        """Yield every match across an iterable of packets."""
        batch: list[Packet] = []
        for packet in packets:
            batch.append(packet)
            if len(batch) >= self.batch_size:
                yield from self._scan_batch(batch)
                batch = []
        if batch:
            yield from self._scan_batch(batch)

    def summary(self) -> dict[str, Any]:
        return {
            "packets": self.packets,
            "unparsed": self.unparsed,
            "packets_with_matches": self.packets_with_matches,
            "total_matches": self.total_matches,
            "signatures": [
                {
                    "name": signature.name,
                    "kind": signature.kind,
                    "pattern": signature.pattern_text,
                    "severity": signature.severity,
                    "description": signature.description,
                    "matches": self.signature_hits[signature.name],
                }
                for signature in self.signatures.signatures
            ],
        }
