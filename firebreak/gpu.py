"""GPU batch upload, packet header parser, and rule classifier (Phase 1).

The GPU parser implements the same frame grammar as the CPU reference
``firebreak.pcap.parse_frame`` (Ethernet II, 802.1Q/802.1ad VLAN tags, IPv4
with options, TCP/UDP ports and TCP flags) and emits the same compact integer
fields. The GPU classifier hashes each packet's 5-tuple and runs ordered
first-match rule evaluation (CIDR, protocol, port ranges, TCP flags) with the
same exact semantics as the CPU reference classifier, emitting one verdict per
packet and per-rule counters.

Requires NumPy and Numba CUDA with a working CUDA device (see
``docs/gpu-environment.md``). Numba is imported lazily so the rest of the
package works without it.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Sequence

import numpy as np

from .flow import ABSENT_PORT_WORD
from .policy import DoubleBufferedPolicy, PolicySlot
from .rules import VALID_ACTIONS, RuleSet


class GpuUnavailableError(RuntimeError):
    """Raised when the GPU path is requested without a working CUDA device."""


ACTION_INDEX = {name: index for index, name in enumerate(VALID_ACTIONS)}

# Column layout of the int64 rule table the GPU kernel reads, one row per rule.
RULE_META_COLUMNS = 12
COL_ACTION = 0
COL_PREDICATES = 1
COL_SRC_NETWORK = 2
COL_SRC_MASK = 3
COL_DST_NETWORK = 4
COL_DST_MASK = 5
COL_PROTOCOL = 6
COL_SRC_PORT_LO = 7
COL_SRC_PORT_HI = 8
COL_DST_PORT_LO = 9
COL_DST_PORT_HI = 10
COL_TCP_FLAGS = 11

# Predicate presence bits stored in COL_PREDICATES.
SRC_PREDICATE = 1 << 0
DST_PREDICATE = 1 << 1
PROTOCOL_PREDICATE = 1 << 2
SRC_PORT_PREDICATE = 1 << 3
DST_PORT_PREDICATE = 1 << 4
TCP_FLAGS_PREDICATE = 1 << 5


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


@dataclass(frozen=True)
class RuleTable:
    """Device-ready rule table, one row per rule in file order.

    ``meta`` is an ``int64`` array of shape ``(rule_count, 12)`` laid out in
    the ``COL_*`` column order above. Rules with an absent predicate have that
    predicate bit clear and its columns left at zero.
    """

    meta: np.ndarray
    rule_names: tuple[str, ...]

    @property
    def rule_count(self) -> int:
        return len(self.rule_names)


@dataclass(frozen=True)
class GpuRulePayload:
    """Compiled host rule table plus its uploaded device copy."""

    table: RuleTable
    device_meta: Any


@dataclass(frozen=True)
class VerdictBatch:
    """GPU classification results for a batch of frames.

    ``rule_index`` holds the index of the first matching rule (``-1`` when the
    default action applies, including for unparsed frames). ``action`` is the
    index into ``VALID_ACTIONS`` of the winning action. ``flow_hash`` is the
    64-bit 5-tuple hash from ``firebreak.flow.flow_hash``. ``rule_hits`` holds
    one count per rule in file order and ``default_hits`` the default total.
    """

    count: int
    headers: HeaderBatch
    rule_names: tuple[str, ...]
    rule_index: np.ndarray
    action: np.ndarray
    flow_hash: np.ndarray
    rule_hits: np.ndarray
    default_hits: int

    def action_name(self, position: int) -> str:
        return VALID_ACTIONS[int(self.action[position])]

    def rule_name(self, position: int) -> str | None:
        index = int(self.rule_index[position])
        if index < 0:
            return None
        return self.rule_names[index]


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


def compile_rule_table(ruleset: RuleSet) -> RuleTable:
    """Compile a ``RuleSet`` into the dense int64 table the GPU kernel reads."""
    rules = ruleset.rules
    meta = np.zeros((len(rules), RULE_META_COLUMNS), dtype=np.int64)
    for index, rule in enumerate(rules):
        row = meta[index]
        row[COL_ACTION] = ACTION_INDEX[rule.action]
        predicates = 0
        if rule.src is not None:
            predicates |= SRC_PREDICATE
            row[COL_SRC_NETWORK] = rule.src.network
            row[COL_SRC_MASK] = rule.src.mask
        if rule.dst is not None:
            predicates |= DST_PREDICATE
            row[COL_DST_NETWORK] = rule.dst.network
            row[COL_DST_MASK] = rule.dst.mask
        if rule.protocol is not None:
            predicates |= PROTOCOL_PREDICATE
            row[COL_PROTOCOL] = rule.protocol
        if rule.src_port is not None:
            predicates |= SRC_PORT_PREDICATE
            row[COL_SRC_PORT_LO] = rule.src_port.start
            row[COL_SRC_PORT_HI] = rule.src_port.end
        if rule.dst_port is not None:
            predicates |= DST_PORT_PREDICATE
            row[COL_DST_PORT_LO] = rule.dst_port.start
            row[COL_DST_PORT_HI] = rule.dst_port.end
        if rule.tcp_flags is not None:
            predicates |= TCP_FLAGS_PREDICATE
            row[COL_TCP_FLAGS] = rule.tcp_flags
        row[COL_PREDICATES] = predicates
    return RuleTable(meta=meta, rule_names=tuple(rule.name for rule in rules))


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


_CLASSIFY_KERNEL = None


def _classify_kernel():
    """Return the (cached) Numba CUDA flow-hash + rule-match kernel."""
    global _CLASSIFY_KERNEL
    if _CLASSIFY_KERNEL is not None:
        return _CLASSIFY_KERNEL
    from numba import cuda

    @cuda.jit
    def kernel(
        parsed,
        src_ip,
        dst_ip,
        protocol,
        src_port,
        dst_port,
        tcp_flags,
        rule_meta,
        default_action,
        out_rule,
        out_action,
        out_hash,
    ):
        row = cuda.grid(1)
        if row >= parsed.shape[0]:
            return

        s_addr = np.int64(src_ip[row])
        d_addr = np.int64(dst_ip[row])
        proto = np.int64(protocol[row])
        sport = np.int64(src_port[row])
        dport = np.int64(dst_port[row])
        flags = np.int64(tcp_flags[row])

        # 64-bit FNV-1a over (src_ip, dst_ip, protocol, src_port, dst_port),
        # mirroring firebreak.flow.flow_hash. The offset basis is assembled
        # from two 32-bit halves so every literal stays a signed int64.
        h = (np.uint64(0xCBF29CE4) << np.uint64(32)) | np.uint64(0x84222325)
        prime = np.uint64(1099511628211)
        h = (h ^ np.uint64(s_addr & 0xFFFFFFFF)) * prime
        h = (h ^ np.uint64(d_addr & 0xFFFFFFFF)) * prime
        h = (h ^ np.uint64(proto & 0xFF)) * prime
        if sport < 0:
            sport_word = np.uint64(ABSENT_PORT_WORD)
        else:
            sport_word = np.uint64(sport & 0xFFFF)
        if dport < 0:
            dport_word = np.uint64(ABSENT_PORT_WORD)
        else:
            dport_word = np.uint64(dport & 0xFFFF)
        h = (h ^ sport_word) * prime
        h = (h ^ dport_word) * prime
        out_hash[row] = h

        if parsed[row] == 0:
            out_rule[row] = -1
            out_action[row] = default_action
            return

        for index in range(rule_meta.shape[0]):
            predicates = int(rule_meta[index, 1])
            ok = True
            if (predicates & 1) != 0 and (
                s_addr & rule_meta[index, 3]
            ) != rule_meta[index, 2]:
                ok = False
            if ok and (predicates & 2) != 0 and (
                d_addr & rule_meta[index, 5]
            ) != rule_meta[index, 4]:
                ok = False
            if ok and (predicates & 4) != 0 and proto != rule_meta[index, 6]:
                ok = False
            if ok and (predicates & 8) != 0:
                if (
                    sport < 0
                    or sport < rule_meta[index, 7]
                    or sport > rule_meta[index, 8]
                ):
                    ok = False
            if ok and (predicates & 16) != 0:
                if (
                    dport < 0
                    or dport < rule_meta[index, 9]
                    or dport > rule_meta[index, 10]
                ):
                    ok = False
            if ok and (predicates & 32) != 0:
                flag_mask = rule_meta[index, 11]
                if proto != 6 or flags < 0 or (flags & flag_mask) != flag_mask:
                    ok = False
            if ok:
                out_rule[row] = np.int32(index)
                out_action[row] = np.uint8(rule_meta[index, 0])
                return

        out_rule[row] = -1
        out_action[row] = default_action

    _CLASSIFY_KERNEL = kernel
    return kernel


def _launch_parse_kernel(
    matrix: np.ndarray,
    lengths: np.ndarray,
    threads_per_block: int,
) -> tuple[np.ndarray, ...]:
    """Upload a packed batch and run the parse kernel; return device arrays."""
    from numba import cuda

    kernel = _parse_headers_kernel()
    count = int(matrix.shape[0])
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
    return (
        d_parsed,
        d_src_ip,
        d_dst_ip,
        d_protocol,
        d_src_port,
        d_dst_port,
        d_tcp_flags,
    )


def _empty_headers() -> HeaderBatch:
    return HeaderBatch(
        count=0,
        width=1,
        parsed=np.zeros(0, dtype=np.uint8),
        src_ip=np.zeros(0, dtype=np.uint32),
        dst_ip=np.zeros(0, dtype=np.uint32),
        protocol=np.zeros(0, dtype=np.uint8),
        src_port=np.zeros(0, dtype=np.int32),
        dst_port=np.zeros(0, dtype=np.int32),
        tcp_flags=np.zeros(0, dtype=np.int32),
    )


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
        return _empty_headers()
    if not gpu_available():
        raise GpuUnavailableError(
            "no CUDA device or Numba CUDA toolchain available; "
            "see docs/gpu-environment.md"
        )
    from numba import cuda

    (
        d_parsed,
        d_src_ip,
        d_dst_ip,
        d_protocol,
        d_src_port,
        d_dst_port,
        d_tcp_flags,
    ) = _launch_parse_kernel(matrix, lengths, threads_per_block)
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


def _empty_verdict_batch(table: RuleTable) -> VerdictBatch:
    return VerdictBatch(
        count=0,
        headers=_empty_headers(),
        rule_names=table.rule_names,
        rule_index=np.zeros(0, dtype=np.int32),
        action=np.zeros(0, dtype=np.uint8),
        flow_hash=np.zeros(0, dtype=np.uint64),
        rule_hits=np.zeros(table.rule_count, dtype=np.int64),
        default_hits=0,
    )


def _classify_with_device_table(
    frames: Sequence[bytes],
    device_meta: Any,
    table: RuleTable,
    default_action: str,
    threads_per_block: int,
) -> VerdictBatch:
    """Run parse + classify kernels using an already-uploaded rule table."""
    if threads_per_block < 1:
        raise ValueError(
            f"threads_per_block must be at least 1, got {threads_per_block}"
        )
    count = len(frames)
    if count == 0:
        return _empty_verdict_batch(table)
    if not gpu_available():
        raise GpuUnavailableError(
            "no CUDA device or Numba CUDA toolchain available; "
            "see docs/gpu-environment.md"
        )
    from numba import cuda

    default_action_index = np.uint8(ACTION_INDEX[default_action])
    matrix, lengths = pack_frames(frames)
    width = int(matrix.shape[1])
    (
        d_parsed,
        d_src_ip,
        d_dst_ip,
        d_protocol,
        d_src_port,
        d_dst_port,
        d_tcp_flags,
    ) = _launch_parse_kernel(matrix, lengths, threads_per_block)

    kernel = _classify_kernel()
    d_rule = cuda.device_array(count, dtype=np.int32)
    d_action = cuda.device_array(count, dtype=np.uint8)
    d_hash = cuda.device_array(count, dtype=np.uint64)
    blocks = (count + threads_per_block - 1) // threads_per_block
    kernel[blocks, threads_per_block](
        d_parsed,
        d_src_ip,
        d_dst_ip,
        d_protocol,
        d_src_port,
        d_dst_port,
        d_tcp_flags,
        device_meta,
        default_action_index,
        d_rule,
        d_action,
        d_hash,
    )
    cuda.synchronize()

    headers = HeaderBatch(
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
    rule_index = d_rule.copy_to_host()
    if table.rule_count:
        matched = rule_index[rule_index >= 0]
        rule_hits = np.bincount(matched, minlength=table.rule_count).astype(
            np.int64
        )
    else:
        rule_hits = np.zeros(0, dtype=np.int64)
    return VerdictBatch(
        count=count,
        headers=headers,
        rule_names=table.rule_names,
        rule_index=rule_index,
        action=d_action.copy_to_host(),
        flow_hash=d_hash.copy_to_host(),
        rule_hits=rule_hits,
        default_hits=int(np.count_nonzero(rule_index < 0)),
    )


def classify_frames_gpu(
    frames: Sequence[bytes],
    ruleset: RuleSet,
    *,
    threads_per_block: int = 256,
) -> VerdictBatch:
    """Parse and classify a frame batch on the GPU in one upload round trip."""
    if threads_per_block < 1:
        raise ValueError(
            f"threads_per_block must be at least 1, got {threads_per_block}"
        )
    table = compile_rule_table(ruleset)
    if len(frames) == 0:
        return _empty_verdict_batch(table)
    if not gpu_available():
        raise GpuUnavailableError(
            "no CUDA device or Numba CUDA toolchain available; "
            "see docs/gpu-environment.md"
        )
    from numba import cuda

    device_meta = cuda.to_device(table.meta)
    return _classify_with_device_table(
        frames,
        device_meta,
        table,
        ruleset.default_action,
        threads_per_block,
    )


def _prepare_gpu_rule_payload(ruleset: RuleSet) -> GpuRulePayload:
    if not gpu_available():
        raise GpuUnavailableError(
            "no CUDA device or Numba CUDA toolchain available; "
            "see docs/gpu-environment.md"
        )
    from numba import cuda

    table = compile_rule_table(ruleset)
    return GpuRulePayload(
        table=table,
        device_meta=cuda.to_device(table.meta),
    )


class GpuRuleBuffers(DoubleBufferedPolicy):
    """Double-buffered device rule tables swapped at a batch boundary.

    Each policy buffer holds a compiled host ``RuleTable`` and its uploaded
    device ``int64`` meta array. ``stage`` compiles and uploads the next rule
    set into the inactive device buffer while the active buffer keeps
    classifying; ``activate`` swaps them. A batch that already took a
    reference to the active buffer finishes against that buffer unchanged.
    """

    def __init__(
        self, ruleset: RuleSet, *, source: str | None = None
    ) -> None:
        super().__init__(
            ruleset,
            source=source,
            prepare=_prepare_gpu_rule_payload,
        )

    @property
    def active_table(self) -> RuleTable:
        payload: GpuRulePayload = self.active_slot.payload
        return payload.table

    def classify_frames(
        self,
        frames: Sequence[bytes],
        *,
        threads_per_block: int = 256,
    ) -> VerdictBatch:
        """Classify a batch with the active device rule table."""
        if threads_per_block < 1:
            raise ValueError(
                f"threads_per_block must be at least 1, got {threads_per_block}"
            )
        return self.classify_frames_for_slot(
            self.active_slot,
            frames,
            threads_per_block=threads_per_block,
        )

    def classify_frames_for_slot(
        self,
        slot: PolicySlot,
        frames: Sequence[bytes],
        *,
        threads_per_block: int = 256,
    ) -> VerdictBatch:
        """Classify a batch against one policy slot's uploaded table.

        Taking the slot once lets ``GpuBatchClassifier`` stamp every verdict
        in a batch with the generation of the table that classified it, even
        if a reload is activated concurrently.
        """
        payload: GpuRulePayload = slot.payload
        return _classify_with_device_table(
            frames,
            payload.device_meta,
            payload.table,
            slot.snapshot.default_action,
            threads_per_block,
        )
