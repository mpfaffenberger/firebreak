"""Flow 5-tuple hashing shared by the CPU reference and GPU kernels.

A flow hash groups packets by directional 5-tuple (source address,
destination address, protocol, source port, destination port). It is the
foundation for Phase 2 flow tables and connection tracking; the exact mixing
function is frozen here so the CPU reference and CUDA kernels agree bit for
bit.
"""

from __future__ import annotations

from .packet import Packet

FNV1A64_OFFSET = 0xCBF29CE484222325
FNV1A64_PRIME = 0x00000100000001B3
UINT64_MASK = 0xFFFFFFFFFFFFFFFF

# Absent ports (ICMP, non-first fragments, unparsed frames) are encoded as
# 0xFFFFFFFF, the same sentinel the GPU parser uses in its int32 port arrays.
ABSENT_PORT_WORD = 0xFFFFFFFF


def flow_hash(
    src_ip: int | None,
    dst_ip: int | None,
    protocol: int | None,
    src_port: int | None,
    dst_port: int | None,
) -> int:
    """Return the 64-bit FNV-1a hash of an IPv4 5-tuple.

    Five 32-bit words are mixed in order: source address, destination
    address, protocol, source port, destination port. Addresses are unsigned
    32-bit integers (``None`` hashes as 0), the protocol is its 8-bit number
    (``None`` hashes as 0), and ports are 16-bit unsigned integers with absent
    ports encoded as ``0xFFFFFFFF``. Each word is XORed into the state and the
    state is multiplied by the FNV-1a prime modulo 2**64.

    The hash is directional: reversed traffic (swapped addresses and ports)
    hashes differently.
    """
    h = FNV1A64_OFFSET
    words = (
        0 if src_ip is None else src_ip & 0xFFFFFFFF,
        0 if dst_ip is None else dst_ip & 0xFFFFFFFF,
        0 if protocol is None else protocol & 0xFF,
        ABSENT_PORT_WORD if src_port is None or src_port < 0 else src_port & 0xFFFF,
        ABSENT_PORT_WORD if dst_port is None or dst_port < 0 else dst_port & 0xFFFF,
    )
    for word in words:
        h ^= word
        h = (h * FNV1A64_PRIME) & UINT64_MASK
    return h


def flow_hash_packet(packet: Packet) -> int:
    """Return the 5-tuple flow hash for a decoded CPU ``Packet``."""
    return flow_hash(
        packet.src_ip,
        packet.dst_ip,
        packet.protocol,
        packet.src_port,
        packet.dst_port,
    )
