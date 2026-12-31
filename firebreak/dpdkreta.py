"""DPDK RSS redirection table (RETA) programming plan (Phase 4).

``firebreak.dpdkqueue`` models multi-queue RSS steering with Toeplitz
hashing and an in-memory redirection table, and ``firebreak.dpdkinit``
plans the EAL, mempool, port, queue, and RSS hash configuration of a real
DPDK port. What sits between them is the control-plane call that writes
the redirection table into the NIC:
``rte_eth_dev_rss_reta_update(port_id, reta_conf, reta_size)``.

This module plans that call without calling DPDK:

- ``RetaGroup``, ``encode_reta_conf``, and ``decode_reta_conf`` model the
  ``struct rte_eth_rss_reta_entry64`` array (64-entry groups, 136 bytes
  each: little-endian ``u64 mask`` plus 64 little-endian ``u16`` queue
  indexes) with full and partially masked tables.
- ``default_reta`` builds the round-robin table ``DpdkRss`` uses by
  default; ``weighted_reta`` spreads entries across queues by weight with
  smooth weighted round-robin.
- ``DpdkRetaPlan`` validates the port, queue count, power-of-two table
  size, entries, and masks, and renders the ordered update step with its
  packed payload as a JSON-friendly document. ``build_rss`` returns the
  ``DpdkRss`` selector configured with the same table for steering
  cross-checks.

``firebreak dpdk-reta`` prints the plan as text or ``--json``. See
docs/dpdk-reta.md.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Any, Sequence

from .dpdkinit import RTE_MAX_PORTS, RTE_MAX_QUEUES, DpdkInitStep
from .dpdkqueue import DEFAULT_RETA_SIZE, DEFAULT_RSS_KEY, DpdkRss

RETA_GROUP_SIZE = 64
RETA_MAX_SIZE = 512
RETA_ENTRY64_SIZE = 8 + 2 * RETA_GROUP_SIZE
RETA_MASK_ALL = (1 << RETA_GROUP_SIZE) - 1
_U64_MAX = (1 << 64) - 1
_U16_MAX = (1 << 16) - 1
_GROUP_STRUCT = struct.Struct("<Q" + "H" * RETA_GROUP_SIZE)


def _check_int(name: str, value: int) -> None:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an integer, got {value!r}")


def _validate_rx_queues(rx_queues: int) -> int:
    _check_int("rx_queues", rx_queues)
    if not 1 <= rx_queues <= RTE_MAX_QUEUES:
        raise ValueError(
            f"rx_queues must be between 1 and {RTE_MAX_QUEUES}, "
            f"got {rx_queues}"
        )
    return rx_queues


def _validate_reta_size(reta_size: int) -> int:
    _check_int("reta_size", reta_size)
    if not 1 <= reta_size <= RETA_MAX_SIZE:
        raise ValueError(
            f"reta_size must be between 1 and {RETA_MAX_SIZE}, "
            f"got {reta_size}"
        )
    if reta_size & (reta_size - 1):
        raise ValueError(
            f"reta_size must be a power of two, got {reta_size}"
        )
    return reta_size


def _validate_entries(
    entries: Sequence[int], rx_queues: int, reta_size: int
) -> tuple[int, ...]:
    values = tuple(entries)
    if len(values) != reta_size:
        raise ValueError(
            f"RETA must have {reta_size} entries, got {len(values)}"
        )
    for index, queue in enumerate(values):
        if isinstance(queue, bool) or not isinstance(queue, int):
            raise ValueError(
                f"RETA entry {index} must be an integer, got {queue!r}"
            )
        if not 0 <= queue < rx_queues:
            raise ValueError(
                f"RETA entry {index} queue {queue} outside "
                f"0..{rx_queues - 1}"
            )
    return values


def default_reta(
    rx_queues: int, reta_size: int = DEFAULT_RETA_SIZE
) -> tuple[int, ...]:
    """Return the round-robin RETA matching ``DpdkRss``'s default."""
    _validate_rx_queues(rx_queues)
    _validate_reta_size(reta_size)
    return tuple(index % rx_queues for index in range(reta_size))


def weighted_reta(
    rx_queues: int,
    weights: Sequence[int],
    reta_size: int = DEFAULT_RETA_SIZE,
) -> tuple[int, ...]:
    """Spread ``reta_size`` entries over queues by weight.

    Uses deterministic smooth weighted round-robin (tie-break by lowest
    queue index) so entries are interleaved across the table rather than
    clustered, while each queue receives approximately its proportional
    share (exact when the weights divide the table size).
    """
    _validate_rx_queues(rx_queues)
    _validate_reta_size(reta_size)
    values = tuple(weights)
    if len(values) != rx_queues:
        raise ValueError(
            f"weights must have one value per RX queue ({rx_queues}), "
            f"got {len(values)}"
        )
    for queue, weight in enumerate(values):
        _check_int(f"weight for queue {queue}", weight)
        if weight < 0:
            raise ValueError(
                f"weight for queue {queue} must not be negative, "
                f"got {weight}"
            )
    total = sum(values)
    if total == 0:
        raise ValueError("weights must sum to at least 1")
    current = [0] * rx_queues
    entries: list[int] = []
    for _ in range(reta_size):
        for queue in range(rx_queues):
            current[queue] += values[queue]
        best = max(range(rx_queues), key=lambda q: (current[q], -q))
        current[best] -= total
        entries.append(best)
    return tuple(entries)


def table_masks(reta_size: int) -> tuple[int, ...]:
    """Return the full-table mask for each 64-entry group."""
    _validate_reta_size(reta_size)
    groups = (reta_size + RETA_GROUP_SIZE - 1) // RETA_GROUP_SIZE
    masks = []
    for index in range(groups):
        remaining = reta_size - index * RETA_GROUP_SIZE
        if remaining >= RETA_GROUP_SIZE:
            masks.append(RETA_MASK_ALL)
        else:
            masks.append((1 << remaining) - 1)
    return tuple(masks)


def _validate_masks(
    masks: Sequence[int], reta_size: int
) -> tuple[int, ...]:
    allowed = table_masks(reta_size)
    values = tuple(masks)
    if len(values) != len(allowed):
        raise ValueError(
            f"expected {len(allowed)} group mask(s) for {reta_size} "
            f"entries, got {len(values)}"
        )
    for index, (mask, allow) in enumerate(zip(values, allowed)):
        _check_int(f"mask[{index}]", mask)
        if not 0 <= mask <= _U64_MAX:
            raise ValueError(
                f"mask[{index}] must fit in 64 bits, got {mask}"
            )
        if mask & ~allow:
            raise ValueError(
                f"mask[{index}] has bits set beyond the {reta_size}-entry "
                "table"
            )
        if mask == 0:
            raise ValueError(
                f"mask[{index}] must select at least one entry"
            )
    return values


@dataclass(frozen=True)
class RetaGroup:
    """One ``rte_eth_rss_reta_entry64`` group: mask plus 64 entries."""

    mask: int
    entries: tuple[int, ...]

    def __post_init__(self) -> None:
        _check_int("mask", self.mask)
        if not 0 <= self.mask <= _U64_MAX:
            raise ValueError(
                f"mask must fit in 64 bits, got {self.mask}"
            )
        values = tuple(self.entries)
        if len(values) != RETA_GROUP_SIZE:
            raise ValueError(
                f"RetaGroup needs {RETA_GROUP_SIZE} entries, "
                f"got {len(values)}"
            )
        for index, entry in enumerate(values):
            if isinstance(entry, bool) or not isinstance(entry, int):
                raise ValueError(
                    f"entry {index} must be an integer, got {entry!r}"
                )
            if not 0 <= entry <= _U16_MAX:
                raise ValueError(
                    f"entry {index} must fit in 16 bits, got {entry}"
                )
        object.__setattr__(self, "entries", values)

    def to_bytes(self) -> bytes:
        return _GROUP_STRUCT.pack(self.mask, *self.entries)

    def to_dict(self) -> dict[str, Any]:
        return {
            "mask": f"0x{self.mask:016x}",
            "mask_value": self.mask,
            "entries": list(self.entries),
        }


def encode_reta_conf(groups: Sequence[RetaGroup]) -> bytes:
    """Encode ``RetaGroup`` records as ``reta_conf`` bytes."""
    items = tuple(groups)
    if not items:
        raise ValueError("at least one RETA group is required")
    for group in items:
        if not isinstance(group, RetaGroup):
            raise ValueError(
                f"expected RetaGroup, got {type(group).__name__}"
            )
    return b"".join(group.to_bytes() for group in items)


def decode_reta_conf(data: bytes) -> tuple[RetaGroup, ...]:
    """Decode ``reta_conf`` bytes back into ``RetaGroup`` records."""
    if not isinstance(data, (bytes, bytearray)):
        raise ValueError(
            f"RETA payload must be bytes, got {type(data).__name__}"
        )
    raw = bytes(data)
    if not raw:
        raise ValueError("RETA payload must not be empty")
    if len(raw) % RETA_ENTRY64_SIZE:
        raise ValueError(
            "RETA payload must be a multiple of "
            f"{RETA_ENTRY64_SIZE} bytes, got {len(raw)}"
        )
    groups = []
    for offset in range(0, len(raw), RETA_ENTRY64_SIZE):
        mask, *entries = _GROUP_STRUCT.unpack_from(raw, offset)
        groups.append(RetaGroup(mask, tuple(entries)))
    return tuple(groups)


def pack_reta_groups(
    entries: Sequence[int],
    *,
    rx_queues: int | None = None,
    masks: Sequence[int] | None = None,
) -> tuple[RetaGroup, ...]:
    """Pad a RETA into 64-entry groups with masks for valid entries."""
    values = tuple(entries)
    reta_size = _validate_reta_size(len(values))
    if rx_queues is not None:
        _validate_rx_queues(rx_queues)
        _validate_entries(values, rx_queues, reta_size)
    else:
        for index, entry in enumerate(values):
            _check_int(f"RETA entry {index}", entry)
            if not 0 <= entry <= _U16_MAX:
                raise ValueError(
                    f"RETA entry {index} must fit in 16 bits, got {entry}"
                )
    group_masks = (
        table_masks(reta_size)
        if masks is None
        else _validate_masks(masks, reta_size)
    )
    groups = []
    for index, mask in enumerate(group_masks):
        start = index * RETA_GROUP_SIZE
        chunk = values[start:start + RETA_GROUP_SIZE]
        padded = chunk + (0,) * (RETA_GROUP_SIZE - len(chunk))
        groups.append(RetaGroup(mask, padded))
    return tuple(groups)


@dataclass(frozen=True)
class DpdkRetaPlan:
    """Validated ``rte_eth_dev_rss_reta_update`` call for one port.

    Supply either explicit ``entries`` (one RX queue index per table slot)
    or ``weights`` (one non-negative weight per RX queue); with neither,
    the default round-robin table is used. ``masks`` optionally selects a
    subset of entries per 64-entry group for a partial table update.
    """

    port_id: int = 0
    rx_queues: int = 2
    reta_size: int = DEFAULT_RETA_SIZE
    entries: tuple[int, ...] | None = None
    weights: tuple[int, ...] | None = None
    masks: tuple[int, ...] | None = None

    def __post_init__(self) -> None:
        _check_int("port_id", self.port_id)
        if not 0 <= self.port_id < RTE_MAX_PORTS:
            raise ValueError(
                f"port_id must be below {RTE_MAX_PORTS}, "
                f"got {self.port_id}"
            )
        _validate_rx_queues(self.rx_queues)
        _validate_reta_size(self.reta_size)
        if self.entries is not None and self.weights is not None:
            raise ValueError("provide either entries or weights, not both")
        if self.weights is not None:
            resolved = weighted_reta(
                self.rx_queues, self.weights, self.reta_size
            )
            object.__setattr__(
                self, "weights", tuple(self.weights)
            )
        elif self.entries is not None:
            resolved = _validate_entries(
                self.entries, self.rx_queues, self.reta_size
            )
        else:
            resolved = default_reta(self.rx_queues, self.reta_size)
        object.__setattr__(self, "entries", resolved)
        if self.masks is not None:
            object.__setattr__(
                self, "masks", _validate_masks(self.masks, self.reta_size)
            )

    @property
    def group_count(self) -> int:
        return (
            self.reta_size + RETA_GROUP_SIZE - 1
        ) // RETA_GROUP_SIZE

    @property
    def groups(self) -> tuple[RetaGroup, ...]:
        return pack_reta_groups(
            self.entries or (),
            rx_queues=self.rx_queues,
            masks=self.masks,
        )

    @property
    def payload(self) -> bytes:
        return encode_reta_conf(self.groups)

    @property
    def payload_hex(self) -> str:
        return self.payload.hex()

    def queue_counts(self) -> list[int]:
        counts = [0] * self.rx_queues
        for queue in self.entries or ():
            counts[queue] += 1
        return counts

    def step(self) -> DpdkInitStep:
        payload = self.payload
        return DpdkInitStep(
            function="rte_eth_dev_rss_reta_update",
            arguments={
                "port_id": self.port_id,
                "reta_conf_hex": payload.hex(),
                "reta_conf_bytes": len(payload),
                "reta_size": self.reta_size,
            },
            description=(
                f"program {self.reta_size} RSS redirection entries "
                f"across {self.rx_queues} RX queues on port "
                f"{self.port_id}"
            ),
        )

    def build_rss(self, key: bytes = DEFAULT_RSS_KEY) -> DpdkRss:
        """Return the ``DpdkRss`` selector configured with this RETA."""
        return DpdkRss(
            self.rx_queues, key=key, reta=self.entries
        )

    def to_dict(self) -> dict[str, Any]:
        payload = self.payload
        return {
            "port_id": self.port_id,
            "rx_queues": self.rx_queues,
            "reta_size": self.reta_size,
            "entries": list(self.entries or ()),
            "weights": (
                list(self.weights) if self.weights is not None else None
            ),
            "masks": (
                list(self.masks) if self.masks is not None else None
            ),
            "queue_counts": self.queue_counts(),
            "group_size": RETA_GROUP_SIZE,
            "group_bytes": RETA_ENTRY64_SIZE,
            "groups": [group.to_dict() for group in self.groups],
            "payload_hex": payload.hex(),
            "payload_bytes": len(payload),
            "step": self.step().to_dict(),
            "summary": {
                "port_id": self.port_id,
                "rx_queues": self.rx_queues,
                "reta_size": self.reta_size,
                "groups": self.group_count,
                "payload_bytes": len(payload),
            },
        }


def describe_dpdk_reta(plan: DpdkRetaPlan) -> dict[str, Any]:
    return plan.to_dict()
