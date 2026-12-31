"""DPDK port statistics and link-status ABI, query plan, and link monitor (Phase 4).

``firebreak.dpdkinit`` plans bringing an ethdev port up and
``firebreak.dpdkexec`` runs that plan against a simulated runtime; a live
DPDK adapter also needs the read side that reports how the port is doing:
``rte_eth_stats_get(port_id, &stats)``, ``rte_eth_stats_reset(port_id)``,
and ``rte_eth_link_get(port_id, &link)`` /
``rte_eth_link_get_nowait(port_id, &link)``. This module models that surface
without calling DPDK:

- :class:`EthStats` encodes and decodes ``struct rte_eth_stats`` (704 bytes:
eight little-endian u64 scalars plus five 16-entry u64 per-queue counter
arrays) and :func:`stats_delta` diffs two snapshots into non-negative
per-counter increments, rejecting counts that went backwards.
- :class:`EthLink` encodes and decodes ``struct rte_eth_link`` (8 bytes:
little-endian u32 speed, the duplex/autoneg/status bitfield, padding) over
the known ``RTE_ETH_SPEED_NUM_*`` speeds.
- :class:`DpdkStatsPlan` validates a port id and renders the ordered read
calls (optional stats reset, stats read, blocking or non-blocking link
read) as :class:`~firebreak.dpdkinit.DpdkInitStep` records.
- :class:`PortHealthMonitor` folds polled link and stats snapshots into
link up/down transitions, speed/duplex/autoneg changes, stats-reset
detection, error deltas, and a fail-closed health verdict that is ``up``
only when the link is up and matches the expected speed and duplex.
- :func:`describe_dpdk_stats` and ``firebreak dpdk-stats`` render the plan
plus any decoded stats/link blobs as text or one JSON document.

See docs/dpdk-stats.md.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Any, Mapping, Sequence

from .dpdkinit import RTE_MAX_PORTS, DpdkInitStep

RTE_ETHDEV_QUEUE_STAT_CNTRS = 16

ETH_STATS_SCALAR_FIELDS = (
    "ipackets",
    "opackets",
    "ibytes",
    "obytes",
    "imissed",
    "ierrors",
    "oerrors",
    "rx_nombuf",
)
ETH_STATS_QUEUE_FIELDS = (
    "q_ipackets",
    "q_opackets",
    "q_ibytes",
    "q_obytes",
    "q_errors",
)
ETH_STATS_SIZE = (
    len(ETH_STATS_SCALAR_FIELDS)
    + len(ETH_STATS_QUEUE_FIELDS) * RTE_ETHDEV_QUEUE_STAT_CNTRS
) * 8
ETH_LINK_SIZE = 8

_U64_MAX = (1 << 64) - 1
_STATS_STRUCT = struct.Struct("<" + "Q" * (ETH_STATS_SIZE // 8))
_LINK_STRUCT = struct.Struct("<IH2x")

# DPDK RTE_ETH_SPEED_NUM_* values, in Mbps.
LINK_SPEED_NAMES = {
    0: "none",
    10: "10M",
    100: "100M",
    1000: "1G",
    2500: "2.5G",
    5000: "5G",
    10000: "10G",
    25000: "25G",
    40000: "40G",
    50000: "50G",
    100000: "100G",
    200000: "200G",
    250000: "250G",
    400000: "400G",
    800000: "800G",
}

LINK_DUPLEX_HALF = 0
LINK_DUPLEX_FULL = 1
LINK_DOWN = 0
LINK_UP = 1
LINK_FIXED = 0
LINK_AUTONEG = 1

_LINK_DUPLEX_BIT = 1 << 0
_LINK_AUTONEG_BIT = 1 << 1
_LINK_STATUS_BIT = 1 << 2
_LINK_KNOWN_BITS = _LINK_DUPLEX_BIT | _LINK_AUTONEG_BIT | _LINK_STATUS_BIT

HEALTH_UNKNOWN = "unknown"
HEALTH_UP = "up"
HEALTH_DOWN = "down"
HEALTH_DEGRADED = "degraded"


def _check_int(name: str, value: int) -> None:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an integer, got {value!r}")


def _check_bool(name: str, value: bool) -> bool:
    if not isinstance(value, bool):
        raise ValueError(f"{name} must be a boolean, got {value!r}")
    return value


def _check_u64(name: str, value: int) -> int:
    _check_int(name, value)
    if not 0 <= value <= _U64_MAX:
        raise ValueError(f"{name} must fit in 64 bits, got {value}")
    return value


def _check_port_id(port_id: int) -> int:
    _check_int("port_id", port_id)
    if not 0 <= port_id < RTE_MAX_PORTS:
        raise ValueError(
            f"port_id must be below {RTE_MAX_PORTS}, got {port_id}"
        )
    return port_id


def _known_speeds() -> str:
    return ", ".join(str(value) for value in sorted(LINK_SPEED_NAMES))


def _check_speed(name: str, speed: int) -> int:
    _check_int(name, speed)
    if speed not in LINK_SPEED_NAMES:
        raise ValueError(
            f"{name} must be a known rte_eth_link speed "
            f"({_known_speeds()}), got {speed}"
        )
    return speed


def _check_queue_counters(name: str, values: Sequence[int]) -> tuple[int, ...]:
    if isinstance(values, (str, bytes, bytearray)):
        raise ValueError(
            f"{name} must be a sequence of {RTE_ETHDEV_QUEUE_STAT_CNTRS} "
            "integers"
        )
    try:
        items = tuple(values)
    except TypeError as exc:
        raise ValueError(
            f"{name} must be a sequence of {RTE_ETHDEV_QUEUE_STAT_CNTRS} "
            "integers"
        ) from exc
    if len(items) != RTE_ETHDEV_QUEUE_STAT_CNTRS:
        raise ValueError(
            f"{name} needs {RTE_ETHDEV_QUEUE_STAT_CNTRS} counters, "
            f"got {len(items)}"
        )
    return tuple(
        _check_u64(f"{name}[{index}]", item)
        for index, item in enumerate(items)
    )


@dataclass(frozen=True)
class EthStats:
    """Modelled ``struct rte_eth_stats`` (704 bytes little-endian)."""

    ipackets: int = 0
    opackets: int = 0
    ibytes: int = 0
    obytes: int = 0
    imissed: int = 0
    ierrors: int = 0
    oerrors: int = 0
    rx_nombuf: int = 0
    q_ipackets: tuple[int, ...] = (0,) * RTE_ETHDEV_QUEUE_STAT_CNTRS
    q_opackets: tuple[int, ...] = (0,) * RTE_ETHDEV_QUEUE_STAT_CNTRS
    q_ibytes: tuple[int, ...] = (0,) * RTE_ETHDEV_QUEUE_STAT_CNTRS
    q_obytes: tuple[int, ...] = (0,) * RTE_ETHDEV_QUEUE_STAT_CNTRS
    q_errors: tuple[int, ...] = (0,) * RTE_ETHDEV_QUEUE_STAT_CNTRS

    def __post_init__(self) -> None:
        for name in ETH_STATS_SCALAR_FIELDS:
            _check_u64(name, getattr(self, name))
        for name in ETH_STATS_QUEUE_FIELDS:
            object.__setattr__(
                self, name, _check_queue_counters(name, getattr(self, name))
            )

    @property
    def error_total(self) -> int:
        return self.ierrors + self.oerrors

    @property
    def drop_total(self) -> int:
        return self.imissed + self.rx_nombuf

    def pack(self) -> bytes:
        values = [
            getattr(self, name) for name in ETH_STATS_SCALAR_FIELDS
        ]
        for name in ETH_STATS_QUEUE_FIELDS:
            values.extend(getattr(self, name))
        return _STATS_STRUCT.pack(*values)

    def to_dict(self) -> dict[str, Any]:
        document: dict[str, Any] = {
            name: getattr(self, name) for name in ETH_STATS_SCALAR_FIELDS
        }
        for name in ETH_STATS_QUEUE_FIELDS:
            document[name] = list(getattr(self, name))
        document["error_total"] = self.error_total
        document["drop_total"] = self.drop_total
        return document


def pack_eth_stats(stats: EthStats) -> bytes:
    """Encode ``EthStats`` as a 704-byte ``struct rte_eth_stats``."""
    if not isinstance(stats, EthStats):
        raise ValueError(f"expected EthStats, got {type(stats).__name__}")
    return stats.pack()


def unpack_eth_stats(data: bytes) -> EthStats:
    """Decode 704 ``struct rte_eth_stats`` bytes into ``EthStats``."""
    if not isinstance(data, (bytes, bytearray)):
        raise ValueError(
            f"rte_eth_stats payload must be bytes, got {type(data).__name__}"
        )
    raw = bytes(data)
    if len(raw) != ETH_STATS_SIZE:
        raise ValueError(
            f"rte_eth_stats payload must be {ETH_STATS_SIZE} bytes, "
            f"got {len(raw)}"
        )
    values = _STATS_STRUCT.unpack(raw)
    offset = len(ETH_STATS_SCALAR_FIELDS)
    scalars = values[:offset]
    queues: dict[str, tuple[int, ...]] = {}
    for name in ETH_STATS_QUEUE_FIELDS:
        queues[name] = values[offset:offset + RTE_ETHDEV_QUEUE_STAT_CNTRS]
        offset += RTE_ETHDEV_QUEUE_STAT_CNTRS
    return EthStats(*scalars, **queues)


def stats_delta(previous: EthStats, current: EthStats) -> EthStats:
    """Return the per-counter increments from ``previous`` to ``current``.

    Counters are monotonic between resets; a counter that decreased raises
    ``ValueError`` (the caller saw a ``rte_eth_stats_reset`` or a fresh
    snapshot baseline).
    """
    if not isinstance(previous, EthStats):
        raise ValueError(f"expected EthStats, got {type(previous).__name__}")
    if not isinstance(current, EthStats):
        raise ValueError(f"expected EthStats, got {type(current).__name__}")
    values: dict[str, Any] = {}
    for name in ETH_STATS_SCALAR_FIELDS:
        before = getattr(previous, name)
        after = getattr(current, name)
        if after < before:
            raise ValueError(
                f"{name} decreased from {before} to {after} "
                "(statistics reset?)"
            )
        values[name] = after - before
    for name in ETH_STATS_QUEUE_FIELDS:
        before_queue = getattr(previous, name)
        after_queue = getattr(current, name)
        deltas = []
        for index, (before, after) in enumerate(
            zip(before_queue, after_queue)
        ):
            if after < before:
                raise ValueError(
                    f"{name}[{index}] decreased from {before} to {after} "
                    "(statistics reset?)"
                )
            deltas.append(after - before)
        values[name] = tuple(deltas)
    return EthStats(**values)


@dataclass(frozen=True)
class EthLink:
    """Modelled ``struct rte_eth_link`` (8 bytes little-endian)."""

    speed: int = 0
    duplex: str = "half"
    autoneg: bool = False
    up: bool = False

    def __post_init__(self) -> None:
        _check_speed("speed", self.speed)
        if self.duplex not in ("half", "full"):
            raise ValueError(
                f"duplex must be 'half' or 'full', got {self.duplex!r}"
            )
        _check_bool("autoneg", self.autoneg)
        _check_bool("up", self.up)

    @property
    def speed_name(self) -> str:
        return LINK_SPEED_NAMES[self.speed]

    def pack(self) -> bytes:
        flags = 0
        if self.duplex == "full":
            flags |= _LINK_DUPLEX_BIT
        if self.autoneg:
            flags |= _LINK_AUTONEG_BIT
        if self.up:
            flags |= _LINK_STATUS_BIT
        return _LINK_STRUCT.pack(self.speed, flags)

    def to_dict(self) -> dict[str, Any]:
        return {
            "speed": self.speed,
            "speed_name": self.speed_name,
            "duplex": self.duplex,
            "autoneg": self.autoneg,
            "up": self.up,
        }


def pack_eth_link(link: EthLink) -> bytes:
    """Encode ``EthLink`` as an 8-byte ``struct rte_eth_link``."""
    if not isinstance(link, EthLink):
        raise ValueError(f"expected EthLink, got {type(link).__name__}")
    return link.pack()


def unpack_eth_link(data: bytes) -> EthLink:
    """Decode 8 ``struct rte_eth_link`` bytes into ``EthLink``."""
    if not isinstance(data, (bytes, bytearray)):
        raise ValueError(
            f"rte_eth_link payload must be bytes, got {type(data).__name__}"
        )
    raw = bytes(data)
    if len(raw) != ETH_LINK_SIZE:
        raise ValueError(
            f"rte_eth_link payload must be {ETH_LINK_SIZE} bytes, "
            f"got {len(raw)}"
        )
    speed, flags = _LINK_STRUCT.unpack(raw)
    if flags & ~_LINK_KNOWN_BITS:
        unknown = flags & ~_LINK_KNOWN_BITS
        raise ValueError(
            f"unknown rte_eth_link flag bits 0x{unknown:x}"
        )
    return EthLink(
        speed=speed,
        duplex="full" if flags & _LINK_DUPLEX_BIT else "half",
        autoneg=bool(flags & _LINK_AUTONEG_BIT),
        up=bool(flags & _LINK_STATUS_BIT),
    )


@dataclass(frozen=True)
class DpdkStatsPlan:
    """Ordered stats/link read calls for one DPDK port."""

    port_id: int = 0
    reset_stats: bool = False
    link_nowait: bool = False

    def __post_init__(self) -> None:
        _check_port_id(self.port_id)
        _check_bool("reset_stats", self.reset_stats)
        _check_bool("link_nowait", self.link_nowait)

    def steps(self) -> tuple[DpdkInitStep, ...]:
        steps: list[DpdkInitStep] = []
        if self.reset_stats:
            steps.append(
                DpdkInitStep(
                    function="rte_eth_stats_reset",
                    arguments={"port_id": self.port_id},
                    description=(
                        f"reset statistics counters on port {self.port_id}"
                    ),
                )
            )
        steps.append(
            DpdkInitStep(
                function="rte_eth_stats_get",
                arguments={
                    "port_id": self.port_id,
                    "stats_bytes": ETH_STATS_SIZE,
                    "queue_stat_counters": RTE_ETHDEV_QUEUE_STAT_CNTRS,
                },
                description=(
                    f"read {ETH_STATS_SIZE}-byte rte_eth_stats from port "
                    f"{self.port_id} (8 scalars + 5x"
                    f"{RTE_ETHDEV_QUEUE_STAT_CNTRS} per-queue counters)"
                ),
            )
        )
        link_function = (
            "rte_eth_link_get_nowait"
            if self.link_nowait
            else "rte_eth_link_get"
        )
        link_description = (
            "read rte_eth_link without waiting for link-up"
            if self.link_nowait
            else "read rte_eth_link (waits for link status)"
        )
        steps.append(
            DpdkInitStep(
                function=link_function,
                arguments={
                    "port_id": self.port_id,
                    "link_bytes": ETH_LINK_SIZE,
                },
                description=(
                    f"{link_description} on port {self.port_id}"
                ),
            )
        )
        return tuple(steps)

    def to_dict(self) -> dict[str, Any]:
        steps = self.steps()
        return {
            "port_id": self.port_id,
            "reset_stats": self.reset_stats,
            "link_nowait": self.link_nowait,
            "abi": {
                "eth_stats_size": ETH_STATS_SIZE,
                "queue_stat_counters": RTE_ETHDEV_QUEUE_STAT_CNTRS,
                "scalar_fields": list(ETH_STATS_SCALAR_FIELDS),
                "queue_fields": list(ETH_STATS_QUEUE_FIELDS),
                "eth_link_size": ETH_LINK_SIZE,
            },
            "steps": [step.to_dict() for step in steps],
            "summary": {
                "port_id": self.port_id,
                "steps": len(steps),
                "reset_stats": self.reset_stats,
                "link_nowait": self.link_nowait,
                "stats_bytes": ETH_STATS_SIZE,
                "link_bytes": ETH_LINK_SIZE,
            },
        }


@dataclass(frozen=True)
class PortObservation:
    """Result of one :meth:`PortHealthMonitor.observe` poll."""

    poll: int
    link: EthLink
    health: str
    changed: bool
    events: tuple[str, ...]
    stats_delta: EthStats | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "poll": self.poll,
            "link": self.link.to_dict(),
            "health": self.health,
            "changed": self.changed,
            "events": list(self.events),
            "stats_delta": (
                self.stats_delta.to_dict()
                if self.stats_delta is not None
                else None
            ),
        }


class PortHealthMonitor:
    """Fold polled link and stats snapshots into a fail-closed health state.

    Health is ``down`` when the link is down, ``degraded`` when the link is
    up but does not match ``expected_speed`` or ``require_full_duplex``, and
    ``up`` only when it is healthy; ``accepting`` is true only for ``up``.
    The first poll records the initial link transition from ``unknown``.
    """

    def __init__(
        self,
        port_id: int = 0,
        *,
        expected_speed: int | None = None,
        require_full_duplex: bool = False,
    ) -> None:
        _check_port_id(port_id)
        if expected_speed is not None:
            _check_int("expected_speed", expected_speed)
            positive = (
                value for value in sorted(LINK_SPEED_NAMES) if value > 0
            )
            known = ", ".join(str(value) for value in positive)
            if (
                expected_speed <= 0
                or expected_speed not in LINK_SPEED_NAMES
            ):
                raise ValueError(
                    "expected_speed must be a positive known speed "
                    f"({known}), got {expected_speed}"
                )
        _check_bool("require_full_duplex", require_full_duplex)
        self.port_id = port_id
        self.expected_speed = expected_speed
        self.require_full_duplex = require_full_duplex
        self._link: EthLink | None = None
        self._stats: EthStats | None = None
        self._health = HEALTH_UNKNOWN
        self._last_delta: EthStats | None = None
        self.polls = 0
        self.link_up_polls = 0
        self.link_down_polls = 0
        self.degraded_polls = 0
        self.up_transitions = 0
        self.down_transitions = 0
        self.speed_changes = 0
        self.duplex_changes = 0
        self.autoneg_changes = 0
        self.stats_resets = 0
        self.events: list[dict[str, Any]] = []

    @property
    def health(self) -> str:
        return self._health

    @property
    def accepting(self) -> bool:
        return self._health == HEALTH_UP

    @property
    def link(self) -> EthLink | None:
        return self._link

    @property
    def last_stats(self) -> EthStats | None:
        return self._stats

    @property
    def last_delta(self) -> EthStats | None:
        return self._last_delta

    def evaluate(self, link: EthLink) -> str:
        """Return the health verdict for one link (no state change)."""
        if not isinstance(link, EthLink):
            raise ValueError(f"expected EthLink, got {type(link).__name__}")
        if not link.up:
            return HEALTH_DOWN
        if (
            self.expected_speed is not None
            and link.speed != self.expected_speed
        ):
            return HEALTH_DEGRADED
        if self.require_full_duplex and link.duplex != "full":
            return HEALTH_DEGRADED
        return HEALTH_UP

    def observe(
        self, link: EthLink, stats: EthStats | None = None
    ) -> PortObservation:
        if not isinstance(link, EthLink):
            raise ValueError(f"expected EthLink, got {type(link).__name__}")
        if stats is not None and not isinstance(stats, EthStats):
            raise ValueError(
                f"expected EthStats, got {type(stats).__name__}"
            )
        self.polls += 1
        events: list[tuple[str, str]] = []
        previous_link = self._link
        if previous_link is None:
            if link.up:
                self.up_transitions += 1
                events.append((
                    "link-up",
                    f"speed={link.speed_name} duplex={link.duplex} "
                    f"autoneg={'on' if link.autoneg else 'off'}",
                ))
            else:
                self.down_transitions += 1
                events.append(("link-down", "no link at first poll"))
        else:
            if previous_link.up != link.up:
                if link.up:
                    self.up_transitions += 1
                    events.append((
                        "link-up",
                        f"speed={link.speed_name} duplex={link.duplex} "
                        f"autoneg={'on' if link.autoneg else 'off'}",
                    ))
                else:
                    self.down_transitions += 1
                    events.append((
                        "link-down",
                        f"previous speed={previous_link.speed_name}",
                    ))
            if previous_link.speed != link.speed:
                self.speed_changes += 1
                events.append((
                    "speed-change",
                    f"{previous_link.speed_name} -> {link.speed_name}",
                ))
            if previous_link.duplex != link.duplex:
                self.duplex_changes += 1
                events.append((
                    "duplex-change",
                    f"{previous_link.duplex} -> {link.duplex}",
                ))
            if previous_link.autoneg != link.autoneg:
                self.autoneg_changes += 1
                events.append((
                    "autoneg-change",
                    f"{'on' if previous_link.autoneg else 'off'} -> "
                    f"{'on' if link.autoneg else 'off'}",
                ))
        health = self.evaluate(link)
        delta: EthStats | None = None
        if stats is not None:
            if self._stats is not None:
                try:
                    delta = stats_delta(self._stats, stats)
                except ValueError:
                    self.stats_resets += 1
                    events.append((
                        "stats-reset",
                        "counter decreased; baseline re-armed",
                    ))
            self._stats = stats
        health_changed = health != self._health
        self._health = health
        self._link = link
        self._last_delta = delta
        if link.up:
            self.link_up_polls += 1
        else:
            self.link_down_polls += 1
        if health == HEALTH_DEGRADED:
            self.degraded_polls += 1
        for name, detail in events:
            self.events.append({
                "poll": self.polls,
                "event": name,
                "detail": detail,
            })
        changed = (
            previous_link is None
            or previous_link != link
            or health_changed
            or bool(events)
        )
        return PortObservation(
            poll=self.polls,
            link=link,
            health=health,
            changed=changed,
            events=tuple(name for name, _ in events),
            stats_delta=delta,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "port_id": self.port_id,
            "expected_speed": self.expected_speed,
            "expected_speed_name": (
                LINK_SPEED_NAMES[self.expected_speed]
                if self.expected_speed is not None
                else None
            ),
            "require_full_duplex": self.require_full_duplex,
            "polls": self.polls,
            "health": self._health,
            "accepting": self.accepting,
            "link_up_polls": self.link_up_polls,
            "link_down_polls": self.link_down_polls,
            "degraded_polls": self.degraded_polls,
            "up_transitions": self.up_transitions,
            "down_transitions": self.down_transitions,
            "speed_changes": self.speed_changes,
            "duplex_changes": self.duplex_changes,
            "autoneg_changes": self.autoneg_changes,
            "stats_resets": self.stats_resets,
            "link": (
                self._link.to_dict() if self._link is not None else None
            ),
            "stats_delta": (
                self._last_delta.to_dict()
                if self._last_delta is not None
                else None
            ),
            "events": list(self.events),
        }


def describe_dpdk_stats(
    plan: DpdkStatsPlan,
    *,
    stats: EthStats | None = None,
    previous_stats: EthStats | None = None,
    link: EthLink | None = None,
    expected_speed: int | None = None,
    require_full_duplex: bool = False,
) -> dict[str, Any]:
    """Render the stats plan plus any decoded snapshots as one document."""
    if not isinstance(plan, DpdkStatsPlan):
        raise ValueError(
            f"expected DpdkStatsPlan, got {type(plan).__name__}"
        )
    if stats is not None and not isinstance(stats, EthStats):
        raise ValueError(f"expected EthStats, got {type(stats).__name__}")
    if previous_stats is not None:
        if not isinstance(previous_stats, EthStats):
            raise ValueError(
                f"expected EthStats, got {type(previous_stats).__name__}"
            )
        if stats is None:
            raise ValueError("previous_stats requires stats")
    if link is not None and not isinstance(link, EthLink):
        raise ValueError(f"expected EthLink, got {type(link).__name__}")
    if link is None and (
        expected_speed is not None or require_full_duplex
    ):
        raise ValueError(
            "expected_speed and require_full_duplex require a link"
        )
    delta = None
    if previous_stats is not None and stats is not None:
        delta = stats_delta(previous_stats, stats)
    monitor_document = None
    if link is not None:
        monitor = PortHealthMonitor(
            port_id=plan.port_id,
            expected_speed=expected_speed,
            require_full_duplex=require_full_duplex,
        )
        monitor.observe(link, stats)
        monitor_document = monitor.to_dict()
    return {
        "port_id": plan.port_id,
        "plan": plan.to_dict(),
        "stats": stats.to_dict() if stats is not None else None,
        "stats_previous": (
            previous_stats.to_dict()
            if previous_stats is not None
            else None
        ),
        "stats_delta": delta.to_dict() if delta is not None else None,
        "link": link.to_dict() if link is not None else None,
        "monitor": monitor_document,
    }


def _format_argument(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (list, tuple)):
        return ",".join(str(item) for item in value)
    return str(value)


def format_dpdk_stats_lines(document: Mapping[str, Any]) -> list[str]:
    plan = document["plan"]
    summary = plan["summary"]
    lines = [
        f"DPDK port stats plan: port {summary['port_id']}, "
        f"{summary['steps']} step(s) "
        f"(rte_eth_stats {summary['stats_bytes']} bytes, "
        f"rte_eth_link {summary['link_bytes']} bytes)"
    ]
    for index, step in enumerate(plan["steps"], start=1):
        arguments = ", ".join(
            f"{name}={_format_argument(value)}"
            for name, value in step["arguments"].items()
        )
        lines.append(
            f"  {index}. {step['function']}({arguments}) - "
            f"{step['description']}"
        )
    stats = document["stats"]
    if stats is not None:
        lines.append(
            "stats: "
            + " ".join(
                f"{name}={stats[name]}"
                for name in ETH_STATS_SCALAR_FIELDS
            )
            + f" errors={stats['error_total']} drops={stats['drop_total']}"
        )
        for name in ETH_STATS_QUEUE_FIELDS:
            values = stats[name]
            if any(values):
                lines.append(
                    f"  {name}: "
                    + ", ".join(
                        f"{queue}={value}"
                        for queue, value in enumerate(values)
                        if value
                    )
                )
    delta = document["stats_delta"]
    if delta is not None:
        lines.append(
            "delta: "
            + " ".join(
                f"{name}=+{delta[name]}"
                for name in ETH_STATS_SCALAR_FIELDS
            )
            + f" errors=+{delta['error_total']} "
            + f"drops=+{delta['drop_total']}"
        )
        for name in ETH_STATS_QUEUE_FIELDS:
            values = delta[name]
            if any(values):
                lines.append(
                    f"  {name}: "
                    + ", ".join(
                        f"{queue}=+{value}"
                        for queue, value in enumerate(values)
                        if value
                    )
                )
    link = document["link"]
    if link is not None:
        lines.append(
            f"link: {'up' if link['up'] else 'down'}, "
            f"speed={link['speed_name']}, duplex={link['duplex']}, "
            f"autoneg={'on' if link['autoneg'] else 'off'}"
        )
    monitor = document["monitor"]
    if monitor is not None:
        lines.append(
            f"health: {monitor['health']} "
            f"({'accepting' if monitor['accepting'] else 'fail-closed'})"
        )
        for event in monitor["events"]:
            lines.append(
                f"  event poll {event['poll']}: {event['event']} "
                f"({event['detail']})"
            )
    return lines
