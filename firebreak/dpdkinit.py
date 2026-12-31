"""DPDK EAL, mempool, and port bring-up plan (Phase 4).

The DPDK models in ``firebreak.dpdk`` and ``firebreak.dpdkqueue`` start from
an already-running port: mbuf pools, RX/TX rings, and multi-queue RSS exist
as Python objects, with a simulated peer standing in for the NIC. A real
DPDK adapter first has to bring the port up: parse EAL arguments, create the
mbuf pool, configure the port with its offloads and RSS settings, set the
MTU, set up every RX/TX queue, start the port, and optionally enable
promiscuous mode.

This module plans that bring-up without calling DPDK:

- ``DpdkEalConfig`` validates the EAL settings (lcores, channels, socket
  memory, prefix, IOVA mode, hugepage dir, allow/block PCI devices, vdevs,
  ``--no-huge``, log level) and renders the ``rte_eal_init`` ``argv`` list.
- ``DpdkMempoolConfig`` validates a ``rte_pktmbuf_pool_create`` config and
  estimates its mbuf area size.
- ``DpdkPortConfig`` validates port id, MTU, promiscuous mode, the modelled
  RX/TX offload flag subsets, RSS key/hash flags, queue counts, and
  power-of-two RX/TX descriptor counts.
- ``DpdkInitPlan`` cross-validates the EAL config, unique mempools, and
  unique ports, and renders the ordered bring-up steps as a JSON-friendly
  document.

``firebreak dpdk-plan`` prints the plan as text or ``--json``. A Linux DPDK
adapter can walk the steps against a real EAL/ethdev library and then drive
``DpdkSource``/``DpdkVerdictSink`` with ``rte_eth_rx_burst``/
``rte_eth_tx_burst``. The offload, RSS hash, and minimum ring constants are
modelled from ``rte_ethdev.h``. See docs/dpdk-init.md.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Iterable, Sequence

from .dpdkqueue import DEFAULT_RSS_KEY
from .dpdkqueue import RSS_KEY_SIZE as RTE_ETH_RSS_KEY_SIZE

RTE_ETHER_MIN_MTU = 68
RTE_ETHER_MAX_MTU = 9600
RTE_MBUF_DEFAULT_DATAROOM = 2176
RTE_PKTMBUF_HEADROOM = 128
RTE_MBUF_DEFAULT_BUF_SIZE = RTE_MBUF_DEFAULT_DATAROOM + RTE_PKTMBUF_HEADROOM
RTE_MBUF_HEADER_SIZE = 128
RTE_MEMPOOL_NAME_MAX = 32
RTE_MEMPOOL_CACHE_MAX = 512
RTE_MAX_QUEUES = 64
RTE_MIN_RING_DESC = 64
RTE_MAX_RING_DESC = 4096
RTE_MAX_PORTS = 32
RTE_SOCKET_ID_ANY = -1

# Modelled subset of rte_ethdev.h offload and RSS hash bits.
RX_OFFLOAD_NAMES = {
    "vlan-strip": 1 << 0,
    "ipv4-csum": 1 << 1,
    "udp-csum": 1 << 2,
    "tcp-csum": 1 << 3,
    "tcp-lro": 1 << 4,
    "qinq-strip": 1 << 5,
    "outer-ipv4-csum": 1 << 6,
    "scatter": 1 << 7,
    "timestamp": 1 << 8,
    "keep-crc": 1 << 10,
    "vlan-filter": 1 << 11,
    "vlan-extend": 1 << 12,
    "rss-hash": 1 << 13,
}

TX_OFFLOAD_NAMES = {
    "vlan-insert": 1 << 0,
    "ipv4-csum": 1 << 1,
    "udp-csum": 1 << 2,
    "tcp-csum": 1 << 3,
    "sctp-csum": 1 << 4,
    "tcp-tso": 1 << 5,
    "udp-tso": 1 << 6,
    "qinq-insert": 1 << 8,
    "multi-segs": 1 << 13,
    "mbuf-fast-free": 1 << 14,
}

RSS_HASH_NAMES = {
    "ipv4": 1 << 2,
    "frag-ipv4": 1 << 3,
    "tcp-ipv4": 1 << 4,
    "udp-ipv4": 1 << 5,
    "sctp-ipv4": 1 << 6,
    "other-ipv4": 1 << 7,
    "ipv6": 1 << 8,
    "frag-ipv6": 1 << 9,
    "tcp-ipv6": 1 << 10,
    "udp-ipv6": 1 << 11,
    "sctp-ipv6": 1 << 12,
    "other-ipv6": 1 << 13,
}

_BDF_RE = re.compile(
    r"^[0-9a-fA-F]{4}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}\.[0-7]$"
)
_NAME_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]*$")


def _check_uint(name: str, value: int, bits: int) -> None:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an integer, got {value!r}")
    if value < 0 or value >= (1 << bits):
        raise ValueError(f"{name} must fit in {bits} bits, got {value}")


def _check_name(name: str, value: str, max_len: int) -> None:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{name} must be a non-empty string")
    if len(value) > max_len:
        raise ValueError(
            f"{name} must be at most {max_len} characters, got {len(value)}"
        )
    if not _NAME_RE.match(value):
        raise ValueError(
            f"{name} {value!r} must start with a letter, digit, or "
            "underscore and contain only letters, digits, '_', '.', or '-'"
        )


def _check_power_of_two_range(
    name: str, value: int, minimum: int, maximum: int
) -> None:
    _check_uint(name, value, 16)
    if value < minimum or value > maximum or value & (value - 1):
        raise ValueError(
            f"{name} must be a power of two between {minimum} and "
            f"{maximum}, got {value}"
        )


def parse_offload_flags(
    value: str, names: dict[str, int] = RX_OFFLOAD_NAMES
) -> int:
    """Parse a comma-separated offload/RSS flag list into its bit mask."""
    text = value.strip()
    if not text or text.lower() == "none":
        return 0
    flags = 0
    for raw in text.split(","):
        token = raw.strip().lower().replace("_", "-")
        if not token:
            raise ValueError(f"empty flag in {value!r}")
        bit = names.get(token)
        if bit is None:
            known = ", ".join(names)
            raise ValueError(
                f"unknown flag {raw.strip()!r}; known flags: {known}"
            )
        flags |= bit
    return flags


def format_offload_flags(flags: int, names: dict[str, int]) -> list[str]:
    """Return the names of ``flags`` in table order, validating unknown bits."""
    _check_uint("flags", flags, 64)
    known = sum(names.values())
    unknown = flags & ~known
    if unknown:
        raise ValueError(f"unknown flag bits 0x{unknown:x}")
    return [name for name, bit in names.items() if flags & bit]


def _validate_lcores(value: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("lcores must be a non-empty string")
    text = value.strip()
    seen: set[int] = set()
    for part in text.split(","):
        part = part.strip()
        if not part:
            raise ValueError(f"empty lcores item in {value!r}")
        if "-" in part:
            bounds = part.split("-")
            if len(bounds) != 2:
                raise ValueError(f"invalid lcores range {part!r}")
            start_text, end_text = bounds
            try:
                start = int(start_text, 10)
                end = int(end_text, 10)
            except ValueError as exc:
                raise ValueError(f"invalid lcores range {part!r}") from exc
            if start < 0 or end < start or end > 1023:
                raise ValueError(f"lcores range {part!r} out of bounds")
            values = range(start, end + 1)
        else:
            try:
                cpu = int(part, 10)
            except ValueError as exc:
                raise ValueError(f"invalid lcore {part!r}") from exc
            if cpu < 0 or cpu > 1023:
                raise ValueError(f"lcore {cpu} out of bounds")
            values = (cpu,)
        for cpu in values:
            if cpu in seen:
                raise ValueError(f"lcore {cpu} is listed twice")
            seen.add(cpu)
    return text


def _validate_bdf(value: str) -> str:
    if not isinstance(value, str) or not _BDF_RE.match(value):
        raise ValueError(
            f"PCI device {value!r} must look like DDDD:BB:DD.F"
        )
    return value.lower()


def _validate_devices(name: str, values: Iterable[str]) -> tuple[str, ...]:
    devices = []
    seen: set[str] = set()
    for value in values:
        bdf = _validate_bdf(value)
        if bdf in seen:
            raise ValueError(f"duplicate {name} PCI device {bdf}")
        seen.add(bdf)
        devices.append(bdf)
    return tuple(devices)


def _validate_vdevs(values: Iterable[str]) -> tuple[str, ...]:
    vdevs = []
    seen: set[str] = set()
    for value in values:
        if not isinstance(value, str) or not value.strip():
            raise ValueError("vdev must be a non-empty string")
        if any(ch.isspace() for ch in value):
            raise ValueError(f"vdev {value!r} must not contain whitespace")
        if value in seen:
            raise ValueError(f"duplicate vdev {value!r}")
        seen.add(value)
        vdevs.append(value)
    return tuple(vdevs)


@dataclass(frozen=True)
class DpdkEalConfig:
    """Validated ``rte_eal_init`` arguments."""

    lcores: str = "0"
    channels: int = 4
    memory_mb: int = 512
    prefix: str = "firebreak"
    iova_mode: str = "va"
    hugepage_dir: str | None = None
    allow_devices: tuple[str, ...] = ()
    block_devices: tuple[str, ...] = ()
    vdevs: tuple[str, ...] = ()
    no_huge: bool = False
    log_level: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "lcores", _validate_lcores(self.lcores))
        _check_uint("channels", self.channels, 16)
        if not 1 <= self.channels <= 32:
            raise ValueError(
                f"channels must be between 1 and 32, got {self.channels}"
            )
        _check_uint("memory_mb", self.memory_mb, 32)
        if not 1 <= self.memory_mb <= (1 << 20):
            raise ValueError(
                f"memory_mb must be between 1 and {1 << 20}, "
                f"got {self.memory_mb}"
            )
        _check_name("prefix", self.prefix, 32)
        if self.iova_mode not in ("pa", "va"):
            raise ValueError(
                f"iova_mode must be 'pa' or 'va', got {self.iova_mode!r}"
            )
        if self.hugepage_dir is not None:
            if not isinstance(self.hugepage_dir, str) or (
                not self.hugepage_dir.strip()
            ):
                raise ValueError("hugepage_dir must be a non-empty string")
            if self.no_huge:
                raise ValueError(
                    "hugepage_dir cannot be combined with no_huge"
                )
        allow = _validate_devices("allow", self.allow_devices)
        block = _validate_devices("block", self.block_devices)
        overlap = sorted(set(allow) & set(block))
        if overlap:
            raise ValueError(
                "device cannot be both allowed and blocked: "
                + ", ".join(overlap)
            )
        object.__setattr__(self, "allow_devices", allow)
        object.__setattr__(self, "block_devices", block)
        object.__setattr__(self, "vdevs", _validate_vdevs(self.vdevs))
        if self.log_level is not None:
            if not isinstance(self.log_level, str) or not (
                self.log_level.strip()
            ):
                raise ValueError("log_level must be a non-empty string")
            if any(ch.isspace() for ch in self.log_level):
                raise ValueError(
                    f"log_level {self.log_level!r} must not contain "
                    "whitespace"
                )

    def argv(self) -> list[str]:
        """Render the ``rte_eal_init`` argv list (including argv[0])."""
        argv = [
            "firebreak",
            "-l",
            self.lcores,
            "-n",
            str(self.channels),
            "--socket-mem",
            str(self.memory_mb),
            "--file-prefix",
            self.prefix,
            "--iova-mode",
            self.iova_mode,
        ]
        if self.hugepage_dir is not None:
            argv.extend(["--huge-dir", self.hugepage_dir])
        for device in self.allow_devices:
            argv.extend(["-a", device])
        for device in self.block_devices:
            argv.extend(["-b", device])
        for vdev in self.vdevs:
            argv.extend(["--vdev", vdev])
        if self.no_huge:
            argv.append("--no-huge")
        if self.log_level is not None:
            argv.extend(["--log-level", self.log_level])
        return argv

    def to_dict(self) -> dict[str, Any]:
        argv = self.argv()
        return {
            "lcores": self.lcores,
            "channels": self.channels,
            "memory_mb": self.memory_mb,
            "prefix": self.prefix,
            "iova_mode": self.iova_mode,
            "hugepage_dir": self.hugepage_dir,
            "allow_devices": list(self.allow_devices),
            "block_devices": list(self.block_devices),
            "vdevs": list(self.vdevs),
            "no_huge": self.no_huge,
            "log_level": self.log_level,
            "argc": len(argv),
            "argv": argv,
        }


@dataclass(frozen=True)
class DpdkMempoolConfig:
    """Validated ``rte_pktmbuf_pool_create`` arguments."""

    name: str = "firebreak_mbufs"
    num_mbufs: int = 4095
    cache_size: int = 256
    data_room_size: int = RTE_MBUF_DEFAULT_BUF_SIZE
    priv_size: int = 0
    socket_id: int = 0

    def __post_init__(self) -> None:
        _check_name("mempool name", self.name, RTE_MEMPOOL_NAME_MAX)
        _check_uint("num_mbufs", self.num_mbufs, 32)
        if not 1 <= self.num_mbufs <= 1_000_000:
            raise ValueError(
                "num_mbufs must be between 1 and 1000000, "
                f"got {self.num_mbufs}"
            )
        _check_uint("cache_size", self.cache_size, 16)
        if self.cache_size:
            if (
                self.cache_size > RTE_MEMPOOL_CACHE_MAX
                or self.cache_size & (self.cache_size - 1)
            ):
                raise ValueError(
                    "cache_size must be 0 or a power of two up to "
                    f"{RTE_MEMPOOL_CACHE_MAX}, got {self.cache_size}"
                )
            if self.cache_size > self.num_mbufs:
                raise ValueError(
                    f"cache_size {self.cache_size} exceeds num_mbufs "
                    f"{self.num_mbufs}"
                )
        _check_uint("data_room_size", self.data_room_size, 32)
        if self.data_room_size < RTE_MBUF_DEFAULT_BUF_SIZE:
            raise ValueError(
                "data_room_size must be at least "
                f"{RTE_MBUF_DEFAULT_BUF_SIZE} (headroom + data room), "
                f"got {self.data_room_size}"
            )
        if self.data_room_size > 65536:
            raise ValueError(
                "data_room_size must be at most 65536, "
                f"got {self.data_room_size}"
            )
        _check_uint("priv_size", self.priv_size, 16)
        if self.priv_size > 4096 or self.priv_size % 8:
            raise ValueError(
                "priv_size must be a multiple of 8 up to 4096, "
                f"got {self.priv_size}"
            )
        if isinstance(self.socket_id, bool) or not isinstance(
            self.socket_id, int
        ):
            raise ValueError(
                f"socket_id must be an integer, got {self.socket_id!r}"
            )
        if self.socket_id < RTE_SOCKET_ID_ANY or self.socket_id > 255:
            raise ValueError(
                "socket_id must be -1 (any) or 0..255, "
                f"got {self.socket_id}"
            )

    @property
    def elt_size(self) -> int:
        raw = (
            RTE_MBUF_HEADER_SIZE + self.priv_size + self.data_room_size
        )
        return ((raw + 63) // 64) * 64

    @property
    def estimated_bytes(self) -> int:
        return self.num_mbufs * self.elt_size

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "num_mbufs": self.num_mbufs,
            "cache_size": self.cache_size,
            "data_room_size": self.data_room_size,
            "priv_size": self.priv_size,
            "socket_id": self.socket_id,
            "elt_size": self.elt_size,
            "estimated_bytes": self.estimated_bytes,
        }


@dataclass(frozen=True)
class DpdkPortConfig:
    """Validated ethdev port configuration for ``rte_eth_dev_configure``."""

    port_id: int = 0
    mtu: int = 1500
    promiscuous: bool = False
    rx_offloads: int = 0
    tx_offloads: int = 0
    rss: bool = False
    rss_hash_flags: int = 0
    rss_key: bytes = DEFAULT_RSS_KEY
    rx_queues: int = 1
    tx_queues: int = 1
    rx_desc: int = 64
    tx_desc: int = 64
    mempool: str = "firebreak_mbufs"
    socket_id: int = 0

    def __post_init__(self) -> None:
        _check_uint("port_id", self.port_id, 8)
        if self.port_id >= RTE_MAX_PORTS:
            raise ValueError(
                f"port_id must be below {RTE_MAX_PORTS}, "
                f"got {self.port_id}"
            )
        if not isinstance(self.mtu, int) or isinstance(self.mtu, bool):
            raise ValueError(f"mtu must be an integer, got {self.mtu!r}")
        if not RTE_ETHER_MIN_MTU <= self.mtu <= RTE_ETHER_MAX_MTU:
            raise ValueError(
                f"mtu must be between {RTE_ETHER_MIN_MTU} and "
                f"{RTE_ETHER_MAX_MTU}, got {self.mtu}"
            )
        format_offload_flags(self.rx_offloads, RX_OFFLOAD_NAMES)
        format_offload_flags(self.tx_offloads, TX_OFFLOAD_NAMES)
        _check_uint("rss_hash_flags", self.rss_hash_flags, 64)
        known_rss = sum(RSS_HASH_NAMES.values())
        unknown_rss = self.rss_hash_flags & ~known_rss
        if unknown_rss:
            raise ValueError(
                f"unknown rss_hash_flags bits 0x{unknown_rss:x}"
            )
        key = self.rss_key
        if isinstance(key, bytearray):
            key = bytes(key)
        if not isinstance(key, bytes):
            raise ValueError(
                f"rss_key must be bytes, got {type(self.rss_key).__name__}"
            )
        object.__setattr__(self, "rss_key", key)
        if self.rss:
            if len(self.rss_key) != RTE_ETH_RSS_KEY_SIZE:
                raise ValueError(
                    "rss_key must be "
                    f"{RTE_ETH_RSS_KEY_SIZE} bytes, got {len(self.rss_key)}"
                )
            if self.rss_hash_flags == 0:
                raise ValueError("rss requires rss_hash_flags")
        else:
            if self.rss_hash_flags:
                raise ValueError(
                    "rss_hash_flags requires rss to be enabled"
                )
        for label, count in (
            ("rx_queues", self.rx_queues),
            ("tx_queues", self.tx_queues),
        ):
            _check_uint(label, count, 16)
            if not 1 <= count <= RTE_MAX_QUEUES:
                raise ValueError(
                    f"{label} must be between 1 and {RTE_MAX_QUEUES}, "
                    f"got {count}"
                )
        _check_power_of_two_range(
            "rx_desc", self.rx_desc, RTE_MIN_RING_DESC, RTE_MAX_RING_DESC
        )
        _check_power_of_two_range(
            "tx_desc", self.tx_desc, RTE_MIN_RING_DESC, RTE_MAX_RING_DESC
        )
        _check_name("mempool", self.mempool, RTE_MEMPOOL_NAME_MAX)
        if isinstance(self.socket_id, bool) or not isinstance(
            self.socket_id, int
        ):
            raise ValueError(
                f"socket_id must be an integer, got {self.socket_id!r}"
            )
        if self.socket_id < RTE_SOCKET_ID_ANY or self.socket_id > 255:
            raise ValueError(
                "socket_id must be -1 (any) or 0..255, "
                f"got {self.socket_id}"
            )

    @property
    def rx_offload_names(self) -> list[str]:
        return format_offload_flags(self.rx_offloads, RX_OFFLOAD_NAMES)

    @property
    def tx_offload_names(self) -> list[str]:
        return format_offload_flags(self.tx_offloads, TX_OFFLOAD_NAMES)

    @property
    def rss_hash_names(self) -> list[str]:
        return format_offload_flags(self.rss_hash_flags, RSS_HASH_NAMES)

    def to_dict(self) -> dict[str, Any]:
        return {
            "port_id": self.port_id,
            "mtu": self.mtu,
            "promiscuous": self.promiscuous,
            "rx_offloads": self.rx_offloads,
            "rx_offload_names": self.rx_offload_names,
            "tx_offloads": self.tx_offloads,
            "tx_offload_names": self.tx_offload_names,
            "rss": self.rss,
            "rss_hash_flags": self.rss_hash_flags,
            "rss_hash_names": self.rss_hash_names,
            "rss_key_hex": self.rss_key.hex(),
            "rx_queues": self.rx_queues,
            "tx_queues": self.tx_queues,
            "rx_desc": self.rx_desc,
            "tx_desc": self.tx_desc,
            "mempool": self.mempool,
            "socket_id": self.socket_id,
        }


@dataclass(frozen=True)
class DpdkInitStep:
    """One ordered bring-up call a DPDK adapter must issue."""

    function: str
    arguments: dict[str, Any]
    description: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "function": self.function,
            "arguments": self.arguments,
            "description": self.description,
        }


class DpdkInitPlan:
    """Validated EAL, mempool, and port bring-up plan.

    ``eal`` is a :class:`DpdkEalConfig`, ``mempools`` one or more
    :class:`DpdkMempoolConfig`, and ``ports`` one or more
    :class:`DpdkPortConfig` whose ``mempool`` names exist in ``mempools``.
    Mempool names and port ids must be unique. :meth:`steps` renders the
    ordered calls; :meth:`to_dict` renders the whole plan as one JSON-friendly
    document.
    """

    def __init__(
        self,
        eal: DpdkEalConfig | None = None,
        mempools: Sequence[DpdkMempoolConfig] | None = None,
        ports: Sequence[DpdkPortConfig] | None = None,
    ) -> None:
        if eal is None:
            eal = DpdkEalConfig()
        if not isinstance(eal, DpdkEalConfig):
            raise ValueError(
                f"expected DpdkEalConfig, got {type(eal).__name__}"
            )
        pool_list = (
            [DpdkMempoolConfig()] if mempools is None else list(mempools)
        )
        if not pool_list:
            raise ValueError("at least one mempool is required")
        for pool in pool_list:
            if not isinstance(pool, DpdkMempoolConfig):
                raise ValueError(
                    "expected DpdkMempoolConfig, got "
                    f"{type(pool).__name__}"
                )
        port_list = [DpdkPortConfig()] if ports is None else list(ports)
        if not port_list:
            raise ValueError("at least one port is required")
        for port in port_list:
            if not isinstance(port, DpdkPortConfig):
                raise ValueError(
                    f"expected DpdkPortConfig, got {type(port).__name__}"
                )
        names: set[str] = set()
        for pool in pool_list:
            if pool.name in names:
                raise ValueError(f"duplicate mempool name {pool.name!r}")
            names.add(pool.name)
        port_ids: set[int] = set()
        for port in port_list:
            if port.port_id in port_ids:
                raise ValueError(f"duplicate port_id {port.port_id}")
            port_ids.add(port.port_id)
            if port.mempool not in names:
                raise ValueError(
                    f"port {port.port_id} references unknown mempool "
                    f"{port.mempool!r}"
                )
        self.eal = eal
        self.mempools = tuple(pool_list)
        self.ports = tuple(port_list)

    def steps(self) -> list[DpdkInitStep]:
        """Return the ordered bring-up calls."""
        argv = self.eal.argv()
        port_ids = [port.port_id for port in self.ports]
        steps = [
            DpdkInitStep(
                "rte_eal_init",
                {"argc": len(argv), "argv": argv},
                f"initialize EAL ({len(argv)} args) on lcores "
                f"{self.eal.lcores}",
            ),
            DpdkInitStep(
                "rte_eth_dev_count_avail",
                {"expected_ports": port_ids},
                "verify the requested ports are probed",
            ),
        ]
        for pool in self.mempools:
            steps.append(
                DpdkInitStep(
                    "rte_pktmbuf_pool_create",
                    {
                        "name": pool.name,
                        "n": pool.num_mbufs,
                        "cache_size": pool.cache_size,
                        "priv_size": pool.priv_size,
                        "data_room_size": pool.data_room_size,
                        "socket_id": pool.socket_id,
                    },
                    f"create mempool {pool.name} "
                    f"(~{pool.estimated_bytes} bytes)",
                )
            )
        for port in self.ports:
            port_conf: dict[str, Any] = {
                "rxmode": {
                    "offloads": port.rx_offloads,
                    "offload_names": port.rx_offload_names,
                },
                "txmode": {
                    "offloads": port.tx_offloads,
                    "offload_names": port.tx_offload_names,
                },
            }
            if port.rss:
                port_conf["rx_adv_conf"] = {
                    "rss_conf": {
                        "rss_key_hex": port.rss_key.hex(),
                        "rss_key_len": len(port.rss_key),
                        "rss_hf": port.rss_hash_flags,
                        "rss_hash_names": port.rss_hash_names,
                    }
                }
            steps.append(
                DpdkInitStep(
                    "rte_eth_dev_configure",
                    {
                        "port_id": port.port_id,
                        "nb_rx_queue": port.rx_queues,
                        "nb_tx_queue": port.tx_queues,
                        "port_conf": port_conf,
                    },
                    f"configure port {port.port_id} with "
                    f"{port.rx_queues} RX and {port.tx_queues} TX queues",
                )
            )
            steps.append(
                DpdkInitStep(
                    "rte_eth_dev_set_mtu",
                    {"port_id": port.port_id, "mtu": port.mtu},
                    f"set port {port.port_id} MTU to {port.mtu}",
                )
            )
            for queue in range(port.rx_queues):
                steps.append(
                    DpdkInitStep(
                        "rte_eth_rx_queue_setup",
                        {
                            "port_id": port.port_id,
                            "queue_id": queue,
                            "nb_rx_desc": port.rx_desc,
                            "socket_id": port.socket_id,
                            "mbuf_pool": port.mempool,
                        },
                        f"set up RX queue {queue} on port {port.port_id}",
                    )
                )
            for queue in range(port.tx_queues):
                steps.append(
                    DpdkInitStep(
                        "rte_eth_tx_queue_setup",
                        {
                            "port_id": port.port_id,
                            "queue_id": queue,
                            "nb_tx_desc": port.tx_desc,
                            "socket_id": port.socket_id,
                            "tx_conf": {"offloads": 0},
                        },
                        f"set up TX queue {queue} on port {port.port_id}",
                    )
                )
            steps.append(
                DpdkInitStep(
                    "rte_eth_dev_start",
                    {"port_id": port.port_id},
                    f"start port {port.port_id}",
                )
            )
            if port.promiscuous:
                steps.append(
                    DpdkInitStep(
                        "rte_eth_promiscuous_enable",
                        {"port_id": port.port_id},
                        "enable promiscuous mode on "
                        f"port {port.port_id}",
                    )
                )
        return steps

    def to_dict(self) -> dict[str, Any]:
        steps = self.steps()
        return {
            "eal": self.eal.to_dict(),
            "mempools": [pool.to_dict() for pool in self.mempools],
            "ports": [port.to_dict() for port in self.ports],
            "steps": [step.to_dict() for step in steps],
            "summary": {
                "mempools": len(self.mempools),
                "ports": len(self.ports),
                "steps": len(steps),
                "eal_argc": len(self.eal.argv()),
            },
        }


def describe_dpdk_init(plan: DpdkInitPlan) -> dict[str, Any]:
    """Render ``plan`` as the JSON-friendly bring-up document."""
    if not isinstance(plan, DpdkInitPlan):
        raise ValueError(
            f"expected DpdkInitPlan, got {type(plan).__name__}"
        )
    return plan.to_dict()
