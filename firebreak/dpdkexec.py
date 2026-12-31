"""DPDK bring-up executor, rollback, and teardown session (Phase 4).

:mod:`firebreak.dpdkinit` validates the EAL, mempool, and ethdev bring-up
plan (``firebreak dpdk-plan``); this module runs that plan. It mirrors the
AF_XDP and eBPF executors (:mod:`firebreak.xdpexec`,
:mod:`firebreak.bpfexec`):

- :func:`execute_dpdk_plan` walks ``DpdkInitPlan.steps()`` in order against
  an injectable runtime boundary: ``rte_eal_init``, the available-port
  check, ``rte_pktmbuf_pool_create``, ``rte_eth_dev_configure`` (RSS key and
  hash flags ride in ``port_conf``), ``rte_eth_dev_set_mtu``, per-queue
  ``rte_eth_rx_queue_setup`` / ``rte_eth_tx_queue_setup``,
  ``rte_eth_dev_start``, and optional ``rte_eth_promiscuous_enable``. A
  failure rolls back what was already created (stop started ports, close
  configured ports, free created mempools, in reverse order) before the
  error is re-raised.
- :class:`DpdkInitSession` owns the plan, runtime, created pool names,
  configured and started ports, and per-port queue ids. ``close()`` stops
  started ports, closes configured ports, and frees mempools in reverse
  order, attempting every cleanup even if an earlier one fails; rollback
  of a failed bring-up uses the same teardown and records errors in
  ``rollback_errors``.
- :class:`SimulatedDpdkRuntime` is an in-process reference ethdev state
  machine so the executor and its failure paths are testable on any host,
  including the Windows RTX 3090 host (which has no DPDK). It gates calls
  on EAL init and on configure/queue/start ordering, enforces offload and
  RSS capability masks, validates descriptor sizes and mempool references,
  keeps per-port state, records an event log, and supports fault injection
  per operation. A Linux ``libdpdk`` ctypes runtime implementing the same
  :class:`DpdkRuntime` method surface is the follow-up.

The same runtime boundary also carries the post-bring-up burst path:
``rte_eth_rx_burst`` returns :class:`DpdkBurstPacket` handles, and
``rte_eth_tx_burst`` / ``rte_pktmbuf_free`` consume or release those
handles. :class:`SimulatedDpdkRuntime` implements the burst path over
:class:`firebreak.dpdkqueue.DpdkQueuePort` / ``DpdkQueuePeer`` built from
the plan's mempool and queue configuration, so :mod:`firebreak.dpdkburst`
can drive a started port through the runtime boundary on any host.
``firebreak dpdk-exec`` runs the plan and its teardown from the command
line against the simulated runtime. See docs/dpdk-exec.md and
docs/dpdk-burst.md.
"""

from __future__ import annotations

import errno
from dataclasses import dataclass, field
from typing import Any, Mapping, Sequence

from .dpdk import DpdkDescriptor
from .dpdkinit import (
    RTE_ETHER_MAX_MTU,
    RTE_ETHER_MIN_MTU,
    RTE_ETH_RSS_KEY_SIZE,
    RTE_PKTMBUF_HEADROOM,
    RSS_HASH_NAMES,
    RX_OFFLOAD_NAMES,
    TX_OFFLOAD_NAMES,
    DpdkInitPlan,
)
from .dpdkqueue import (
    DEFAULT_RSS_KEY,
    DpdkQueuePeer,
    DpdkQueuePort,
    DpdkRss,
)
from .pcap import RawFrame

# DPDK API functions return a negative errno value on failure. These are the
# Linux errno names the runtime reports; common DPDK codes are listed so the
# name is host independent (the Windows errno module uses WSA* codes for some
# values).
DPDK_ERRNO_NAMES = {
    1: "EPERM",
    2: "ENOENT",
    5: "EIO",
    9: "EBADF",
    11: "EAGAIN",
    12: "ENOMEM",
    13: "EACCES",
    16: "EBUSY",
    17: "EEXIST",
    19: "ENODEV",
    22: "EINVAL",
    28: "ENOSPC",
    38: "ENOSYS",
    95: "EOPNOTSUPP",
    99: "EADDRNOTAVAIL",
    100: "ENETDOWN",
    101: "ENETUNREACH",
    103: "ECONNABORTED",
    104: "ECONNRESET",
    105: "ENOBUFS",
    110: "ETIMEDOUT",
    111: "ECONNREFUSED",
}

# DPDK runtime operation names used by the executor and by the
# ``firebreak dpdk-exec --fault`` simulated failure injection.
DPDK_OPERATIONS = (
    "rte_eal_init",
    "rte_eth_dev_count_avail",
    "rte_pktmbuf_pool_create",
    "rte_eth_dev_configure",
    "rte_eth_dev_set_mtu",
    "rte_eth_rx_queue_setup",
    "rte_eth_tx_queue_setup",
    "rte_eth_dev_start",
    "rte_eth_promiscuous_enable",
    "rte_eth_dev_stop",
    "rte_eth_dev_close",
    "rte_mempool_free",
    "rte_eth_rx_burst",
    "rte_eth_tx_burst",
    "rte_pktmbuf_free",
)


def _errno_name(value: int) -> str:
    name = DPDK_ERRNO_NAMES.get(value)
    if name is not None:
        return name
    host_name = errno.errorcode.get(value)
    if host_name:
        if host_name.startswith("WSA"):
            return host_name[3:]
        return host_name
    return f"ERRNO_{value}"


class DpdkExecError(RuntimeError):
    """Base error for DPDK executor failures.

    ``session`` is attached by :func:`execute_dpdk_plan` when it raises after
    a rollback, so callers can inspect which resources were cleaned up.
    """

    session: Any = None


class DpdkRuntimeError(DpdkExecError):
    """A DPDK runtime call failed with a negative errno value.

    ``operation`` is the DPDK function name (matching the plan step
    function), ``code`` the negative errno value returned (``-EINVAL`` for
    example), ``errno_value``/``errno_name`` its positive value and Linux
    name, and ``detail`` an optional runtime message.
    """

    def __init__(
        self, operation: str, code: int, detail: str | None = None
    ) -> None:
        if isinstance(code, bool) or not isinstance(code, int):
            raise ValueError(
                f"DPDK error code must be an integer, got {code!r}"
            )
        if code >= 0:
            raise ValueError(
                "DPDK error code must be a negative errno value, "
                f"got {code}"
            )
        self.operation = operation
        self.code = code
        self.errno_value = -code
        self.errno_name = _errno_name(self.errno_value)
        self.detail = detail
        message = f"{operation} failed: {self.errno_name} ({code})"
        if detail:
            message += f": {detail}"
        super().__init__(message)


@dataclass(frozen=True)
class DpdkBurstPacket:
    """One frame returned by ``rte_eth_rx_burst``.

    ``handle`` is the runtime-owned mbuf handle passed back to
    ``rte_eth_tx_burst`` or ``rte_pktmbuf_free``; ``data`` is a copy of the
    frame payload for classification while the mbuf chain stays owned by the
    runtime. ``index``, timestamps, and ``orig_len`` come from the offered
    frame, or are synthesized when the peer had no metadata.
    """

    handle: int
    index: int
    data: bytes
    ts_sec: int = 0
    ts_frac: int = 0
    ts_resolution: int = 1_000_000
    orig_len: int = 0


class DpdkRuntime:
    """Call boundary between the executor and a DPDK runtime.

    Each bring-up method mirrors one DPDK call from the bring-up plan and
    raises :class:`DpdkRuntimeError` on failure (a Linux ``libdpdk`` runtime
    turns a negative return code into that error). The burst methods carry
    the post-bring-up data plane: :meth:`eth_rx_burst` returns
    :class:`DpdkBurstPacket` handles, :meth:`eth_tx_burst` consumes accepted
    handles (returning the count), :meth:`eth_tx_drain` completes queued TX
    and frees its mbufs, :meth:`pktmbuf_free` releases handles on drop or
    fail-closed paths, :meth:`eth_rx_pending` reports remaining simulated
    frames, and :meth:`eth_burst_metrics` returns the port's burst counters.
    Native handles stay inside the runtime and the executor tracks logical
    names (mempool names, port ids, queue ids). The default implementation
    is :class:`SimulatedDpdkRuntime`.
    """

    def eal_init(self, argv: Sequence[str]) -> None:
        raise NotImplementedError

    def eth_dev_count_avail(self) -> int:
        raise NotImplementedError

    def pktmbuf_pool_create(
        self,
        name: str,
        num_mbufs: int,
        cache_size: int,
        priv_size: int,
        data_room_size: int,
        socket_id: int,
    ) -> None:
        raise NotImplementedError

    def eth_dev_configure(
        self,
        port_id: int,
        nb_rx_queues: int,
        nb_tx_queues: int,
        port_conf: Mapping[str, Any],
    ) -> None:
        raise NotImplementedError

    def eth_dev_set_mtu(self, port_id: int, mtu: int) -> None:
        raise NotImplementedError

    def eth_rx_queue_setup(
        self,
        port_id: int,
        queue_id: int,
        nb_rx_desc: int,
        socket_id: int,
        mempool: str,
    ) -> None:
        raise NotImplementedError

    def eth_tx_queue_setup(
        self,
        port_id: int,
        queue_id: int,
        nb_tx_desc: int,
        socket_id: int,
        tx_conf: Mapping[str, Any],
    ) -> None:
        raise NotImplementedError

    def eth_dev_start(self, port_id: int) -> None:
        raise NotImplementedError

    def eth_promiscuous_enable(self, port_id: int) -> None:
        raise NotImplementedError

    def eth_dev_stop(self, port_id: int) -> None:
        raise NotImplementedError

    def eth_dev_close(self, port_id: int) -> None:
        raise NotImplementedError

    def mempool_free(self, name: str) -> None:
        raise NotImplementedError

    def eth_rx_burst(
        self, port_id: int, queue_id: int, nb_pkts: int
    ) -> list[DpdkBurstPacket]:
        raise NotImplementedError

    def eth_tx_burst(
        self, port_id: int, queue_id: int, handles: Sequence[int]
    ) -> int:
        raise NotImplementedError

    def eth_tx_drain(self, port_id: int) -> int:
        raise NotImplementedError

    def pktmbuf_free(self, handles: Sequence[int]) -> int:
        raise NotImplementedError

    def eth_rx_pending(self, port_id: int) -> int:
        raise NotImplementedError

    def eth_burst_metrics(self, port_id: int) -> dict[str, int]:
        raise NotImplementedError


def _known_mask(table: Mapping[str, int]) -> int:
    mask = 0
    for bit in table.values():
        mask |= bit
    return mask


@dataclass
class SimulatedPortState:
    """Ethdev port state kept by :class:`SimulatedDpdkRuntime`."""

    port_id: int
    configured: bool = False
    nb_rx_queues: int = 0
    nb_tx_queues: int = 0
    mtu: int = 0
    started: bool = False
    promiscuous: bool = False
    rx_offloads: int = 0
    tx_offloads: int = 0
    rss: bool = False
    rss_hash_flags: int = 0
    rss_key: bytes | None = None
    rx_queues: dict[int, dict[str, Any]] = field(default_factory=dict)
    tx_queues: dict[int, dict[str, Any]] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "port_id": self.port_id,
            "configured": self.configured,
            "nb_rx_queues": self.nb_rx_queues,
            "nb_tx_queues": self.nb_tx_queues,
            "mtu": self.mtu,
            "started": self.started,
            "promiscuous": self.promiscuous,
            "rx_offloads": self.rx_offloads,
            "tx_offloads": self.tx_offloads,
            "rss": self.rss,
            "rss_hash_flags": self.rss_hash_flags,
            "rss_key": (
                self.rss_key.hex() if self.rss_key is not None else None
            ),
            "rx_queues": {
                str(queue): dict(config)
                for queue, config in sorted(self.rx_queues.items())
            },
            "tx_queues": {
                str(queue): dict(config)
                for queue, config in sorted(self.tx_queues.items())
            },
        }


class SimulatedBurstState:
    """Burst data plane attached to a started simulated port."""

    def __init__(self, port: DpdkQueuePort, peer: DpdkQueuePeer) -> None:
        self.port = port
        self.peer = peer
        self.rx_bursts = 0
        self.rx_packets = 0
        self.tx_bursts = 0
        self.tx_burst_requests = 0
        self.tx_burst_accepted = 0
        self.tx_short_bursts = 0
        self.tx_full_events = 0
        self.tx_drains = 0
        self.tx_drained = 0
        self.freed_handles = 0
        self.stale_handles = 0
        self.synthetic_metadata = 0
        self.next_synthetic_index = 0


class SimulatedDpdkRuntime(DpdkRuntime):
    """In-process reference ethdev runtime for tests and dry exercises.

    Models the slice of DPDK the bring-up plan touches: EAL init, available
    ports, mempools, ethdev configure/MTU/queues/start/promiscuous, and
    teardown (stop/close/mempool free). Capability masks default to every
    flag :mod:`firebreak.dpdkinit` knows, so tests can shrink them to model
    a NIC that lacks an offload or RSS hash function. ``fail_on`` maps a
    DPDK function name to the negative errno it should fail with, which is
    how rollback and teardown failure paths are exercised. ``events`` keeps
    the ordered call log.
    """

    def __init__(
        self,
        nb_ports: int = 2,
        *,
        rx_offload_caps: int | None = None,
        tx_offload_caps: int | None = None,
        rss_hash_caps: int | None = None,
        fail_on: Mapping[str, int] | None = None,
        max_segments: int = 1,
    ) -> None:
        if isinstance(nb_ports, bool) or not isinstance(nb_ports, int):
            raise ValueError(
                f"nb_ports must be an integer, got {nb_ports!r}"
            )
        if nb_ports < 0:
            raise ValueError(f"nb_ports must be >= 0, got {nb_ports}")
        if (
            isinstance(max_segments, bool)
            or not isinstance(max_segments, int)
            or max_segments < 1
        ):
            raise ValueError(
                f"max_segments must be a positive integer, got {max_segments!r}"
            )
        self.nb_ports = nb_ports
        self.max_segments = max_segments
        self.rx_offload_caps = (
            _known_mask(RX_OFFLOAD_NAMES)
            if rx_offload_caps is None
            else rx_offload_caps
        )
        self.tx_offload_caps = (
            _known_mask(TX_OFFLOAD_NAMES)
            if tx_offload_caps is None
            else tx_offload_caps
        )
        self.rss_hash_caps = (
            _known_mask(RSS_HASH_NAMES)
            if rss_hash_caps is None
            else rss_hash_caps
        )
        self.fail_on: dict[str, int] = dict(fail_on or {})
        self.eal_initialized = False
        self.eal_argv: tuple[str, ...] = ()
        self.pools: dict[str, dict[str, Any]] = {}
        self.freed_pools: list[str] = []
        self.ports: dict[int, SimulatedPortState] = {
            port_id: SimulatedPortState(port_id)
            for port_id in range(nb_ports)
        }
        self.events: list[str] = []
        self.burst_ports: dict[int, SimulatedBurstState] = {}
        self._burst_handles: dict[int, tuple[int, int, int, int]] = {}
        self._next_burst_handle = 1
        self.stale_burst_handles = 0

    # -- helpers ---------------------------------------------------------

    def port_state(self, port_id: int) -> SimulatedPortState:
        return self.ports[port_id]

    def pool_state(self, name: str) -> dict[str, Any]:
        return self.pools[name]

    def _enter(self, operation: str, label: str) -> None:
        self.events.append(label)
        code = self.fail_on.get(operation)
        if code is not None:
            raise DpdkRuntimeError(operation, code, "injected failure")

    def _require_eal(self, operation: str) -> None:
        if not self.eal_initialized:
            raise DpdkRuntimeError(
                operation, -errno.EPERM, "EAL is not initialized"
            )

    def _require_port(
        self, operation: str, port_id: int
    ) -> SimulatedPortState:
        self._require_eal(operation)
        port = self.ports.get(port_id)
        if port is None:
            raise DpdkRuntimeError(
                operation,
                -errno.ENODEV,
                f"no ethdev port {port_id}; available ports: "
                f"0-{self.nb_ports - 1}",
            )
        return port

    def _require_configured(
        self, operation: str, port_id: int
    ) -> SimulatedPortState:
        port = self._require_port(operation, port_id)
        if not port.configured:
            raise DpdkRuntimeError(
                operation,
                -errno.EINVAL,
                f"port {port_id} is not configured",
            )
        return port

    def _require_started(
        self, operation: str, port_id: int
    ) -> tuple[SimulatedPortState, SimulatedBurstState]:
        port = self._require_configured(operation, port_id)
        if not port.started:
            raise DpdkRuntimeError(
                operation,
                -errno.EINVAL,
                f"port {port_id} is not started",
            )
        state = self.burst_ports.get(port_id)
        if state is None:
            raise DpdkRuntimeError(
                operation,
                -errno.EINVAL,
                f"port {port_id} has no burst state; restart the port",
            )
        return port, state

    def _build_burst_state(
        self, port: SimulatedPortState
    ) -> SimulatedBurstState:
        rx_desc_sizes = [
            port.rx_queues[queue]["nb_desc"]
            for queue in range(port.nb_rx_queues)
        ]
        tx_desc_sizes = [
            port.tx_queues[queue]["nb_desc"]
            for queue in range(port.nb_tx_queues)
        ]
        pool_names = {
            config["mempool"] for config in port.rx_queues.values()
        }
        if len(pool_names) != 1:
            raise ValueError(
                "simulated burst path requires all RX queues to share one "
                "mempool"
            )
        pool_name = next(iter(pool_names))
        pool_info = self.pools.get(pool_name)
        if pool_info is None:
            raise ValueError(f"mempool {pool_name!r} is not available")
        if pool_info["data_room_size"] <= RTE_PKTMBUF_HEADROOM:
            raise ValueError(
                "mempool data_room_size leaves no payload room after "
                f"{RTE_PKTMBUF_HEADROOM}-byte headroom"
            )
        mbuf_size = (
            pool_info["data_room_size"] - RTE_PKTMBUF_HEADROOM
        )
        queue_port = DpdkQueuePort(
            mbuf_size=mbuf_size,
            pool_size=pool_info["num_mbufs"],
            rx_queues=port.nb_rx_queues,
            rx_desc_size=rx_desc_sizes[0],
            tx_queues=port.nb_tx_queues,
            tx_desc_size=tx_desc_sizes[0],
            max_segments=self.max_segments,
            rx_desc_sizes=rx_desc_sizes,
            tx_desc_sizes=tx_desc_sizes,
        )
        rss = DpdkRss(
            queue_port.rx_queues,
            key=(
                port.rss_key
                if port.rss_key is not None
                else DEFAULT_RSS_KEY
            ),
        )
        peer = DpdkQueuePeer(
            queue_port, [], rss=rss, capture_tx=True
        )
        return SimulatedBurstState(queue_port, peer)

    def _check_offloads(
        self,
        operation: str,
        offloads: Any,
        caps: int,
        what: str,
    ) -> int:
        if isinstance(offloads, bool) or not isinstance(offloads, int):
            raise DpdkRuntimeError(
                operation,
                -errno.EINVAL,
                f"{what} offloads must be an integer, got {offloads!r}",
            )
        if offloads < 0:
            raise DpdkRuntimeError(
                operation,
                -errno.EINVAL,
                f"{what} offloads must be non-negative, got {offloads}",
            )
        unsupported = offloads & ~caps
        if unsupported:
            raise DpdkRuntimeError(
                operation,
                -errno.EOPNOTSUPP,
                f"{what} offload bits 0x{unsupported:x} are not supported "
                "by this device",
            )
        return offloads

    # -- DPDK calls -------------------------------------------------------

    def eal_init(self, argv: Sequence[str]) -> None:
        self._enter("rte_eal_init", "rte_eal_init(" + " ".join(argv) + ")")
        if self.eal_initialized:
            raise DpdkRuntimeError(
                "rte_eal_init", -errno.EBUSY, "EAL is already initialized"
            )
        if not argv:
            raise DpdkRuntimeError(
                "rte_eal_init", -errno.EINVAL, "argv must not be empty"
            )
        self.eal_argv = tuple(argv)
        self.eal_initialized = True

    def eth_dev_count_avail(self) -> int:
        self._enter("rte_eth_dev_count_avail", "rte_eth_dev_count_avail()")
        self._require_eal("rte_eth_dev_count_avail")
        return self.nb_ports

    def pktmbuf_pool_create(
        self,
        name: str,
        num_mbufs: int,
        cache_size: int,
        priv_size: int,
        data_room_size: int,
        socket_id: int,
    ) -> None:
        self._enter(
            "rte_pktmbuf_pool_create",
            f"rte_pktmbuf_pool_create({name}, {num_mbufs}, "
            f"{cache_size}, {priv_size}, {data_room_size}, {socket_id})",
        )
        self._require_eal("rte_pktmbuf_pool_create")
        if name in self.pools:
            raise DpdkRuntimeError(
                "rte_pktmbuf_pool_create",
                -errno.EEXIST,
                f"mempool {name!r} already exists",
            )
        if num_mbufs < 2:
            raise DpdkRuntimeError(
                "rte_pktmbuf_pool_create",
                -errno.EINVAL,
                f"num_mbufs must be >= 2, got {num_mbufs}",
            )
        if cache_size and num_mbufs < 2 * cache_size + 1:
            raise DpdkRuntimeError(
                "rte_pktmbuf_pool_create",
                -errno.EINVAL,
                "num_mbufs must be at least 2 * cache_size + 1",
            )
        elt_size = 128 + priv_size + data_room_size
        self.pools[name] = {
            "name": name,
            "num_mbufs": num_mbufs,
            "cache_size": cache_size,
            "priv_size": priv_size,
            "data_room_size": data_room_size,
            "socket_id": socket_id,
            "elt_size": elt_size,
            "estimated_bytes": num_mbufs * elt_size,
        }

    def eth_dev_configure(
        self,
        port_id: int,
        nb_rx_queues: int,
        nb_tx_queues: int,
        port_conf: Mapping[str, Any],
    ) -> None:
        operation = "rte_eth_dev_configure"
        self._enter(
            operation,
            f"rte_eth_dev_configure({port_id}, {nb_rx_queues}, "
            f"{nb_tx_queues})",
        )
        port = self._require_port(operation, port_id)
        if port.configured:
            raise DpdkRuntimeError(
                operation, -errno.EBUSY, "port is already configured"
            )
        if nb_rx_queues < 1 or nb_tx_queues < 1:
            raise DpdkRuntimeError(
                operation,
                -errno.EINVAL,
                "port needs at least one RX and one TX queue",
            )
        try:
            rx_offloads = port_conf["rxmode"]["offloads"]
            tx_offloads = port_conf["txmode"]["offloads"]
        except (KeyError, TypeError) as exc:
            raise DpdkRuntimeError(
                operation, -errno.EINVAL, f"malformed port_conf: {exc}"
            ) from exc
        rx_offloads = self._check_offloads(
            operation, rx_offloads, self.rx_offload_caps, "rx"
        )
        tx_offloads = self._check_offloads(
            operation, tx_offloads, self.tx_offload_caps, "tx"
        )
        rss = False
        rss_hash_flags = 0
        rss_key: bytes | None = None
        rx_adv_conf = port_conf.get("rx_adv_conf")
        if rx_adv_conf is not None:
            try:
                rss_conf = rx_adv_conf["rss_conf"]
                rss_key_hex = rss_conf["rss_key_hex"]
                rss_hash_flags = rss_conf["rss_hf"]
            except (KeyError, TypeError) as exc:
                raise DpdkRuntimeError(
                    operation,
                    -errno.EINVAL,
                    f"malformed rss_conf: {exc}",
                ) from exc
            if isinstance(rss_hash_flags, bool) or not isinstance(
                rss_hash_flags, int
            ):
                raise DpdkRuntimeError(
                    operation, -errno.EINVAL, "rss_hf must be an integer"
                )
            if rss_hash_flags <= 0:
                raise DpdkRuntimeError(
                    operation,
                    -errno.EINVAL,
                    f"rss_hf must be positive, got {rss_hash_flags}",
                )
            if rss_hash_flags & ~self.rss_hash_caps:
                raise DpdkRuntimeError(
                    operation,
                    -errno.EOPNOTSUPP,
                    "rss_hf bits 0x"
                    f"{rss_hash_flags & ~self.rss_hash_caps:x} are not "
                    "supported by this device",
                )
            try:
                rss_key = bytes.fromhex(str(rss_key_hex))
            except ValueError as exc:
                raise DpdkRuntimeError(
                    operation, -errno.EINVAL, "malformed rss_key hex"
                ) from exc
            if len(rss_key) != RTE_ETH_RSS_KEY_SIZE:
                raise DpdkRuntimeError(
                    operation,
                    -errno.EINVAL,
                    f"rss_key must be {RTE_ETH_RSS_KEY_SIZE} bytes, got "
                    f"{len(rss_key)}",
                )
            rss = True
        port.configured = True
        port.nb_rx_queues = nb_rx_queues
        port.nb_tx_queues = nb_tx_queues
        port.mtu = 0
        port.rx_offloads = rx_offloads
        port.tx_offloads = tx_offloads
        port.rss = rss
        port.rss_hash_flags = rss_hash_flags
        port.rss_key = rss_key
        port.started = False
        port.promiscuous = False
        port.rx_queues = {}
        port.tx_queues = {}

    def eth_dev_set_mtu(self, port_id: int, mtu: int) -> None:
        operation = "rte_eth_dev_set_mtu"
        self._enter(operation, f"rte_eth_dev_set_mtu({port_id}, {mtu})")
        port = self._require_configured(operation, port_id)
        if not (RTE_ETHER_MIN_MTU <= mtu <= RTE_ETHER_MAX_MTU):
            raise DpdkRuntimeError(
                operation,
                -errno.EINVAL,
                f"mtu must be {RTE_ETHER_MIN_MTU}-{RTE_ETHER_MAX_MTU}, "
                f"got {mtu}",
            )
        port.mtu = mtu

    def eth_rx_queue_setup(
        self,
        port_id: int,
        queue_id: int,
        nb_rx_desc: int,
        socket_id: int,
        mempool: str,
    ) -> None:
        operation = "rte_eth_rx_queue_setup"
        self._enter(
            operation,
            f"rte_eth_rx_queue_setup({port_id}, {queue_id}, {nb_rx_desc}, "
            f"{socket_id}, {mempool})",
        )
        port = self._require_configured(operation, port_id)
        if queue_id < 0 or queue_id >= port.nb_rx_queues:
            raise DpdkRuntimeError(
                operation,
                -errno.EINVAL,
                f"rx queue {queue_id} is outside 0-"
                f"{port.nb_rx_queues - 1}",
            )
        if nb_rx_desc <= 0 or nb_rx_desc & (nb_rx_desc - 1):
            raise DpdkRuntimeError(
                operation,
                -errno.EINVAL,
                "rx descriptors must be a power of two, "
                f"got {nb_rx_desc}",
            )
        if mempool not in self.pools:
            raise DpdkRuntimeError(
                operation,
                -errno.EINVAL,
                f"mempool {mempool!r} has not been created",
            )
        port.rx_queues[queue_id] = {
            "nb_desc": nb_rx_desc,
            "socket_id": socket_id,
            "mempool": mempool,
        }

    def eth_tx_queue_setup(
        self,
        port_id: int,
        queue_id: int,
        nb_tx_desc: int,
        socket_id: int,
        tx_conf: Mapping[str, Any],
    ) -> None:
        operation = "rte_eth_tx_queue_setup"
        self._enter(
            operation,
            f"rte_eth_tx_queue_setup({port_id}, {queue_id}, {nb_tx_desc}, "
            f"{socket_id})",
        )
        port = self._require_configured(operation, port_id)
        if queue_id < 0 or queue_id >= port.nb_tx_queues:
            raise DpdkRuntimeError(
                operation,
                -errno.EINVAL,
                f"tx queue {queue_id} is outside 0-"
                f"{port.nb_tx_queues - 1}",
            )
        if nb_tx_desc <= 0 or nb_tx_desc & (nb_tx_desc - 1):
            raise DpdkRuntimeError(
                operation,
                -errno.EINVAL,
                "tx descriptors must be a power of two, "
                f"got {nb_tx_desc}",
            )
        try:
            offloads = tx_conf["offloads"]
        except (KeyError, TypeError) as exc:
            raise DpdkRuntimeError(
                operation, -errno.EINVAL, f"malformed tx_conf: {exc}"
            ) from exc
        offloads = self._check_offloads(
            operation, offloads, self.tx_offload_caps, "tx"
        )
        port.tx_queues[queue_id] = {
            "nb_desc": nb_tx_desc,
            "socket_id": socket_id,
            "offloads": offloads,
        }

    def eth_dev_start(self, port_id: int) -> None:
        operation = "rte_eth_dev_start"
        self._enter(operation, f"rte_eth_dev_start({port_id})")
        port = self._require_configured(operation, port_id)
        if port.started:
            raise DpdkRuntimeError(
                operation, -errno.EBUSY, "port is already started"
            )
        if len(port.rx_queues) != port.nb_rx_queues or len(
            port.tx_queues
        ) != port.nb_tx_queues:
            raise DpdkRuntimeError(
                operation,
                -errno.EINVAL,
                "all RX/TX queues must be set up before start "
                f"(got {len(port.rx_queues)} rx, "
                f"{len(port.tx_queues)} tx)",
            )
        try:
            state: SimulatedBurstState | None = (
                self._build_burst_state(port)
            )
        except (ValueError, IndexError):
            # Bring-up stays permissive (mixed mempools or tiny data rooms
            # still start); burst calls on such a port fail closed.
            state = None
        port.started = True
        if state is not None:
            self.burst_ports[port_id] = state

    def eth_promiscuous_enable(self, port_id: int) -> None:
        operation = "rte_eth_promiscuous_enable"
        self._enter(operation, f"rte_eth_promiscuous_enable({port_id})")
        port = self._require_configured(operation, port_id)
        if not port.started:
            raise DpdkRuntimeError(
                operation,
                -errno.EINVAL,
                f"port {port_id} must be started before enabling "
                "promiscuous mode",
            )
        port.promiscuous = True

    def eth_dev_stop(self, port_id: int) -> None:
        operation = "rte_eth_dev_stop"
        self._enter(operation, f"rte_eth_dev_stop({port_id})")
        port = self._require_configured(operation, port_id)
        if not port.started:
            raise DpdkRuntimeError(
                operation, -errno.EINVAL, f"port {port_id} is not started"
            )
        port.started = False
        port.promiscuous = False
        state = self.burst_ports.pop(port_id, None)
        if state is not None:
            stale = [
                handle
                for handle, entry in self._burst_handles.items()
                if entry[0] == port_id
            ]
            for handle in stale:
                del self._burst_handles[handle]
            state.stale_handles += len(stale)
            self.stale_burst_handles += len(stale)

    def eth_dev_close(self, port_id: int) -> None:
        operation = "rte_eth_dev_close"
        self._enter(operation, f"rte_eth_dev_close({port_id})")
        port = self._require_port(operation, port_id)
        if port.started:
            raise DpdkRuntimeError(
                operation,
                -errno.EBUSY,
                f"port {port_id} is started; stop it before closing",
            )
        if not port.configured:
            raise DpdkRuntimeError(
                operation,
                -errno.EINVAL,
                f"port {port_id} is not configured",
            )
        self.ports[port_id] = SimulatedPortState(port_id)

    # -- burst path -------------------------------------------------------

    def offer_rx_frame(self, port_id: int, frame: RawFrame) -> None:
        """Queue one frame into the started port's RX path (test helper)."""
        operation = "rte_eth_offer_rx"
        self._require_eal(operation)
        _, state = self._require_started(operation, port_id)
        if not isinstance(frame, RawFrame):
            raise DpdkRuntimeError(
                operation,
                -errno.EINVAL,
                f"frame must be a RawFrame, got {type(frame).__name__}",
            )
        try:
            state.peer.offer(frame)
        except ValueError as exc:
            raise DpdkRuntimeError(
                operation, -errno.EINVAL, str(exc)
            ) from exc

    def eth_rx_burst(
        self, port_id: int, queue_id: int, nb_pkts: int
    ) -> list[DpdkBurstPacket]:
        operation = "rte_eth_rx_burst"
        self._enter(
            operation,
            f"rte_eth_rx_burst({port_id}, {queue_id}, {nb_pkts})",
        )
        port, state = self._require_started(operation, port_id)
        if (
            isinstance(queue_id, bool)
            or not isinstance(queue_id, int)
            or queue_id < 0
            or queue_id >= port.nb_rx_queues
        ):
            raise DpdkRuntimeError(
                operation,
                -errno.EINVAL,
                f"rx queue {queue_id} is outside 0-{port.nb_rx_queues - 1}",
            )
        if (
            isinstance(nb_pkts, bool)
            or not isinstance(nb_pkts, int)
            or nb_pkts <= 0
        ):
            raise DpdkRuntimeError(
                operation,
                -errno.EINVAL,
                f"nb_pkts must be a positive integer, got {nb_pkts!r}",
            )
        try:
            state.peer.poll_tx()
            state.peer.deliver()
            descriptors = state.port.rx_burst(queue_id, nb_pkts)
        except (ValueError, IndexError) as exc:
            raise DpdkRuntimeError(
                operation, -errno.EINVAL, str(exc)
            ) from exc
        packets: list[DpdkBurstPacket] = []
        for descriptor in descriptors:
            meta = state.peer.take_rx_metadata(descriptor.mbuf)
            payload = state.port.pool.read_chain(
                descriptor.mbuf, descriptor.length
            )
            handle = self._next_burst_handle
            self._next_burst_handle += 1
            self._burst_handles[handle] = (
                port_id,
                queue_id,
                descriptor.mbuf,
                descriptor.length,
            )
            if meta is None:
                index = state.next_synthetic_index
                state.next_synthetic_index += 1
                state.synthetic_metadata += 1
                packet = DpdkBurstPacket(
                    handle=handle,
                    index=index,
                    data=payload,
                    orig_len=descriptor.length,
                )
            else:
                packet = DpdkBurstPacket(
                    handle=handle,
                    index=meta.index,
                    data=payload,
                    ts_sec=meta.ts_sec,
                    ts_frac=meta.ts_frac,
                    ts_resolution=meta.ts_resolution,
                    orig_len=meta.orig_len,
                )
            packets.append(packet)
        state.rx_bursts += 1
        state.rx_packets += len(packets)
        return packets

    def eth_tx_burst(
        self, port_id: int, queue_id: int, handles: Sequence[int]
    ) -> int:
        operation = "rte_eth_tx_burst"
        if isinstance(handles, (str, bytes, bytearray)):
            raise DpdkRuntimeError(
                operation,
                -errno.EINVAL,
                "handles must be a sequence of integers",
            )
        try:
            handle_list = list(handles)
        except TypeError as exc:
            raise DpdkRuntimeError(
                operation,
                -errno.EINVAL,
                "handles must be a sequence of integers",
            ) from exc
        self._enter(
            operation,
            f"rte_eth_tx_burst({port_id}, {queue_id}, {len(handle_list)})",
        )
        port, state = self._require_started(operation, port_id)
        if (
            isinstance(queue_id, bool)
            or not isinstance(queue_id, int)
            or queue_id < 0
            or queue_id >= port.nb_tx_queues
        ):
            raise DpdkRuntimeError(
                operation,
                -errno.EINVAL,
                f"tx queue {queue_id} is outside 0-{port.nb_tx_queues - 1}",
            )
        if not handle_list:
            return 0
        descriptors: list[DpdkDescriptor] = []
        seen: set[int] = set()
        for handle in handle_list:
            if isinstance(handle, bool) or not isinstance(handle, int):
                raise DpdkRuntimeError(
                    operation,
                    -errno.EINVAL,
                    f"mbuf handle must be an integer, got {handle!r}",
                )
            if handle in seen:
                raise DpdkRuntimeError(
                    operation,
                    -errno.EINVAL,
                    f"duplicate mbuf handle {handle} in TX burst",
                )
            seen.add(handle)
            entry = self._burst_handles.get(handle)
            if entry is None or entry[0] != port_id:
                raise DpdkRuntimeError(
                    operation,
                    -errno.EINVAL,
                    f"mbuf handle {handle} is not in flight on port "
                    f"{port_id}",
                )
            _, _rx_queue, mbuf, length = entry
            descriptors.append(DpdkDescriptor(mbuf, length))
        try:
            accepted = state.port.tx_burst(queue_id, descriptors)
        except (ValueError, IndexError) as exc:
            raise DpdkRuntimeError(
                operation, -errno.EINVAL, str(exc)
            ) from exc
        for handle in handle_list[:accepted]:
            del self._burst_handles[handle]
        state.tx_bursts += 1
        state.tx_burst_requests += len(handle_list)
        state.tx_burst_accepted += accepted
        if accepted < len(handle_list):
            state.tx_short_bursts += 1
        if accepted == 0:
            state.tx_full_events += 1
        return accepted

    def eth_tx_drain(self, port_id: int) -> int:
        operation = "rte_eth_tx_drain"
        self._require_eal(operation)
        _, state = self._require_started(operation, port_id)
        consumed = state.peer.poll_tx()
        state.tx_drains += 1
        state.tx_drained += consumed
        return consumed

    def pktmbuf_free(self, handles: Sequence[int]) -> int:
        operation = "rte_pktmbuf_free"
        if isinstance(handles, (str, bytes, bytearray)):
            raise DpdkRuntimeError(
                operation,
                -errno.EINVAL,
                "handles must be a sequence of integers",
            )
        try:
            handle_list = list(handles)
        except TypeError as exc:
            raise DpdkRuntimeError(
                operation,
                -errno.EINVAL,
                "handles must be a sequence of integers",
            ) from exc
        self._enter(operation, f"rte_pktmbuf_free({len(handle_list)})")
        self._require_eal(operation)
        if not handle_list:
            return 0
        entries: list[tuple[int, int, int, int, int]] = []
        seen: set[int] = set()
        for handle in handle_list:
            if isinstance(handle, bool) or not isinstance(handle, int):
                raise DpdkRuntimeError(
                    operation,
                    -errno.EINVAL,
                    f"mbuf handle must be an integer, got {handle!r}",
                )
            if handle in seen:
                raise DpdkRuntimeError(
                    operation,
                    -errno.EINVAL,
                    f"duplicate mbuf handle {handle} in free",
                )
            seen.add(handle)
            entry = self._burst_handles.get(handle)
            if entry is None:
                raise DpdkRuntimeError(
                    operation,
                    -errno.EINVAL,
                    f"mbuf handle {handle} is not in flight",
                )
            port_id, rx_queue, mbuf, length = entry
            if port_id not in self.burst_ports:
                raise DpdkRuntimeError(
                    operation,
                    -errno.EINVAL,
                    f"port {port_id} for mbuf handle {handle} is not "
                    "started",
                )
            entries.append((handle, port_id, rx_queue, mbuf, length))
        for handle, port_id, _rx_queue, mbuf, _length in entries:
            state = self.burst_ports[port_id]
            state.port.pool.free_chain(mbuf)
            del self._burst_handles[handle]
            state.freed_handles += 1
        return len(entries)

    def eth_rx_pending(self, port_id: int) -> int:
        operation = "rte_eth_rx_pending"
        self._require_eal(operation)
        self._require_configured(operation, port_id)
        state = self.burst_ports.get(port_id)
        if state is None:
            return 0
        return state.peer.frames_pending + sum(
            ring.ready for ring in state.port.rx_rings
        )

    def eth_burst_metrics(self, port_id: int) -> dict[str, int]:
        operation = "rte_eth_stats_get"
        self._require_eal(operation)
        port = self._require_configured(operation, port_id)
        state = self.burst_ports.get(port_id)
        if not port.started or state is None:
            raise DpdkRuntimeError(
                operation,
                -errno.EINVAL,
                f"port {port_id} is not started",
            )
        queue_port = state.port
        peer = state.peer
        pool = queue_port.pool
        in_flight = sum(
            1
            for entry in self._burst_handles.values()
            if entry[0] == port_id
        )
        return {
            "mbuf_size": pool.mbuf_size,
            "mbuf_segments": queue_port.max_segments,
            "pool_size": pool.pool_size,
            "rx_queues": queue_port.rx_queues,
            "tx_queues": queue_port.tx_queues,
            "rx_desc_size": queue_port.rx_rings[0].size,
            "tx_desc_size": queue_port.tx_rings[0].size,
            "reta_size": peer.rss.reta_size,
            "rss_steered": peer.rss.steered,
            "rss_fallbacks": peer.rss.fallbacks,
            "peer_offered": peer.offered,
            "peer_delivered": peer.delivered,
            "peer_pending": peer.frames_pending,
            "peer_tx_consumed": peer.tx_consumed,
            "peer_tx_bytes": peer.transmitted_bytes,
            "peer_rx_missed": sum(peer.rx_missed),
            "peer_rx_nombuf": sum(peer.rx_nombuf),
            "segmented_frames": peer.segmented_frames,
            "synthetic_metadata": state.synthetic_metadata,
            "pool_in_use": pool.in_use,
            "pool_free": pool.free_mbufs,
            "pool_allocated": pool.allocated,
            "pool_freed": pool.freed,
            "pool_alloc_failures": pool.alloc_failures,
            "rx_bursts": state.rx_bursts,
            "rx_burst_packets": state.rx_packets,
            "rx_pending": self.eth_rx_pending(port_id),
            "tx_bursts": state.tx_bursts,
            "tx_burst_requests": state.tx_burst_requests,
            "tx_burst_accepted": state.tx_burst_accepted,
            "tx_short_bursts": state.tx_short_bursts,
            "tx_full_events": state.tx_full_events,
            "tx_drains": state.tx_drains,
            "tx_drained": state.tx_drained,
            "handles_in_flight": in_flight,
            "freed_handles": state.freed_handles,
            "stale_handles": state.stale_handles,
        }

    def mempool_free(self, name: str) -> None:
        operation = "rte_mempool_free"
        self._enter(operation, f"rte_mempool_free({name})")
        self._require_eal(operation)
        if name not in self.pools:
            raise DpdkRuntimeError(
                operation,
                -errno.EINVAL,
                f"unknown mempool {name!r}",
            )
        del self.pools[name]
        self.freed_pools.append(name)


def _invoke(
    operation: str, function: Any, *args: Any, **kwargs: Any
) -> Any:
    """Call a runtime method and normalize failures to :class:`DpdkExecError`."""
    try:
        return function(*args, **kwargs)
    except DpdkExecError:
        raise
    except OSError as exc:
        value = exc.errno or errno.EIO
        raise DpdkRuntimeError(operation, -abs(value)) from exc
    except Exception as exc:
        raise DpdkExecError(f"{operation} failed: {exc}") from exc


@dataclass(frozen=True)
class DpdkCallRecord:
    """One bring-up step that completed successfully."""

    step: int
    call: str
    result: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "step": self.step,
            "call": self.call,
            "result": self.result,
        }


class DpdkInitSession:
    """Resources created by a successful bring-up and their teardown.

    Tracks created mempool names, configured and started ports, per-port RX/TX
    queue ids, ports with RSS configuration or promiscuous mode applied, and
    the completed call records. ``close()`` tears down in reverse order;
    rollback of a failed bring-up runs the same teardown into
    ``rollback_errors``.
    """

    def __init__(
        self, plan: DpdkInitPlan, runtime: DpdkRuntime
    ) -> None:
        self.plan = plan
        self.runtime = runtime
        self.calls: list[DpdkCallRecord] = []
        self.pools: list[str] = []
        self.configured_ports: list[int] = []
        self.started_ports: list[int] = []
        self.rx_queues: dict[int, list[int]] = {}
        self.tx_queues: dict[int, list[int]] = {}
        self.promiscuous_ports: list[int] = []
        self.rss_ports: list[int] = []
        self.stopped_ports: list[int] = []
        self.closed_ports: list[int] = []
        self.freed_pools: list[str] = []
        self.rollback_errors: list[str] = []
        self.closed = False

    def _teardown(self) -> tuple[list[str], list[str]]:
        cleaned: list[str] = []
        errors: list[str] = []
        for port_id in reversed(self.started_ports):
            label = f"port {port_id} stop"
            try:
                _invoke(
                    "rte_eth_dev_stop",
                    self.runtime.eth_dev_stop,
                    port_id,
                )
            except DpdkExecError as exc:
                errors.append(f"{label}: {exc}")
            else:
                self.stopped_ports.append(port_id)
                cleaned.append(label)
        for port_id in reversed(self.configured_ports):
            label = f"port {port_id} close"
            try:
                _invoke(
                    "rte_eth_dev_close",
                    self.runtime.eth_dev_close,
                    port_id,
                )
            except DpdkExecError as exc:
                errors.append(f"{label}: {exc}")
            else:
                self.closed_ports.append(port_id)
                cleaned.append(label)
        for name in reversed(self.pools):
            label = f"mempool {name} free"
            try:
                _invoke(
                    "rte_mempool_free",
                    self.runtime.mempool_free,
                    name,
                )
            except DpdkExecError as exc:
                errors.append(f"{label}: {exc}")
            else:
                self.freed_pools.append(name)
                cleaned.append(label)
        return cleaned, errors

    def rollback(self) -> list[str]:
        """Undo a partial bring-up; never raises, errors are recorded."""
        if self.closed:
            return []
        cleaned, errors = self._teardown()
        self.rollback_errors.extend(errors)
        self.closed = True
        return cleaned

    def close(self) -> list[str]:
        """Tear down every resource and return the cleaned labels.

        Started ports are stopped, configured ports are closed, and mempools
        are freed in reverse order. Every cleanup is attempted even if an
        earlier one fails; if any failed, a :class:`DpdkExecError` is raised
        after the attempt. Calling ``close()`` again returns ``[]``.
        """
        if self.closed:
            return []
        cleaned, errors = self._teardown()
        self.closed = True
        if errors:
            raise DpdkExecError(
                "failed to tear down DPDK session: " + "; ".join(errors)
            )
        return cleaned

    def __enter__(self) -> DpdkInitSession:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def to_dict(self) -> dict[str, Any]:
        document = self.plan.to_dict()
        document["execution"] = {
            "calls": [record.to_dict() for record in self.calls],
            "pools": list(self.pools),
            "configured_ports": list(self.configured_ports),
            "started_ports": list(self.started_ports),
            "rx_queues": {
                str(port_id): list(queues)
                for port_id, queues in sorted(self.rx_queues.items())
            },
            "tx_queues": {
                str(port_id): list(queues)
                for port_id, queues in sorted(self.tx_queues.items())
            },
            "promiscuous_ports": list(self.promiscuous_ports),
            "rss_ports": list(self.rss_ports),
            "closed": self.closed,
            "stopped_ports": list(self.stopped_ports),
            "closed_ports": list(self.closed_ports),
            "freed_pools": list(self.freed_pools),
            "rollback_errors": list(self.rollback_errors),
        }
        return document


def _execute_step(
    session: DpdkInitSession, number: int, step: Any
) -> None:
    runtime = session.runtime
    call = step.function
    args = step.arguments
    if call == "rte_eal_init":
        _invoke(call, runtime.eal_init, tuple(args["argv"]))
        result = "eal_initialized"
    elif call == "rte_eth_dev_count_avail":
        nb_ports = _invoke(call, runtime.eth_dev_count_avail)
        expected = list(args.get("expected_ports") or [])
        required = max(expected) + 1 if expected else 0
        if nb_ports < required:
            raise DpdkRuntimeError(
                call,
                -errno.ENODEV,
                f"reported {nb_ports} port(s), plan needs {required}",
            )
        result = f"nb_ports={nb_ports}"
    elif call == "rte_pktmbuf_pool_create":
        name = args["name"]
        _invoke(
            call,
            runtime.pktmbuf_pool_create,
            name,
            args["n"],
            args["cache_size"],
            args["priv_size"],
            args["data_room_size"],
            args["socket_id"],
        )
        session.pools.append(name)
        result = f"pool:{name}"
    elif call == "rte_eth_dev_configure":
        port_id = args["port_id"]
        port_conf = args["port_conf"]
        _invoke(
            call,
            runtime.eth_dev_configure,
            port_id,
            args["nb_rx_queue"],
            args["nb_tx_queue"],
            port_conf,
        )
        session.configured_ports.append(port_id)
        session.rx_queues.setdefault(port_id, [])
        session.tx_queues.setdefault(port_id, [])
        if port_conf.get("rx_adv_conf"):
            session.rss_ports.append(port_id)
        result = "ok"
    elif call == "rte_eth_dev_set_mtu":
        _invoke(call, runtime.eth_dev_set_mtu, args["port_id"], args["mtu"])
        result = "ok"
    elif call == "rte_eth_rx_queue_setup":
        port_id = args["port_id"]
        queue_id = args["queue_id"]
        _invoke(
            call,
            runtime.eth_rx_queue_setup,
            port_id,
            queue_id,
            args["nb_rx_desc"],
            args["socket_id"],
            args["mbuf_pool"],
        )
        session.rx_queues.setdefault(port_id, []).append(queue_id)
        result = f"rxq:{port_id}:{queue_id}"
    elif call == "rte_eth_tx_queue_setup":
        port_id = args["port_id"]
        queue_id = args["queue_id"]
        _invoke(
            call,
            runtime.eth_tx_queue_setup,
            port_id,
            queue_id,
            args["nb_tx_desc"],
            args["socket_id"],
            args["tx_conf"],
        )
        session.tx_queues.setdefault(port_id, []).append(queue_id)
        result = f"txq:{port_id}:{queue_id}"
    elif call == "rte_eth_dev_start":
        _invoke(call, runtime.eth_dev_start, args["port_id"])
        session.started_ports.append(args["port_id"])
        result = "ok"
    elif call == "rte_eth_promiscuous_enable":
        _invoke(
            call, runtime.eth_promiscuous_enable, args["port_id"]
        )
        session.promiscuous_ports.append(args["port_id"])
        result = "ok"
    else:
        raise DpdkExecError(f"unsupported plan step {call!r}")
    session.calls.append(
        DpdkCallRecord(step=number, call=call, result=result)
    )


def execute_dpdk_plan(
    plan: DpdkInitPlan, *, runtime: DpdkRuntime | None = None
) -> DpdkInitSession:
    """Run ``plan`` against ``runtime`` and return the live session.

    ``runtime`` defaults to :class:`SimulatedDpdkRuntime` sized for the plan
    (``max(port_id) + 1`` ports). If any step fails, the resources created so
    far are rolled back in reverse order (started ports stopped, configured
    ports closed, mempools freed); the original :class:`DpdkExecError` is
    re-raised with ``exc.session`` attached, and rollback failures are
    recorded in ``exc.session.rollback_errors``.
    """
    if not isinstance(plan, DpdkInitPlan):
        raise ValueError(
            "plan must be a DpdkInitPlan, got "
            f"{type(plan).__name__}"
        )
    if runtime is None:
        required = 0
        if plan.ports:
            required = max(port.port_id for port in plan.ports) + 1
        runtime = SimulatedDpdkRuntime(nb_ports=max(1, required))
    if not isinstance(runtime, DpdkRuntime):
        raise ValueError(
            "runtime must be a DpdkRuntime, got "
            f"{type(runtime).__name__}"
        )
    session = DpdkInitSession(plan=plan, runtime=runtime)
    try:
        for number, step in enumerate(plan.steps(), start=1):
            _execute_step(session, number, step)
    except DpdkExecError as exc:
        session.rollback()
        exc.session = session
        raise
    return session
