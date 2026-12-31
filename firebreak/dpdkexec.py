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
  :class:`DpdkRuntime` method surface is the follow-up; the burst path
  (``rte_eth_rx_burst`` / ``rte_eth_tx_burst`` feeding ``DpdkSource`` /
  ``DpdkVerdictSink``) comes after that. ``firebreak dpdk-exec`` runs the plan and its
teardown from the command line against the simulated runtime. See
docs/dpdk-exec.md.
"""

from __future__ import annotations

import errno
from dataclasses import dataclass, field
from typing import Any, Mapping, Sequence

from .dpdkinit import (
    RTE_ETHER_MAX_MTU,
    RTE_ETHER_MIN_MTU,
    RTE_ETH_RSS_KEY_SIZE,
    RSS_HASH_NAMES,
    RX_OFFLOAD_NAMES,
    TX_OFFLOAD_NAMES,
    DpdkInitPlan,
)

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


class DpdkRuntime:
    """Call boundary between the executor and a DPDK runtime.

    Each method mirrors one DPDK call from the bring-up plan and raises
    :class:`DpdkRuntimeError` on failure (a Linux ``libdpdk`` runtime turns
    a negative return code into that error). All methods return ``None``
    except :meth:`eth_dev_count_avail`; native handles stay inside the
    runtime and the executor tracks logical names (mempool names, port ids,
    queue ids). The default implementation used by the executor is
    :class:`SimulatedDpdkRuntime`.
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
    ) -> None:
        if isinstance(nb_ports, bool) or not isinstance(nb_ports, int):
            raise ValueError(
                f"nb_ports must be an integer, got {nb_ports!r}"
            )
        if nb_ports < 0:
            raise ValueError(f"nb_ports must be >= 0, got {nb_ports}")
        self.nb_ports = nb_ports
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
        port.started = True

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
