# DPDK bring-up executor, rollback, and teardown session (`firebreak.dpdkexec`)

`firebreak.dpdkinit` (CLI: `firebreak dpdk-plan`) validates the EAL, mempool,
and ethdev bring-up plan; `firebreak.dpdkexec` runs that plan (CLI:
`firebreak dpdk-exec`) and owns the resources it creates. It is the DPDK
counterpart to `firebreak.xdpexec` and `firebreak.bpfexec`: the same
plan -> execute -> session -> close shape, with a
runtime call boundary that is injectable for tests.

## Errors

- `DpdkExecError(RuntimeError)` is the base error; `execute_dpdk_plan` attaches
the session as `exc.session` when it raises after a rollback.
- `DpdkRuntimeError(DpdkExecError)` represents a DPDK call failing with a
negative errno value: `operation` (the DPDK function name, matching the plan
step), `code` (`-22` for example), `errno_value`, Linux `errno_name`
(`EINVAL`, `ENODEV`, `EOPNOTSUPP`, ...) and optional `detail`. Names are
resolved from a built-in Linux errno table, so the same simulated failure
reports `EINVAL`/`ENOTSUP` on Windows as on Linux. Its message is
`<operation> failed: <ERRNO_NAME> (<negative code>)[: <detail>]`.

## Runtime boundary (`DpdkRuntime`)

One method per DPDK call in the plan; all return `None` except
`eth_dev_count_avail`:

| Method | DPDK call |
| --- | --- |
| `eal_init(argv)` | `rte_eal_init` |
| `eth_dev_count_avail()` | `rte_eth_dev_count_avail` |
| `pktmbuf_pool_create(name, num_mbufs, cache_size, priv_size, data_room_size, socket_id)` | `rte_pktmbuf_pool_create` |
| `eth_dev_configure(port_id, nb_rx_queues, nb_tx_queues, port_conf)` | `rte_eth_dev_configure` (RSS key/hash flags ride in `port_conf["rx_adv_conf"]["rss_conf"]`) |
| `eth_dev_set_mtu(port_id, mtu)` | `rte_eth_dev_set_mtu` |
| `eth_rx_queue_setup(port_id, queue_id, nb_rx_desc, socket_id, mempool)` | `rte_eth_rx_queue_setup` |
| `eth_tx_queue_setup(port_id, queue_id, nb_tx_desc, socket_id, tx_conf)` | `rte_eth_tx_queue_setup` |
| `eth_dev_start(port_id)` | `rte_eth_dev_start` |
| `eth_promiscuous_enable(port_id)` | `rte_eth_promiscuous_enable` |
| `eth_dev_stop(port_id)` | `rte_eth_dev_stop` |
| `eth_dev_close(port_id)` | `rte_eth_dev_close` |
| `mempool_free(name)` | `rte_mempool_free` |

Implementations raise `DpdkRuntimeError` on failure. Native handles stay
inside the runtime; the executor and session track logical names (mempool
names, port ids, queue ids). A real Linux `libdpdk` ctypes runtime is a
follow-up; `SimulatedDpdkRuntime` is the default used by
`execute_dpdk_plan(plan)`.

## `SimulatedDpdkRuntime`

An in-process reference ethdev state machine:

- EAL init is required before any other call (`EPERM`), `eal_init` rejects a
second init (`EBUSY`) and an empty argv (`EINVAL`).
- Mempool create/free validates duplicate names (`EEXIST`), `num_mbufs` and
cache sizing (`EINVAL`), stores the pool record (including `elt_size` and
`estimated_bytes`), and rejects freeing an unknown pool.
- `eth_dev_configure` requires a known port (`ENODEV`), rejects reconfiguring
(`EBUSY`), zero queues (`EINVAL`), offload bits outside the capability masks
(`EOPNOTSUPP`), RSS hash bits outside `rss_hash_caps` (`EOPNOTSUPP`), a
malformed/overlong RSS key (`EINVAL`), and malformed `port_conf` (`EINVAL`).
- `eth_dev_set_mtu` requires a configured port and an MTU in 68-9600.
- Queue setup requires a configured port, an in-range queue id, a
power-of-two descriptor count, a created mempool for RX, and TX offloads
within `tx_offload_caps`; it records the per-queue config.
- `eth_dev_start` requires all configured RX/TX queues to be set up; enabling
promiscuous mode requires a started port; stop resets started/promiscuous;
close requires a stopped port and resets the port state.
- `fail_on` maps a DPDK function name to the negative errno it should return,
which is how rollback and teardown failure paths are exercised; `events`
keeps the ordered call log, and `rx_offload_caps` / `tx_offload_caps` /
`rss_hash_caps` can shrink the advertised capabilities.

## Executing a plan

`execute_dpdk_plan(plan, runtime=None)` walks `plan.steps()` in order and
dispatches on `step.function`, recording each completed step as
`DpdkCallRecord(step, call, result)`:

| Step function | Result |
| --- | --- |
| `rte_eal_init` | `eal_initialized` |
| `rte_eth_dev_count_avail` | `nb_ports=<n>` (fails with `ENODEV` if fewer ports than `max(expected_ports) + 1`) |
| `rte_pktmbuf_pool_create` | `pool:<name>` |
| `rte_eth_dev_configure` | `ok` |
| `rte_eth_dev_set_mtu` | `ok` |
| `rte_eth_rx_queue_setup` | `rxq:<port>:<queue>` |
| `rte_eth_tx_queue_setup` | `txq:<port>:<queue>` |
| `rte_eth_dev_start` | `ok` |
| `rte_eth_promiscuous_enable` | `ok` |

OSError from a runtime is converted to `DpdkRuntimeError` (negative errno),
any other exception to `DpdkExecError`; an unknown step function raises
`DpdkExecError("unsupported plan step ...")`.

On failure the executor rolls back what was created before re-raising the
original error:

1. stop started ports (reverse start order),
2. close configured ports (reverse configure order),
3. free created mempools (reverse create order).

Every cleanup is attempted; a cleanup failure is recorded as a string in
`session.rollback_errors` (`"port 0 stop: rte_eth_dev_stop failed: ..."`) and
does not mask the original error. The session is attached as `exc.session`
with `closed=True`.

## Session and teardown

`DpdkInitSession` tracks `plan`, `runtime`, `calls`, `pools`,
`configured_ports`, `started_ports`, `rx_queues`, `tx_queues`,
`promiscuous_ports`, `rss_ports`, `stopped_ports`, `closed_ports`,
`freed_pools`, `rollback_errors`, and `closed`.

- `close()` stops started ports, closes configured ports, and frees mempools
in reverse order. Every cleanup is attempted even if an earlier one fails;
if any failed it raises `DpdkExecError("failed to tear down DPDK session: ...")`
after attempting them all. It returns the cleaned labels (`"port 0 stop"`,
`"port 0 close"`, `"mempool firebreak_mbufs free"`), marks the session closed,
is idempotent (a second `close()` returns `[]`), and can be used as a context
manager.
- `rollback()` runs the same teardown without raising, appending errors to
`rollback_errors`.
- `to_dict()` returns the plan document plus `execution` (`calls`, `pools`,
`configured_ports`, `started_ports`, `rx_queues`, `tx_queues`,
`promiscuous_ports`, `rss_ports`, `closed`, `stopped_ports`, `closed_ports`,
`freed_pools`, `rollback_errors`).

## CLI

```
python -m firebreak dpdk-exec
python -m firebreak dpdk-exec --dry-run --json
python -m firebreak dpdk-exec --rx-queues 2 --tx-queues 2 --rss \
    --rx-offloads ipv4-csum,rss-hash --rss-hash tcp-ipv4 --promiscuous
python -m firebreak dpdk-exec --fault rte_eth_dev_start:ENODEV --json
python -m firebreak dpdk-exec --avail-ports 0
```

`firebreak dpdk-exec` accepts the same EAL/mempool/port options as
`firebreak dpdk-plan` (`--lcores`, `--channels`, `--socket-mem`, `--prefix`,
`--iova-mode`, `--hugepage-dir`, `--allow-device`, `--block-device`,
`--vdev`, `--no-huge`, `--log-level`, `--mempool-name`, `--mbufs`,
`--mbuf-cache`, `--data-room`, `--mbuf-priv`, `--mempool-socket`, `--port`,
`--mtu`, `--promiscuous`, `--rx-queues`, `--tx-queues`, `--rx-desc`,
`--tx-desc`, `--rx-offloads`, `--tx-offloads`, `--rss`, `--rss-hash`,
`--rss-key`, `--port-socket`), plus execution controls:

- `--dry-run` renders the bring-up plan without executing it (the same text
  or `--json` document as `dpdk-plan`).
- `--avail-ports N` sizes `SimulatedDpdkRuntime(nb_ports=N)` so the
  `rte_eth_dev_count_avail` check can be exercised; the default is derived
  from the plan (`max(port_id) + 1`).
- `--fault OP[:ERRNO]` (repeatable) injects a simulated runtime failure for
  one DPDK operation from `DPDK_OPERATIONS` (`rte_eal_init`,
  `rte_eth_dev_count_avail`, `rte_pktmbuf_pool_create`,
  `rte_eth_dev_configure`, `rte_eth_dev_set_mtu`,
  `rte_eth_rx_queue_setup`, `rte_eth_tx_queue_setup`,
  `rte_eth_dev_start`, `rte_eth_promiscuous_enable`, `rte_eth_dev_stop`,
  `rte_eth_dev_close`, `rte_mempool_free`). `ERRNO` is a Linux errno name
  from `DPDK_ERRNO_NAMES` (`EIO`, `EINVAL`, `ENODEV`, `EOPNOTSUPP`, ...)
  or a nonzero integer up to 4095; it defaults to `EIO`.
- `--json` emits the plan plus the `execution` document (calls, pools,
  configured/started ports, queues, promiscuous/RSS ports, teardown lists,
  `rollback_errors`, `closed`). On a successful run the session has already
  been closed (teardown), so `closed` is `true`.

The default run executes the plan against `SimulatedDpdkRuntime`, prints the
completed calls and resulting resources, then calls `session.close()` and
prints the teardown labels (`Teardown: ...`) and `Closed: yes`. A failed
bring-up is rolled back by `execute_dpdk_plan` before the error is reported;
a teardown failure is attempted for every resource and reported after all
cleanups. Exit codes: `0` on success, `2` for an invalid plan or fault spec,
and `1` for a bring-up failure (rolled back) or teardown failure. With
`--json`, a bring-up or teardown failure still writes the session document
to stdout so the partial calls, rollback errors, and cleanup state can be
inspected.

## Tests

`tests/test_dpdkexec.py` (51 tests) covers the error/errno mapping, the base
runtime contract, every `SimulatedDpdkRuntime` call and its ordering/capability
failures, fault injection, a default one-port one-mempool bring-up, a
multi-mempool/two-port bring-up with two RX/TX queues, RSS key/hash flags,
offloads, promiscuous mode and per-port socket ids, count-check failure,
rollback after configure/start/promiscuous failures, rollback cleanup
failures recorded without stopping the remaining cleanup, close failure paths
(stop failure blocks close with `EBUSY`, mempool free failure still records
previous cleanups), OSError/unexpected exception wrapping, and an unsupported
plan step. The `firebreak dpdk-exec` CLI is covered in the same file:
default text bring-up and teardown, JSON with multi-queue/RSS/promiscuous,
dry-run text and JSON, `--fault` forms and rollback, teardown failure,
`--avail-ports` count check, duplicate and bad fault specs, and invalid
plan options. The runtime is in-process and no GPU code is involved, so
the suite runs on any host, including the Windows RTX 3090 host.

## Follow-ups

- Linux `libdpdk` ctypes runtime implementing `DpdkRuntime`, wired to a real
EAL/ethdev library (RSS key/hash flags applied via `rte_eth_dev_configure`).
- The burst path (`rte_eth_rx_burst`/`rte_eth_tx_burst`) is now on the
runtime boundary and wired in `firebreak.dpdkburst` / `firebreak dpdk-burst`
over the simulated runtime; see [dpdk-burst.md](dpdk-burst.md). A real
`libdpdk` runtime still needs to implement the same six burst methods on
Linux.
- `rte_eal_cleanup` and `rte_eth_dev_reset` in teardown, and per-port
`rte_eth_dev_info` capability checks before configure.
- Port statistics and link polling (`rte_eth_stats_get`,
`rte_eth_stats_reset`, `rte_eth_link_get` / `rte_eth_link_get_nowait`)
are planned and decoded in [dpdk-stats.md](dpdk-stats.md) with a
fail-closed health monitor; the runtime still needs those calls.
