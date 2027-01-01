# DPDK port statistics and link health (`firebreak.dpdkstats`)

`firebreak.dpdkinit` plans bringing an ethdev port up, `firebreak.dpdkexec`
runs that plan against a simulated runtime, and `firebreak.dpdkreta` /
`firebreak.dpdkrss` plan RSS updates. `firebreak.dpdkstats` models the read
side a live DPDK adapter needs for live metrics and fail-closed link recovery:
`rte_eth_stats_get(port_id, &stats)`, `rte_eth_stats_reset(port_id)`, and
`rte_eth_link_get(port_id, &link)` / `rte_eth_link_get_nowait(port_id, &link)`.
It encodes DPDK's `struct rte_eth_stats` and `struct rte_eth_link` without
calling DPDK, plans the ordered read calls, and folds polled snapshots into
a port health monitor, so everything runs offline on the Windows RTX 3090
host.

```python
from firebreak.dpdkstats import (
    DpdkStatsPlan,
    EthLink,
    EthStats,
    PortHealthMonitor,
    stats_delta,
)

plan = DpdkStatsPlan(port_id=0, reset_stats=True)
document = plan.to_dict()
monitor = PortHealthMonitor(expected_speed=10000, require_full_duplex=True)
observation = monitor.observe(EthLink(speed=10000, duplex="full", autoneg=True, up=True))
assert monitor.accepting
```

## `rte_eth_stats` ABI (`EthStats`)

`struct rte_eth_stats` is 704 bytes little-endian (`ETH_STATS_SIZE`): eight
u64 scalars followed by five arrays of `RTE_ETHDEV_QUEUE_STAT_CNTRS = 16` u64
per-queue counters.

| Field | C type | Offset |
| --- | --- | --- |
| `ipackets`, `opackets`, `ibytes`, `obytes` | `uint64_t` | 0..31 |
| `imissed`, `ierrors`, `oerrors`, `rx_nombuf` | `uint64_t` | 32..63 |
| `q_ipackets[16]`, `q_opackets[16]` | `uint64_t[16]` | 64, 192 |
| `q_ibytes[16]`, `q_obytes[16]` | `uint64_t[16]` | 320, 448 |
| `q_errors[16]` | `uint64_t[16]` | 576..703 |

`EthStats` validates every counter as an unsigned 64-bit integer and every
queue array as exactly 16 entries. `pack_eth_stats(stats)` / `unpack_eth_stats(data)`
round-trip the 704-byte payload (wrong lengths and non-bytes are rejected),
and `to_dict()` renders the scalars, queue lists, `error_total`
(`ierrors + oerrors`) and `drop_total` (`imissed + rx_nombuf`).

`stats_delta(previous, current)` returns the per-counter increment as an
`EthStats`, rejecting any scalar or per-queue counter that decreased (a
`rte_eth_stats_reset` or fresh snapshot baseline) with a message naming the
counter and noting the possible statistics reset.

## `rte_eth_link` ABI (`EthLink`)

`struct rte_eth_link` is 8 bytes little-endian (`ETH_LINK_SIZE`): a u32
`link_speed` in Mbps, a bitfield at byte 4 (`link_duplex` bit 0,
`link_autoneg` bit 1, `link_status` bit 2), and three padding bytes.
`LINK_SPEED_NAMES` maps the `RTE_ETH_SPEED_NUM_*` values (`0` none, `10`,
`100`, `1000`, `2500`, `5000`, `10000`, `25000`, `40000`, `50000`, `100000`,
`200000`, `250000`, `400000`, `800000`) to short names (`1G`, `10G`, ...).
`EthLink(speed, duplex, autoneg, up)` validates known speeds, `half`/`full`
duplex, and booleans; `pack_eth_link` / `unpack_eth_link` round-trip the
8-byte payload, rejecting unknown speeds, wrong lengths, and unknown flag
bits. `to_dict()` carries `speed`, `speed_name`, `duplex`, `autoneg`, `up`.

## Query plan (`DpdkStatsPlan`)

`DpdkStatsPlan(port_id=0, reset_stats=False, link_nowait=False)` validates the
port id (`0..31`) and renders the ordered `DpdkInitStep` read calls:

1. `rte_eth_stats_reset(port_id)` when `reset_stats` is true.
2. `rte_eth_stats_get(port_id, stats_bytes=704, queue_stat_counters=16)`.
3. `rte_eth_link_get(port_id, link_bytes=8)` or, with `link_nowait`,
   `rte_eth_link_get_nowait(port_id, link_bytes=8)`.

`to_dict()` / `describe_dpdk_stats()` return the plan document with the ABI
sizes/field names, steps, and a `summary` (`port_id`, `steps`, `reset_stats`,
`link_nowait`, `stats_bytes`, `link_bytes`).

## Link health monitor (`PortHealthMonitor`)

`PortHealthMonitor(port_id=0, expected_speed=None, require_full_duplex=False)`
folds polled snapshots into a fail-closed health verdict:

- `down` when the link is down;
- `degraded` when the link is up but its speed differs from `expected_speed`
  or half duplex is seen while `require_full_duplex` is set;
- `up` otherwise, and `accepting` is true only for `up`.

`observe(link, stats=None)` returns a `PortObservation` (`poll`, `link`,
`health`, `changed`, `events`, `stats_delta`). The first poll records the
initial link transition (`link-up` or `link-down`); later polls record
`link-up`/`link-down`, `speed-change`, `duplex-change` and `autoneg-change`
with details. When both snapshots are supplied, stats are diffed with
`stats_delta`; a counter that went backwards records a `stats-reset` event,
counts `stats_resets`, and re-arms the baseline at the new snapshot instead
of raising. `evaluate(link)` returns the verdict for one link without
mutating state. `to_dict()` exposes the counters (`polls`, `link_up_polls`,
`link_down_polls`, `degraded_polls`, `up_transitions`, `down_transitions`,
`speed_changes`, `duplex_changes`, `autoneg_changes`, `stats_resets`), the
last link and delta, and the poll-indexed event history.

`describe_dpdk_stats(plan, stats=..., previous_stats=..., link=...,
expected_speed=..., require_full_duplex=...)` combines the plan with decoded
snapshots: `stats`, `stats_previous`, `stats_delta` (when both stats are
given), `link`, and the single-poll `monitor` document when a link is given.
`previous_stats` requires `stats`; health options require `link`.

## CLI

```
python -m firebreak dpdk-stats --port 0 --reset-stats --json
python -m firebreak dpdk-stats --link-hex 1027000007000000 --expected-speed 10000
python -m firebreak dpdk-stats --stats-prev-hex <HEX> --stats-hex <HEX> --link-hex <HEX>
```

Options: `--port N`, `--reset-stats`, `--link-nowait`, `--stats-hex HEX`
(704-byte snapshot to decode), `--stats-prev-hex HEX` (previous 704-byte
snapshot for a delta), `--link-hex HEX` (8-byte link snapshot),
`--expected-speed MBPS`, `--require-full-duplex`, and `--json`. Text output
prints the plan steps, decoded stats (with non-zero queue counters), the
delta, the link line, the health verdict, and monitor events. Invalid
configs, malformed hex, wrong payload sizes, counter decreases, and health
options without a link exit `2` with `error: ...` on stderr; success exits
`0` with text or one JSON document.

## Testing

`tests/test_dpdkstats.py` covers struct sizes and little-endian layout,
pack/unpack round-trips and validation, stats totals and deltas (including
decrease rejection), link speeds/flags and unknown-bit rejection, plan steps
and document, monitor transitions/degraded verdicts/stats-reset recovery/
event history, `describe_dpdk_stats` validation, text formatting, and the
`dpdk-stats` CLI text/JSON/error paths. No GPU code changed; the full suite
and `tests/test_gpu_smoke.py` were run on the Windows RTX 3090 host
(`Aureole`, NVIDIA GeForce RTX 3090, driver 556.12).

## Blood port

`blood/dpdkstats.blood` ports the statistics and link-status model to Blood
with the same constants, 704-byte `rte_eth_stats` and 8-byte `rte_eth_link`
codecs, `stats_delta` decrease rejection, ordered read plan, fail-closed
`PortHealthMonitor`, and `firebreak dpdk-stats` text/`--json` output.
`tests/test_blood_port.py` checks the Blood binary against the Python
reference and the goldens generated by
`blood/parity/make_dpdk_stats_fixtures.py`; `blood/dpdkstats_tests.blood`
covers the in-memory API and renderers.

## Out of scope

Real `libdpdk`/ethdev calls (none is installed on the Windows host),
`rte_eth_xstats_get`/xstat names, `rte_eth_dev_info` capability queries,
RX/TX descriptor status queries, and the real DPDK/EAL packet pump loop
(see [dpdk-adapter.md](dpdk-adapter.md)).
