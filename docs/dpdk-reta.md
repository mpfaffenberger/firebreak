# DPDK RSS redirection table update plan (`firebreak.dpdkreta`)

`firebreak.dpdkqueue` models multi-queue RSS steering with Toeplitz hashing
and an in-memory redirection table, and `firebreak.dpdkinit`
([dpdk-init.md](dpdk-init.md)) plans the EAL, mempool, port, queue, and RSS
hash configuration of a real DPDK port. `firebreak.dpdkreta` plans the
control-plane call that writes the redirection table into the NIC:
`rte_eth_dev_rss_reta_update(port_id, reta_conf, reta_size)`. It encodes
DPDK's `struct rte_eth_rss_reta_entry64` array without calling DPDK, so it
can be validated and tested on the Windows RTX 3090 host.

```python
from firebreak.dpdkreta import DpdkRetaPlan

plan = DpdkRetaPlan(port_id=0, rx_queues=4, reta_size=128, weights=(3, 1, 1, 1))
document = plan.to_dict()  # JSON-friendly, includes the packed payload
step = plan.step()         # rte_eth_dev_rss_reta_update with reta_conf_hex
rss = plan.build_rss()     # DpdkRss configured with the same table
```

## RETA ABI (`RetaGroup`)

DPDK programs RSS redirection in groups of 64 entries. Each group is a
`struct rte_eth_rss_reta_entry64`:

| Field | C type | Size |
| --- | --- | --- |
| `mask` | `uint64_t` | 8 bytes, little-endian |
| `reta[64]` | `uint16_t[64]` | 128 bytes, little-endian |

One group is `RETA_ENTRY64_SIZE = 136` bytes; a table has up to
`RETA_MAX_SIZE = 512` entries (8 groups). Bit `i` of a group's `mask`
selects entry `i` of that group; entries with a clear mask bit are ignored
by the driver. `RetaGroup(mask, entries)` validates a 64-bit mask and
exactly 64 `u16` queue indexes, `to_bytes()` packs the 136-byte group, and
`to_dict()` renders `mask` (padded hex), `mask_value`, and `entries`.

`encode_reta_conf(groups)` concatenates one or more `RetaGroup` records
into the `reta_conf` byte array a DPDK adapter passes to
`rte_eth_dev_rss_reta_update`; `decode_reta_conf(data)` parses it back
(rejecting empty payloads and lengths that are not a multiple of 136
bytes). `pack_reta_groups(entries, rx_queues=None, masks=None)` pads a
table to 64-entry groups, setting a group's mask bits for the table slots
that exist and validating queue indexes (`0..rx_queues-1` when given, or
16-bit when not). `table_masks(reta_size)` returns the full-table mask for
each group (`0xffffffffffffffff` for full groups, `(1<<n)-1` for a shorter
last group).

## Table builders

- `default_reta(rx_queues, reta_size=128)` returns the round-robin table
  `DpdkRss` uses by default: entry `i` goes to queue `i % rx_queues`.
- `weighted_reta(rx_queues, weights, reta_size=128)` distributes entries
  by per-queue non-negative integer weights using deterministic smooth
  weighted round-robin (tie-break to the lowest queue index), so entries
  are interleaved across the table instead of clustered and each queue gets
  its proportional share (exact when the weights divide the table size).
  Weights need one value per RX queue, at least one positive. A zero weight
  leaves that queue with no entries.

`reta_size` must be a power of two between 1 and 512, matching DPDK's
`rte_eth_dev_rss_reta_update` requirement. `rx_queues` must be 1..64.

## Plan (`DpdkRetaPlan`)

`DpdkRetaPlan(port_id=0, rx_queues=2, reta_size=128, entries=None,
weights=None, masks=None)` validates:

- `port_id` in `0..31` (`RTE_MAX_PORTS`);
- `rx_queues` in `1..64` (`RTE_MAX_QUEUES`);
- `reta_size` is a power of two in `1..512`;
- `entries`, when given, has exactly `reta_size` queue indexes in
  `0..rx_queues-1` (it cannot be combined with `weights`);
- `weights`, when given, has one weight per RX queue (see above);
- `masks`, when given, has one mask per 64-entry group, each with no bits
  set past the table end and at least one bit set.

With neither `entries` nor `weights`, the default round-robin table is used.
The resolved table is stored in `entries`. Properties expose `groups`
(`RetaGroup` records, padding short tables), `payload` / `payload_hex` (the
packed `reta_conf` bytes for the configured groups), `group_count`,
`queue_counts()` (entries per RX queue), and `step()` returning a
`DpdkInitStep` for `rte_eth_dev_rss_reta_update(port_id,
reta_conf, reta_size)` whose arguments carry `port_id`, `reta_conf_hex`,
`reta_conf_bytes`, and `reta_size`.

`build_rss(key=DEFAULT_RSS_KEY)` returns the `DpdkRss` selector configured
with this plan's RX queue count and table (and optional RSS key), so a
caller can verify that the modeled hardware steering matches the table it
would program with `rte_eth_dev_rss_reta_update`.

`to_dict()` / `describe_dpdk_reta(plan)` render the port, queue count, table
size, resolved entries, weights (or `null`), masks (or `null`), queue counts,
group metadata and masks, payload hex and byte length, the update step, and
a `summary` (`port_id`, `rx_queues`, `reta_size`, `groups`,
`payload_bytes`).

## CLI

```
python -m firebreak dpdk-reta
python -m firebreak dpdk-reta --port 0 --rx-queues 2 --reta-size 128
python -m firebreak dpdk-reta --rx-queues 4 --reta-size 64 --weights 2,1,1,0
python -m firebreak dpdk-reta --rx-queues 2 --reta-size 4 --entries 0,1,1,0 --json
```

Options: `--port`, `--rx-queues`, `--reta-size`, mutually exclusive
`--entries` / `--weights` (comma-separated integers), and `--json`. Text
output prints the summary line, per-queue counts, the update call, and each
group's mask with its selected-entry counts per queue. Invalid tables exit
`2` with `error: ...` on stderr; malformed list arguments exit `2` from
argparse.

## Testing

`tests/test_dpdkreta.py` covers round-robin, weighted, zero-weight, and
uneven-table builders; validation of queues, table size, entries, and
masks; `RetaGroup` packing/unpacking and little-endian layout;
`encode_reta_conf`/`decode_reta_conf` full, padded, and partially masked
round-trips; plan defaults, custom tables, JSON shape, and `build_rss`
steering parity with `DpdkRss`; and `dpdk-reta` CLI text/JSON/error paths.
No GPU code changed; the full suite plus `tests/test_gpu_smoke.py` were run
on the RTX 3090 host.

## Blood port

`blood/dpdkreta.blood` ports the RETA planner to Blood with the same
constants, builders, mask handling, 136-byte codecs, plan validation and
`firebreak dpdk-reta` text/`--json` output. `tests/test_blood_reta.py`
checks the Blood binary against the Python reference and the goldens
generated by `blood/parity/make_dpdk_reta_fixtures.py`;
`blood/dpdkreta_tests.blood` covers the in-memory API and renderers.

## Out of scope

The DPDK bring-up executor/rollback session (#96), real libdpdk/ethdev calls
(the standalone `rte_eth_dev_rss_hash_update` key and hash-function plan now
lives in [dpdk-rss.md](dpdk-rss.md)),
`rte_eth_rx_burst`/`rte_eth_tx_burst` pumping (`DpdkSource`/`DpdkVerdictSink`),
and real kernel loading; the eBPF program model/interpreter is in
[xdp-program.md](xdp-program.md).
