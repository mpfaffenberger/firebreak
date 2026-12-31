# DPDK EAL, mempool, and port bring-up plan (`firebreak.dpdkinit`)

`firebreak.dpdk` and `firebreak.dpdkqueue` model a DPDK port after bring-up:
mbuf pools, RX/TX rings, and multi-queue RSS exist as Python objects with a
simulated peer standing in for the NIC. `firebreak.dpdkinit` pins down the
configuration and call order a real DPDK adapter must perform first, without
calling DPDK or EAL, so it is validated and testable on the Windows RTX 3090
host. It is the DPDK counterpart of `firebreak.xdpabi` (`firebreak xdp-config`)
and `firebreak bpf-plan`; see [dpdk.md](dpdk.md) and
[dpdk-multiqueue.md](dpdk-multiqueue.md) for the models that consume the
resulting port.

```python
from firebreak.dpdkinit import (
    DpdkEalConfig,
    DpdkInitPlan,
    DpdkMempoolConfig,
    DpdkPortConfig,
)

plan = DpdkInitPlan(
    eal=DpdkEalConfig(lcores="0-1", channels=2),
    mempools=[DpdkMempoolConfig(name="mbufs", num_mbufs=4095)],
    ports=[
        DpdkPortConfig(
            port_id=0,
            mtu=9000,
            rx_offloads=(1 << 1) | (1 << 13),
            tx_offloads=(1 << 1) | (1 << 13),
            rss=True,
            rss_hash_flags=(1 << 4) | (1 << 5),
            rx_queues=2,
            tx_queues=2,
            mempool="mbufs",
        )
    ],
)
document = plan.to_dict()  # JSON-friendly, includes ordered steps
```

## EAL config (`DpdkEalConfig`)

| Field | Default | Validation / argv |
| --- | --- | --- |
| `lcores` | `"0"` | comma-separated CPUs or `a-b` ranges, each 0..1023, no duplicates/overlap -> `-l` |
| `channels` | `4` | 1..32 -> `-n` |
| `memory_mb` | `512` | 1..1048576 -> `--socket-mem` |
| `prefix` | `"firebreak"` | `[A-Za-z0-9_][A-Za-z0-9_.-]*`, up to 32 chars -> `--file-prefix` |
| `iova_mode` | `"va"` | `"pa"` or `"va"` -> `--iova-mode` |
| `hugepage_dir` | `None` | non-empty string, cannot be combined with `no_huge` -> `--huge-dir` |
| `allow_devices` | `()` | PCI BDFs matching `DDDD:BB:DD.F`, unique, lower-cased -> `-a` each |
| `block_devices` | `()` | same as `allow_devices`, no overlap with them -> `-b` each |
| `vdevs` | `()` | non-empty, no whitespace, unique -> `--vdev` each |
| `no_huge` | `False` | `--no-huge` |
| `log_level` | `None` | non-empty, no whitespace -> `--log-level` |

`argv()` returns the full `rte_eal_init` argument list including `argv[0]`
(`"firebreak"`); `to_dict()` includes `argc` and `argv`.

## Mempool config (`DpdkMempoolConfig`)

Fields: `name` (default `"firebreak_mbufs"`, DPDK mempool name charset, up to
32 chars), `num_mbufs` (default 4095, 1..1000000), `cache_size` (default 256,
0 or a power of two up to 512 and no larger than `num_mbufs`), `data_room_size`
(default 2304 = `RTE_MBUF_DEFAULT_BUF_SIZE`, at least that and at most 65536),
`priv_size` (default 0, multiple of 8 up to 4096), and `socket_id` (default 0,
-1 for any or 0..255).

`elt_size` models the per-mbuf size as
`align64(128 + priv_size + data_room_size)` (mbuf header + private data + data
room); `estimated_bytes = num_mbufs * elt_size` is the user-data estimate and
ignores per-lcore caches and pool metadata.

## Port config (`DpdkPortConfig`)

Fields: `port_id` (0..31), `mtu` (68..9600, default 1500), `promiscuous`,
`rx_offloads` / `tx_offloads` bit masks, `rss`, `rss_hash_flags`, `rss_key`
(40 bytes, default DPDK key from `dpdkqueue.DEFAULT_RSS_KEY`), `rx_queues` /
`tx_queues` (1..64, default 1), `rx_desc` / `tx_desc` (power of two 64..4096,
default 64), `mempool` name, and `socket_id` (-1 or 0..255).

Modelled offload bits (subset of `rte_ethdev.h`), parsed by name with
`parse_offload_flags` (comma-separated, `-` or `_` accepted, `none`/empty = 0)
and rendered in table order by `format_offload_flags`:

- RX (`RX_OFFLOAD_NAMES`): `vlan-strip` (0), `ipv4-csum` (1), `udp-csum` (2),
  `tcp-csum` (3), `tcp-lro` (4), `qinq-strip` (5), `outer-ipv4-csum` (6),
  `scatter` (7), `timestamp` (8), `keep-crc` (10), `vlan-filter` (11),
  `vlan-extend` (12), `rss-hash` (13).
- TX (`TX_OFFLOAD_NAMES`): `vlan-insert` (0), `ipv4-csum` (1), `udp-csum` (2),
  `tcp-csum` (3), `sctp-csum` (4), `tcp-tso` (5), `udp-tso` (6),
  `qinq-insert` (8), `multi-segs` (13), `mbuf-fast-free` (14).
- RSS hashes (`RSS_HASH_NAMES`): `ipv4` (2), `frag-ipv4` (3), `tcp-ipv4` (4),
  `udp-ipv4` (5), `sctp-ipv4` (6), `other-ipv4` (7), `ipv6` (8), `frag-ipv6`
  (9), `tcp-ipv6` (10), `udp-ipv6` (11), `sctp-ipv6` (12), `other-ipv6` (13).

Unknown offload or RSS bits are rejected. When `rss` is true, `rss_key` must be
exactly 40 bytes and `rss_hash_flags` must be non-zero; when `rss` is false,
`rss_hash_flags` must be zero.

## Plan (`DpdkInitPlan`)

`DpdkInitPlan(eal=None, mempools=None, ports=None)` defaults to one default EAL
config, one default mempool, and one default port. It validates the config
types, requires at least one mempool and one port, rejects duplicate mempool
names and duplicate port ids, and requires every port's `mempool` to name a
configured mempool.

`steps()` renders the ordered bring-up calls as `DpdkInitStep` records
(`function`, `arguments`, `description`):

1. `rte_eal_init(argc, argv)`
2. `rte_eth_dev_count_avail(expected_ports=...)`
3. `rte_pktmbuf_pool_create(name, n, cache_size, priv_size, data_room_size, socket_id)` per mempool
4. per port: `rte_eth_dev_configure(port_id, nb_rx_queue, nb_tx_queue, port_conf)` with modelled `rxmode`/`txmode` offloads and, when RSS is enabled, `rx_adv_conf.rss_conf` (key hex, key length, `rss_hf`, hash names)
5. `rte_eth_dev_set_mtu(port_id, mtu)`
6. `rte_eth_rx_queue_setup(port_id, queue_id, nb_rx_desc, socket_id, mbuf_pool)` per RX queue
7. `rte_eth_tx_queue_setup(port_id, queue_id, nb_tx_desc, socket_id, tx_conf)` per TX queue
8. `rte_eth_dev_start(port_id)`
9. `rte_eth_promiscuous_enable(port_id)` when `promiscuous` is true

`to_dict()` / `describe_dpdk_init(plan)` return the EAL document, mempool and
port documents, all steps, and a `summary` (`mempools`, `ports`, `steps`,
`eal_argc`).

## CLI

```
python -m firebreak dpdk-plan --lcores 0-1 --channels 2 --socket-mem 512
python -m firebreak dpdk-plan --rx-queues 2 --tx-queues 2 --rss \
    --rx-offloads ipv4-csum,udp-csum,rss-hash --tx-offloads ipv4-csum,multi-segs \
    --rss-hash tcp-ipv4,udp-ipv4 --promiscuous --json
```

Options cover the single-pool/single-port plan: `--lcores`, `--channels`,
`--socket-mem MB`, `--prefix`, `--iova-mode {pa,va}`, `--hugepage-dir DIR`,
repeatable `--allow-device BDF` / `--block-device BDF` / `--vdev DEV`,
`--no-huge`, `--log-level LEVEL`, `--mempool-name NAME`, `--mbufs N`,
`--mbuf-cache N`, `--data-room N`, `--mbuf-priv N`, `--mempool-socket ID`,
`--port N`, `--mtu N`, `--promiscuous`, `--rx-queues N`, `--tx-queues N`,
`--rx-desc N`, `--tx-desc N`, `--rx-offloads FLAGS`, `--tx-offloads FLAGS`,
`--rss`, `--rss-hash FLAGS`, `--rss-key HEX`, `--port-socket ID`, and
`--json`. It exits `2` with `error: ...` on invalid configs (and argparse
exits `2` on unknown flags or a malformed RSS key); success exits `0` with
text or one JSON document.

## Testing

`tests/test_dpdkinit.py` covers EAL argv rendering and validation, lcore
parsing/normalization, PCI/vdev validation, mempool sizing and validation,
offload/RSS flag parsing and ordering, port validation, default and
multi-queue/multi-port plan step order, RSS/offload port configs, JSON
round-trips, plan cross-validation, and the `dpdk-plan` CLI text/JSON/error
paths. No GPU code changed, so the RTX 3090 only runs the existing GPU smoke
test alongside the full test suite.

## Out of scope

Calling real DPDK/EAL libraries (none is installed on the Windows RTX 3090
host), packet I/O bursts (`rte_eth_rx_burst`/`rte_eth_tx_burst` are driven by
`DpdkSource`/`DpdkVerdictSink`), hardware link/descriptor status polling
(port statistics and link status are modelled in
[dpdk-stats.md](dpdk-stats.md)),
RSS RETA redirection-table programming (see [dpdk-reta.md](dpdk-reta.md)),
post-bring-up RSS hash updates (see [dpdk-rss.md](dpdk-rss.md)), the AF_XDP
socket setup executor
(#89), real kernel loading, and libbpf object generation; the eBPF
instruction model/interpreter is in [xdp-program.md](xdp-program.md).
