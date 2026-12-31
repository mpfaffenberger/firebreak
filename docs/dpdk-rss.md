# DPDK RSS hash configuration (`firebreak.dpdkrss`)

`firebreak.dpdkinit` sets the initial RSS key and hash functions inside
`rte_eth_dev_configure`, and `firebreak.dpdkreta` plans the
`rte_eth_dev_rss_reta_update` redirection-table call. A live port also needs
the standalone RSS hash configuration call to rotate its RSS key or change
the enabled hash functions after bring-up:
`rte_eth_dev_rss_hash_update(port_id, rss_conf)` and the matching
`rte_eth_dev_rss_hash_conf_get(port_id, rss_conf)` read-back.

`firebreak.dpdkrss` plans those calls without calling DPDK and is tested
offline on the Windows RTX 3090 host.

## `struct rte_eth_rss_conf`

`pack_rss_conf(rss_key_addr, rss_key_len, rss_hf)` and
`unpack_rss_conf(data)` model the 64-bit layout (24 bytes, little-endian):

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 8 | `rss_key` pointer (`u64`) |
| 8 | 1 | `rss_key_len` (`u8`) |
| 9 | 7 | padding |
| 16 | 8 | `rss_hf` (`u64`) |

The key length must be at most 40 bytes (`RSS_KEY_LENGTH`) and `rss_hf` must
select at least one known RSS hash bit. `RTE_ETH_RSS_CONF_SIZE` is 24.

## Keys

- `derive_rss_key(seed, length=40)` deterministically expands a seed with
  SHA-256 in counter mode (`sha256(counter || seed)` blocks) so the same seed
  always yields the same key. It is intended for reproducible tests and
  rotation plans, not as a secret source.
- `random_rss_key(length=40)` returns `secrets.token_bytes(length)` for a
  real key rotation.

## Plan (`DpdkRssHashPlan`)

Fields: `port_id` (0..31, default 0), `rss_key` (40 bytes, default
`dpdkqueue.DEFAULT_RSS_KEY`), `rss_hf` (default `tcp-ipv4,udp-ipv4`), and
optional `rss_hash_caps` (the hash-function mask the port reports as
supported). Bits in `rss_hf` outside `rss_hash_caps` are rejected before any
ethdev call, mirroring the ethdev `-EOPNOTSUPP` check.

- `step()` renders the `rte_eth_dev_rss_hash_update` call with `port_id`,
  `rss_key_hex`, `rss_key_len`, `rss_hf`, `rss_hash_names`, and
  `rss_conf_bytes`.
- `get_step()` renders the `rte_eth_dev_rss_hash_conf_get` read-back call.
- `steps()` returns the update step followed by the read-back step.
- `conf_bytes(key_addr=0)` packs the 24-byte `rte_eth_rss_conf` payload with
  the given key pointer (zero by default, since an offline plan has no real
  key buffer address).
- `build_rss(rx_queues=2, reta=None)` returns a `DpdkRss` selector using the
  plan's key so offline steering matches the programmed key.
- `to_dict()` / `describe_dpdk_rss(plan)` render one JSON-friendly document
  with the key hex, hash names, caps, packed conf hex, both steps, and a
  summary block.

## CLI

```powershell
python -m firebreak dpdk-rss
python -m firebreak dpdk-rss --port 1 --rss-hash ipv4,tcp-ipv4,udp-ipv4
python -m firebreak dpdk-rss --key-seed rotate-2026 --rss-hash tcp-ipv4,tcp-ipv6
python -m firebreak dpdk-rss --rss-key 6d5a... --rss-hash tcp-ipv4 --rss-caps tcp-ipv4,udp-ipv4
python -m firebreak dpdk-rss --random-key --json
```

Options: `--port`, mutually exclusive `--rss-key HEX` / `--key-seed TEXT` /
`--random-key`, `--rss-hash FLAGS` (default `tcp-ipv4,udp-ipv4`),
`--rss-caps FLAGS`, and `--json`. Text output prints the summary, key hex,
hash function names, optional caps, the update call and packed
`rss_conf`, and the read-back call. Invalid configurations exit `2` with
`error: ...` on stderr; malformed arguments exit `2` from argparse.

## Testing

`tests/test_dpdkrss.py` covers the 24-byte struct layout and round trips,
key-length and hash-bit validation, deterministic key derivation and random
key lengths, plan defaults and custom keys, caps rejection, update/read-back
steps, `build_rss` steering parity with `DpdkRss`, the JSON document, and
`dpdk-rss` CLI text/JSON/error paths. The full suite and GPU tests (including
`tests/test_gpu_smoke.py`) were run on the RTX 3090 host; this module itself
is host-agnostic and does not use the GPU.

## Out of scope

Real `libdpdk`/ethdev calls, DPDK `rte_eth_hash_function` selection (the
modelled `rte_eth_rss_conf` carries only the key, key length, and `rss_hf`),
and the real DPDK/EAL packet pump loop. The bring-up plan is in
[dpdk-init.md](dpdk-init.md) and the redirection-table plan is in
[dpdk-reta.md](dpdk-reta.md).
