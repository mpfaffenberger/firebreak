# CPU reference NAT stage

Phase 2's NAT stage lives in `firebreak.nat`: a scalar, stateful address and
port translator that sits beside the flow table and the CPU classifier. It
takes an ordered list of SNAT/DNAT rules, rewrites parsed packet endpoints,
remembers every translation, and translates return traffic back. Like the
rest of Phase 2 it is a CPU reference; any later GPU NAT stage must match it
exactly.

## NAT rules file

The file is a YAML mapping parsed with `yaml.safe_load`.

| Key | Required | Type | Meaning |
| --- | --- | --- | --- |
| `version` | no | integer | NAT format version. Must be `1` if present. |
| `rules` | no | list | Ordered first-match NAT rules. Missing or empty means every packet passes through. |

Unknown top-level keys are rejected.

### Rule fields

| Key | Required | Type | Meaning |
| --- | --- | --- | --- |
| `name` | yes | string | Non-empty, unique rule name. |
| `action` | yes | string | `snat` (rewrite source) or `dnat` (rewrite destination). |
| `to` | yes | string | Translated IPv4 address (a single address, not a CIDR). |
| `src` | no | string | Source IPv4 address or CIDR predicate. |
| `dst` | no | string | Destination IPv4 address or CIDR predicate. |
| `protocol` | no | string/int | `tcp`, `udp`, `icmp`, `any`, or a protocol number `0-255`. |
| `src_port` | no | int/string | Single port or inclusive `LOW-HIGH` range, `0-65535`. |
| `dst_port` | no | int/string | Single port or inclusive `LOW-HIGH` range, `0-65535`. |
| `port` | no | int/string | Fixed translated destination port. `dnat` only; requires `protocol` `tcp` or `udp`. |
| `ports` | no | int/string | Translated source port pool (`LOW-HIGH` or single port). `snat` only; requires `protocol` `tcp` or `udp`. |

Unknown rule keys are rejected. Predicates use the same parsing and matching
rules as the classifier ([rule-format.md](rule-format.md)); `tcp_flags` is
not a NAT predicate.

## Example

```yaml
version: 1
rules:
  - name: egress-pool
    action: snat
    src: 10.0.0.0/24
    protocol: tcp
    ports: 40000-40099
    to: 203.0.113.5
  - name: dns-udp
    action: snat
    src: 10.0.0.0/24
    protocol: udp
    dst_port: 53
    to: 203.0.113.5
  - name: web-forward
    action: dnat
    dst: 203.0.113.5
    protocol: tcp
    dst_port: 443
    to: 10.0.0.10
    port: 8443
  - name: dns-forward
    action: dnat
    dst: 203.0.113.5
    protocol: udp
    src: 192.0.2.0/24
    to: 10.0.0.53
```

## Processing order

Each parsed packet goes through `NatTable.process` in this order:

1. Idle mappings are expired using the packet timestamp as the clock.
2. A packet matching an existing mapping's **reverse key** is translated
   back to the original endpoints (return traffic).
3. A packet matching an existing mapping's **forward key** reuses the
   recorded translation.
4. Otherwise the first matching rule creates a mapping and translates the
   packet.
5. Packets matching no rule pass through unchanged.

Existing mappings are consulted before rules, so return traffic for an
established mapping is always de-translated even if a later rule would also
match the reply packet. Unparsed packets (non-IPv4, malformed, truncated)
pass through unchanged and never create mappings.
## Translation semantics

- **SNAT** rewrites the source endpoint to `to` plus either the original
  source port (no `ports` pool) or a port allocated from `ports`.
- **DNAT** rewrites the destination endpoint to `to` plus either the original
  destination port (no `port`) or the fixed `port`.
- Portless protocols (ICMP, non-first fragments, other protocols) translate
  the address only; port rules cannot be configured for them.
- A mapping records the original and translated directional endpoints.
  Forward packets are translated to `(translated_src, translated_dst)` and
  reply packets are translated back to `(original_dst, original_src)`.

### SNAT port allocation

For each new SNAT flow with a `ports` pool:

1. If the original source port is inside the pool and free, keep it.
2. Otherwise pick the lowest free port in the pool (scanning `start` to `end`).

A port is occupied when its reverse key `(protocol, original_dst, to:port)`
is already used by an active mapping. This is symmetric NAT behavior: the
same translated port may be reused for a different original destination, and
replies are disambiguated by destination address/port. If no port is free,
or the resulting reverse key collides, the packet is left unchanged with
status `exhausted` so a live path can fail closed.

## Mapping lifecycle and timeouts

Active mappings are looked up in O(1) by forward key and reverse key; expired
mappings leave the active indexes but stay in `table.all_mappings` in
creation order with `state=expired`. Before each parsed packet, any active
mapping whose idle time (`now - last_seen`) is **strictly greater** than its
protocol timeout is expired, so a packet exactly at the timeout keeps the
mapping alive. Defaults (`NatTimeouts`): TCP 300s, UDP 30s, ICMP 30s, other
30s.

## Outcome statuses

| Status | Meaning |
| --- | --- |
| `translated` | Forward or reverse translation applied (`direction` is `forward` or `reverse`). |
| `passthrough` | Unparsed packet or no rule matched; packet unchanged. |
| `exhausted` | A rule matched but no mapping could be allocated (pool full or reverse collision); packet unchanged. |

`NatOutcome` carries the original `packet`, the `translated_packet`, `changed`,
`status`, `direction`, the matched `rule`, and the `mapping`.

## CLI

```powershell
python -m firebreak nat --nat path\to\nat.yaml path\to\trace.pcap
python -m firebreak nat --nat path\to\nat.yaml --json path\to\trace.pcap
```

Text output prints one line per packet, then summary counters, per-rule
translation counts, and the mapping list:

```text
0 1700000000.000001 tcp 10.0.0.1:40001 -> 8.8.8.8:53 => 203.0.113.5:40001 -> 8.8.8.8:53 forward egress-pool
1 1700000000.000002 tcp 8.8.8.8:53 -> 203.0.113.5:40001 => 8.8.8.8:53 -> 10.0.0.1:40001 reverse egress-pool
2 1700000000.000003 udp 10.0.0.9:5353 -> 8.8.8.8:123 passthrough

Packets: 3 (2 translated [1 forward, 1 reverse], 1 passthrough, 0 exhausted)
Mappings: 1 created, 1 active, 0 expired
Rule egress-pool (snat): 1 translations

Mappings:
tcp 10.0.0.1:40001 -> 8.8.8.8:53 => 203.0.113.5:40001 -> 8.8.8.8:53 action=snat rule=egress-pool state=active packets=2 (1/1) bytes=116
```

JSON output (`--json`) emits one document:

- `engine`: `cpu-nat`, plus `pcap` and `nat` paths
- `packets`, `translated`, `forward`, `reverse`, `passthrough`, `exhausted`
- `mappings_created`, `mappings_active`, `mappings_expired`
- `rules`: `name`, `action`, `translations` (forward packets translated)
- `outcomes`: one object per packet (`index`, `timestamp`, `parsed`,
  `protocol`, original `src`/`src_port`/`dst`/`dst_port`, `status`,
  `direction`, `rule`, `changed`, and `new_src`/`new_src_port`/`new_dst`/
  `new_dst_port`)
- `mappings`: every mapping in creation order (`original_*` and
  `translated_*` endpoints, `state`, packet/byte counters, timestamps)

## Scope and follow-ups

NAT operates on parsed `Packet` header fields only, like the flow table: raw
frame bytes and IPv4/TCP/UDP checksums are not rewritten because the parsed
packet does not carry the frame buffer. Also out of scope for now: ICMP error
payload translation, application-layer gateways, static 1:1 bidirectional
mappings, a GPU NAT kernel, and wiring NAT between classification and a live
verdict path.