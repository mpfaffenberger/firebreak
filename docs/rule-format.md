# Firebreak rule format (v1) and matching semantics

This document freezes the Phase 0 rule format and the exact semantics of the CPU
reference classifier. The Phase 1 GPU fast path must produce identical verdicts
and counters for the same inputs.

## Example

```yaml
version: 1
default_action: drop
rules:
  - name: allow-web
    action: accept
    src: 10.0.0.0/8
    dst: 192.168.1.10/32
    protocol: tcp
    src_port: 1024-65535
    dst_port: 443
    tcp_flags: syn+ack
  - name: log-icmp
    action: log
    protocol: icmp
  - name: catch-all-mark
    action: mark
```

## File structure

The file is a YAML mapping parsed with `yaml.safe_load`.

| Key | Required | Type | Meaning |
| --- | --- | --- | --- |
| `version` | no | integer | Rule format version. Must be `1` if present. |
| `default_action` | yes | string | Action emitted when no rule matches. One of `accept`, `drop`, `mark`, `log`. |
| `rules` | no | list | Ordered rules. Missing or empty means every packet gets the default action. |

Unknown top-level keys are rejected.

### Rule fields

| Key | Required | Type | Meaning |
| --- | --- | --- | --- |
| `name` | yes | string | Non-empty, unique rule name (surrounding whitespace is trimmed). Shown in verdicts and counters. |
| `action` | yes | string | One of `accept`, `drop`, `mark`, `log` (lowercase, exact). |
| `src` | no | string | Source IPv4 address or CIDR. Absent means any source. |
| `dst` | no | string | Destination IPv4 address or CIDR. Absent means any destination. |
| `protocol` | no | string/int | `tcp`, `udp`, `icmp`, `any`, or an IPv4 protocol number `0-255` (integer or numeric string). Absent or `any` means any protocol. |
| `src_port` | no | int/string | Single port or inclusive `LOW-HIGH` range, `0-65535`. Absent means any source port. |
| `dst_port` | no | int/string | Single port or inclusive `LOW-HIGH` range, `0-65535`. Absent means any destination port. |
| `tcp_flags` | no | string/list | One or more TCP flags that must all be set. Implies TCP. |

Unknown rule keys are rejected. Booleans are not accepted where integers are
expected.

## Exact matching semantics

1. **Ordered first match.** Rules are evaluated in file order. The first rule
   for which every specified predicate matches wins; its `action` is emitted
   with that rule's `name`. Remaining rules are not evaluated. If no rule
   matches, `default_action` is emitted with rule name `null` (CLI text: `default`).
2. **Absent predicate = wildcard.** A rule with no predicates (only `name` and
   `action`) matches every parsed packet.
3. **CIDR matching.** `src`/`dst` values are parsed as IPv4 networks. Bare
   addresses are treated as `/32`. Host bits in a CIDR are masked off
   (`10.1.2.3/24` becomes `10.1.2.0/24`). A packet matches when
   `(address & mask) == network`. IPv6 values are rejected.
4. **Protocol matching.** `protocol` matches the IPv4 `protocol` field. Names
   map to `tcp=6`, `udp=17`, `icmp=1`; numeric values `0-255` are allowed;
   `any` or an absent key matches every protocol.
5. **Port matching.** Ports match inclusively (`8000-8080` includes both
   `8000` and `8080`). Port predicates only match packets where the transport
   header was parsed (TCP or UDP, non-first IPv4 fragment not required). ICMP
   packets and non-first IPv4 fragments have no ports and therefore never
   match a port-constrained rule.
6. **TCP flag matching.** `tcp_flags` is a subset test: every listed flag must
   be set in the TCP flag byte; unlisted flags are ignored. `syn` matches both
   SYN and SYN+ACK; `syn+ack` matches only packets with both bits set. Valid
   flag names are `fin`, `syn`, `rst`, `psh`, `ack`, `urg`, `ece`, `cwr`, or
   the single letters `f`, `s`, `r`, `p`, `a`, `u`, `e`, `c` (case-insensitive).
   Flags may be separated by `+`, `,`, `|`, or whitespace, or given as a YAML
   list. A `tcp_flags` predicate only matches TCP packets with parsed flags; it
   implicitly requires TCP even if `protocol` is omitted.
7. **Unparsed packets.** Frames that are not IPv4 (for example ARP or IPv6),
   are malformed, or are truncated before the needed header never match any
   rule -- including catch-all rules -- and receive `default_action`. This
   keeps malformed traffic subject to the operator's default (normally `drop`).
8. **Offline verdicts have no side effects.** In replay mode `accept`, `drop`,
   `mark`, and `log` are verdict labels emitted for each packet; no packet is
   altered, dropped, or forwarded. Live enforcement with fail-closed behavior
   arrives with the live path in Phase 4.

## Packet parsing rules (v0)

- Classic pcap only (not pcapng); little- and big-endian files and both
  microsecond and nanosecond timestamp magics are supported.
- Link type must be Ethernet (`DLT_EN10MB = 1`).
- Ethernet II headers; 802.1Q (`0x8100`) and 802.1ad (`0x88a8`) VLAN tags are
  skipped (single or stacked). Only EtherType `0x0800` (IPv4) is classified.
- IPv4 header length (`IHL`) is honored, so IPv4 options are skipped. The IPv4
  total length trims Ethernet padding.
- IPv4 fragments: first fragments (offset 0, with or without MF) expose the
  TCP/UDP header and are classified normally. Non-first fragments are parsed
  with IPv4 fields and protocol only; ports and TCP flags are absent.
- TCP header must be at least 20 bytes with a valid data offset (>= 20). The
  eight classic flag bits in the TCP flags byte are exposed; NS is ignored.
- UDP header must be at least 8 bytes. ICMP and other IPv4 protocols carry no
  ports or flags in v0.
- Captured payload bytes are exposed on `Packet.payload`: TCP bytes after the TCP header (options skipped), UDP bytes after the 8-byte header, and all bytes after the IPv4 header for ICMP, other protocols, and non-first fragments. Payload signature matching is documented in [signatures.md](signatures.md).
- Truncated or malformed headers make the packet unparsed (rule 7 above).

## CLI output

`firebreak pcap --rules RULES.yaml PCAP [--json]`

Text output prints one line per packet, then counters:

```
0 1700000000.000001 tcp 10.0.0.1:1234 -> 10.0.0.2:80 accept allow-web
1 1700000000.000002 udp 10.0.0.1:5353 -> 10.0.0.2:53 drop default
2 1700000000.000003 icmp 10.0.0.1 -> 10.0.0.2 log log-icmp
3 1700000000.000004 unparsed - -> - drop default

Packets: 4
Default (drop): 2
Rule allow-web (accept): 1
Rule log-icmp (log): 1
```

Line format: `index timestamp protocol src[:port] -> dst[:port] action rule`.

With `--json`, a single JSON document is printed:

```json
{
  "packets": 4,
  "default_action": "drop",
  "default_hits": 2,
  "rules": [
    {"name": "allow-web", "action": "accept", "hits": 1},
    {"name": "log-icmp", "action": "log", "hits": 1}
  ],
  "verdicts": [
    {
      "index": 0,
      "timestamp": "1700000000.000001",
      "parsed": true,
      "protocol": "tcp",
      "src": "10.0.0.1",
      "src_port": 1234,
      "dst": "10.0.0.2",
      "dst_port": 80,
      "tcp_flags": 2,
      "action": "accept",
      "rule": "allow-web"
    }
  ]
}
```

Exit codes: `0` success, `1` file I/O error, `2` invalid rules, invalid pcap, or
usage error. Error messages go to stderr.
