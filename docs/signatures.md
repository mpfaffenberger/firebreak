# Firebreak payload signatures (Phase 3 reference)

This document describes the Phase 3 CPU reference payload signature matcher
(`firebreak.signatures` and `firebreak scan`): a small YAML format for literal,
hex and regex signatures over packet payloads, the exact payload extraction
and matching semantics, and the CLI output. It is the golden implementation for
Phase 3; a GPU literal-signature kernel and alert output are follow-ups.

## Example

```yaml
version: 1
signatures:
  - name: http-get
    content: "GET /"
    protocol: tcp
    dst_port: 80
  - name: ssh-banner
    regex: '^SSH-2\.0-'
    protocol: tcp
    dst_port: 22
  - name: http-host
    content: "Host:"
    nocase: true
    protocol: tcp
    dst_port: 8000-8080
  - name: elf-magic
    hex: "7f 45 4c 46"
```

## File structure

The file is a YAML mapping parsed with `yaml.safe_load`.

| Key | Required | Type | Meaning |
| --- | --- | --- | --- |
| `version` | no | integer | Signature format version. Must be `1` if present. |
| `signatures` | no | list | Ordered signatures. Missing or empty means nothing matches. |

Unknown top-level keys are rejected.

### Signature fields

| Key | Required | Type | Meaning |
| --- | --- | --- | --- |
| `name` | yes | string | Non-empty, unique signature name (surrounding whitespace is trimmed). |
| `content` | one of three | string | Literal UTF-8 content pattern. Must not be empty. |
| `hex` | one of three | string | Literal byte pattern as hex pairs. Must not be empty. |
| `regex` | one of three | string | Python `re` pattern over bytes. Must not be empty. |
| `nocase` | no | bool | ASCII case-insensitive matching. Valid with `content` and `regex` only. |
| `src` | no | string | Source IPv4 address or CIDR. Absent means any source. |
| `dst` | no | string | Destination IPv4 address or CIDR. Absent means any destination. |
| `protocol` | no | string/int | `tcp`, `udp`, `icmp`, `any`, or an IPv4 protocol number `0-255`. Absent or `any` means any protocol. |
| `src_port` | no | int/string | Single port or inclusive `LOW-HIGH` range, `0-65535`. Absent means any source port. |
| `dst_port` | no | int/string | Single port or inclusive `LOW-HIGH` range, `0-65535`. Absent means any destination port. |
| `tcp_flags` | no | string/list | One or more TCP flags that must all be set. Implies TCP. |

Exactly one of `content`, `hex`, or `regex` must be defined. Unknown signature
keys are rejected. Header predicate fields use the exact same parsing and
matching semantics as [rule-format.md](rule-format.md); booleans are not
accepted where integers are expected.

### Pattern kinds

- **`content`** is encoded as UTF-8 bytes and matched as an exact byte
  substring. Matching is case-sensitive by default. With `nocase: true`, both
  the pattern and payload are lowercased with ASCII rules (bytes `A-Z` only),
  so non-ASCII bytes are matched exactly.
- **`hex`** ignores whitespace between hex pairs; hex digits are
  case-insensitive (`de ad be ef` and `DEADBEEF` are the same pattern). An odd
  number of hex digits, non-hex characters, and empty patterns are rejected.
  `nocase` cannot be combined with `hex`.
- **`regex`** is a Python regular expression compiled over `bytes`; the YAML
  string is encoded as UTF-8 before compilation. Use single-quoted YAML or
  escaped backslashes for regex escapes (for example `'^SSH-2\.0-'`). Invalid
  regexes are rejected at load time. With `nocase: true`, `re.IGNORECASE` is
  applied (ASCII case folding on bytes). Zero-length matches are skipped: a
  regex must consume at least one payload byte.

## Payload extraction

`Packet.payload` exposes the captured payload bytes for each parsed packet:

| Packet kind | `payload` |
| --- | --- |
| TCP, first fragment (offset 0), valid header | Bytes after the TCP header (`data offset * 4`), so TCP options are skipped. |
| UDP, first fragment (offset 0), valid header | Bytes after the 8-byte UDP header. |
| ICMP, other IPv4 protocols, non-first fragments | All bytes after the IPv4 header (for ICMP this includes the 8-byte ICMP header). |
| Unparsed packets (non-IPv4, malformed, truncated header) | Empty (`b""`). |

Ethernet padding is trimmed using the IPv4 total length, and truncated
captures expose only the bytes actually present. A parsed packet with no
payload (for example a bare TCP SYN) has an empty payload.

## Matching semantics

1. **Every signature is evaluated.** For each parsed packet with a non-empty
   payload, every signature is checked in file order. There is no first-match
   cutoff; a packet can match several signatures.
2. **Header predicates first.** If a signature defines any header predicate,
   it must match the packet under the rule-format semantics before the payload
   is inspected. Unparsed packets, packets without port fields, and non-TCP
   packets with `tcp_flags` never satisfy those predicates.
3. **No payload, no match.** Packets with an empty payload (including all
   unparsed packets) never match any signature, even a regex that can match
   the empty string.
4. **Earliest match, at most one per signature per packet.** A signature
   reports its earliest non-empty match: `offset` is the byte offset from the
   start of the payload and `length` is the matched byte length. Later
   occurrences of the same signature in the same packet are not reported
   separately.
5. **Ordering.** Matches are emitted in packet order, and within a packet in
   signature file order.
6. **No reassembly yet.** Matching is per packet on the captured transport
   payload; TCP streams split across segments are not reassembled. Stream-level
   matching is the next Phase 3 roadmap item after alerts.
7. **No side effects.** Scanning only reports matches and counters; packets
   are not modified or dropped.

## Python API

```python
from firebreak.signatures import (
    SignatureScanner,
    load_signatures_file,
    parse_signatures_text,
)

sigset = load_signatures_file("signatures.yaml")
scanner = SignatureScanner(sigset)
for packet in packets:
    for match in scanner.scan_packet(packet):
        print(match.packet.index, match.signature, match.offset, match.length)
summary = scanner.summary()
```

- `parse_signatures_text(text, source)` / `load_signatures_file(path)` return a
  `SignatureSet` (a tuple of `Signature` objects plus `version`). Validation
  failures raise `SignatureError`.
- `SignatureScanner.scan_packet(packet)` returns the packet's matches in
  signature order; `scan(packets)` yields every match across an iterable;
  `summary()` returns packet and per-signature counters.
- `SignatureMatch` carries `packet`, `signature` (name), `kind` (`content`,
  `hex`, or `regex`), `offset`, and `length`.
- `signature_match_to_dict(match)` converts a match to the alert-style JSON
  fields used by `firebreak scan --json`.

## CLI output

`firebreak scan --signatures SIGNATURES.yaml PCAP [--json]`

Text output prints one line per match, then counters:

```
0 1700000000.000001 tcp 10.0.0.1:1234 -> 10.0.0.2:80 http-get content offset=3 len=5
1 1700000000.000002 tcp 10.0.0.1:1234 -> 10.0.0.2:22 ssh-banner regex offset=0 len=8
2 1700000000.000003 udp 10.0.0.1:5353 -> 10.0.0.2:9999 magic-bytes hex offset=1 len=4

Packets: 5 (3 with matches, 1 unparsed)
Matches: 3
Signature http-get (content): 1 matches
Signature ssh-banner (regex): 1 matches
Signature magic-bytes (hex): 1 matches
```

Line format:
`index timestamp protocol src[:port] -> dst[:port] signature kind offset=N len=M`.

With `--json`, a single JSON document is printed:

```json
{
  "engine": "cpu-signatures",
  "pcap": "trace.pcap",
  "signature_file": "signatures.yaml",
  "packets": 5,
  "unparsed": 1,
  "packets_with_matches": 3,
  "total_matches": 3,
  "signatures": [
    {"name": "http-get", "kind": "content", "pattern": "GET /", "matches": 1}
  ],
  "matches": [
    {
      "index": 0,
      "timestamp": "1700000000.000001",
      "protocol": "tcp",
      "src": "10.0.0.1",
      "src_port": 1234,
      "dst": "10.0.0.2",
      "dst_port": 80,
      "signature": "http-get",
      "kind": "content",
      "offset": 3,
      "length": 5
    }
  ]
}
```

Exit codes: `0` success, `1` file I/O error, `2` invalid signatures, invalid
pcap, or usage error. Error messages go to stderr.

## Limits and follow-ups

- CPU reference only; payload bytes are not yet parsed or uploaded by the GPU
  path. A GPU literal-signature matching kernel checked against this reference
  is the planned fast-path follow-up.
- Alert output (severity, rule metadata, alert records) and per-signature
  counters in the pcap/policy pipeline are the next Phase 3 roadmap item.
- Stream-level matching and TCP reassembly are intentionally out of scope for
  this stage.
