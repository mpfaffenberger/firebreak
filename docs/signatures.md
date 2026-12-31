# Firebreak payload signatures (Phase 3 reference)

This document describes the Phase 3 CPU reference payload signature matcher
(`firebreak.signatures`, `firebreak.alerts`, and `firebreak scan`): a small YAML
format for literal, hex, and regex signatures over packet payloads, the exact
payload extraction and matching semantics, signature severity metadata and
alert records, and the CLI output. It is the golden implementation for
Phase 3; stream reassembly is covered in [streams.md](streams.md) and the GPU
literal-signature fast path is covered in [gpu-signatures.md](gpu-signatures.md).

## Example

```yaml
version: 1
signatures:
  - name: http-get
    content: "GET /"
    protocol: tcp
    dst_port: 80
    severity: high
    description: HTTP request line in cleartext
  - name: ssh-banner
    regex: '^SSH-2\.0-'
    protocol: tcp
    dst_port: 22
    severity: low
  - name: http-host
    content: "Host:"
    nocase: true
    protocol: tcp
    dst_port: 8000-8080
  - name: elf-magic
    hex: "7f 45 4c 46"
    description: ELF binary header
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
| `severity` | no | string | Alert severity: `info`, `low`, `medium`, `high`, or `critical` (lowercase). Default `medium`. |
| `description` | no | string | Free-form alert description included in alert records. Default empty string. |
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
   signature file order. Alerts keep the same order and receive sequential
   1-based `alert_id` values.
6. **Packet matching only.** Matching is per packet on the captured transport
   payload; TCP streams split across segments are not reassembled here. Use
   `firebreak stream-scan` ([streams.md](streams.md)) for directional TCP
   stream reassembly and stream-level matching with the same signature set.
7. **No side effects.** Scanning only reports matches, alerts, and counters;
   packets are not modified or dropped.

## Signature metadata and alert records

- `Signature.severity` defaults to `medium` and must be one of the five
  lowercase levels (`info`, `low`, `medium`, `high`, `critical`);
  `Signature.description` defaults to `""`. Both are validated at load time.
- `firebreak.alerts.AlertLog` turns matches into sequential `Alert` records:
  `alert_id` starts at 1 and increments in match order, and each alert carries
  the matching signature's `severity`, `description`, and pattern text.
- `AlertLog.severity_counts` counts alerts per level (all five levels are
  always present, including zeros); `AlertLog.summary()` returns
  `{"alerts": N, "severities": {...}}`.
- `alert_to_dict(alert)` returns the alert record schema: the same packet
  fields as `signature_match_to_dict`, plus `alert_id`, `severity`,
  `description`, and `pattern`.
- `write_alerts_jsonl(path, alerts)` writes one compact JSON object per line
  (JSON Lines), creating or truncating the file with `\n` line endings, and
  returns the number of alerts written.

Alert record fields:

| Key | Meaning |
| --- | --- |
| `alert_id` | 1-based sequential alert number in scan order. |
| `index` | Packet index in the pcap. |
| `timestamp` | Packet timestamp as `seconds.fraction` text. |
| `protocol` | `tcp`, `udp`, `icmp`, protocol number, or `unparsed`. |
| `src`, `src_port`, `dst`, `dst_port` | Packet endpoints (`null` when unavailable). |
| `signature` | Signature name. |
| `severity` | Signature severity level. |
| `description` | Signature description (`""` when unset). |
| `kind` | `content`, `hex`, or `regex`. |
| `pattern` | Original pattern text from the signature file. |
| `offset`, `length` | Earliest match offset and byte length in the payload. |

## Python API

```python
from firebreak.alerts import AlertLog, alert_to_dict, write_alerts_jsonl
from firebreak.signatures import (
    SignatureScanner,
    load_signatures_file,
    parse_signatures_text,
)

sigset = load_signatures_file("signatures.yaml")
scanner = SignatureScanner(sigset)
alert_log = AlertLog(sigset)
for packet in packets:
    alerts = alert_log.record_all(scanner.scan_packet(packet))
    for alert in alerts:
        print(alert.alert_id, alert.severity, alert.match.signature)
write_alerts_jsonl("alerts.jsonl", alert_log.alerts)
summary = scanner.summary()
```

- `parse_signatures_text(text, source)` / `load_signatures_file(path)` return a
  `SignatureSet` (a tuple of `Signature` objects plus `version`). Validation
  failures raise `SignatureError`.
- `SignatureScanner.scan_packet(packet)` returns the packet's matches in
  signature order; `scan(packets)` yields every match across an iterable;
  `summary()` returns packet and per-signature counters (including each
  signature's `severity` and `description`).
- `SignatureMatch` carries `packet`, `signature` (name), `kind` (`content`,
  `hex`, or `regex`), `offset`, and `length`.
- `GpuSignatureScanner(signatures)` in `firebreak.gpusignatures` mirrors
  `SignatureScanner` for literal signatures on the GPU;
  `compile_literal_signatures` builds the device table and
  `GpuSignatureError` rejects regex signatures.
- `signature_match_to_dict(match)` converts a match to the match JSON fields
  used by `firebreak scan --json`.
- `AlertLog.record(match)` / `record_all(matches)` produce `Alert` records;
  `Alert` carries `alert_id`, `match`, `severity`, `description`, `pattern`,
  and a `signature` property; `alert_to_dict(alert)` returns the alert record.

## CLI output

`firebreak scan --signatures SIGNATURES.yaml PCAP [--json] [--alerts FILE] [--engine cpu|gpu] [--batch-size N] [--threads N]`

Text output prints one line per alert, then counters:

```
0 1700000000.000001 tcp 10.0.0.1:1234 -> 10.0.0.2:80 http-get content offset=3 len=5 severity=high
1 1700000000.000002 tcp 10.0.0.1:1234 -> 10.0.0.2:22 ssh-banner regex offset=0 len=8 severity=medium
2 1700000000.000003 udp 10.0.0.1:5353 -> 10.0.0.2:9999 magic-bytes hex offset=1 len=4 severity=low

Packets: 5 (3 with matches, 1 unparsed)
Matches: 3
Alerts: 3 (info 0, low 1, medium 1, high 1, critical 0)
Signature http-get (content, severity=high): 1 matches
Signature ssh-banner (regex, severity=medium): 1 matches
Signature magic-bytes (hex, severity=low): 1 matches
```

Line format:
`index timestamp protocol src[:port] -> dst[:port] signature kind offset=N len=M severity=LEVEL`.

With `--alerts FILE`, the alerts are also written to `FILE` as JSON Lines in
scan order (one compact alert record per line, using the schema above).
`--alerts` works with both text and JSON stdout; a write failure prints an
error to stderr and exits with code `1`.

`--engine gpu` scans literal `content`/`hex` signatures on the GPU
(`firebreak.gpusignatures`, engine label `gpu-signatures`, see
[gpu-signatures.md](gpu-signatures.md)); regex signatures are rejected with
exit code `2`. `--batch-size` (default 256) and `--threads` (default 256)
control GPU batching and CUDA threads per block.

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
  "total_alerts": 3,
  "severity_counts": {"info": 0, "low": 1, "medium": 1, "high": 1, "critical": 0},
  "signatures": [
    {
      "name": "http-get",
      "kind": "content",
      "pattern": "GET /",
      "severity": "high",
      "description": "HTTP request line",
      "matches": 1
    }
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
  ],
  "alerts": [
    {
      "alert_id": 1,
      "index": 0,
      "timestamp": "1700000000.000001",
      "protocol": "tcp",
      "src": "10.0.0.1",
      "src_port": 1234,
      "dst": "10.0.0.2",
      "dst_port": 80,
      "signature": "http-get",
      "severity": "high",
      "description": "HTTP request line",
      "kind": "content",
      "pattern": "GET /",
      "offset": 3,
      "length": 5
    }
  ]
}
```

Exit codes: `0` success, `1` file I/O error (including alert log writes), `2`
invalid signatures, invalid pcap, or usage error. Error messages go to stderr.

## Limits and follow-ups

- The CPU reference implements all signature kinds (including regex). Literal
  `content`/`hex` signatures can also run on the GPU in
  `firebreak.gpusignatures` / `firebreak scan --engine gpu` (see
  [gpu-signatures.md](gpu-signatures.md)); regex stays CPU-only.
- Alert records are local scan output (stdout or `--alerts` JSON Lines) with no
  alert transport/shipping or suppression/rate limiting yet.
- Stream-level matching and TCP reassembly live in `firebreak.streams`
  ([streams.md](streams.md)); this document covers per-packet matching only.
