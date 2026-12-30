# Firebreak TCP stream reassembly and stream scanning (Phase 3 reference)

This document describes the Phase 3 CPU reference TCP stream reassembler and
stream-level signature scanner (`firebreak.streams`, `firebreak stream-scan`).
It stitches captured TCP payloads into directional byte streams and runs the
same signature set used by `firebreak scan` over the reassembled bytes, so
signatures that span TCP segment boundaries are detected. It is the golden
implementation for stream-level matching; a GPU version is a later follow-up.

## Why stream-level matching

`firebreak scan` matches signatures against each packet payload independently.
A signature split across two TCP segments (for example `GET /` where `GET`
ends one segment and ` /` starts the next) is missed, and retransmitted bytes
are scanned twice. Stream reassembly removes segment boundaries by ordering
TCP payload bytes by sequence number before signature matching.

## TCP sequence numbers

`Packet.tcp_seq` (added for this stage) is the 32-bit TCP sequence number from
the TCP header for parsed first-fragment TCP packets, and `None` for every
other packet (UDP, ICMP, non-first IPv4 fragments, unparsed frames).

## Reassembly semantics

`firebreak.streams.TcpReassembler` tracks **directional** TCP streams. Each
direction of a connection is an independent stream keyed by the directional
4-tuple: source IP, source port, destination IP, destination port
(`StreamKey`). A connection therefore has two streams (client to server and
server to client), each with its own offset space starting at byte 0.

Only parsed first-fragment TCP packets with both ports and a `tcp_seq` are
tracked; every other packet is ignored.

1. **Stream anchor.** The first tracked packet seen for a stream fixes stream
offset 0. If that packet has the SYN flag, the anchor is `seq + 1` because
SYN consumes one sequence number; otherwise the anchor is the packet's own
sequence number (mid-stream capture without a handshake). Later SYN packets
(retransmissions) do not move the anchor.
2. **Sequence wrap.** Offsets are computed as signed 32-bit sequence
distances from the anchor, so streams that cross the `2^32` sequence wrap
reassemble correctly.
3. **In-order delivery.** Contiguous payload bytes are appended to the
stream immediately, starting at the next expected offset.
4. **Out-of-order buffering.** A segment that starts beyond the next
expected offset is buffered keyed by its offset until the gap is filled,
then drained in offset order.
5. **Retransmissions and overlap: first-seen bytes win.** Bytes that were
already delivered are never overwritten. A segment fully before the next
expected offset is counted as a retransmission. A partially overlapping
segment contributes only its new suffix; the overlapping prefix is skipped
and counted as overlap bytes. Buffered segments that overlap bytes delivered
while the gap was being filled are trimmed the same way.
6. **Repeated in-flight offsets.** If a second out-of-order segment arrives
for an offset already buffered, the first-seen bytes are kept and the
repeated segment is counted as a retransmission.
7. **Gaps remain gaps.** If missing bytes never arrive, everything after the
gap stays buffered and is not part of the delivered stream bytes.

FIN and RST flags do not close or reset streams, and FIN's one-byte sequence
consumption is not modeled: the reassembler treats each direction as a pure
payload byte stream keyed by sequence number. A SYN with payload places that
payload at offset 0.

### Counters

`TcpReassembler.summary()` / `StreamScanner.summary()["reassembly"]` report:

| Counter | Meaning |
| --- | --- |
| `streams` | Directional streams created. |
| `packets` | Tracked TCP packets. |
| `payload_packets` | Tracked TCP packets with a non-empty payload. |
| `out_of_order_segments` | Segments buffered beyond the next expected offset. |
| `retransmitted_segments` | Segments (or buffered repeats) that contributed no new bytes. |
| `overlap_bytes` | Bytes of a segment overlapping already-delivered data (trimmed). |
| `duplicate_bytes` | Bytes of fully duplicate segments / repeated buffered segments. |
| `reassembled_bytes` | Total delivered stream bytes across all streams. |
| `buffered_bytes` | Bytes still buffered behind gaps at the end of capture. |
| `buffered_segments` | Buffered out-of-order segments remaining. |
| `streams_with_gaps` | Streams with bytes still buffered behind a gap. |

## Stream-level signature matching

`firebreak.streams.StreamScanner` wraps the reassembler and a `SignatureSet`.
Feed packets in capture order with `scan_packet(packet)` and call `finish()`
once to scan the completed streams (or use `scan(packets)`, which feeds an
iterable and yields the matches). After `finish()`, the scanner is closed and
further `scan_packet()` calls raise `RuntimeError`. `finish()` is idempotent.

Matching semantics:

1. **TCP streams only.** Only tracked TCP streams are scanned; UDP, ICMP,
   non-first fragments, and unparsed packets are counted but never scanned.
2. **Header predicates are stream-level.** A signature's optional header
   predicates (`src`, `dst`, `protocol`, `src_port`, `dst_port`, `tcp_flags`,
   with the same [rule-format](rule-format.md) semantics) are evaluated
   against each tracked packet of a stream. The signature is **eligible** for
a stream when its predicates match at least one tracked packet in that
direction; it is then matched against the reassembled bytes of the whole
stream. This means `dst_port: 80` selects the client-to-server direction and
not the server-to-client direction, while `tcp_flags: syn` can qualify a
stream even though the SYN packet carries no payload. Signatures without
header predicates are eligible for every stream.
3. **Every eligible signature is evaluated**, in signature file order. There
   is no first-match cutoff; one stream can match several signatures.
4. **Earliest match, at most one per signature per stream.** A signature
   reports its earliest non-empty match in the reassembled stream bytes.
   `offset` is the byte offset from stream offset 0 and `length` is the
   matched byte length. Regex anchors such as `^` therefore apply at the
   start of the stream, not the start of each segment.
5. **Ordering.** Matches are emitted in stream creation order (first packet
   seen), and within a stream in signature file order. Alerts keep the same
   order and receive sequential 1-based `alert_id` values via the existing
   `firebreak.alerts.AlertLog`.
6. **Packet attribution.** Each `StreamMatch` names the packet that
delivered the first byte of the match (`StreamMatch.packet`). That packet
provides the match/alert record's `index`, `timestamp`, and protocol fields;
`src`, `dst`, and ports come from the stream key and are identical to the
direction's packets.
7. **No side effects.** Reassembly and scanning only report matches, alerts,
   and counters; packets are not modified or dropped.

## Python API

```python
from firebreak.alerts import AlertLog, write_alerts_jsonl
from firebreak.signatures import load_signatures_file
from firebreak.streams import StreamScanner, stream_match_to_dict

signatures = load_signatures_file("signatures.yaml")
scanner = StreamScanner(signatures)
for packet in packets:          # Packet objects from firebreak.pcap
    scanner.scan_packet(packet)
matches = scanner.finish()      # list[StreamMatch]
summary = scanner.summary()

alert_log = AlertLog(signatures)
alerts = alert_log.record_all(matches)
write_alerts_jsonl("alerts.jsonl", alerts)
```

- `StreamKey(src_ip, src_port, dst_ip, dst_port)` has `from_packet(packet)`
  (returns `None` for untracked packets), `reverse()`, `text()`, and
  `src_ip_text` / `dst_ip_text`.
- `TcpReassembler` exposes `add_packet(packet) -> TcpStream | None`,
  `streams`, `all_streams()` (first-seen order), `stream_bytes(key)`, and
  `summary()`. Each `TcpStream` exposes `key`, `base_seq`, `syn_seen`, `data`
  (bytearray), `next_offset`, `pending`, `chunks`, counters, `has_gap`,
  `buffered_bytes`, and `packet_for_offset(offset)`.
- `StreamScanner(signatures)` exposes `scan_packet`, `finish`, `scan`,
  `summary`, `reassembler`, `signature_hits`, `streams_with_matches`,
  `total_matches`, plus `packets`, `unparsed`, `ignored`, `tracked_packets`
  (packets parsed but not tracked TCP, i.e. non-TCP or missing ports/seq).
- `StreamMatch` carries `stream` (`StreamKey`), `packet`, `signature`, `kind`,
  `offset`, and `length`. It duck-types the fields `AlertLog` needs, so the
  existing alert pipeline accepts stream matches unchanged.
- `stream_match_to_dict(match)` returns the same record keys as
  `signature_match_to_dict` (with stream-coordinate `offset`/`length`).

## CLI output

`firebreak stream-scan --signatures SIGNATURES.yaml PCAP [--json] [--alerts FILE]`

Text output prints one line per alert, then counters:

```
1 1700000000.000002 tcp 10.0.0.1:1234 -> 10.0.0.2:80 http-get content offset=0 len=5 severity=high
6 1700000000.000007 tcp 10.0.0.1:1235 -> 10.0.0.2:22 ssh-banner regex offset=0 len=8 severity=low

Packets: 8 (7 tracked TCP, 1 ignored, 0 unparsed)
Streams: 3 (2 with matches), 57 bytes reassembled
Matches: 2
Alerts: 2 (info 0, low 1, medium 0, high 1, critical 0)
Signature http-get (content, severity=high): 1 matches
Signature ssh-banner (regex, severity=low): 1 matches
```

Line format:
`packet_index timestamp protocol src[:port] -> dst[:port] signature kind offset=N len=M severity=LEVEL`,
where `offset` is the match offset in the reassembled stream and the index,
timestamp, and endpoints identify the stream (and the packet that delivered
the match's first byte).

With `--alerts FILE`, alerts are also written as JSON Lines in scan order
(one compact record per line, same schema as `firebreak scan --alerts`).
With `--json`, a single JSON document is printed:

```json
{
  "engine": "cpu-stream-signatures",
  "pcap": "trace.pcap",
  "signature_file": "signatures.yaml",
  "packets": 8,
  "unparsed": 0,
  "ignored": 1,
  "tracked_packets": 7,
  "streams": 3,
  "streams_with_matches": 2,
  "total_matches": 2,
  "total_alerts": 2,
  "severity_counts": {"info": 0, "low": 1, "medium": 0, "high": 1, "critical": 0},
  "reassembly": {
    "streams": 3,
    "packets": 7,
    "payload_packets": 4,
    "out_of_order_segments": 0,
    "retransmitted_segments": 0,
    "overlap_bytes": 0,
    "duplicate_bytes": 0,
    "reassembled_bytes": 57,
    "buffered_bytes": 0,
    "buffered_segments": 0,
    "streams_with_gaps": 0
  },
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
      "index": 1,
      "timestamp": "1700000000.000002",
      "protocol": "tcp",
      "src": "10.0.0.1",
      "src_port": 1234,
      "dst": "10.0.0.2",
      "dst_port": 80,
      "signature": "http-get",
      "kind": "content",
      "offset": 0,
      "length": 5
    }
  ],
  "alerts": [
    {
      "alert_id": 1,
      "index": 1,
      "timestamp": "1700000000.000002",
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
      "offset": 0,
      "length": 5
    }
  ]
}
```

Exit codes: `0` success, `1` file I/O error (including alert log writes), `2`
invalid signatures, invalid pcap, or usage error. Error messages go to stderr.

## Limits and follow-ups

- CPU reference only; no GPU stream path yet.
- No stream eviction/idle timeouts or memory limits: every tracked stream's
delivered bytes stay in memory for the whole capture.
- No IP fragment reassembly, no UDP/ICMP pseudo-streams, and no HTTP/TLS
  protocol decoding.
- FIN/RST teardown, sequence-number randomization edge cases beyond the
  signed 32-bit distance window, and mid-stream overlap policies other than
  "first-seen bytes win" are out of scope for this reference stage.
- No alert deduplication across streams or alert shipping yet.
