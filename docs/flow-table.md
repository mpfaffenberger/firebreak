# CPU reference flow table and connection tracking

Phase 2 starts with `firebreak.flowtable`, a scalar reference flow table that
groups parsed packets into bidirectional flows, tracks a full TCP connection
state machine plus a lightweight new/established state for UDP/ICMP, and
expires idle flows using packet timestamps as the clock. It reuses the 5-tuple
hash in [flow.py](../firebreak/flow.py) so the flow identity agrees with the
Phase 1 GPU classifier and future GPU flow tables.

## Flow key

A flow is keyed by protocol plus two endpoints ordered by `(IPv4 address,
port)`, so forward and reverse packets map to the same `FlowKey`:

- `a` is the endpoint with the smaller `(ip, port)` sort key; `b` is the other.
- Ports are `None` for ICMP, non-first IPv4 fragments, and other portless
  protocols. They hash as the absent-port sentinel in `flow_hash`.
- The first packet seen establishes the **initiator** endpoint (which may be
  `a` or `b`); the other endpoint is the responder.
- Packet direction is reported as `forward` (`a -> b`) or `reverse` (`b -> a`).
- `FlowKey.hash()` is `flow_hash(a.ip, b.ip, protocol, a.port, b.port)`.

## Connection states

Each flow has a flow-level `state` and, for TCP, a `tcp_state` tracked from
the initiator's perspective.

| Flow state | Meaning |
| --- | --- |
| `new` | Flow is active but not yet confirmed (TCP handshake incomplete, or first UDP/ICMP packet only). |
| `established` | TCP handshake completed, mid-stream TCP, or UDP/ICMP with a reply seen. |
| `closing` | TCP half-closed: FIN seen in one direction and teardown still in progress. |
| `closed` | TCP teardown finished (`last_ack`, `time_wait`, `closed`) or any RST. |
| `expired` | Idle timeout elapsed; the entry left the active table. |

The flow-level state is derived from `tcp_state`:

| `tcp_state` | Flow state |
| --- | --- |
| `syn_sent`, `syn_received` | `new` |
| `established` | `established` |
| `fin_wait_1`, `fin_wait_2`, `close_wait`, `closing` | `closing` |
| `last_ack`, `time_wait`, `closed` | `closed` |

TCP transitions (flags in parentheses):

- SYN without ACK starts a flow as `syn_sent`; a reverse SYN+ACK moves it to
  `syn_received`; an initiator ACK (no SYN) moves it to `established`.
- A flow whose first packet is not a bare SYN starts `established`
  (mid-stream capture or portless TCP); a first packet that is SYN+ACK starts
  `syn_received`, and a first packet that is FIN (or RST) starts `fin_wait_1`
  (or `closed`).
- In `established`, an initiator FIN enters `fin_wait_1`; a responder FIN
  enters `close_wait`.
- In `fin_wait_1`, a responder ACK (no FIN) enters `fin_wait_2`; a responder
  FIN+ACK enters `time_wait`; a responder FIN without ACK (simultaneous close)
  enters `closing`.
- In `fin_wait_2`, a responder FIN enters `time_wait`.
- In `close_wait`, an initiator FIN enters `last_ack`; in `last_ack` a
  responder ACK enters `closed`.
- In `closing`, a responder ACK (no FIN/SYN) enters `time_wait`.
- RST closes immediately (`closed`). `flows_closed` counts each flow once when
  it first reaches the `closed` flow state (RST, `last_ack`, or `time_wait`).
- A fresh SYN (SYN without ACK) on a closed or `time_wait` key starts a new
  flow entry for the same 5-tuple (port reuse). SYN retransmissions leave the
  current state unchanged, and packets other than RST do not change a
  `time_wait` or `closed` flow.

Flow states `syn_sent`/`syn_received` only advance from reverse SYN+ACK, a
reverse ACK (handshake inferred complete), or initiator ACK respectively;
other packets in those states leave the state unchanged.

UDP, ICMP, and other protocols start `new` and become `established` on the
first packet from the responder. They never enter `closing`/`closed` and
expire on idle timeout.

Unparsed packets (non-IPv4, malformed, truncated) are counted and skipped:
they never create flows.

## Timeouts and expiration

Default idle timeouts in seconds (`FlowTimeouts`):

| Protocol / state | Timeout |
| --- | --- |
| TCP `syn_sent`, `syn_received` (`new`) | 60 |
| TCP `established` | 300 |
| TCP `fin_wait_1`, `fin_wait_2`, `close_wait`, `closing`, `last_ack` | 30 |
| TCP `time_wait` | 120 |
| TCP `closed` (RST or `last_ack` + ACK) | 10 |
| UDP | 30 |
| ICMP | 30 |
| Other | 30 |

`FlowTimeouts.timeout_for(protocol, state, tcp_state=None)` picks the timeout:
for TCP, `time_wait` uses `tcp_time_wait`, the other teardown states use
`tcp_closing`, handshake states use `tcp_new`, `established` uses
`tcp_established`, and `closed` uses `tcp_closed`. Calling it with two
arguments keeps the flow-state-based lookup.

Before each parsed packet is tracked, `FlowTable.process` expires every
active flow whose idle time (`now - last_seen`) is **strictly greater** than
its timeout, so a packet arriving exactly at the timeout keeps the flow
alive. Expired entries leave the active table (`table.flows`) but stay in
`table.all_flows` in creation order with state `expired` (and their
`tcp_state` preserved). `table.expire(now)` is public for explicit sweeps.
Timestamps are expected to be monotonic; a backwards timestamp never expires
a flow and does not move `last_seen` backwards.

## CLI

```powershell
python -m firebreak flows path\to\trace.pcap
python -m firebreak flows --json path\to\trace.pcap
```

Text output prints one line per tracked packet, then summary counters and the
flow list:

```text
0 1700000000.000001 tcp 10.0.0.1:40000 -> 10.0.0.2:80 forward new tcp=syn_sent
1 1700000000.000002 tcp 10.0.0.2:80 -> 10.0.0.1:40000 reverse new tcp=syn_received
2 1700000000.000003 tcp 10.0.0.1:40000 -> 10.0.0.2:80 forward established tcp=established

Packets: 3 tracked, 0 unparsed
Flows: 1 created, 1 active, 0 expired, 0 closed
Active states: new 0, established 1, closing 0, closed 0

Flows:
tcp 10.0.0.1:40000 <-> 10.0.0.2:80 state=established tcp=established packets=3 (2/1) bytes=174 (116/58) hash=0x...
```

JSON output (`--json`) emits one document:

- `engine`: `cpu-flow-table`
- `pcap`, `packets`, `unparsed`
- `flows_created`, `flows_expired`, `flows_closed`, `flows_active`
- `active_states`: counts of active flows in `new`, `established`, `closing`,
  `closed`
- `updates`: one object per tracked packet (`index`, `timestamp`, `protocol`,
  `src`, `src_port`, `dst`, `dst_port`, `direction`, `created`, `state`,
  `tcp_state`, `flow_hash`, `expired` flow keys reaped before this packet)
- `flows`: every flow seen in creation order (`a`/`b` endpoints, `initiator`,
  `state`, `tcp_state`, packet and byte counters per direction, `flow_hash`,
  `first_seen`, `last_seen`)

## Scope and follow-ups

This reference still does not track TCP sequence/acknowledgment numbers,
windows, retransmissions, or keepalive probes, and there is no GPU flow table
yet. Rule reload with double-buffered updates is covered in
[rule-reload.md](rule-reload.md). NAT is a separate stage covered in
[nat.md](nat.md). Next Phase 2 steps: stateful rule matching against flow
state and a GPU flow table checked against this reference.