# CPU reference flow table and connection tracking

Phase 2 starts with `firebreak.flowtable`, a scalar reference flow table that
groups parsed packets into bidirectional flows, tracks a lightweight
connection state, and expires idle flows using packet timestamps as the
clock. It reuses the 5-tuple hash in [flow.py](../firebreak/flow.py) so the
flow identity agrees with the Phase 1 GPU classifier and future GPU flow
tables.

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

Each flow has a flow state and, for TCP, a `tcp_state`:

| Flow state | Meaning |
| --- | --- |
| `new` | Flow is active but not yet confirmed (TCP handshake incomplete, or first UDP/ICMP packet only). |
| `established` | TCP handshake completed, mid-stream TCP, or UDP/ICMP with a reply seen. |
| `closing` | TCP FIN seen in one direction, not yet in both. |
| `closed` | TCP FIN seen in both directions, or any RST. |
| `expired` | Idle timeout elapsed; the entry left the active table. |

TCP transitions (`tcp_state` in parentheses):

- SYN without ACK starts a flow as `new` (`syn_sent`).
- A reverse SYN+ACK moves `syn_sent` to `syn_received` (still `new`).
- A non-SYN ACK moves a `new` flow to `established` (`established`). A flow
  whose first packet is not a bare SYN (mid-stream capture, or a portless TCP
  fragment) starts `established`.
- FIN marks that direction and moves the flow to `closing` (`fin_wait`); FIN
  in both directions moves it to `closed` (`closed`). RST closes immediately.
- A fresh SYN (SYN without ACK) on a closed key starts a new flow entry for
  the same 5-tuple (port reuse).
- SYN retransmissions leave the current state unchanged.

UDP, ICMP, and other protocols start `new` and become `established` on the
first packet from the responder. They never enter `closing`/`closed`.

Unparsed packets (non-IPv4, malformed, truncated) are counted and skipped:
they never create flows.

## Timeouts and expiration

Default idle timeouts in seconds (`FlowTimeouts`):

| Protocol / state | Timeout |
| --- | --- |
| TCP `new` | 60 |
| TCP `established` | 300 |
| TCP `closing` | 30 |
| TCP `closed` | 10 |
| UDP | 30 |
| ICMP | 30 |
| Other | 30 |

Before each parsed packet is tracked, `FlowTable.process` expires every
active flow whose idle time (`now - last_seen`) is **strictly greater** than
its timeout, so a packet arriving exactly at the timeout keeps the flow
alive. Expired entries leave the active table (`table.flows`) but stay in
`table.all_flows` in creation order with state `expired`. `table.expire(now)`
is public for explicit sweeps. Timestamps are expected to be monotonic; a
backwards timestamp never expires a flow and does not move `last_seen`
backwards.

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

The model is intentionally small and exact: no stateful rule matching yet,
no sequence-number tracking, no TCP window/timeout sub-states, and no GPU
implementation. Next Phase 2 steps build on it: stateful rule matching
against flow state, richer TCP state tracking and timeouts, rule reload with
double-buffered updates, and a GPU flow table checked against this reference.