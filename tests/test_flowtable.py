"""Tests for the CPU reference flow table and connection tracking model."""

from __future__ import annotations

import ipaddress
import json

from firebreak.cli import main
from firebreak.flow import flow_hash
from firebreak.flowtable import (
    FLOW_CLOSED,
    FLOW_CLOSING,
    FLOW_ESTABLISHED,
    FLOW_EXPIRED,
    FLOW_NEW,
    FlowTable,
    FlowTimeouts,
    flow_entry_to_dict,
    flow_update_to_dict,
)
from firebreak.packet import Packet
from firebreak.pcap import parse_frame
from tests import pcapgen

SYN = pcapgen.TCP_SYN
SYN_ACK = pcapgen.TCP_SYN | pcapgen.TCP_ACK
ACK = pcapgen.TCP_ACK
PSH_ACK = pcapgen.TCP_ACK | pcapgen.TCP_PSH
FIN = pcapgen.TCP_FIN
FIN_ACK = pcapgen.TCP_FIN | pcapgen.TCP_ACK
RST_ACK = pcapgen.TCP_RST | pcapgen.TCP_ACK


def packet(
    index: int,
    ts: float,
    src: str,
    dst: str,
    protocol: int = 6,
    *,
    sport: int | None = None,
    dport: int | None = None,
    flags: int | None = None,
    payload: bytes = b"\x00" * 4,
) -> Packet:
    ts_sec = int(ts)
    ts_frac = int(round((ts - ts_sec) * 1_000_000))
    if protocol == 6:
        l4 = pcapgen.tcp(
            sport or 0,
            dport or 0,
            flags=SYN if flags is None else flags,
            payload=payload,
        )
    elif protocol == 17:
        l4 = pcapgen.udp(sport or 0, dport or 0, payload=payload)
    else:
        l4 = pcapgen.icmp(payload=payload)
    frame = pcapgen.ethernet(pcapgen.ipv4(src, dst, protocol, l4))
    return parse_frame(frame, index=index, ts_sec=ts_sec, ts_frac=ts_frac)


def _ip(text: str) -> int:
    return int(ipaddress.IPv4Address(text))


def test_tcp_handshake_data_and_teardown():
    table = FlowTable()
    seq = [
        packet(0, 1000.0, "10.0.0.1", "10.0.0.2", sport=40000, dport=80, flags=SYN),
        packet(1, 1000.1, "10.0.0.2", "10.0.0.1", sport=80, dport=40000, flags=SYN_ACK),
        packet(2, 1000.2, "10.0.0.1", "10.0.0.2", sport=40000, dport=80, flags=ACK),
        packet(3, 1000.3, "10.0.0.1", "10.0.0.2", sport=40000, dport=80, flags=PSH_ACK),
        packet(4, 1000.4, "10.0.0.2", "10.0.0.1", sport=80, dport=40000, flags=PSH_ACK),
        packet(5, 1000.5, "10.0.0.1", "10.0.0.2", sport=40000, dport=80, flags=FIN_ACK),
        packet(6, 1000.6, "10.0.0.2", "10.0.0.1", sport=80, dport=40000, flags=FIN_ACK),
    ]
    updates = [table.process(pkt) for pkt in seq]
    assert all(update is not None for update in updates)
    assert [(u.created, u.direction, u.state, u.tcp_state) for u in updates] == [
        (True, "forward", FLOW_NEW, "syn_sent"),
        (False, "reverse", FLOW_NEW, "syn_received"),
        (False, "forward", FLOW_ESTABLISHED, "established"),
        (False, "forward", FLOW_ESTABLISHED, "established"),
        (False, "reverse", FLOW_ESTABLISHED, "established"),
        (False, "forward", FLOW_CLOSING, "fin_wait_1"),
        (False, "reverse", FLOW_CLOSED, "time_wait"),
    ]
    assert updates[0].key.text() == "tcp 10.0.0.1:40000 <-> 10.0.0.2:80"
    assert all(update.key == updates[0].key for update in updates)
    assert table.summary() == {
        "packets": 7,
        "unparsed": 0,
        "flows_created": 1,
        "flows_expired": 0,
        "flows_closed": 1,
        "flows_active": 1,
        "active_states": {
            "new": 0,
            "established": 0,
            "closing": 0,
            "closed": 1,
        },
    }
    entry = table.all_flows[0]
    assert entry.packets == 7
    assert entry.forward_packets == 4
    assert entry.reverse_packets == 3
    assert entry.bytes == sum(pkt.orig_len for pkt in seq)
    forward_indexes = (0, 2, 3, 5)
    assert entry.forward_bytes == sum(seq[i].orig_len for i in forward_indexes)
    assert entry.reverse_bytes == sum(
        seq[i].orig_len for i in range(len(seq)) if i not in forward_indexes
    )
    assert entry.forward_bytes + entry.reverse_bytes == entry.bytes
    assert entry.first_seen == 1000.0
    assert entry.last_seen == 1000.6
    assert entry.initiator.text() == "10.0.0.1:40000"
    assert entry.responder.text() == "10.0.0.2:80"


def test_initiator_can_be_second_canonical_endpoint():
    table = FlowTable()
    updates = [
        table.process(
            packet(0, 10.0, "10.0.0.9", "10.0.0.2", sport=55555, dport=443, flags=SYN)
        ),
        table.process(
            packet(1, 10.1, "10.0.0.2", "10.0.0.9", sport=443, dport=55555, flags=SYN_ACK)
        ),
        table.process(
            packet(2, 10.2, "10.0.0.9", "10.0.0.2", sport=55555, dport=443, flags=ACK)
        ),
    ]
    assert updates[0].created is True
    assert updates[0].direction == "reverse"
    assert updates[0].state == FLOW_NEW
    assert updates[0].tcp_state == "syn_sent"
    assert updates[1].direction == "forward"
    assert updates[1].state == FLOW_NEW
    assert updates[1].tcp_state == "syn_received"
    assert updates[2].direction == "reverse"
    assert updates[2].state == FLOW_ESTABLISHED
    assert updates[2].tcp_state == "established"
    entry = table.all_flows[0]
    assert entry.key.text() == "tcp 10.0.0.2:443 <-> 10.0.0.9:55555"
    assert entry.initiator_forward is False
    assert entry.initiator.text() == "10.0.0.9:55555"
    assert entry.responder.text() == "10.0.0.2:443"
    assert entry.forward_packets == 1
    assert entry.reverse_packets == 2


def test_rst_closes_and_new_syn_reuses_key():
    table = FlowTable()
    first = table.process(
        packet(0, 20.0, "10.0.0.1", "10.0.0.2", sport=40000, dport=80, flags=SYN)
    )
    reset = table.process(
        packet(1, 20.1, "10.0.0.2", "10.0.0.1", sport=80, dport=40000, flags=RST_ACK)
    )
    assert reset.state == FLOW_CLOSED
    assert reset.tcp_state == "closed"
    assert reset.key == first.key
    reused = table.process(
        packet(2, 20.5, "10.0.0.1", "10.0.0.2", sport=40000, dport=80, flags=SYN)
    )
    assert reused.created is True
    assert reused.state == FLOW_NEW
    assert reused.tcp_state == "syn_sent"
    summary = table.summary()
    assert summary["flows_created"] == 2
    assert summary["flows_closed"] == 1
    assert summary["flows_active"] == 1
    assert summary["active_states"] == {
        "new": 1,
        "established": 0,
        "closing": 0,
        "closed": 0,
    }
    assert [entry.state for entry in table.all_flows] == [FLOW_CLOSED, FLOW_NEW]


def test_midstream_tcp_and_syn_retransmit():
    table = FlowTable()
    mid = table.process(
        packet(0, 30.0, "10.0.0.1", "10.0.0.2", sport=1234, dport=22, flags=ACK)
    )
    assert mid.created is True
    assert mid.state == FLOW_ESTABLISHED
    assert mid.tcp_state == "established"
    first_syn = table.process(
        packet(1, 31.0, "10.0.0.3", "10.0.0.4", sport=1234, dport=22, flags=SYN)
    )
    resent = table.process(
        packet(2, 31.2, "10.0.0.3", "10.0.0.4", sport=1234, dport=22, flags=SYN)
    )
    assert first_syn.created is True
    assert resent.created is False
    assert resent.state == FLOW_NEW
    assert resent.tcp_state == "syn_sent"


def test_fin_in_one_direction_keeps_flow_closing():
    table = FlowTable()
    table.process(
        packet(0, 35.0, "10.0.0.1", "10.0.0.2", sport=4000, dport=80, flags=ACK)
    )
    fin = table.process(
        packet(1, 35.1, "10.0.0.1", "10.0.0.2", sport=4000, dport=80, flags=FIN_ACK)
    )
    ack = table.process(
        packet(2, 35.2, "10.0.0.2", "10.0.0.1", sport=80, dport=4000, flags=ACK)
    )
    assert fin.state == FLOW_CLOSING
    assert fin.tcp_state == "fin_wait_1"
    assert ack.state == FLOW_CLOSING
    assert ack.tcp_state == "fin_wait_2"
    assert table.summary()["flows_closed"] == 0


def test_udp_flow_becomes_established_on_reply():
    table = FlowTable()
    forward = packet(
        0, 40.0, "10.0.0.1", "10.1.0.1", protocol=17, sport=53000, dport=53
    )
    repeat = packet(
        1, 40.1, "10.0.0.1", "10.1.0.1", protocol=17, sport=53000, dport=53
    )
    reply = packet(
        2, 40.2, "10.1.0.1", "10.0.0.1", protocol=17, sport=53, dport=53000
    )
    u0 = table.process(forward)
    u1 = table.process(repeat)
    u2 = table.process(reply)
    assert u0.created is True
    assert u0.state == FLOW_NEW
    assert u0.tcp_state is None
    assert u1.created is False
    assert u1.state == FLOW_NEW
    assert u2.direction == "reverse"
    assert u2.state == FLOW_ESTABLISHED
    entry = table.all_flows[0]
    assert entry.tcp_state is None
    assert entry.packets == 3
    assert entry.key.hash() == flow_hash(
        _ip("10.0.0.1"), _ip("10.1.0.1"), 17, 53000, 53
    )


def test_icmp_flow_uses_absent_ports():
    table = FlowTable()
    echo = table.process(packet(0, 50.0, "10.0.0.1", "10.0.0.2", protocol=1))
    assert echo.created is True
    assert echo.key.a.port is None
    assert echo.key.b.port is None
    assert echo.key.text() == "icmp 10.0.0.1 <-> 10.0.0.2"
    reply = table.process(packet(1, 50.1, "10.0.0.2", "10.0.0.1", protocol=1))
    assert reply.created is False
    assert reply.direction == "reverse"
    assert reply.state == FLOW_ESTABLISHED
    assert reply.key.hash() == flow_hash(
        _ip("10.0.0.1"), _ip("10.0.0.2"), 1, None, None
    )
    assert table.summary()["flows_created"] == 1


def test_unparsed_packets_are_skipped():
    table = FlowTable()
    bad = parse_frame(b"\x00" * 10, index=0)
    assert table.process(bad) is None
    summary = table.summary()
    assert summary["unparsed"] == 1
    assert summary["packets"] == 0
    assert summary["flows_created"] == 0
    assert table.all_flows == []


def test_non_first_fragment_keyed_without_ports():
    table = FlowTable()
    payload = b"\x00" * 16

    def fragment(index: int, ts_frac: int, src: str, dst: str) -> Packet:
        ip = pcapgen.ipv4(src, dst, 6, payload, flags_fragment=1)
        return parse_frame(
            pcapgen.ethernet(ip), index=index, ts_sec=60, ts_frac=ts_frac
        )

    first = fragment(0, 0, "10.0.0.1", "10.0.0.2")
    assert first.parsed is True
    assert first.src_port is None
    assert first.tcp_flags is None
    u0 = table.process(first)
    assert u0.created is True
    assert u0.key.text() == "tcp 10.0.0.1 <-> 10.0.0.2"
    assert u0.state == FLOW_ESTABLISHED
    reverse = fragment(1, 100_000, "10.0.0.2", "10.0.0.1")
    u1 = table.process(reverse)
    assert u1.created is False
    assert u1.direction == "reverse"
    assert table.summary()["flows_created"] == 1


def test_tcp_timeouts_and_expiration_boundaries():
    table = FlowTable()
    syn = table.process(
        packet(0, 100.0, "10.0.0.1", "10.0.0.2", sport=40000, dport=80, flags=SYN)
    )
    assert syn.created is True
    at_timeout = table.process(
        packet(1, 160.0, "10.0.0.3", "10.0.0.4", protocol=17, sport=1111, dport=2222)
    )
    assert at_timeout.expired == ()
    assert table.summary()["flows_active"] == 2
    past_timeout = table.process(
        packet(2, 160.5, "10.0.0.5", "10.0.0.6", protocol=17, sport=1111, dport=2222)
    )
    assert past_timeout.expired == (syn.key,)
    assert table.summary()["flows_expired"] == 1
    assert table.all_flows[0].state == FLOW_EXPIRED

    # Established TCP timeout is 300s from the last packet of the flow.
    hand = [
        packet(3, 200.0, "10.0.0.7", "10.0.0.8", sport=40000, dport=443, flags=SYN),
        packet(4, 200.1, "10.0.0.8", "10.0.0.7", sport=443, dport=40000, flags=SYN_ACK),
        packet(5, 200.2, "10.0.0.7", "10.0.0.8", sport=40000, dport=443, flags=ACK),
    ]
    handshakes = [table.process(pkt) for pkt in hand]
    assert handshakes[-1].state == FLOW_ESTABLISHED
    tcp_key = handshakes[0].key
    before = table.process(
        packet(6, 500.2, "10.0.0.9", "10.0.0.10", protocol=17, sport=1111, dport=2222)
    )
    assert tcp_key not in before.expired
    after = table.process(
        packet(7, 500.3, "10.0.0.11", "10.0.0.12", protocol=17, sport=1111, dport=2222)
    )
    assert tcp_key in after.expired
    tcp_entry = next(e for e in table.all_flows if e.key == tcp_key)
    assert tcp_entry.state == FLOW_EXPIRED


def test_custom_timeouts_and_direct_expire():
    timeouts = FlowTimeouts(
        tcp_new=1.0,
        tcp_established=2.0,
        tcp_closing=1.0,
        tcp_time_wait=6.0,
        tcp_closed=1.0,
        udp=5.0,
        icmp=3.0,
        other=4.0,
    )
    assert timeouts.timeout_for(6, FLOW_NEW) == 1.0
    assert timeouts.timeout_for(6, FLOW_ESTABLISHED) == 2.0
    assert timeouts.timeout_for(6, FLOW_CLOSING) == 1.0
    assert timeouts.timeout_for(6, FLOW_CLOSED) == 1.0
    assert timeouts.timeout_for(6, FLOW_CLOSED, "time_wait") == 6.0
    assert timeouts.timeout_for(6, FLOW_CLOSED, "last_ack") == 1.0
    assert timeouts.timeout_for(6, FLOW_CLOSING, "fin_wait_1") == 1.0
    assert timeouts.timeout_for(17, FLOW_NEW) == 5.0
    assert timeouts.timeout_for(1, FLOW_NEW) == 3.0
    assert timeouts.timeout_for(47, FLOW_NEW) == 4.0
    table = FlowTable(timeouts)
    table.process(
        packet(0, 0.0, "10.0.0.1", "10.0.0.2", protocol=17, sport=1000, dport=2000)
    )
    assert table.expire(5.0) == []
    expired = table.expire(5.001)
    assert len(expired) == 1
    assert expired[0].state == FLOW_EXPIRED
    assert table.summary()["flows_expired"] == 1
    assert table.summary()["flows_active"] == 0


def test_update_and_entry_dicts():
    table = FlowTable()
    update = table.process(
        packet(0, 70.0, "10.0.0.1", "10.0.0.2", sport=40000, dport=80, flags=SYN)
    )
    update_doc = flow_update_to_dict(update)
    assert update_doc["index"] == 0
    assert update_doc["protocol"] == "tcp"
    assert update_doc["src"] == "10.0.0.1"
    assert update_doc["src_port"] == 40000
    assert update_doc["dst"] == "10.0.0.2"
    assert update_doc["dst_port"] == 80
    assert update_doc["direction"] == "forward"
    assert update_doc["created"] is True
    assert update_doc["state"] == FLOW_NEW
    assert update_doc["tcp_state"] == "syn_sent"
    assert update_doc["flow_hash"] == f"0x{update.key.hash():016x}"
    assert update_doc["expired"] == []
    entry_doc = flow_entry_to_dict(table.all_flows[0])
    assert entry_doc["protocol"] == "tcp"
    assert entry_doc["a"] == {"ip": "10.0.0.1", "port": 40000}
    assert entry_doc["b"] == {"ip": "10.0.0.2", "port": 80}
    assert entry_doc["initiator"] == "a"
    assert entry_doc["state"] == FLOW_NEW
    assert entry_doc["tcp_state"] == "syn_sent"
    assert entry_doc["packets"] == 1
    assert entry_doc["forward_packets"] == 1
    assert entry_doc["reverse_packets"] == 0
    assert entry_doc["bytes"] == table.all_flows[0].bytes
    assert entry_doc["first_seen"] == 70.0
    assert entry_doc["last_seen"] == 70.0


def _frame(src, dst, sport, dport, flags):
    return pcapgen.ethernet(
        pcapgen.ipv4(
            src,
            dst,
            6,
            pcapgen.tcp(sport, dport, flags=flags, payload=b"\x00" * 4),
        )
    )


def _write_tcp_pcap(tmp_path):
    frames = [
        (1700000000, 1, _frame("10.0.0.1", "10.0.0.2", 40000, 80, SYN)),
        (1700000000, 2, _frame("10.0.0.2", "10.0.0.1", 80, 40000, SYN_ACK)),
        (1700000000, 3, _frame("10.0.0.1", "10.0.0.2", 40000, 80, ACK)),
    ]
    pcap_path = tmp_path / "flows.pcap"
    pcap_path.write_bytes(pcapgen.pcap(frames))
    return pcap_path


def test_cli_flows_text_output(tmp_path, capsys):
    pcap_path = _write_tcp_pcap(tmp_path)
    rc = main(["flows", str(pcap_path)])
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    lines = captured.out.splitlines()
    assert lines[0] == (
        "0 1700000000.000001 tcp 10.0.0.1:40000 -> 10.0.0.2:80 "
        "forward new tcp=syn_sent"
    )
    assert lines[1] == (
        "1 1700000000.000002 tcp 10.0.0.2:80 -> 10.0.0.1:40000 "
        "reverse new tcp=syn_received"
    )
    assert lines[2] == (
        "2 1700000000.000003 tcp 10.0.0.1:40000 -> 10.0.0.2:80 "
        "forward established tcp=established"
    )
    assert lines[3] == ""
    assert lines[4] == "Packets: 3 tracked, 0 unparsed"
    assert lines[5] == "Flows: 1 created, 1 active, 0 expired, 0 closed"
    assert lines[6] == "Active states: new 0, established 1, closing 0, closed 0"
    assert lines[7] == ""
    assert lines[8] == "Flows:"
    expected_hash = flow_hash(_ip("10.0.0.1"), _ip("10.0.0.2"), 6, 40000, 80)
    assert lines[9] == (
        "tcp 10.0.0.1:40000 <-> 10.0.0.2:80 state=established "
        "tcp=established packets=3 (2/1) bytes=174 (116/58) "
        f"hash=0x{expected_hash:016x}"
    )


def test_cli_flows_json_output(tmp_path, capsys):
    pcap_path = _write_tcp_pcap(tmp_path)
    rc = main(["flows", "--json", str(pcap_path)])
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    doc = json.loads(captured.out)
    assert doc["engine"] == "cpu-flow-table"
    assert doc["pcap"] == str(pcap_path)
    assert doc["packets"] == 3
    assert doc["unparsed"] == 0
    assert doc["flows_created"] == 1
    assert doc["flows_expired"] == 0
    assert doc["flows_closed"] == 0
    assert doc["flows_active"] == 1
    assert doc["active_states"] == {
        "new": 0,
        "established": 1,
        "closing": 0,
        "closed": 0,
    }
    assert len(doc["updates"]) == 3
    assert doc["updates"][0]["created"] is True
    assert doc["updates"][1]["direction"] == "reverse"
    assert doc["updates"][2]["state"] == FLOW_ESTABLISHED
    assert len(doc["flows"]) == 1
    flow = doc["flows"][0]
    assert flow["a"] == {"ip": "10.0.0.1", "port": 40000}
    assert flow["b"] == {"ip": "10.0.0.2", "port": 80}
    assert flow["packets"] == 3
    assert flow["forward_packets"] == 2
    assert flow["reverse_packets"] == 1
    assert flow["bytes"] == 174
    assert flow["tcp_state"] == "established"
    assert flow["flow_hash"] == doc["updates"][0]["flow_hash"]


def test_cli_flows_unparsed_only(tmp_path, capsys):
    pcap_path = tmp_path / "unparsed.pcap"
    frames = [
        (1700000000, 1, pcapgen.ethernet(b"\x00" * 28, ethertype=0x0806))
    ]
    pcap_path.write_bytes(pcapgen.pcap(frames))
    rc = main(["flows", str(pcap_path)])
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.out.splitlines() == [
        "Packets: 0 tracked, 1 unparsed",
        "Flows: 0 created, 0 active, 0 expired, 0 closed",
        "Active states: new 0, established 0, closing 0, closed 0",
    ]


def test_cli_flows_bad_and_missing_pcap(tmp_path, capsys):
    bad_path = tmp_path / "bad.pcap"
    bad_path.write_bytes(b"\x0a\x0d\x0d\x0a" + b"\x00" * 24)
    assert main(["flows", str(bad_path)]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "not a classic pcap file" in captured.err
    assert main(["flows", str(tmp_path / "missing.pcap")]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "cannot read pcap file" in captured.err


def test_tcp_graceful_close_walks_fin_wait_states_and_time_wait_timeout():
    table = FlowTable()
    seq = [
        packet(0, 100.0, "10.0.0.1", "10.0.0.2", sport=40000, dport=80, flags=SYN),
        packet(1, 100.1, "10.0.0.2", "10.0.0.1", sport=80, dport=40000, flags=SYN_ACK),
        packet(2, 100.2, "10.0.0.1", "10.0.0.2", sport=40000, dport=80, flags=ACK),
        packet(3, 100.3, "10.0.0.1", "10.0.0.2", sport=40000, dport=80, flags=FIN_ACK),
        packet(4, 100.4, "10.0.0.2", "10.0.0.1", sport=80, dport=40000, flags=ACK),
        packet(5, 100.5, "10.0.0.2", "10.0.0.1", sport=80, dport=40000, flags=FIN_ACK),
    ]
    updates = [table.process(pkt) for pkt in seq]
    assert [(u.state, u.tcp_state) for u in updates] == [
        (FLOW_NEW, "syn_sent"),
        (FLOW_NEW, "syn_received"),
        (FLOW_ESTABLISHED, "established"),
        (FLOW_CLOSING, "fin_wait_1"),
        (FLOW_CLOSING, "fin_wait_2"),
        (FLOW_CLOSED, "time_wait"),
    ]
    key = updates[0].key
    summary = table.summary()
    assert summary["flows_closed"] == 1
    assert summary["flows_active"] == 1
    assert summary["active_states"]["closed"] == 1

    # time_wait keeps the 120s timeout, not the 10s closed timeout.
    past_closed = table.process(
        packet(6, 110.6, "10.0.0.9", "10.0.0.10", protocol=17, sport=1111, dport=2222)
    )
    assert key not in past_closed.expired
    at_time_wait = table.process(
        packet(7, 220.5, "10.0.0.11", "10.0.0.12", protocol=17, sport=1111, dport=2222)
    )
    assert key not in at_time_wait.expired
    past_time_wait = table.process(
        packet(8, 220.6, "10.0.0.13", "10.0.0.14", protocol=17, sport=1111, dport=2222)
    )
    assert key in past_time_wait.expired
    entry = table.all_flows[0]
    assert entry.state == FLOW_EXPIRED
    assert entry.tcp_state == "time_wait"
    # The tcp flow plus the first probe udp flow (idle from 110.6) expired.
    assert table.summary()["flows_expired"] == 2


def test_tcp_simultaneous_close_via_closing():
    table = FlowTable()
    seq = [
        packet(0, 200.0, "10.0.0.1", "10.0.0.2", sport=4000, dport=80, flags=ACK),
        packet(1, 200.1, "10.0.0.1", "10.0.0.2", sport=4000, dport=80, flags=FIN_ACK),
        packet(2, 200.2, "10.0.0.2", "10.0.0.1", sport=80, dport=4000, flags=FIN),
        packet(3, 200.3, "10.0.0.2", "10.0.0.1", sport=80, dport=4000, flags=ACK),
    ]
    updates = [table.process(pkt) for pkt in seq]
    assert [(u.state, u.tcp_state) for u in updates] == [
        (FLOW_ESTABLISHED, "established"),
        (FLOW_CLOSING, "fin_wait_1"),
        (FLOW_CLOSING, "closing"),
        (FLOW_CLOSED, "time_wait"),
    ]
    assert table.summary()["flows_closed"] == 1


def test_tcp_passive_close_close_wait_and_last_ack():
    table = FlowTable()
    seq = [
        packet(0, 300.0, "10.0.0.1", "10.0.0.2", sport=4000, dport=80, flags=ACK),
        packet(1, 300.1, "10.0.0.2", "10.0.0.1", sport=80, dport=4000, flags=FIN_ACK),
        packet(2, 300.2, "10.0.0.1", "10.0.0.2", sport=4000, dport=80, flags=FIN_ACK),
        packet(3, 300.3, "10.0.0.2", "10.0.0.1", sport=80, dport=4000, flags=ACK),
    ]
    updates = [table.process(pkt) for pkt in seq]
    assert [(u.state, u.tcp_state) for u in updates] == [
        (FLOW_ESTABLISHED, "established"),
        (FLOW_CLOSING, "close_wait"),
        (FLOW_CLOSED, "last_ack"),
        (FLOW_CLOSED, "closed"),
    ]
    assert table.summary()["flows_closed"] == 1
    entry = table.all_flows[0]
    assert entry.tcp_state == "closed"
    # closed TCP flows expire on the 10s closed timeout.
    assert table.expire(310.3) == []
    expired = table.expire(310.4)
    assert len(expired) == 1
    assert entry.state == FLOW_EXPIRED
    assert entry.tcp_state == "closed"


def test_tcp_fresh_syn_after_time_wait_creates_new_flow():
    table = FlowTable()
    for index, (ts, src, dst, sport, dport, flags) in enumerate(
        [
            (400.0, "10.0.0.1", "10.0.0.2", 40000, 80, SYN),
            (400.1, "10.0.0.2", "10.0.0.1", 80, 40000, SYN_ACK),
            (400.2, "10.0.0.1", "10.0.0.2", 40000, 80, ACK),
            (400.3, "10.0.0.1", "10.0.0.2", 40000, 80, FIN_ACK),
            (400.4, "10.0.0.2", "10.0.0.1", 80, 40000, FIN_ACK),
        ]
    ):
        last = table.process(packet(index, ts, src, dst, sport=sport, dport=dport, flags=flags))
    assert last.tcp_state == "time_wait"
    assert last.state == FLOW_CLOSED
    reused = table.process(
        packet(5, 400.5, "10.0.0.1", "10.0.0.2", sport=40000, dport=80, flags=SYN)
    )
    assert reused.created is True
    assert reused.state == FLOW_NEW
    assert reused.tcp_state == "syn_sent"
    assert table.summary()["flows_created"] == 2
    assert table.summary()["flows_closed"] == 1


def test_tcp_state_timeout_selection():
    timeouts = FlowTimeouts()
    assert timeouts.timeout_for(6, FLOW_NEW, "syn_sent") == 60.0
    assert timeouts.timeout_for(6, FLOW_NEW, "syn_received") == 60.0
    assert timeouts.timeout_for(6, FLOW_ESTABLISHED, "established") == 300.0
    assert timeouts.timeout_for(6, FLOW_CLOSING, "fin_wait_1") == 30.0
    assert timeouts.timeout_for(6, FLOW_CLOSING, "fin_wait_2") == 30.0
    assert timeouts.timeout_for(6, FLOW_CLOSING, "close_wait") == 30.0
    assert timeouts.timeout_for(6, FLOW_CLOSING, "closing") == 30.0
    assert timeouts.timeout_for(6, FLOW_CLOSED, "last_ack") == 30.0
    assert timeouts.timeout_for(6, FLOW_CLOSED, "time_wait") == 120.0
    assert timeouts.timeout_for(6, FLOW_CLOSED, "closed") == 10.0
    # Two-argument calls keep the old flow-state-based behavior.
    assert timeouts.timeout_for(6, FLOW_CLOSED) == 10.0
    assert timeouts.timeout_for(6, FLOW_CLOSING) == 30.0


def test_cli_flows_json_includes_tcp_states(tmp_path, capsys):
    frames = [
        (1700000000, 1, _frame("10.0.0.1", "10.0.0.2", 40000, 80, SYN)),
        (1700000000, 2, _frame("10.0.0.2", "10.0.0.1", 80, 40000, SYN_ACK)),
        (1700000000, 3, _frame("10.0.0.1", "10.0.0.2", 40000, 80, ACK)),
        (1700000000, 4, _frame("10.0.0.1", "10.0.0.2", 40000, 80, FIN_ACK)),
        (1700000000, 5, _frame("10.0.0.2", "10.0.0.1", 80, 40000, ACK)),
        (1700000000, 6, _frame("10.0.0.2", "10.0.0.1", 80, 40000, FIN_ACK)),
    ]
    pcap_path = tmp_path / "close.pcap"
    pcap_path.write_bytes(pcapgen.pcap(frames))
    rc = main(["flows", "--json", str(pcap_path)])
    captured = capsys.readouterr()
    assert rc == 0
    doc = json.loads(captured.out)
    assert [u["tcp_state"] for u in doc["updates"]] == [
        "syn_sent",
        "syn_received",
        "established",
        "fin_wait_1",
        "fin_wait_2",
        "time_wait",
    ]
    assert [u["state"] for u in doc["updates"]] == [
        "new",
        "new",
        "established",
        "closing",
        "closing",
        "closed",
    ]
    assert doc["flows_closed"] == 1
    assert doc["flows"][0]["tcp_state"] == "time_wait"
