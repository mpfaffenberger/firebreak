"""Tests for the CPU reference NAT stage."""

from __future__ import annotations

import json

import pytest

from firebreak.cli import main
from firebreak.nat import (
    MAPPING_ACTIVE,
    MAPPING_EXPIRED,
    STATUS_EXHAUSTED,
    STATUS_PASSTHROUGH,
    STATUS_TRANSLATED,
    NatError,
    NatTable,
    NatTimeouts,
    nat_mapping_to_dict,
    nat_outcome_to_dict,
    parse_nat_rules_text,
)
from firebreak.packet import Packet
from firebreak.pcap import parse_frame
from tests import pcapgen

SNAT_RULES = """
version: 1
rules:
  - name: egress-pool
    action: snat
    src: 10.0.0.0/24
    protocol: tcp
    ports: 40000-40002
    to: 203.0.113.5
  - name: dns-udp
    action: snat
    src: 10.0.0.0/24
    protocol: udp
    dst_port: 53
    to: 203.0.113.5
  - name: ping
    action: snat
    src: 10.0.0.0/24
    protocol: icmp
    to: 203.0.113.5
"""

DNAT_RULES = """
version: 1
rules:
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
"""


def _frame(
    src: str,
    dst: str,
    protocol: int = 6,
    *,
    sport: int | None = None,
    dport: int | None = None,
    flags: int = pcapgen.TCP_SYN,
    payload: bytes = b"\x00" * 4,
) -> bytes:
    if protocol == 6:
        l4 = pcapgen.tcp(sport or 0, dport or 0, flags=flags, payload=payload)
    elif protocol == 17:
        l4 = pcapgen.udp(sport or 0, dport or 0, payload=payload)
    else:
        l4 = pcapgen.icmp(payload=payload)
    return pcapgen.ethernet(pcapgen.ipv4(src, dst, protocol, l4))


def packet(
    index: int,
    ts: float,
    src: str,
    dst: str,
    protocol: int = 6,
    *,
    sport: int | None = None,
    dport: int | None = None,
    flags: int = pcapgen.TCP_SYN,
) -> Packet:
    sec = int(ts)
    frac = int(round((ts - sec) * 1_000_000))
    frame = _frame(src, dst, protocol, sport=sport, dport=dport, flags=flags)
    return parse_frame(frame, index=index, ts_sec=sec, ts_frac=frac)


def test_parse_nat_rules_valid():
    ruleset = parse_nat_rules_text(SNAT_RULES)
    assert ruleset.version == 1
    assert ruleset.rule_names() == ("egress-pool", "dns-udp", "ping")
    egress = ruleset.rules[0]
    assert egress.action == "snat"
    assert egress.to_text == "203.0.113.5"
    assert egress.src.text == "10.0.0.0/24"
    assert egress.protocol == 6
    assert egress.ports is not None
    assert (egress.ports.start, egress.ports.end) == (40000, 40002)
    dns = ruleset.rules[1]
    assert dns.protocol == 17
    assert dns.dst_port is not None
    assert (dns.dst_port.start, dns.dst_port.end) == (53, 53)
    assert ruleset.rules[2].protocol == 1


def test_parse_nat_rules_dnat_fields():
    ruleset = parse_nat_rules_text(DNAT_RULES)
    web = ruleset.rules[0]
    assert web.action == "dnat"
    assert web.to_text == "10.0.0.10"
    assert web.port == 8443
    dns = ruleset.rules[1]
    assert dns.port is None
    assert dns.ports is None
    assert dns.src.text == "192.0.2.0/24"


def test_parse_nat_rules_empty_document():
    ruleset = parse_nat_rules_text("version: 1\n")
    assert ruleset.rules == ()
    assert parse_nat_rules_text("rules: []").rules == ()


@pytest.mark.parametrize(
    ("text", "fragment"),
    [
        ("- not a mapping", "top level must be a mapping"),
        ("version: 2\nrules: []", "unsupported NAT format version"),
        ("version: 1\nextra: 1", "unknown top-level key"),
        ("version: 1\nrules: {}", "'rules' must be a list"),
        ("rules:\n  - not-a-mapping", "must be a mapping"),
        (
            "rules:\n  - name: a\n    action: snat\n    to: 203.0.113.5\n    extra: 1",
            "unknown key",
        ),
        ("rules:\n  - action: snat\n    to: 203.0.113.5", "non-empty string 'name'"),
        ("rules:\n  - name: a\n    action: accept\n    to: 203.0.113.5", "'action' must be"),
        ("rules:\n  - name: a\n    action: snat", "missing required key 'to'"),
        (
            "rules:\n  - name: a\n    action: snat\n    to: 203.0.113.0/24",
            "invalid to IPv4 address",
        ),
        (
            "rules:\n  - name: a\n    action: snat\n    to: 2001:db8::1",
            "invalid to IPv4 address",
        ),
        (
            "rules:\n  - name: a\n    action: snat\n    to: 203.0.113.5\n    src: nope",
            "invalid src CIDR",
        ),
        (
            "rules:\n  - name: a\n    action: snat\n    to: 203.0.113.5\n"
            "    port: 80\n    protocol: tcp",
            "'port' is only valid on dnat rules",
        ),
        (
            "rules:\n  - name: a\n    action: dnat\n    to: 10.0.0.1\n"
            "    ports: 40000-40100\n    protocol: tcp",
            "'ports' is only valid on snat rules",
        ),
        (
            "rules:\n  - name: a\n    action: dnat\n    to: 10.0.0.1\n"
            "    port: 80\n    protocol: icmp",
            "'port' requires 'protocol' tcp or udp",
        ),
        (
            "rules:\n  - name: a\n    action: dnat\n    to: 10.0.0.1\n    port: 80",
            "'port' requires 'protocol' tcp or udp",
        ),
        (
            "rules:\n  - name: a\n    action: snat\n    to: 203.0.113.5\n"
            "    ports: 40000-40010\n    protocol: any",
            "'ports' requires 'protocol' tcp or udp",
        ),
        (
            "rules:\n  - name: a\n    action: dnat\n    to: 10.0.0.1\n"
            "    protocol: tcp\n    port: 70000",
            "out of range",
        ),
        (
            "rules:\n  - name: a\n    action: snat\n    to: 203.0.113.5\n"
            "    protocol: tcp\n    ports: 40010-40000",
            "low port greater than high",
        ),
        (
            "rules:\n  - name: a\n    action: snat\n    to: 203.0.113.5\n"
            "  - name: a\n    action: snat\n    to: 203.0.113.6",
            "duplicate rule name",
        ),
        ("rules: [", "invalid YAML"),
    ],
)
def test_parse_nat_rules_rejects_invalid(text, fragment):
    with pytest.raises(NatError) as excinfo:
        parse_nat_rules_text(text)
    assert fragment in str(excinfo.value)


def test_snat_preserves_port_and_translates_reply():
    table = NatTable(parse_nat_rules_text(SNAT_RULES))
    out = table.process(packet(0, 1000.0, "10.0.0.1", "8.8.8.8", sport=40001, dport=53))
    assert out.status == STATUS_TRANSLATED
    assert out.changed is True
    assert out.direction == "forward"
    assert out.rule == "egress-pool"
    assert out.mapping is not None
    assert (out.translated_packet.src_ip_text, out.translated_packet.src_port) == (
        "203.0.113.5",
        40001,
    )
    assert (out.translated_packet.dst_ip_text, out.translated_packet.dst_port) == (
        "8.8.8.8",
        53,
    )

    reply = table.process(
        packet(1, 1000.1, "8.8.8.8", "203.0.113.5", sport=53, dport=40001, flags=0x10)
    )
    assert reply.status == STATUS_TRANSLATED
    assert reply.direction == "reverse"
    assert reply.rule == "egress-pool"
    assert (reply.translated_packet.src_ip_text, reply.translated_packet.src_port) == (
        "8.8.8.8",
        53,
    )
    assert (reply.translated_packet.dst_ip_text, reply.translated_packet.dst_port) == (
        "10.0.0.1",
        40001,
    )
    assert reply.mapping is out.mapping

    mapping = out.mapping
    assert mapping.packets == 2
    assert mapping.forward_packets == 1
    assert mapping.reverse_packets == 1
    assert mapping.state == MAPPING_ACTIVE
    assert mapping.bytes == out.packet.orig_len + reply.packet.orig_len
    summary = table.summary()
    assert summary["translated"] == 2
    assert summary["forward"] == 1
    assert summary["reverse"] == 1
    assert summary["mappings_created"] == 1
    assert summary["mappings_active"] == 1
    assert summary["rules"][0] == {
        "name": "egress-pool",
        "action": "snat",
        "translations": 1,
    }


def test_snat_allocates_lowest_free_port_and_exhausts_pool():
    table = NatTable(parse_nat_rules_text(SNAT_RULES))
    outs = []
    for i in range(3):
        outs.append(
            table.process(
                packet(
                    i,
                    1000.0 + i / 10,
                    f"10.0.0.{i + 1}",
                    "8.8.8.8",
                    sport=50000,
                    dport=443,
                )
            )
        )
    assert [o.translated_packet.src_port for o in outs] == [40000, 40001, 40002]
    assert all(o.status == STATUS_TRANSLATED for o in outs)
    assert all(o.translated_packet.src_ip_text == "203.0.113.5" for o in outs)

    exhausted = table.process(
        packet(3, 1000.3, "10.0.0.4", "8.8.8.8", sport=50000, dport=443)
    )
    assert exhausted.status == STATUS_EXHAUSTED
    assert exhausted.changed is False
    assert exhausted.translated_packet is exhausted.packet
    assert exhausted.mapping is None
    assert exhausted.direction == "forward"
    assert exhausted.rule == "egress-pool"
    summary = table.summary()
    assert summary["translated"] == 3
    assert summary["exhausted"] == 1
    assert summary["mappings_created"] == 3
    assert summary["rules"][0]["translations"] == 3


def test_snat_reuses_port_for_different_destination():
    table = NatTable(parse_nat_rules_text(SNAT_RULES))
    first = table.process(packet(0, 1000.0, "10.0.0.1", "8.8.8.8", sport=40000, dport=443))
    second = table.process(packet(1, 1000.1, "10.0.0.5", "8.8.4.4", sport=40000, dport=443))
    assert first.translated_packet.src_port == 40000
    assert second.translated_packet.src_port == 40000
    assert table.summary()["mappings_created"] == 2

    reply_a = table.process(
        packet(2, 1000.2, "8.8.8.8", "203.0.113.5", sport=443, dport=40000, flags=0x10)
    )
    reply_b = table.process(
        packet(3, 1000.3, "8.8.4.4", "203.0.113.5", sport=443, dport=40000, flags=0x10)
    )
    assert reply_a.translated_packet.dst_ip_text == "10.0.0.1"
    assert reply_b.translated_packet.dst_ip_text == "10.0.0.5"


def test_snat_reverse_collision_is_exhausted():
    rules = parse_nat_rules_text(
        "rules:\n  - name: fixed\n    action: snat\n    src: 10.0.0.0/24\n"
        "    protocol: tcp\n    to: 203.0.113.5\n"
    )
    table = NatTable(rules)
    first = table.process(packet(0, 1000.0, "10.0.0.1", "8.8.8.8", sport=40000, dport=443))
    assert first.status == STATUS_TRANSLATED
    clash = table.process(packet(1, 1000.1, "10.0.0.2", "8.8.8.8", sport=40000, dport=443))
    assert clash.status == STATUS_EXHAUSTED
    assert clash.rule == "fixed"
    assert table.summary()["exhausted"] == 1


def test_snat_expiry_frees_pool_port():
    rules = parse_nat_rules_text(
        "rules:\n  - name: egress\n    action: snat\n    src: 10.0.0.0/24\n"
        "    protocol: tcp\n    ports: 40000-40000\n    to: 203.0.113.5\n"
    )
    table = NatTable(rules, NatTimeouts(tcp=10.0))
    first = table.process(packet(0, 1000.0, "10.0.0.1", "8.8.8.8", sport=50000, dport=443))
    assert first.translated_packet.src_port == 40000
    blocked = table.process(packet(1, 1000.1, "10.0.0.2", "8.8.8.8", sport=50001, dport=443))
    assert blocked.status == STATUS_EXHAUSTED

    reused = table.process(packet(2, 1010.1, "10.0.0.2", "8.8.8.8", sport=50001, dport=443))
    assert reused.status == STATUS_TRANSLATED
    assert reused.translated_packet.src_port == 40000
    assert reused.rule == "egress"
    summary = table.summary()
    assert summary["mappings_created"] == 2
    assert summary["mappings_active"] == 1
    assert summary["mappings_expired"] == 1
    assert table.all_mappings[0].state == MAPPING_EXPIRED
    assert table.all_mappings[1].state == MAPPING_ACTIVE

    # A packet arriving exactly at the timeout keeps the mapping alive.
    table2 = NatTable(rules, NatTimeouts(tcp=10.0))
    table2.process(packet(0, 1000.0, "10.0.0.1", "8.8.8.8", sport=50000, dport=443))
    at_timeout = table2.process(
        packet(1, 1010.0, "10.0.0.1", "8.8.8.8", sport=50000, dport=443, flags=0x10)
    )
    assert at_timeout.direction == "forward"
    assert at_timeout.translated_packet.src_port == 40000
    assert table2.summary()["mappings_expired"] == 0


def test_nat_timeouts_are_per_protocol():
    rules = parse_nat_rules_text(SNAT_RULES)
    table = NatTable(rules)
    udp_first = table.process(
        packet(0, 1000.0, "10.0.0.1", "8.8.8.8", protocol=17, sport=5353, dport=53)
    )
    tcp_first = table.process(packet(1, 1000.0, "10.0.0.1", "8.8.8.8", sport=40000, dport=443))
    # 31 seconds later the UDP mapping (30s timeout) expired but TCP (300s) did not.
    udp_second = table.process(
        packet(2, 1031.0, "10.0.0.1", "8.8.8.8", protocol=17, sport=5353, dport=53)
    )
    tcp_second = table.process(
        packet(3, 1031.0, "10.0.0.1", "8.8.8.8", sport=40000, dport=443, flags=0x10)
    )
    assert udp_second.mapping is not udp_first.mapping
    assert tcp_second.mapping is tcp_first.mapping
    assert table.summary()["mappings_expired"] == 1
    assert table.summary()["mappings_created"] == 3


def test_dnat_port_forwarding_and_reply():
    table = NatTable(parse_nat_rules_text(DNAT_RULES))
    inbound = table.process(
        packet(0, 1000.0, "198.51.100.7", "203.0.113.5", sport=52000, dport=443)
    )
    assert inbound.status == STATUS_TRANSLATED
    assert inbound.direction == "forward"
    assert inbound.rule == "web-forward"
    assert (inbound.translated_packet.src_ip_text, inbound.translated_packet.src_port) == (
        "198.51.100.7",
        52000,
    )
    assert (inbound.translated_packet.dst_ip_text, inbound.translated_packet.dst_port) == (
        "10.0.0.10",
        8443,
    )

    again = table.process(
        packet(1, 1000.1, "198.51.100.7", "203.0.113.5", sport=52000, dport=443, flags=0x10)
    )
    assert again.direction == "forward"
    assert again.mapping is inbound.mapping
    assert again.translated_packet.dst_port == 8443
    assert table.summary()["mappings_created"] == 1

    reply = table.process(
        packet(
            2,
            1000.2,
            "10.0.0.10",
            "198.51.100.7",
            sport=8443,
            dport=52000,
            flags=pcapgen.TCP_SYN | pcapgen.TCP_ACK,
        )
    )
    assert reply.direction == "reverse"
    assert (reply.translated_packet.src_ip_text, reply.translated_packet.src_port) == (
        "203.0.113.5",
        443,
    )
    assert (reply.translated_packet.dst_ip_text, reply.translated_packet.dst_port) == (
        "198.51.100.7",
        52000,
    )


def test_dnat_address_only_and_src_filter():
    table = NatTable(parse_nat_rules_text(DNAT_RULES))
    udp = table.process(
        packet(0, 1000.0, "192.0.2.9", "203.0.113.5", protocol=17, sport=53000, dport=53)
    )
    assert udp.rule == "dns-forward"
    assert (udp.translated_packet.dst_ip_text, udp.translated_packet.dst_port) == (
        "10.0.0.53",
        53,
    )
    other = table.process(
        packet(1, 1000.1, "198.51.100.9", "203.0.113.5", protocol=17, sport=53000, dport=53)
    )
    assert other.status == STATUS_PASSTHROUGH
    assert other.changed is False
    assert other.mapping is None


def test_snat_address_only_preserves_port_for_udp():
    table = NatTable(parse_nat_rules_text(SNAT_RULES))
    out = table.process(
        packet(0, 1000.0, "10.0.0.9", "1.1.1.1", protocol=17, sport=5353, dport=53)
    )
    assert out.rule == "dns-udp"
    assert (out.translated_packet.src_ip_text, out.translated_packet.src_port) == (
        "203.0.113.5",
        5353,
    )
    reply = table.process(
        packet(1, 1000.1, "1.1.1.1", "203.0.113.5", protocol=17, sport=53, dport=5353)
    )
    assert reply.direction == "reverse"
    assert (reply.translated_packet.dst_ip_text, reply.translated_packet.dst_port) == (
        "10.0.0.9",
        5353,
    )
    # UDP to a non-53 destination does not match the dns-udp rule.
    other = table.process(
        packet(2, 1000.2, "10.0.0.9", "8.8.8.8", protocol=17, sport=5353, dport=123)
    )
    assert other.status == STATUS_PASSTHROUGH


def test_icmp_snat_translates_address_only():
    table = NatTable(parse_nat_rules_text(SNAT_RULES))
    out = table.process(packet(0, 1000.0, "10.0.0.4", "8.8.8.8", protocol=1))
    assert out.rule == "ping"
    assert out.translated_packet.src_ip_text == "203.0.113.5"
    assert out.translated_packet.src_port is None
    assert out.translated_packet.dst_ip_text == "8.8.8.8"
    assert out.mapping is not None
    assert out.mapping.protocol == 1
    reply = table.process(packet(1, 1000.1, "8.8.8.8", "203.0.113.5", protocol=1))
    assert reply.direction == "reverse"
    assert reply.translated_packet.dst_ip_text == "10.0.0.4"
    assert reply.translated_packet.dst_port is None


def test_first_match_order():
    rules = parse_nat_rules_text(
        "rules:\n"
        "  - name: first\n    action: snat\n    src: 10.0.0.1/32\n    to: 203.0.113.10\n"
        "  - name: second\n    action: snat\n    src: 10.0.0.0/24\n    to: 203.0.113.20\n"
    )
    table = NatTable(rules)
    one = table.process(packet(0, 1000.0, "10.0.0.1", "8.8.8.8", sport=40000, dport=443))
    two = table.process(packet(1, 1000.1, "10.0.0.2", "8.8.8.8", sport=40000, dport=443))
    assert one.rule == "first"
    assert one.translated_packet.src_ip_text == "203.0.113.10"
    assert two.rule == "second"
    assert two.translated_packet.src_ip_text == "203.0.113.20"
    summary = table.summary()
    assert [rule["translations"] for rule in summary["rules"]] == [1, 1]


def test_existing_mapping_wins_over_rules():
    rules = parse_nat_rules_text(
        "rules:\n"
        "  - name: egress\n    action: snat\n    src: 10.0.0.0/24\n    to: 203.0.113.5\n"
        "  - name: rewrite-reply\n    action: dnat\n    src: 8.8.8.8/32\n    to: 10.0.0.99\n"
    )
    table = NatTable(rules)
    table.process(packet(0, 1000.0, "10.0.0.1", "8.8.8.8", sport=40000, dport=53))
    reply = table.process(
        packet(1, 1000.1, "8.8.8.8", "203.0.113.5", sport=53, dport=40000, flags=0x10)
    )
    assert reply.direction == "reverse"
    assert reply.rule == "egress"
    assert reply.translated_packet.dst_ip_text == "10.0.0.1"
    assert table.summary()["mappings_created"] == 1


def test_unparsed_packets_pass_through():
    table = NatTable(parse_nat_rules_text(SNAT_RULES))
    arp = parse_frame(
        pcapgen.ethernet(b"\x00" * 28, ethertype=0x0806),
        index=0,
        ts_sec=1000,
        ts_frac=0,
    )
    out = table.process(arp)
    assert out.status == STATUS_PASSTHROUGH
    assert out.changed is False
    assert out.translated_packet is arp
    assert out.direction is None
    assert out.rule is None
    summary = table.summary()
    assert summary["packets"] == 1
    assert summary["unparsed"] == 1
    assert summary["passthrough"] == 1
    assert summary["mappings_created"] == 0


def test_nat_serialization_dicts():
    table = NatTable(parse_nat_rules_text(SNAT_RULES))
    out = table.process(packet(0, 1000.0, "10.0.0.1", "8.8.8.8", sport=40001, dport=53))
    outcome_dict = nat_outcome_to_dict(out)
    assert outcome_dict == {
        "index": 0,
        "timestamp": "1000.000000",
        "parsed": True,
        "protocol": "tcp",
        "src": "10.0.0.1",
        "src_port": 40001,
        "dst": "8.8.8.8",
        "dst_port": 53,
        "status": "translated",
        "direction": "forward",
        "rule": "egress-pool",
        "changed": True,
        "new_src": "203.0.113.5",
        "new_src_port": 40001,
        "new_dst": "8.8.8.8",
        "new_dst_port": 53,
    }
    mapping_dict = nat_mapping_to_dict(out.mapping)
    assert mapping_dict["rule"] == "egress-pool"
    assert mapping_dict["action"] == "snat"
    assert mapping_dict["protocol"] == "tcp"
    assert mapping_dict["original_src"] == {"ip": "10.0.0.1", "port": 40001}
    assert mapping_dict["original_dst"] == {"ip": "8.8.8.8", "port": 53}
    assert mapping_dict["translated_src"] == {"ip": "203.0.113.5", "port": 40001}
    assert mapping_dict["translated_dst"] == {"ip": "8.8.8.8", "port": 53}
    assert mapping_dict["state"] == "active"
    assert mapping_dict["packets"] == 1
    assert mapping_dict["forward_packets"] == 1
    assert mapping_dict["reverse_packets"] == 0


def _write_cli_fixtures(tmp_path):
    nat_path = tmp_path / "nat.yaml"
    nat_path.write_text(SNAT_RULES, encoding="utf-8")
    frames = [
        (1700000000, 1, _frame("10.0.0.1", "8.8.8.8", sport=40001, dport=53)),
        (
            1700000000,
            2,
            _frame("8.8.8.8", "203.0.113.5", sport=53, dport=40001, flags=0x10),
        ),
        (1700000000, 3, _frame("10.0.0.2", "8.8.8.8", protocol=1)),
        (1700000000, 4, _frame("10.0.0.9", "8.8.8.8", protocol=17, sport=5353, dport=123)),
    ]
    pcap_path = tmp_path / "nat.pcap"
    pcap_path.write_bytes(pcapgen.pcap(frames))
    return nat_path, pcap_path


def test_cli_nat_text(tmp_path, capsys):
    nat_path, pcap_path = _write_cli_fixtures(tmp_path)
    rc = main(["nat", "--nat", str(nat_path), str(pcap_path)])
    captured = capsys.readouterr()
    assert rc == 0
    lines = captured.out.splitlines()
    assert lines[0] == (
        "0 1700000000.000001 tcp 10.0.0.1:40001 -> 8.8.8.8:53 => "
        "203.0.113.5:40001 -> 8.8.8.8:53 forward egress-pool"
    )
    assert lines[1] == (
        "1 1700000000.000002 tcp 8.8.8.8:53 -> 203.0.113.5:40001 => "
        "8.8.8.8:53 -> 10.0.0.1:40001 reverse egress-pool"
    )
    assert lines[2] == (
        "2 1700000000.000003 icmp 10.0.0.2 -> 8.8.8.8 => "
        "203.0.113.5 -> 8.8.8.8 forward ping"
    )
    assert lines[3] == "3 1700000000.000004 udp 10.0.0.9:5353 -> 8.8.8.8:123 passthrough"
    assert (
        "Packets: 4 (3 translated [2 forward, 1 reverse], 1 passthrough, 0 exhausted)"
        in captured.out
    )
    assert "Mappings: 2 created, 2 active, 0 expired" in captured.out
    assert "Rule egress-pool (snat): 1 translations" in captured.out
    assert "Rule ping (snat): 1 translations" in captured.out
    assert "Mappings:" in captured.out


def test_cli_nat_json(tmp_path, capsys):
    nat_path, pcap_path = _write_cli_fixtures(tmp_path)
    rc = main(["nat", "--nat", str(nat_path), "--json", str(pcap_path)])
    captured = capsys.readouterr()
    assert rc == 0
    doc = json.loads(captured.out)
    assert doc["engine"] == "cpu-nat"
    assert doc["packets"] == 4
    assert doc["translated"] == 3
    assert doc["forward"] == 2
    assert doc["reverse"] == 1
    assert doc["passthrough"] == 1
    assert doc["exhausted"] == 0
    assert doc["mappings_created"] == 2
    assert doc["mappings_active"] == 2
    assert len(doc["outcomes"]) == 4
    assert doc["outcomes"][0]["new_src"] == "203.0.113.5"
    assert doc["outcomes"][1]["direction"] == "reverse"
    assert doc["outcomes"][3]["status"] == "passthrough"
    assert len(doc["mappings"]) == 2
    assert doc["mappings"][0]["translated_src"] == {"ip": "203.0.113.5", "port": 40001}


def test_cli_nat_errors(tmp_path, capsys):
    nat_path, pcap_path = _write_cli_fixtures(tmp_path)
    bad_path = tmp_path / "bad.yaml"
    bad_path.write_text("rules:\n  - name: a\n    action: snat\n", encoding="utf-8")
    assert main(["nat", "--nat", str(bad_path), str(pcap_path)]) == 2
    assert "missing required key 'to'" in capsys.readouterr().err
    assert main(["nat", "--nat", str(tmp_path / "missing.yaml"), str(pcap_path)]) == 1
    assert "cannot read NAT rules file" in capsys.readouterr().err
    assert main(["nat", "--nat", str(nat_path), str(tmp_path / "missing.pcap")]) == 1
    assert "cannot read pcap file" in capsys.readouterr().err
    bad_pcap = tmp_path / "bad.pcap"
    bad_pcap.write_bytes(b"not a pcap")
    assert main(["nat", "--nat", str(nat_path), str(bad_pcap)]) == 2
    assert "error:" in capsys.readouterr().err
