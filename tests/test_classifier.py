"""CPU reference classifier semantics and counter tests."""

from __future__ import annotations

import ipaddress

from firebreak.classifier import Classifier
from firebreak.packet import Packet
from firebreak.rules import parse_rules_text


def _ip(value: str | None) -> int | None:
    if value is None:
        return None
    return int(ipaddress.IPv4Address(value))


def pkt(
    src: str = "10.0.0.1",
    dst: str = "10.0.0.2",
    *,
    protocol: int | None = 6,
    sport: int | None = None,
    dport: int | None = None,
    flags: int | None = None,
    parsed: bool = True,
    index: int = 0,
) -> Packet:
    if not parsed:
        return Packet(
            index=index,
            ts_sec=index,
            ts_frac=0,
            ts_resolution=1_000_000,
            parsed=False,
            orig_len=60,
        )
    return Packet(
        index=index,
        ts_sec=index,
        ts_frac=0,
        ts_resolution=1_000_000,
        parsed=True,
        orig_len=60,
        src_ip=_ip(src),
        dst_ip=_ip(dst),
        protocol=protocol,
        src_port=sport,
        dst_port=dport,
        tcp_flags=flags,
    )


def classify_one(rules_text: str, packet: Packet):
    classifier = Classifier(parse_rules_text(rules_text))
    verdict = classifier.classify_packet(packet)
    return verdict, classifier


def test_cidr_boundary_matching():
    rules = """
    default_action: drop
    rules:
      - name: allow-lan
        action: accept
        src: 192.168.1.0/24
    """
    cases = {
        "192.168.1.0": "accept",
        "192.168.1.1": "accept",
        "192.168.1.255": "accept",
        "192.168.0.255": "drop",
        "192.168.2.0": "drop",
        "10.0.0.1": "drop",
    }
    classifier = Classifier(parse_rules_text(rules))
    for index, (src, expected) in enumerate(cases.items()):
        verdict = classifier.classify_packet(pkt(src=src, index=index))
        assert verdict.action == expected, src
        assert verdict.rule == ("allow-lan" if expected == "accept" else None)
    assert classifier.rule_hits["allow-lan"] == 3
    assert classifier.default_hits == 3
    assert classifier.total == 6


def test_cidr_zero_prefix_and_host_prefix():
    any_rules = "default_action: drop\nrules:\n  - {name: any, action: accept, src: 0.0.0.0/0}\n"
    verdict, _ = classify_one(any_rules, pkt(src="203.0.113.9"))
    assert verdict.rule == "any"

    host_rules = "default_action: drop\nrules:\n  - {name: host, action: accept, dst: 10.0.0.2}\n"
    assert classify_one(host_rules, pkt(dst="10.0.0.2"))[0].rule == "host"
    assert classify_one(host_rules, pkt(dst="10.0.0.3"))[0].rule is None


def test_port_range_boundaries():
    rules = """
    default_action: drop
    rules:
      - name: allow-high
        action: accept
        protocol: tcp
        dst_port: 8000-8080
      - name: allow-src
        action: log
        src_port: 1234
    """
    classifier = Classifier(parse_rules_text(rules))
    cases = [
        (pkt(protocol=6, sport=50000, dport=7999), "drop", None),
        (pkt(protocol=6, sport=50000, dport=8000), "accept", "allow-high"),
        (pkt(protocol=6, sport=50000, dport=8080), "accept", "allow-high"),
        (pkt(protocol=6, sport=50000, dport=8081), "drop", None),
        (pkt(protocol=6, sport=1234, dport=9999), "log", "allow-src"),
        (pkt(protocol=6, sport=1235, dport=9999), "drop", None),
    ]
    for packet, expected_action, expected_rule in cases:
        verdict = classifier.classify_packet(packet)
        assert verdict.action == expected_action
        assert verdict.rule == expected_rule
    assert classifier.rule_hits == {"allow-high": 2, "allow-src": 1}
    assert classifier.default_hits == 3


def test_tcp_flag_subset_semantics():
    rules = """
    default_action: drop
    rules:
      - name: drop-syn
        action: log
        tcp_flags: syn
      - name: drop-syn-ack
        action: drop
        tcp_flags: syn+ack
    """
    classifier = Classifier(parse_rules_text(rules))
    # SYN only hits drop-syn (first match), other flags ignored for subset test.
    assert classifier.classify_packet(pkt(protocol=6, flags=0x02)).rule == "drop-syn"
    # SYN|ACK contains SYN, so the earlier subset rule still wins.
    v = classifier.classify_packet(pkt(protocol=6, flags=0x12))
    assert v.rule == "drop-syn" and v.action == "log"
    # ACK alone has no SYN bit.
    assert classifier.classify_packet(pkt(protocol=6, flags=0x10)).rule is None

    only_syn_ack = (
        "default_action: drop\n"
        "rules:\n"
        "  - {name: syncack, action: accept, tcp_flags: syn+ack}\n"
    )
    assert classify_one(only_syn_ack, pkt(protocol=6, flags=0x12))[0].rule == "syncack"
    assert classify_one(only_syn_ack, pkt(protocol=6, flags=0x02))[0].rule is None
    # Flags on a non-TCP packet never satisfy a tcp_flags rule.
    assert classify_one(only_syn_ack, pkt(protocol=17, flags=0x12))[0].rule is None
    # A TCP packet with missing flags never satisfies a tcp_flags rule.
    assert classify_one(only_syn_ack, pkt(protocol=6, flags=None))[0].rule is None


def test_protocol_matching_and_any():
    rules = """
    default_action: drop
    rules:
      - name: dns
        action: accept
        protocol: udp
      - name: icmp-any
        action: log
        protocol: icmp
      - name: all
        action: accept
        protocol: any
    """
    classifier = Classifier(parse_rules_text(rules))
    assert classifier.classify_packet(pkt(protocol=17)).rule == "dns"
    assert classifier.classify_packet(pkt(protocol=1)).rule == "icmp-any"
    assert classifier.classify_packet(pkt(protocol=6)).rule == "all"
    assert classifier.classify_packet(pkt(protocol=47)).rule == "all"

    numeric = "default_action: drop\nrules:\n  - {name: gre, action: accept, protocol: 47}\n"
    assert classify_one(numeric, pkt(protocol=47))[0].rule == "gre"
    assert classify_one(numeric, pkt(protocol=6))[0].rule is None


def test_port_constrained_rules_do_not_match_icmp():
    rules = """
    default_action: drop
    rules:
      - name: wrong-icmp-port
        action: accept
        protocol: icmp
        dst_port: 80
      - name: icmp-only
        action: log
        protocol: icmp
    """
    classifier = Classifier(parse_rules_text(rules))
    verdict = classifier.classify_packet(pkt(protocol=1, dport=None))
    assert verdict.rule == "icmp-only"
    assert verdict.action == "log"
    assert classifier.rule_hits["wrong-icmp-port"] == 0


def test_first_match_order():
    rules = """
    default_action: drop
    rules:
      - name: deny-ssh
        action: drop
        dst_port: 22
      - name: allow-all-tcp
        action: accept
        protocol: tcp
    """
    classifier = Classifier(parse_rules_text(rules))
    ssh = classifier.classify_packet(pkt(protocol=6, dport=22))
    web = classifier.classify_packet(pkt(protocol=6, dport=80))
    udp = classifier.classify_packet(pkt(protocol=17, dport=53))
    assert (ssh.action, ssh.rule) == ("drop", "deny-ssh")
    assert (web.action, web.rule) == ("accept", "allow-all-tcp")
    assert (udp.action, udp.rule) == ("drop", None)
    assert classifier.summary() == {
        "packets": 3,
        "default_action": "drop",
        "default_hits": 1,
        "rules": [
            {"name": "deny-ssh", "action": "drop", "hits": 1},
            {"name": "allow-all-tcp", "action": "accept", "hits": 1},
        ],
    }


def test_default_action_and_zero_hit_rules_reported():
    rules = "default_action: mark\nrules:\n  - {name: never, action: accept, dst_port: 1}\n"
    verdict, classifier = classify_one(rules, pkt(protocol=6, dport=80))
    assert verdict.action == "mark"
    assert verdict.rule is None
    assert classifier.summary()["rules"] == [
        {"name": "never", "action": "accept", "hits": 0}
    ]
    assert classifier.default_hits == 1


def test_unparsed_packets_never_match_rules():
    rules = "default_action: drop\nrules:\n  - {name: catch-all, action: accept}\n"
    verdict, classifier = classify_one(rules, pkt(parsed=False))
    assert (verdict.action, verdict.rule) == ("drop", None)
    assert classifier.rule_hits["catch-all"] == 0
    assert classifier.default_hits == 1


def test_non_first_fragment_matches_protocol_only_rules():
    rules = """
    default_action: drop
    rules:
      - name: tcp-any-port
        action: log
        protocol: tcp
      - name: tcp-port-80
        action: accept
        protocol: tcp
        dst_port: 80
    """
    fragment = pkt(protocol=6, sport=None, dport=None, flags=None)
    verdict, classifier = classify_one(rules, fragment)
    assert verdict.rule == "tcp-any-port"
    assert verdict.action == "log"
    assert classifier.rule_hits["tcp-port-80"] == 0


def test_classify_stream_accumulates_counters():
    rules = "default_action: drop\nrules:\n  - {name: allow-udp, action: accept, protocol: udp}\n"
    classifier = Classifier(parse_rules_text(rules))
    verdicts = list(
        classifier.classify(
            [pkt(protocol=17, index=0), pkt(protocol=6, index=1), pkt(protocol=17, index=2)]
        )
    )
    assert [v.action for v in verdicts] == ["accept", "drop", "accept"]
    assert [v.index for v in verdicts] == [0, 1, 2]
    assert classifier.total == 3
    assert classifier.rule_hits["allow-udp"] == 2
    assert classifier.default_hits == 1
