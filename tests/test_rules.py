"""Rule parser and validator tests."""

from __future__ import annotations

import ipaddress
import re

import pytest

from firebreak.rules import PortRange, RuleError, load_rules_file, parse_rules_text

VALID_RULES = """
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
  - name: catch-all-log
    action: log
"""


def test_parse_valid_rules():
    ruleset = parse_rules_text(VALID_RULES)
    assert ruleset.version == 1
    assert ruleset.default_action == "drop"
    assert ruleset.rule_names() == ("allow-web", "catch-all-log")

    rule = ruleset.rules[0]
    assert rule.action == "accept"
    assert rule.src.network == int(ipaddress.IPv4Address("10.0.0.0"))
    assert rule.src.mask == int(ipaddress.IPv4Address("255.0.0.0"))
    assert rule.src.prefixlen == 8
    assert rule.src.text == "10.0.0.0/8"
    assert rule.dst.prefixlen == 32
    assert rule.protocol == 6
    assert rule.src_port == PortRange(1024, 65535)
    assert rule.dst_port == PortRange(443, 443)
    assert rule.tcp_flags == 0x12

    wildcard = ruleset.rules[1]
    assert wildcard.action == "log"
    assert wildcard.src is None
    assert wildcard.dst is None
    assert wildcard.protocol is None
    assert wildcard.src_port is None
    assert wildcard.dst_port is None
    assert wildcard.tcp_flags is None


def test_minimal_rules_and_empty_rules():
    ruleset = parse_rules_text("default_action: accept\nrules: []\n")
    assert ruleset.default_action == "accept"
    assert ruleset.rules == ()

    no_rules = parse_rules_text("default_action: drop\n")
    assert no_rules.rules == ()


def test_bare_ip_and_host_bits_are_normalized():
    ruleset = parse_rules_text(
        """
        default_action: drop
        rules:
          - name: bare
            action: accept
            src: 192.168.1.7
          - name: host-bits
            action: accept
            dst: 10.1.2.3/24
        """
    )
    bare, host_bits = ruleset.rules
    assert bare.src.prefixlen == 32
    assert bare.src.text == "192.168.1.7/32"
    assert host_bits.dst.prefixlen == 24
    assert host_bits.dst.network == int(ipaddress.IPv4Address("10.1.2.0"))
    assert host_bits.dst.text == "10.1.2.0/24"


def test_protocol_and_flag_syntax_variants():
    ruleset = parse_rules_text(
        """
        default_action: drop
        rules:
          - name: any-proto
            action: accept
            protocol: any
          - name: numeric-proto
            action: accept
            protocol: 17
          - name: string-proto
            action: accept
            protocol: "6"
          - name: list-flags
            action: accept
            tcp_flags: [SYN, ack]
          - name: separated-flags
            action: accept
            tcp_flags: "s|a"
          - name: string-port
            action: accept
            dst_port: "8080"
        """
    )
    rules = {rule.name: rule for rule in ruleset.rules}
    assert rules["any-proto"].protocol is None
    assert rules["numeric-proto"].protocol == 17
    assert rules["string-proto"].protocol == 6
    assert rules["list-flags"].tcp_flags == 0x12
    assert rules["separated-flags"].tcp_flags == 0x12
    assert rules["string-port"].dst_port == PortRange(8080, 8080)


@pytest.mark.parametrize(
    ("text", "match"),
    [
        ("", "top level must be a mapping"),
        ("- a\n- b\n", "top level must be a mapping"),
        ("default_action: drop\nfoo: 1\n", "unknown top-level key(s): foo"),
        ("rules: []\n", "missing required top-level key 'default_action'"),
        ("default_action: ACCEPT\n", "default_action must be one of"),
        ("version: 2\ndefault_action: drop\n", "unsupported rule format version"),
        ("version: '1'\ndefault_action: drop\n", "unsupported rule format version"),
        ("default_action: drop\nrules: not-a-list\n", "'rules' must be a list"),
        ("default_action: drop\nrules: [1]\n", "rules[0] must be a mapping"),
        (
            "default_action: drop\nrules:\n  - {name: a, action: accept, priority: 1}\n",
            "unknown key(s): priority",
        ),
        ("default_action: drop\nrules:\n  - {action: accept}\n", "non-empty string 'name'"),
        (
            "default_action: drop\nrules:\n  - {name: '  ', action: accept}\n",
            "non-empty string 'name'",
        ),
        ("default_action: drop\nrules:\n  - {name: a}\n", "'action' must be one of"),
        (
            "default_action: drop\nrules:\n  - {name: a, action: reject}\n",
            "'action' must be one of",
        ),
        (
            "default_action: drop\nrules:\n"
            "  - {name: a, action: accept}\n"
            "  - {name: a, action: drop}\n",
            "duplicate rule name 'a'",
        ),
        (
            "default_action: drop\nrules:\n  - {name: a, action: accept, src: 10.0.0.0/33}\n",
            "invalid src CIDR",
        ),
        (
            "default_action: drop\nrules:\n  - {name: a, action: accept, src: nope}\n",
            "invalid src CIDR",
        ),
        (
            "default_action: drop\nrules:\n  - {name: a, action: accept, dst: '::/0'}\n",
            "dst must be IPv4",
        ),
        (
            "default_action: drop\nrules:\n  - {name: a, action: accept, src: 123}\n",
            "src must be an IPv4 address or CIDR string",
        ),
        (
            "default_action: drop\nrules:\n  - {name: a, action: accept, dst_port: 65536}\n",
            "out of range 0-65535",
        ),
        (
            "default_action: drop\nrules:\n  - {name: a, action: accept, src_port: -1}\n",
            "out of range 0-65535",
        ),
        (
            "default_action: drop\nrules:\n  - {name: a, action: accept, src_port: true}\n",
            "must be an integer port or 'LOW-HIGH' range",
        ),
        (
            "default_action: drop\nrules:\n  - {name: a, action: accept, dst_port: 80-70}\n",
            "low port greater than high port",
        ),
        (
            "default_action: drop\nrules:\n  - {name: a, action: accept, dst_port: abc}\n",
            "must be an integer port or 'LOW-HIGH' range",
        ),
        (
            "default_action: drop\nrules:\n  - {name: a, action: accept, dst_port: 1-2-3}\n",
            "must be an integer port or 'LOW-HIGH' range",
        ),
        (
            "default_action: drop\nrules:\n  - {name: a, action: accept, protocol: sctp}\n",
            "protocol must be a name",
        ),
        (
            "default_action: drop\nrules:\n  - {name: a, action: accept, protocol: 256}\n",
            "out of range 0-255",
        ),
        (
            "default_action: drop\nrules:\n  - {name: a, action: accept, protocol: true}\n",
            "protocol must be a name",
        ),
        (
            "default_action: drop\nrules:\n  - {name: a, action: accept, tcp_flags: syn+bogus}\n",
            "unknown TCP flag 'bogus'",
        ),
        (
            "default_action: drop\nrules:\n  - {name: a, action: accept, tcp_flags: ''}\n",
            "must name at least one TCP flag",
        ),
        (
            "default_action: drop\nrules:\n  - {name: a, action: accept, tcp_flags: 3}\n",
            "tcp_flags must be a string or list",
        ),
        (
            "default_action: drop\nrules:\n  - {name: a, action: accept, tcp_flags: [1]}\n",
            "tcp_flags list entries must be strings",
        ),
        ("default_action: [unclosed\n", "invalid YAML"),
    ],
)
def test_invalid_rules_rejected(text, match):
    with pytest.raises(RuleError, match=re.escape(match)):
        parse_rules_text(text)


def test_error_message_includes_source():
    with pytest.raises(RuleError, match=r"^my-rules\.yaml: missing required"):
        parse_rules_text("rules: []\n", source="my-rules.yaml")


def test_load_rules_file(tmp_path):
    path = tmp_path / "rules.yaml"
    path.write_text(VALID_RULES, encoding="utf-8")
    ruleset = load_rules_file(path)
    assert ruleset.rule_names() == ("allow-web", "catch-all-log")

    with pytest.raises(OSError):
        load_rules_file(tmp_path / "missing.yaml")
