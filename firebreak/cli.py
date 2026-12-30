"""Command-line interface for Firebreak."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any, Sequence

from . import __version__
from .classifier import Classifier, Verdict
from .packet import Packet, protocol_name
from .pcap import PcapError, iter_pcap_file
from .rules import RuleError, load_rules_file


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="firebreak",
        description="Firebreak: GPU-accelerated firewall/IDS fast path tools",
    )
    parser.add_argument(
        "--version", action="version", version=f"firebreak {__version__}"
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    pcap_parser = subparsers.add_parser(
        "pcap",
        help="replay a classic pcap through the CPU reference classifier",
    )
    pcap_parser.add_argument(
        "--rules", "-r", required=True, metavar="FILE", help="YAML rules file"
    )
    pcap_parser.add_argument(
        "--json",
        action="store_true",
        help="emit one JSON document with verdicts and counters",
    )
    pcap_parser.add_argument("pcap", metavar="PCAP", help="classic pcap file to replay")
    return parser


def _endpoint(ip_text: str | None, port: int | None) -> str:
    if ip_text is None:
        return "-"
    if port is not None:
        return f"{ip_text}:{port}"
    return ip_text


def format_verdict_text(verdict: Verdict) -> str:
    packet = verdict.packet
    proto = protocol_name(packet.protocol) if packet.parsed else "unparsed"
    src = _endpoint(packet.src_ip_text, packet.src_port)
    dst = _endpoint(packet.dst_ip_text, packet.dst_port)
    rule_label = verdict.rule if verdict.rule is not None else "default"
    return (
        f"{packet.index} {packet.timestamp_text} {proto} "
        f"{src} -> {dst} {verdict.action} {rule_label}"
    )


def verdict_to_dict(verdict: Verdict) -> dict[str, Any]:
    packet: Packet = verdict.packet
    return {
        "index": packet.index,
        "timestamp": packet.timestamp_text,
        "parsed": packet.parsed,
        "protocol": protocol_name(packet.protocol) if packet.parsed else "unparsed",
        "src": packet.src_ip_text,
        "src_port": packet.src_port,
        "dst": packet.dst_ip_text,
        "dst_port": packet.dst_port,
        "tcp_flags": packet.tcp_flags,
        "action": verdict.action,
        "rule": verdict.rule,
    }


def _run_pcap(args: argparse.Namespace) -> int:
    try:
        ruleset = load_rules_file(args.rules)
    except RuleError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"error: cannot read rules file {args.rules}: {exc}", file=sys.stderr)
        return 1

    try:
        packets = list(iter_pcap_file(args.pcap))
    except PcapError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"error: cannot read pcap file {args.pcap}: {exc}", file=sys.stderr)
        return 1

    classifier = Classifier(ruleset)
    verdicts = list(classifier.classify(packets))
    summary = classifier.summary()

    if args.json:
        document = {
            "packets": summary["packets"],
            "default_action": summary["default_action"],
            "default_hits": summary["default_hits"],
            "rules": summary["rules"],
            "verdicts": [verdict_to_dict(v) for v in verdicts],
        }
        json.dump(document, sys.stdout, indent=2)
        sys.stdout.write("\n")
        return 0

    for verdict in verdicts:
        print(format_verdict_text(verdict))
    if verdicts:
        print()
    print(f"Packets: {summary['packets']}")
    print(f"Default ({summary['default_action']}): {summary['default_hits']}")
    for rule in summary["rules"]:
        print(f"Rule {rule['name']} ({rule['action']}): {rule['hits']}")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "pcap":
        return _run_pcap(args)
    parser.error(f"unknown command {args.command!r}")
    return 2
