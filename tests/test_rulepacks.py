"""Tests for rule packs (manifests, discovery, validation and CLI)."""

from __future__ import annotations

import json
import struct
from pathlib import Path

import pytest

from firebreak.classifier import Classifier
from firebreak.cli import main
from firebreak.pcap import parse_frame
from firebreak.rulepacks import (
    RulePackError,
    discover_rule_packs,
    find_rule_pack,
    load_rule_pack,
    pack_directories,
    rule_pack_to_dict,
    validate_rule_packs,
)
from firebreak.signatures import SignatureScanner
from tests import pcapgen

REPO_ROOT = Path(__file__).resolve().parents[1]
EXAMPLE_PACKS = REPO_ROOT / "examples" / "rulepacks"

RULES = """
version: 1
default_action: drop
rules:
  - name: allow-web
    action: accept
    protocol: tcp
    dst_port: 80
"""

SIGNATURES = """
version: 1
signatures:
  - name: http-get
    content: "GET /"
    protocol: tcp
    dst_port: 80
    severity: low
"""


def _write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _make_pack(
    root: Path,
    dirname: str = "sample",
    manifest: str | None = None,
    *,
    manifest_name: str = "pack.yaml",
) -> Path:
    pack_dir = root / dirname
    if manifest is None:
        manifest = (
            "version: 1\n"
            "name: sample\n"
            "description: Sample pack.\n"
            "rules: rules.yaml\n"
            "signatures: signatures.yaml\n"
        )
    _write(pack_dir / manifest_name, manifest)
    _write(pack_dir / "rules.yaml", RULES)
    _write(pack_dir / "signatures.yaml", SIGNATURES)
    return pack_dir


def _dns_query(labels: list[bytes], *, qtype: int = 1, qclass: int = 1) -> bytes:
    header = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    qname = b"".join(bytes([len(label)]) + label for label in labels) + b"\x00"
    return header + qname + struct.pack("!HH", qtype, qclass)


def _tcp_payload(src: str, dst: str, sport: int, dport: int, payload: bytes) -> bytes:
    segment = pcapgen.tcp(
        sport,
        dport,
        flags=pcapgen.TCP_PSH | pcapgen.TCP_ACK,
        payload=payload,
    )
    return pcapgen.ethernet(pcapgen.ipv4(src, dst, 6, segment))


def _udp_payload(src: str, dst: str, sport: int, dport: int, payload: bytes) -> bytes:
    return pcapgen.ethernet(
        pcapgen.ipv4(src, dst, 17, pcapgen.udp(sport, dport, payload))
    )


def test_example_packs_discover_and_validate():
    packs = discover_rule_packs(EXAMPLE_PACKS)
    assert [pack.name for pack in packs] == ["dns-guard", "web-baseline"]
    by_name = {pack.name: pack for pack in packs}
    web = by_name["web-baseline"]
    assert web.version == 1
    assert web.rules_file == "rules.yaml"
    assert web.signatures_file == "signatures.yaml"
    assert web.rule_count == 3
    assert web.signature_count == 3
    assert web.default_action == "drop"
    assert web.ruleset is not None
    assert web.signatures is not None
    dns = by_name["dns-guard"]
    assert dns.rule_count == 3
    assert dns.signature_count == 2
    results = validate_rule_packs(EXAMPLE_PACKS)
    assert [result.name for result in results] == ["dns-guard", "web-baseline"]
    assert all(result.valid for result in results)
    assert find_rule_pack(EXAMPLE_PACKS, "web-baseline").name == "web-baseline"


def test_web_pack_rules_and_signatures_replay():
    pack = find_rule_pack(EXAMPLE_PACKS, "web-baseline")
    frames = [
        _tcp_payload(
            "10.0.0.5",
            "10.0.0.10",
            40000,
            80,
            b"GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n",
        ),
        _tcp_payload(
            "10.0.0.5",
            "10.0.0.10",
            40001,
            80,
            b"GET /search?q=x' UNION SELECT password FROM users",
        ),
        pcapgen.ethernet(pcapgen.ipv4("10.0.0.5", "10.0.0.10", 1, pcapgen.icmp())),
        _tcp_payload(
            "10.0.0.5", "10.0.0.10", 40002, 80, b"GET /../secret HTTP/1.1\r\n\r\n"
        ),
        _udp_payload("10.0.0.5", "10.0.0.10", 5000, 53, b"plain udp"),
    ]
    packets = [parse_frame(frame, index=index) for index, frame in enumerate(frames)]
    classifier = Classifier(pack.ruleset)
    verdicts = list(classifier.classify(packets))
    assert [(v.action, v.rule) for v in verdicts] == [
        ("accept", "allow-http"),
        ("accept", "allow-http"),
        ("log", "log-icmp"),
        ("accept", "allow-http"),
        ("drop", None),
    ]
    scanner = SignatureScanner(pack.signatures)
    assert [m.signature for m in scanner.scan_packet(packets[0])] == [
        "http-get-request"
    ]
    assert [m.signature for m in scanner.scan_packet(packets[1])] == [
        "http-get-request",
        "sql-injection-union-select",
    ]
    assert scanner.scan_packet(packets[2]) == []
    assert [m.signature for m in scanner.scan_packet(packets[3])] == [
        "http-get-request",
        "path-traversal",
    ]
    assert scanner.scan_packet(packets[4]) == []


def test_dns_pack_rules_and_signatures_replay():
    pack = find_rule_pack(EXAMPLE_PACKS, "dns-guard")
    long_query = _dns_query([b"a" * 40, b"example", b"com"])
    normal_query = _dns_query([b"www", b"example", b"com"])
    version_query = _dns_query([b"version", b"bind"], qtype=0x0010, qclass=0x0003)
    frames = [
        _udp_payload("10.0.0.5", "10.0.0.53", 40000, 53, long_query),
        _udp_payload("10.0.0.5", "10.0.0.53", 40001, 53, normal_query),
        _udp_payload("10.0.0.5", "10.0.0.53", 40002, 53, version_query),
        _udp_payload("10.0.0.53", "10.0.0.5", 53, 40000, normal_query),
        pcapgen.ethernet(
            pcapgen.ipv4("10.0.0.5", "10.0.0.53", 6, pcapgen.tcp(40003, 53))
        ),
    ]
    packets = [parse_frame(frame, index=index) for index, frame in enumerate(frames)]
    classifier = Classifier(pack.ruleset)
    verdicts = list(classifier.classify(packets))
    assert [(v.action, v.rule) for v in verdicts] == [
        ("accept", "allow-dns-queries"),
        ("accept", "allow-dns-queries"),
        ("accept", "allow-dns-queries"),
        ("accept", "allow-dns-answers"),
        ("log", "log-dns-tcp"),
    ]
    scanner = SignatureScanner(pack.signatures)
    assert [m.signature for m in scanner.scan_packet(packets[0])] == [
        "dns-long-label"
    ]
    assert scanner.scan_packet(packets[1]) == []
    assert [m.signature for m in scanner.scan_packet(packets[2])] == [
        "dns-version-bind"
    ]
    assert scanner.scan_packet(packets[3]) == []
    assert scanner.scan_packet(packets[4]) == []


def test_cli_rulepack_list_text(capsys):
    rc = main(["rulepack", "list", "--packs", str(EXAMPLE_PACKS)])
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    lines = captured.out.splitlines()
    assert lines[0] == f"Rule packs: {EXAMPLE_PACKS} (2 found)"
    assert lines[1].startswith("  dns-guard v1: 3 rules, 2 signatures")
    assert lines[2].startswith("  web-baseline v1: 3 rules, 3 signatures")


def test_cli_rulepack_list_json(capsys):
    rc = main(["rulepack", "list", "--packs", str(EXAMPLE_PACKS), "--json"])
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    doc = json.loads(captured.out)
    assert doc["packs_dir"] == str(EXAMPLE_PACKS)
    assert doc["count"] == 2
    assert [pack["name"] for pack in doc["packs"]] == ["dns-guard", "web-baseline"]
    web = doc["packs"][1]
    assert web["version"] == 1
    assert web["default_action"] == "drop"
    assert web["rule_count"] == 3
    assert web["signature_count"] == 3
    assert web["rules"] == [
        {"name": "allow-http", "action": "accept"},
        {"name": "allow-https", "action": "accept"},
        {"name": "log-icmp", "action": "log"},
    ]
    assert [sig["name"] for sig in web["signatures"]] == [
        "http-get-request",
        "sql-injection-union-select",
        "path-traversal",
    ]
    assert web["signatures"][0] == {
        "name": "http-get-request",
        "kind": "content",
        "severity": "info",
    }


def test_cli_rulepack_show_text(capsys):
    rc = main(["rulepack", "show", "web-baseline", "--packs", str(EXAMPLE_PACKS)])
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    lines = captured.out.splitlines()
    assert lines[0] == "Pack: web-baseline v1"
    assert lines[1].startswith("Description: Allow HTTP/HTTPS")
    assert lines[2] == f"Path: {EXAMPLE_PACKS / 'web-baseline'}"
    assert lines[3] == "Rules: rules.yaml (3 rules, default drop)"
    assert lines[4:7] == [
        "  allow-http (accept)",
        "  allow-https (accept)",
        "  log-icmp (log)",
    ]
    assert lines[7] == "Signatures: signatures.yaml (3 signatures)"
    assert lines[8] == "  http-get-request (content, severity=info)"


def test_cli_rulepack_show_json(capsys):
    rc = main(
        ["rulepack", "show", "dns-guard", "--packs", str(EXAMPLE_PACKS), "--json"]
    )
    captured = capsys.readouterr()
    assert rc == 0
    doc = json.loads(captured.out)
    assert doc["name"] == "dns-guard"
    assert doc["rules_file"] == "rules.yaml"
    assert doc["signatures_file"] == "signatures.yaml"
    assert [rule["name"] for rule in doc["rules"]] == [
        "allow-dns-queries",
        "allow-dns-answers",
        "log-dns-tcp",
    ]


def test_cli_rulepack_validate_text_and_json(capsys):
    rc = main(["rulepack", "validate", "--packs", str(EXAMPLE_PACKS)])
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    assert captured.out.splitlines() == [
        f"Validated 2 rule packs in {EXAMPLE_PACKS}",
        "  dns-guard v1: 3 rules, 2 signatures",
        "  web-baseline v1: 3 rules, 3 signatures",
    ]
    rc = main(["rulepack", "validate", "--packs", str(EXAMPLE_PACKS), "--json"])
    captured = capsys.readouterr()
    assert rc == 0
    doc = json.loads(captured.out)
    assert doc["packs_dir"] == str(EXAMPLE_PACKS)
    assert doc["valid"] is True
    assert doc["validated"] == 2
    assert [pack["name"] for pack in doc["packs"]] == ["dns-guard", "web-baseline"]


def test_cli_rulepack_show_unknown_pack(tmp_path, capsys):
    _make_pack(tmp_path)
    rc = main(["rulepack", "show", "nope", "--packs", str(tmp_path)])
    captured = capsys.readouterr()
    assert rc == 2
    assert captured.out == ""
    assert "unknown rule pack 'nope'" in captured.err
    assert "available: sample" in captured.err


def test_cli_rulepack_list_missing_directory(tmp_path, capsys):
    missing = tmp_path / "missing"
    rc = main(["rulepack", "list", "--packs", str(missing)])
    captured = capsys.readouterr()
    assert rc == 1
    assert captured.out == ""
    assert "cannot read rule packs directory" in captured.err


def test_cli_rulepack_validate_reports_all_failures(tmp_path, capsys):
    _make_pack(tmp_path, "good", manifest="name: good\nrules: rules.yaml\n")
    _make_pack(tmp_path, "bad", manifest="name: Bad Name\nrules: rules.yaml\n")
    rc = main(["rulepack", "validate", "--packs", str(tmp_path)])
    captured = capsys.readouterr()
    assert rc == 2
    assert captured.out == ""
    assert captured.err.count("error:") == 1
    assert "Bad Name" in captured.err


def test_cli_rulepack_show_signatures_only(tmp_path, capsys):
    pack_dir = _make_pack(
        tmp_path,
        manifest="name: sig-only\nsignatures: signatures.yaml\n",
    )
    rc = main(["rulepack", "show", "sig-only", "--packs", str(tmp_path)])
    captured = capsys.readouterr()
    assert rc == 0
    lines = captured.out.splitlines()
    assert "Rules: none" in lines
    assert "Signatures: signatures.yaml (1 signatures)" in lines
    assert f"Path: {pack_dir}" in lines


@pytest.mark.parametrize(
    ("manifest", "needle"),
    [
        ("name: [", "invalid YAML"),
        ("- just\n- a list\n", "top level must be a mapping"),
        (
            "name: sample\nunknown: 1\nrules: rules.yaml\n",
            "unknown top-level key(s): unknown",
        ),
        (
            "version: 2\nname: sample\nrules: rules.yaml\n",
            "unsupported rule pack version",
        ),
        (
            "version: true\nname: sample\nrules: rules.yaml\n",
            "unsupported rule pack version",
        ),
        ("version: 1\nrules: rules.yaml\n", "missing required top-level key 'name'"),
        ("name: \"  \"\nrules: rules.yaml\n", "name must be a non-empty string"),
        (
            "name: Sample\nrules: rules.yaml\n",
            "must contain only lowercase letters",
        ),
        (
            "name: sample\ndescription: 3\nrules: rules.yaml\n",
            "description must be a string",
        ),
        ("name: sample\n", "at least one of 'rules' or 'signatures' is required"),
        (
            "name: sample\nrules: \"\"\n",
            "rules must be a non-empty relative path",
        ),
        (
            "name: sample\nrules: ../rules.yaml\n",
            "must not contain '..'",
        ),
    ],
)
def test_manifest_validation_errors(tmp_path, manifest, needle):
    pack_dir = _make_pack(tmp_path, manifest=manifest)
    with pytest.raises(RulePackError) as excinfo:
        load_rule_pack(pack_dir)
    assert needle in str(excinfo.value)


def test_manifest_rejects_absolute_path(tmp_path):
    absolute = (tmp_path / "elsewhere" / "rules.yaml").resolve()
    manifest = f"name: sample\nrules: \"{absolute.as_posix()}\"\n"
    pack_dir = _make_pack(tmp_path, manifest=manifest)
    with pytest.raises(RulePackError) as excinfo:
        load_rule_pack(pack_dir)
    assert "must be relative to the pack directory" in str(excinfo.value)


def test_missing_rules_file_is_pack_error(tmp_path):
    pack_dir = _make_pack(
        tmp_path, manifest="name: sample\nrules: missing.yaml\n"
    )
    with pytest.raises(RulePackError) as excinfo:
        load_rule_pack(pack_dir)
    assert "cannot read rules file 'missing.yaml'" in str(excinfo.value)


def test_invalid_rules_and_signatures_are_pack_errors(tmp_path):
    pack_dir = _make_pack(tmp_path, manifest="name: sample\nrules: rules.yaml\n")
    _write(pack_dir / "rules.yaml", "default_action: maybe\n")
    with pytest.raises(RulePackError) as excinfo:
        load_rule_pack(pack_dir)
    assert "invalid rules file" in str(excinfo.value)

    pack_dir = _make_pack(
        tmp_path, "sigs", manifest="name: sigs\nsignatures: signatures.yaml\n"
    )
    _write(
        pack_dir / "signatures.yaml",
        "signatures:\n  - name: bad\n    hex: zz\n",
    )
    with pytest.raises(RulePackError) as excinfo:
        load_rule_pack(pack_dir)
    assert "invalid signatures file" in str(excinfo.value)


def test_signatures_only_pack_and_pack_yml(tmp_path):
    manifest = (
        "version: 1\n"
        "name: sig-only\n"
        "description: Sigs only.\n"
        "signatures: signatures.yaml\n"
    )
    pack_dir = _make_pack(tmp_path, manifest=manifest, manifest_name="pack.yml")
    pack = load_rule_pack(pack_dir)
    assert pack.name == "sig-only"
    assert pack.description == "Sigs only."
    assert pack.ruleset is None
    assert pack.rule_count == 0
    assert pack.default_action is None
    assert pack.rules_file is None
    assert pack.signatures_file == "signatures.yaml"
    assert pack.signature_count == 1
    summary = rule_pack_to_dict(pack)
    assert summary["rules"] == []
    assert summary["default_action"] is None
    assert summary["signatures"] == [
        {"name": "http-get", "kind": "content", "severity": "low"}
    ]


def test_nested_relative_pack_paths(tmp_path):
    pack_dir = _make_pack(
        tmp_path, manifest="name: nested\nrules: rules/rules.yaml\n"
    )
    _write(pack_dir / "rules" / "rules.yaml", RULES)
    pack = load_rule_pack(pack_dir)
    assert pack.rules_file == "rules/rules.yaml"
    assert pack.rule_count == 1


def test_discovery_skips_non_pack_entries(tmp_path):
    _make_pack(tmp_path, "one", manifest="name: one\nrules: rules.yaml\n")
    (tmp_path / "empty").mkdir()
    _write(tmp_path / "notes.txt", "hello\n")
    assert pack_directories(tmp_path) == (tmp_path / "one",)
    packs = discover_rule_packs(tmp_path)
    assert [pack.name for pack in packs] == ["one"]


def test_duplicate_pack_names_rejected(tmp_path):
    _make_pack(tmp_path, "first", manifest="name: shared\nrules: rules.yaml\n")
    _make_pack(tmp_path, "second", manifest="name: shared\nrules: rules.yaml\n")
    with pytest.raises(RulePackError) as excinfo:
        discover_rule_packs(tmp_path)
    assert "duplicate rule pack name 'shared'" in str(excinfo.value)
    results = validate_rule_packs(tmp_path)
    assert [result.valid for result in results] == [True, False]
    failed = results[1]
    assert failed.pack is None
    assert "duplicate rule pack name 'shared'" in (failed.error or "")


def test_validate_collects_errors(tmp_path):
    _make_pack(tmp_path, "good", manifest="name: good\nrules: rules.yaml\n")
    _make_pack(tmp_path, "bad", manifest="name: bad\nrules: missing.yaml\n")
    results = validate_rule_packs(tmp_path)
    assert [result.path.name for result in results] == ["bad", "good"]
    assert results[0].valid is False
    assert results[0].name is None
    assert "cannot read rules file 'missing.yaml'" in (results[0].error or "")
    assert results[1].valid is True
    assert results[1].pack is not None
    assert results[1].pack.name == "good"


def test_load_rule_pack_missing_directory_and_manifest(tmp_path):
    with pytest.raises(FileNotFoundError):
        load_rule_pack(tmp_path / "missing")
    with pytest.raises(FileNotFoundError):
        pack_directories(tmp_path / "missing")
    empty = tmp_path / "empty"
    empty.mkdir()
    with pytest.raises(RulePackError) as excinfo:
        load_rule_pack(empty)
    assert "missing pack.yaml manifest" in str(excinfo.value)
    stray_file = _write(tmp_path / "notes.txt", "hello\n")
    with pytest.raises(RulePackError) as excinfo:
        pack_directories(stray_file)
    assert "not a directory" in str(excinfo.value)
