"""Tests for stage metric families in firebreak.telemetry."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from firebreak import __version__
from firebreak.alerts import AlertLog
from firebreak.cli import main
from firebreak.flowtable import FLOW_STATES, FlowTable
from firebreak.nat import NatTable, parse_nat_rules_text
from firebreak.packet import Packet
from firebreak.pcap import parse_frame
from firebreak.signatures import SignatureScanner, parse_signatures_text
from firebreak.streams import StreamScanner
from firebreak.telemetry import (
    BUILD_INFO_NAME,
    COUNTER,
    FLOW_STATE_METRIC_NAME,
    FLOW_TABLE_METRIC_SPECS,
    GAUGE,
    NAT_METRIC_SPECS,
    NAT_RULE_METRIC_NAME,
    SIGNATURE_ALERT_METRIC_NAME,
    SIGNATURE_MATCH_METRIC_NAME,
    SIGNATURE_METRIC_SPECS,
    STREAM_ALERT_METRIC_NAME,
    STREAM_MATCH_METRIC_NAME,
    STREAM_METRIC_SPECS,
    flow_table_metrics,
    nat_metrics,
    render_prometheus,
    signature_metrics,
    stream_metrics,
)
from tests import pcapgen

SYN = pcapgen.TCP_SYN
PSH_ACK = pcapgen.TCP_PSH | pcapgen.TCP_ACK

SIGNATURES = """
version: 1
signatures:
  - name: http-get
    content: "GET /"
    protocol: tcp
    dst_port: 80
    severity: high
    description: HTTP request line
  - name: ssh-banner
    regex: '^SSH-2\\.0-'
    protocol: tcp
    dst_port: 22
    severity: low
"""

NAT_RULES = """
version: 1
rules:
  - name: egress-pool
    action: snat
    src: 10.0.0.0/24
    protocol: tcp
    ports: 40000-40002
    to: 203.0.113.5
"""


def _tcp_frame(
    payload: bytes = b"",
    *,
    src: str = "10.0.0.1",
    dst: str = "10.0.0.2",
    sport: int = 1234,
    dport: int = 80,
    flags: int = PSH_ACK,
    seq: int = 1,
) -> bytes:
    return pcapgen.ethernet(
        pcapgen.ipv4(
            src,
            dst,
            6,
            pcapgen.tcp(sport, dport, flags=flags, seq=seq, payload=payload),
        )
    )


def _packet(
    frame: bytes, index: int = 0, ts: float = 1700000000.0
) -> Packet:
    sec = int(ts)
    frac = int(round((ts - sec) * 1_000_000))
    return parse_frame(frame, index=index, ts_sec=sec, ts_frac=frac)


def _stage_specs():
    return (
        (FLOW_TABLE_METRIC_SPECS, FLOW_STATE_METRIC_NAME),
        (NAT_METRIC_SPECS, NAT_RULE_METRIC_NAME),
        (
            SIGNATURE_METRIC_SPECS,
            SIGNATURE_MATCH_METRIC_NAME,
            SIGNATURE_ALERT_METRIC_NAME,
        ),
        (
            STREAM_METRIC_SPECS,
            STREAM_MATCH_METRIC_NAME,
            STREAM_ALERT_METRIC_NAME,
        ),
    )


def _by_name(samples):
    grouped = {}
    for sample in samples:
        grouped.setdefault(sample.name, []).append(sample)
    return grouped


def test_stage_metric_specs_names_and_kinds():
    seen_names = set()
    for specs, *extra_names in _stage_specs():
        keys = [spec[0] for spec in specs]
        assert len(keys) == len(set(keys))
        for key, name, kind, help_text in specs:
            assert name not in seen_names
            seen_names.add(name)
            assert kind in (COUNTER, GAUGE)
            assert (kind == COUNTER) == name.endswith("_total")
            assert help_text
            assert key
        for name in extra_names:
            assert name not in seen_names
            seen_names.add(name)
            assert name.startswith("firebreak_")


def test_flow_table_metrics_from_summary():
    table = FlowTable()
    table.process(_packet(_tcp_frame(flags=SYN, seq=100), index=0))
    body = b"GET / HTTP/1.1\r\nHost: example\r\n\r\n"
    table.process(
        _packet(_tcp_frame(payload=body, seq=101), index=1, ts=1700000001.0)
    )
    summary = table.summary()
    samples = flow_table_metrics(summary, version="9.9.9")
    assert render_prometheus(samples)
    grouped = _by_name(samples)

    packets = grouped["firebreak_flow_packets_total"]
    assert len(packets) == 1
    assert packets[0].value == 2
    assert packets[0].kind == COUNTER
    assert packets[0].labels == (("engine", "cpu-flow-table"),)
    assert grouped["firebreak_flow_created_total"][0].value == 1
    assert grouped["firebreak_flow_active"][0].kind == GAUGE
    assert grouped["firebreak_flow_active"][0].value == 1

    states = grouped[FLOW_STATE_METRIC_NAME]
    assert len(states) == len(FLOW_STATES)
    assert [sample.labels[1][1] for sample in states] == list(FLOW_STATES)
    assert sum(sample.value for sample in states) == 1
    assert states[0].labels == (
        ("engine", "cpu-flow-table"),
        ("state", FLOW_STATES[0]),
    )

    build_info = grouped[BUILD_INFO_NAME]
    assert len(build_info) == 1
    assert build_info[0].labels == (("version", "9.9.9"),)
    assert build_info[0].value == 1

    without_info = flow_table_metrics(summary, include_build_info=False)
    assert BUILD_INFO_NAME not in _by_name(without_info)
    assert len(without_info) == len(FLOW_TABLE_METRIC_SPECS) + len(FLOW_STATES)


def test_flow_table_metrics_default_version_and_validation():
    summary = FlowTable().summary()
    samples = flow_table_metrics(summary)
    build_info = _by_name(samples)[BUILD_INFO_NAME][0]
    assert build_info.labels == (("version", __version__),)

    broken = dict(summary)
    del broken["flows_closed"]
    with pytest.raises(ValueError, match="missing flow-table metrics"):
        flow_table_metrics(broken)

    bad_states = dict(summary)
    bad_states["active_states"] = []
    with pytest.raises(ValueError, match="active_states must be a mapping"):
        flow_table_metrics(bad_states)

    bad_value = dict(summary)
    bad_value["active_states"] = {"new": True}
    with pytest.raises(ValueError, match="must be a number"):
        flow_table_metrics(bad_value)

    string_value = dict(summary)
    string_value["packets"] = "3"
    with pytest.raises(ValueError, match="must be a number"):
        flow_table_metrics(string_value)


def test_nat_metrics_from_summary():
    ruleset = parse_nat_rules_text(NAT_RULES)
    table = NatTable(ruleset)
    frame = _tcp_frame(
        src="10.0.0.1",
        dst="203.0.113.9",
        sport=40000,
        dport=443,
        flags=SYN,
        seq=1,
    )
    table.process(_packet(frame, index=0))
    summary = table.summary()
    samples = nat_metrics(summary, version="1.2.3")
    assert render_prometheus(samples)
    grouped = _by_name(samples)

    packets = grouped["firebreak_nat_packets_total"]
    assert len(packets) == 1
    assert packets[0].value == 1
    assert packets[0].kind == COUNTER
    assert packets[0].labels == (("engine", "cpu-nat"),)
    assert grouped["firebreak_nat_translated_total"][0].value == 1
    assert grouped["firebreak_nat_forward_total"][0].value == 1
    assert grouped["firebreak_nat_mappings_created_total"][0].value == 1
    assert grouped["firebreak_nat_mappings_active"][0].kind == GAUGE
    assert grouped["firebreak_nat_mappings_active"][0].value == 1

    rules = grouped[NAT_RULE_METRIC_NAME]
    assert len(rules) == 1
    assert rules[0].value == 1
    assert rules[0].kind == COUNTER
    assert rules[0].labels == (
        ("engine", "cpu-nat"),
        ("rule", "egress-pool"),
        ("action", "snat"),
    )
    assert grouped[BUILD_INFO_NAME][0].labels == (("version", "1.2.3"),)

    without_info = nat_metrics(summary, include_build_info=False)
    assert BUILD_INFO_NAME not in _by_name(without_info)


def test_nat_metrics_validation():
    summary = NatTable(parse_nat_rules_text(NAT_RULES)).summary()
    broken = dict(summary)
    del broken["translated"]
    with pytest.raises(ValueError, match="missing NAT metrics"):
        nat_metrics(broken)

    bad_rules = dict(summary)
    bad_rules["rules"] = ["egress-pool"]
    with pytest.raises(ValueError, match="must be a mapping"):
        nat_metrics(bad_rules)

    missing_field = dict(summary)
    missing_field["rules"] = [{"name": "egress-pool", "action": "snat"}]
    with pytest.raises(ValueError, match="missing 'translations'"):
        nat_metrics(missing_field)

    bad_count = dict(summary)
    bad_count["rules"] = [
        {"name": "egress-pool", "action": "snat", "translations": "1"}
    ]
    with pytest.raises(ValueError, match="must be a number"):
        nat_metrics(bad_count)


def test_signature_metrics_from_summary():
    signatures = parse_signatures_text(SIGNATURES)
    scanner = SignatureScanner(signatures)
    body = b"GET /index.html HTTP/1.1\r\nHost: example\r\n\r\n"
    matches = scanner.scan_packet(_packet(_tcp_frame(payload=body), index=0))
    assert len(matches) == 1
    alert_log = AlertLog(signatures)
    alert_log.record_all(matches)
    summary = scanner.summary()
    samples = signature_metrics(
        summary, alerts=alert_log.summary(), version="2.0.0"
    )
    assert render_prometheus(samples)
    grouped = _by_name(samples)

    packets = grouped["firebreak_ids_packets_total"]
    assert len(packets) == 1
    assert packets[0].value == 1
    assert packets[0].labels == (("engine", "cpu-signatures"),)
    assert grouped["firebreak_ids_packets_with_matches_total"][0].value == 1
    assert grouped["firebreak_ids_matches_total"][0].value == 1

    sig_matches = grouped[SIGNATURE_MATCH_METRIC_NAME]
    assert [sample.labels for sample in sig_matches] == [
        (
            ("engine", "cpu-signatures"),
            ("signature", "http-get"),
            ("kind", "content"),
            ("severity", "high"),
        ),
        (
            ("engine", "cpu-signatures"),
            ("signature", "ssh-banner"),
            ("kind", "regex"),
            ("severity", "low"),
        ),
    ]
    assert [sample.value for sample in sig_matches] == [1, 0]

    alerts = grouped[SIGNATURE_ALERT_METRIC_NAME]
    assert len(alerts) == 5
    alert_values = {sample.labels[1][1]: sample.value for sample in alerts}
    assert alert_values["high"] == 1
    assert alert_values["low"] == 0
    assert sum(alert_values.values()) == 1
    assert grouped[BUILD_INFO_NAME][0].labels == (("version", "2.0.0"),)

    no_alerts = signature_metrics(summary, include_build_info=False)
    assert SIGNATURE_ALERT_METRIC_NAME not in _by_name(no_alerts)
    assert BUILD_INFO_NAME not in _by_name(no_alerts)


def test_signature_metrics_validation():
    summary = SignatureScanner(parse_signatures_text(SIGNATURES)).summary()
    broken = dict(summary)
    del broken["total_matches"]
    with pytest.raises(ValueError, match="missing signature metrics"):
        signature_metrics(broken)

    with pytest.raises(ValueError, match="missing signature alerts metric"):
        signature_metrics(summary, alerts={"alerts": 0})

    with pytest.raises(ValueError, match="alert severities must be a mapping"):
        signature_metrics(
            summary, alerts={"alerts": 0, "severities": []}
        )

    with pytest.raises(ValueError, match="must be a number"):
        signature_metrics(
            summary, alerts={"alerts": 1, "severities": {"high": "1"}}
        )

    bad_signatures = dict(summary)
    bad_signatures["signatures"] = [{"name": "x"}]
    with pytest.raises(ValueError, match="missing 'kind'"):
        signature_metrics(bad_signatures)


def test_stream_metrics_from_summary():
    signatures = parse_signatures_text(SIGNATURES)
    scanner = StreamScanner(signatures)
    body = b"GET /index.html HTTP/1.1\r\nHost: example\r\n\r\n"
    scanner.scan_packet(_packet(_tcp_frame(flags=SYN, seq=100), index=0))
    scanner.scan_packet(
        _packet(_tcp_frame(payload=body, seq=101), index=1, ts=1700000001.0)
    )
    matches = scanner.finish()
    assert len(matches) == 1
    alert_log = AlertLog(signatures)
    alert_log.record_all(matches)
    summary = scanner.summary()
    samples = stream_metrics(
        summary, alerts=alert_log.summary(), version="3.0.0"
    )
    assert render_prometheus(samples)
    grouped = _by_name(samples)

    packets = grouped["firebreak_stream_packets_total"]
    assert len(packets) == 1
    assert packets[0].value == 2
    assert packets[0].labels == (("engine", "cpu-stream-signatures"),)
    assert grouped["firebreak_stream_streams"][0].value == 1
    assert grouped["firebreak_stream_streams"][0].kind == GAUGE
    assert (
        grouped["firebreak_stream_reassembled_bytes_total"][0].value == len(body)
    )
    assert grouped["firebreak_stream_matches_total"][0].value == 1

    sig_matches = grouped[STREAM_MATCH_METRIC_NAME]
    assert len(sig_matches) == 2
    assert sig_matches[0].labels == (
        ("engine", "cpu-stream-signatures"),
        ("signature", "http-get"),
        ("kind", "content"),
        ("severity", "high"),
    )
    assert sig_matches[0].value == 1
    assert sig_matches[1].value == 0

    alerts = grouped[STREAM_ALERT_METRIC_NAME]
    assert len(alerts) == 5
    alert_values = {sample.labels[1][1]: sample.value for sample in alerts}
    assert alert_values["high"] == 1
    assert sum(alert_values.values()) == 1
    assert grouped[BUILD_INFO_NAME][0].labels == (("version", "3.0.0"),)

    no_alerts = stream_metrics(summary, include_build_info=False)
    assert STREAM_ALERT_METRIC_NAME not in _by_name(no_alerts)
    assert BUILD_INFO_NAME not in _by_name(no_alerts)


def test_stream_metrics_validation():
    summary = StreamScanner(parse_signatures_text(SIGNATURES)).summary()
    broken = dict(summary)
    del broken["reassembly"]
    with pytest.raises(ValueError, match="missing stream metrics"):
        stream_metrics(broken)

    nested = dict(summary)
    nested["reassembly"] = dict(summary["reassembly"])
    del nested["reassembly"]["payload_packets"]
    with pytest.raises(ValueError, match="reassembly.payload_packets"):
        stream_metrics(nested)

    bad_reassembly = dict(summary)
    bad_reassembly["reassembly"] = []
    with pytest.raises(ValueError, match="reassembly summary must be a mapping"):
        stream_metrics(bad_reassembly)


def _cli_fixtures(tmp_path: Path) -> dict[str, Path]:
    signatures = tmp_path / "signatures.yaml"
    signatures.write_text(SIGNATURES, encoding="utf-8")
    nat_rules = tmp_path / "nat.yaml"
    nat_rules.write_text(NAT_RULES, encoding="utf-8")
    body = b"GET /index.html HTTP/1.1\r\nHost: example\r\n\r\n"
    pcap_path = tmp_path / "trace.pcap"
    pcap_path.write_bytes(
        pcapgen.pcap(
            [
                (1700000000, 1, _tcp_frame(flags=SYN, seq=100)),
                (1700000000, 2, _tcp_frame(payload=body, seq=101)),
            ]
        )
    )
    nat_pcap = tmp_path / "nat.pcap"
    nat_pcap.write_bytes(
        pcapgen.pcap(
            [
                (
                    1700000000,
                    1,
                    _tcp_frame(
                        src="10.0.0.1",
                        dst="203.0.113.9",
                        sport=40000,
                        dport=443,
                        flags=SYN,
                        seq=1,
                    ),
                )
            ]
        )
    )
    return {
        "signatures": signatures,
        "nat": nat_rules,
        "pcap": pcap_path,
        "nat_pcap": nat_pcap,
    }


def _otlp_metric_names(path: Path) -> set[str]:
    body = json.loads(path.read_text(encoding="utf-8"))
    scope = body["resourceMetrics"][0]["scopeMetrics"][0]
    return {metric["name"] for metric in scope["metrics"]}


def test_stage_cli_flows_exports(tmp_path, capsys):
    fixtures = _cli_fixtures(tmp_path)
    prom = tmp_path / "flows.prom"
    dashboard = tmp_path / "flows.html"
    otlp = tmp_path / "flows.otlp.json"
    rc = main(
        [
            "flows",
            "--json",
            "--prometheus",
            str(prom),
            "--dashboard",
            str(dashboard),
            "--otlp-file",
            str(otlp),
            str(fixtures["pcap"]),
        ]
    )
    assert rc == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    document = json.loads(captured.out)
    assert document["engine"] == "cpu-flow-table"
    assert document["packets"] == 2

    text = prom.read_text(encoding="utf-8")
    assert 'firebreak_flow_packets_total{engine="cpu-flow-table"} 2' in text
    assert (
        'firebreak_flow_state_active{engine="cpu-flow-table",state="established"}'
        in text
    )
    assert 'firebreak_build_info{version="' in text
    page = dashboard.read_text(encoding="utf-8")
    assert "<html" in page
    assert "firebreak_flow_active" in page
    names = _otlp_metric_names(otlp)
    assert "firebreak_flow_packets_total" in names
    assert "firebreak_flow_state_active" in names


def test_stage_cli_nat_exports(tmp_path, capsys):
    fixtures = _cli_fixtures(tmp_path)
    prom = tmp_path / "nat.prom"
    rc = main(
        [
            "nat",
            "--nat",
            str(fixtures["nat"]),
            "--prometheus",
            str(prom),
            str(fixtures["nat_pcap"]),
        ]
    )
    assert rc == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    assert "Packets: 1" in captured.out
    text = prom.read_text(encoding="utf-8")
    assert 'firebreak_nat_packets_total{engine="cpu-nat"} 1' in text
    assert (
        'firebreak_nat_rule_translations_total{engine="cpu-nat",'
        'rule="egress-pool",action="snat"} 1'
    ) in text


def test_stage_cli_scan_exports(tmp_path, capsys):
    fixtures = _cli_fixtures(tmp_path)
    prom = tmp_path / "scan.prom"
    otlp = tmp_path / "scan.otlp.json"
    rc = main(
        [
            "scan",
            "--signatures",
            str(fixtures["signatures"]),
            "--prometheus",
            str(prom),
            "--otlp-file",
            str(otlp),
            str(fixtures["pcap"]),
        ]
    )
    assert rc == 0
    capsys.readouterr()
    text = prom.read_text(encoding="utf-8")
    assert 'firebreak_ids_packets_total{engine="cpu-signatures"} 2' in text
    assert (
        'firebreak_ids_signature_matches_total{engine="cpu-signatures",'
        'signature="http-get",kind="content",severity="high"} 1'
    ) in text
    assert (
        'firebreak_ids_alerts_total{engine="cpu-signatures",severity="high"} 1'
    ) in text
    names = _otlp_metric_names(otlp)
    assert "firebreak_ids_matches_total" in names
    assert "firebreak_ids_alerts_total" in names


def test_stage_cli_stream_scan_exports(tmp_path, capsys):
    fixtures = _cli_fixtures(tmp_path)
    prom = tmp_path / "stream.prom"
    dashboard = tmp_path / "stream.html"
    rc = main(
        [
            "stream-scan",
            "--signatures",
            str(fixtures["signatures"]),
            "--prometheus",
            str(prom),
            "--dashboard",
            str(dashboard),
            str(fixtures["pcap"]),
        ]
    )
    assert rc == 0
    capsys.readouterr()
    text = prom.read_text(encoding="utf-8")
    assert (
        'firebreak_stream_packets_total{engine="cpu-stream-signatures"} 2'
        in text
    )
    assert 'firebreak_stream_streams{engine="cpu-stream-signatures"} 1' in text
    assert (
        'firebreak_stream_signature_matches_total{engine="cpu-stream-signatures",'
        'signature="http-get",kind="content",severity="high"} 1'
    ) in text
    assert (
        'firebreak_stream_alerts_total{engine="cpu-stream-signatures",'
        'severity="high"} 1'
    ) in text
    page = dashboard.read_text(encoding="utf-8")
    assert "firebreak_stream_reassembled_bytes_total" in page


def test_stage_cli_export_errors(tmp_path, capsys):
    fixtures = _cli_fixtures(tmp_path)
    missing_dir = tmp_path / "missing"
    cases = (
        ("--prometheus", "m.prom", "error: cannot write metrics file"),
        ("--dashboard", "d.html", "error: cannot write dashboard file"),
        ("--otlp-file", "o.json", "error: cannot write OTLP file"),
    )
    for flag, filename, message in cases:
        rc = main(
            [
                "flows",
                flag,
                str(missing_dir / filename),
                str(fixtures["pcap"]),
            ]
        )
        captured = capsys.readouterr()
        assert rc == 1
        assert captured.out == ""
        assert message in captured.err
