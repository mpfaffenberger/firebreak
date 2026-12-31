"""Tests for the OTLP/HTTP JSON metrics exporter (firebreak.telemetry)."""

from __future__ import annotations

import argparse
import json
import math
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from firebreak import __version__
from firebreak.cli import _header_spec, _otlp_endpoint, main
from firebreak.livepath import CpuBatchClassifier, LivePath, run_live
from firebreak.pcap import RawFrame
from firebreak.rules import parse_rules_text
from firebreak.telemetry import (
    BUILD_INFO_NAME,
    COUNTER,
    GAUGE,
    GPU_INFO_NAME,
    OTLP_CONTENT_TYPE,
    OTLP_TEMPORALITY_CUMULATIVE,
    Metric,
    OtlpExportError,
    OtlpHttpExporter,
    live_path_metrics,
    otlp_metrics_request,
    render_otlp_json,
    validate_otlp_endpoint,
    write_otlp,
)
from tests import pcapgen

RULES = """
version: 1
default_action: drop
rules:
  - name: allow-web
    action: accept
    protocol: tcp
    dst_port: 80
  - name: dns-mark
    action: mark
    protocol: udp
    dst_port: 53
  - name: log-icmp
    action: log
    protocol: icmp
"""


def _raw_frame(data: bytes, index: int) -> RawFrame:
    return RawFrame(
        index=index,
        ts_sec=1700000000,
        ts_frac=index + 1,
        ts_resolution=1_000_000,
        orig_len=len(data),
        data=data,
    )


def _frames() -> list[RawFrame]:
    frames = [
        pcapgen.ethernet(
            pcapgen.ipv4("10.0.0.1", "10.0.0.2", 6, pcapgen.tcp(40000, 80))
        ),
        pcapgen.ethernet(
            pcapgen.ipv4("10.0.0.1", "10.0.0.2", 6, pcapgen.tcp(40000, 23))
        ),
        pcapgen.ethernet(
            pcapgen.ipv4("10.0.0.1", "10.0.0.2", 17, pcapgen.udp(5353, 53))
        ),
        pcapgen.ethernet(
            pcapgen.ipv4("10.0.0.1", "10.0.0.2", 1, pcapgen.icmp())
        ),
        pcapgen.ethernet(b"\x00" * 28, ethertype=0x0806),
    ]
    return [_raw_frame(data, index) for index, data in enumerate(frames)]


def _samples() -> list[Metric]:
    ruleset = parse_rules_text(RULES)
    path = LivePath(CpuBatchClassifier(ruleset))
    run_live(path, _frames(), batch_size=2)
    return live_path_metrics(path.metrics(), engine="cpu-live")


def _write_cli_fixtures(tmp_path: Path) -> tuple[Path, Path]:
    rules_path = tmp_path / "rules.yaml"
    rules_path.write_text(RULES, encoding="utf-8")
    frames = _frames()
    pcap_path = tmp_path / "sample.pcap"
    pcap_path.write_bytes(
        pcapgen.pcap([(f.ts_sec, f.ts_frac, f.data) for f in frames])
    )
    return rules_path, pcap_path


def _sample(
    name: str,
    value: int | float,
    kind: str = COUNTER,
    labels: tuple[tuple[str, str], ...] = (("engine", "cpu-live"),),
) -> Metric:
    return Metric(
        name=name,
        value=value,
        kind=kind,
        help_text="test metric",
        labels=labels,
    )


def _otlp_metrics(document: dict) -> dict[str, dict]:
    resource_metrics = document["resourceMetrics"][0]
    scope_metrics = resource_metrics["scopeMetrics"][0]
    return {entry["name"]: entry for entry in scope_metrics["metrics"]}


def _resource_attributes(document: dict) -> dict[str, str]:
    attributes = document["resourceMetrics"][0]["resource"]["attributes"]
    return {item["key"]: item["value"]["stringValue"] for item in attributes}


def _point_attributes(point: dict) -> dict[str, str]:
    return {
        item["key"]: item["value"]["stringValue"]
        for item in point["attributes"]
    }


def test_otlp_request_structure_for_live_path_metrics():
    samples = _samples()
    document = otlp_metrics_request(
        samples, time_unix_nano=1_700_000_000_000_000_000,
        start_time_unix_nano=1_699_999_999_000_000_000,
    )
    assert list(document) == ["resourceMetrics"]
    resource_metrics = document["resourceMetrics"][0]
    attrs = _resource_attributes(document)
    assert attrs["service.name"] == "firebreak"
    assert attrs["service.version"] == __version__
    scope = resource_metrics["scopeMetrics"][0]["scope"]
    assert scope == {"name": "firebreak.telemetry", "version": __version__}

    metrics = _otlp_metrics(document)
    assert len(metrics) == len({sample.name for sample in samples})
    assert metrics["firebreak_live_batches_total"]["sum"] == {
        "dataPoints": [
            {
                "attributes": [
                    {"key": "engine", "value": {"stringValue": "cpu-live"}}
                ],
                "timeUnixNano": "1700000000000000000",
                "startTimeUnixNano": "1699999999000000000",
                "asInt": "3",
            }
        ],
        "aggregationTemporality": OTLP_TEMPORALITY_CUMULATIVE,
        "isMonotonic": True,
    }
    packets = metrics["firebreak_live_packets_total"]["sum"]["dataPoints"][0]
    assert packets["asInt"] == "5"
    assert metrics["firebreak_live_packets_total"]["unit"] == "1"
    pending = metrics["firebreak_live_pending_batches"]
    assert "sum" not in pending
    point = pending["gauge"]["dataPoints"][0]
    assert point["asInt"] == "0"
    assert _point_attributes(point) == {"engine": "cpu-live"}
    assert point["timeUnixNano"] == "1700000000000000000"
    assert "startTimeUnixNano" not in point
    build_info = metrics[BUILD_INFO_NAME]["gauge"]["dataPoints"][0]
    assert _point_attributes(build_info) == {"version": __version__}
    assert GPU_INFO_NAME not in metrics


def test_otlp_request_defaults_time_and_groups_label_variants():
    samples = [
        _sample("firebreak_test_total", 1, labels=(("engine", "cpu"),)),
        _sample("firebreak_test_total", 4, labels=(("engine", "gpu"),)),
        _sample("firebreak_test_ratio", 0.25, kind=GAUGE, labels=()),
        _sample("firebreak_test_whole", 2.0, kind=GAUGE, labels=()),
    ]
    document = otlp_metrics_request(samples, time_unix_nano=123)
    metrics = _otlp_metrics(document)
    points = metrics["firebreak_test_total"]["sum"]["dataPoints"]
    assert [_point_attributes(point) for point in points] == [
        {"engine": "cpu"},
        {"engine": "gpu"},
    ]
    assert [point["asInt"] for point in points] == ["1", "4"]
    assert points[0]["startTimeUnixNano"] == "123"
    ratio = metrics["firebreak_test_ratio"]["gauge"]["dataPoints"][0]
    assert ratio["asDouble"] == 0.25
    assert "asInt" not in ratio
    whole = metrics["firebreak_test_whole"]["gauge"]["dataPoints"][0]
    assert whole["asInt"] == "2"


def test_otlp_request_service_and_resource_overrides():
    document = otlp_metrics_request(
        [_sample("firebreak_test_total", 1)],
        time_unix_nano=5,
        service_name="custom-service",
        service_version="9.9.9",
        scope_name="custom.scope",
        scope_version="0.2.0",
        resource_attributes={
            "service.name": "override",
            "deployment.environment": "lab",
        },
    )
    attrs = _resource_attributes(document)
    assert attrs["service.name"] == "override"
    assert attrs["service.version"] == "9.9.9"
    assert attrs["deployment.environment"] == "lab"
    scope = document["resourceMetrics"][0]["scopeMetrics"][0]["scope"]
    assert scope == {"name": "custom.scope", "version": "0.2.0"}


def test_render_and_write_otlp_json(tmp_path):
    samples = [_sample("firebreak_test_total", 7), _sample("firebreak_test_value", 1.5, GAUGE)]
    text = render_otlp_json(samples, time_unix_nano=42)
    assert "\n" not in text
    assert ", " not in text
    document = json.loads(text)
    assert document == otlp_metrics_request(samples, time_unix_nano=42)

    path = tmp_path / "metrics.otlp.json"
    count = write_otlp(path, samples, time_unix_nano=42)
    assert count == 2
    raw = path.read_bytes()
    assert raw.endswith(b"\n")
    assert b"\r\n" not in raw
    assert json.loads(raw.decode("utf-8")) == document


def test_otlp_request_validation_errors():
    with pytest.raises(ValueError):
        otlp_metrics_request([_sample("firebreak_test_total", True)])
    with pytest.raises(ValueError):
        otlp_metrics_request([_sample("firebreak_test_ratio", math.nan, GAUGE)])
    with pytest.raises(ValueError):
        otlp_metrics_request([_sample("firebreak_test_ratio", math.inf, GAUGE)])
    with pytest.raises(ValueError):
        otlp_metrics_request([_sample("bad name", 1)])
    with pytest.raises(ValueError):
        otlp_metrics_request(
            [
                _sample("firebreak_test_total", 1, COUNTER),
                _sample("firebreak_test_total", 1, GAUGE),
            ]
        )
    mixed_help = Metric(
        name="firebreak_test_total",
        value=1,
        kind=COUNTER,
        help_text="other help",
        labels=(),
    )
    with pytest.raises(ValueError):
        otlp_metrics_request([_sample("firebreak_test_total", 1), mixed_help])
    with pytest.raises(ValueError):
        otlp_metrics_request([_sample("firebreak_test_total", 1)], time_unix_nano=-1)
    with pytest.raises(ValueError):
        otlp_metrics_request(
            [_sample("firebreak_test_total", 1)], time_unix_nano=True
        )
    with pytest.raises(ValueError):
        otlp_metrics_request(
            [_sample("firebreak_test_total", 1)], start_time_unix_nano=-5
        )
    with pytest.raises(ValueError):
        otlp_metrics_request([_sample("firebreak_test_total", 1)], service_name=" ")
    with pytest.raises(ValueError):
        otlp_metrics_request([_sample("firebreak_test_total", 1)], scope_name="")
    with pytest.raises(ValueError):
        otlp_metrics_request(
            [_sample("firebreak_test_total", 1)], resource_attributes={"": "x"}
        )


def test_validate_otlp_endpoint():
    assert validate_otlp_endpoint("  http://127.0.0.1:4318/v1/metrics ") == (
        "http://127.0.0.1:4318/v1/metrics"
    )
    assert validate_otlp_endpoint("https://collector.example/v1/metrics")
    for bad in ("", "   ", "collector:4318", "ftp://host/v1/metrics", "http://"):
        with pytest.raises(ValueError):
            validate_otlp_endpoint(bad)
    with pytest.raises(ValueError):
        validate_otlp_endpoint(None)  # type: ignore[arg-type]


def test_otlp_metric_parsers():
    assert _otlp_endpoint("http://127.0.0.1:4318/v1/metrics") == (
        "http://127.0.0.1:4318/v1/metrics"
    )
    with pytest.raises(argparse.ArgumentTypeError):
        _otlp_endpoint("collector:4318")
    assert _header_spec("Authorization=Bearer token") == (
        "Authorization",
        "Bearer token",
    )
    for bad in ("nohdr", "=value", "Name=", "Name=va\nlue", "Na\nme=value"):
        with pytest.raises(argparse.ArgumentTypeError):
            _header_spec(bad)


class _Collector:
    """Local OTLP/HTTP collector stub that records POST requests."""

    def __init__(self, status: int = 200, body: bytes = b"") -> None:
        self.status = status
        self.body = body
        self.requests: list[dict] = []
        collector = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args) -> None:
                return

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                payload = self.rfile.read(length)
                collector.requests.append(
                    {
                        "path": self.path,
                        "headers": {
                            key.lower(): value
                            for key, value in self.headers.items()
                        },
                        "body": payload,
                    }
                )
                response = collector.body
                self.send_response(collector.status)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(response)))
                self.end_headers()
                self.wfile.write(response)

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.httpd.daemon_threads = True
        self.port = int(self.httpd.server_address[1])
        self.thread = threading.Thread(
            target=self.httpd.serve_forever,
            kwargs={"poll_interval": 0.02},
            daemon=True,
        )
        self.thread.start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/v1/metrics"

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(5)

    def __enter__(self) -> "_Collector":
        return self

    def __exit__(self, *exc) -> None:
        self.close()


def _closed_port() -> int:
    import socket

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def test_exporter_success_with_fake_transport():
    calls: list[tuple] = []

    def transport(url, body, headers, timeout):
        calls.append((url, body, headers, timeout))
        return 202, b""

    samples = [_sample("firebreak_test_total", 9), _sample("firebreak_test_gauge", 2, GAUGE)]
    exporter = OtlpHttpExporter(
        "  http://127.0.0.1:4318/v1/metrics  ",
        headers={"Authorization": "Bearer t", "Content-Type": "text/plain"},
        timeout=2.5,
        service_name="svc",
        service_version="1.2.3",
        scope_name="scope.x",
        transport=transport,
        clock=lambda: 1_700_000_000_000_000_000,
    )
    assert exporter.endpoint == "http://127.0.0.1:4318/v1/metrics"
    assert exporter.headers == {
        "Content-Type": OTLP_CONTENT_TYPE,
        "Authorization": "Bearer t",
    }
    assert exporter.last_status is None
    assert exporter.export(samples) == 2
    assert exporter.last_status == 202
    assert len(calls) == 1
    url, body, headers, timeout = calls[0]
    assert url == "http://127.0.0.1:4318/v1/metrics"
    assert headers == exporter.headers
    assert timeout == 2.5
    document = json.loads(body.decode("utf-8"))
    attrs = _resource_attributes(document)
    assert attrs["service.name"] == "svc"
    assert attrs["service.version"] == "1.2.3"
    scope = document["resourceMetrics"][0]["scopeMetrics"][0]["scope"]
    assert scope["name"] == "scope.x"
    metrics = _otlp_metrics(document)
    point = metrics["firebreak_test_total"]["sum"]["dataPoints"][0]
    assert point["asInt"] == "9"
    assert point["timeUnixNano"] == "1700000000000000000"
    assert point["startTimeUnixNano"] == "1700000000000000000"


def test_exporter_accepts_204_and_reports_status():
    exporter = OtlpHttpExporter(
        "http://127.0.0.1:4318/v1/metrics",
        transport=lambda url, body, headers, timeout: (204, b""),
    )
    assert exporter.export([_sample("firebreak_test_total", 1)]) == 1
    assert exporter.last_status == 204


def test_exporter_http_error_raises_truncated_detail():
    exporter = OtlpHttpExporter(
        "http://127.0.0.1:4318/v1/metrics",
        transport=lambda url, body, headers, timeout: (503, b"overloaded " * 100),
    )
    with pytest.raises(OtlpExportError) as excinfo:
        exporter.export([_sample("firebreak_test_total", 1)])
    message = str(excinfo.value)
    assert "HTTP 503" in message
    assert "overloaded" in message
    assert "http://127.0.0.1:4318/v1/metrics" in message
    assert len(message) < 400
    assert exporter.last_status == 503


def test_exporter_empty_error_body_and_transport_failure():
    exporter = OtlpHttpExporter(
        "http://127.0.0.1:4318/v1/metrics",
        transport=lambda url, body, headers, timeout: (500, b""),
    )
    with pytest.raises(OtlpExportError) as excinfo:
        exporter.export([_sample("firebreak_test_total", 1)])
    assert str(excinfo.value).endswith("returned HTTP 500")

    def broken(url, body, headers, timeout):
        raise OSError("connection refused")

    failing = OtlpHttpExporter(
        "http://127.0.0.1:4318/v1/metrics", transport=broken
    )
    with pytest.raises(OtlpExportError) as excinfo:
        failing.export([_sample("firebreak_test_total", 1)])
    assert "failed: connection refused" in str(excinfo.value)
    assert failing.last_status is None


def test_exporter_construction_validation():
    for bad in ("", "not-a-url", "ftp://host/v1/metrics"):
        with pytest.raises(ValueError):
            OtlpHttpExporter(bad)
    for timeout in (0, -1, True, math.nan, math.inf, "5"):
        with pytest.raises(ValueError):
            OtlpHttpExporter("http://127.0.0.1:4318/v1/metrics", timeout=timeout)
    with pytest.raises(ValueError):
        OtlpHttpExporter(
            "http://127.0.0.1:4318/v1/metrics", headers={"X-Bad": "a\nb"}
        )
    with pytest.raises(ValueError):
        OtlpHttpExporter("http://127.0.0.1:4318/v1/metrics", headers={"": "v"})


def test_exporter_default_transport_posts_to_local_collector():
    samples = [_sample("firebreak_test_total", 3)]
    with _Collector() as collector:
        exporter = OtlpHttpExporter(
            collector.url, headers={"Authorization": "Bearer abc"}
        )
        assert exporter.export(samples) == 1
        assert exporter.last_status == 200
        assert len(collector.requests) == 1
        request = collector.requests[0]
        assert request["path"] == "/v1/metrics"
        assert request["headers"]["content-type"] == "application/json"
        assert request["headers"]["authorization"] == "Bearer abc"
        document = json.loads(request["body"].decode("utf-8"))
        metrics = _otlp_metrics(document)
        assert metrics["firebreak_test_total"]["sum"]["dataPoints"][0]["asInt"] == "3"


def test_exporter_default_transport_http_error_and_refused():
    with _Collector(status=503, body=b"collector overloaded") as collector:
        exporter = OtlpHttpExporter(collector.url, timeout=5.0)
        with pytest.raises(OtlpExportError) as excinfo:
            exporter.export([_sample("firebreak_test_total", 1)])
        message = str(excinfo.value)
        assert "HTTP 503" in message
        assert "collector overloaded" in message
        assert exporter.last_status == 503
    refused = OtlpHttpExporter(
        f"http://127.0.0.1:{_closed_port()}/v1/metrics", timeout=2.0
    )
    with pytest.raises(OtlpExportError) as excinfo:
        refused.export([_sample("firebreak_test_total", 1)])
    assert "OTLP export to" in str(excinfo.value)


def test_live_apply_cli_writes_otlp_file(tmp_path, capsys):
    rules_path, pcap_path = _write_cli_fixtures(tmp_path)
    otlp_path = tmp_path / "metrics.otlp.json"
    rc = main(
        [
            "live-apply",
            "--rules",
            str(rules_path),
            "--batch-size",
            "2",
            "--max-inflight",
            "1",
            "--json",
            "--otlp-file",
            str(otlp_path),
            str(pcap_path),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    document = json.loads(captured.out)
    assert document["engine"] == "cpu-live"

    raw = otlp_path.read_bytes()
    assert raw.endswith(b"\n")
    assert b"\r\n" not in raw
    exported = json.loads(raw.decode("utf-8"))
    assert _resource_attributes(exported) == {
        "service.name": "firebreak",
        "service.version": __version__,
    }
    metrics = _otlp_metrics(exported)
    batches = metrics["firebreak_live_batches_total"]["sum"]["dataPoints"][0]
    assert batches["asInt"] == "3"
    assert _point_attributes(batches) == {"engine": "cpu-live"}
    packets = metrics["firebreak_live_packets_total"]["sum"]["dataPoints"][0]
    assert packets["asInt"] == "5"
    backpressure = metrics["firebreak_live_backpressure_events_total"]
    assert backpressure["sum"]["dataPoints"][0]["asInt"] == "2"
    assert GPU_INFO_NAME not in metrics


def test_live_apply_cli_posts_otlp_to_endpoint(tmp_path, capsys):
    rules_path, pcap_path = _write_cli_fixtures(tmp_path)
    otlp_path = tmp_path / "metrics.otlp.json"
    with _Collector() as collector:
        rc = main(
            [
                "live-apply",
                "--rules",
                str(rules_path),
                "--batch-size",
                "2",
                "--json",
                "--otlp-file",
                str(otlp_path),
                "--otlp-endpoint",
                collector.url,
                "--otlp-header",
                "Authorization=Bearer secret",
                "--otlp-header",
                "X-Test=1",
                str(pcap_path),
            ]
        )
        captured = capsys.readouterr()
        assert rc == 0
        assert json.loads(captured.out)["packets"] == 5
        assert "otlp export: " in captured.err
        assert f"http://127.0.0.1:{collector.port}/v1/metrics (HTTP 200)" in (
            captured.err
        )
        assert len(collector.requests) == 1
        request = collector.requests[0]
        assert request["path"] == "/v1/metrics"
        assert request["headers"]["content-type"] == "application/json"
        assert request["headers"]["authorization"] == "Bearer secret"
        assert request["headers"]["x-test"] == "1"
        posted = json.loads(request["body"].decode("utf-8"))
        written = json.loads(otlp_path.read_text(encoding="utf-8"))
        assert _otlp_metrics(posted).keys() == _otlp_metrics(written).keys()
        posted_metrics = _otlp_metrics(posted)
        point = posted_metrics["firebreak_live_packets_total"]["sum"][
            "dataPoints"
        ][0]
        assert point["asInt"] == "5"
        assert _point_attributes(point) == {"engine": "cpu-live"}


def test_live_apply_cli_otlp_endpoint_errors(tmp_path, capsys):
    rules_path, pcap_path = _write_cli_fixtures(tmp_path)
    with _Collector(status=503, body=b"collector overloaded") as collector:
        rc = main(
            [
                "live-apply",
                "--rules",
                str(rules_path),
                "--otlp-endpoint",
                collector.url,
                str(pcap_path),
            ]
        )
    captured = capsys.readouterr()
    assert rc == 1
    assert captured.out == ""
    assert "error: cannot export OTLP metrics to" in captured.err
    assert "HTTP 503" in captured.err
    assert "collector overloaded" in captured.err

    refused_url = f"http://127.0.0.1:{_closed_port()}/v1/metrics"
    rc = main(
        [
            "live-apply",
            "--rules",
            str(rules_path),
            "--otlp-endpoint",
            refused_url,
            str(pcap_path),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 1
    assert captured.out == ""
    assert "error: cannot export OTLP metrics to" in captured.err


def test_live_apply_cli_otlp_file_write_error(tmp_path, capsys):
    rules_path, pcap_path = _write_cli_fixtures(tmp_path)
    missing = tmp_path / "missing" / "metrics.otlp.json"
    rc = main(
        [
            "live-apply",
            "--rules",
            str(rules_path),
            "--otlp-file",
            str(missing),
            str(pcap_path),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 1
    assert captured.out == ""
    assert "error: cannot write OTLP file" in captured.err


def test_live_apply_cli_otlp_flag_validation(tmp_path, capsys):
    rules_path, pcap_path = _write_cli_fixtures(tmp_path)
    rc = main(
        [
            "live-apply",
            "--rules",
            str(rules_path),
            "--otlp-header",
            "Authorization=Bearer x",
            str(pcap_path),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 2
    assert captured.out == ""
    assert "--otlp-header requires --otlp-endpoint" in captured.err
    with pytest.raises(SystemExit) as excinfo:
        main(
            [
                "live-apply",
                "--rules",
                str(rules_path),
                "--otlp-endpoint",
                "collector:4318",
                str(pcap_path),
            ]
        )
    assert excinfo.value.code == 2
