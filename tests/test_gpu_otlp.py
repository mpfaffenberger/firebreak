"""Real RTX 3090 tests for OTLP/HTTP metrics export of the GPU live path."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

np = pytest.importorskip("numpy")

from firebreak.cli import main  # noqa: E402
from firebreak.gpu import gpu_available, gpu_device_name  # noqa: E402
from firebreak.livepath import (  # noqa: E402
    GpuBatchClassifier,
    LivePath,
    run_live,
)
from firebreak.pcap import RawFrame  # noqa: E402
from firebreak.rules import parse_rules_text  # noqa: E402
from firebreak.telemetry import (  # noqa: E402
    GPU_INFO_NAME,
    OtlpHttpExporter,
    live_path_metrics,
)
from tests import pcapgen  # noqa: E402

GPU_REASON = "CUDA GPU or Numba CUDA toolchain unavailable"
requires_gpu = pytest.mark.skipif(not gpu_available(), reason=GPU_REASON)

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


def _write_cli_fixtures(tmp_path: Path) -> tuple[Path, Path]:
    rules_path = tmp_path / "rules.yaml"
    rules_path.write_text(RULES, encoding="utf-8")
    frames = _frames()
    pcap_path = tmp_path / "sample.pcap"
    pcap_path.write_bytes(
        pcapgen.pcap([(f.ts_sec, f.ts_frac, f.data) for f in frames])
    )
    return rules_path, pcap_path


class _Collector:
    """Local OTLP/HTTP collector stub that records POST requests."""

    def __init__(self) -> None:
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
                self.send_response(200)
                self.send_header("Content-Length", "0")
                self.end_headers()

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


def _otlp_metrics(document: dict) -> dict[str, dict]:
    return {
        entry["name"]: entry
        for entry in document["resourceMetrics"][0]["scopeMetrics"][0][
            "metrics"
        ]
    }


def _point_attributes(point: dict) -> dict[str, str]:
    return {
        item["key"]: item["value"]["stringValue"]
        for item in point["attributes"]
    }


def _value(point: dict) -> int | float:
    if "asInt" in point:
        return int(point["asInt"])
    return float(point["asDouble"])


@requires_gpu
def test_gpu_live_apply_cli_exports_otlp_to_collector(tmp_path, capsys):
    rules_path, pcap_path = _write_cli_fixtures(tmp_path)
    cpu_otlp = tmp_path / "cpu.otlp.json"
    gpu_otlp = tmp_path / "gpu.otlp.json"
    common = [
        "live-apply",
        "--rules",
        str(rules_path),
        "--batch-size",
        "2",
        "--max-inflight",
        "1",
        "--json",
    ]
    assert main(common + ["--otlp-file", str(cpu_otlp), str(pcap_path)]) == 0
    cpu_doc = json.loads(capsys.readouterr().out)
    with _Collector() as collector:
        rc = main(
            common
            + [
                "--engine",
                "gpu",
                "--otlp-file",
                str(gpu_otlp),
                "--otlp-endpoint",
                collector.url,
                "--otlp-header",
                "Authorization=Bearer gpu-test",
                str(pcap_path),
            ]
        )
        captured = capsys.readouterr()
        assert rc == 0
        assert "otlp export: " in captured.err
        assert "HTTP 200)" in captured.err
        assert len(collector.requests) == 1
        request = collector.requests[0]
    gpu_doc = json.loads(captured.out)
    assert gpu_doc["engine"] == "gpu-live"
    assert gpu_doc["gpu"] and "RTX 3090" in gpu_doc["gpu"]
    assert gpu_doc["decisions"] == cpu_doc["decisions"]
    assert request["path"] == "/v1/metrics"
    assert request["headers"]["content-type"] == "application/json"
    assert request["headers"]["authorization"] == "Bearer gpu-test"
    posted = json.loads(request["body"].decode("utf-8"))
    written = json.loads(gpu_otlp.read_text(encoding="utf-8"))
    gpu_metrics = _otlp_metrics(posted)
    assert gpu_metrics.keys() == _otlp_metrics(written).keys()
    cpu_metrics = _otlp_metrics(json.loads(cpu_otlp.read_text(encoding="utf-8")))
    assert set(gpu_metrics) - {GPU_INFO_NAME} == set(cpu_metrics)
    for name in (
        "firebreak_live_batches_total",
        "firebreak_live_packets_total",
        "firebreak_live_passed_total",
        "firebreak_live_dropped_total",
        "firebreak_live_backpressure_events_total",
    ):
        gpu_point = gpu_metrics[name]["sum"]["dataPoints"][0]
        cpu_point = cpu_metrics[name]["sum"]["dataPoints"][0]
        assert gpu_point["asInt"] == cpu_point["asInt"], name
        assert _point_attributes(gpu_point) == {"engine": "gpu-live"}
    packets = gpu_metrics["firebreak_live_packets_total"]["sum"][
        "dataPoints"
    ][0]
    assert packets["asInt"] == "5"
    gpu_info = gpu_metrics[GPU_INFO_NAME]["gauge"]["dataPoints"][0]
    info_attrs = _point_attributes(gpu_info)
    assert info_attrs["engine"] == "gpu-live"
    assert "RTX 3090" in info_attrs["gpu"]
    assert _value(gpu_info) == 1


@requires_gpu
def test_gpu_otlp_exporter_from_live_path():
    ruleset = parse_rules_text(RULES)
    frames = _frames()
    path = LivePath(
        GpuBatchClassifier(ruleset, threads_per_block=64),
        max_inflight_batches=1,
    )
    run_live(path, frames, batch_size=2)
    gpu_name = gpu_device_name()
    assert "RTX 3090" in gpu_name
    samples = live_path_metrics(
        path.metrics(), engine="gpu-live", gpu=gpu_name
    )
    with _Collector() as collector:
        exporter = OtlpHttpExporter(
            collector.url, headers={"X-Firebreak-Test": "gpu"}
        )
        assert exporter.export(samples) == len(samples)
        assert exporter.last_status == 200
        assert len(collector.requests) == 1
        request = collector.requests[0]
    document = json.loads(request["body"].decode("utf-8"))
    metrics = _otlp_metrics(document)
    assert len(metrics) == len({sample.name for sample in samples})
    packets = metrics["firebreak_live_packets_total"]["sum"]["dataPoints"][0]
    assert packets["asInt"] == "5"
    assert _point_attributes(packets) == {"engine": "gpu-live"}
    gpu_info = metrics[GPU_INFO_NAME]["gauge"]["dataPoints"][0]
    assert _point_attributes(gpu_info) == {
        "engine": "gpu-live",
        "gpu": gpu_name,
    }
    assert request["headers"]["content-type"] == "application/json"
    assert request["headers"]["x-firebreak-test"] == "gpu"
