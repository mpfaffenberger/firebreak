"""Tests for the HTTP metrics scrape endpoint (firebreak.telemetry)."""

from __future__ import annotations

import argparse
import http.client
import json
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from firebreak.cli import _serve_endpoint, main
from firebreak.livepath import CpuBatchClassifier, LivePath, run_live
from firebreak.pcap import RawFrame
from firebreak.rules import parse_rules_text
from firebreak.telemetry import (
    DASHBOARD_CONTENT_TYPE,
    DEFAULT_SCRAPE_HOST,
    METRICS_CONTENT_TYPE,
    Metric,
    MetricsHttpServer,
    live_path_metrics,
    render_prometheus,
)
from tests import pcapgen

REPO_ROOT = Path(__file__).resolve().parents[1]

RULES = """
default_action: drop
rules:
  - name: allow-web
    action: accept
    protocol: tcp
    dst_port: 80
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
        pcapgen.ethernet(b"\x00" * 28, ethertype=0x0806),
    ]
    return [_raw_frame(data, index) for index, data in enumerate(frames)]


def _samples() -> list[Metric]:
    ruleset = parse_rules_text(RULES)
    path = LivePath(CpuBatchClassifier(ruleset))
    run_live(path, _frames(), batch_size=2)
    return live_path_metrics(path.metrics(), engine="cpu-live")


def _sample(name: str, value: int | float, kind: str = "counter") -> Metric:
    return Metric(
        name=name,
        value=value,
        kind=kind,
        help_text="test metric",
        labels=(("engine", "cpu-live"),),
    )


def _request(
    port: int,
    path: str = "/metrics",
    *,
    method: str = "GET",
    timeout: float = 5.0,
) -> tuple[int, dict[str, str], bytes]:
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        connection.request(method, path)
        response = connection.getresponse()
        body = response.read()
        headers = {
            key.lower(): value for key, value in response.getheaders()
        }
        return response.status, headers, body
    finally:
        connection.close()


def _wait_for_http(
    port: int, path: str = "/metrics", timeout: float = 5.0
) -> tuple[int, dict[str, str], bytes]:
    deadline = time.monotonic() + timeout
    last_error: Exception | None = None
    while time.monotonic() < deadline:
        try:
            return _request(port, path)
        except OSError as exc:
            last_error = exc
            time.sleep(0.02)
    raise AssertionError(f"server did not respond on port {port}: {last_error}")


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _write_fixtures(tmp_path: Path) -> tuple[Path, Path]:
    rules_path = tmp_path / "rules.yaml"
    rules_path.write_text(RULES, encoding="utf-8")
    frames = [
        (
            1700000000,
            index + 1,
            frame.data,
        )
        for index, frame in enumerate(_frames())
    ]
    pcap_path = tmp_path / "sample.pcap"
    pcap_path.write_bytes(pcapgen.pcap(frames))
    return rules_path, pcap_path


def test_metrics_route_matches_file_export():
    samples = _samples()
    with MetricsHttpServer(samples) as server:
        status, headers, body = _request(server.port, "/metrics")
        assert status == 200
        assert headers["content-type"] == METRICS_CONTENT_TYPE
        text = body.decode("utf-8")
        assert text == render_prometheus(samples)
        assert 'firebreak_live_packets_total{engine="cpu-live"} 4' in text
        assert headers["content-length"] == str(len(body))


def test_dashboard_and_health_routes():
    samples = _samples()
    with MetricsHttpServer(samples, title="Test dashboard") as server:
        for path in ("/", "/dashboard"):
            status, headers, body = _request(server.port, path)
            assert status == 200
            assert headers["content-type"] == DASHBOARD_CONTENT_TYPE
            page = body.decode("utf-8")
            assert "<title>Test dashboard</title>" in page
            assert "firebreak_live_packets_total" in page
        status, headers, body = _request(server.port, "/healthz")
        assert status == 200
        assert headers["content-type"].startswith("text/plain")
        assert body == b"ok\n"


def test_query_string_is_ignored_and_unknown_path_is_404():
    with MetricsHttpServer(_samples()) as server:
        status, _, body = _request(server.port, "/metrics?debug=1")
        assert status == 200
        assert b"firebreak_live_packets_total" in body
        status, headers, body = _request(server.port, "/nope")
        assert status == 404
        assert headers["content-type"].startswith("text/plain")
        assert body == b"not found\n"


def test_head_and_method_not_allowed():
    samples = _samples()
    expected = render_prometheus(samples).encode("utf-8")
    with MetricsHttpServer(samples) as server:
        status, headers, body = _request(server.port, "/metrics", method="HEAD")
        assert status == 200
        assert body == b""
        assert headers["content-length"] == str(len(expected))
        status, headers, body = _request(server.port, "/metrics", method="POST")
        assert status == 405
        assert headers["allow"] == "GET, HEAD"
        assert body == b"method not allowed\n"
        for method in ("PUT", "PATCH", "DELETE", "OPTIONS"):
            status, headers, _ = _request(server.port, "/metrics", method=method)
            assert status == 405
            assert headers["allow"] == "GET, HEAD"


def test_callable_provider_is_resampled_per_scrape():
    calls: list[int] = []

    def provider() -> list[Metric]:
        calls.append(len(calls) + 1)
        return [_sample("firebreak_test_total", len(calls))]

    with MetricsHttpServer(provider) as server:
        _, _, first = _request(server.port, "/metrics")
        _, _, second = _request(server.port, "/metrics")
        assert b"firebreak_test_total{engine=\"cpu-live\"} 1" in first
        assert b"firebreak_test_total{engine=\"cpu-live\"} 2" in second
        assert len(calls) == 2


def test_include_timestamps_appends_scrape_time():
    with MetricsHttpServer(
        [_sample("firebreak_test_total", 3)], include_timestamps=True
    ) as server:
        before_ms = int(time.time() * 1000)
        _, _, first = _request(server.port, "/metrics")
        after_ms = int(time.time() * 1000)
        sample_lines = [
            line
            for line in first.decode("utf-8").splitlines()
            if line and not line.startswith("#")
        ]
        assert sample_lines
        stamps: list[int] = []
        for line in sample_lines:
            parts = line.split(" ")
            assert len(parts) == 3, line
            assert parts[0] == 'firebreak_test_total{engine="cpu-live"}'
            assert parts[1] == "3"
            assert len(parts[2]) == 13
            stamp = int(parts[2])
            assert before_ms <= stamp <= after_ms
            stamps.append(stamp)
        time.sleep(0.01)
        _, _, second = _request(server.port, "/metrics")
        second_line = [
            line
            for line in second.decode("utf-8").splitlines()
            if line and not line.startswith("#")
        ][0]
        assert int(second_line.split(" ")[2]) >= stamps[0]


def test_provider_error_returns_500_and_server_recovers():
    broken = {"value": True}

    def provider() -> list[Metric]:
        if broken["value"]:
            raise RuntimeError("snapshot failed")
        return [_sample("firebreak_test_total", 7)]

    with MetricsHttpServer(provider) as server:
        status, headers, body = _request(server.port, "/metrics")
        assert status == 500
        assert headers["content-type"] == "text/plain; charset=utf-8"
        assert body == b"internal server error\n"
        status, _, _ = _request(server.port, "/")
        assert status == 500
        broken["value"] = False
        status, _, body = _request(server.port, "/metrics")
        assert status == 200
        assert b"firebreak_test_total{engine=\"cpu-live\"} 7" in body


def test_construction_validates_arguments():
    with pytest.raises(ValueError):
        MetricsHttpServer([], host="")
    with pytest.raises(ValueError):
        MetricsHttpServer([], host="   ")
    with pytest.raises(ValueError):
        MetricsHttpServer([], port=-1)
    with pytest.raises(ValueError):
        MetricsHttpServer([], port=65536)
    with pytest.raises(ValueError):
        MetricsHttpServer([], port=True)
    with pytest.raises(ValueError):
        MetricsHttpServer([_sample("bad name", 1)])
    server = MetricsHttpServer([], host=DEFAULT_SCRAPE_HOST, port=0)
    assert server.host == DEFAULT_SCRAPE_HOST
    assert server.port == 0
    assert not server.running


def test_start_stop_lifecycle_and_url():
    server = MetricsHttpServer([_sample("firebreak_test_total", 1)])
    assert server.start() is server
    assert server.running
    port = server.port
    assert port > 0
    assert server.metrics_url == f"http://127.0.0.1:{port}/metrics"
    assert server.dashboard_url == f"http://127.0.0.1:{port}/"
    with pytest.raises(RuntimeError):
        server.start()
    server.stop()
    assert not server.running
    server.stop()
    with pytest.raises(OSError):
        _request(port, "/metrics", timeout=1.0)


def test_context_manager_closes_socket():
    with MetricsHttpServer([_sample("firebreak_test_total", 2)]) as server:
        port = server.port
        status, _, _ = _request(port, "/metrics")
        assert status == 200
    assert not server.running
    with pytest.raises(OSError):
        _request(port, "/metrics", timeout=1.0)


def test_live_path_metrics_over_http():
    ruleset = parse_rules_text(RULES)
    path = LivePath(CpuBatchClassifier(ruleset))
    run_live(path, _frames(), batch_size=2)
    samples = live_path_metrics(path.metrics(), engine="cpu-live")
    with MetricsHttpServer(samples) as server:
        status, _, body = _request(server.port, "/metrics")
        assert status == 200
        text = body.decode("utf-8")
        assert 'firebreak_live_passed_total{engine="cpu-live"} 1' in text
        assert 'firebreak_live_dropped_total{engine="cpu-live"} 3' in text
        assert "firebreak_build_info{" in text


def test_serve_endpoint_parsing():
    assert _serve_endpoint("9105") == ("127.0.0.1", 9105)
    assert _serve_endpoint("0.0.0.0:0") == ("0.0.0.0", 0)
    assert _serve_endpoint("localhost:9105") == ("localhost", 9105)
    assert _serve_endpoint("[::1]:9105") == ("::1", 9105)
    assert _serve_endpoint(":9105") == ("127.0.0.1", 9105)
    with pytest.raises(argparse.ArgumentTypeError):
        _serve_endpoint("")
    with pytest.raises(argparse.ArgumentTypeError):
        _serve_endpoint("host:notaport")
    with pytest.raises(argparse.ArgumentTypeError):
        _serve_endpoint("host:70000")
    with pytest.raises(argparse.ArgumentTypeError):
        _serve_endpoint("host:-1")


def test_live_apply_serve_flag_rejected_combinations(tmp_path):
    rules_path, pcap_path = _write_fixtures(tmp_path)
    with pytest.raises(SystemExit) as excinfo:
        main(
            [
                "live-apply",
                "--rules",
                str(rules_path),
                "--serve",
                "host:notaport",
                str(pcap_path),
            ]
        )
    assert excinfo.value.code == 2


def test_live_apply_serve_seconds_requires_serve(tmp_path, capsys):
    rules_path, pcap_path = _write_fixtures(tmp_path)
    rc = main(
        [
            "live-apply",
            "--rules",
            str(rules_path),
            "--serve-seconds",
            "1",
            str(pcap_path),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 2
    assert captured.out == ""
    assert "--serve-seconds requires --serve" in captured.err


def test_live_apply_serve_bind_error(tmp_path, capsys):
    rules_path, pcap_path = _write_fixtures(tmp_path)
    rc = main(
        [
            "live-apply",
            "--rules",
            str(rules_path),
            "--serve",
            "256.300.1.1:9105",
            "--serve-seconds",
            "1",
            str(pcap_path),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 1
    assert captured.out == ""
    assert "error: cannot serve metrics on" in captured.err


def test_live_apply_serves_metrics_during_run(tmp_path, capsys):
    rules_path, pcap_path = _write_fixtures(tmp_path)
    port = _free_port()
    results: list[int] = []
    thread = threading.Thread(
        target=lambda: results.append(
            main(
                [
                    "live-apply",
                    "--rules",
                    str(rules_path),
                    "--batch-size",
                    "2",
                    "--serve",
                    f"127.0.0.1:{port}",
                    "--serve-seconds",
                    "1",
                    str(pcap_path),
                ]
            )
        )
    )
    thread.start()
    status, headers, body = _wait_for_http(port)
    assert status == 200
    assert headers["content-type"] == METRICS_CONTENT_TYPE
    assert b'firebreak_live_packets_total{engine="cpu-live"} 4' in body
    thread.join(timeout=15)
    assert not thread.is_alive()
    captured = capsys.readouterr()
    assert results == [0]
    assert captured.err.splitlines()[0] == (
        f"metrics scrape endpoint: http://127.0.0.1:{port}/metrics"
    )
    assert "allow-web" in captured.out


def test_live_apply_serve_keeps_json_stdout_clean(tmp_path, capsys):
    rules_path, pcap_path = _write_fixtures(tmp_path)
    port = _free_port()
    results: list[int] = []
    thread = threading.Thread(
        target=lambda: results.append(
            main(
                [
                    "live-apply",
                    "--rules",
                    str(rules_path),
                    "--json",
                    "--serve",
                    f"127.0.0.1:{port}",
                    "--serve-seconds",
                    "1",
                    str(pcap_path),
                ]
            )
        )
    )
    thread.start()
    status, _, body = _wait_for_http(port)
    assert status == 200
    assert b'firebreak_live_dropped_total{engine="cpu-live"} 3' in body
    thread.join(timeout=15)
    assert not thread.is_alive()
    captured = capsys.readouterr()
    assert results == [0]
    document = json.loads(captured.out)
    assert document["engine"] == "cpu-live"
    assert document["packets"] == 4
    assert "metrics scrape endpoint:" in captured.err


def test_live_apply_serve_ephemeral_port_cli(tmp_path):
    rules_path, pcap_path = _write_fixtures(tmp_path)
    process = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "firebreak",
            "live-apply",
            "--rules",
            str(rules_path),
            "--serve",
            "127.0.0.1:0",
            "--serve-seconds",
            "2",
            str(pcap_path),
        ],
        cwd=str(REPO_ROOT),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        assert process.stderr is not None
        line = process.stderr.readline().strip()
        prefix = "metrics scrape endpoint: http://127.0.0.1:"
        assert line.startswith(prefix)
        assert line.endswith("/metrics")
        port = int(line[len(prefix):].split("/")[0])
        status, _, body = _wait_for_http(port)
        assert status == 200
        assert b'firebreak_live_packets_total{engine="cpu-live"} 4' in body
        stdout, stderr = process.communicate(timeout=15)
        assert process.returncode == 0
        assert "allow-web" in stdout
        assert "error:" not in stderr
    finally:
        if process.poll() is None:
            process.kill()
            process.communicate()
