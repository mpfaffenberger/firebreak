"""Tests for the --serve HTTP metrics endpoint on ingestion pipeline CLIs."""

from __future__ import annotations

import http.client
import json
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from firebreak.cli import main
from firebreak.telemetry import METRICS_CONTENT_TYPE
from tests import pcapgen

REPO_ROOT = Path(__file__).resolve().parents[1]

RULES = """
version: 1
default_action: drop
rules:
  - name: allow-web
    action: accept
    protocol: tcp
    dst_port: 80
"""

COMMANDS = (
    "ingest",
    "xdp-replay",
    "xdp-apply",
    "xdp-adapter",
    "dpdk-replay",
    "dpdk-mq-replay",
)

PIPELINE_MARKERS = {
    "ingest": (
        "firebreak_ingest_ring_capacity",
        "firebreak_ingest_source_frames_total",
    ),
    "xdp-replay": (
        "firebreak_ingest_ring_capacity",
        "firebreak_xdp_chunk_size",
        "firebreak_xdp_frames_received_total",
    ),
    "xdp-apply": (
        "firebreak_xdp_action_map_slots",
        "firebreak_xdp_action_applied_total",
    ),
    "xdp-adapter": (
        "firebreak_live_batches_total",
        "firebreak_xdp_adapter_chunk_size",
        "firebreak_xdp_adapter_frames_received_total",
        "firebreak_xdp_adapter_kernel_delivered_total",
    ),
    "dpdk-replay": (
        "firebreak_ingest_ring_capacity",
        "firebreak_dpdk_mbuf_size",
        "firebreak_dpdk_frames_received_total",
    ),
    "dpdk-mq-replay": (
        "firebreak_ingest_ring_capacity",
        "firebreak_dpdk_mq_mbuf_size",
        "firebreak_dpdk_mq_frames_received_total",
    ),
}


def _frames() -> list[bytes]:
    return [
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


def _write_fixtures(tmp_path: Path) -> tuple[Path, Path]:
    rules_path = tmp_path / "rules.yaml"
    rules_path.write_text(RULES, encoding="utf-8")
    pcap_path = tmp_path / "sample.pcap"
    frames = [
        (1700000000, index + 1, data)
        for index, data in enumerate(_frames())
    ]
    pcap_path.write_bytes(pcapgen.pcap(frames))
    return rules_path, pcap_path


def _argv(
    command: str, rules: Path, pcap: Path, extra: list[str]
) -> list[str]:
    return [
        command,
        "--rules",
        str(rules),
        "--batch-size",
        "2",
        *extra,
        str(pcap),
    ]


def _request(port: int, path: str = "/metrics") -> tuple[int, dict[str, str], bytes]:
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
    try:
        connection.request("GET", path)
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


def _serve_in_thread(argv: list[str]) -> tuple[threading.Thread, list[int]]:
    results: list[int] = []
    thread = threading.Thread(target=lambda: results.append(main(argv)))
    thread.start()
    return thread, results


@pytest.mark.parametrize("command", COMMANDS)
def test_pipeline_serve_seconds_requires_serve(tmp_path, capsys, command):
    rules, pcap = _write_fixtures(tmp_path)
    rc = main(_argv(command, rules, pcap, ["--serve-seconds", "1"]))
    captured = capsys.readouterr()
    assert rc == 2
    assert captured.out == ""
    assert "--serve-seconds requires --serve" in captured.err


@pytest.mark.parametrize("command", COMMANDS)
def test_pipeline_serve_bind_error(tmp_path, capsys, command):
    rules, pcap = _write_fixtures(tmp_path)
    rc = main(
        _argv(
            command,
            rules,
            pcap,
            ["--serve", "256.300.1.1:9105", "--serve-seconds", "1"],
        )
    )
    captured = capsys.readouterr()
    assert rc == 1
    assert captured.out == ""
    assert "error: cannot serve metrics on" in captured.err


@pytest.mark.parametrize("command", COMMANDS)
def test_pipeline_serves_combined_metrics(tmp_path, capsys, command):
    rules, pcap = _write_fixtures(tmp_path)
    port = _free_port()
    argv = _argv(
        command,
        rules,
        pcap,
        [
            "--serve",
            f"127.0.0.1:{port}",
            "--serve-seconds",
            "1",
        ],
    )
    thread, results = _serve_in_thread(argv)
    status, headers, body = _wait_for_http(port)
    assert status == 200
    assert headers["content-type"] == METRICS_CONTENT_TYPE
    text = body.decode("utf-8")
    assert 'firebreak_live_packets_total{engine="cpu-live"} 4' in text
    for marker in PIPELINE_MARKERS[command]:
        assert marker in text
    status, _, page = _request(port, "/")
    assert status == 200
    assert b"firebreak_live_packets_total" in page
    status, _, health = _request(port, "/healthz")
    assert status == 200
    assert health == b"ok\n"
    thread.join(timeout=15)
    assert not thread.is_alive()
    captured = capsys.readouterr()
    assert results == [0]
    assert captured.err.splitlines()[0] == (
        f"metrics scrape endpoint: http://127.0.0.1:{port}/metrics"
    )
    assert captured.out.strip()


@pytest.mark.parametrize("command", COMMANDS)
def test_pipeline_serve_keeps_json_stdout_clean(tmp_path, capsys, command):
    rules, pcap = _write_fixtures(tmp_path)
    port = _free_port()
    argv = _argv(
        command,
        rules,
        pcap,
        [
            "--json",
            "--serve",
            f"127.0.0.1:{port}",
            "--serve-seconds",
            "1",
        ],
    )
    thread, results = _serve_in_thread(argv)
    status, _, body = _wait_for_http(port)
    assert status == 200
    assert b'firebreak_live_packets_total{engine="cpu-live"} 4' in body
    thread.join(timeout=15)
    assert not thread.is_alive()
    captured = capsys.readouterr()
    assert results == [0]
    document = json.loads(captured.out)
    assert document["engine"] == "cpu-live"
    assert document["packets"] == 4
    assert "metrics scrape endpoint:" in captured.err


def test_ingest_serve_matches_prometheus_export(tmp_path, capsys):
    rules, pcap = _write_fixtures(tmp_path)
    prom = tmp_path / "metrics.prom"
    port = _free_port()
    argv = _argv(
        "ingest",
        rules,
        pcap,
        [
            "--prometheus",
            str(prom),
            "--serve",
            f"127.0.0.1:{port}",
            "--serve-seconds",
            "1",
        ],
    )
    thread, results = _serve_in_thread(argv)
    status, _, body = _wait_for_http(port)
    assert status == 200
    assert body == prom.read_bytes()
    thread.join(timeout=15)
    assert not thread.is_alive()
    capsys.readouterr()
    assert results == [0]


def test_dpdk_mq_serve_matches_prometheus_export(tmp_path, capsys):
    rules, pcap = _write_fixtures(tmp_path)
    prom = tmp_path / "metrics.prom"
    port = _free_port()
    argv = _argv(
        "dpdk-mq-replay",
        rules,
        pcap,
        [
            "--prometheus",
            str(prom),
            "--serve",
            f"127.0.0.1:{port}",
            "--serve-seconds",
            "1",
        ],
    )
    thread, results = _serve_in_thread(argv)
    status, _, body = _wait_for_http(port)
    assert status == 200
    assert body == prom.read_bytes()
    assert b"firebreak_dpdk_mq_rss_fallbacks_total" in body
    thread.join(timeout=15)
    assert not thread.is_alive()
    capsys.readouterr()
    assert results == [0]


def test_xdp_adapter_serve_matches_prometheus_export(tmp_path, capsys):
    rules, pcap = _write_fixtures(tmp_path)
    prom = tmp_path / "adapter.prom"
    port = _free_port()
    argv = _argv(
        "xdp-adapter",
        rules,
        pcap,
        [
            "--verdict-map-slots",
            "16",
            "--prometheus",
            str(prom),
            "--serve",
            f"127.0.0.1:{port}",
            "--serve-seconds",
            "1",
        ],
    )
    thread, results = _serve_in_thread(argv)
    status, _, body = _wait_for_http(port)
    assert status == 200
    assert body == prom.read_bytes()
    assert b"firebreak_xdp_adapter_verdict_published_total" in body
    thread.join(timeout=15)
    assert not thread.is_alive()
    capsys.readouterr()
    assert results == [0]


@pytest.mark.parametrize(
    "command", ["ingest", "xdp-adapter", "dpdk-replay", "dpdk-mq-replay"]
)
def test_pipeline_serve_ephemeral_port_cli(tmp_path, command):
    rules, pcap = _write_fixtures(tmp_path)
    argv = _argv(
        command,
        rules,
        pcap,
        ["--serve", "127.0.0.1:0", "--serve-seconds", "2"],
    )
    process = subprocess.Popen(
        [sys.executable, "-m", "firebreak", *argv],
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
        stdout, stderr = process.communicate(timeout=20)
        assert process.returncode == 0
        assert stdout.strip()
        assert "error:" not in stderr
    finally:
        if process.poll() is None:
            process.kill()
            process.communicate()
