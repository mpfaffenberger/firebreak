"""Real RTX 3090 tests for the pipeline --serve HTTP metrics endpoint."""

from __future__ import annotations

import http.client
import json
import socket
import threading
import time
from pathlib import Path

import pytest

np = pytest.importorskip("numpy")

from firebreak.cli import main  # noqa: E402
from firebreak.gpu import gpu_available  # noqa: E402
from firebreak.telemetry import METRICS_CONTENT_TYPE  # noqa: E402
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

COMMANDS = (
    "ingest",
    "xdp-replay",
    "xdp-apply",
    "xdp-adapter",
    "dpdk-replay",
    "dpdk-mq-replay",
)

GPU_MARKERS = {
    "ingest": "firebreak_ingest_ring_capacity",
    "xdp-replay": "firebreak_xdp_chunk_size",
    "xdp-apply": "firebreak_xdp_action_map_slots",
    "xdp-adapter": "firebreak_xdp_adapter_chunk_size",
    "dpdk-replay": "firebreak_dpdk_mbuf_size",
    "dpdk-mq-replay": "firebreak_dpdk_mq_mbuf_size",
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
        pcapgen.ethernet(
            pcapgen.ipv4("10.0.0.1", "10.0.0.2", 1, pcapgen.icmp())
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
    port: int, path: str = "/metrics", timeout: float = 10.0
) -> tuple[int, dict[str, str], bytes]:
    deadline = time.monotonic() + timeout
    last_error: Exception | None = None
    while time.monotonic() < deadline:
        try:
            return _request(port, path)
        except OSError as exc:
            last_error = exc
            time.sleep(0.05)
    raise AssertionError(f"server did not respond on port {port}: {last_error}")


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


@requires_gpu
@pytest.mark.parametrize("command", COMMANDS)
def test_gpu_pipeline_serve_metrics(tmp_path, capsys, command):
    rules, pcap = _write_fixtures(tmp_path)
    port = _free_port()
    results: list[int] = []
    argv = [
        command,
        "--rules",
        str(rules),
        "--engine",
        "gpu",
        "--batch-size",
        "2",
        "--serve",
        f"127.0.0.1:{port}",
        "--serve-seconds",
        "1",
        str(pcap),
    ]
    thread = threading.Thread(target=lambda: results.append(main(argv)))
    thread.start()
    status, headers, body = _wait_for_http(port)
    assert status == 200
    assert headers["content-type"] == METRICS_CONTENT_TYPE
    text = body.decode("utf-8")
    assert 'firebreak_live_packets_total{engine="gpu-live"} 5' in text
    assert GPU_MARKERS[command] in text
    assert 'firebreak_live_gpu_info{engine="gpu-live",gpu="' in text
    assert 'NVIDIA GeForce RTX 3090' in text
    thread.join(timeout=20)
    assert not thread.is_alive()
    captured = capsys.readouterr()
    assert results == [0]
    assert captured.err.splitlines()[0] == (
        f"metrics scrape endpoint: http://127.0.0.1:{port}/metrics"
    )
    assert captured.out.strip()


@requires_gpu
def test_gpu_ingest_serve_keeps_json_stdout_clean(tmp_path, capsys):
    rules, pcap = _write_fixtures(tmp_path)
    port = _free_port()
    results: list[int] = []
    argv = [
        "ingest",
        "--rules",
        str(rules),
        "--engine",
        "gpu",
        "--batch-size",
        "2",
        "--json",
        "--serve",
        f"127.0.0.1:{port}",
        "--serve-seconds",
        "1",
        str(pcap),
    ]
    thread = threading.Thread(target=lambda: results.append(main(argv)))
    thread.start()
    status, _, body = _wait_for_http(port)
    assert status == 200
    assert b'firebreak_live_packets_total{engine="gpu-live"} 5' in body
    thread.join(timeout=20)
    assert not thread.is_alive()
    captured = capsys.readouterr()
    assert results == [0]
    document = json.loads(captured.out)
    assert document["engine"] == "gpu-live"
    assert "RTX 3090" in document["gpu"]
    assert "metrics scrape endpoint:" in captured.err


@requires_gpu
def test_gpu_dpdk_mq_serve_keeps_json_stdout_clean(tmp_path, capsys):
    rules, pcap = _write_fixtures(tmp_path)
    port = _free_port()
    results: list[int] = []
    argv = [
        "dpdk-mq-replay",
        "--rules",
        str(rules),
        "--engine",
        "gpu",
        "--batch-size",
        "2",
        "--json",
        "--serve",
        f"127.0.0.1:{port}",
        "--serve-seconds",
        "1",
        str(pcap),
    ]
    thread = threading.Thread(target=lambda: results.append(main(argv)))
    thread.start()
    status, _, body = _wait_for_http(port)
    assert status == 200
    assert b'firebreak_live_packets_total{engine="gpu-live"} 5' in body
    assert b"firebreak_dpdk_mq_frames_received_total" in body
    thread.join(timeout=20)
    assert not thread.is_alive()
    captured = capsys.readouterr()
    assert results == [0]
    document = json.loads(captured.out)
    assert document["engine"] == "gpu-live"
    assert document["dpdk_mq_frames_received"] == 5
    assert "RTX 3090" in document["gpu"]
    assert "metrics scrape endpoint:" in captured.err
