"""Real RTX 3090 tests for the stage --serve HTTP metrics endpoint."""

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

SIGNATURES = """
version: 1
signatures:
  - name: http-get
    content: "GET /"
    protocol: tcp
    dst_port: 80
    severity: high
  - name: magic
    hex: "de ad be ef"
"""


def _frames() -> list[bytes]:
    payload = b"GET /index HTTP/1.1\r\nHost: example\r\n"
    return [
        pcapgen.ethernet(
            pcapgen.ipv4(
                "10.0.0.1",
                "10.0.0.2",
                6,
                pcapgen.tcp(40000, 80, flags=pcapgen.TCP_SYN, seq=1000),
            )
        ),
        pcapgen.ethernet(
            pcapgen.ipv4(
                "10.0.0.1",
                "10.0.0.2",
                6,
                pcapgen.tcp(
                    40000,
                    80,
                    flags=pcapgen.TCP_PSH | pcapgen.TCP_ACK,
                    seq=1001,
                    ack=1,
                    payload=payload,
                ),
            )
        ),
        pcapgen.ethernet(
            pcapgen.ipv4(
                "10.0.0.1",
                "10.0.0.2",
                17,
                pcapgen.udp(5353, 53, payload=b"\xde\xad\xbe\xef"),
            )
        ),
        pcapgen.ethernet(b"\x00" * 28, ethertype=0x0806),
    ]


def _write_fixtures(tmp_path: Path) -> tuple[Path, Path]:
    signatures = tmp_path / "signatures.yaml"
    signatures.write_text(SIGNATURES, encoding="utf-8")
    pcap = tmp_path / "sample.pcap"
    frames = [
        (1700000000, index + 1, data) for index, data in enumerate(_frames())
    ]
    pcap.write_bytes(pcapgen.pcap(frames))
    return signatures, pcap


def _request(port: int, path: str = "/metrics") -> tuple[int, dict[str, str], bytes]:
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
    try:
        connection.request("GET", path)
        response = connection.getresponse()
        body = response.read()
        headers = {key.lower(): value for key, value in response.getheaders()}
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
def test_gpu_scan_serve_metrics(tmp_path, capsys):
    signatures, pcap = _write_fixtures(tmp_path)
    port = _free_port()
    results: list[int] = []
    argv = [
        "scan",
        "--signatures",
        str(signatures),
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
    assert 'firebreak_ids_matches_total{engine="gpu-signatures"} 2' in text
    assert 'firebreak_ids_alerts_total{engine="gpu-signatures",severity="high"} 1' in text
    status, _, page = _request(port, "/")
    assert status == 200
    assert b'firebreak_ids_matches_total' in page
    status, _, health = _request(port, "/healthz")
    assert status == 200
    assert health == b"ok\n"
    thread.join(timeout=20)
    assert not thread.is_alive()
    captured = capsys.readouterr()
    assert results == [0]
    assert captured.err.splitlines()[0] == (
        f"metrics scrape endpoint: http://127.0.0.1:{port}/metrics"
    )
    assert captured.out.strip()


@requires_gpu
def test_gpu_scan_serve_keeps_json_stdout_clean(tmp_path, capsys):
    signatures, pcap = _write_fixtures(tmp_path)
    port = _free_port()
    results: list[int] = []
    argv = [
        "scan",
        "--signatures",
        str(signatures),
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
    assert b'firebreak_ids_matches_total{engine="gpu-signatures"} 2' in body
    thread.join(timeout=20)
    assert not thread.is_alive()
    captured = capsys.readouterr()
    assert results == [0]
    document = json.loads(captured.out)
    assert document["engine"] == "gpu-signatures"
    assert document["total_matches"] == 2
    assert "metrics scrape endpoint:" in captured.err
