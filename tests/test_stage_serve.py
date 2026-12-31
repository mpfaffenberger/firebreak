"""Tests for the --serve HTTP metrics endpoint on stage CLIs."""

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

COMMANDS = ("flows", "nat", "scan", "stream-scan")

ENGINES = {
    "flows": "cpu-flow-table",
    "nat": "cpu-nat",
    "scan": "cpu-signatures",
    "stream-scan": "cpu-stream-signatures",
}

MARKERS = {
    "flows": 'firebreak_flow_packets_total{engine="cpu-flow-table"}',
    "nat": 'firebreak_nat_packets_total{engine="cpu-nat"}',
    "scan": 'firebreak_ids_matches_total{engine="cpu-signatures"}',
    "stream-scan": (
        'firebreak_stream_matches_total{engine="cpu-stream-signatures"}'
    ),
}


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


def _write_fixtures(tmp_path: Path) -> dict[str, Path]:
    signatures = tmp_path / "signatures.yaml"
    signatures.write_text(SIGNATURES, encoding="utf-8")
    nat = tmp_path / "nat.yaml"
    nat.write_text(NAT_RULES, encoding="utf-8")
    pcap = tmp_path / "sample.pcap"
    frames = [
        (1700000000, index + 1, data) for index, data in enumerate(_frames())
    ]
    pcap.write_bytes(pcapgen.pcap(frames))
    return {"signatures": signatures, "nat": nat, "pcap": pcap}


def _argv(command: str, files: dict[str, Path], extra: list[str]) -> list[str]:
    argv = [command]
    if command in ("scan", "stream-scan"):
        argv += ["--signatures", str(files["signatures"])]
    if command == "nat":
        argv += ["--nat", str(files["nat"])]
    return [*argv, *extra, str(files["pcap"])]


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
def test_stage_serve_seconds_requires_serve(tmp_path, capsys, command):
    files = _write_fixtures(tmp_path)
    rc = main(_argv(command, files, ["--serve-seconds", "1"]))
    captured = capsys.readouterr()
    assert rc == 2
    assert captured.out == ""
    assert "--serve-seconds requires --serve" in captured.err


@pytest.mark.parametrize("command", COMMANDS)
def test_stage_serve_bind_error(tmp_path, capsys, command):
    files = _write_fixtures(tmp_path)
    rc = main(
        _argv(
            command,
            files,
            ["--serve", "256.300.1.1:9105", "--serve-seconds", "1"],
        )
    )
    captured = capsys.readouterr()
    assert rc == 1
    assert captured.out == ""
    assert "error: cannot serve metrics on" in captured.err


@pytest.mark.parametrize("command", COMMANDS)
def test_stage_serves_metrics(tmp_path, capsys, command):
    files = _write_fixtures(tmp_path)
    port = _free_port()
    argv = _argv(
        command,
        files,
        ["--serve", f"127.0.0.1:{port}", "--serve-seconds", "1"],
    )
    thread, results = _serve_in_thread(argv)
    status, headers, body = _wait_for_http(port)
    assert status == 200
    assert headers["content-type"] == METRICS_CONTENT_TYPE
    text = body.decode("utf-8")
    assert MARKERS[command] in text
    assert 'firebreak_build_info{' in text
    status, _, page = _request(port, "/")
    assert status == 200
    assert MARKERS[command].split("{")[0].encode() in page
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
def test_stage_serve_keeps_json_stdout_clean(tmp_path, capsys, command):
    files = _write_fixtures(tmp_path)
    port = _free_port()
    argv = _argv(
        command,
        files,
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
    assert MARKERS[command].encode() in body
    thread.join(timeout=15)
    assert not thread.is_alive()
    captured = capsys.readouterr()
    assert results == [0]
    document = json.loads(captured.out)
    assert document["engine"] == ENGINES[command]
    assert "metrics scrape endpoint:" in captured.err


@pytest.mark.parametrize("command", COMMANDS)
def test_stage_serve_matches_prometheus_export(tmp_path, capsys, command):
    files = _write_fixtures(tmp_path)
    prom = tmp_path / "metrics.prom"
    port = _free_port()
    argv = _argv(
        command,
        files,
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
    assert MARKERS[command].encode() in body
    thread.join(timeout=15)
    assert not thread.is_alive()
    capsys.readouterr()
    assert results == [0]


@pytest.mark.parametrize("command", COMMANDS)
def test_stage_serve_ephemeral_port_cli(tmp_path, command):
    files = _write_fixtures(tmp_path)
    argv = _argv(
        command,
        files,
        ["--serve", "127.0.0.1:0", "--serve-seconds", "1"],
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
        assert MARKERS[command].encode() in body
        stdout, stderr = process.communicate(timeout=20)
        assert process.returncode == 0
        assert stdout.strip()
        assert "error:" not in stderr
    finally:
        if process.poll() is None:
            process.kill()
            process.communicate()
