import http.server
import json
import os
import pathlib
import re
import shutil
import socket
import subprocess
import sys
import threading

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
BLOOD_DIR = ROOT / "blood"
BLOOD_ENTRY = "firebreak.main"

RULES = "blood/fixtures/rules.yaml"
SAMPLE = "blood/fixtures/sample-us.pcap"


class _CollectorServer(http.server.ThreadingHTTPServer):
    daemon_threads = True


class _Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or "0")
        body = self.rfile.read(length)
        srv = self.server
        srv.requests.append(
            {
                "requestline": self.requestline,
                "path": self.path,
                "headers": {k.lower(): v for k, v in self.headers.items()},
                "body": body,
            }
        )
        mode = srv.mode
        kind = mode[0]
        if kind == "ok":
            self._send(200, b"")
        elif kind == "status":
            data = mode[2]
            if isinstance(data, str):
                data = data.encode("utf-8")
            self._send(mode[1], data)
        elif kind == "chunked":
            data = mode[1]
            self.send_response(200)
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            for i in range(0, len(data), 2):
                piece = data[i : i + 2]
                self.wfile.write(b"%x\r\n" % len(piece) + piece + b"\r\n")
            self.wfile.write(b"0\r\n\r\n")
            self.wfile.flush()
        elif kind == "close":
            self.send_response(200)
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(mode[1])
            self.wfile.flush()
            self.close_connection = True

    def _send(self, status, body):
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)
        self.wfile.flush()

    def log_message(self, *args):
        pass


@pytest.fixture(scope="module")
def collector():
    srv = _CollectorServer(("127.0.0.1", 0), _Handler)
    srv.mode = ("ok",)
    srv.requests = []
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    srv.base_url = "http://127.0.0.1:%d" % srv.server_address[1]
    yield srv
    srv.shutdown()
    srv.server_close()
    thread.join(timeout=5)


def _normalize_newlines(text: str) -> str:
    return text.replace("\r\n", "\n")


def _error_text(stderr: bytes) -> str:
    text = _normalize_newlines(stderr.decode("utf-8", errors="replace"))
    lines = [line for line in text.splitlines() if line.strip()]
    assert lines, stderr
    return lines[-1].split("error: ", 1)[-1]


_TS_RE = re.compile(r'"(timeUnixNano|startTimeUnixNano)":"\d+"')


def _normalize_otlp_body(body: bytes) -> str:
    text = body.decode("utf-8")
    return _TS_RE.sub(r'"\1":"<TS>"', text)


def _closed_port() -> int:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


@pytest.fixture(scope="module")
def blood_bin():
    blood = os.environ.get("BLOOD_BIN") or shutil.which("blood")
    if not blood:
        pytest.skip(
            "Blood toolchain not installed (set BLOOD_BIN or put blood on PATH)"
        )
    return blood


@pytest.fixture(scope="module")
def blood_exe(blood_bin, tmp_path_factory):
    suffix = ".exe" if os.name == "nt" else ""
    out = tmp_path_factory.mktemp("blood-otlp-bin") / (
        "firebreak-blood" + suffix
    )
    result = subprocess.run(
        [blood_bin, "build", BLOOD_ENTRY, "-o", str(out)],
        cwd=BLOOD_DIR,
        capture_output=True,
    )
    if result.returncode != 0:
        pytest.fail(
            "blood build failed:\n"
            + result.stdout.decode("utf-8", errors="replace")
            + result.stderr.decode("utf-8", errors="replace")
        )
    return out


@pytest.fixture(scope="module")
def commands(blood_exe):
    return {"python": [sys.executable, "-m", "firebreak"], "blood": [str(blood_exe)]}


def _run_cli(cmd, args):
    return subprocess.run(cmd + args, cwd=ROOT, capture_output=True, timeout=60)


def test_otlp_endpoint_post_matches_python(commands, collector, tmp_path):
    collector.mode = ("ok",)
    endpoint = collector.base_url + "/v1/metrics?x=1"
    results = {}
    posts = {}
    for name, cmd in commands.items():
        collector.requests.clear()
        out_file = tmp_path / ("otlp-%s.json" % name)
        args = [
            "live-apply",
            "--rules",
            RULES,
            "--json",
            "--otlp-file",
            str(out_file),
            "--otlp-endpoint",
            endpoint,
            "--otlp-header",
            "Authorization=Bearer t",
            "--otlp-header",
            "X-A=1",
            "--otlp-header",
            "X-A=2",
            "--otlp-header",
            "content-type=text/plain",
            SAMPLE,
        ]
        res = _run_cli(cmd, args)
        assert res.returncode == 0, res.stderr
        assert len(collector.requests) == 1
        results[name] = res
        posts[name] = collector.requests[0]
        assert out_file.exists()
        file_text = out_file.read_bytes().rstrip(b"\r\n")
        assert _normalize_otlp_body(file_text) == _normalize_otlp_body(
            collector.requests[0]["body"]
        )

    py = results["python"]
    bd = results["blood"]
    assert _normalize_newlines(py.stdout.decode()) == _normalize_newlines(
        bd.stdout.decode()
    )
    py_err = _normalize_newlines(py.stderr.decode()).strip()
    bd_err = _normalize_newlines(bd.stderr.decode()).strip()
    assert py_err == bd_err
    match = re.match(r"^otlp export: (\d+) samples to (.+) \(HTTP 200\)$", bd_err)
    assert match, bd_err
    assert match.group(2) == endpoint
    assert int(match.group(1)) > 0

    p_post = posts["python"]
    b_post = posts["blood"]
    expected_line = "POST /v1/metrics?x=1 HTTP/1.1"
    assert p_post["requestline"] == expected_line
    assert b_post["requestline"] == expected_line
    for header in (
        "host",
        "content-type",
        "content-length",
        "connection",
        "authorization",
        "x-a",
    ):
        assert p_post["headers"][header] == b_post["headers"][header], header
    assert b_post["headers"]["host"] == endpoint.split("://", 1)[1].split("/", 1)[0]
    assert b_post["headers"]["content-type"] == "application/json"
    assert b_post["headers"]["authorization"] == "Bearer t"
    assert b_post["headers"]["x-a"] == "2"
    assert _normalize_otlp_body(p_post["body"]) == _normalize_otlp_body(
        b_post["body"]
    )
    assert "resourceMetrics" in json.loads(b_post["body"])


def test_otlp_equals_forms_and_header_trimming_match_python(commands, collector):
    collector.mode = ("ok",)
    endpoint = collector.base_url + "/v1/metrics"
    args = [
        "live-apply",
        "--rules",
        RULES,
        "--otlp-endpoint=" + endpoint,
        "--otlp-header=X-Trace=abc",
        "--otlp-header",
        " X-Note = spaced ",
        "--otlp-header",
        "A=B=C",
        SAMPLE,
    ]
    results = {}
    posts = {}
    for name, cmd in commands.items():
        collector.requests.clear()
        res = _run_cli(cmd, args)
        assert res.returncode == 0, res.stderr
        assert len(collector.requests) == 1
        results[name] = res
        posts[name] = collector.requests[0]
    assert _normalize_newlines(results["python"].stdout.decode()) == _normalize_newlines(
        results["blood"].stdout.decode()
    )
    assert _normalize_newlines(
        results["python"].stderr.decode()
    ) == _normalize_newlines(results["blood"].stderr.decode())
    for header in ("x-trace", "x-note", "a", "content-type", "host", "content-length"):
        assert posts["blood"]["headers"][header] == posts["python"]["headers"][header]
    assert posts["blood"]["headers"]["x-trace"] == "abc"
    assert posts["blood"]["headers"]["x-note"] == "spaced"
    assert posts["blood"]["headers"]["a"] == "B=C"


def test_otlp_endpoint_is_trimmed_like_python(commands, collector):
    collector.mode = ("ok",)
    trimmed = collector.base_url + "/v1/metrics"
    results = {}
    for name, cmd in commands.items():
        collector.requests.clear()
        res = _run_cli(
            cmd,
            ["live-apply", "--rules", RULES, "--otlp-endpoint", "  " + trimmed + "  ", SAMPLE],
        )
        assert res.returncode == 0, res.stderr
        assert len(collector.requests) == 1
        results[name] = res
    assert _normalize_newlines(
        results["python"].stderr.decode()
    ) == _normalize_newlines(results["blood"].stderr.decode())
    assert trimmed in results["blood"].stderr.decode()


def test_otlp_export_runs_before_serving_line(commands, collector):
    collector.mode = ("ok",)
    endpoint = collector.base_url + "/v1/metrics"
    results = {}
    for name, cmd in commands.items():
        collector.requests.clear()
        res = _run_cli(
            cmd,
            [
                "live-apply",
                "--rules",
                RULES,
                "--otlp-endpoint",
                endpoint,
                "--serve",
                "127.0.0.1:0",
                "--serve-seconds",
                "1",
                SAMPLE,
            ],
        )
        assert res.returncode == 0, (name, res.stderr)
        assert len(collector.requests) == 1
        results[name] = res
    py_lines = [
        line
        for line in _normalize_newlines(results["python"].stderr.decode()).splitlines()
        if line.strip()
    ]
    bd_lines = [
        line
        for line in _normalize_newlines(results["blood"].stderr.decode()).splitlines()
        if line.strip()
    ]
    assert py_lines[0] == bd_lines[0]
    assert bd_lines[0].startswith("otlp export: ") and bd_lines[0].endswith(
        " samples to %s (HTTP 200)" % endpoint
    )
    assert "http://" in bd_lines[1] and bd_lines[1].endswith("/metrics")


@pytest.mark.parametrize(
    "status, body",
    [
        (503, "collector overloaded\n"),
        (500, "  \n "),
        (404, "not found"),
        (400, "x" * 250 + "TAIL"),
        (500, "\u00e9" * 220),
    ],
)
def test_otlp_status_error_matches_python(commands, collector, status, body):
    collector.mode = ("status", status, body)
    endpoint = collector.base_url + "/v1/metrics"
    results = {}
    for name, cmd in commands.items():
        collector.requests.clear()
        res = _run_cli(
            cmd,
            ["live-apply", "--rules", RULES, "--json", "--otlp-endpoint", endpoint, SAMPLE],
        )
        assert res.returncode == 1, (name, res.stderr)
        assert res.stdout == b""
        assert len(collector.requests) == 1
        results[name] = res
    py_err = _error_text(results["python"].stderr)
    bd_err = _error_text(results["blood"].stderr)
    assert py_err == bd_err
    prefix = "cannot export OTLP metrics to %s: OTLP endpoint %s returned HTTP %d" % (
        endpoint,
        endpoint,
        status,
    )
    assert bd_err.startswith(prefix)


@pytest.mark.parametrize("mode", [("chunked", b"chunk-ok"), ("close", b"close-ok")])
def test_otlp_streamed_responses_match_python(commands, collector, mode):
    collector.mode = mode
    endpoint = collector.base_url + "/v1/metrics"
    results = {}
    for name, cmd in commands.items():
        collector.requests.clear()
        res = _run_cli(
            cmd,
            ["live-apply", "--rules", RULES, "--otlp-endpoint", endpoint, SAMPLE],
        )
        assert res.returncode == 0, (name, res.stderr)
        assert len(collector.requests) == 1
        results[name] = res
    assert _normalize_newlines(
        results["python"].stdout.decode()
    ) == _normalize_newlines(results["blood"].stdout.decode())
    assert _normalize_newlines(
        results["python"].stderr.decode()
    ) == _normalize_newlines(results["blood"].stderr.decode())


def test_otlp_connection_refused_matches_python(commands, collector):
    endpoint = "http://127.0.0.1:%d/v1/metrics" % _closed_port()
    results = {}
    for name, cmd in commands.items():
        res = _run_cli(
            cmd,
            ["live-apply", "--rules", RULES, "--otlp-endpoint", endpoint, SAMPLE],
        )
        assert res.returncode == 1, (name, res.stderr)
        assert res.stdout == b""
        results[name] = res
    prefix = "cannot export OTLP metrics to %s: OTLP export to %s failed: " % (
        endpoint,
        endpoint,
    )
    assert _error_text(results["python"].stderr).startswith(prefix)
    assert _error_text(results["blood"].stderr).startswith(prefix)


@pytest.mark.parametrize(
    "endpoint",
    [
        "",
        "   ",
        "collector:4318",
        "ftp://host/v1/metrics",
        "http://",
        "http:///v1/metrics",
        "http://@/x",
        "http://:4318/v1/metrics",
        "http:host",
        "1http://x",
        "http://[::1/x",
    ],
)
def test_otlp_invalid_endpoint_matches_python(commands, endpoint):
    results = {}
    for name, cmd in commands.items():
        res = _run_cli(
            cmd,
            ["live-apply", "--rules", RULES, "--otlp-endpoint", endpoint, SAMPLE],
        )
        assert res.returncode == 2, (name, endpoint, res.stderr)
        assert res.stdout == b""
        results[name] = res
    py_err = _error_text(results["python"].stderr)
    bd_err = _error_text(results["blood"].stderr)
    assert py_err == bd_err
    assert bd_err.startswith("argument --otlp-endpoint: ")


@pytest.mark.parametrize(
    "spec",
    [
        "nohdr",
        "=value",
        "Name=",
        "Name=   ",
        " = ",
        "Name=va\nlue",
        "Na\nme=value",
    ],
)
def test_otlp_invalid_header_matches_python(commands, spec):
    results = {}
    for name, cmd in commands.items():
        res = _run_cli(
            cmd, ["live-apply", "--rules", RULES, "--otlp-header", spec, SAMPLE]
        )
        assert res.returncode == 2, (name, spec, res.stderr)
        assert res.stdout == b""
        results[name] = res
    py_err = _error_text(results["python"].stderr)
    bd_err = _error_text(results["blood"].stderr)
    assert py_err == bd_err
    assert bd_err.startswith("argument --otlp-header: ")


def test_otlp_header_requires_endpoint(commands):
    results = {}
    for name, cmd in commands.items():
        res = _run_cli(
            cmd, ["live-apply", "--rules", RULES, "--otlp-header", "A=B", SAMPLE]
        )
        assert res.returncode == 2, (name, res.stderr)
        assert res.stdout == b""
        results[name] = res
    py_err = _error_text(results["python"].stderr)
    bd_err = _error_text(results["blood"].stderr)
    assert bd_err == "--otlp-header requires --otlp-endpoint"
    assert py_err == bd_err


@pytest.mark.parametrize(
    "tail",
    [
        ["--otlp-endpoint"],
        ["--otlp-header"],
        ["--otlp-endpoint", "--json"],
        ["--otlp-header", "--json"],
    ],
)
def test_otlp_missing_flag_values_match_python(commands, tail):
    results = {}
    for name, cmd in commands.items():
        res = _run_cli(cmd, ["live-apply", "--rules", RULES, SAMPLE] + tail)
        assert res.returncode == 2, (name, tail, res.stderr)
        assert res.stdout == b""
        results[name] = res
    py_err = _error_text(results["python"].stderr)
    bd_err = _error_text(results["blood"].stderr)
    assert bd_err == "argument %s: expected one argument" % tail[0]
    assert py_err == bd_err


def test_otlp_flags_need_positional(commands):
    for name, cmd in commands.items():
        res = _run_cli(cmd, ["live-apply", "--rules", RULES, "--otlp-header", "A=B"])
        assert res.returncode == 2, (name, res.stderr)
        assert res.stdout == b""
        assert b"usage:" in res.stderr
