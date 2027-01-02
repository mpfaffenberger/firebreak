import http.client
import os
import pathlib
import re
import shutil
import subprocess
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
BLOOD_DIR = ROOT / "blood"
BLOOD_ENTRY = "firebreak.main"

RULES = "blood/fixtures/rules.yaml"
SAMPLE = "blood/fixtures/sample-us.pcap"
NAT_CFG = "blood/fixtures/nat-snat.yaml"
SIGNATURES = "blood/fixtures/signatures.yaml"
SCAN_SAMPLE = "blood/fixtures/scan-sample.pcap"
STREAM_SAMPLE = "blood/fixtures/stream-sample.pcap"
XDP_APPLY_RULES = "blood/fixtures/xdp-apply-rules.yaml"
XDP_APPLY_SAMPLE = "blood/fixtures/xdp-apply-sample.pcap"

SERVE_CASES = {
    "flows": [SAMPLE],
    "nat": ["--nat", NAT_CFG, SAMPLE],
    "scan": ["--signatures", SIGNATURES, SCAN_SAMPLE],
    "stream-scan": ["--signatures", SIGNATURES, STREAM_SAMPLE],
    "live-apply": ["--rules", RULES, SAMPLE],
    "ingest": ["--rules", RULES, SAMPLE],
    "xdp-apply": ["--rules", XDP_APPLY_RULES, XDP_APPLY_SAMPLE],
    "dpdk-replay": ["--rules", XDP_APPLY_RULES, XDP_APPLY_SAMPLE],
    "dpdk-mq-replay": ["--rules", RULES, SAMPLE],
    "dpdk-adapter": ["--rules", RULES, SAMPLE],
    "dpdk-burst": ["--rules", XDP_APPLY_RULES, XDP_APPLY_SAMPLE],
    "xdp-replay": ["--rules", RULES, SAMPLE],
    "xdp-adapter": ["--rules", XDP_APPLY_RULES, XDP_APPLY_SAMPLE],
}


def _normalize_newlines(text: str) -> str:
    return text.replace("\r\n", "\n")


def _error_text(stderr: bytes) -> str:
    text = _normalize_newlines(stderr.decode("utf-8", errors="replace"))
    lines = [line for line in text.splitlines() if line.strip()]
    assert lines, stderr
    return lines[-1].split("error: ", 1)[-1]


def _normalize_dashboard(text: str) -> str:
    return re.sub(
        r"at \d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} UTC",
        "at <STAMP>",
        text,
    )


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
    out = tmp_path_factory.mktemp("blood-serve-bin") / (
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


def _start_serving(cmd, args, extra=()):
    proc = subprocess.Popen(
        cmd + args + list(extra),
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    line = proc.stderr.readline().decode("utf-8", errors="replace").strip()
    match = re.search(r"http://(.*):(\d+)/metrics", line)
    if not match:
        out, err = proc.communicate(timeout=30)
        raise AssertionError(
            "missing scrape endpoint line: %r\nstdout=%r\nstderr=%r"
            % (line, out, err)
        )
    return proc, line, match.group(1), int(match.group(2))


def _http(host, port, method, path):
    conn = http.client.HTTPConnection(host, port, timeout=10)
    try:
        conn.request(method, path)
        resp = conn.getresponse()
        body = resp.read()
        return (
            resp.status,
            resp.getheader("Content-Type"),
            resp.getheader("Content-Length"),
            resp.getheader("Allow"),
            body,
        )
    finally:
        conn.close()


def _finish(proc):
    out, err = proc.communicate(timeout=30)
    return out, err


@pytest.mark.parametrize("name", sorted(SERVE_CASES))
def test_serve_seconds_requires_serve(commands, name):
    args = [name] + SERVE_CASES[name] + ["--serve-seconds", "2"]
    py = _run_cli(commands["python"], args)
    bd = _run_cli(commands["blood"], args)
    assert py.returncode == 2
    assert bd.returncode == 2
    assert py.stdout == b""
    assert bd.stdout == b""
    assert _error_text(py.stderr) == "--serve-seconds requires --serve"
    assert _error_text(bd.stderr) == _error_text(py.stderr)


def test_serve_seconds_requires_serve_after_missing_positional(commands):
    args = ["flows", "--serve-seconds", "2"]
    py = _run_cli(commands["python"], args)
    bd = _run_cli(commands["blood"], args)
    assert py.returncode == 2
    assert bd.returncode == 2
    assert bd.stdout == b""
    assert b"usage:" in bd.stderr


@pytest.mark.parametrize(
    "name,args",
    [
        ("flows", ["flows", SAMPLE, "--serve"]),
        ("flows", ["flows", SAMPLE, "--serve-seconds"]),
        ("flows", ["flows", "--serve", "--json", SAMPLE]),
        ("flows", ["flows", "--serve", SAMPLE]),
        ("xdp-replay", ["xdp-replay", SAMPLE, "--serve"]),
        ("xdp-replay", ["xdp-replay", "--serve", "--rules", RULES, SAMPLE]),
    ],
)
def test_serve_flag_missing_value(commands, name, args):
    py = _run_cli(commands["python"], args)
    bd = _run_cli(commands["blood"], args)
    assert py.returncode == 2
    assert bd.returncode == 2
    assert bd.stdout == b""
    assert _error_text(bd.stderr) == _error_text(py.stderr)


@pytest.mark.parametrize(
    "value",
    [
        "",
        "abc",
        "127.0.0.1:70000",
        "127.0.0.1:-5",
        "-5",
        "127.0.0.1: 9x",
        "a:b",
    ],
)
def test_serve_endpoint_validation(commands, value):
    args = ["flows", "--serve", value, SAMPLE]
    py = _run_cli(commands["python"], args)
    bd = _run_cli(commands["blood"], args)
    assert py.returncode == 2
    assert bd.returncode == 2
    assert bd.stdout == b""
    assert _error_text(bd.stderr) == _error_text(py.stderr)


def test_serve_endpoint_validation_equals_form(commands):
    args = ["flows", "--serve=127.0.0.1:70000", SAMPLE]
    py = _run_cli(commands["python"], args)
    bd = _run_cli(commands["blood"], args)
    assert py.returncode == 2
    assert bd.returncode == 2
    assert _error_text(bd.stderr) == _error_text(py.stderr)


@pytest.mark.parametrize("value", ["0", "-1", "abc"])
def test_serve_seconds_validation(commands, value):
    args = ["flows", "--serve", "127.0.0.1:0", "--serve-seconds", value, SAMPLE]
    py = _run_cli(commands["python"], args)
    bd = _run_cli(commands["blood"], args)
    assert py.returncode == 2
    assert bd.returncode == 2
    assert bd.stdout == b""
    assert _error_text(bd.stderr) == _error_text(py.stderr)


def test_serve_bind_failure(commands):
    args = ["flows", "--serve", "256.300.1.1:9105", "--serve-seconds", "1", SAMPLE]
    py = _run_cli(commands["python"], args)
    bd = _run_cli(commands["blood"], args)
    assert py.returncode == 1
    assert bd.returncode == 1
    assert py.stdout == b""
    assert bd.stdout == b""
    prefix = "error: cannot serve metrics on 256.300.1.1:9105:"
    assert prefix in _normalize_newlines(py.stderr.decode())
    assert prefix in _normalize_newlines(bd.stderr.decode())


ROUTES = [
    ("GET", "/metrics"),
    ("GET", "/metrics?x=1"),
    ("GET", "/healthz"),
    ("HEAD", "/healthz"),
    ("GET", "/nope"),
    ("POST", "/healthz"),
    ("GET", "/dashboard"),
    ("GET", "/"),
]


def _scrape(cmd, args, seconds, requests):
    extra = ["--serve", "127.0.0.1:0", "--serve-seconds", str(seconds)]
    proc, line, host, port = _start_serving(cmd, args, extra)
    try:
        results = {}
        for method, path in requests:
            results[(method, path)] = _http(host, port, method, path)
    finally:
        out, err = _finish(proc)
    assert proc.returncode == 0, (proc.returncode, out, err)
    return line, results, out, err


def test_serve_routes_match_python(commands):
    args = ["flows", SAMPLE]
    py_line, py_res, py_out, py_err = _scrape(commands["python"], args, 2, ROUTES)
    bd_line, bd_res, bd_out, bd_err = _scrape(commands["blood"], args, 2, ROUTES)

    assert py_line.startswith("metrics scrape endpoint: http://127.0.0.1:")
    assert bd_line.startswith("metrics scrape endpoint: http://127.0.0.1:")
    assert py_line.endswith("/metrics")
    assert bd_line.endswith("/metrics")
    for key in ROUTES:
        py_resp = py_res[key]
        bd_resp = bd_res[key]
        if key[1] in ("/dashboard", "/"):
            assert bd_resp[:4] == py_resp[:4], (key, py_resp[:4], bd_resp[:4])
            py_body = _normalize_dashboard(py_resp[4].decode("utf-8"))
            bd_body = _normalize_dashboard(bd_resp[4].decode("utf-8"))
            assert bd_body == py_body, key
        else:
            assert bd_resp == py_resp, key
    metrics_body = py_res[("GET", "/metrics")][4]
    assert b"firebreak_" in metrics_body
    assert py_res[("GET", "/metrics?x=1")][4] == metrics_body
    assert bd_res[("GET", "/metrics?x=1")][4] == metrics_body
    assert bd_res[("HEAD", "/healthz")][4] == b""
    assert bd_res[("GET", "/nope")][4] == b"not found\n"
    assert bd_res[("POST", "/healthz")][3] == "GET, HEAD"
    assert _normalize_newlines(bd_out.decode()) == _normalize_newlines(py_out.decode())
    bd_lines = [ln for ln in _normalize_newlines(bd_err.decode()).splitlines() if ln.strip()]
    assert all("metrics scrape endpoint" in ln for ln in bd_lines)


@pytest.mark.parametrize("name", sorted(SERVE_CASES))
def test_serve_metrics_match_python(commands, name):
    args = [name] + SERVE_CASES[name]
    reqs = [("GET", "/metrics"), ("GET", "/dashboard")]
    py_line, py_res, py_out, py_err = _scrape(commands["python"], args, 1, reqs)
    bd_line, bd_res, bd_out, bd_err = _scrape(commands["blood"], args, 1, reqs)
    py_metrics = py_res[("GET", "/metrics")]
    bd_metrics = bd_res[("GET", "/metrics")]
    assert py_metrics[0] == 200
    assert py_metrics[1] == "text/plain; version=0.0.4; charset=utf-8"
    assert bd_metrics == py_metrics
    py_dash = py_res[("GET", "/dashboard")]
    bd_dash = bd_res[("GET", "/dashboard")]
    assert bd_dash[:4] == py_dash[:4]
    assert _normalize_dashboard(
        bd_dash[4].decode("utf-8")
    ) == _normalize_dashboard(py_dash[4].decode("utf-8"))
    assert _normalize_newlines(bd_out.decode()) == _normalize_newlines(py_out.decode())
    assert bd_line.startswith("metrics scrape endpoint: http://127.0.0.1:")


def test_serve_metrics_match_prometheus_export(commands, tmp_path):
    prom = tmp_path / "flows.prom"
    args = ["flows", "--prometheus", str(prom), SAMPLE]
    reqs = [("GET", "/metrics")]
    py_line, py_res, py_out, py_err = _scrape(commands["python"], args, 1, reqs)
    exported = _normalize_newlines(prom.read_text(encoding="utf-8"))
    prom.unlink()
    bd_line, bd_res, bd_out, bd_err = _scrape(commands["blood"], args, 1, reqs)
    exported_blood = _normalize_newlines(prom.read_text(encoding="utf-8"))
    assert _normalize_newlines(bd_res[("GET", "/metrics")][4].decode("utf-8")) == exported_blood
    assert _normalize_newlines(py_res[("GET", "/metrics")][4].decode("utf-8")) == exported
    assert exported_blood == exported
    expected = ROOT / "blood/fixtures/sample-us.flows.expected.prom"
    assert exported == _normalize_newlines(expected.read_text(encoding="utf-8"))


def test_serve_equals_forms(commands):
    extra = ["--serve=127.0.0.1:0", "--serve-seconds=2"]
    py_proc, py_line, py_host, py_port = _start_serving(
        commands["python"], ["flows"], extra + [SAMPLE]
    )
    try:
        py_health = _http(py_host, py_port, "GET", "/healthz")
    finally:
        py_out, py_err = _finish(py_proc)
    bd_proc, bd_line, bd_host, bd_port = _start_serving(
        commands["blood"], ["flows"], extra + [SAMPLE]
    )
    try:
        bd_health = _http(bd_host, bd_port, "GET", "/healthz")
        bd_metrics = _http(bd_host, bd_port, "GET", "/metrics")
    finally:
        bd_out, bd_err = _finish(bd_proc)
    assert py_proc.returncode == 0
    assert bd_proc.returncode == 0
    assert py_health == bd_health
    assert bd_health[4] == b"ok\n"
    assert b"firebreak_" in bd_metrics[4]
    assert _normalize_newlines(bd_out.decode()) == _normalize_newlines(py_out.decode())


def test_serve_localhost_endpoint_line(commands):
    extra = ["--serve", "localhost:0", "--serve-seconds", "1"]
    py_proc, py_line, py_host, py_port = _start_serving(
        commands["python"], ["flows"], extra + [SAMPLE]
    )
    py_out, py_err = _finish(py_proc)
    bd_proc, bd_line, bd_host, bd_port = _start_serving(
        commands["blood"], ["flows"], extra + [SAMPLE]
    )
    bd_out, bd_err = _finish(bd_proc)
    assert py_proc.returncode == 0
    assert bd_proc.returncode == 0
    assert py_line.startswith("metrics scrape endpoint: http://localhost:")
    assert bd_line.startswith("metrics scrape endpoint: http://localhost:")
    assert bd_line.endswith("/metrics")
    assert _normalize_newlines(bd_out.decode()) == _normalize_newlines(py_out.decode())
