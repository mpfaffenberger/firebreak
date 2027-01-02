import os
import pathlib
import re
import shutil
import subprocess
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
BLOOD_DIR = ROOT / "blood"
FIXTURES = BLOOD_DIR / "fixtures"
GPU_SIGNATURES = "blood/fixtures/gpu-scan-signatures.yaml"
GPU_PCAP = "blood/fixtures/gpu-scan-sample.pcap"
GPU_PCAP_NAME = "gpu-scan-sample"
SHARED_PCAPS = [
    "scan-sample.pcap",
    "sample-us.pcap",
    "sample-ns-be.pcap",
    "scan-empty.pcap",
]
DASHBOARD_STAMP = re.compile(
    r" at \d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} UTC"
)
OTLP_STAMP = re.compile(r'"(timeUnixNano|startTimeUnixNano)":"\d+"')


def _norm(data: bytes) -> str:
    return data.decode("utf-8").replace("\r\n", "\n")


def _read_fixture(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


def _gpu_available() -> bool:
    try:
        from firebreak.gpu import gpu_available
    except Exception:
        return False
    try:
        return bool(gpu_available())
    except Exception:
        return False


requires_gpu = pytest.mark.skipif(
    not _gpu_available(), reason="CUDA device/toolchain unavailable"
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
    out = tmp_path_factory.mktemp("blood-gpu-scan-bin") / (
        "firebreak-blood" + suffix
    )
    result = subprocess.run(
        [blood_bin, "build", "firebreak.main", "-o", str(out)],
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


def _scan_base(cmd):
    return cmd + [
        "scan",
        "--signatures",
        GPU_SIGNATURES,
        "--engine",
        "gpu",
        "--batch-size",
        "3",
        "--threads",
        "64",
    ]


@requires_gpu
def test_python_gpu_reference_matches_recorded_goldens(tmp_path):
    base = _scan_base([sys.executable, "-m", "firebreak"])

    result = subprocess.run(
        base + [GPU_PCAP], cwd=ROOT, capture_output=True
    )
    assert result.returncode == 0, _norm(result.stderr)
    assert _norm(result.stdout) == _read_fixture(
        GPU_PCAP_NAME + ".gpu-scan.expected.txt"
    )

    result = subprocess.run(
        base + ["--json", GPU_PCAP], cwd=ROOT, capture_output=True
    )
    assert result.returncode == 0, _norm(result.stderr)
    assert _norm(result.stdout) == _read_fixture(
        GPU_PCAP_NAME + ".gpu-scan.expected.json"
    )

    alerts = tmp_path / "alerts.jsonl"
    result = subprocess.run(
        base + ["--alerts", str(alerts), GPU_PCAP],
        cwd=ROOT,
        capture_output=True,
    )
    assert result.returncode == 0, _norm(result.stderr)
    assert alerts.read_text(encoding="utf-8").replace("\r\n", "\n") == (
        _read_fixture(GPU_PCAP_NAME + ".gpu-scan.alerts.expected.jsonl")
    )

    prom = tmp_path / "metrics.prom"
    html = tmp_path / "dashboard.html"
    otlp = tmp_path / "otlp.json"
    result = subprocess.run(
        base
        + [
            "--prometheus",
            str(prom),
            "--dashboard",
            str(html),
            "--otlp-file",
            str(otlp),
            GPU_PCAP,
        ],
        cwd=ROOT,
        capture_output=True,
    )
    assert result.returncode == 0, _norm(result.stderr)
    assert prom.read_text(encoding="utf-8").replace("\r\n", "\n") == (
        _read_fixture(GPU_PCAP_NAME + ".gpu-scan.expected.prom")
    )
    html_text = html.read_text(encoding="utf-8").replace("\r\n", "\n")
    html_text = DASHBOARD_STAMP.sub(" at __GENERATED_AT__", html_text)
    assert html_text == _read_fixture(
        GPU_PCAP_NAME + ".gpu-scan.expected.html"
    )
    otlp_text = otlp.read_text(encoding="utf-8").replace("\r\n", "\n")
    otlp_text = OTLP_STAMP.sub(
        r'"\1":"__TIME_UNIX_NANO__"', otlp_text
    )
    assert otlp_text == _read_fixture(
        GPU_PCAP_NAME + ".gpu-scan.expected.otlp.json"
    )


def test_blood_gpu_scan_regex_rejection_matches_python(
    blood_exe,
):
    extra = [
        "--signatures",
        "blood/fixtures/signatures.yaml",
        "--engine",
        "gpu",
        GPU_PCAP,
    ]
    expected = _read_fixture("gpu-scan-regex.expected.err")
    for cmd in ([sys.executable, "-m", "firebreak"], [str(blood_exe)]):
        result = subprocess.run(
            cmd + ["scan"] + extra, cwd=ROOT, capture_output=True
        )
        assert result.returncode == 2
        assert result.stdout == b""
        stderr = _norm(result.stderr)
        assert "CPU-only" in stderr
        assert stderr == expected


@requires_gpu
def test_blood_gpu_scan_cli_matches_goldens(blood_exe, tmp_path):
    base = _scan_base([str(blood_exe)])

    result = subprocess.run(
        base + [GPU_PCAP], cwd=ROOT, capture_output=True
    )
    assert result.returncode == 0, _norm(result.stderr)
    assert _norm(result.stdout) == _read_fixture(
        GPU_PCAP_NAME + ".gpu-scan.expected.txt"
    )

    result = subprocess.run(
        base + ["--json", GPU_PCAP], cwd=ROOT, capture_output=True
    )
    assert result.returncode == 0, _norm(result.stderr)
    assert _norm(result.stdout) == _read_fixture(
        GPU_PCAP_NAME + ".gpu-scan.expected.json"
    )

    alerts = tmp_path / "alerts.jsonl"
    result = subprocess.run(
        base + ["--alerts", str(alerts), GPU_PCAP],
        cwd=ROOT,
        capture_output=True,
    )
    assert result.returncode == 0, _norm(result.stderr)
    assert alerts.read_text(encoding="utf-8").replace("\r\n", "\n") == (
        _read_fixture(GPU_PCAP_NAME + ".gpu-scan.alerts.expected.jsonl")
    )

    prom = tmp_path / "metrics.prom"
    html = tmp_path / "dashboard.html"
    otlp = tmp_path / "otlp.json"
    result = subprocess.run(
        base
        + [
            "--prometheus",
            str(prom),
            "--dashboard",
            str(html),
            "--otlp-file",
            str(otlp),
            GPU_PCAP,
        ],
        cwd=ROOT,
        capture_output=True,
    )
    assert result.returncode == 0, _norm(result.stderr)
    assert prom.read_text(encoding="utf-8").replace("\r\n", "\n") == (
        _read_fixture(GPU_PCAP_NAME + ".gpu-scan.expected.prom")
    )
    html_text = html.read_text(encoding="utf-8").replace("\r\n", "\n")
    html_text = DASHBOARD_STAMP.sub(" at __GENERATED_AT__", html_text)
    assert html_text == _read_fixture(
        GPU_PCAP_NAME + ".gpu-scan.expected.html"
    )
    otlp_text = otlp.read_text(encoding="utf-8").replace("\r\n", "\n")
    otlp_text = OTLP_STAMP.sub(
        r'"\1":"__TIME_UNIX_NANO__"', otlp_text
    )
    assert otlp_text == _read_fixture(
        GPU_PCAP_NAME + ".gpu-scan.expected.otlp.json"
    )

    for pcap_name in SHARED_PCAPS:
        ref = "blood/fixtures/" + pcap_name
        result = subprocess.run(
            base + [ref], cwd=ROOT, capture_output=True
        )
        assert result.returncode == 0, _norm(result.stderr)
        assert _norm(result.stdout) == _read_fixture(
            pcap_name.replace(".pcap", ".gpu-scan.expected.txt")
        )
        result = subprocess.run(
            base + ["--json", ref], cwd=ROOT, capture_output=True
        )
        assert result.returncode == 0, _norm(result.stderr)
        assert _norm(result.stdout) == _read_fixture(
            pcap_name.replace(".pcap", ".gpu-scan.expected.json")
        )


@requires_gpu
def test_python_gpu_reference_matches_shared_pcap_goldens():
    base = _scan_base([sys.executable, "-m", "firebreak"])
    for pcap_name in SHARED_PCAPS:
        ref = "blood/fixtures/" + pcap_name
        result = subprocess.run(
            base + [ref], cwd=ROOT, capture_output=True
        )
        assert result.returncode == 0, _norm(result.stderr)
        assert _norm(result.stdout) == _read_fixture(
            pcap_name.replace(".pcap", ".gpu-scan.expected.txt")
        )
        result = subprocess.run(
            base + ["--json", ref], cwd=ROOT, capture_output=True
        )
        assert result.returncode == 0, _norm(result.stderr)
        assert _norm(result.stdout) == _read_fixture(
            pcap_name.replace(".pcap", ".gpu-scan.expected.json")
        )
