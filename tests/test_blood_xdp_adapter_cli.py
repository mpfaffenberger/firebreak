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

RULES = "blood/fixtures/xdp-apply-rules.yaml"
RELOAD_A = "blood/fixtures/reload-rules-a.yaml"
RELOAD_B = "blood/fixtures/reload-rules-b.yaml"
SAMPLE = "blood/fixtures/xdp-apply-sample.pcap"
LONG = "blood/fixtures/xdp-apply-long.pcap"


def _normalize_newlines(text: str) -> str:
    return text.replace("\r\n", "\n")


def _normalize_umem(text: str) -> str:
    # The simulated UMEM base address is a host allocation in the Python
    # reference; the Blood model uses a fixed synthetic address.
    return re.sub(r'("umem_addr": )\d+', r'\g<1>0', _normalize_newlines(text))


def _run_xdp_adapter(cmd, extra):
    return subprocess.run(
        cmd + ["xdp-adapter"] + extra, cwd=ROOT, capture_output=True
    )


def _error_text(stderr: bytes) -> str:
    text = _normalize_newlines(stderr.decode("utf-8", errors="replace"))
    lines = [line for line in text.splitlines() if line.strip()]
    assert lines, stderr
    return lines[-1].split("error: ", 1)[-1]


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
    out = tmp_path_factory.mktemp("blood-xdp-adapter-bin") / (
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


CLI_VARIANTS = [
    ["--rules", RULES, SAMPLE],
    ["--rules", RULES, "--json", SAMPLE],
    ["--rules", RULES, "--verdict-map-slots", "16", SAMPLE],
    ["--rules", RULES, "--verdict-map-slots", "16", "--json", SAMPLE],
    [
        "--rules",
        RULES,
        "--reload",
        "0=" + RELOAD_A,
        "--reload",
        "3=" + RELOAD_B,
        SAMPLE,
    ],
    [
        "--rules",
        RULES,
        "--reload",
        "0=" + RELOAD_A,
        "--reload",
        "3=" + RELOAD_B,
        "--json",
        SAMPLE,
    ],
    [
        "--rules",
        RULES,
        "--batch-size",
        "2",
        "--idle-polls",
        "2",
        "--max-polls",
        "10",
        "--max-inflight",
        "2",
        "--quarantine-after",
        "3",
        SAMPLE,
    ],
    [
        "--rules",
        RULES,
        "--batch-size",
        "2",
        "--idle-polls",
        "2",
        "--max-polls",
        "10",
        "--max-inflight",
        "2",
        "--quarantine-after",
        "3",
        "--json",
        SAMPLE,
    ],
    ["--rules", RULES, "--segment-bytes", "32", SAMPLE],
    ["--rules", RULES, "--segment-bytes", "32", "--json", SAMPLE],
    ["--rules", RULES, "--threads", "2", "--engine", "cpu", SAMPLE],
    [
        "--rules",
        RULES,
        "--reload",
        "10=" + RELOAD_A,
        "--batch-size",
        "4",
        "--max-polls",
        "50",
        LONG,
    ],
    [
        "--rules",
        RULES,
        "--reload",
        "10=" + RELOAD_A,
        "--batch-size",
        "4",
        "--max-polls",
        "50",
        "--json",
        LONG,
    ],
    ["--rules", RULES, "--json", LONG],
    ["--rules", RULES, LONG],
]


@pytest.mark.parametrize("extra", CLI_VARIANTS)
def test_blood_cli_xdp_adapter_variants_match_python(extra, blood_exe):
    outputs = []
    for cmd in ([sys.executable, "-m", "firebreak"], [str(blood_exe)]):
        result = _run_xdp_adapter(cmd, extra)
        assert result.returncode == 0, (extra, result.stderr)
        outputs.append(
            _normalize_umem(result.stdout.decode("utf-8"))
        )
    assert outputs[0] == outputs[1], extra


def test_blood_cli_xdp_adapter_prometheus_matches_python(tmp_path, blood_exe):
    outputs = []
    for index, cmd in enumerate(
        ([sys.executable, "-m", "firebreak"], [str(blood_exe)])
    ):
        prom_out = tmp_path / ("metrics-%d.prom" % index)
        result = _run_xdp_adapter(
            cmd,
            [
                "--rules",
                RULES,
                "--reload",
                "3=" + RELOAD_B,
                "--verdict-map-slots",
                "16",
                "--prometheus",
                str(prom_out),
                SAMPLE,
            ],
        )
        assert result.returncode == 0, result.stderr.decode(
            "utf-8", errors="replace"
        )
        outputs.append(_normalize_newlines(prom_out.read_text(encoding="utf-8")))
    assert outputs[0] == outputs[1]
    assert "firebreak_xdp_adapter_frames_received_total" in outputs[0]
    assert "firebreak_xdp_adapter_verdict_published_total" in outputs[0]
    assert "firebreak_xdp_adapter_source_exhausted" in outputs[0]
    assert "firebreak_xdp_adapter_verdict_invalid_actions" in outputs[0]


def test_blood_cli_xdp_adapter_dashboard_and_otlp_match_python(
    tmp_path, blood_exe
):
    timestamp = re.compile(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} UTC")
    nano = re.compile(r'"(start)?[Tt]imeUnixNano":"[0-9]+"')
    dashboard = []
    otlp = []
    for index, cmd in enumerate(
        ([sys.executable, "-m", "firebreak"], [str(blood_exe)])
    ):
        html_out = tmp_path / ("dash-%d.html" % index)
        otlp_out = tmp_path / ("otlp-%d.json" % index)
        result = _run_xdp_adapter(
            cmd,
            [
                "--rules",
                RULES,
                "--reload",
                "2=" + RELOAD_B,
                "--dashboard",
                str(html_out),
                "--otlp-file",
                str(otlp_out),
                SAMPLE,
            ],
        )
        assert result.returncode == 0, result.stderr.decode(
            "utf-8", errors="replace"
        )
        dashboard.append(
            timestamp.sub(
                "<ts>", _normalize_newlines(html_out.read_text(encoding="utf-8"))
            )
        )
        otlp.append(
            nano.sub(
                lambda match: '"startTimeUnixNano":"<ts>"'
                if match.group(1)
                else '"timeUnixNano":"<ts>"',
                _normalize_newlines(otlp_out.read_text(encoding="utf-8")),
            )
        )
    assert dashboard[0] == dashboard[1]
    assert otlp[0] == otlp[1]
    assert "firebreak_xdp_adapter_pump_polls_total" in dashboard[0]
    assert "firebreak_xdp_adapter_kernel_delivered_total" in otlp[0]


def test_blood_cli_xdp_adapter_gpu_engine_unavailable(blood_exe):
    result = _run_xdp_adapter(
        [str(blood_exe)], ["--engine", "gpu", "--rules", RULES, SAMPLE]
    )
    assert result.returncode == 2
    assert result.stdout == b""
    assert b"GPU engine is not available in the Blood port" in result.stderr


def test_blood_cli_xdp_adapter_verdict_program_unavailable(blood_exe):
    result = _run_xdp_adapter(
        [str(blood_exe)],
        ["--rules", RULES, "--verdict-program", SAMPLE],
    )
    assert result.returncode == 2
    assert result.stdout == b""
    assert b"--verdict-program is not available in the Blood port" in result.stderr


XDP_ADAPTER_ERRORS = [
    # (extra arguments, stderr fragment, exit code, compare error text)
    (
        ["--rules", "blood/fixtures/missing.yaml", SAMPLE],
        "cannot read rules file",
        1,
        False,
    ),
    (
        ["--rules", RULES, "blood/fixtures/missing.pcap"],
        "cannot read pcap file",
        1,
        False,
    ),
    (
        ["--rules", RULES, "--reload", "1=blood/fixtures/missing.yaml", SAMPLE],
        "cannot read rules file",
        1,
        False,
    ),
    (["--rules", RULES, "--batch-size", "0", SAMPLE], "expected a positive integer", 2, True),
    (["--rules", RULES, "--max-polls", "0", SAMPLE], "expected a positive integer", 2, True),
    (["--rules", RULES, "--idle-polls", "0", SAMPLE], "expected a positive integer", 2, True),
    (["--rules", RULES, "--max-inflight", "0", SAMPLE], "expected a positive integer", 2, True),
    (["--rules", RULES, "--quarantine-after", "x", SAMPLE], "expected a positive integer", 2, True),
    (
        ["--rules", RULES, "--verdict-map-slots", "0", SAMPLE],
        "expected a positive integer",
        2,
        True,
    ),
    (["--rules", RULES, "--chunk-size", "0", SAMPLE], "expected a positive integer", 2, True),
    (["--rules", RULES, "--chunks", "0", SAMPLE], "expected a positive integer", 2, True),
    (["--rules", RULES, "--rx-ring-size", "0", SAMPLE], "expected a positive integer", 2, True),
    (["--rules", RULES, "--tx-ring-size", "0", SAMPLE], "expected a positive integer", 2, True),
    (["--rules", RULES, "--segment-bytes", "0", SAMPLE], "expected a positive integer", 2, True),
    (["--rules", RULES, "--threads", "0", SAMPLE], "expected a positive integer", 2, True),
    (
        ["--rules", RULES, "--rx-ring-size", "3", SAMPLE],
        "rx_ring_size must be a power of two, got 3",
        2,
        True,
    ),
    (
        ["--rules", RULES, "--tx-ring-size", "5", SAMPLE],
        "tx_ring_size must be a power of two, got 5",
        2,
        True,
    ),
    (
        ["--rules", RULES, "--segment-bytes", "70000", SAMPLE],
        "segment_bytes",
        2,
        True,
    ),
    (["--rules", RULES, "--reload", "bogus", SAMPLE], "expected INDEX=FILE, got 'bogus'", 2, True),
    (
        ["--rules", RULES, "--reload", "x=" + RELOAD_B, SAMPLE],
        "expected a non-negative packet index, got 'x'",
        2,
        True,
    ),
    (
        ["--rules", RULES, "--reload", "99=" + RELOAD_B, SAMPLE],
        "reload index 99 is out of range for 5 packets",
        2,
        True,
    ),
    (["--engine", "bogus", "--rules", RULES, SAMPLE], "invalid choice", 2, True),
    (["--rules", RULES, "--batch-size"], "", 2, False),
    (["--rules", RULES, "--reload"], "", 2, False),
    (["--rules", RULES, "--bogus", SAMPLE], "", 2, False),
    ([SAMPLE], "", 2, False),
    (["--rules", RULES], "", 2, False),
    (
        ["--rules", RULES, "--serve-seconds", "1", SAMPLE],
        "--serve-seconds requires --serve",
        2,
        True,
    ),
    (
        ["--rules", RULES, "--serve", "not-a-port", SAMPLE],
        "",
        2,
        False,
    ),
]


@pytest.mark.parametrize("extra,fragment,code,compare_text", XDP_ADAPTER_ERRORS)
def test_blood_cli_xdp_adapter_errors_match_python(
    extra, fragment, code, compare_text, blood_exe
):
    results = []
    for cmd in ([sys.executable, "-m", "firebreak"], [str(blood_exe)]):
        result = _run_xdp_adapter(cmd, extra)
        assert result.returncode == code, (extra, result.stderr)
        assert result.stdout == b"", extra
        if fragment:
            assert fragment.encode("utf-8") in result.stderr, (extra, result.stderr)
        results.append(result)
    if compare_text:
        assert _error_text(results[0].stderr) == _error_text(results[1].stderr), extra


def test_blood_cli_xdp_adapter_bad_rules_and_pcap_match_python(
    tmp_path, blood_exe
):
    bad_rules = tmp_path / "bad.yaml"
    bad_rules.write_text("version: 1\nrules:\n", encoding="utf-8")
    bad_pcap = tmp_path / "bad.pcap"
    bad_pcap.write_bytes(b"not a pcap")
    for extra in (
        ["--rules", str(bad_rules), SAMPLE],
        ["--rules", RULES, str(bad_pcap)],
        ["--rules", RULES, "--reload", "1=" + str(bad_rules), SAMPLE],
    ):
        results = []
        for cmd in ([sys.executable, "-m", "firebreak"], [str(blood_exe)]):
            result = _run_xdp_adapter(cmd, extra)
            assert result.returncode == 2, (extra, result.stderr)
            assert result.stdout == b""
            results.append(result)
        assert _error_text(results[0].stderr) == _error_text(results[1].stderr)
