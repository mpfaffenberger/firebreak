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
BLOOD_ENTRY = "firebreak.main"

RULES = "blood/fixtures/xdp-apply-rules.yaml"
SAMPLE = "blood/fixtures/xdp-apply-sample.pcap"
LONG = "blood/fixtures/xdp-apply-long.pcap"
JUMBO = "blood/fixtures/dpdk-replay-jumbo.pcap"


def _normalize_newlines(text: str) -> str:
    return text.replace("\r\n", "\n")


def _run_dpdk_burst(cmd, extra, timeout=60):
    return subprocess.run(
        cmd + ["dpdk-burst"] + extra,
        cwd=ROOT,
        capture_output=True,
        timeout=timeout,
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
    out = tmp_path_factory.mktemp("blood-dpdk-burst-bin") / (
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


GOLDEN_SLUGS = [
    "dpdk-burst.default",
    "dpdk-burst.equals",
    "dpdk-burst.mq-rss",
    "dpdk-burst.jumbo",
    "dpdk-burst.small-pool",
    "dpdk-burst.fault-tx",
    "dpdk-burst.avail-ports",
]


@pytest.mark.parametrize("slug", GOLDEN_SLUGS)
@pytest.mark.parametrize("json_output", [False, True])
def test_blood_cli_dpdk_burst_matches_golden(slug, json_output, blood_exe):
    suffix = ".json.expected.json" if json_output else ".text.expected.txt"
    expected = _normalize_newlines(
        (FIXTURES / (slug + suffix)).read_text(encoding="utf-8")
    )
    from blood.parity.make_dpdk_burst_fixtures import CASES

    extra = dict(CASES)[slug] + (["--json"] if json_output else [])
    result = _run_dpdk_burst([str(blood_exe)], extra)
    assert result.returncode == 0, result.stderr.decode(
        "utf-8", errors="replace"
    )
    assert _normalize_newlines(result.stdout.decode("utf-8")) == expected


@pytest.mark.parametrize(
    "extra",
    [
        ["--rules", RULES, SAMPLE],
        ["--rules", RULES, "--json", SAMPLE],
        [
            "--rules",
            RULES,
            "--rx-queues",
            "2",
            "--tx-queues",
            "2",
            "--rss",
            "--rss-hash",
            "tcp-ipv4",
            "--mbufs",
            "512",
            "--mbuf-cache",
            "0",
            "--promiscuous",
            "--json",
            LONG,
        ],
        [
            "--rules",
            RULES,
            "--batch-size",
            "1",
            "--ring-capacity",
            "2",
            "--max-inflight",
            "1",
            "--quarantine-after",
            "2",
            "--mbufs",
            "256",
            "--mbuf-cache",
            "0",
            LONG,
        ],
        [
            "--rules",
            RULES,
            "--mbufs",
            "16",
            "--mbuf-cache",
            "0",
            "--rx-desc",
            "64",
            "--tx-desc",
            "64",
            "--rx-queues",
            "3",
            "--tx-queues",
            "1",
            "--json",
            SAMPLE,
        ],
        ["--rules", RULES, "--fault", "rte_pktmbuf_free:5", SAMPLE],
        [
            "--rules",
            RULES,
            "--avail-ports",
            "2",
            "--port",
            "1",
            "--json",
            LONG,
        ],
    ],
)
def test_blood_cli_dpdk_burst_variants_match_python(extra, blood_exe):
    outputs = []
    for cmd in ([sys.executable, "-m", "firebreak"], [str(blood_exe)]):
        result = _run_dpdk_burst(cmd, extra)
        assert result.returncode == 0, result.stderr.decode(
            "utf-8", errors="replace"
        )
        outputs.append(_normalize_newlines(result.stdout.decode("utf-8")))
    assert outputs[0] == outputs[1]


@pytest.mark.parametrize("slug", ["dpdk-burst.default", "dpdk-burst.mq-rss"])
def test_blood_cli_dpdk_burst_prometheus_matches_golden(
    slug, tmp_path, blood_exe
):
    from blood.parity.make_dpdk_burst_fixtures import CASES

    expected = _normalize_newlines(
        (FIXTURES / (slug + ".prom")).read_text(encoding="utf-8")
    )
    for cmd in ([sys.executable, "-m", "firebreak"], [str(blood_exe)]):
        out = tmp_path / ("metrics-%d.prom" % len(list(tmp_path.iterdir())))
        result = _run_dpdk_burst(
            cmd, dict(CASES)[slug] + ["--prometheus", str(out)]
        )
        assert result.returncode == 0, result.stderr.decode(
            "utf-8", errors="replace"
        )
        assert _normalize_newlines(out.read_text(encoding="utf-8")) == expected
        assert "firebreak_dpdk_burst_" in expected


def test_blood_cli_dpdk_burst_dashboard_and_otlp_match_python(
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
        result = _run_dpdk_burst(
            cmd,
            [
                "--rules",
                RULES,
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
                "<ts>",
                _normalize_newlines(html_out.read_text(encoding="utf-8")),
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
    assert "firebreak_dpdk_burst_rx_bursts" in dashboard[0]
    assert "firebreak_dpdk_burst_enforced_passed" in otlp[0]


def test_blood_cli_dpdk_burst_gpu_engine_unavailable(blood_exe):
    result = _run_dpdk_burst(
        [str(blood_exe)], ["--rules", RULES, "--engine", "gpu", SAMPLE]
    )
    assert result.returncode == 2
    assert result.stdout == b""
    assert b"GPU engine is not available in the Blood port" in result.stderr


DPDK_BURST_ERRORS = [
    (["--rules", "blood/fixtures/missing.yaml", SAMPLE], "cannot read rules file", 1, False),
    (["--rules", RULES, "blood/fixtures/missing.pcap"], "cannot read pcap file", 1, False),
    (["--rules", RULES, "--batch-size", "0", SAMPLE], "expected a positive integer", 2, True),
    (["--rules", RULES, "--ring-capacity", "0", SAMPLE], "expected a positive integer", 2, True),
    (["--rules", RULES, "--max-inflight", "0", SAMPLE], "expected a positive integer", 2, True),
    (["--rules", RULES, "--mbuf-segments", "0", SAMPLE], "expected a positive integer", 2, True),
    (["--rules", RULES, "--threads", "0", SAMPLE], "expected a positive integer", 2, True),
    (
        [
            "--rules",
            RULES,
            "--fault",
            "rte_eth_tx_burst:5",
            "--fault",
            "rte_eth_tx_burst:5",
            SAMPLE,
        ],
        "duplicate fault for rte_eth_tx_burst",
        2,
        True,
    ),
    (
        ["--rules", RULES, "--fault", "bogus", SAMPLE],
        "unknown dpdk operation",
        2,
        True,
    ),
    (
        ["--rules", RULES, "--serve-seconds", "2", SAMPLE],
        "--serve-seconds requires --serve",
        2,
        True,
    ),
    (["--rules", RULES, "--engine", "bogus", SAMPLE], "invalid choice", 2, True),
    ([SAMPLE], "usage", 2, False),
    (["--rules", RULES], "usage", 2, False),
]


@pytest.mark.parametrize(
    "extra, fragment, expected_rc, compare_message", DPDK_BURST_ERRORS
)
def test_blood_cli_dpdk_burst_errors_match_python(
    extra, fragment, expected_rc, compare_message, blood_exe
):
    results = []
    for cmd in ([sys.executable, "-m", "firebreak"], [str(blood_exe)]):
        result = _run_dpdk_burst(cmd, extra)
        results.append(result)
    for result in results:
        assert result.returncode == expected_rc, (
            result.returncode,
            result.stdout,
            result.stderr,
        )
        combined = (result.stdout + result.stderr).decode(
            "utf-8", errors="replace"
        ).lower()
        assert fragment in combined, (fragment, combined)
    if compare_message:
        assert _error_text(results[0].stderr) == _error_text(results[1].stderr)


def test_blood_cli_dpdk_burst_failure_exit_codes(blood_exe):
    for args in (
        ["--rules", RULES, "--fault", "rte_eth_rx_burst:5", SAMPLE],
        ["--rules", RULES, "--port", "2", "--avail-ports", "1", SAMPLE],
    ):
        py = _run_dpdk_burst([sys.executable, "-m", "firebreak"], args)
        blood = _run_dpdk_burst([str(blood_exe)], args)
        assert py.returncode == blood.returncode == 1
        assert _error_text(py.stderr) == _error_text(blood.stderr)
