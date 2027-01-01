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
RELOAD_A = "blood/fixtures/reload-rules-a.yaml"
RELOAD_B = "blood/fixtures/reload-rules-b.yaml"
SAMPLE = "blood/fixtures/xdp-apply-sample.pcap"
LONG = "blood/fixtures/xdp-apply-long.pcap"
JUMBO = "blood/fixtures/dpdk-replay-jumbo.pcap"


def _normalize_newlines(text: str) -> str:
    return text.replace("\r\n", "\n")


def _run_dpdk_adapter(cmd, extra):
    return subprocess.run(
        cmd + ["dpdk-adapter"] + extra, cwd=ROOT, capture_output=True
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
    out = tmp_path_factory.mktemp("blood-dpdk-adapter-bin") / (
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
    "dpdk-adapter.default",
    "dpdk-adapter.multi-queue",
    "dpdk-adapter.reload",
    "dpdk-adapter.max-polls",
    "dpdk-adapter.jumbo",
    "dpdk-adapter.long",
    "dpdk-adapter.equals",
    "dpdk-adapter.tx-pressure",
]


@pytest.mark.parametrize("slug", GOLDEN_SLUGS)
@pytest.mark.parametrize("json_output", [False, True])
def test_blood_cli_dpdk_adapter_matches_golden(slug, json_output, blood_exe):
    suffix = ".json.expected.json" if json_output else ".text.expected.txt"
    expected = _normalize_newlines(
        (FIXTURES / (slug + suffix)).read_text(encoding="utf-8")
    )
    from blood.parity.make_dpdk_adapter_fixtures import CASES

    extra = dict(CASES)[slug] + (["--json"] if json_output else [])
    result = _run_dpdk_adapter([str(blood_exe)], extra)
    assert result.returncode == 0, result.stderr.decode("utf-8", errors="replace")
    assert _normalize_newlines(result.stdout.decode("utf-8")) == expected


@pytest.mark.parametrize(
    "extra",
    [
        ["--rules", RULES, SAMPLE],
        ["--rules", RULES, "--json", SAMPLE],
        ["--rules", RULES, "--verdict-map-slots", "8", SAMPLE],
        ["--rules", RULES, "--verdict-map-slots", "8", "--json", SAMPLE],
        [
            "--rules",
            RULES,
            "--reload",
            "1=" + RELOAD_A,
            "--reload",
            "3=" + RELOAD_B,
            "--json",
            SAMPLE,
        ],
        [
            "--rules",
            RULES,
            "--batch-size",
            "4",
            "--max-polls",
            "2",
            "--max-inflight",
            "1",
            "--quarantine-after",
            "1",
            "--mbuf-size",
            "512",
            "--mbuf-segments",
            "2",
            "--pool-size",
            "8",
            "--rx-queues",
            "3",
            "--tx-queues",
            "2",
            "--rx-desc-size",
            "4",
            "--tx-desc-size",
            "4",
            "--tx-free-thresh",
            "1",
            SAMPLE,
        ],
        [
            "--rules",
            RULES,
            "--batch-size",
            "2",
            "--mbuf-size",
            "1024",
            "--mbuf-segments",
            "3",
            "--verdict-map-slots",
            "2",
            "--tx-desc-size",
            "2",
            "--tx-free-thresh",
            "1",
            "--json",
            JUMBO,
        ],
        [
            "--rules",
            RULES,
            "--batch-size",
            "3",
            "--pool-size",
            "4",
            "--rx-queues",
            "4",
            "--tx-queues",
            "1",
            "--rx-desc-size",
            "4",
            "--tx-desc-size",
            "4",
            "--reload",
            "5=" + RELOAD_A,
            LONG,
        ],
    ],
)
def test_blood_cli_dpdk_adapter_variants_match_python(extra, blood_exe):
    outputs = []
    for cmd in ([sys.executable, "-m", "firebreak"], [str(blood_exe)]):
        result = _run_dpdk_adapter(cmd, extra)
        assert result.returncode == 0, result.stderr.decode(
            "utf-8", errors="replace"
        )
        outputs.append(_normalize_newlines(result.stdout.decode("utf-8")))
    assert outputs[0] == outputs[1]


def test_blood_cli_dpdk_adapter_prometheus_matches_python(tmp_path, blood_exe):
    outputs = []
    for index, cmd in enumerate(
        ([sys.executable, "-m", "firebreak"], [str(blood_exe)])
    ):
        prom_out = tmp_path / ("metrics-%d.prom" % index)
        result = _run_dpdk_adapter(
            cmd,
            [
                "--rules",
                RULES,
                "--verdict-map-slots",
                "8",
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
    assert "firebreak_dpdk_adapter_frames_received_total" in outputs[0]
    assert "firebreak_dpdk_mq_frames_received_total" in outputs[0]
    assert "firebreak_dpdk_adapter_stopped_by" not in outputs[0]


def test_blood_cli_dpdk_adapter_dashboard_and_otlp_match_python(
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
        result = _run_dpdk_adapter(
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
    assert "firebreak_dpdk_adapter_reloads_applied_total" in dashboard[0]
    assert "firebreak_dpdk_mq_verdict_published_total" in otlp[0]


def test_blood_cli_dpdk_adapter_gpu_engine_unavailable(blood_exe):
    result = _run_dpdk_adapter(
        [str(blood_exe)], ["--engine", "gpu", "--rules", RULES, SAMPLE]
    )
    assert result.returncode == 2
    assert result.stdout == b""
    assert b"GPU engine is not available in the Blood port" in result.stderr


DPDK_ADAPTER_ERRORS = [
    # (extra arguments, stderr fragment, exit code, compare error text)
    (["--rules", "blood/fixtures/missing.yaml", SAMPLE], "cannot read rules file", 1, False),
    (["--rules", RULES, "blood/fixtures/missing.pcap"], "cannot read pcap file", 1, False),
    (
        ["--rules", RULES, "--reload", "1=blood/fixtures/missing.yaml", SAMPLE],
        "cannot read rules file",
        1,
        False,
    ),
    (["--rules", RULES, "--batch-size", "0", SAMPLE], "expected a positive integer", 2, True),
    (["--rules", RULES, "--max-polls", "0", SAMPLE], "expected a positive integer", 2, True),
    (["--rules", RULES, "--max-inflight", "0", SAMPLE], "expected a positive integer", 2, True),
    (["--rules", RULES, "--quarantine-after", "x", SAMPLE], "expected a positive integer", 2, True),
    (
        ["--rules", RULES, "--verdict-map-slots", "0", SAMPLE],
        "expected a positive integer",
        2,
        True,
    ),
    (["--rules", RULES, "--mbuf-size", "0", SAMPLE], "expected a positive integer", 2, True),
    (["--rules", RULES, "--pool-size", "0", SAMPLE], "expected a positive integer", 2, True),
    (["--rules", RULES, "--rx-queues", "0", SAMPLE], "expected a positive integer", 2, True),
    (["--rules", RULES, "--tx-queues", "0", SAMPLE], "expected a positive integer", 2, True),
    (
        ["--rules", RULES, "--rx-desc-size", "3", SAMPLE],
        "rx-0 size must be a power of two, got 3",
        2,
        True,
    ),
    (
        ["--rules", RULES, "--tx-desc-size", "3", SAMPLE],
        "tx-0 size must be a power of two, got 3",
        2,
        True,
    ),
    (
        ["--rules", RULES, "--tx-free-thresh", "64", SAMPLE],
        "tx_free_thresh must be smaller than the TX ring size (64), got 64",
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
    (
        [
            "--rules",
            RULES,
            "--reload",
            "3=" + RELOAD_B,
            "--batch-size",
            "1",
            "--max-polls",
            "1",
            "--rx-queues",
            "1",
            SAMPLE,
        ],
        "reload index 3 is out of range for 1 received frame",
        2,
        True,
    ),
    (
        ["--rules", RULES, "--mbuf-size", "1024", "--mbuf-segments", "2", JUMBO],
        "larger than the",
        2,
        False,
    ),
    (["--engine", "bogus", "--rules", RULES, SAMPLE], "invalid choice", 2, True),
    (["--rules", RULES, "--batch-size"], "", 2, False),
    (["--rules", RULES, "--reload"], "", 2, False),
    (["--rules", RULES, "--bogus", SAMPLE], "", 2, False),
    ([SAMPLE], "", 2, False),
    (["--rules", RULES], "", 2, False),
]


@pytest.mark.parametrize("extra,fragment,code,compare_text", DPDK_ADAPTER_ERRORS)
def test_blood_cli_dpdk_adapter_errors_match_python(
    extra, fragment, code, compare_text, blood_exe
):
    results = []
    for cmd in ([sys.executable, "-m", "firebreak"], [str(blood_exe)]):
        result = _run_dpdk_adapter(cmd, extra)
        assert result.returncode == code, (extra, result.stderr)
        assert result.stdout == b"", extra
        if fragment:
            assert fragment.encode("utf-8") in result.stderr, (extra, result.stderr)
        results.append(result)
    if compare_text:
        assert _error_text(results[0].stderr) == _error_text(results[1].stderr)


def test_blood_cli_dpdk_adapter_bad_rules_and_pcap_match_python(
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
            result = _run_dpdk_adapter(cmd, extra)
            assert result.returncode == 2, (extra, result.stderr)
            assert result.stdout == b""
            results.append(result)
        assert _error_text(results[0].stderr) == _error_text(results[1].stderr)
