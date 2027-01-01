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


def _normalize_newlines(text: str) -> str:
    return text.replace("\r\n", "\n")


def _run_xdp_apply(cmd, extra):
    return subprocess.run(
        cmd + ["xdp-apply"] + extra, cwd=ROOT, capture_output=True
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
    out = tmp_path_factory.mktemp("blood-xdpapply-bin") / (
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


XDP_APPLY_CASES = [
    (["--rules", RULES, SAMPLE], "xdp-apply.default"),
    (
        ["--rules", RULES, "--batch-size", "2", "--map-slots", "4", SAMPLE],
        "xdp-apply.small-map",
    ),
    (
        ["--rules", RULES, "--quarantine-after", "1", SAMPLE],
        "xdp-apply.quarantine",
    ),
    (
        [
            f"--rules={RULES}",
            "--batch-size=3",
            "--map-slots=8",
            "--max-inflight=2",
            "--quarantine-after=2",
            "--threads=4",
            SAMPLE,
        ],
        "xdp-apply.equals",
    ),
    (
        ["--rules", RULES, "--batch-size", "4", "--map-slots", "8", LONG],
        "xdp-apply.long",
    ),
]


@pytest.mark.parametrize("extra_args,slug", XDP_APPLY_CASES)
@pytest.mark.parametrize("json_output", [False, True], ids=["text", "json"])
def test_blood_cli_xdp_apply_matches_python_reference_and_golden(
    extra_args, slug, json_output, blood_exe
):
    suffix = ".json.expected.json" if json_output else ".text.expected.txt"
    extra = extra_args + (["--json"] if json_output else [])
    expected = _normalize_newlines(
        (FIXTURES / (slug + suffix)).read_text(encoding="utf-8")
    )
    outputs = []
    for cmd in ([sys.executable, "-m", "firebreak"], [str(blood_exe)]):
        result = _run_xdp_apply(cmd, extra)
        assert result.returncode == 0, result.stderr.decode(
            "utf-8", errors="replace"
        )
        outputs.append(_normalize_newlines(result.stdout.decode("utf-8")))
    assert outputs[0] == outputs[1] == expected


@pytest.mark.parametrize(
    "extra",
    [
        ["--rules", RULES, "--batch-size", "1", SAMPLE],
        ["--rules", RULES, "--map-slots", "1", SAMPLE],
        ["--rules", RULES, "--max-inflight=1", "--json", SAMPLE],
        ["--rules", RULES, "--quarantine-after", "3", "--json", SAMPLE],
        ["-r", RULES, "--batch-size", "7", "--map-slots", "3", LONG],
        ["--rules", RULES, "--threads", "2", "--json", LONG],
    ],
)
def test_blood_cli_xdp_apply_variants_match_python(extra, blood_exe):
    outputs = []
    for cmd in ([sys.executable, "-m", "firebreak"], [str(blood_exe)]):
        result = _run_xdp_apply(cmd, extra)
        assert result.returncode == 0, result.stderr.decode(
            "utf-8", errors="replace"
        )
        outputs.append(_normalize_newlines(result.stdout.decode("utf-8")))
    assert outputs[0] == outputs[1]


def test_blood_cli_xdp_apply_prometheus_matches_golden(tmp_path, blood_exe):
    expected = _normalize_newlines(
        (FIXTURES / "xdp-apply.default.prom").read_text(encoding="utf-8")
    )
    for cmd in ([sys.executable, "-m", "firebreak"], [str(blood_exe)]):
        out = tmp_path / ("metrics-%d.prom" % len(list(tmp_path.iterdir())))
        result = _run_xdp_apply(
            cmd, ["--rules", RULES, "--prometheus", str(out), SAMPLE]
        )
        assert result.returncode == 0, result.stderr.decode(
            "utf-8", errors="replace"
        )
        assert _normalize_newlines(out.read_text(encoding="utf-8")) == expected
        assert b"XDP actions: 5 applied" in result.stdout


def test_blood_cli_xdp_apply_dashboard_and_otlp_match_python(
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
        result = _run_xdp_apply(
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
    assert "firebreak_xdp_action_applied_total" in dashboard[0]
    assert "firebreak_xdp_action_mark_ignored_total" in otlp[0]


def test_blood_cli_xdp_apply_gpu_engine_unavailable(blood_exe):
    result = _run_xdp_apply(
        [str(blood_exe)], ["--engine", "gpu", "--rules", RULES, SAMPLE]
    )
    assert result.returncode == 2
    assert result.stdout == b""
    assert b"GPU engine is not available in the Blood port" in result.stderr


def test_blood_cli_xdp_apply_error_exports(tmp_path, blood_exe):
    missing_prom = tmp_path / "no" / "such" / "dir" / "metrics.prom"
    for cmd in ([sys.executable, "-m", "firebreak"], [str(blood_exe)]):
        result = _run_xdp_apply(
            cmd,
            ["--rules", RULES, "--prometheus", str(missing_prom), SAMPLE],
        )
        assert result.returncode == 1
        assert result.stdout == b""
        assert b"cannot write metrics file" in result.stderr


XDP_APPLY_ERRORS = [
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
        ["--rules", RULES, "--map-slots", "0", SAMPLE],
        "expected a positive integer",
        2,
        True,
    ),
    (
        ["--rules", RULES, "--batch-size", "0", SAMPLE],
        "expected a positive integer",
        2,
        True,
    ),
    (
        ["--rules", RULES, "--max-inflight", "0", SAMPLE],
        "expected a positive integer",
        2,
        True,
    ),
    (
        ["--rules", RULES, "--quarantine-after", "x", SAMPLE],
        "expected a positive integer",
        2,
        True,
    ),
    (
        ["--rules", RULES, "--threads", "0", SAMPLE],
        "expected a positive integer",
        2,
        True,
    ),
    (["--rules", RULES, "--map-slots"], "", 2, False),
    (["--rules", RULES, "--bogus", SAMPLE], "", 2, False),
    ([SAMPLE], "", 2, False),
    (["--rules", RULES], "", 2, False),
    (
        ["--engine", "bogus", "--rules", RULES, SAMPLE],
        "invalid choice",
        2,
        False,
    ),
]


@pytest.mark.parametrize("extra,fragment,code,compare_text", XDP_APPLY_ERRORS)
def test_blood_cli_xdp_apply_errors_match_python(
    extra, fragment, code, compare_text, blood_exe
):
    results = []
    for cmd in ([sys.executable, "-m", "firebreak"], [str(blood_exe)]):
        result = _run_xdp_apply(cmd, extra)
        assert result.returncode == code, (extra, result.stderr)
        assert result.stdout == b"", extra
        if fragment:
            assert fragment.encode("utf-8") in result.stderr, (extra, result.stderr)
        results.append(result)
    if compare_text:
        assert _error_text(results[0].stderr) == _error_text(results[1].stderr)


def test_blood_cli_xdp_apply_bad_rules_and_pcap_match_python(tmp_path, blood_exe):
    bad_rules = tmp_path / "bad.yaml"
    bad_rules.write_text("version: 1\nrules:\n", encoding="utf-8")
    bad_pcap = tmp_path / "bad.pcap"
    bad_pcap.write_bytes(b"not a pcap")
    for extra in (
        ["--rules", str(bad_rules), SAMPLE],
        ["--rules", RULES, str(bad_pcap)],
    ):
        results = []
        for cmd in ([sys.executable, "-m", "firebreak"], [str(blood_exe)]):
            result = _run_xdp_apply(cmd, extra)
            assert result.returncode == 2, (extra, result.stderr)
            assert result.stdout == b""
            results.append(result)
        assert _error_text(results[0].stderr) == _error_text(results[1].stderr)
