import os
import pathlib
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


def _normalize_newlines(text: str) -> str:
    return text.replace("\r\n", "\n")


def _run_dpdk_mq(cmd, extra):
    return subprocess.run(
        cmd + ["dpdk-mq-replay"] + extra, cwd=ROOT, capture_output=True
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
    out = tmp_path_factory.mktemp("blood-dpdk-mq-replay-bin") / (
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
    "dpdk-mq-replay.default",
    "dpdk-mq-replay.multi-queue",
    "dpdk-mq-replay.small-ring",
    "dpdk-mq-replay.jumbo",
    "dpdk-mq-replay.long",
    "dpdk-mq-replay.equals",
    "dpdk-mq-replay.tx-pressure",
]


@pytest.mark.parametrize("slug", GOLDEN_SLUGS)
@pytest.mark.parametrize("json_output", [False, True])
def test_blood_cli_dpdk_mq_replay_matches_golden(slug, json_output, blood_exe):
    suffix = ".json.expected.json" if json_output else ".text.expected.txt"
    expected = _normalize_newlines(
        (FIXTURES / (slug + suffix)).read_text(encoding="utf-8")
    )
    from blood.parity.make_dpdk_mq_fixtures import CASES

    extra = dict(CASES)[slug] + (["--json"] if json_output else [])
    result = _run_dpdk_mq([str(blood_exe)], extra)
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
            "--batch-size",
            "2",
            "--ring-capacity",
            "4",
            "--max-inflight",
            "1",
            "--quarantine-after",
            "1",
            "--mbuf-size",
            "256",
            "--mbuf-segments",
            "2",
            "--pool-size",
            "4",
            "--rx-queues",
            "3",
            "--tx-queues",
            "2",
            "--rx-desc-size",
            "2",
            "--tx-desc-size",
            "2",
            "--tx-free-thresh",
            "1",
            SAMPLE,
        ],
    ],
)
def test_blood_cli_dpdk_mq_replay_variants_match_python(extra, blood_exe):
    outputs = []
    for cmd in ([sys.executable, "-m", "firebreak"], [str(blood_exe)]):
        result = _run_dpdk_mq(cmd, extra)
        assert result.returncode == 0, result.stderr.decode(
            "utf-8", errors="replace"
        )
        outputs.append(_normalize_newlines(result.stdout.decode("utf-8")))
    assert outputs[0] == outputs[1]


def test_blood_cli_dpdk_mq_replay_gpu_engine_unavailable(blood_exe):
    result = _run_dpdk_mq(
        [str(blood_exe)], ["--engine", "gpu", "--rules", RULES, SAMPLE]
    )
    assert result.returncode == 2
    assert result.stdout == b""
    assert b"GPU engine is not available in the Blood port" in result.stderr


def test_blood_cli_dpdk_mq_replay_exports_unavailable(blood_exe, tmp_path):
    out = tmp_path / "metrics.prom"
    result = _run_dpdk_mq(
        [str(blood_exe)],
        ["--rules", RULES, "--prometheus", str(out), SAMPLE],
    )
    assert result.returncode == 2
    assert result.stdout == b""
    assert b"metric exports are not available" in result.stderr


DPDK_MQ_ERRORS = [
    # (extra arguments, stderr fragment, exit code, compare error text)
    (["--rules", "blood/fixtures/missing.yaml", SAMPLE], "cannot read rules file", 1, False),
    (["--rules", RULES, "blood/fixtures/missing.pcap"], "cannot read pcap file", 1, False),
    (["--rules", RULES, "--mbuf-size", "0", SAMPLE], "expected a positive integer", 2, True),
    (["--rules", RULES, "--pool-size", "0", SAMPLE], "expected a positive integer", 2, True),
    (["--rules", RULES, "--rx-desc-size", "0", SAMPLE], "expected a positive integer", 2, True),
    (["--rules", RULES, "--tx-desc-size", "0", SAMPLE], "expected a positive integer", 2, True),
    (["--rules", RULES, "--mbuf-segments", "0", SAMPLE], "expected a positive integer", 2, True),
    (["--rules", RULES, "--rx-queues", "0", SAMPLE], "expected a positive integer", 2, True),
    (["--rules", RULES, "--tx-queues", "0", SAMPLE], "expected a positive integer", 2, True),
    (
        ["--rules", RULES, "--verdict-map-slots", "0", SAMPLE],
        "expected a positive integer",
        2,
        True,
    ),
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
    (
        [
            "--rules",
            RULES,
            "--mbuf-size",
            "128",
            "--mbuf-segments",
            "1",
            "blood/fixtures/dpdk-replay-jumbo.pcap",
        ],
        "larger than the",
        2,
        False,
    ),
    (["--rules", RULES, "--bogus", SAMPLE], "usage: firebreak", 2, False),
]


@pytest.mark.parametrize("extra,fragment,code,compare_text", DPDK_MQ_ERRORS)
def test_blood_cli_dpdk_mq_replay_errors_match_python(
    extra, fragment, code, compare_text, blood_exe
):
    results = []
    for cmd in ([sys.executable, "-m", "firebreak"], [str(blood_exe)]):
        result = _run_dpdk_mq(cmd, extra)
        assert result.returncode == code, (extra, result.stderr)
        assert result.stdout == b"", extra
        if fragment:
            assert fragment.encode("utf-8") in result.stderr, (extra, result.stderr)
        results.append(result)
    if compare_text:
        assert _error_text(results[0].stderr) == _error_text(results[1].stderr)


def test_blood_cli_dpdk_mq_replay_bad_rules_and_pcap_match_python(
    tmp_path, blood_exe
):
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
            result = _run_dpdk_mq(cmd, extra)
            assert result.returncode == 2, (extra, result.stderr)
            assert result.stdout == b""
            results.append(result)
        assert _error_text(results[0].stderr) == _error_text(results[1].stderr)
