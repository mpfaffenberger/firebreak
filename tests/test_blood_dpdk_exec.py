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


def _normalize_newlines(text: str) -> str:
    return text.replace("\r\n", "\n")


def _run_exec(cmd, extra):
    return subprocess.run(
        cmd + ["dpdk-exec"] + extra, cwd=ROOT, capture_output=True
    )


def _decode(data: bytes) -> str:
    return _normalize_newlines(data.decode("utf-8", errors="replace"))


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
    out = (
        tmp_path_factory.mktemp("blood-dpdk-exec-bin")
        / ("firebreak-blood" + suffix)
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


KEY_HEX = "6d5a" * 20

FULL_EXEC_ARGS = [
    "--lcores", "0-1", "--channels", "2", "--socket-mem", "256",
    "--prefix", "fb0", "--iova-mode", "pa", "--hugepage-dir", "/huge",
    "--allow-device", "0000:01:00.0", "--block-device", "0000:02:00.0",
    "--vdev", "net_ring0", "--log-level", "lib.eal:8",
    "--mempool-name", "pool0", "--mbufs", "1023", "--mbuf-cache", "128",
    "--data-room", "2400", "--mbuf-priv", "8", "--mempool-socket", "1",
    "--port", "2", "--mtu", "9000", "--promiscuous",
    "--rx-queues", "2", "--tx-queues", "2", "--rx-desc", "128",
    "--tx-desc", "256", "--rx-offloads", "ipv4-csum,rss-hash",
    "--tx-offloads", "ipv4-csum,multi-segs", "--rss",
    "--rss-hash", "tcp-ipv4,udp-ipv4", "--rss-key", KEY_HEX,
    "--port-socket", "3",
]
RSS_EXEC_ARGS = [
    "--no-huge", "--mbufs", "511", "--mbuf-cache", "128",
    "--rx-queues", "2", "--rx-offloads", "rss-hash", "--rss",
    "--rss-hash", "tcp-ipv4", "--promiscuous",
]
MULTI_EXEC_ARGS = [
    "--lcores", "0-3", "--port", "1", "--promiscuous",
    "--rx-queues", "2", "--tx-queues", "2", "--rx-desc", "128",
    "--tx-desc", "256", "--tx-offloads", "ipv4-csum,multi-segs",
    "--mempool-socket", "-1", "--port-socket", "-1",
]

EXEC_CASES = [
    ([], "dpdk-exec.default"),
    (FULL_EXEC_ARGS, "dpdk-exec.full"),
    (RSS_EXEC_ARGS, "dpdk-exec.rss"),
    (MULTI_EXEC_ARGS, "dpdk-exec.multi"),
]


@pytest.mark.parametrize(
    "extra_args,slug", EXEC_CASES, ids=[c[1] for c in EXEC_CASES]
)
@pytest.mark.parametrize("json_output", [False, True], ids=["text", "json"])
def test_blood_cli_dpdk_exec_matches_python_reference_and_golden(
    extra_args, slug, json_output, blood_exe
):
    suffix = ".json.expected.json" if json_output else ".text.expected.txt"
    extra = extra_args + (["--json"] if json_output else [])
    expected = _normalize_newlines(
        (FIXTURES / (slug + suffix)).read_text(encoding="utf-8")
    )
    outputs = []
    for cmd in ([sys.executable, "-m", "firebreak"], [str(blood_exe)]):
        result = _run_exec(cmd, extra)
        assert result.returncode == 0, _decode(result.stderr)
        assert result.stderr == b"", extra
        outputs.append(_decode(result.stdout))
    assert outputs[0] == outputs[1] == expected


FAIL_JSON_CASES = [
    (
        ["--promiscuous", "--fault", "rte_eth_promiscuous_enable:EIO", "--json"],
        "dpdk-exec.rollback-promisc",
    ),
    (
        ["--fault", "rte_eth_dev_start:ENODEV", "--json"],
        "dpdk-exec.rollback-start",
    ),
    (
        ["--fault", "rte_eth_dev_close:EBUSY", "--json"],
        "dpdk-exec.teardown-close",
    ),
    (
        ["--port", "3", "--avail-ports", "2", "--json"],
        "dpdk-exec.count-fail",
    ),
]


@pytest.mark.parametrize(
    "extra,slug", FAIL_JSON_CASES, ids=[c[1] for c in FAIL_JSON_CASES]
)
def test_blood_cli_dpdk_exec_failures_match_python_reference(
    extra, slug, blood_exe
):
    expected_stdout = _normalize_newlines(
        (FIXTURES / (slug + ".json.expected.json")).read_text(encoding="utf-8")
    )
    expected_stderr = _normalize_newlines(
        (FIXTURES / (slug + ".stderr.expected.txt")).read_text(encoding="utf-8")
    )
    for cmd in ([sys.executable, "-m", "firebreak"], [str(blood_exe)]):
        result = _run_exec(cmd, extra)
        assert result.returncode == 1, (extra, result.stderr)
        assert _decode(result.stdout) == expected_stdout
        assert _decode(result.stderr) == expected_stderr


RUNTIME_FAULT_TEXT_CASES = [
    ["--fault", "rte_eal_init:EIO"],
    ["--fault", "rte_eth_dev_configure:EOPNOTSUPP"],
    ["--fault", "rte_pktmbuf_pool_create:ENOMEM"],
    ["--fault", "rte_eth_rx_queue_setup:EINVAL"],
    ["--fault", "rte_eth_tx_queue_setup:EINVAL"],
    ["--fault", "rte_eth_dev_start:5"],
    ["--fault", "rte_eth_dev_start"],
    ["--promiscuous", "--fault", "rte_eth_promiscuous_enable:EBUSY"],
    ["--fault", "rte_eth_dev_stop:EIO"],
    ["--fault", "rte_mempool_free:EINVAL"],
    ["--port", "3", "--avail-ports", "2"],
    ["--avail-ports", "0"],
]


@pytest.mark.parametrize("extra", RUNTIME_FAULT_TEXT_CASES)
def test_blood_cli_dpdk_exec_runtime_failure_text_matches_python(
    extra, blood_exe
):
    outputs = []
    for cmd in ([sys.executable, "-m", "firebreak"], [str(blood_exe)]):
        result = _run_exec(cmd, extra)
        assert result.returncode == 1, (extra, result.stderr)
        assert result.stdout == b"", extra
        outputs.append(_decode(result.stderr))
    assert outputs[0] == outputs[1]


EXEC_FLAG_FORM_CASES = [
    ["--avail-ports=3", "--port", "2", "--json"],
    ["--fault=rte_eth_dev_start:EIO"],
    ["--fault=rte_eth_dev_start:5", "--json"],
    ["--fault", "rte_eth_dev_start:eio"],
    ["--fault", "rte_eth_dev_start:04", "--json"],
    ["--fault", "rte_eth_dev_start:999", "--json"],
    ["--dry-run"],
    ["--dry-run", "--json"],
    ["--dry-run", "--avail-ports", "4", "--json"],
]


@pytest.mark.parametrize("extra", EXEC_FLAG_FORM_CASES)
def test_blood_cli_dpdk_exec_flag_forms_match_python(extra, blood_exe):
    outputs = []
    for cmd in ([sys.executable, "-m", "firebreak"], [str(blood_exe)]):
        result = _run_exec(cmd, extra)
        assert result.returncode in (0, 1), (extra, result.stderr)
        outputs.append(
            (result.returncode, _decode(result.stdout), _decode(result.stderr))
        )
    assert outputs[0] == outputs[1]


DPDK_EXEC_ERRORS = [
    (["--rx-desc", "100"], b"power of two"),
    (["--rss"], b"rss requires rss_hash_flags"),
    (["--rss-hash", "tcp-ipv4"], b"requires rss to be enabled"),
    (["--mtu", "67"], b"between 68 and 9600"),
    (["--rx-queues", "0"], b"positive integer"),
    (["--mbufs", "1"], b"exceeds num_mbufs"),
    (["--port", "-1"], b"non-negative integer"),
    (["--avail-ports", "-1"], b"non-negative integer"),
    (["--avail-ports", "abc"], b"non-negative integer"),
    (["--avail-ports=abc"], b"non-negative integer"),
    (["--fault", "nope"], b"unknown DPDK operation 'nope'"),
    (["--fault", "rte_eth_dev_start:"], b"fault errno must be"),
    (["--fault", "rte_eth_dev_start:0"], b"nonzero and at most 4095"),
    (["--fault", "rte_eth_dev_start:4096"], b"nonzero and at most 4095"),
    (["--fault", "rte_eth_dev_start:BOGUS"], b"unknown Linux errno 'BOGUS'"),
    (["--fault=rte_eth_dev_start:NOPE"], b"unknown Linux errno 'NOPE'"),
    (
        [
            "--fault",
            "rte_eth_dev_start:EIO",
            "--fault",
            "rte_eth_dev_start:EINVAL",
        ],
        b"duplicate fault for rte_eth_dev_start",
    ),
    (["--bogus"], b"usage:"),
    (["--fault"], b"usage:"),
    (["--avail-ports"], b"usage:"),
    (["extra"], b"usage:"),
]


@pytest.mark.parametrize("extra,fragment", DPDK_EXEC_ERRORS)
def test_blood_cli_dpdk_exec_errors_match_python_exit_code(
    extra, fragment, blood_exe
):
    for cmd in ([sys.executable, "-m", "firebreak"], [str(blood_exe)]):
        result = _run_exec(cmd, extra)
        assert result.returncode == 2, (extra, result.stderr)
        assert result.stdout == b"", extra
        assert fragment in result.stderr, (extra, result.stderr)
