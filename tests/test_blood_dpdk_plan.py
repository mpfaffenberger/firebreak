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


def _run_plan(cmd, extra):
    return subprocess.run(
        cmd + ["dpdk-plan"] + extra, cwd=ROOT, capture_output=True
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
    out = (
        tmp_path_factory.mktemp("blood-dpdk-plan-bin")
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

FULL_ARGS = [
    "--lcores",
    "0-1",
    "--channels",
    "2",
    "--socket-mem",
    "256",
    "--prefix",
    "fb0",
    "--iova-mode",
    "pa",
    "--hugepage-dir",
    "/huge",
    "--allow-device",
    "0000:01:00.0",
    "--block-device",
    "0000:02:00.0",
    "--vdev",
    "net_ring0",
    "--log-level",
    "lib.eal:8",
    "--mempool-name",
    "pool0",
    "--mbufs",
    "1023",
    "--mbuf-cache",
    "128",
    "--data-room",
    "2400",
    "--mbuf-priv",
    "8",
    "--mempool-socket",
    "1",
    "--port",
    "2",
    "--mtu",
    "9000",
    "--promiscuous",
    "--rx-queues",
    "2",
    "--tx-queues",
    "2",
    "--rx-desc",
    "128",
    "--tx-desc",
    "256",
    "--rx-offloads",
    "ipv4-csum,rss-hash",
    "--tx-offloads",
    "ipv4-csum,multi-segs",
    "--rss",
    "--rss-hash",
    "tcp-ipv4,udp-ipv4",
    "--rss-key",
    KEY_HEX,
    "--port-socket",
    "3",
]

DPDK_PLAN_CASES = [
    ([], "dpdk-plan.default"),
    (FULL_ARGS, "dpdk-plan.full"),
    (
        [
            "--no-huge",
            "--mbufs",
            "255",
            "--mbuf-cache",
            "128",
            "--rx-queues",
            "2",
            "--rx-offloads",
            "rss-hash",
            "--rss",
            "--rss-hash",
            "tcp-ipv4",
        ],
        "dpdk-plan.rss",
    ),
    (
        [
            "--lcores",
            "0-3",
            "--port",
            "1",
            "--promiscuous",
            "--rx-queues",
            "2",
            "--tx-queues",
            "2",
            "--rx-desc",
            "128",
            "--tx-desc",
            "256",
            "--tx-offloads",
            "ipv4-csum,multi-segs",
            "--mempool-socket",
            "-1",
            "--port-socket",
            "-1",
        ],
        "dpdk-plan.multi",
    ),
]


@pytest.mark.parametrize("extra_args,slug", DPDK_PLAN_CASES)
@pytest.mark.parametrize("json_output", [False, True], ids=["text", "json"])
def test_blood_cli_dpdk_plan_matches_python_reference_and_golden(
    extra_args, slug, json_output, blood_exe
):
    suffix = ".json.expected.json" if json_output else ".text.expected.txt"
    extra = extra_args + (["--json"] if json_output else [])
    expected = _normalize_newlines(
        (FIXTURES / (slug + suffix)).read_text(encoding="utf-8")
    )
    outputs = []
    for cmd in ([sys.executable, "-m", "firebreak"], [str(blood_exe)]):
        result = _run_plan(cmd, extra)
        assert result.returncode == 0, result.stderr.decode(
            "utf-8", errors="replace"
        )
        outputs.append(_normalize_newlines(result.stdout.decode("utf-8")))
    assert outputs[0] == outputs[1] == expected


@pytest.mark.parametrize(
    "extra",
    [
        [
            "--lcores=0-3,8",
            "--channels=8",
            "--socket-mem=2048",
            "--prefix=p-1.2_3",
            "--json",
        ],
        [
            "--rx-offloads",
            "rss_hash, ipv4-csum,udp_csum",
            "--tx-offloads",
            " none ",
            "--json",
        ],
        [
            "--mempool-socket",
            "-1",
            "--port-socket",
            "-1",
            "--mbuf-priv",
            "4096",
            "--data-room",
            "65536",
            "--mbuf-cache",
            "0",
            "--json",
        ],
        [
            "--allow-device",
            "0000:AB:00.0",
            "--block-device",
            "0000:CD:00.1",
            "--vdev",
            "net_pcap0,iface=eth0",
            "--vdev",
            "net_ring0",
            "--json",
        ],
        [
            "--lcores",
            "1023",
            "--port",
            "31",
            "--mbufs",
            "1000000",
            "--mbuf-cache",
            "512",
            "--rx-desc",
            "4096",
            "--tx-desc",
            "64",
            "--json",
        ],
        [
            "--lcores",
            "1023",
            "--port",
            "31",
            "--mbufs",
            "1000000",
            "--mbuf-cache",
            "512",
            "--rx-desc",
            "4096",
            "--tx-desc",
            "64",
        ],
        ["--rx-offloads", "", "--json"],
        ["--hugepage-dir", "/huge", "--vdev", "net_ring0", "--json"],
    ],
)
def test_blood_cli_dpdk_plan_flag_forms_match_python(extra, blood_exe):
    outputs = []
    for cmd in ([sys.executable, "-m", "firebreak"], [str(blood_exe)]):
        result = _run_plan(cmd, extra)
        assert result.returncode == 0, result.stderr.decode(
            "utf-8", errors="replace"
        )
        outputs.append(_normalize_newlines(result.stdout.decode("utf-8")))
    assert outputs[0] == outputs[1]


DPDK_PLAN_ERRORS = [
    (["--rx-desc", "100"], b"power of two"),
    (["--rss", "--rx-offloads", "rss-hash"], b"rss requires rss_hash_flags"),
    (["--hugepage-dir", "/huge", "--no-huge"], b"cannot be combined"),
    (["--allow-device", "bad"], b"DDDD:BB:DD.F"),
    (["--rx-offloads", "bogus"], b"unknown flag"),
    (["--tx-offloads", "ipv4-csum,,udp-csum"], b"empty flag"),
    (["--rss-hash", "bogus"], b"unknown flag"),
    (["--rss-key", "abcd"], b"40-byte hex RSS key"),
    (["--rss-key", "zz" * 40], b"40-byte hex RSS key"),
    (["--port", "32"], b"port_id must be below 32"),
    (["--port", "-1"], b"non-negative integer"),
    (["--port", "abc"], b"non-negative integer"),
    (["--port=abc"], b"non-negative integer"),
    (["--port="], b"non-negative integer"),
    (["--mempool-socket", "abc"], b"invalid int value"),
    (["--mempool-socket=-2"], b"socket_id must be -1"),
    (["--port-socket", "256"], b"socket_id must be -1"),
    (["--channels", "0"], b"positive integer"),
    (["--channels", "33"], b"between 1 and 32"),
    (["--socket-mem", "0"], b"positive integer"),
    (["--socket-mem", "1048577"], b"between 1 and 1048576"),
    (["--mbufs", "0"], b"positive integer"),
    (["--mbufs", "1000001"], b"between 1 and 1000000"),
    (["--mbufs", "4294967296"], b"must fit in 32 bits"),
    (["--mbuf-cache", "-1"], b"non-negative integer"),
    (["--mbuf-cache", "3"], b"power of two"),
    (["--mbuf-cache", "512", "--mbufs", "255"], b"exceeds num_mbufs"),
    (["--data-room", "2303"], b"at least 2304"),
    (["--data-room", "65537"], b"at most 65536"),
    (["--mbuf-priv", "4"], b"multiple of 8"),
    (["--mbuf-priv", "4104"], b"multiple of 8"),
    (["--mtu", "67"], b"between 68 and 9600"),
    (["--mtu", "9601"], b"between 68 and 9600"),
    (["--rx-queues", "65"], b"between 1 and 64"),
    (["--tx-queues", "0"], b"positive integer"),
    (["--tx-desc", "63"], b"power of two"),
    (["--rss-hash", "tcp-ipv4"], b"requires rss to be enabled"),
    (["--iova-mode", "auto"], b"invalid choice"),
    (["--prefix", "bad prefix"], b"must start with a letter"),
    (["--prefix", "a" * 33], b"at most 32 characters"),
    (["--mempool-name", "bad name"], b"must start with a letter"),
    (["--mempool-name", ""], b"non-empty string"),
    (["--lcores", ""], b"non-empty string"),
    (["--lcores", "a"], b"invalid lcore"),
    (["--lcores", "0,0"], b"listed twice"),
    (["--lcores", "2-1"], b"out of bounds"),
    (["--lcores", "0-1024"], b"out of bounds"),
    (
        [
            "--allow-device",
            "0000:01:00.0",
            "--block-device",
            "0000:01:00.0",
        ],
        b"both allowed and blocked",
    ),
    (["--allow-device", "0000:01:00.0", "--allow-device", "0000:01:00.0"], b"duplicate allow"),
    (["--vdev", "net ring0"], b"whitespace"),
    (["--vdev", "net_ring0", "--vdev", "net_ring0"], b"duplicate vdev"),
    (["--log-level", "lib eal:7"], b"whitespace"),
    (["--bogus"], b"usage:"),
    (["--port"], b"usage:"),
    (["extra"], b"usage:"),
]


@pytest.mark.parametrize("extra,fragment", DPDK_PLAN_ERRORS)
def test_blood_cli_dpdk_plan_errors_match_python_exit_code(
    extra, fragment, blood_exe
):
    for cmd in ([sys.executable, "-m", "firebreak"], [str(blood_exe)]):
        result = _run_plan(cmd, extra)
        assert result.returncode == 2, (extra, result.stderr)
        assert result.stdout == b"", extra
        assert fragment in result.stderr, (extra, result.stderr)
