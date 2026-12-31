import hashlib
import json
import struct

import pytest

from firebreak.cli import main
from firebreak.dpdkinit import RSS_HASH_NAMES
from firebreak.dpdkqueue import DEFAULT_RSS_KEY, DpdkRss
from firebreak.dpdkrss import (
    DEFAULT_RSS_HF,
    RSS_KEY_LENGTH,
    RTE_ETH_RSS_CONF_SIZE,
    DpdkRssHashPlan,
    derive_rss_key,
    describe_dpdk_rss,
    pack_rss_conf,
    random_rss_key,
    unpack_rss_conf,
)


def test_pack_rss_conf_layout_and_round_trip():
    payload = pack_rss_conf(0x1122334455667788, 40, DEFAULT_RSS_HF)
    assert len(payload) == RTE_ETH_RSS_CONF_SIZE == 24
    assert struct.calcsize("<QB7xQ") == 24
    assert payload[:8] == bytes.fromhex("8877665544332211")
    assert payload[8] == 40
    assert payload[9:16] == b"\x00" * 7
    assert payload[16:] == struct.pack("<Q", DEFAULT_RSS_HF)
    assert unpack_rss_conf(payload) == (
        0x1122334455667788,
        40,
        DEFAULT_RSS_HF,
    )
    default = pack_rss_conf()
    assert unpack_rss_conf(default) == (0, RSS_KEY_LENGTH, DEFAULT_RSS_HF)


def test_pack_rss_conf_validation():
    with pytest.raises(ValueError, match="rss_key_addr"):
        pack_rss_conf(-1, 40, DEFAULT_RSS_HF)
    with pytest.raises(ValueError, match="rss_key_addr"):
        pack_rss_conf(1 << 64, 40, DEFAULT_RSS_HF)
    with pytest.raises(ValueError, match="rss_key_addr"):
        pack_rss_conf(True, 40, DEFAULT_RSS_HF)
    with pytest.raises(ValueError, match="rss_key_len"):
        pack_rss_conf(0, 41, DEFAULT_RSS_HF)
    with pytest.raises(ValueError, match="rss_key_len"):
        pack_rss_conf(0, 256, DEFAULT_RSS_HF)
    with pytest.raises(ValueError, match="at least one"):
        pack_rss_conf(0, 40, 0)
    with pytest.raises(ValueError, match="unknown rss_hf bits"):
        pack_rss_conf(0, 40, 1 << 1)
    with pytest.raises(ValueError, match="unknown rss_hf bits"):
        pack_rss_conf(0, 40, 1 << 40)


def test_unpack_rss_conf_validation():
    payload = pack_rss_conf()
    with pytest.raises(ValueError, match="must be bytes"):
        unpack_rss_conf("not bytes")
    with pytest.raises(ValueError, match="24 bytes"):
        unpack_rss_conf(payload[:-1])
    with pytest.raises(ValueError, match="24 bytes"):
        unpack_rss_conf(payload + b"\x00")
    bad_len = bytearray(payload)
    bad_len[8] = 41
    with pytest.raises(ValueError, match="at most 40"):
        unpack_rss_conf(bytes(bad_len))
    bad_hf = bytearray(payload)
    bad_hf[16:] = struct.pack("<Q", 0)
    with pytest.raises(ValueError, match="at least one"):
        unpack_rss_conf(bytes(bad_hf))
    rows = struct.pack("<QB7xQ", 0, 40, 1 << 1)
    with pytest.raises(ValueError, match="unknown rss_hf bits"):
        unpack_rss_conf(rows)


def test_derive_rss_key_is_deterministic():
    key = derive_rss_key("firebreak")
    assert len(key) == RSS_KEY_LENGTH == 40
    assert key == derive_rss_key("firebreak")
    assert key != derive_rss_key("firebreak2")
    first = hashlib.sha256(b"\x00\x00\x00\x00firebreak").digest()
    second = hashlib.sha256(b"\x01\x00\x00\x00firebreak").digest()
    assert key == (first + second)[:40]
    assert derive_rss_key("firebreak", 1) == first[:1]
    assert derive_rss_key("firebreak", 32) == first
    assert len(derive_rss_key("seed", 16)) == 16


def test_derive_rss_key_validation():
    for seed in ("", None, b"bytes", 7):
        with pytest.raises(ValueError):
            derive_rss_key(seed)
    for length in (0, -1, 41, True, "40"):
        with pytest.raises(ValueError):
            derive_rss_key("seed", length)


def test_random_rss_key():
    key = random_rss_key()
    assert len(key) == RSS_KEY_LENGTH
    assert key != random_rss_key()
    assert len(random_rss_key(16)) == 16
    for length in (0, -1, 41, True, "40"):
        with pytest.raises(ValueError):
            random_rss_key(length)


def test_plan_defaults():
    plan = DpdkRssHashPlan()
    assert plan.port_id == 0
    assert plan.rss_key == DEFAULT_RSS_KEY
    assert plan.rss_key_len == 40
    assert plan.rss_hash_names == ["tcp-ipv4", "udp-ipv4"]
    assert plan.rss_hf == (
        RSS_HASH_NAMES["tcp-ipv4"] | RSS_HASH_NAMES["udp-ipv4"]
    )
    assert plan.rss_hash_caps is None
    assert plan.conf_bytes() == pack_rss_conf(0, 40, DEFAULT_RSS_HF)
    update = plan.step()
    assert update.function == "rte_eth_dev_rss_hash_update"
    assert update.arguments == {
        "port_id": 0,
        "rss_key_hex": DEFAULT_RSS_KEY.hex(),
        "rss_key_len": 40,
        "rss_hf": DEFAULT_RSS_HF,
        "rss_hash_names": ["tcp-ipv4", "udp-ipv4"],
        "rss_conf_bytes": RTE_ETH_RSS_CONF_SIZE,
    }
    assert "2 hash function(s) on port 0" in update.description
    read_back = plan.get_step()
    assert read_back.function == "rte_eth_dev_rss_hash_conf_get"
    assert read_back.arguments == {
        "port_id": 0,
        "rss_key_len": 40,
        "rss_conf_bytes": RTE_ETH_RSS_CONF_SIZE,
    }
    assert plan.steps() == (update, read_back)


def test_plan_custom_key_and_steps():
    key = derive_rss_key("rotate-2026")
    rss_hf = (
        RSS_HASH_NAMES["ipv4"]
        | RSS_HASH_NAMES["tcp-ipv4"]
        | RSS_HASH_NAMES["tcp-ipv6"]
    )
    caps = rss_hf | RSS_HASH_NAMES["udp-ipv4"]
    plan = DpdkRssHashPlan(
        port_id=3, rss_key=key, rss_hf=rss_hf, rss_hash_caps=caps
    )
    assert plan.rss_key == key
    assert plan.rss_key_hex == key.hex()
    assert plan.rss_hash_names == ["ipv4", "tcp-ipv4", "tcp-ipv6"]
    assert plan.conf_bytes(0x1000) == pack_rss_conf(0x1000, 40, rss_hf)
    assert plan.step().arguments["port_id"] == 3
    assert plan.get_step().arguments["port_id"] == 3


def test_plan_build_rss_matches_key():
    key = derive_rss_key("steering")
    plan = DpdkRssHashPlan(port_id=1, rss_key=key)
    rss = plan.build_rss(2, (0, 1, 1, 0))
    assert isinstance(rss, DpdkRss)
    assert rss.key == key
    assert rss.reta == (0, 1, 1, 0)
    reference = DpdkRss(2, key=key, reta=(0, 1, 1, 0))
    for value in (0, 1, 42, 0xFFFFFFFF):
        assert rss.queue_for_hash(value) == reference.queue_for_hash(value)
    default = plan.build_rss()
    assert default.key == key
    assert default.reta_size == 128


def test_plan_validation():
    for port in (-1, 32, True, "0"):
        with pytest.raises(ValueError):
            DpdkRssHashPlan(port_id=port)
    for key in (b"", b"short", b"\x00" * 39, b"\x00" * 41, "hex", None):
        with pytest.raises(ValueError):
            DpdkRssHashPlan(rss_key=key)
    for rss_hf in (0, 1 << 1, 1 << 40, True, "tcp-ipv4"):
        with pytest.raises(ValueError):
            DpdkRssHashPlan(rss_hf=rss_hf)
    for caps in (-1, True, 1 << 64, "0x30"):
        with pytest.raises(ValueError):
            DpdkRssHashPlan(rss_hash_caps=caps)
    with pytest.raises(ValueError, match="not supported by the port"):
        DpdkRssHashPlan(
            rss_hf=RSS_HASH_NAMES["tcp-ipv4"],
            rss_hash_caps=RSS_HASH_NAMES["ipv4"],
        )
    with pytest.raises(ValueError, match="not supported by the port"):
        DpdkRssHashPlan(rss_hash_caps=0)
    plan = DpdkRssHashPlan(
        rss_hf=RSS_HASH_NAMES["tcp-ipv4"],
        rss_hash_caps=RSS_HASH_NAMES["tcp-ipv4"] | (1 << 40),
    )
    assert plan.rss_hash_caps == RSS_HASH_NAMES["tcp-ipv4"] | (1 << 40)
    bytearray_key = DpdkRssHashPlan(rss_key=bytearray(DEFAULT_RSS_KEY))
    assert bytearray_key.rss_key == DEFAULT_RSS_KEY
    assert isinstance(bytearray_key.rss_key, bytes)


def test_describe_dpdk_rss():
    plan = DpdkRssHashPlan(port_id=2)
    document = describe_dpdk_rss(plan)
    assert document == plan.to_dict()
    assert document["port_id"] == 2
    assert document["rss_key_hex"] == DEFAULT_RSS_KEY.hex()
    assert document["rss_key_len"] == 40
    assert document["rss_hf"] == DEFAULT_RSS_HF
    assert document["rss_hash_names"] == ["tcp-ipv4", "udp-ipv4"]
    assert document["rss_hash_caps"] is None
    assert document["rss_conf_bytes"] == 24
    assert document["rss_conf_hex"] == plan.conf_bytes().hex()
    assert document["step"]["function"] == "rte_eth_dev_rss_hash_update"
    assert [step["function"] for step in document["steps"]] == [
        "rte_eth_dev_rss_hash_update",
        "rte_eth_dev_rss_hash_conf_get",
    ]
    assert document["summary"] == {
        "port_id": 2,
        "rss_key_len": 40,
        "rss_hf": DEFAULT_RSS_HF,
        "hash_functions": 2,
        "rss_conf_bytes": 24,
    }
    json.dumps(document)
    with pytest.raises(ValueError, match="expected DpdkRssHashPlan"):
        describe_dpdk_rss(object())


def test_cli_dpdk_rss_default_text(capsys):
    rc = main(["dpdk-rss"])
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    assert (
        "DPDK RSS hash update: port 0, 2 hash function(s), key 40 bytes"
    ) in captured.out
    assert f"key: {DEFAULT_RSS_KEY.hex()}" in captured.out
    assert "hash functions: tcp-ipv4, udp-ipv4 (0x30)" in captured.out
    assert (
        "call: rte_eth_dev_rss_hash_update(port_id=0, "
        "rss_conf=<24 bytes>, rss_key_len=40, rss_hf=0x30)"
    ) in captured.out
    assert f"rss_conf: {pack_rss_conf().hex()}" in captured.out
    assert (
        "read-back: rte_eth_dev_rss_hash_conf_get(port_id=0, "
        "rss_key=40 bytes)"
    ) in captured.out
    assert "supported caps" not in captured.out


def test_cli_dpdk_rss_key_seed_json(capsys):
    rc = main(
        [
            "dpdk-rss",
            "--port",
            "2",
            "--key-seed",
            "rotate-2026",
            "--rss-hash",
            "tcp-ipv4,tcp-ipv6",
            "--rss-caps",
            "ipv4,tcp-ipv4,tcp-ipv6",
            "--json",
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    document = json.loads(captured.out)
    key = derive_rss_key("rotate-2026")
    plan = DpdkRssHashPlan(
        port_id=2,
        rss_key=key,
        rss_hf=RSS_HASH_NAMES["tcp-ipv4"] | RSS_HASH_NAMES["tcp-ipv6"],
        rss_hash_caps=(
            RSS_HASH_NAMES["ipv4"]
            | RSS_HASH_NAMES["tcp-ipv4"]
            | RSS_HASH_NAMES["tcp-ipv6"]
        ),
    )
    assert document == plan.to_dict()
    assert document["rss_key_hex"] == key.hex()
    assert document["rss_hash_names"] == ["tcp-ipv4", "tcp-ipv6"]
    assert document["rss_hash_caps"] == plan.rss_hash_caps
    assert document["step"]["arguments"]["port_id"] == 2
    assert document["summary"]["port_id"] == 2


def test_cli_dpdk_rss_explicit_key(capsys):
    key_hex = "aa" * 40
    rc = main(
        [
            "dpdk-rss",
            "--port",
            "1",
            "--rss-key",
            key_hex,
            "--rss-hash",
            "ipv4,tcp-ipv4,udp-ipv4",
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    assert f"key: {key_hex}" in captured.out
    assert "3 hash function(s)" in captured.out
    assert "hash functions: ipv4, tcp-ipv4, udp-ipv4" in captured.out
    assert (
        "call: rte_eth_dev_rss_hash_update(port_id=1, "
        "rss_conf=<24 bytes>, rss_key_len=40, rss_hf=0x34)"
    ) in captured.out


def test_cli_dpdk_rss_random_key(capsys):
    rc = main(["dpdk-rss", "--random-key", "--json"])
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    document = json.loads(captured.out)
    key = bytes.fromhex(document["rss_key_hex"])
    assert len(key) == 40
    assert len(document["rss_key_hex"]) == 80
    assert document["rss_key_len"] == 40


def test_cli_dpdk_rss_validation_errors(capsys):
    rc = main(
        ["dpdk-rss", "--rss-hash", "tcp-ipv4", "--rss-caps", "ipv4"]
    )
    captured = capsys.readouterr()
    assert rc == 2
    assert captured.out == ""
    assert "not supported by the port" in captured.err
    rc = main(["dpdk-rss", "--rss-hash", "none"])
    captured = capsys.readouterr()
    assert rc == 2
    assert "at least one hash function" in captured.err
    rc = main(["dpdk-rss", "--port", "32"])
    captured = capsys.readouterr()
    assert rc == 2
    assert "port_id must be below 32" in captured.err
    rc = main(["dpdk-rss", "--key-seed", ""])
    captured = capsys.readouterr()
    assert rc == 2
    assert "seed must be a non-empty string" in captured.err
    rc = main(["dpdk-rss", "--rss-hash", "tcp-ipv4", "--rss-caps", "none"])
    captured = capsys.readouterr()
    assert rc == 2
    assert "not supported by the port" in captured.err


def test_cli_dpdk_rss_argparse_errors(capsys):
    with pytest.raises(SystemExit) as info:
        main(["dpdk-rss", "--rss-key", "aa" * 40, "--key-seed", "x"])
    assert info.value.code == 2
    captured = capsys.readouterr()
    assert "not allowed with" in captured.err
    with pytest.raises(SystemExit) as info:
        main(["dpdk-rss", "--rss-key", "00"])
    assert info.value.code == 2
    captured = capsys.readouterr()
    assert "40-byte hex RSS key" in captured.err
    with pytest.raises(SystemExit) as info:
        main(["dpdk-rss", "--rss-hash", "bogus"])
    assert info.value.code == 2
    captured = capsys.readouterr()
    assert "unknown flag" in captured.err
    with pytest.raises(SystemExit) as info:
        main(["dpdk-rss", "--random-key", "--rss-key", "aa" * 40])
    assert info.value.code == 2
    captured = capsys.readouterr()
    assert "not allowed with" in captured.err
