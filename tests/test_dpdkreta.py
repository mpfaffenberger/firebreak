import json
import struct

import pytest

from firebreak.cli import main
from firebreak.dpdkqueue import DpdkRss
from firebreak.dpdkreta import (
    RETA_ENTRY64_SIZE,
    RETA_GROUP_SIZE,
    RETA_MASK_ALL,
    RETA_MAX_SIZE,
    DpdkRetaPlan,
    RetaGroup,
    decode_reta_conf,
    default_reta,
    describe_dpdk_reta,
    encode_reta_conf,
    pack_reta_groups,
    table_masks,
    weighted_reta,
)


def test_default_reta_round_robin():
    assert default_reta(1) == (0,) * 128
    assert default_reta(2) == tuple(i % 2 for i in range(128))
    assert default_reta(3, 8) == (0, 1, 2, 0, 1, 2, 0, 1)
    assert len(default_reta(4, 512)) == 512


def test_default_reta_validation():
    for queues in (0, 65, -1, True, "2"):
        with pytest.raises(ValueError):
            default_reta(queues)
    for size in (0, 3, 6, 1024, True):
        with pytest.raises(ValueError):
            default_reta(2, size)
    with pytest.raises(ValueError, match="power of two"):
        default_reta(2, 96)
    with pytest.raises(ValueError, match="between 1 and 512"):
        default_reta(2, 1024)


def test_weighted_reta_exact_counts():
    entries = weighted_reta(2, (3, 1), 8)
    assert entries == (0, 0, 1, 0, 0, 0, 1, 0)
    assert entries.count(0) == 6
    assert entries.count(1) == 2


def test_weighted_reta_interleaves_entries():
    entries = weighted_reta(2, (3, 1), 128)
    assert entries.count(0) == 96
    assert entries.count(1) == 32
    for start in range(0, 128, 4):
        assert entries[start:start + 4].count(1) == 1


def test_weighted_reta_four_queues():
    entries = weighted_reta(4, (3, 2, 2, 1), 16)
    assert [entries.count(q) for q in range(4)] == [6, 4, 4, 2]
    entries = weighted_reta(4, (1, 1, 1, 1), 8)
    assert entries == (0, 1, 2, 3, 0, 1, 2, 3)


def test_weighted_reta_uneven_table():
    entries = weighted_reta(3, (1, 1, 1), 128)
    counts = sorted(entries.count(q) for q in range(3))
    assert counts == [42, 43, 43]
    assert sum(counts) == 128


def test_weighted_reta_zero_weight():
    entries = weighted_reta(3, (1, 0, 0), 8)
    assert entries == (0,) * 8
    entries = weighted_reta(3, (0, 3, 1), 8)
    assert entries.count(0) == 0
    assert entries.count(1) == 6
    assert entries.count(2) == 2


def test_weighted_reta_validation():
    with pytest.raises(ValueError, match="one value per RX queue"):
        weighted_reta(2, (1, 1, 1), 8)
    with pytest.raises(ValueError, match="one value per RX queue"):
        weighted_reta(2, (1,), 8)
    with pytest.raises(ValueError, match="not be negative"):
        weighted_reta(2, (2, -1), 8)
    with pytest.raises(ValueError, match="sum to at least 1"):
        weighted_reta(2, (0, 0), 8)
    with pytest.raises(ValueError, match="integer"):
        weighted_reta(2, (True, 1), 8)
    with pytest.raises(ValueError, match="integer"):
        weighted_reta(2, (1.5, 1), 8)
    with pytest.raises(ValueError, match="power of two"):
        weighted_reta(2, (1, 1), 10)


def test_table_masks():
    assert table_masks(1) == (0x1,)
    assert table_masks(32) == (0xFFFFFFFF,)
    assert table_masks(64) == (RETA_MASK_ALL,)
    assert table_masks(128) == (RETA_MASK_ALL, RETA_MASK_ALL)
    masks = table_masks(512)
    assert len(masks) == 8
    assert all(mask == RETA_MASK_ALL for mask in masks)
    with pytest.raises(ValueError, match="power of two"):
        table_masks(65)


def test_reta_group_packing():
    entries = tuple(range(RETA_GROUP_SIZE))
    group = RetaGroup(0x0102030405060708, entries)
    raw = group.to_bytes()
    assert len(raw) == RETA_ENTRY64_SIZE == 136
    assert raw[:8] == bytes.fromhex("0807060504030201")
    assert struct.unpack_from("<H", raw, 8)[0] == 0
    assert struct.unpack_from("<H", raw, 8 + 2 * 63)[0] == 63
    assert group.to_dict()["mask"] == "0x0102030405060708"
    assert group.to_dict()["mask_value"] == 0x0102030405060708


def test_reta_group_validation():
    entries = (0,) * RETA_GROUP_SIZE
    with pytest.raises(ValueError, match="integer"):
        RetaGroup(True, entries)
    with pytest.raises(ValueError, match="64 bits"):
        RetaGroup(-1, entries)
    with pytest.raises(ValueError, match="64 bits"):
        RetaGroup(1 << 64, entries)
    with pytest.raises(ValueError, match="needs 64 entries"):
        RetaGroup(1, entries[:-1])
    with pytest.raises(ValueError, match="needs 64 entries"):
        RetaGroup(1, entries + (0,))
    bad = (65536,) + entries[1:]
    with pytest.raises(ValueError, match="16 bits"):
        RetaGroup(1, bad)
    non_int = (True,) + entries[1:]
    with pytest.raises(ValueError, match="integer"):
        RetaGroup(1, non_int)


def test_encode_decode_reta_conf_round_trip():
    entries = tuple(i % 3 for i in range(128))
    groups = pack_reta_groups(entries, rx_queues=3)
    payload = encode_reta_conf(groups)
    assert len(payload) == 2 * RETA_ENTRY64_SIZE
    decoded = decode_reta_conf(payload)
    assert decoded == groups
    assert decoded[0].mask == RETA_MASK_ALL
    assert decoded[1].mask == RETA_MASK_ALL
    assert decoded[0].entries[:6] == (0, 1, 2, 0, 1, 2)


def test_encode_decode_partial_table():
    groups = pack_reta_groups((0, 1, 1, 0), rx_queues=2)
    payload = encode_reta_conf(groups)
    assert len(payload) == RETA_ENTRY64_SIZE
    decoded = decode_reta_conf(payload)
    assert decoded[0].mask == 0xF
    assert decoded[0].entries[:4] == (0, 1, 1, 0)
    assert decoded[0].entries[4:] == (0,) * 60


def test_encode_decode_partial_masks():
    entries = default_reta(2, 128)
    groups = pack_reta_groups(entries, rx_queues=2, masks=(0x1, 0x2))
    payload = encode_reta_conf(groups)
    decoded = decode_reta_conf(payload)
    assert decoded[0].mask == 0x1
    assert decoded[1].mask == 0x2
    assert decoded[1].entries[0] == entries[64]
    assert decoded[1].entries[1] == entries[65]


def test_encode_reta_conf_validation():
    group = RetaGroup(1, (0,) * RETA_GROUP_SIZE)
    with pytest.raises(ValueError, match="at least one"):
        encode_reta_conf([])
    with pytest.raises(ValueError, match="RetaGroup"):
        encode_reta_conf([(1, (0,) * RETA_GROUP_SIZE)])
    assert encode_reta_conf([group]) == group.to_bytes()


def test_decode_reta_conf_validation():
    with pytest.raises(ValueError, match="bytes"):
        decode_reta_conf("not bytes")
    with pytest.raises(ValueError, match="not be empty"):
        decode_reta_conf(b"")
    with pytest.raises(ValueError, match="multiple of 136"):
        decode_reta_conf(b"\x00" * 135)
    with pytest.raises(ValueError, match="multiple of 136"):
        decode_reta_conf(b"\x00" * 200)
    group = RetaGroup(0, (0,) * RETA_GROUP_SIZE)
    payload = bytearray(group.to_bytes())
    decoded = decode_reta_conf(bytes(payload))
    assert decoded[0].mask == 0
    assert decoded[0].entries == (0,) * RETA_GROUP_SIZE


def test_pack_reta_groups_validation():
    with pytest.raises(ValueError, match="power of two"):
        pack_reta_groups((0, 1, 0))
    with pytest.raises(ValueError, match="outside 0"):
        pack_reta_groups((0, 2), rx_queues=2)
    with pytest.raises(ValueError, match="integer"):
        pack_reta_groups((0, True), rx_queues=2)
    with pytest.raises(ValueError, match="between 1 and 64"):
        pack_reta_groups((0, 1), rx_queues=0)
    with pytest.raises(ValueError, match="16 bits"):
        pack_reta_groups((0, 65536))
    with pytest.raises(ValueError, match="group mask"):
        pack_reta_groups(default_reta(2, 128), masks=(0x1,))
    with pytest.raises(ValueError, match="beyond the 4-entry"):
        pack_reta_groups((0, 1, 0, 1), masks=(0x20,))
    with pytest.raises(ValueError, match="at least one entry"):
        pack_reta_groups((0, 1, 0, 1), masks=(0,))


def test_plan_defaults():
    plan = DpdkRetaPlan()
    assert plan.port_id == 0
    assert plan.rx_queues == 2
    assert plan.reta_size == 128
    assert plan.group_count == 2
    assert plan.entries == default_reta(2, 128)
    assert plan.queue_counts() == [64, 64]
    payload = plan.payload
    assert payload == encode_reta_conf(plan.groups)
    assert len(payload) == 2 * RETA_ENTRY64_SIZE == 272
    assert plan.payload_hex == payload.hex()
    step = plan.step()
    assert step.function == "rte_eth_dev_rss_reta_update"
    assert step.arguments["port_id"] == 0
    assert step.arguments["reta_conf_hex"] == payload.hex()
    assert step.arguments["reta_conf_bytes"] == 272
    assert step.arguments["reta_size"] == 128
    assert "128 RSS redirection entries" in step.description


def test_plan_custom_entries_and_port():
    plan = DpdkRetaPlan(
        port_id=3,
        rx_queues=4,
        reta_size=16,
        entries=(0, 1, 2, 3) * 4,
    )
    assert plan.port_id == 3
    assert plan.queue_counts() == [4, 4, 4, 4]
    assert plan.group_count == 1
    assert len(plan.payload) == RETA_ENTRY64_SIZE
    groups = plan.groups
    assert groups[0].mask == 0xFFFF
    assert groups[0].entries[:8] == (0, 1, 2, 3, 0, 1, 2, 3)
    assert plan.step().arguments["port_id"] == 3


def test_plan_weights():
    plan = DpdkRetaPlan(rx_queues=2, reta_size=16, weights=(3, 1))
    assert plan.weights == (3, 1)
    assert plan.entries == weighted_reta(2, (3, 1), 16)
    assert plan.queue_counts() == [12, 4]
    document = plan.to_dict()
    assert document["weights"] == [3, 1]
    assert document["entries"] == list(plan.entries)
    assert document["queue_counts"] == [12, 4]


def test_plan_entries_and_weights_conflict():
    with pytest.raises(ValueError, match="either entries or weights"):
        DpdkRetaPlan(
            rx_queues=2,
            reta_size=4,
            entries=(0, 1, 0, 1),
            weights=(1, 1),
        )


def test_plan_validation():
    with pytest.raises(ValueError, match="port_id must be below 32"):
        DpdkRetaPlan(port_id=32)
    with pytest.raises(ValueError, match="port_id must be an integer"):
        DpdkRetaPlan(port_id=True)
    with pytest.raises(ValueError, match="port_id must be an integer"):
        DpdkRetaPlan(port_id=1.5)
    with pytest.raises(ValueError, match="port_id must be below 32"):
        DpdkRetaPlan(port_id=-1)
    with pytest.raises(ValueError, match="rx_queues must be between"):
        DpdkRetaPlan(rx_queues=65)
    with pytest.raises(ValueError, match="rx_queues must be between"):
        DpdkRetaPlan(rx_queues=0)
    with pytest.raises(ValueError, match="power of two"):
        DpdkRetaPlan(reta_size=100)
    with pytest.raises(ValueError, match="between 1 and 512"):
        DpdkRetaPlan(reta_size=RETA_MAX_SIZE * 2)
    with pytest.raises(ValueError, match="RETA must have 8 entries"):
        DpdkRetaPlan(rx_queues=2, reta_size=8, entries=(0, 1))
    with pytest.raises(ValueError, match="outside 0..1"):
        DpdkRetaPlan(rx_queues=2, reta_size=2, entries=(0, 2))
    with pytest.raises(ValueError, match="one value per RX queue"):
        DpdkRetaPlan(rx_queues=2, reta_size=8, weights=(1, 1, 1))
    with pytest.raises(ValueError, match="power of two"):
        DpdkRetaPlan(rx_queues=2, reta_size=6)


def test_plan_partial_masks():
    plan = DpdkRetaPlan(
        rx_queues=2,
        reta_size=128,
        masks=(0x1, 0x8000000000000000),
    )
    assert plan.masks == (0x1, 0x8000000000000000)
    groups = plan.groups
    assert groups[0].mask == 0x1
    assert groups[1].mask == 0x8000000000000000
    document = plan.to_dict()
    assert document["masks"] == [1, 0x8000000000000000]
    assert document["groups"][0]["mask"] == "0x0000000000000001"


def test_plan_mask_validation():
    with pytest.raises(ValueError, match="group mask"):
        DpdkRetaPlan(rx_queues=2, reta_size=128, masks=(0x1,))
    with pytest.raises(ValueError, match="beyond the 8-entry"):
        DpdkRetaPlan(
            rx_queues=2, reta_size=8, masks=(0x100,)
        )
    with pytest.raises(ValueError, match="at least one entry"):
        DpdkRetaPlan(rx_queues=2, reta_size=8, masks=(0,))
    with pytest.raises(ValueError, match="64 bits"):
        DpdkRetaPlan(rx_queues=2, reta_size=64, masks=(1 << 64,))


def test_plan_to_dict_is_json_friendly():
    plan = DpdkRetaPlan(port_id=2, rx_queues=4, reta_size=64, weights=(2, 1, 1, 0))
    document = describe_dpdk_reta(plan)
    assert document == plan.to_dict()
    text = json.dumps(document)
    loaded = json.loads(text)
    assert loaded["port_id"] == 2
    assert loaded["rx_queues"] == 4
    assert loaded["reta_size"] == 64
    assert loaded["queue_counts"] == [32, 16, 16, 0]
    assert loaded["payload_bytes"] == RETA_ENTRY64_SIZE
    assert loaded["payload_hex"] == plan.payload_hex
    assert loaded["summary"] == {
        "port_id": 2,
        "rx_queues": 4,
        "reta_size": 64,
        "groups": 1,
        "payload_bytes": RETA_ENTRY64_SIZE,
    }
    assert loaded["step"]["function"] == "rte_eth_dev_rss_reta_update"
    assert decode_reta_conf(bytes.fromhex(loaded["payload_hex"])) == plan.groups
    assert loaded["groups"][0]["mask_value"] == RETA_MASK_ALL


def test_plan_build_rss_matches_steering():
    plan = DpdkRetaPlan(rx_queues=4, reta_size=64, weights=(2, 1, 1, 0))
    rss = plan.build_rss()
    assert isinstance(rss, DpdkRss)
    assert rss.queues == 4
    assert rss.reta == plan.entries
    for hash_value in range(512):
        expected = plan.entries[hash_value & (plan.reta_size - 1)]
        assert rss.queue_for_hash(hash_value) == expected


def test_plan_build_rss_custom_key():
    key = bytes(range(40))
    plan = DpdkRetaPlan(rx_queues=2, reta_size=16, entries=(1, 0) * 8)
    rss = plan.build_rss(key=key)
    assert rss.key == key
    assert rss.queue_for_hash(0) == 1
    assert rss.queue_for_hash(1) == 0


def test_cli_dpdk_reta_default_text(capsys):
    rc = main(["dpdk-reta"])
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    assert (
        "DPDK RSS RETA update: port 0, 2 RX queue(s), reta_size 128 "
        "(2 group(s), 272 bytes)"
    ) in captured.out
    assert "queue counts: 0=64, 1=64" in captured.out
    assert (
        "call: rte_eth_dev_rss_reta_update(port_id=0, "
        "reta_conf=<272 bytes>, reta_size=128)"
    ) in captured.out
    assert "group 0: mask=0xffffffffffffffff 0:32 1:32" in captured.out
    assert "group 1: mask=0xffffffffffffffff 0:32 1:32" in captured.out


def test_cli_dpdk_reta_weights_text(capsys):
    rc = main(
        [
            "dpdk-reta",
            "--port",
            "3",
            "--rx-queues",
            "4",
            "--reta-size",
            "32",
            "--weights",
            "2,1,1,0",
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    assert "port 3, 4 RX queue(s), reta_size 32" in captured.out
    assert "queue counts: 0=16, 1=8, 2=8, 3=0" in captured.out
    assert "group 0: mask=0x00000000ffffffff 0:16 1:8 2:8" in captured.out
    assert "3:" not in captured.out.split("group 0:")[1]


def test_cli_dpdk_reta_entries_json(capsys):
    rc = main(
        [
            "dpdk-reta",
            "--port",
            "1",
            "--rx-queues",
            "2",
            "--reta-size",
            "4",
            "--entries",
            "0,1,1,0",
            "--json",
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    document = json.loads(captured.out)
    plan = DpdkRetaPlan(
        port_id=1, rx_queues=2, reta_size=4, entries=(0, 1, 1, 0)
    )
    assert document == plan.to_dict()
    assert document["entries"] == [0, 1, 1, 0]
    assert document["queue_counts"] == [2, 2]
    assert document["groups"][0]["mask_value"] == 0xF
    assert document["payload_hex"] == plan.payload_hex
    assert document["step"]["arguments"]["port_id"] == 1
    assert document["summary"]["payload_bytes"] == 136


def test_cli_dpdk_reta_weights_json(capsys):
    rc = main(
        [
            "dpdk-reta",
            "--rx-queues",
            "3",
            "--reta-size",
            "8",
            "--weights",
            "2,1,1",
            "--json",
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    document = json.loads(captured.out)
    assert document["weights"] == [2, 1, 1]
    assert document["queue_counts"] == [4, 2, 2]
    assert document["entries"] == list(weighted_reta(3, (2, 1, 1), 8))


def test_cli_dpdk_reta_validation_errors(capsys):
    rc = main(["dpdk-reta", "--reta-size", "3"])
    captured = capsys.readouterr()
    assert rc == 2
    assert captured.out == ""
    assert "power of two" in captured.err
    rc = main(["dpdk-reta", "--entries", "0,1"])
    captured = capsys.readouterr()
    assert rc == 2
    assert "RETA must have 128 entries" in captured.err
    rc = main(
        ["dpdk-reta", "--rx-queues", "2", "--reta-size", "1", "--entries", "2"]
    )
    captured = capsys.readouterr()
    assert rc == 2
    assert "outside 0..1" in captured.err
    rc = main(["dpdk-reta", "--rx-queues", "2", "--reta-size", "4", "--weights", "1"])
    captured = capsys.readouterr()
    assert rc == 2
    assert "one value per RX queue" in captured.err
    rc = main(
        ["dpdk-reta", "--rx-queues", "2", "--reta-size", "4", "--weights", "0,0"]
    )
    captured = capsys.readouterr()
    assert rc == 2
    assert "sum to at least 1" in captured.err
    rc = main(["dpdk-reta", "--port", "32"])
    captured = capsys.readouterr()
    assert rc == 2
    assert "port_id must be below 32" in captured.err


def test_cli_dpdk_reta_argparse_errors(capsys):
    with pytest.raises(SystemExit) as info:
        main(
            [
                "dpdk-reta",
                "--entries",
                "0,1",
                "--weights",
                "1,1",
            ]
        )
    assert info.value.code == 2
    captured = capsys.readouterr()
    assert "not allowed with" in captured.err
    with pytest.raises(SystemExit) as info:
        main(["dpdk-reta", "--entries", "0,x"])
    assert info.value.code == 2
    captured = capsys.readouterr()
    assert "comma-separated list of integers" in captured.err
    with pytest.raises(SystemExit) as info:
        main(["dpdk-reta", "--entries", "0,"])
    assert info.value.code == 2
    captured = capsys.readouterr()
    assert "comma-separated list of integers" in captured.err
    with pytest.raises(SystemExit) as info:
        main(["dpdk-reta", "--weights", "1,,2"])
    assert info.value.code == 2
    captured = capsys.readouterr()
    assert "comma-separated list of integers" in captured.err
