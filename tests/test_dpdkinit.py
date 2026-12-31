import json

import pytest

from firebreak.cli import main
from firebreak.dpdkinit import (
    RTE_MBUF_DEFAULT_BUF_SIZE,
    RX_OFFLOAD_NAMES,
    RSS_HASH_NAMES,
    TX_OFFLOAD_NAMES,
    DpdkEalConfig,
    DpdkInitPlan,
    DpdkMempoolConfig,
    DpdkPortConfig,
    describe_dpdk_init,
    format_offload_flags,
    parse_offload_flags,
)
from firebreak.dpdkqueue import DEFAULT_RSS_KEY

KEY_HEX = DEFAULT_RSS_KEY.hex()


def test_eal_defaults_and_argv():
    eal = DpdkEalConfig()
    assert eal.argv() == [
        "firebreak",
        "-l",
        "0",
        "-n",
        "4",
        "--socket-mem",
        "512",
        "--file-prefix",
        "firebreak",
        "--iova-mode",
        "va",
    ]
    document = eal.to_dict()
    assert document["argc"] == 11
    assert document["argv"] == eal.argv()
    assert document["lcores"] == "0"
    assert document["allow_devices"] == []


def test_eal_full_argv():
    eal = DpdkEalConfig(
        lcores="0-1,4",
        channels=2,
        memory_mb=1024,
        prefix="fb-01",
        iova_mode="pa",
        hugepage_dir="/dev/hugepages",
        allow_devices=("0000:01:00.0", "0000:02:00.1"),
        block_devices=("0000:03:00.0",),
        vdevs=("net_ring0", "net_pcap0,iface=eth0"),
        log_level="lib.eal:7",
    )
    assert eal.argv() == [
        "firebreak",
        "-l",
        "0-1,4",
        "-n",
        "2",
        "--socket-mem",
        "1024",
        "--file-prefix",
        "fb-01",
        "--iova-mode",
        "pa",
        "--huge-dir",
        "/dev/hugepages",
        "-a",
        "0000:01:00.0",
        "-a",
        "0000:02:00.1",
        "-b",
        "0000:03:00.0",
        "--vdev",
        "net_ring0",
        "--vdev",
        "net_pcap0,iface=eth0",
        "--log-level",
        "lib.eal:7",
    ]
    assert eal.to_dict()["allow_devices"] == [
        "0000:01:00.0",
        "0000:02:00.1",
    ]


def test_eal_no_huge_and_lcore_normalization():
    eal = DpdkEalConfig(lcores=" 0-2 ", no_huge=True)
    assert eal.lcores == "0-2"
    assert eal.argv()[-1] == "--no-huge"
    assert eal.to_dict()["no_huge"] is True


@pytest.mark.parametrize(
    "lcores",
    ["", " ", "0,,1", "a", "2-1", "0,0", "0-1,1", "-1", "0-1024"],
)
def test_eal_rejects_bad_lcores(lcores):
    with pytest.raises(ValueError):
        DpdkEalConfig(lcores=lcores)


def test_eal_rejects_bad_values():
    with pytest.raises(ValueError):
        DpdkEalConfig(channels=0)
    with pytest.raises(ValueError):
        DpdkEalConfig(channels=33)
    with pytest.raises(ValueError):
        DpdkEalConfig(channels=True)
    with pytest.raises(ValueError):
        DpdkEalConfig(memory_mb=0)
    with pytest.raises(ValueError):
        DpdkEalConfig(prefix="")
    with pytest.raises(ValueError):
        DpdkEalConfig(prefix="a" * 33)
    with pytest.raises(ValueError):
        DpdkEalConfig(prefix="bad prefix")
    with pytest.raises(ValueError):
        DpdkEalConfig(iova_mode="auto")
    with pytest.raises(ValueError):
        DpdkEalConfig(hugepage_dir="")
    with pytest.raises(ValueError):
        DpdkEalConfig(hugepage_dir="/huge", no_huge=True)
    with pytest.raises(ValueError):
        DpdkEalConfig(log_level="")
    with pytest.raises(ValueError):
        DpdkEalConfig(log_level="lib eal:7")


def test_eal_device_validation():
    with pytest.raises(ValueError) as info:
        DpdkEalConfig(allow_devices=("01:00.0",))
    assert "DDDD:BB:DD.F" in str(info.value)
    with pytest.raises(ValueError) as info:
        DpdkEalConfig(allow_devices=("0000:01:00.0", "0000:01:00.0"))
    assert "duplicate allow" in str(info.value)
    with pytest.raises(ValueError) as info:
        DpdkEalConfig(
            allow_devices=("0000:01:00.0",),
            block_devices=("0000:01:00.0",),
        )
    assert "both allowed and blocked" in str(info.value)
    eal = DpdkEalConfig(
        allow_devices=("0000:AB:00.0",), block_devices=("0000:CD:00.1",)
    )
    assert eal.allow_devices == ("0000:ab:00.0",)
    assert eal.block_devices == ("0000:cd:00.1",)
    with pytest.raises(ValueError):
        DpdkEalConfig(vdevs=("",))
    with pytest.raises(ValueError):
        DpdkEalConfig(vdevs=("net ring0",))
    with pytest.raises(ValueError) as info:
        DpdkEalConfig(vdevs=("net_ring0", "net_ring0"))
    assert "duplicate vdev" in str(info.value)


def test_mempool_defaults_and_sizing():
    pool = DpdkMempoolConfig()
    assert pool.data_room_size == RTE_MBUF_DEFAULT_BUF_SIZE == 2304
    assert pool.elt_size == 2432
    assert pool.estimated_bytes == 4095 * 2432
    document = pool.to_dict()
    assert document["elt_size"] == 2432
    assert document["estimated_bytes"] == 4095 * 2432
    small = DpdkMempoolConfig(
        name="p", num_mbufs=8, cache_size=0, priv_size=8, socket_id=-1
    )
    assert small.elt_size == ((128 + 8 + 2304 + 63) // 64) * 64
    assert small.socket_id == -1


def test_mempool_validation():
    with pytest.raises(ValueError):
        DpdkMempoolConfig(name="")
    with pytest.raises(ValueError):
        DpdkMempoolConfig(name="a" * 33)
    with pytest.raises(ValueError):
        DpdkMempoolConfig(name="bad name")
    with pytest.raises(ValueError):
        DpdkMempoolConfig(num_mbufs=0)
    with pytest.raises(ValueError):
        DpdkMempoolConfig(num_mbufs=1_000_001)
    with pytest.raises(ValueError):
        DpdkMempoolConfig(cache_size=3)
    with pytest.raises(ValueError):
        DpdkMempoolConfig(num_mbufs=1024, cache_size=2048)
    with pytest.raises(ValueError):
        DpdkMempoolConfig(num_mbufs=8, cache_size=16)
    with pytest.raises(ValueError):
        DpdkMempoolConfig(data_room_size=2303)
    with pytest.raises(ValueError):
        DpdkMempoolConfig(data_room_size=65537)
    with pytest.raises(ValueError):
        DpdkMempoolConfig(priv_size=4)
    with pytest.raises(ValueError):
        DpdkMempoolConfig(priv_size=4104)
    with pytest.raises(ValueError):
        DpdkMempoolConfig(socket_id=-2)
    with pytest.raises(ValueError):
        DpdkMempoolConfig(socket_id=256)
    with pytest.raises(ValueError):
        DpdkMempoolConfig(socket_id=True)


def test_parse_and_format_offload_flags():
    assert parse_offload_flags("") == 0
    assert parse_offload_flags(" none ") == 0
    flags = parse_offload_flags(
        "rss_hash, ipv4-csum,udp_csum", RX_OFFLOAD_NAMES
    )
    assert flags == (1 << 13) | (1 << 1) | (1 << 2)
    assert format_offload_flags(flags, RX_OFFLOAD_NAMES) == [
        "ipv4-csum",
        "udp-csum",
        "rss-hash",
    ]
    assert format_offload_flags(0, TX_OFFLOAD_NAMES) == []
    with pytest.raises(ValueError) as info:
        parse_offload_flags("bogus", RX_OFFLOAD_NAMES)
    assert "unknown flag" in str(info.value)
    assert "rss-hash" in str(info.value)
    with pytest.raises(ValueError) as info:
        parse_offload_flags("ipv4-csum,,udp-csum", RX_OFFLOAD_NAMES)
    assert "empty flag" in str(info.value)
    with pytest.raises(ValueError) as info:
        format_offload_flags(1 << 40, TX_OFFLOAD_NAMES)
    assert "unknown flag bits" in str(info.value)
    rss = parse_offload_flags("tcp_ipv4, udp-ipv4", RSS_HASH_NAMES)
    assert rss == (1 << 4) | (1 << 5)
    with pytest.raises(ValueError):
        format_offload_flags(True, RSS_HASH_NAMES)


def test_port_defaults_to_dict():
    port = DpdkPortConfig()
    assert port.rx_offload_names == []
    assert port.tx_offload_names == []
    assert port.rss_hash_names == []
    document = port.to_dict()
    assert document["port_id"] == 0
    assert document["mtu"] == 1500
    assert document["promiscuous"] is False
    assert document["mempool"] == "firebreak_mbufs"
    assert document["rss_key_hex"] == KEY_HEX


def test_port_offloads_and_rss():
    rx_flags = (
        (1 << 1) | (1 << 2) | (1 << 13) | (1 << 7)
    )
    tx_flags = (1 << 1) | (1 << 2) | (1 << 13)
    rss_flags = (1 << 4) | (1 << 5) | (1 << 10)
    key = bytes(range(40))
    port = DpdkPortConfig(
        port_id=3,
        mtu=9000,
        promiscuous=True,
        rx_offloads=rx_flags,
        tx_offloads=tx_flags,
        rss=True,
        rss_hash_flags=rss_flags,
        rss_key=bytearray(key),
        rx_queues=4,
        tx_queues=2,
        rx_desc=512,
        tx_desc=2048,
        mempool="other_pool",
        socket_id=-1,
    )
    assert port.rss_key == key
    assert port.rx_offload_names == [
        "ipv4-csum",
        "udp-csum",
        "scatter",
        "rss-hash",
    ]
    assert port.tx_offload_names == [
        "ipv4-csum",
        "udp-csum",
        "multi-segs",
    ]
    assert port.rss_hash_names == [
        "tcp-ipv4",
        "udp-ipv4",
        "tcp-ipv6",
    ]
    document = port.to_dict()
    assert document["rss_key_hex"] == key.hex()
    assert document["rss_hash_flags"] == rss_flags
    assert document["tx_desc"] == 2048
    assert document["socket_id"] == -1


def test_port_validation():
    with pytest.raises(ValueError):
        DpdkPortConfig(port_id=-1)
    with pytest.raises(ValueError):
        DpdkPortConfig(port_id=32)
    with pytest.raises(ValueError):
        DpdkPortConfig(mtu=67)
    with pytest.raises(ValueError):
        DpdkPortConfig(mtu=9601)
    with pytest.raises(ValueError):
        DpdkPortConfig(mtu=True)
    DpdkPortConfig(mtu=68)
    DpdkPortConfig(mtu=9600)
    with pytest.raises(ValueError) as info:
        DpdkPortConfig(rx_offloads=1 << 30)
    assert "unknown flag bits" in str(info.value)
    with pytest.raises(ValueError) as info:
        DpdkPortConfig(tx_offloads=1 << 30)
    assert "unknown flag bits" in str(info.value)
    with pytest.raises(ValueError):
        DpdkPortConfig(rss=True)
    with pytest.raises(ValueError):
        DpdkPortConfig(rss=True, rss_hash_flags=1 << 2, rss_key=b"x" * 39)
    with pytest.raises(ValueError) as info:
        DpdkPortConfig(rss=True, rss_hash_flags=1 << 2, rss_key="text")
    assert "rss_key must be bytes" in str(info.value)
    with pytest.raises(ValueError) as info:
        DpdkPortConfig(rss_hash_flags=1 << 2)
    assert "requires rss" in str(info.value)
    with pytest.raises(ValueError) as info:
        DpdkPortConfig(rss=True, rss_hash_flags=1 << 30)
    assert "unknown rss_hash_flags" in str(info.value)
    with pytest.raises(ValueError):
        DpdkPortConfig(rx_queues=0)
    with pytest.raises(ValueError):
        DpdkPortConfig(rx_queues=65)
    with pytest.raises(ValueError):
        DpdkPortConfig(tx_queues=65)
    with pytest.raises(ValueError):
        DpdkPortConfig(rx_desc=63)
    with pytest.raises(ValueError):
        DpdkPortConfig(rx_desc=100)
    with pytest.raises(ValueError):
        DpdkPortConfig(rx_desc=8192)
    with pytest.raises(ValueError):
        DpdkPortConfig(tx_desc=63)
    with pytest.raises(ValueError):
        DpdkPortConfig(mempool="")
    with pytest.raises(ValueError):
        DpdkPortConfig(mempool="bad pool")
    with pytest.raises(ValueError):
        DpdkPortConfig(socket_id=-2)


def test_plan_default_steps():
    plan = DpdkInitPlan()
    steps = plan.steps()
    assert [step.function for step in steps] == [
        "rte_eal_init",
        "rte_eth_dev_count_avail",
        "rte_pktmbuf_pool_create",
        "rte_eth_dev_configure",
        "rte_eth_dev_set_mtu",
        "rte_eth_rx_queue_setup",
        "rte_eth_tx_queue_setup",
        "rte_eth_dev_start",
    ]
    eal_step = steps[0]
    assert eal_step.arguments["argc"] == 11
    assert eal_step.arguments["argv"] == DpdkEalConfig().argv()
    assert steps[1].arguments == {"expected_ports": [0]}
    pool_step = steps[2]
    assert pool_step.arguments == {
        "name": "firebreak_mbufs",
        "n": 4095,
        "cache_size": 256,
        "priv_size": 0,
        "data_room_size": 2304,
        "socket_id": 0,
    }
    configure = steps[3]
    assert configure.arguments["port_id"] == 0
    assert configure.arguments["nb_rx_queue"] == 1
    assert configure.arguments["nb_tx_queue"] == 1
    port_conf = configure.arguments["port_conf"]
    assert port_conf["rxmode"] == {"offloads": 0, "offload_names": []}
    assert port_conf["txmode"] == {"offloads": 0, "offload_names": []}
    assert "rx_adv_conf" not in port_conf
    assert steps[4].arguments == {"port_id": 0, "mtu": 1500}
    rx_queue = steps[5]
    assert rx_queue.arguments == {
        "port_id": 0,
        "queue_id": 0,
        "nb_rx_desc": 64,
        "socket_id": 0,
        "mbuf_pool": "firebreak_mbufs",
    }
    tx_queue = steps[6]
    assert tx_queue.arguments == {
        "port_id": 0,
        "queue_id": 0,
        "nb_tx_desc": 64,
        "socket_id": 0,
        "tx_conf": {"offloads": 0},
    }
    assert steps[7].arguments == {"port_id": 0}


def test_plan_multi_queue_ports_rss_and_promiscuous():
    pools = [
        DpdkMempoolConfig(name="pool0", num_mbufs=1023, cache_size=128),
        DpdkMempoolConfig(name="pool1", socket_id=1),
    ]
    rss_flags = (1 << 4) | (1 << 5)
    ports = [
        DpdkPortConfig(
            port_id=0,
            mtu=9000,
            promiscuous=True,
            rx_offloads=(1 << 1) | (1 << 13),
            tx_offloads=(1 << 1) | (1 << 13),
            rss=True,
            rss_hash_flags=rss_flags,
            rx_queues=2,
            tx_queues=2,
            rx_desc=128,
            tx_desc=256,
            mempool="pool0",
        ),
        DpdkPortConfig(port_id=1, mempool="pool1"),
    ]
    plan = DpdkInitPlan(eal=DpdkEalConfig(lcores="1"), mempools=pools, ports=ports)
    steps = plan.steps()
    functions = [step.function for step in steps]
    assert functions == [
        "rte_eal_init",
        "rte_eth_dev_count_avail",
        "rte_pktmbuf_pool_create",
        "rte_pktmbuf_pool_create",
        "rte_eth_dev_configure",
        "rte_eth_dev_set_mtu",
        "rte_eth_rx_queue_setup",
        "rte_eth_rx_queue_setup",
        "rte_eth_tx_queue_setup",
        "rte_eth_tx_queue_setup",
        "rte_eth_dev_start",
        "rte_eth_promiscuous_enable",
        "rte_eth_dev_configure",
        "rte_eth_dev_set_mtu",
        "rte_eth_rx_queue_setup",
        "rte_eth_tx_queue_setup",
        "rte_eth_dev_start",
    ]
    first_configure = steps[4]
    assert first_configure.arguments["nb_rx_queue"] == 2
    assert first_configure.arguments["nb_tx_queue"] == 2
    port_conf = first_configure.arguments["port_conf"]
    assert port_conf["rxmode"] == {
        "offloads": (1 << 1) | (1 << 13),
        "offload_names": ["ipv4-csum", "rss-hash"],
    }
    assert port_conf["txmode"] == {
        "offloads": (1 << 1) | (1 << 13),
        "offload_names": ["ipv4-csum", "multi-segs"],
    }
    rss_conf = port_conf["rx_adv_conf"]["rss_conf"]
    assert rss_conf["rss_key_hex"] == KEY_HEX
    assert rss_conf["rss_key_len"] == 40
    assert rss_conf["rss_hf"] == rss_flags
    assert rss_conf["rss_hash_names"] == ["tcp-ipv4", "udp-ipv4"]
    assert steps[2].arguments["name"] == "pool0"
    assert steps[3].arguments["name"] == "pool1"
    assert steps[4].arguments["port_id"] == 0
    assert steps[5].arguments == {"port_id": 0, "mtu": 9000}
    rx_queues = [s for s in steps if s.function == "rte_eth_rx_queue_setup"]
    assert [s.arguments["queue_id"] for s in rx_queues] == [0, 1, 0]
    assert [s.arguments["nb_rx_desc"] for s in rx_queues] == [128, 128, 64]
    assert all(s.arguments["mbuf_pool"] == "pool0" for s in rx_queues[:2])
    tx_queues = [s for s in steps if s.function == "rte_eth_tx_queue_setup"]
    assert [s.arguments["queue_id"] for s in tx_queues] == [0, 1, 0]
    assert [s.arguments["nb_tx_desc"] for s in tx_queues] == [256, 256, 64]
    assert steps[11].arguments == {"port_id": 0}
    assert steps[12].arguments["port_id"] == 1
    assert steps[-1].arguments == {"port_id": 1}


def test_plan_document_round_trips_through_json():
    plan = DpdkInitPlan(
        ports=[DpdkPortConfig(promiscuous=True, rx_queues=2)]
    )
    document = describe_dpdk_init(plan)
    assert document == plan.to_dict()
    payload = json.dumps(document)
    decoded = json.loads(payload)
    assert decoded["summary"] == {
        "mempools": 1,
        "ports": 1,
        "steps": 10,
        "eal_argc": 11,
    }
    assert decoded["mempools"][0]["name"] == "firebreak_mbufs"
    assert decoded["ports"][0]["promiscuous"] is True
    assert len(decoded["steps"]) == 10
    with pytest.raises(ValueError) as info:
        describe_dpdk_init(object())
    assert "expected DpdkInitPlan" in str(info.value)


def test_plan_validation():
    pool = DpdkMempoolConfig()
    port = DpdkPortConfig()
    with pytest.raises(ValueError) as info:
        DpdkInitPlan(eal=object())
    assert "expected DpdkEalConfig" in str(info.value)
    with pytest.raises(ValueError) as info:
        DpdkInitPlan(mempools=[])
    assert "at least one mempool" in str(info.value)
    with pytest.raises(ValueError) as info:
        DpdkInitPlan(mempools=[object()])
    assert "expected DpdkMempoolConfig" in str(info.value)
    with pytest.raises(ValueError) as info:
        DpdkInitPlan(ports=[])
    assert "at least one port" in str(info.value)
    with pytest.raises(ValueError) as info:
        DpdkInitPlan(ports=[object()])
    assert "expected DpdkPortConfig" in str(info.value)
    with pytest.raises(ValueError) as info:
        DpdkInitPlan(mempools=[pool, pool])
    assert "duplicate mempool name" in str(info.value)
    with pytest.raises(ValueError) as info:
        DpdkInitPlan(ports=[port, port])
    assert "duplicate port_id" in str(info.value)
    with pytest.raises(ValueError) as info:
        DpdkInitPlan(
            mempools=[DpdkMempoolConfig(name="other")],
            ports=[DpdkPortConfig(mempool="missing")],
        )
    assert "unknown mempool" in str(info.value)


def test_cli_dpdk_plan_default_text(capsys):
    rc = main(["dpdk-plan"])
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    lines = captured.out.splitlines()
    assert lines[0] == "DPDK bring-up plan: 1 mempool(s), 1 port(s), 8 steps"
    assert lines[1] == (
        "EAL: lcores 0, channels 4, 512 MB socket memory, "
        "prefix firebreak, IOVA va"
    )
    assert "argv: firebreak -l 0 -n 4 --socket-mem 512" in lines[2]
    assert "Mempool firebreak_mbufs: n=4095, cache=256" in captured.out
    assert "Port 0: mtu 1500, 1 RX / 1 TX queues" in captured.out
    assert "rx offloads: none (0x0)" in captured.out
    assert "rss: disabled" in captured.out
    assert "Steps:" in captured.out
    assert "1. rte_eal_init(argc=11" in captured.out
    assert "8. rte_eth_dev_start(port_id=0)" in captured.out


def test_cli_dpdk_plan_full_text(capsys):
    rc = main(
        [
            "dpdk-plan",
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
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    assert "DPDK bring-up plan: 1 mempool(s), 1 port(s), 11 steps" in (
        captured.out
    )
    assert "EAL: lcores 0-1, channels 2, 256 MB socket memory" in (
        captured.out
    )
    assert "--huge-dir /huge" in captured.out
    assert "-a 0000:01:00.0 -b 0000:02:00.0" in captured.out
    assert "--vdev net_ring0 --log-level lib.eal:8" in captured.out
    assert "priv=8, socket=1" in captured.out
    assert "port 2" not in captured.out
    assert "Port 2: mtu 9000, 2 RX / 2 TX queues" in captured.out
    assert "promiscuous yes, mempool pool0" in captured.out
    assert "rx offloads: ipv4-csum,rss-hash (0x2002)" in captured.out
    assert "tx offloads: ipv4-csum,multi-segs (0x2002)" in captured.out
    assert "rss: tcp-ipv4,udp-ipv4 (0x30)" in captured.out
    assert "rte_eth_promiscuous_enable(port_id=2)" in captured.out


def test_cli_dpdk_plan_json(capsys):
    rc = main(
        [
            "dpdk-plan",
            "--json",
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
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    document = json.loads(captured.out)
    assert document["eal"]["no_huge"] is True
    assert document["eal"]["argv"][-1] == "--no-huge"
    assert document["mempools"][0]["num_mbufs"] == 255
    port = document["ports"][0]
    assert port["rx_queues"] == 2
    assert port["rss"] is True
    assert port["rss_hash_names"] == ["tcp-ipv4"]
    assert document["summary"]["steps"] == 9
    functions = [step["function"] for step in document["steps"]]
    assert functions.count("rte_eth_rx_queue_setup") == 2
    assert functions.count("rte_eth_tx_queue_setup") == 1


def test_cli_dpdk_plan_validation_errors(capsys):
    rc = main(["dpdk-plan", "--rx-desc", "100"])
    captured = capsys.readouterr()
    assert rc == 2
    assert captured.out == ""
    assert "error:" in captured.err
    assert "power of two" in captured.err
    rc = main(["dpdk-plan", "--rss", "--rx-offloads", "rss-hash"])
    captured = capsys.readouterr()
    assert rc == 2
    assert "rss requires rss_hash_flags" in captured.err
    rc = main(["dpdk-plan", "--hugepage-dir", "/huge", "--no-huge"])
    captured = capsys.readouterr()
    assert rc == 2
    assert "cannot be combined" in captured.err
    rc = main(["dpdk-plan", "--allow-device", "bad"])
    captured = capsys.readouterr()
    assert rc == 2
    assert "DDDD:BB:DD.F" in captured.err


def test_cli_dpdk_plan_argparse_errors(capsys):
    with pytest.raises(SystemExit) as info:
        main(["dpdk-plan", "--rx-offloads", "bogus"])
    assert info.value.code == 2
    captured = capsys.readouterr()
    assert "unknown flag" in captured.err
    with pytest.raises(SystemExit) as info:
        main(["dpdk-plan", "--rss-key", "abcd"])
    assert info.value.code == 2
    captured = capsys.readouterr()
    assert "40-byte hex RSS key" in captured.err
    with pytest.raises(SystemExit) as info:
        main(["dpdk-plan", "--rss-key", "zz" * 40])
    assert info.value.code == 2
