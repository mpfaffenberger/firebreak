import errno
import json
from types import SimpleNamespace

import pytest

from firebreak.cli import main
from firebreak import dpdkexec
from firebreak.dpdkexec import (
    DPDK_OPERATIONS,
    DpdkCallRecord,
    DpdkExecError,
    DpdkInitSession,
    DpdkRuntime,
    DpdkRuntimeError,
    SimulatedDpdkRuntime,
    execute_dpdk_plan,
)
from firebreak.dpdkinit import (
    DEFAULT_RSS_KEY,
    RSS_HASH_NAMES,
    RX_OFFLOAD_NAMES,
    TX_OFFLOAD_NAMES,
    DpdkEalConfig,
    DpdkInitPlan,
    DpdkMempoolConfig,
    DpdkPortConfig,
    parse_offload_flags,
)

KEY = bytes(range(40))
RSS_FLAGS = parse_offload_flags("ipv4,tcp-ipv4", RSS_HASH_NAMES)


def _promisc_plan():
    return DpdkInitPlan(ports=[DpdkPortConfig(promiscuous=True)])


def test_dpdk_runtime_error_fields_and_names():
    error = DpdkRuntimeError("rte_eth_dev_start", -errno.EINVAL)
    assert error.operation == "rte_eth_dev_start"
    assert error.code == -errno.EINVAL
    assert error.errno_value == errno.EINVAL
    assert error.errno_name == "EINVAL"
    assert error.detail is None
    assert "rte_eth_dev_start failed: EINVAL" in str(error)
    assert f"({-errno.EINVAL})" in str(error)
    detailed = DpdkRuntimeError(
        "rte_eth_dev_configure", -errno.EOPNOTSUPP, "rx offload bits"
    )
    assert detailed.errno_name == "EOPNOTSUPP"
    assert "rx offload bits" in str(detailed)
    assert detailed.detail == "rx offload bits"
    assert DpdkRuntimeError("op", -errno.ENODEV).errno_name == "ENODEV"
    assert DpdkRuntimeError("op", -errno.EBUSY).errno_name == "EBUSY"
    assert DpdkRuntimeError("op", -errno.ENOMEM).errno_name == "ENOMEM"
    assert DpdkRuntimeError("op", -9999).errno_name == "ERRNO_9999"
    assert issubclass(DpdkRuntimeError, DpdkExecError)
    assert issubclass(DpdkExecError, RuntimeError)


@pytest.mark.parametrize("code", [0, 22, True, "-22"])
def test_dpdk_runtime_error_rejects_bad_code(code):
    with pytest.raises(ValueError):
        DpdkRuntimeError("op", code)


def test_dpdk_runtime_base_methods_not_implemented():
    runtime = DpdkRuntime()
    with pytest.raises(NotImplementedError):
        runtime.eal_init(["p"])
    with pytest.raises(NotImplementedError):
        runtime.eth_dev_count_avail()
    with pytest.raises(NotImplementedError):
        runtime.eth_dev_start(0)
    with pytest.raises(NotImplementedError):
        runtime.mempool_free("pool")


def test_simulated_runtime_defaults_and_validation():
    runtime = SimulatedDpdkRuntime()
    assert runtime.nb_ports == 2
    assert runtime.eal_initialized is False
    assert runtime.eal_argv == ()
    assert runtime.pools == {}
    assert set(runtime.ports) == {0, 1}
    assert runtime.events == []
    assert runtime.rx_offload_caps == dpdkexec._known_mask(RX_OFFLOAD_NAMES)
    assert runtime.tx_offload_caps == dpdkexec._known_mask(TX_OFFLOAD_NAMES)
    assert runtime.rss_hash_caps == dpdkexec._known_mask(RSS_HASH_NAMES)
    with pytest.raises(ValueError):
        SimulatedDpdkRuntime(nb_ports=-1)
    with pytest.raises(ValueError):
        SimulatedDpdkRuntime(nb_ports=True)
    state = runtime.port_state(0)
    assert state.port_id == 0
    assert state.configured is False
    assert state.started is False
    assert state.to_dict()["rx_queues"] == {}


def test_simulated_runtime_requires_eal_first():
    runtime = SimulatedDpdkRuntime()
    with pytest.raises(DpdkRuntimeError) as info:
        runtime.eth_dev_count_avail()
    assert info.value.operation == "rte_eth_dev_count_avail"
    assert info.value.errno_name == "EPERM"
    with pytest.raises(DpdkRuntimeError) as info:
        runtime.pktmbuf_pool_create("pool", 64, 0, 0, 2048, 0)
    assert info.value.errno_name == "EPERM"
    with pytest.raises(DpdkRuntimeError) as info:
        runtime.eth_dev_configure(0, 1, 1, {})
    assert info.value.errno_name == "EPERM"
    with pytest.raises(DpdkRuntimeError) as info:
        runtime.mempool_free("pool")
    assert info.value.errno_name == "EPERM"
    with pytest.raises(DpdkRuntimeError) as info:
        runtime.eal_init([])
    assert info.value.errno_name == "EINVAL"
    runtime.eal_init(("app", "-l", "0"))
    assert runtime.eal_initialized is True
    assert runtime.eal_argv == ("app", "-l", "0")
    with pytest.raises(DpdkRuntimeError) as info:
        runtime.eal_init(("again",))
    assert info.value.errno_name == "EBUSY"
    assert "already initialized" in str(info.value)
    assert runtime.eth_dev_count_avail() == 2


def test_simulated_runtime_mempool_create_and_free():
    runtime = SimulatedDpdkRuntime()
    runtime.eal_init(("app",))
    runtime.pktmbuf_pool_create("pool", 4096, 64, 16, 2048, 1)
    state = runtime.pool_state("pool")
    assert state == {
        "name": "pool",
        "num_mbufs": 4096,
        "cache_size": 64,
        "priv_size": 16,
        "data_room_size": 2048,
        "socket_id": 1,
        "elt_size": 128 + 16 + 2048,
        "estimated_bytes": 4096 * (128 + 16 + 2048),
    }
    with pytest.raises(DpdkRuntimeError) as info:
        runtime.pktmbuf_pool_create("pool", 64, 0, 0, 2048, 0)
    assert info.value.errno_name == "EEXIST"
    with pytest.raises(DpdkRuntimeError) as info:
        runtime.pktmbuf_pool_create("small", 1, 0, 0, 2048, 0)
    assert info.value.errno_name == "EINVAL"
    with pytest.raises(DpdkRuntimeError) as info:
        runtime.pktmbuf_pool_create("cached", 100, 64, 0, 2048, 0)
    assert info.value.errno_name == "EINVAL"
    runtime.mempool_free("pool")
    assert "pool" not in runtime.pools
    assert runtime.freed_pools == ["pool"]
    with pytest.raises(DpdkRuntimeError) as info:
        runtime.mempool_free("pool")
    assert info.value.errno_name == "EINVAL"


def _conf(rx_offloads=0, tx_offloads=0, rss_conf=None):
    conf = {
        "rxmode": {"offloads": rx_offloads},
        "txmode": {"offloads": tx_offloads},
    }
    if rss_conf is not None:
        conf["rx_adv_conf"] = {"rss_conf": rss_conf}
    return conf


def test_simulated_runtime_configure_set_mtu_and_rss():
    rx_caps = parse_offload_flags("ipv4-csum", RX_OFFLOAD_NAMES)
    tx_caps = parse_offload_flags("ipv4-csum", TX_OFFLOAD_NAMES)
    rss_caps = parse_offload_flags("ipv4", RSS_HASH_NAMES)
    runtime = SimulatedDpdkRuntime(
        rx_offload_caps=rx_caps,
        tx_offload_caps=tx_caps,
        rss_hash_caps=rss_caps,
    )
    runtime.eal_init(("app",))
    with pytest.raises(DpdkRuntimeError) as info:
        runtime.eth_dev_configure(5, 1, 1, _conf())
    assert info.value.errno_name == "ENODEV"
    with pytest.raises(DpdkRuntimeError) as info:
        runtime.eth_dev_configure(0, 1, 1, {})
    assert info.value.errno_name == "EINVAL"
    assert "malformed port_conf" in str(info.value)
    with pytest.raises(DpdkRuntimeError) as info:
        runtime.eth_dev_configure(0, 0, 1, _conf())
    assert info.value.errno_name == "EINVAL"
    bad_rx = parse_offload_flags("tcp-lro", RX_OFFLOAD_NAMES)
    with pytest.raises(DpdkRuntimeError) as info:
        runtime.eth_dev_configure(0, 1, 1, _conf(rx_offloads=bad_rx))
    assert info.value.errno_name == "EOPNOTSUPP"
    assert "rx offload bits" in str(info.value)
    bad_tx = parse_offload_flags("tcp-tso", TX_OFFLOAD_NAMES)
    with pytest.raises(DpdkRuntimeError) as info:
        runtime.eth_dev_configure(0, 1, 1, _conf(tx_offloads=bad_tx))
    assert info.value.errno_name == "EOPNOTSUPP"
    assert "tx offload bits" in str(info.value)
    with pytest.raises(DpdkRuntimeError) as info:
        runtime.eth_dev_configure(0, 1, 1, _conf(rx_offloads=-1))
    assert info.value.errno_name == "EINVAL"
    with pytest.raises(DpdkRuntimeError) as info:
        runtime.eth_dev_configure(0, 1, 1, _conf(rx_offloads="2"))
    assert info.value.errno_name == "EINVAL"
    with pytest.raises(DpdkRuntimeError) as info:
        runtime.eth_dev_configure(
            0,
            1,
            1,
            _conf(rss_conf={"rss_key_hex": KEY.hex(), "rss_hf": 0}),
        )
    assert info.value.errno_name == "EINVAL"
    with pytest.raises(DpdkRuntimeError) as info:
        runtime.eth_dev_configure(
            0,
            1,
            1,
            _conf(rss_conf={"rss_key_hex": KEY.hex(), "rss_hf": "20"}),
        )
    assert info.value.errno_name == "EINVAL"
    with pytest.raises(DpdkRuntimeError) as info:
        runtime.eth_dev_configure(
            0,
            1,
            1,
            _conf(rss_conf={"rss_key_hex": KEY.hex(), "rss_hf": RSS_FLAGS}),
        )
    assert info.value.errno_name == "EOPNOTSUPP"
    assert "rss_hf bits" in str(info.value)
    with pytest.raises(DpdkRuntimeError) as info:
        runtime.eth_dev_configure(
            0, 1, 1, _conf(rss_conf={"rss_key_hex": "zz", "rss_hf": 4})
        )
    assert info.value.errno_name == "EINVAL"
    with pytest.raises(DpdkRuntimeError) as info:
        runtime.eth_dev_configure(
            0,
            1,
            1,
            _conf(rss_conf={"rss_key_hex": "abcd", "rss_hf": 4}),
        )
    assert "40 bytes" in str(info.value)
    with pytest.raises(DpdkRuntimeError) as info:
        runtime.eth_dev_configure(0, 1, 1, {"rxmode": {}, "txmode": {}})
    assert info.value.errno_name == "EINVAL"
    with pytest.raises(DpdkRuntimeError) as info:
        runtime.eth_dev_set_mtu(0, 1500)
    assert info.value.errno_name == "EINVAL"
    rss_conf = {"rss_key_hex": KEY.hex(), "rss_hf": 4}
    runtime.eth_dev_configure(
        0, 2, 1, _conf(rx_offloads=rx_caps, rss_conf=rss_conf)
    )
    state = runtime.port_state(0)
    assert state.configured is True
    assert state.nb_rx_queues == 2
    assert state.nb_tx_queues == 1
    assert state.mtu == 0
    assert state.rx_offloads == rx_caps
    assert state.tx_offloads == 0
    assert state.rss is True
    assert state.rss_hash_flags == 4
    assert state.rss_key == KEY
    assert state.to_dict()["rss_key"] == KEY.hex()
    with pytest.raises(DpdkRuntimeError) as info:
        runtime.eth_dev_configure(0, 1, 1, _conf())
    assert info.value.errno_name == "EBUSY"
    runtime.eth_dev_set_mtu(0, 9000)
    assert state.mtu == 9000
    with pytest.raises(DpdkRuntimeError) as info:
        runtime.eth_dev_set_mtu(0, 10)
    assert info.value.errno_name == "EINVAL"


def test_simulated_runtime_queues_start_promiscuous_and_close():
    runtime = SimulatedDpdkRuntime()
    runtime.eal_init(("app",))
    runtime.eth_dev_configure(1, 2, 1, _conf())
    with pytest.raises(DpdkRuntimeError) as info:
        runtime.eth_rx_queue_setup(1, 0, 64, 0, "missing")
    assert info.value.errno_name == "EINVAL"
    assert "missing" in str(info.value)
    runtime.pktmbuf_pool_create("pool", 128, 0, 0, 2048, 0)
    with pytest.raises(DpdkRuntimeError) as info:
        runtime.eth_rx_queue_setup(1, 2, 64, 0, "pool")
    assert "outside 0-1" in str(info.value)
    with pytest.raises(DpdkRuntimeError) as info:
        runtime.eth_rx_queue_setup(1, 0, 100, 0, "pool")
    assert "power of two" in str(info.value)
    with pytest.raises(DpdkRuntimeError) as info:
        runtime.eth_rx_queue_setup(1, 0, 0, 0, "pool")
    assert "power of two" in str(info.value)
    with pytest.raises(DpdkRuntimeError) as info:
        runtime.eth_tx_queue_setup(1, 0, 64, 0, None)
    assert "malformed tx_conf" in str(info.value)
    with pytest.raises(DpdkRuntimeError) as info:
        runtime.eth_tx_queue_setup(1, 1, 64, 0, {"offloads": 0})
    assert "outside 0-0" in str(info.value)
    with pytest.raises(DpdkRuntimeError) as info:
        runtime.eth_dev_start(1)
    assert "all RX/TX queues" in str(info.value)
    runtime.eth_rx_queue_setup(1, 0, 64, 0, "pool")
    runtime.eth_rx_queue_setup(1, 1, 128, 0, "pool")
    with pytest.raises(DpdkRuntimeError) as info:
        runtime.eth_dev_start(1)
    assert "2 rx, 0 tx" in str(info.value)
    with pytest.raises(DpdkRuntimeError) as info:
        runtime.eth_tx_queue_setup(1, 0, 100, 0, {"offloads": 0})
    assert "power of two" in str(info.value)
    runtime.eth_tx_queue_setup(1, 0, 32, 0, {"offloads": 0})
    with pytest.raises(DpdkRuntimeError) as info:
        runtime.eth_promiscuous_enable(1)
    assert "must be started" in str(info.value)
    runtime.eth_dev_start(1)
    state = runtime.port_state(1)
    assert state.started is True
    assert state.rx_queues == {
        0: {"nb_desc": 64, "socket_id": 0, "mempool": "pool"},
        1: {"nb_desc": 128, "socket_id": 0, "mempool": "pool"},
    }
    assert state.tx_queues == {
        0: {"nb_desc": 32, "socket_id": 0, "offloads": 0}
    }
    with pytest.raises(DpdkRuntimeError) as info:
        runtime.eth_dev_start(1)
    assert info.value.errno_name == "EBUSY"
    runtime.eth_promiscuous_enable(1)
    assert state.promiscuous is True
    with pytest.raises(DpdkRuntimeError) as info:
        runtime.eth_dev_close(1)
    assert info.value.errno_name == "EBUSY"
    with pytest.raises(DpdkRuntimeError) as info:
        runtime.eth_dev_stop(0)
    assert info.value.errno_name == "EINVAL"
    runtime.eth_dev_stop(1)
    assert state.started is False
    assert state.promiscuous is False
    runtime.eth_dev_close(1)
    fresh = runtime.port_state(1)
    assert fresh.configured is False
    assert fresh.rx_queues == {}
    with pytest.raises(DpdkRuntimeError) as info:
        runtime.eth_dev_close(1)
    assert info.value.errno_name == "EINVAL"
    assert runtime.events[0] == "rte_eal_init(app)"
    assert "rte_eth_dev_stop(1)" in runtime.events


def test_simulated_runtime_fault_injection():
    runtime = SimulatedDpdkRuntime(fail_on={"rte_eth_dev_count_avail": -5})
    runtime.eal_init(("app",))
    with pytest.raises(DpdkRuntimeError) as info:
        runtime.eth_dev_count_avail()
    assert info.value.operation == "rte_eth_dev_count_avail"
    assert info.value.code == -5
    assert info.value.errno_name == "EIO"
    assert info.value.detail == "injected failure"
    assert "injected failure" in str(info.value)
    assert runtime.events[-1] == "rte_eth_dev_count_avail()"


def test_execute_default_plan_and_session_state():
    plan = DpdkInitPlan()
    session = execute_dpdk_plan(plan)
    runtime = session.runtime
    assert isinstance(runtime, SimulatedDpdkRuntime)
    assert runtime.nb_ports == 1
    assert runtime.eal_initialized is True
    assert runtime.eal_argv == tuple(plan.eal.argv())
    assert session.closed is False
    assert session.pools == ["firebreak_mbufs"]
    assert session.configured_ports == [0]
    assert session.started_ports == [0]
    assert session.rx_queues == {0: [0]}
    assert session.tx_queues == {0: [0]}
    assert session.promiscuous_ports == []
    assert session.rss_ports == []
    expected = plan.steps()
    assert [record.call for record in session.calls] == [
        step.function for step in expected
    ]
    assert [record.step for record in session.calls] == list(
        range(1, len(expected) + 1)
    )
    assert session.calls[0] == DpdkCallRecord(
        step=1, call="rte_eal_init", result="eal_initialized"
    )
    assert session.calls[0].to_dict() == {
        "step": 1,
        "call": "rte_eal_init",
        "result": "eal_initialized",
    }
    assert session.calls[1].result == "nb_ports=1"
    assert session.calls[2].result == "pool:firebreak_mbufs"
    assert [record.result for record in session.calls] == [
        "eal_initialized",
        "nb_ports=1",
        "pool:firebreak_mbufs",
        "ok",
        "ok",
        "rxq:0:0",
        "txq:0:0",
        "ok",
    ]
    state = runtime.port_state(0)
    assert state.configured is True
    assert state.started is True
    assert state.promiscuous is False
    assert state.mtu == 1500
    assert state.nb_rx_queues == 1
    assert state.nb_tx_queues == 1
    assert state.rss is False
    assert state.rx_queues[0] == {
        "nb_desc": 64,
        "socket_id": 0,
        "mempool": "firebreak_mbufs",
    }
    assert state.tx_queues[0] == {
        "nb_desc": 64,
        "socket_id": 0,
        "offloads": 0,
    }
    pool = runtime.pool_state("firebreak_mbufs")
    assert pool["num_mbufs"] == 4095
    assert pool["cache_size"] == 256
    assert pool["data_room_size"] == 2304


def test_execute_multi_mempool_ports_rss_offloads_and_promisc():
    pool_a = DpdkMempoolConfig(
        name="pool_a", num_mbufs=256, cache_size=0, socket_id=1
    )
    pool_b = DpdkMempoolConfig(name="pool_b", num_mbufs=256, cache_size=0)
    port_0 = DpdkPortConfig(
        port_id=0,
        mempool="pool_a",
        rx_queues=2,
        tx_queues=2,
        promiscuous=False,
        socket_id=1,
        rx_offloads=parse_offload_flags("ipv4-csum,rss-hash", RX_OFFLOAD_NAMES),
    )
    port_2 = DpdkPortConfig(
        port_id=2,
        mempool="pool_b",
        rx_offloads=parse_offload_flags("ipv4-csum", RX_OFFLOAD_NAMES),
        tx_offloads=parse_offload_flags("tcp-tso", TX_OFFLOAD_NAMES),
        rss=True,
        rss_hash_flags=RSS_FLAGS,
        rss_key=KEY,
        promiscuous=True,
    )
    plan = DpdkInitPlan(
        eal=DpdkEalConfig(lcores="0-1"),
        mempools=[pool_a, pool_b],
        ports=[port_0, port_2],
    )
    session = execute_dpdk_plan(plan)
    runtime = session.runtime
    assert isinstance(runtime, SimulatedDpdkRuntime)
    assert runtime.nb_ports == 3
    expected = plan.steps()
    assert [record.call for record in session.calls] == [
        step.function for step in expected
    ]
    assert [record.step for record in session.calls] == list(
        range(1, len(expected) + 1)
    )
    assert session.calls[1].result == "nb_ports=3"
    assert session.pools == ["pool_a", "pool_b"]
    assert session.configured_ports == [0, 2]
    assert session.started_ports == [0, 2]
    assert session.rx_queues == {0: [0, 1], 2: [0]}
    assert session.tx_queues == {0: [0, 1], 2: [0]}
    assert session.promiscuous_ports == [2]
    assert session.rss_ports == [2]
    results = [record.result for record in session.calls]
    assert "rxq:0:0" in results and "rxq:0:1" in results
    assert "txq:0:0" in results and "txq:0:1" in results
    assert "rxq:2:0" in results and "txq:2:0" in results
    state_0 = runtime.port_state(0)
    state_2 = runtime.port_state(2)
    assert state_0.promiscuous is False
    assert state_0.rss is False
    assert state_0.rx_queues[1]["socket_id"] == 1
    assert state_0.tx_queues[1]["socket_id"] == 1
    assert state_2.promiscuous is True
    assert state_2.rss is True
    assert state_2.rss_key == KEY
    assert state_2.rss_hash_flags == RSS_FLAGS
    assert state_2.rx_offloads == parse_offload_flags(
        "ipv4-csum", RX_OFFLOAD_NAMES
    )
    assert state_2.tx_offloads == parse_offload_flags(
        "tcp-tso", TX_OFFLOAD_NAMES
    )
    assert runtime.port_state(1).configured is False
    cleaned = session.close()
    assert cleaned == [
        "port 2 stop",
        "port 0 stop",
        "port 2 close",
        "port 0 close",
        "mempool pool_b free",
        "mempool pool_a free",
    ]
    assert session.closed is True
    assert session.stopped_ports == [2, 0]
    assert session.closed_ports == [2, 0]
    assert session.freed_pools == ["pool_b", "pool_a"]
    assert runtime.pools == {}
    assert runtime.port_state(0).configured is False
    assert runtime.port_state(2).configured is False
    assert session.close() == []
    assert session.rollback() == []


def test_session_close_with_context_manager_and_to_dict():
    plan = DpdkInitPlan()
    with execute_dpdk_plan(plan) as session:
        document = session.to_dict()
        assert document["summary"]["steps"] == 8
        execution = document["execution"]
        assert execution["pools"] == ["firebreak_mbufs"]
        assert execution["configured_ports"] == [0]
        assert execution["started_ports"] == [0]
        assert execution["rx_queues"] == {"0": [0]}
        assert execution["tx_queues"] == {"0": [0]}
        assert execution["promiscuous_ports"] == []
        assert execution["rss_ports"] == []
        assert execution["closed"] is False
        assert execution["rollback_errors"] == []
        assert len(execution["calls"]) == 8
        assert execution["calls"][0]["call"] == "rte_eal_init"
        assert execution["calls"][2]["result"] == "pool:firebreak_mbufs"
        json.dumps(document)
    assert session.closed is True
    assert session.runtime.pools == {}
    assert session.stopped_ports == [0]
    assert session.closed_ports == [0]
    assert session.freed_pools == ["firebreak_mbufs"]
    after = session.to_dict()
    assert after["execution"]["closed"] is True
    assert after["execution"]["freed_pools"] == ["firebreak_mbufs"]


def test_execute_rejects_bad_arguments():
    with pytest.raises(ValueError):
        execute_dpdk_plan(object())
    with pytest.raises(ValueError):
        execute_dpdk_plan(DpdkInitPlan(), runtime=object())


def test_execute_count_check_fails_when_too_few_ports():
    plan = DpdkInitPlan(ports=[DpdkPortConfig(port_id=2)])
    runtime = SimulatedDpdkRuntime(nb_ports=2)
    with pytest.raises(DpdkRuntimeError) as info:
        execute_dpdk_plan(plan, runtime=runtime)
    error = info.value
    assert error.operation == "rte_eth_dev_count_avail"
    assert error.errno_name == "ENODEV"
    assert "reported 2 port(s), plan needs 3" in str(error)
    assert error.session is not None
    session = error.session
    assert session.closed is True
    assert [record.call for record in session.calls] == ["rte_eal_init"]
    assert session.pools == []
    assert session.configured_ports == []
    assert session.rollback_errors == []
    assert runtime.pools == {}


def test_rollback_after_configure_failure():
    pool_a = DpdkMempoolConfig(name="pool_a", num_mbufs=64, cache_size=0)
    pool_b = DpdkMempoolConfig(name="pool_b", num_mbufs=64, cache_size=0)
    port_0 = DpdkPortConfig(port_id=0, mempool="pool_a")
    port_1 = DpdkPortConfig(port_id=1, mempool="pool_b")
    plan = DpdkInitPlan(mempools=[pool_a, pool_b], ports=[port_0, port_1])
    runtime = SimulatedDpdkRuntime(
        nb_ports=2,
        fail_on={"rte_eth_dev_configure": -errno.EINVAL},
    )
    with pytest.raises(DpdkRuntimeError) as info:
        execute_dpdk_plan(plan, runtime=runtime)
    error = info.value
    assert error.operation == "rte_eth_dev_configure"
    assert error.errno_name == "EINVAL"
    session = error.session
    assert session.closed is True
    assert session.configured_ports == []
    assert session.started_ports == []
    assert session.closed_ports == []
    assert session.freed_pools == ["pool_b", "pool_a"]
    assert runtime.port_state(0).configured is False
    assert runtime.port_state(1).configured is False
    assert runtime.pools == {}
    assert session.rollback_errors == []
    assert runtime.freed_pools == ["pool_b", "pool_a"]
    assert session.calls[-1].call == "rte_pktmbuf_pool_create"
    assert all(
        record.call != "rte_eth_dev_configure" for record in session.calls
    )


def test_rollback_after_start_failure_closes_port_and_frees_pool():
    runtime = SimulatedDpdkRuntime(
        nb_ports=1, fail_on={"rte_eth_dev_start": -errno.EIO}
    )
    with pytest.raises(DpdkRuntimeError) as info:
        execute_dpdk_plan(DpdkInitPlan(), runtime=runtime)
    assert info.value.operation == "rte_eth_dev_start"
    session = info.value.session
    assert session.closed is True
    assert session.configured_ports == [0]
    assert session.started_ports == []
    assert session.stopped_ports == []
    assert session.closed_ports == [0]
    assert session.freed_pools == ["firebreak_mbufs"]
    assert session.rollback_errors == []
    assert runtime.pools == {}
    assert runtime.port_state(0).configured is False
    assert session.calls[-1].call == "rte_eth_tx_queue_setup"
    assert runtime.events[-3:] == [
        "rte_eth_dev_start(0)",
        "rte_eth_dev_close(0)",
        "rte_mempool_free(firebreak_mbufs)",
    ]


def test_rollback_after_promiscuous_failure_stops_port_then_closes():
    runtime = SimulatedDpdkRuntime(
        nb_ports=1,
        fail_on={"rte_eth_promiscuous_enable": -errno.EOPNOTSUPP},
    )
    with pytest.raises(DpdkRuntimeError) as info:
        execute_dpdk_plan(_promisc_plan(), runtime=runtime)
    assert info.value.operation == "rte_eth_promiscuous_enable"
    session = info.value.session
    assert session.closed is True
    assert session.started_ports == [0]
    assert session.stopped_ports == [0]
    assert session.closed_ports == [0]
    assert session.freed_pools == ["firebreak_mbufs"]
    assert session.rollback_errors == []
    assert runtime.port_state(0).configured is False
    assert runtime.pools == {}
    assert runtime.events[-4:] == [
        "rte_eth_promiscuous_enable(0)",
        "rte_eth_dev_stop(0)",
        "rte_eth_dev_close(0)",
        "rte_mempool_free(firebreak_mbufs)",
    ]


def test_rollback_records_cleanup_failures_and_keeps_going():
    runtime = SimulatedDpdkRuntime(
        nb_ports=1,
        fail_on={
            "rte_eth_promiscuous_enable": -errno.EIO,
            "rte_eth_dev_stop": -errno.EIO,
            "rte_eth_dev_close": -errno.EIO,
        },
    )
    with pytest.raises(DpdkRuntimeError) as info:
        execute_dpdk_plan(_promisc_plan(), runtime=runtime)
    assert info.value.operation == "rte_eth_promiscuous_enable"
    session = info.value.session
    assert session.closed is True
    assert session.stopped_ports == []
    assert session.closed_ports == []
    assert session.freed_pools == ["firebreak_mbufs"]
    assert len(session.rollback_errors) == 2
    assert session.rollback_errors[0].startswith("port 0 stop: ")
    assert "rte_eth_dev_stop" in session.rollback_errors[0]
    assert session.rollback_errors[1].startswith("port 0 close: ")
    assert "rte_eth_dev_close" in session.rollback_errors[1]
    assert runtime.pools == {}
    assert runtime.port_state(0).started is True


def test_rollback_records_mempool_free_failure():
    runtime = SimulatedDpdkRuntime(
        nb_ports=1,
        fail_on={
            "rte_eth_dev_start": -errno.EIO,
            "rte_mempool_free": -errno.ENOMEM,
        },
    )
    with pytest.raises(DpdkRuntimeError) as info:
        execute_dpdk_plan(DpdkInitPlan(), runtime=runtime)
    session = info.value.session
    assert session.closed_ports == [0]
    assert session.freed_pools == []
    assert len(session.rollback_errors) == 1
    assert session.rollback_errors[0].startswith(
        "mempool firebreak_mbufs free: "
    )
    assert "ENOMEM" in session.rollback_errors[0]
    assert "firebreak_mbufs" in runtime.pools


def test_session_close_attempts_every_cleanup_and_raises():
    runtime = SimulatedDpdkRuntime(nb_ports=1)
    session = execute_dpdk_plan(DpdkInitPlan(), runtime=runtime)
    runtime.fail_on["rte_mempool_free"] = -errno.ENOMEM
    with pytest.raises(DpdkExecError) as info:
        session.close()
    assert "failed to tear down DPDK session" in str(info.value)
    assert "mempool firebreak_mbufs free" in str(info.value)
    assert "ENOMEM" in str(info.value)
    assert session.closed is True
    assert session.stopped_ports == [0]
    assert session.closed_ports == [0]
    assert session.freed_pools == []
    assert session.close() == []
    assert "firebreak_mbufs" in runtime.pools


def test_session_close_stop_failure_also_blocks_close():
    runtime = SimulatedDpdkRuntime(
        nb_ports=1, fail_on={"rte_eth_dev_stop": -errno.EIO}
    )
    session = execute_dpdk_plan(DpdkInitPlan(), runtime=runtime)
    with pytest.raises(DpdkExecError) as info:
        session.close()
    message = str(info.value)
    assert "port 0 stop" in message
    assert "port 0 close" in message
    assert "EBUSY" in message
    assert "mempool firebreak_mbufs free" not in message
    assert session.closed is True
    assert session.stopped_ports == []
    assert session.closed_ports == []
    assert session.freed_pools == ["firebreak_mbufs"]
    assert runtime.pools == {}


def test_execute_wraps_oserror_and_unexpected_errors():
    class OSErrorRuntime(DpdkRuntime):
        def eal_init(self, argv):
            raise OSError(errno.EIO, "boom")

    with pytest.raises(DpdkRuntimeError) as info:
        execute_dpdk_plan(DpdkInitPlan(), runtime=OSErrorRuntime())
    assert info.value.operation == "rte_eal_init"
    assert info.value.code == -errno.EIO
    assert info.value.errno_name == "EIO"
    assert info.value.session is not None
    assert info.value.session.closed is True

    class BrokenRuntime(DpdkRuntime):
        def eal_init(self, argv):
            raise RuntimeError("boom")

    with pytest.raises(DpdkExecError) as info:
        execute_dpdk_plan(DpdkInitPlan(), runtime=BrokenRuntime())
    assert not isinstance(info.value, DpdkRuntimeError)
    assert "rte_eal_init failed: boom" in str(info.value)
    assert info.value.session is not None


def test_execute_rejects_unsupported_plan_step(monkeypatch):
    def bogus_steps(self):
        return [SimpleNamespace(function="rte_bogus", arguments={})]

    monkeypatch.setattr(DpdkInitPlan, "steps", bogus_steps)
    with pytest.raises(DpdkExecError) as info:
        execute_dpdk_plan(DpdkInitPlan())
    assert "unsupported plan step 'rte_bogus'" in str(info.value)
    assert info.value.session is not None
    assert info.value.session.closed is True


def test_dpdk_exec_errors_carry_session_attribute():
    error = DpdkExecError("boom")
    assert error.session is None


def test_execute_with_restricted_offload_caps_rolls_back():
    runtime = SimulatedDpdkRuntime(
        nb_ports=1,
        rx_offload_caps=parse_offload_flags("ipv4-csum", RX_OFFLOAD_NAMES),
    )
    plan = DpdkInitPlan(
        ports=[
            DpdkPortConfig(
                rx_offloads=parse_offload_flags(
                    "ipv4-csum,tcp-lro", RX_OFFLOAD_NAMES
                )
            )
        ]
    )
    with pytest.raises(DpdkRuntimeError) as info:
        execute_dpdk_plan(plan, runtime=runtime)
    assert info.value.operation == "rte_eth_dev_configure"
    assert info.value.errno_name == "EOPNOTSUPP"
    session = info.value.session
    assert session.closed is True
    assert session.freed_pools == ["firebreak_mbufs"]
    assert session.closed_ports == []
    assert session.configured_ports == []
    assert runtime.pools == {}


def test_execute_with_restricted_rss_caps_rolls_back():
    runtime = SimulatedDpdkRuntime(
        nb_ports=1,
        rss_hash_caps=parse_offload_flags("ipv4", RSS_HASH_NAMES),
    )
    plan = DpdkInitPlan(
        ports=[
            DpdkPortConfig(
                rss=True, rss_hash_flags=RSS_FLAGS, rss_key=DEFAULT_RSS_KEY
            )
        ]
    )
    with pytest.raises(DpdkRuntimeError) as info:
        execute_dpdk_plan(plan, runtime=runtime)
    assert info.value.errno_name == "EOPNOTSUPP"
    assert "rss_hf bits" in str(info.value)
    assert info.value.session.freed_pools == ["firebreak_mbufs"]


def test_session_type_is_dpdk_init_session():
    session = execute_dpdk_plan(DpdkInitPlan())
    assert isinstance(session, DpdkInitSession)
    assert isinstance(session.runtime, DpdkRuntime)


def _run_cli(capsys, argv):
    rc = main(argv)
    captured = capsys.readouterr()
    return rc, captured.out, captured.err


def test_dpdk_operations_cover_plan_and_teardown():
    assert len(DPDK_OPERATIONS) == len(set(DPDK_OPERATIONS))
    assert set(DPDK_OPERATIONS) == {
        "rte_eal_init",
        "rte_eth_dev_count_avail",
        "rte_pktmbuf_pool_create",
        "rte_eth_dev_configure",
        "rte_eth_dev_set_mtu",
        "rte_eth_rx_queue_setup",
        "rte_eth_tx_queue_setup",
        "rte_eth_dev_start",
        "rte_eth_promiscuous_enable",
        "rte_eth_dev_stop",
        "rte_eth_dev_close",
        "rte_mempool_free",
        "rte_eth_rx_burst",
        "rte_eth_tx_burst",
        "rte_pktmbuf_free",
    }


def test_cli_dpdk_exec_default_text(capsys):
    rc, out, err = _run_cli(capsys, ["dpdk-exec"])
    assert rc == 0
    assert err == ""
    lines = out.splitlines()
    assert lines[0] == (
        "DPDK bring-up executed: 8 calls, 1 mempool(s), "
        "1 configured port(s), 1 started port(s)"
    )
    assert lines[1] == "Pools: firebreak_mbufs"
    assert lines[2] == "Port 0: rx queues [0], tx queues [0]"
    assert lines[3] == "Calls:"
    assert lines[4].startswith("  1. rte_eal_init(argc=11, argv=")
    assert lines[4].endswith(") -> eal_initialized")
    assert lines[-3] == "  8. rte_eth_dev_start(port_id=0) -> ok"
    assert lines[-2] == (
        "Teardown: port 0 stop, port 0 close, mempool firebreak_mbufs free"
    )
    assert lines[-1] == "Closed: yes"


def test_cli_dpdk_exec_json_full_bringup(capsys):
    rc, out, err = _run_cli(
        capsys,
        [
            "dpdk-exec",
            "--json",
            "--rx-queues",
            "2",
            "--tx-queues",
            "2",
            "--promiscuous",
            "--rss",
            "--rss-hash",
            "tcp-ipv4",
        ],
    )
    assert rc == 0
    assert err == ""
    document = json.loads(out)
    assert document["summary"]["steps"] == 11
    execution = document["execution"]
    assert len(execution["calls"]) == 11
    assert [c["call"] for c in execution["calls"]][0] == "rte_eal_init"
    assert execution["calls"][-1]["call"] == "rte_eth_promiscuous_enable"
    assert execution["pools"] == ["firebreak_mbufs"]
    assert execution["configured_ports"] == [0]
    assert execution["started_ports"] == [0]
    assert execution["rx_queues"] == {"0": [0, 1]}
    assert execution["tx_queues"] == {"0": [0, 1]}
    assert execution["promiscuous_ports"] == [0]
    assert execution["rss_ports"] == [0]
    assert execution["closed"] is True
    assert execution["stopped_ports"] == [0]
    assert execution["closed_ports"] == [0]
    assert execution["freed_pools"] == ["firebreak_mbufs"]
    assert execution["rollback_errors"] == []


def test_cli_dpdk_exec_text_port_annotations(capsys):
    rc, out, err = _run_cli(
        capsys,
        ["dpdk-exec", "--rss", "--rss-hash", "tcp-ipv4", "--promiscuous"],
    )
    assert rc == 0
    assert err == ""
    assert "Port 0: rx queues [0], tx queues [0] (rss, promiscuous)" in out
    assert "rte_eth_promiscuous_enable(port_id=0) -> ok" in out


def test_cli_dpdk_exec_dry_run_text_and_json(capsys):
    rc, out, err = _run_cli(capsys, ["dpdk-exec", "--dry-run"])
    assert rc == 0
    assert err == ""
    assert out.splitlines()[0] == (
        "DPDK bring-up plan: 1 mempool(s), 1 port(s), 8 steps"
    )
    assert "Calls:" not in out
    assert "Teardown:" not in out
    rc, out, err = _run_cli(capsys, ["dpdk-exec", "--dry-run", "--json"])
    assert rc == 0
    assert err == ""
    document = json.loads(out)
    assert "execution" not in document
    assert document["summary"]["steps"] == 8
    assert document["eal"]["iova_mode"] == "va"


@pytest.mark.parametrize(
    "spec",
    [
        "rte_eth_dev_start",
        "rte_eth_dev_start:EIO",
        "rte_eth_dev_start:eio",
        "rte_eth_dev_start:-5",
        "rte_eth_dev_start:5",
    ],
)
def test_cli_dpdk_exec_fault_default_and_forms(capsys, spec):
    rc, out, err = _run_cli(capsys, ["dpdk-exec", "--fault", spec])
    assert rc == 1
    assert out == ""
    assert "rte_eth_dev_start failed: EIO (-5): injected failure" in err


def test_cli_dpdk_exec_fault_rolls_back_text(capsys):
    rc, out, err = _run_cli(
        capsys, ["dpdk-exec", "--fault", "rte_eth_dev_start:ENODEV"]
    )
    assert rc == 1
    assert out == ""
    assert (
        "error: rte_eth_dev_start failed: ENODEV (-19): injected failure"
        in err
    )


def test_cli_dpdk_exec_fault_rolls_back_json(capsys):
    rc, out, err = _run_cli(
        capsys,
        ["dpdk-exec", "--json", "--fault", "rte_eth_dev_start:ENODEV"],
    )
    assert rc == 1
    assert "rte_eth_dev_start failed: ENODEV (-19)" in err
    document = json.loads(out)
    execution = document["execution"]
    assert len(execution["calls"]) == 7
    assert execution["calls"][-1]["call"] == "rte_eth_tx_queue_setup"
    assert execution["configured_ports"] == [0]
    assert execution["started_ports"] == []
    assert execution["stopped_ports"] == []
    assert execution["closed_ports"] == [0]
    assert execution["freed_pools"] == ["firebreak_mbufs"]
    assert execution["closed"] is True
    assert execution["rollback_errors"] == []


def test_cli_dpdk_exec_teardown_failure_json(capsys):
    rc, out, err = _run_cli(
        capsys,
        ["dpdk-exec", "--json", "--fault", "rte_eth_dev_close:EIO"],
    )
    assert rc == 1
    assert "failed to tear down DPDK session" in err
    assert "port 0 close: rte_eth_dev_close failed: EIO (-5)" in err
    document = json.loads(out)
    execution = document["execution"]
    assert execution["closed"] is True
    assert execution["stopped_ports"] == [0]
    assert execution["closed_ports"] == []
    assert execution["freed_pools"] == ["firebreak_mbufs"]


def test_cli_dpdk_exec_teardown_failure_text(capsys):
    rc, out, err = _run_cli(
        capsys, ["dpdk-exec", "--fault", "rte_mempool_free:ENOMEM"]
    )
    assert rc == 1
    assert out == ""
    assert "mempool firebreak_mbufs free: rte_mempool_free failed: ENOMEM" in (
        err
    )


def test_cli_dpdk_exec_avail_ports_check(capsys):
    rc, out, err = _run_cli(
        capsys,
        ["dpdk-exec", "--json", "--avail-ports", "0", "--port", "0"],
    )
    assert rc == 1
    assert "rte_eth_dev_count_avail failed: ENODEV (-19)" in err
    assert "reported 0 port(s), plan needs 1" in err
    document = json.loads(out)
    execution = document["execution"]
    assert [call["call"] for call in execution["calls"]] == ["rte_eal_init"]
    assert execution["pools"] == []
    assert execution["closed"] is True
    assert execution["rollback_errors"] == []

    rc, out, err = _run_cli(
        capsys, ["dpdk-exec", "--avail-ports", "3", "--port", "2"]
    )
    assert rc == 0
    assert err == ""
    assert "Port 2: rx queues [0], tx queues [0]" in out


def test_cli_dpdk_exec_duplicate_fault_and_bad_plan(capsys):
    rc, out, err = _run_cli(
        capsys,
        [
            "dpdk-exec",
            "--fault",
            "rte_eth_dev_start:EIO",
            "--fault",
            "rte_eth_dev_start:ENODEV",
        ],
    )
    assert rc == 2
    assert out == ""
    assert "duplicate fault for rte_eth_dev_start" in err

    rc, out, err = _run_cli(capsys, ["dpdk-exec", "--rx-desc", "100"])
    assert rc == 2
    assert out == ""
    assert "power of two" in err


@pytest.mark.parametrize(
    "spec, message",
    [
        ("rte_eth_dev_start:", "fault errno must be"),
        ("rte_eth_dev_start:0", "nonzero"),
        ("rte_eth_dev_start:5000", "at most 4095"),
        ("rte_eth_dev_start:NOPE", "unknown Linux errno"),
        ("rte_bogus:EIO", "unknown DPDK operation"),
    ],
)
def test_cli_dpdk_exec_bad_fault_arg(capsys, spec, message):
    with pytest.raises(SystemExit) as info:
        main(["dpdk-exec", "--fault", spec])
    assert info.value.code == 2
    assert message in capsys.readouterr().err
