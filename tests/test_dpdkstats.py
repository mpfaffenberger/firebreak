"""Tests for DPDK port statistics and link status (firebreak.dpdkstats)."""

from __future__ import annotations

import json
import struct

import pytest

from firebreak.cli import main
from firebreak.dpdkstats import (
    ETH_LINK_SIZE,
    ETH_STATS_QUEUE_FIELDS,
    ETH_STATS_SCALAR_FIELDS,
    ETH_STATS_SIZE,
    HEALTH_DEGRADED,
    HEALTH_DOWN,
    HEALTH_UNKNOWN,
    HEALTH_UP,
    LINK_SPEED_NAMES,
    RTE_ETHDEV_QUEUE_STAT_CNTRS,
    DpdkStatsPlan,
    EthLink,
    EthStats,
    PortHealthMonitor,
    describe_dpdk_stats,
    format_dpdk_stats_lines,
    pack_eth_link,
    pack_eth_stats,
    stats_delta,
    unpack_eth_link,
    unpack_eth_stats,
)


def zero_queues():
    return (0,) * RTE_ETHDEV_QUEUE_STAT_CNTRS


def make_queue(index, value):
    values = list(zero_queues())
    values[index] = value
    return tuple(values)


def make_stats(ipackets=100, ierrors=1, rx_nombuf=4, **overrides):
    fields = {
        "ipackets": ipackets,
        "opackets": 80,
        "ibytes": 10000,
        "obytes": 8000,
        "imissed": 2,
        "ierrors": ierrors,
        "oerrors": 3,
        "rx_nombuf": rx_nombuf,
    }
    fields.update(overrides)
    return EthStats(**fields)


def up_link(speed=10000, duplex="full", autoneg=True):
    return EthLink(speed=speed, duplex=duplex, autoneg=autoneg, up=True)


def down_link(speed=10000, duplex="full", autoneg=True):
    return EthLink(speed=speed, duplex=duplex, autoneg=autoneg, up=False)


def test_abi_sizes():
    assert ETH_STATS_SIZE == 704
    assert ETH_LINK_SIZE == 8
    assert RTE_ETHDEV_QUEUE_STAT_CNTRS == 16
    assert len(ETH_STATS_SCALAR_FIELDS) == 8
    assert len(ETH_STATS_QUEUE_FIELDS) == 5
    assert LINK_SPEED_NAMES[0] == "none"
    assert LINK_SPEED_NAMES[1000] == "1G"
    assert LINK_SPEED_NAMES[10000] == "10G"
    assert LINK_SPEED_NAMES[100000] == "100G"
    assert LINK_SPEED_NAMES[800000] == "800G"


def test_eth_stats_defaults_and_totals():
    stats = EthStats()
    assert stats.ipackets == 0
    assert stats.q_ipackets == zero_queues()
    assert stats.error_total == 0
    assert stats.drop_total == 0
    populated = make_stats(ierrors=5, oerrors=7, imissed=11, rx_nombuf=13)
    assert populated.error_total == 12
    assert populated.drop_total == 24


def test_eth_stats_validation():
    with pytest.raises(ValueError, match="ipackets"):
        EthStats(ipackets=-1)
    with pytest.raises(ValueError, match="fit in 64 bits"):
        EthStats(opackets=1 << 64)
    with pytest.raises(ValueError, match="integer"):
        EthStats(ibytes=True)
    with pytest.raises(ValueError, match="needs 16 counters"):
        EthStats(q_ipackets=(0,) * 15)
    with pytest.raises(ValueError, match="sequence"):
        EthStats(q_opackets="0" * 16)
    with pytest.raises(ValueError, match="q_errors\\[2\\]"):
        EthStats(q_errors=make_queue(2, -1))
    with pytest.raises(ValueError, match="fit in 64 bits"):
        EthStats(q_ibytes=make_queue(0, 1 << 64))
    stats = EthStats(q_ipackets=[1] + [0] * 15)
    assert stats.q_ipackets == make_queue(0, 1)


def test_eth_stats_pack_unpack_round_trip():
    stats = EthStats(
        ipackets=123456789,
        opackets=987654,
        ibytes=1 << 40,
        obytes=2 << 40,
        imissed=17,
        ierrors=3,
        oerrors=4,
        rx_nombuf=5,
        q_ipackets=make_queue(0, 10),
        q_opackets=make_queue(1, 20),
        q_ibytes=make_queue(2, 30),
        q_obytes=make_queue(3, 40),
        q_errors=make_queue(15, 50),
    )
    payload = pack_eth_stats(stats)
    assert len(payload) == ETH_STATS_SIZE
    assert unpack_eth_stats(payload) == stats
    assert unpack_eth_stats(bytearray(payload)) == stats
    # Little-endian layout: eight u64 scalars, then five 16-u64 arrays.
    assert struct.unpack_from("<Q", payload, 0)[0] == 123456789
    assert struct.unpack_from("<Q", payload, 8)[0] == 987654
    assert struct.unpack_from("<Q", payload, 64)[0] == 10
    assert struct.unpack_from("<Q", payload, 64 + 128 + 8)[0] == 20
    assert struct.unpack_from("<Q", payload, 64 + 2 * 128 + 16)[0] == 30
    assert struct.unpack_from("<Q", payload, 64 + 3 * 128 + 24)[0] == 40
    assert struct.unpack_from("<Q", payload, 64 + 4 * 128 + 15 * 8)[0] == 50
    assert payload[-8:] == struct.pack("<Q", 50)


def test_eth_stats_unpack_validation():
    for bad in ("", 704, [0] * 704, None):
        with pytest.raises(ValueError, match="must be bytes"):
            unpack_eth_stats(bad)
    for length in (0, 703, 705):
        with pytest.raises(ValueError, match="must be 704 bytes"):
            unpack_eth_stats(b"\x00" * length)
    with pytest.raises(ValueError, match="expected EthStats"):
        pack_eth_stats(b"not stats")


def test_eth_stats_to_dict():
    stats = make_stats(q_ipackets=make_queue(0, 9))
    document = stats.to_dict()
    assert document["ipackets"] == 100
    assert document["q_ipackets"] == [9] + [0] * 15
    assert document["error_total"] == 4
    assert document["drop_total"] == 6
    assert json.loads(json.dumps(document)) == document


def test_stats_delta_basic():
    previous = make_stats(
        ipackets=100,
        opackets=50,
        q_ipackets=make_queue(0, 4),
        q_errors=make_queue(3, 1),
    )
    current = make_stats(
        ipackets=160,
        opackets=70,
        ierrors=3,
        rx_nombuf=9,
        q_ipackets=make_queue(0, 6),
        q_errors=make_queue(3, 5),
    )
    delta = stats_delta(previous, current)
    assert delta.ipackets == 60
    assert delta.opackets == 20
    assert delta.ierrors == 2
    assert delta.rx_nombuf == 5
    assert delta.q_ipackets == make_queue(0, 2)
    assert delta.q_errors == make_queue(3, 4)
    assert stats_delta(current, current) == EthStats()


def test_stats_delta_rejects_decrease():
    with pytest.raises(ValueError, match="ipackets decreased from 100 to 90"):
        stats_delta(make_stats(), make_stats(ipackets=90))
    previous = make_stats(q_errors=make_queue(2, 9))
    current = make_stats(q_errors=make_queue(2, 8))
    with pytest.raises(ValueError, match="q_errors\\[2\\]") as info:
        stats_delta(previous, current)
    assert "statistics reset" in str(info.value)
    with pytest.raises(ValueError, match="expected EthStats"):
        stats_delta(None, current)
    with pytest.raises(ValueError, match="expected EthStats"):
        stats_delta(previous, "stats")


def test_eth_link_validation():
    assert EthLink().speed_name == "none"
    assert EthLink().duplex == "half"
    with pytest.raises(ValueError, match="known rte_eth_link speed"):
        EthLink(speed=1234)
    with pytest.raises(ValueError, match="integer"):
        EthLink(speed=True)
    with pytest.raises(ValueError, match="duplex"):
        EthLink(speed=1000, duplex="auto")
    with pytest.raises(ValueError, match="boolean"):
        EthLink(speed=1000, autoneg=1)
    with pytest.raises(ValueError, match="boolean"):
        EthLink(speed=1000, up="yes")


def test_eth_link_pack_unpack_round_trip():
    link = up_link(10000, "full", True)
    payload = pack_eth_link(link)
    assert len(payload) == 8
    assert unpack_eth_link(payload) == link
    assert unpack_eth_link(bytearray(payload)) == link
    assert struct.unpack("<I", payload[:4])[0] == 10000
    assert payload[4] == 0b111
    assert payload[5:] == b"\x00\x00\x00"
    half_auto_down = EthLink(speed=1000, duplex="half", autoneg=True, up=False)
    raw = pack_eth_link(half_auto_down)
    assert raw[4] == 0b010
    assert unpack_eth_link(raw) == half_auto_down
    fixed_down = down_link(0, "half", False)
    assert unpack_eth_link(pack_eth_link(fixed_down)) == fixed_down


def test_eth_link_unpack_validation():
    for bad in ("", 8, [0] * 8, None):
        with pytest.raises(ValueError, match="must be bytes"):
            unpack_eth_link(bad)
    for length in (0, 7, 9):
        with pytest.raises(ValueError, match="must be 8 bytes"):
            unpack_eth_link(b"\x00" * length)
    with pytest.raises(ValueError, match="unknown rte_eth_link flag bits"):
        unpack_eth_link(struct.pack("<IH2x", 1000, 0b1000))
    with pytest.raises(ValueError, match="known rte_eth_link speed"):
        unpack_eth_link(struct.pack("<IH2x", 1234, 0b111))
    with pytest.raises(ValueError, match="expected EthLink"):
        pack_eth_link(b"not a link")


def test_eth_link_to_dict():
    link = up_link(25000, "full", False)
    assert link.to_dict() == {
        "speed": 25000,
        "speed_name": "25G",
        "duplex": "full",
        "autoneg": False,
        "up": True,
    }
    assert json.loads(json.dumps(link.to_dict())) == link.to_dict()


def test_dpdk_stats_plan_defaults():
    plan = DpdkStatsPlan()
    steps = plan.steps()
    assert [step.function for step in steps] == [
        "rte_eth_stats_get",
        "rte_eth_link_get",
    ]
    assert steps[0].arguments == {
        "port_id": 0,
        "stats_bytes": 704,
        "queue_stat_counters": 16,
    }
    assert "704-byte rte_eth_stats" in steps[0].description
    assert steps[1].arguments == {"port_id": 0, "link_bytes": 8}
    assert "waits for link status" in steps[1].description
    document = plan.to_dict()
    assert document["summary"] == {
        "port_id": 0,
        "steps": 2,
        "reset_stats": False,
        "link_nowait": False,
        "stats_bytes": 704,
        "link_bytes": 8,
    }
    assert document["abi"]["eth_stats_size"] == 704
    assert document["abi"]["eth_link_size"] == 8
    assert document["abi"]["scalar_fields"] == list(ETH_STATS_SCALAR_FIELDS)
    assert document["abi"]["queue_fields"] == list(ETH_STATS_QUEUE_FIELDS)
    assert json.loads(json.dumps(document)) == document


def test_dpdk_stats_plan_reset_and_nowait():
    plan = DpdkStatsPlan(port_id=3, reset_stats=True, link_nowait=True)
    steps = plan.steps()
    assert [step.function for step in steps] == [
        "rte_eth_stats_reset",
        "rte_eth_stats_get",
        "rte_eth_link_get_nowait",
    ]
    assert steps[0].arguments == {"port_id": 3}
    assert "reset statistics counters on port 3" == steps[0].description
    assert steps[1].arguments["port_id"] == 3
    assert steps[2].arguments == {"port_id": 3, "link_bytes": 8}
    assert "without waiting for link-up" in steps[2].description
    document = plan.to_dict()
    assert document["summary"]["steps"] == 3
    assert document["steps"][2]["function"] == "rte_eth_link_get_nowait"


def test_dpdk_stats_plan_validation():
    for port in (-1, 32, True, "0"):
        with pytest.raises(ValueError):
            DpdkStatsPlan(port_id=port)
    with pytest.raises(ValueError, match="port_id must be below 32"):
        DpdkStatsPlan(port_id=32)
    with pytest.raises(ValueError, match="boolean"):
        DpdkStatsPlan(reset_stats=1)
    with pytest.raises(ValueError, match="boolean"):
        DpdkStatsPlan(link_nowait="true")


def test_monitor_initial_state():
    monitor = PortHealthMonitor(port_id=2, expected_speed=10000)
    assert monitor.health == HEALTH_UNKNOWN
    assert monitor.accepting is False
    assert monitor.link is None
    assert monitor.last_stats is None
    assert monitor.last_delta is None
    document = monitor.to_dict()
    assert document["port_id"] == 2
    assert document["expected_speed"] == 10000
    assert document["expected_speed_name"] == "10G"
    assert document["require_full_duplex"] is False
    assert document["polls"] == 0
    assert document["health"] == HEALTH_UNKNOWN
    assert document["accepting"] is False
    assert document["link"] is None
    assert document["stats_delta"] is None
    assert document["events"] == []
    default = PortHealthMonitor().to_dict()
    assert default["expected_speed"] is None
    assert default["expected_speed_name"] is None


def test_monitor_validation():
    with pytest.raises(ValueError, match="port_id"):
        PortHealthMonitor(port_id=32)
    for speed in (0, -1, 1234, True, "1000"):
        with pytest.raises(ValueError):
            PortHealthMonitor(expected_speed=speed)
    with pytest.raises(ValueError, match="positive known speed"):
        PortHealthMonitor(expected_speed=1234)
    with pytest.raises(ValueError, match="boolean"):
        PortHealthMonitor(require_full_duplex=1)
    monitor = PortHealthMonitor()
    with pytest.raises(ValueError, match="expected EthLink"):
        monitor.observe("link")
    with pytest.raises(ValueError, match="expected EthStats"):
        monitor.observe(up_link(), "stats")
    with pytest.raises(ValueError, match="expected EthLink"):
        monitor.evaluate("link")
    assert monitor.evaluate(up_link()) == HEALTH_UP
    assert monitor.health == HEALTH_UNKNOWN


def test_monitor_up_down_transitions():
    monitor = PortHealthMonitor()
    observation = monitor.observe(up_link(10000, "full", True))
    assert observation.poll == 1
    assert observation.health == HEALTH_UP
    assert observation.changed is True
    assert observation.events == ("link-up",)
    assert observation.stats_delta is None
    assert monitor.health == HEALTH_UP
    assert monitor.accepting is True
    assert monitor.up_transitions == 1
    assert monitor.down_transitions == 0
    assert monitor.link_up_polls == 1
    steady = monitor.observe(up_link(10000, "full", True))
    assert steady.poll == 2
    assert steady.changed is False
    assert steady.events == ()
    down = monitor.observe(down_link(10000, "full", True))
    assert down.health == HEALTH_DOWN
    assert down.changed is True
    assert down.events == ("link-down",)
    assert monitor.accepting is False
    assert monitor.down_transitions == 1
    assert monitor.link_down_polls == 1
    back_up = monitor.observe(up_link(1000, "full", False))
    assert back_up.events == (
        "link-up",
        "speed-change",
        "autoneg-change",
    )
    assert monitor.up_transitions == 2
    assert monitor.speed_changes == 1
    assert monitor.autoneg_changes == 1
    document = monitor.to_dict()
    assert document["polls"] == 4
    assert document["health"] == HEALTH_UP
    assert document["accepting"] is True
    assert document["link_up_polls"] == 3
    assert document["link_down_polls"] == 1
    assert document["link"]["speed_name"] == "1G"
    assert [event["event"] for event in document["events"]] == [
        "link-up",
        "link-down",
        "link-up",
        "speed-change",
        "autoneg-change",
    ]
    assert document["events"][1]["poll"] == 3
    assert "previous speed=10G" in document["events"][1]["detail"]
    assert "10G -> 1G" in document["events"][3]["detail"]
    assert json.loads(json.dumps(document)) == document


def test_monitor_first_poll_down():
    monitor = PortHealthMonitor()
    observation = monitor.observe(down_link())
    assert observation.health == HEALTH_DOWN
    assert observation.changed is True
    assert observation.events == ("link-down",)
    assert monitor.down_transitions == 1
    assert monitor.up_transitions == 0
    assert monitor.link_down_polls == 1
    assert "first poll" in monitor.events[0]["detail"]


def test_monitor_degraded_expected_speed():
    monitor = PortHealthMonitor(expected_speed=10000)
    degraded = monitor.observe(up_link(1000, "full", True))
    assert degraded.health == HEALTH_DEGRADED
    assert degraded.events == ("link-up",)
    assert monitor.health == HEALTH_DEGRADED
    assert monitor.accepting is False
    assert monitor.degraded_polls == 1
    assert monitor.link_up_polls == 1
    good = monitor.observe(up_link(10000, "full", True))
    assert good.health == HEALTH_UP
    assert good.events == ("speed-change",)
    assert good.changed is True
    assert monitor.accepting is True
    again = monitor.observe(up_link(1000, "full", True))
    assert again.health == HEALTH_DEGRADED
    assert again.changed is True
    assert monitor.degraded_polls == 2
    assert monitor.speed_changes == 2
    assert monitor.down_transitions == 0
    assert monitor.up_transitions == 1


def test_monitor_require_full_duplex():
    monitor = PortHealthMonitor(
        expected_speed=1000, require_full_duplex=True
    )
    half = monitor.observe(up_link(1000, "half", True))
    assert half.health == HEALTH_DEGRADED
    assert monitor.accepting is False
    full = monitor.observe(up_link(1000, "full", True))
    assert full.health == HEALTH_UP
    assert full.events == ("duplex-change",)
    assert monitor.duplex_changes == 1
    mixed_down = monitor.observe(down_link(1000, "half", True))
    assert mixed_down.health == HEALTH_DOWN
    assert mixed_down.events == ("link-down", "duplex-change")
    assert monitor.degraded_polls == 1


def test_monitor_speed_only_change():
    monitor = PortHealthMonitor()
    monitor.observe(up_link(1000, "full", True))
    observation = monitor.observe(up_link(10000, "full", True))
    assert observation.health == HEALTH_UP
    assert observation.events == ("speed-change",)
    assert observation.changed is True
    assert monitor.speed_changes == 1
    assert monitor.up_transitions == 1
    duplex = monitor.observe(up_link(10000, "half", True))
    assert duplex.events == ("duplex-change",)
    assert monitor.duplex_changes == 1
    autoneg = monitor.observe(up_link(10000, "half", False))
    assert autoneg.events == ("autoneg-change",)
    assert monitor.autoneg_changes == 1


def test_monitor_down_with_changes():
    monitor = PortHealthMonitor()
    monitor.observe(up_link(10000, "full", True))
    observation = monitor.observe(down_link(100, "half", False))
    assert observation.health == HEALTH_DOWN
    assert observation.events == (
        "link-down",
        "speed-change",
        "duplex-change",
        "autoneg-change",
    )
    assert monitor.down_transitions == 1
    assert monitor.speed_changes == 1
    assert monitor.duplex_changes == 1
    assert monitor.autoneg_changes == 1


def test_monitor_stats_delta_and_reset():
    monitor = PortHealthMonitor()
    link = up_link()
    first = make_stats(ipackets=10, q_ipackets=make_queue(0, 1))
    second = make_stats(ipackets=25, q_ipackets=make_queue(0, 4))
    baseline = monitor.observe(link, first)
    assert baseline.stats_delta is None
    assert monitor.last_stats == first
    assert monitor.last_delta is None
    delta = monitor.observe(link, second)
    assert delta.stats_delta is not None
    assert delta.stats_delta.ipackets == 15
    assert delta.stats_delta.q_ipackets == make_queue(0, 3)
    assert delta.events == ()
    assert delta.changed is False
    assert monitor.last_delta == delta.stats_delta
    document = monitor.to_dict()
    assert document["stats_delta"]["ipackets"] == 15
    reset_snapshot = make_stats(ipackets=2, ierrors=0, rx_nombuf=0)
    after_reset = monitor.observe(link, reset_snapshot)
    assert after_reset.stats_delta is None
    assert after_reset.events == ("stats-reset",)
    assert after_reset.changed is True
    assert monitor.stats_resets == 1
    assert monitor.last_stats == reset_snapshot
    assert monitor.last_delta is None
    assert "stats-reset" == monitor.events[-1]["event"]
    third = make_stats(ipackets=12, ierrors=0, rx_nombuf=0)
    after = monitor.observe(link, third)
    assert after.stats_delta is not None
    assert after.stats_delta.ipackets == 10
    assert monitor.stats_resets == 1
    assert monitor.to_dict()["stats_delta"]["ipackets"] == 10


def test_monitor_stats_can_come_later():
    monitor = PortHealthMonitor()
    link = up_link()
    monitor.observe(link)
    first = monitor.observe(link, make_stats(ipackets=5))
    assert first.stats_delta is None
    second = monitor.observe(link, make_stats(ipackets=9))
    assert second.stats_delta is not None
    assert second.stats_delta.ipackets == 4
    assert second.stats_delta.opackets == 0


def test_describe_dpdk_stats_plan_only():
    document = describe_dpdk_stats(DpdkStatsPlan(port_id=1))
    assert document["port_id"] == 1
    assert document["plan"]["summary"]["steps"] == 2
    assert document["stats"] is None
    assert document["stats_previous"] is None
    assert document["stats_delta"] is None
    assert document["link"] is None
    assert document["monitor"] is None
    assert json.loads(json.dumps(document)) == document


def test_describe_dpdk_stats_stats_and_delta():
    previous = make_stats(ipackets=10, q_ipackets=make_queue(1, 2))
    current = make_stats(ipackets=25, ierrors=2, q_ipackets=make_queue(1, 5))
    document = describe_dpdk_stats(
        DpdkStatsPlan(port_id=1),
        stats=current,
        previous_stats=previous,
    )
    assert document["stats"]["ipackets"] == 25
    assert document["stats_previous"]["ipackets"] == 10
    assert document["stats_delta"]["ipackets"] == 15
    assert document["stats_delta"]["ierrors"] == 1
    assert document["stats_delta"]["q_ipackets"] == [0, 3] + [0] * 14
    assert document["monitor"] is None
    only = describe_dpdk_stats(DpdkStatsPlan(), stats=current)
    assert only["stats"]["ipackets"] == 25
    assert only["stats_delta"] is None


def test_describe_dpdk_stats_link_and_monitor():
    link = up_link(10000, "full", True)
    document = describe_dpdk_stats(
        DpdkStatsPlan(port_id=2),
        stats=make_stats(),
        link=link,
        expected_speed=10000,
        require_full_duplex=True,
    )
    assert document["link"]["speed_name"] == "10G"
    monitor = document["monitor"]
    assert monitor["port_id"] == 2
    assert monitor["health"] == HEALTH_UP
    assert monitor["accepting"] is True
    assert monitor["expected_speed_name"] == "10G"
    assert monitor["require_full_duplex"] is True
    assert monitor["polls"] == 1
    assert monitor["stats_delta"] is None
    assert monitor["events"][0]["event"] == "link-up"
    degraded = describe_dpdk_stats(
        DpdkStatsPlan(port_id=2),
        link=link,
        expected_speed=1000,
    )
    assert degraded["monitor"]["health"] == HEALTH_DEGRADED
    assert degraded["monitor"]["accepting"] is False
    assert degraded["stats"] is None
    plain = describe_dpdk_stats(DpdkStatsPlan(), link=link)
    assert plain["monitor"]["health"] == HEALTH_UP


def test_describe_dpdk_stats_validation():
    stats = make_stats()
    with pytest.raises(ValueError, match="expected DpdkStatsPlan"):
        describe_dpdk_stats("plan")
    with pytest.raises(ValueError, match="expected EthStats"):
        describe_dpdk_stats(DpdkStatsPlan(), stats="stats")
    with pytest.raises(ValueError, match="expected EthStats"):
        describe_dpdk_stats(
            DpdkStatsPlan(), stats=stats, previous_stats="stats"
        )
    with pytest.raises(ValueError, match="previous_stats requires stats"):
        describe_dpdk_stats(DpdkStatsPlan(), previous_stats=stats)
    with pytest.raises(ValueError, match="expected EthLink"):
        describe_dpdk_stats(DpdkStatsPlan(), link="link")
    with pytest.raises(ValueError, match="require a link"):
        describe_dpdk_stats(DpdkStatsPlan(), expected_speed=1000)
    with pytest.raises(ValueError, match="require a link"):
        describe_dpdk_stats(DpdkStatsPlan(), require_full_duplex=True)
    smaller = make_stats(ipackets=1)
    with pytest.raises(ValueError, match="ipackets decreased"):
        describe_dpdk_stats(
            DpdkStatsPlan(), stats=smaller, previous_stats=stats
        )


def test_format_dpdk_stats_lines_full():
    previous = make_stats(ipackets=10, q_ipackets=make_queue(0, 2))
    current = make_stats(
        ipackets=15, ierrors=3, q_ipackets=make_queue(0, 5)
    )
    document = describe_dpdk_stats(
        DpdkStatsPlan(port_id=1, reset_stats=True),
        stats=current,
        previous_stats=previous,
        link=up_link(10000, "full", True),
        expected_speed=10000,
    )
    lines = format_dpdk_stats_lines(document)
    assert lines[0] == (
        "DPDK port stats plan: port 1, 3 step(s) "
        "(rte_eth_stats 704 bytes, rte_eth_link 8 bytes)"
    )
    assert lines[1].startswith("  1. rte_eth_stats_reset(port_id=1) - ")
    assert "2. rte_eth_stats_get(port_id=1, stats_bytes=704, " in lines[2]
    assert "3. rte_eth_link_get(port_id=1, link_bytes=8)" in lines[3]
    assert lines[4].startswith(
        "stats: ipackets=15 opackets=80 ibytes=10000 obytes=8000 "
        "imissed=2 ierrors=3 oerrors=3 rx_nombuf=4"
    )
    assert "errors=6 drops=6" in lines[4]
    assert lines[5] == "  q_ipackets: 0=5"
    assert lines[6].startswith("delta: ipackets=+5 opackets=+0")
    assert "errors=+2 drops=+0" in lines[6]
    assert lines[7] == "  q_ipackets: 0=+3"
    assert lines[8] == "link: up, speed=10G, duplex=full, autoneg=on"
    assert lines[9] == "health: up (accepting)"
    assert lines[10] == (
        "  event poll 1: link-up "
        "(speed=10G duplex=full autoneg=on)"
    )


def test_format_dpdk_stats_lines_plan_only_and_down():
    lines = format_dpdk_stats_lines(describe_dpdk_stats(DpdkStatsPlan()))
    assert len(lines) == 3
    assert lines[0].startswith("DPDK port stats plan: port 0, 2 step(s)")
    assert lines[2].startswith("  2. rte_eth_link_get(")
    degraded = format_dpdk_stats_lines(
        describe_dpdk_stats(
            DpdkStatsPlan(),
            link=down_link(1000, "full", True),
        )
    )
    assert degraded[3] == "link: down, speed=1G, duplex=full, autoneg=on"
    assert degraded[4] == "health: down (fail-closed)"
    assert degraded[5] == (
        "  event poll 1: link-down (no link at first poll)"
    )


def test_cli_dpdk_stats_default_text(capsys):
    rc = main(["dpdk-stats"])
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    assert captured.out.startswith(
        "DPDK port stats plan: port 0, 2 step(s) "
        "(rte_eth_stats 704 bytes, rte_eth_link 8 bytes)"
    )
    assert "rte_eth_stats_get" in captured.out
    assert "rte_eth_link_get" in captured.out


def test_cli_dpdk_stats_flags_text(capsys):
    rc = main(
        [
            "dpdk-stats",
            "--port",
            "4",
            "--reset-stats",
            "--link-nowait",
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    assert "port 4, 3 step(s)" in captured.out
    assert "rte_eth_stats_reset(port_id=4)" in captured.out
    assert "rte_eth_link_get_nowait(port_id=4, link_bytes=8)" in captured.out


def test_cli_dpdk_stats_json(capsys):
    rc = main(
        ["dpdk-stats", "--port", "2", "--reset-stats", "--json"]
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    document = json.loads(captured.out)
    assert document["port_id"] == 2
    assert document["plan"]["summary"]["steps"] == 3
    assert document["stats"] is None
    assert document["link"] is None
    assert document["monitor"] is None


def test_cli_dpdk_stats_decode_text_and_json(capsys):
    first = make_stats(
        ipackets=10, opackets=5, q_ipackets=make_queue(0, 4)
    )
    second = make_stats(
        ipackets=40,
        opackets=9,
        ierrors=3,
        rx_nombuf=6,
        q_ipackets=make_queue(0, 7),
    )
    link = up_link(10000, "full", True)
    args = [
        "dpdk-stats",
        "--port",
        "1",
        "--stats-prev-hex",
        pack_eth_stats(first).hex(),
        "--stats-hex",
        pack_eth_stats(second).hex(),
        "--link-hex",
        pack_eth_link(link).hex(),
        "--expected-speed",
        "10000",
        "--require-full-duplex",
    ]
    rc = main(args)
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    assert (
        "stats: ipackets=40 opackets=9 ibytes=10000 obytes=8000 "
        "imissed=2 ierrors=3 oerrors=3 rx_nombuf=6 errors=6 drops=8"
    ) in captured.out
    assert "  q_ipackets: 0=7" in captured.out
    assert "delta: ipackets=+30 opackets=+4" in captured.out
    assert "  q_ipackets: 0=+3" in captured.out
    assert "link: up, speed=10G, duplex=full, autoneg=on" in captured.out
    assert "health: up (accepting)" in captured.out
    assert "event poll 1: link-up" in captured.out
    rc = main(args + ["--json"])
    captured = capsys.readouterr()
    assert rc == 0
    document = json.loads(captured.out)
    assert document["stats"]["ipackets"] == 40
    assert document["stats_previous"]["ipackets"] == 10
    assert document["stats_delta"]["ipackets"] == 30
    assert document["stats_delta"]["q_ipackets"] == [3] + [0] * 15
    assert document["link"]["speed_name"] == "10G"
    assert document["monitor"]["health"] == "up"
    assert document["monitor"]["accepting"] is True
    assert document["monitor"]["expected_speed_name"] == "10G"
    assert document["monitor"]["require_full_duplex"] is True
    assert document["monitor"]["stats_delta"] is None


def test_cli_dpdk_stats_degraded_health(capsys):
    link = up_link(1000, "half", True)
    link_hex = pack_eth_link(link).hex()
    rc = main(
        [
            "dpdk-stats",
            "--link-hex",
            link_hex,
            "--expected-speed",
            "10000",
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert "link: up, speed=1G, duplex=half, autoneg=on" in captured.out
    assert "health: degraded (fail-closed)" in captured.out
    rc = main(
        ["dpdk-stats", "--link-hex", link_hex, "--require-full-duplex"]
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert "health: degraded (fail-closed)" in captured.out
    rc = main(["dpdk-stats", "--link-hex", link_hex])
    captured = capsys.readouterr()
    assert rc == 0
    assert "health: up (accepting)" in captured.out


def test_cli_dpdk_stats_errors(capsys):
    rc = main(["dpdk-stats", "--stats-hex", "zz"])
    captured = capsys.readouterr()
    assert rc == 2
    assert captured.out == ""
    assert "--stats-hex must be hex bytes" in captured.err
    rc = main(["dpdk-stats", "--stats-hex", "00"])
    captured = capsys.readouterr()
    assert rc == 2
    assert "must be 704 bytes" in captured.err
    rc = main(["dpdk-stats", "--link-hex", "00"])
    captured = capsys.readouterr()
    assert rc == 2
    assert "must be 8 bytes" in captured.err
    stats_hex = pack_eth_stats(make_stats()).hex()
    rc = main(["dpdk-stats", "--stats-prev-hex", stats_hex])
    captured = capsys.readouterr()
    assert rc == 2
    assert "previous_stats requires stats" in captured.err
    rc = main(["dpdk-stats", "--expected-speed", "1000"])
    captured = capsys.readouterr()
    assert rc == 2
    assert "require a link" in captured.err
    rc = main(["dpdk-stats", "--require-full-duplex"])
    captured = capsys.readouterr()
    assert rc == 2
    assert "require a link" in captured.err
    rc = main(["dpdk-stats", "--port", "32"])
    captured = capsys.readouterr()
    assert rc == 2
    assert "port_id must be below 32" in captured.err
    bad_speed_link = struct.pack("<IH2x", 1234, 0b111).hex()
    rc = main(["dpdk-stats", "--link-hex", bad_speed_link])
    captured = capsys.readouterr()
    assert rc == 2
    assert "known rte_eth_link speed" in captured.err
    bad_flags_link = struct.pack("<IH2x", 1000, 0b1000).hex()
    rc = main(["dpdk-stats", "--link-hex", bad_flags_link])
    captured = capsys.readouterr()
    assert rc == 2
    assert "unknown rte_eth_link flag bits" in captured.err
    smaller = pack_eth_stats(make_stats(ipackets=1)).hex()
    larger = pack_eth_stats(make_stats(ipackets=5)).hex()
    rc = main(
        [
            "dpdk-stats",
            "--stats-prev-hex",
            larger,
            "--stats-hex",
            smaller,
        ]
    )
    captured = capsys.readouterr()
    assert rc == 2
    assert "ipackets decreased from 5 to 1" in captured.err


def test_cli_dpdk_stats_argparse_errors(capsys):
    with pytest.raises(SystemExit) as info:
        main(["dpdk-stats", "--expected-speed", "0"])
    assert info.value.code == 2
    captured = capsys.readouterr()
    assert "positive integer" in captured.err
    with pytest.raises(SystemExit) as info:
        main(["dpdk-stats", "--expected-speed", "fast"])
    assert info.value.code == 2
    with pytest.raises(SystemExit) as info:
        main(["dpdk-stats", "--port", "-1"])
    assert info.value.code == 2
    with pytest.raises(SystemExit) as info:
        main(["dpdk-stats", "--bogus"])
    assert info.value.code == 2
