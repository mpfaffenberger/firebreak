"""Tests for the DPDK runtime burst path (firebreak.dpdkburst)."""

from __future__ import annotations

import errno
import json
from pathlib import Path

import pytest

from firebreak.cli import main
from firebreak.dpdkburst import (
    DpdkBurstSource,
    DpdkBurstVerdictSink,
    dpdk_burst_metrics,
    pump_dpdk_burst,
)
from firebreak.dpdkexec import (
    DpdkBurstPacket,
    DpdkExecError,
    DpdkRuntime,
    DpdkRuntimeError,
    SimulatedDpdkRuntime,
    execute_dpdk_plan,
)
from firebreak.dpdkinit import (
    RSS_HASH_NAMES,
    DpdkEalConfig,
    DpdkInitPlan,
    DpdkMempoolConfig,
    DpdkPortConfig,
)
from firebreak.dpdkqueue import (
    DEFAULT_RSS_KEY,
    DpdkQueuePeer,
    DpdkQueuePort,
    DpdkQueueSource,
    DpdkQueueVerdictSink,
    DpdkRss,
    pump_dpdk_queues,
)
from firebreak.ingest import IngestLoop
from firebreak.livepath import (
    CpuBatchClassifier,
    LiveDecision,
    LivePath,
)
from firebreak.pcap import RawFrame
from firebreak.rules import parse_rules_text
from firebreak.telemetry import (
    DPDK_BURST_METRIC_SPECS,
    dpdk_burst_model_metrics,
)
from tests import pcapgen

RULES = """
version: 1
default_action: drop
rules:
  - name: allow-web
    action: accept
    protocol: tcp
    dst_port: 80
  - name: dns-mark
    action: mark
    protocol: udp
    dst_port: 53
  - name: log-icmp
    action: log
    protocol: icmp
"""


def _raw_frame(data: bytes, index: int) -> RawFrame:
    return RawFrame(
        index=index,
        ts_sec=1700000000,
        ts_frac=index + 1,
        ts_resolution=1_000_000,
        orig_len=len(data),
        data=data,
    )


def _tcp_frame(index: int, dst_port: int) -> RawFrame:
    data = pcapgen.ethernet(
        pcapgen.ipv4(
            "10.0.0.1", "10.0.0.2", 6, pcapgen.tcp(40000, dst_port)
        )
    )
    return _raw_frame(data, index)


def _frames(count: int = 1) -> list[RawFrame]:
    base = [
        pcapgen.ethernet(
            pcapgen.ipv4("10.0.0.1", "10.0.0.2", 6, pcapgen.tcp(40000, 80))
        ),
        pcapgen.ethernet(
            pcapgen.ipv4("10.0.0.1", "10.0.0.2", 6, pcapgen.tcp(40000, 23))
        ),
        pcapgen.ethernet(
            pcapgen.ipv4("10.0.0.1", "10.0.0.2", 17, pcapgen.udp(5353, 53))
        ),
        pcapgen.ethernet(
            pcapgen.ipv4("10.0.0.1", "10.0.0.2", 1, pcapgen.icmp())
        ),
        pcapgen.ethernet(b"\x00" * 28, ethertype=0x0806),
    ]
    return [_raw_frame(frame, index) for index, frame in enumerate(base * count)]


def _plan(
    *,
    mbufs: int = 64,
    rx_queues: int = 2,
    tx_queues: int = 2,
    rx_desc: int = 64,
    tx_desc: int = 64,
    rss: bool = True,
    data_room: int = 2304,
) -> DpdkInitPlan:
    flags = (
        RSS_HASH_NAMES["tcp-ipv4"] | RSS_HASH_NAMES["udp-ipv4"]
        if rss
        else 0
    )
    return DpdkInitPlan(
        eal=DpdkEalConfig(),
        mempools=[
            DpdkMempoolConfig(
                name="fb",
                num_mbufs=mbufs,
                cache_size=0,
                data_room_size=data_room,
            )
        ],
        ports=[
            DpdkPortConfig(
                mempool="fb",
                rx_queues=rx_queues,
                tx_queues=tx_queues,
                rx_desc=rx_desc,
                tx_desc=tx_desc,
                rss=rss,
                rss_hash_flags=flags,
            )
        ],
    )


def _start(**runtime_kwargs) -> tuple[SimulatedDpdkRuntime, object]:
    runtime = SimulatedDpdkRuntime(nb_ports=2, **runtime_kwargs)
    session = execute_dpdk_plan(_plan(), runtime=runtime)
    return runtime, session


def _decision(index: int, action: str) -> LiveDecision:
    return LiveDecision(index=index, action=action, reason="rule")


def _drain_all(runtime: SimulatedDpdkRuntime) -> list[DpdkBurstPacket]:
    packets: list[DpdkBurstPacket] = []
    while True:
        got = runtime.eth_rx_burst(0, 0, 10) + runtime.eth_rx_burst(0, 1, 10)
        if not got:
            return packets
        packets.extend(got)


def test_runtime_burst_round_trip_and_metrics():
    runtime, session = _start()
    try:
        assert runtime.eth_rx_pending(0) == 0
        f0 = _tcp_frame(0, 80)
        f1 = _tcp_frame(1, 53)
        runtime.offer_rx_frame(0, f0)
        runtime.offer_rx_frame(0, f1)
        assert runtime.eth_rx_pending(0) == 2
        packets = _drain_all(runtime)
        assert sorted(p.index for p in packets) == [0, 1]
        by_index = {p.index: p for p in packets}
        assert by_index[0].data == f0.data
        assert by_index[0].orig_len == f0.orig_len
        assert by_index[0].ts_sec == f0.ts_sec
        assert by_index[0].ts_frac == f0.ts_frac
        assert by_index[0].ts_resolution == f0.ts_resolution
        assert len({p.handle for p in packets}) == 2
        metrics = runtime.eth_burst_metrics(0)
        assert metrics["handles_in_flight"] == 2
        assert metrics["pool_in_use"] == 2
        assert metrics["rx_burst_packets"] == 2
        assert metrics["rx_bursts"] >= 2
        assert metrics["rx_pending"] == 0
        assert metrics["mbuf_size"] == 2176
        assert metrics["pool_size"] == 64
        assert metrics["rx_queues"] == 2
        assert metrics["tx_queues"] == 2
        assert metrics["rx_desc_size"] == 64
        assert metrics["tx_desc_size"] == 64
        h0 = by_index[0].handle
        h1 = by_index[1].handle
        assert runtime.eth_tx_burst(0, 0, [h0]) == 1
        metrics = runtime.eth_burst_metrics(0)
        assert metrics["handles_in_flight"] == 1
        assert metrics["tx_bursts"] == 1
        assert metrics["tx_burst_accepted"] == 1
        assert runtime.eth_tx_drain(0) == 1
        assert runtime.pktmbuf_free([h1]) == 1
        metrics = runtime.eth_burst_metrics(0)
        assert metrics["handles_in_flight"] == 0
        assert metrics["pool_in_use"] == 0
        assert metrics["peer_tx_consumed"] == 1
        assert metrics["peer_tx_bytes"] == len(f0.data)
        assert metrics["tx_drained"] == 1
        assert metrics["freed_handles"] == 1
        assert runtime.burst_ports[0].peer.captured_tx == [f0.data]
        with pytest.raises(DpdkRuntimeError) as exc:
            runtime.eth_tx_burst(0, 0, [h0])
        assert exc.value.code == -errno.EINVAL
        with pytest.raises(DpdkRuntimeError):
            runtime.pktmbuf_free([h1])
        with pytest.raises(DpdkRuntimeError):
            runtime.eth_tx_burst(0, 0, [999])
    finally:
        session.close()


def test_runtime_burst_validation_and_stop_invalidates():
    base = DpdkRuntime()
    with pytest.raises(NotImplementedError):
        base.eth_rx_burst(0, 0, 1)
    with pytest.raises(NotImplementedError):
        base.eth_tx_burst(0, 0, [])
    with pytest.raises(NotImplementedError):
        base.eth_tx_drain(0)
    with pytest.raises(NotImplementedError):
        base.pktmbuf_free([])
    with pytest.raises(NotImplementedError):
        base.eth_rx_pending(0)
    with pytest.raises(NotImplementedError):
        base.eth_burst_metrics(0)
    uninit = SimulatedDpdkRuntime(nb_ports=2)
    for call in (
        lambda: uninit.eth_rx_burst(0, 0, 1),
        lambda: uninit.eth_tx_burst(0, 0, []),
        lambda: uninit.eth_tx_drain(0),
        lambda: uninit.pktmbuf_free([]),
        lambda: uninit.eth_rx_pending(0),
        lambda: uninit.eth_burst_metrics(0),
        lambda: uninit.offer_rx_frame(0, _tcp_frame(0, 80)),
    ):
        with pytest.raises(DpdkRuntimeError):
            call()
    runtime, session = _start()
    try:
        with pytest.raises(DpdkRuntimeError):
            runtime.eth_rx_burst(0, 2, 1)
        for bad in (0, -1, True):
            with pytest.raises(DpdkRuntimeError):
                runtime.eth_rx_burst(0, 0, bad)  # type: ignore[arg-type]
        with pytest.raises(DpdkRuntimeError):
            runtime.eth_tx_burst(0, 2, [])
        assert runtime.eth_tx_burst(0, 0, []) == 0
        for handles in (["1"], [True], [1.5], [1, 1], "12", 5):
            with pytest.raises(DpdkRuntimeError):
                runtime.eth_tx_burst(0, 0, handles)  # type: ignore[arg-type]
        for handles in (["1"], [True], [1.5], [1, 1], "12", 5):
            with pytest.raises(DpdkRuntimeError):
                runtime.pktmbuf_free(handles)  # type: ignore[arg-type]
        with pytest.raises(DpdkRuntimeError):
            runtime.offer_rx_frame(0, "not a frame")  # type: ignore[arg-type]
        oversized = _raw_frame(b"x" * 2177, 0)
        with pytest.raises(DpdkRuntimeError):
            runtime.offer_rx_frame(0, oversized)
        assert runtime.pktmbuf_free([]) == 0
        runtime.offer_rx_frame(0, _tcp_frame(0, 80))
        packet = _drain_all(runtime)[0]
        runtime.eth_dev_stop(0)
        assert runtime.stale_burst_handles == 1
        assert runtime.eth_rx_pending(0) == 0
        with pytest.raises(DpdkRuntimeError):
            runtime.eth_burst_metrics(0)
        with pytest.raises(DpdkRuntimeError):
            runtime.eth_tx_burst(0, 0, [packet.handle])
        with pytest.raises(DpdkRuntimeError):
            runtime.pktmbuf_free([packet.handle])
        with pytest.raises(DpdkRuntimeError):
            runtime.offer_rx_frame(0, _tcp_frame(1, 80))
        with pytest.raises(DpdkExecError):
            session.close()
    finally:
        assert runtime.burst_ports == {}


def test_runtime_burst_multi_segment_and_tx_full():
    runtime = SimulatedDpdkRuntime(nb_ports=2, max_segments=2)
    session = execute_dpdk_plan(_plan(), runtime=runtime)
    try:
        big = _raw_frame(b"y" * 3000, 0)
        runtime.offer_rx_frame(0, big)
        packets = _drain_all(runtime)
        assert len(packets) == 1
        assert packets[0].data == big.data
        assert packets[0].orig_len == 3000
        metrics = runtime.eth_burst_metrics(0)
        assert metrics["segmented_frames"] == 1
        assert metrics["pool_in_use"] == 2
        assert metrics["mbuf_segments"] == 2
        handle = packets[0].handle
        assert runtime.eth_tx_burst(0, 0, [handle]) == 1
        runtime.eth_tx_drain(0)
        metrics = runtime.eth_burst_metrics(0)
        assert metrics["pool_in_use"] == 0
        assert metrics["peer_tx_bytes"] == 3000
        with pytest.raises(ValueError):
            SimulatedDpdkRuntime(nb_ports=2, max_segments=0)
        with pytest.raises(DpdkRuntimeError):
            runtime.eth_tx_burst(0, 0, [handle])
    finally:
        session.close()


def _run_burst_pipeline(frames: list[RawFrame]):
    runtime = SimulatedDpdkRuntime(nb_ports=2)
    session = execute_dpdk_plan(_plan(), runtime=runtime)
    try:
        for frame in frames:
            runtime.offer_rx_frame(0, frame)
        source = DpdkBurstSource(runtime, 0, rx_queues=2)
        sink = DpdkBurstVerdictSink(source, tx_queues=2)
        path = LivePath(
            CpuBatchClassifier(parse_rules_text(RULES)),
            max_inflight_batches=4,
        )
        loop = IngestLoop(
            source,
            path,
            ring_capacity=16,
            batch_size=2,
            sink=sink,
        )
        decisions = pump_dpdk_burst(loop, source)
        doc = dpdk_burst_metrics(runtime, source, sink)
        return decisions, doc, loop.metrics(), path.metrics()
    finally:
        session.close()


def _run_queue_pipeline(frames: list[RawFrame]):
    port = DpdkQueuePort(
        mbuf_size=2176,
        pool_size=64,
        rx_queues=2,
        rx_desc_size=64,
        tx_queues=2,
        tx_desc_size=64,
    )
    peer = DpdkQueuePeer(
        port,
        frames,
        rss=DpdkRss(2, key=DEFAULT_RSS_KEY),
        capture_tx=True,
    )
    source = DpdkQueueSource(port, peer)
    sink = DpdkQueueVerdictSink(source)
    path = LivePath(
        CpuBatchClassifier(parse_rules_text(RULES)),
        max_inflight_batches=4,
    )
    loop = IngestLoop(
        source,
        path,
        ring_capacity=16,
        batch_size=2,
        sink=sink,
    )
    decisions = pump_dpdk_queues(loop, source)
    return decisions, port, peer, sink


def test_burst_pipeline_matches_queue_model():
    frames = _frames()
    burst_decisions, doc, ingest_metrics, live_metrics = _run_burst_pipeline(
        frames
    )
    queue_decisions, port, peer, queue_sink = _run_queue_pipeline(frames)
    assert sorted(
        (d.index, d.to_dict()["action"], d.to_dict()["rule"])
        for d in burst_decisions
    ) == sorted(
        (d.index, d.to_dict()["action"], d.to_dict()["rule"])
        for d in queue_decisions
    )
    assert live_metrics["passed"] == 3
    assert live_metrics["dropped"] == 2
    assert ingest_metrics["source_frames"] == 5
    assert doc["dpdk_burst_frames_received"] == 5
    assert doc["dpdk_burst_enforced_passed"] == 3
    assert doc["dpdk_burst_enforced_dropped"] == 2
    assert doc["dpdk_burst_tx_full_drops"] == 0
    assert doc["dpdk_burst_tx_error_drops"] == 0
    assert doc["dpdk_burst_runtime_errors"] == 0
    assert doc["dpdk_burst_free_errors"] == 0
    assert doc["dpdk_burst_frames_in_flight"] == 0
    assert doc["dpdk_burst_handles_in_flight"] == 0
    assert doc["dpdk_burst_pool_in_use"] == 0
    assert doc["dpdk_burst_peer_tx_consumed"] == 3
    assert doc["dpdk_burst_tx_drained"] == 3
    assert doc["dpdk_burst_rss_steered"] == 4
    assert doc["dpdk_burst_rss_fallbacks"] == 1
    passed_bytes = sum(
        len(frames[index].data) for index in (0, 2, 3)
    )
    assert doc["dpdk_burst_peer_tx_bytes"] == passed_bytes
    assert len(queue_sink.transmitted_by_queue) == 2
    assert port.pool.in_use == 0
    assert len(peer.captured_tx) == 3
    assert doc["dpdk_burst_tx_burst_accepted"] == 3
    assert doc["dpdk_burst_rx_burst_packets"] == 5


def test_burst_metrics_cover_telemetry_specs():
    _, doc, _, _ = _run_burst_pipeline(_frames())
    spec_keys = {spec[0] for spec in DPDK_BURST_METRIC_SPECS}
    assert spec_keys <= set(doc)
    samples = dpdk_burst_model_metrics(doc, engine="cpu-live")
    names = {sample.name for sample in samples}
    assert "firebreak_dpdk_burst_enforced_passed_total" in names
    assert "firebreak_dpdk_burst_port_id" in names
    assert "firebreak_build_info" in names
    without_build = dpdk_burst_model_metrics(
        doc, engine="cpu-live", include_build_info=False
    )
    assert len(without_build) == len(DPDK_BURST_METRIC_SPECS)
    engine_samples = [
        sample for sample in samples if sample.name != "firebreak_build_info"
    ]
    assert all(
        sample.label_dict()["engine"] == "cpu-live"
        for sample in engine_samples
    )


def _fresh_source(frames: list[RawFrame], **runtime_kwargs):
    runtime = SimulatedDpdkRuntime(nb_ports=2, **runtime_kwargs)
    session = execute_dpdk_plan(_plan(mbufs=32), runtime=runtime)
    for frame in frames:
        runtime.offer_rx_frame(0, frame)
    source = DpdkBurstSource(runtime, 0, rx_queues=2)
    received = source.receive(10)
    assert len(received) == len(frames)
    return runtime, session, source, received


def test_sink_fail_closed_paths(monkeypatch):
    frames = _frames()[:2]
    runtime, session, source, received = _fresh_source(frames)
    try:
        sink = DpdkBurstVerdictSink(source, tx_queues=2)
        monkeypatch.setattr(
            runtime, "eth_tx_burst", lambda port, queue, handles: 0
        )
        monkeypatch.setattr(runtime, "eth_tx_drain", lambda port: 0)
        sink.emit(_decision(received[0].index, "pass"))
        assert sink.tx_full_drops == 1
        assert sink.runtime_errors == 0
        assert source.in_flight == 1
        assert runtime.eth_burst_metrics(0)["handles_in_flight"] == 1
        sink.emit(_decision(received[1].index, "drop"))
        assert sink.dropped_freed == 1
        assert sink.transmitted == 0
        assert runtime.eth_burst_metrics(0)["handles_in_flight"] == 0
        assert runtime.eth_burst_metrics(0)["pool_in_use"] == 0
        sink.emit(_decision(999, "pass"))
        assert sink.unmatched_decisions == 1
        log_mark = LiveDecision(
            index=999, action="drop", log=True, mark=True
        )
        sink.emit(log_mark)
        assert sink.logged == 0
        assert sink.marked == 0
    finally:
        session.close()

    runtime, session, source, received = _fresh_source(
        frames, fail_on={"rte_eth_tx_burst": -errno.EIO}
    )
    try:
        sink = DpdkBurstVerdictSink(source, tx_queues=2)
        sink.emit(_decision(received[0].index, "pass"))
        assert sink.transmitted == 0
        assert sink.tx_error_drops == 1
        assert sink.runtime_errors == 1
        assert sink.free_errors == 0
        assert runtime.eth_burst_metrics(0)["handles_in_flight"] == 1
        assert runtime.eth_burst_metrics(0)["pool_in_use"] == 1
        decision = LiveDecision(
            index=received[1].index, action="drop", log=True, mark=True
        )
        sink.emit(decision)
        assert sink.dropped_freed == 1
        assert sink.logged == 1
        assert sink.marked == 1
        assert runtime.eth_burst_metrics(0)["handles_in_flight"] == 0
        assert runtime.eth_burst_metrics(0)["pool_in_use"] == 0
    finally:
        session.close()

    runtime, session, source, received = _fresh_source(
        frames, fail_on={"rte_pktmbuf_free": -errno.ENOMEM}
    )
    try:
        sink = DpdkBurstVerdictSink(source, tx_queues=2)
        sink.emit(_decision(received[0].index, "drop"))
        assert sink.free_errors == 1
        assert sink.dropped_freed == 1
        assert runtime.eth_burst_metrics(0)["handles_in_flight"] == 2
        assert runtime.eth_burst_metrics(0)["pool_in_use"] == 2
    finally:
        session.close()


def test_source_validation_and_duplicate_index():
    with pytest.raises(ValueError):
        DpdkBurstSource(SimulatedDpdkRuntime(nb_ports=2), -1, rx_queues=1)
    with pytest.raises(ValueError):
        DpdkBurstSource(SimulatedDpdkRuntime(nb_ports=2), True, rx_queues=1)
    with pytest.raises(ValueError):
        DpdkBurstSource(SimulatedDpdkRuntime(nb_ports=2), 0, rx_queues=0)
    runtime, session = _start()
    try:
        with pytest.raises(ValueError):
            DpdkBurstSource(runtime, 0, rx_queues=2).receive(0)
        with pytest.raises(ValueError):
            DpdkBurstVerdictSink(
                DpdkBurstSource(runtime, 0, rx_queues=2), tx_queues=0
            )
        same = _tcp_frame(7, 80)
        runtime.offer_rx_frame(0, same)
        runtime.offer_rx_frame(0, same)
        source = DpdkBurstSource(runtime, 0, rx_queues=2)
        with pytest.raises(ValueError):
            source.receive(10)
    finally:
        session.close()


def _write_cli_fixtures(tmp_path: Path):
    rules_path = tmp_path / "rules.yaml"
    rules_path.write_text(RULES, encoding="utf-8")
    pcap_path = tmp_path / "sample.pcap"
    pcap_path.write_bytes(
        pcapgen.pcap(
            [(frame.ts_sec, frame.ts_frac, frame.data) for frame in _frames()]
        )
    )
    return rules_path, pcap_path


def _burst_cli_args(rules_path: Path, *extra: str) -> list[str]:
    return [
        "dpdk-burst",
        "--rules",
        str(rules_path),
        "--rx-queues",
        "2",
        "--tx-queues",
        "2",
        "--rx-desc",
        "64",
        "--tx-desc",
        "64",
        "--mbufs",
        "32",
        "--mbuf-cache",
        "0",
        "--rss",
        "--rss-hash",
        "tcp-ipv4,udp-ipv4",
        "--batch-size",
        "2",
        "--ring-capacity",
        "3",
        *extra,
    ]


def test_dpdk_burst_cli_json_text_and_exports(tmp_path, capsys):
    rules_path, pcap_path = _write_cli_fixtures(tmp_path)
    args = _burst_cli_args(rules_path, "--json", str(pcap_path))
    rc = main(args)
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    doc = json.loads(captured.out)
    assert doc["engine"] == "cpu-live"
    assert doc["gpu"] is None
    assert doc["batch_size"] == 2
    assert doc["ring_enqueued"] == 5
    assert doc["source_frames"] == 5
    assert doc["packets"] == 5
    assert doc["passed"] == 3
    assert doc["dropped"] == 2
    assert doc["dpdk_burst_port_id"] == 0
    assert doc["dpdk_burst_frames_received"] == 5
    assert doc["dpdk_burst_enforced_passed"] == 3
    assert doc["dpdk_burst_enforced_dropped"] == 2
    assert doc["dpdk_burst_tx_full_drops"] == 0
    assert doc["dpdk_burst_unmatched_decisions"] == 0
    assert doc["dpdk_burst_frames_in_flight"] == 0
    assert doc["dpdk_burst_handles_in_flight"] == 0
    assert doc["dpdk_burst_peer_tx_consumed"] == 3
    assert doc["dpdk_burst_tx_drained"] == 3
    assert doc["dpdk_burst_rss_steered"] == 4
    assert doc["dpdk_burst_rss_fallbacks"] == 1
    assert doc["dpdk_burst_pool_in_use"] == 0
    assert doc["dpdk_burst_mbuf_size"] == 2176
    assert doc["dpdk_burst_pool_size"] == 32
    assert doc["dpdk_burst_rx_queues"] == 2
    assert doc["dpdk_burst_tx_queues"] == 2
    assert doc["dpdk_burst_rx_desc_size"] == 64
    assert doc["dpdk_burst_tx_desc_size"] == 64
    assert len(doc["decisions"]) == 5

    rc = main(["ingest", "--rules", str(rules_path), "--json", str(pcap_path)])
    ingest_doc = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert sorted(doc["decisions"], key=lambda d: d["index"]) == sorted(
        ingest_doc["decisions"], key=lambda d: d["index"]
    )

    rc = main(_burst_cli_args(rules_path, str(pcap_path)))
    captured = capsys.readouterr()
    assert rc == 0
    assert (
        "DPDK-BURST: port 0: 5 received, 3 transmitted, 2 dropped"
        in captured.out
    )
    assert "Packets: 5 (3 passed, 2 dropped" in captured.out

    prometheus = tmp_path / "metrics.prom"
    rc = main(
        _burst_cli_args(
            rules_path, "--prometheus", str(prometheus), str(pcap_path)
        )
    )
    capsys.readouterr()
    assert rc == 0
    text = prometheus.read_text(encoding="utf-8")
    assert "firebreak_dpdk_burst_enforced_passed_total" in text
    assert "firebreak_dpdk_burst_frames_received_total" in text
    assert 'engine="cpu-live"' in text


def test_dpdk_burst_cli_errors(tmp_path, capsys):
    rules_path, pcap_path = _write_cli_fixtures(tmp_path)
    bad_rules = tmp_path / "bad.yaml"
    bad_rules.write_text("version: 1\n", encoding="utf-8")
    rc = main(_burst_cli_args(bad_rules, str(pcap_path)))
    assert rc == 2
    assert "error:" in capsys.readouterr().err
    rc = main(_burst_cli_args(rules_path, str(tmp_path / "nope.pcap")))
    assert rc == 1
    assert "error:" in capsys.readouterr().err
    bad_pcap = tmp_path / "bad.pcap"
    bad_pcap.write_bytes(b"not a pcap")
    rc = main(_burst_cli_args(rules_path, str(bad_pcap)))
    assert rc == 2
    assert "error:" in capsys.readouterr().err
    rc = main(
        [
            "dpdk-burst",
            "--rules",
            str(rules_path),
            "--rx-desc",
            "96",
            str(pcap_path),
        ]
    )
    assert rc == 2
    assert "power of two" in capsys.readouterr().err
    rc = main(
        _burst_cli_args(
            rules_path,
            "--serve-seconds",
            "1",
            str(pcap_path),
        )
    )
    assert rc == 2
    assert "--serve" in capsys.readouterr().err
    rc = main(
        _burst_cli_args(
            rules_path,
            "--fault",
            "rte_eth_rx_burst:EIO",
            str(pcap_path),
        )
    )
    assert rc == 1
    assert "error:" in capsys.readouterr().err
    big_pcap = tmp_path / "big.pcap"
    big = _raw_frame(b"z" * 3000, 0)
    big_pcap.write_bytes(
        pcapgen.pcap([(big.ts_sec, big.ts_frac, big.data)])
    )
    rc = main(_burst_cli_args(rules_path, str(big_pcap)))
    assert rc == 2
    assert "error:" in capsys.readouterr().err
    rc = main(
        _burst_cli_args(
            rules_path,
            "--mbuf-segments",
            "2",
            "--json",
            str(big_pcap),
        )
    )
    captured = capsys.readouterr()
    assert rc == 0
    doc = json.loads(captured.out)
    assert doc["dpdk_burst_segmented_frames"] == 1
    assert doc["dpdk_burst_frames_received"] == 1
    assert doc["dpdk_burst_mbuf_segments"] == 2
