"""Tests for the multi-queue DPDK pump adapter (firebreak.dpdkadapter)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from firebreak.cli import main
from firebreak.dpdkadapter import DpdkPumpAdapter
from firebreak.dpdkqueue import (
    DpdkQueuePeer,
    DpdkQueuePort,
    DpdkQueueSource,
    DpdkQueueVerdictSink,
    dpdk_queue_metrics,
    pump_dpdk_queues,
)
from firebreak.ingest import IngestLoop
from firebreak.livepath import CpuBatchClassifier, LivePath
from firebreak.pcap import RawFrame
from firebreak.rules import parse_rules_text
from firebreak.telemetry import dpdk_adapter_metrics
from firebreak.xdpaction import ShardedActionShim, ShardedVerdictMap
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

RELOAD_RULES = """
version: 1
default_action: accept
rules:
  - name: block-telnet
    action: drop
    protocol: tcp
    dst_port: 23
  - name: allow-icmp
    action: accept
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


def _frames() -> list[RawFrame]:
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
    return [_raw_frame(frame, index) for index, frame in enumerate(base)]


def _write_cli_fixtures(tmp_path: Path):
    rules_path = tmp_path / "rules.yaml"
    rules_path.write_text(RULES, encoding="utf-8")
    reload_path = tmp_path / "reload.yaml"
    reload_path.write_text(RELOAD_RULES, encoding="utf-8")
    pcap_path = tmp_path / "sample.pcap"
    pcap_path.write_bytes(
        pcapgen.pcap(
            [(frame.ts_sec, frame.ts_frac, frame.data) for frame in _frames()]
        )
    )
    return rules_path, reload_path, pcap_path


def _port(**overrides) -> DpdkQueuePort:
    options = {
        "mbuf_size": 256,
        "pool_size": 8,
        "rx_queues": 2,
        "rx_desc_size": 4,
        "tx_queues": 2,
        "tx_desc_size": 4,
    }
    options.update(overrides)
    return DpdkQueuePort(**options)


def _make_adapter(frames, ruleset, *, batch_size=2, max_polls=None,
                  reloads=None, port_kwargs=None):
    port = _port(**(port_kwargs or {}))
    peer = DpdkQueuePeer(port, frames, capture_tx=True)
    source = DpdkQueueSource(port, peer)
    sink = DpdkQueueVerdictSink(source)
    path = LivePath(CpuBatchClassifier(ruleset), max_inflight_batches=2)
    adapter = DpdkPumpAdapter(
        source,
        sink,
        path,
        batch_size=batch_size,
        max_polls=max_polls,
        reloads=reloads,
    )
    return adapter, source, sink, path, peer, port


def test_adapter_matches_ingest_loop_reference():
    ruleset = parse_rules_text(RULES)
    ref_port = _port()
    ref_peer = DpdkQueuePeer(ref_port, _frames(), capture_tx=True)
    ref_source = DpdkQueueSource(ref_port, ref_peer)
    ref_sink = DpdkQueueVerdictSink(ref_source)
    ref_path = LivePath(
        CpuBatchClassifier(ruleset), max_inflight_batches=2
    )
    ref_loop = IngestLoop(
        ref_source, ref_path, ring_capacity=8, batch_size=2, sink=ref_sink
    )
    ref_decisions = pump_dpdk_queues(ref_loop, ref_source)

    adapter, source, sink, _path, peer, port = _make_adapter(
        _frames(), ruleset, batch_size=3
    )
    decisions = adapter.run()

    assert [d.to_dict() for d in decisions] == [
        d.to_dict() for d in ref_decisions
    ]
    assert peer.captured_tx == ref_peer.captured_tx
    assert len(peer.captured_tx) == 3
    stats = adapter.stats()
    assert stats["dpdk_adapter_frames_received"] == 5
    assert stats["dpdk_adapter_receives"] == 2
    assert stats["dpdk_adapter_batches"] == 2
    assert stats["dpdk_adapter_decisions"] == 5
    assert stats["dpdk_adapter_submit_retries"] == 0
    assert stats["dpdk_adapter_reloads_applied"] == 0
    assert stats["dpdk_adapter_frames_in_flight"] == 0
    assert stats["dpdk_adapter_mbufs_in_use"] == 0
    assert stats["dpdk_adapter_exhausted"] is True
    assert stats["dpdk_adapter_stalled"] is False
    assert stats["dpdk_adapter_tx_drained"] == 2
    doc = adapter.to_dict()
    assert doc["dpdk_adapter_stopped_by"] == "exhausted"
    assert doc["dpdk_adapter_max_polls"] is None
    assert doc["dpdk_adapter_applied_reload_indexes"] == []
    assert sink.transmitted == 3
    assert sink.dropped_freed == 2
    assert source.in_flight == 0
    assert port.pool.in_use == 0


def test_adapter_applies_staged_reload_at_batch_boundary():
    ruleset = parse_rules_text(RULES)
    reload_rules = parse_rules_text(RELOAD_RULES)
    frames = _frames()
    adapter, _source, sink, path, peer, _port_obj = _make_adapter(
        frames,
        ruleset,
        batch_size=2,
        reloads=[(2, reload_rules, "reload.yaml")],
        port_kwargs={"rx_queues": 1, "tx_queues": 1},
    )
    decisions = adapter.run()

    assert [d.index for d in decisions] == [0, 1, 2, 3, 4]
    assert [d.generation for d in decisions] == [1, 1, 2, 2, 2]
    assert [d.rule for d in decisions] == [
        "allow-web",
        None,
        None,
        "allow-icmp",
        None,
    ]
    assert [d.verdict_action for d in decisions] == [
        "accept",
        "drop",
        "accept",
        "accept",
        "accept",
    ]
    assert [d.action for d in decisions] == [
        "pass",
        "drop",
        "pass",
        "pass",
        "drop",
    ]
    assert decisions[4].reason == "unparsed-frame"
    assert peer.captured_tx == [frames[0].data, frames[2].data, frames[3].data]
    metrics = path.metrics()
    assert metrics["policy_generation"] == 2
    assert metrics["policy_reloads"] == 1
    assert metrics["reloads"][0]["source"] == "reload.yaml"
    assert metrics["reloads"][0]["activated_at"] == 1
    assert sink.transmitted == 3
    assert sink.dropped_freed == 2
    assert adapter.stats()["dpdk_adapter_reloads_applied"] == 1
    assert adapter.to_dict()["dpdk_adapter_applied_reload_indexes"] == [2]


def test_adapter_applies_multiple_reloads_in_same_batch():
    ruleset = parse_rules_text(RULES)
    reload_rules = parse_rules_text(RELOAD_RULES)
    adapter, _source, _sink, path, _peer, _port_obj = _make_adapter(
        _frames(),
        ruleset,
        batch_size=2,
        reloads=[
            (1, ruleset, "second.yaml"),
            (0, reload_rules, "first.yaml"),
        ],
        port_kwargs={"rx_queues": 1, "tx_queues": 1},
    )
    decisions = adapter.run()

    assert [d.generation for d in decisions] == [3, 3, 3, 3, 3]
    assert [d.rule for d in decisions] == [
        "allow-web",
        None,
        "dns-mark",
        "log-icmp",
        None,
    ]
    assert adapter.stats()["dpdk_adapter_reloads_applied"] == 2
    assert adapter.to_dict()["dpdk_adapter_applied_reload_indexes"] == [
        0,
        1,
    ]
    assert path.metrics()["policy_generation"] == 3


def test_adapter_multiqueue_reload_uses_highest_received_index():
    ruleset = parse_rules_text(RULES)
    reload_rules = parse_rules_text(RELOAD_RULES)
    adapter, _source, _sink, _path, _peer, _port_obj = _make_adapter(
        _frames(),
        ruleset,
        batch_size=2,
        reloads=[(3, reload_rules, "reload.yaml")],
    )
    decisions = adapter.run()

    assert len(decisions) == 5
    assert {d.index for d in decisions} == {0, 1, 2, 3, 4}
    for decision in decisions:
        if decision.index >= 3:
            assert decision.generation == 2
    assert adapter.stats()["dpdk_adapter_reloads_applied"] == 1
    assert adapter.stats()["dpdk_adapter_mbufs_in_use"] == 0


def test_adapter_backpressure_drains_and_retries_submit():
    class FlakyLivePath(LivePath):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.failed = False

        def submit(self, batch):
            if not self.failed:
                self.failed = True
                self._backpressure_events += 1
                return False
            return super().submit(batch)

    ruleset = parse_rules_text(RULES)
    port = _port()
    peer = DpdkQueuePeer(port, _frames(), capture_tx=True)
    source = DpdkQueueSource(port, peer)
    sink = DpdkQueueVerdictSink(source)
    path = FlakyLivePath(CpuBatchClassifier(ruleset), max_inflight_batches=2)
    adapter = DpdkPumpAdapter(source, sink, path, batch_size=2)
    decisions = adapter.run()

    assert len(decisions) == 5
    assert sorted(d.index for d in decisions) == [0, 1, 2, 3, 4]
    assert adapter.stats()["dpdk_adapter_submit_retries"] == 1
    assert adapter.stats()["dpdk_adapter_decisions"] == 5
    assert path.metrics()["backpressure_events"] == 1
    assert source.in_flight == 0
    assert port.pool.in_use == 0


def test_adapter_max_polls_stops_with_remaining_frames():
    ruleset = parse_rules_text(RULES)
    adapter, source, sink, _path, peer, _port_obj = _make_adapter(
        _frames(), ruleset, batch_size=2, max_polls=1
    )
    decisions = adapter.run()

    assert len(decisions) == 2
    assert adapter.stats()["dpdk_adapter_receives"] == 1
    assert adapter.stats()["dpdk_adapter_frames_received"] == 2
    assert adapter.stats()["dpdk_adapter_exhausted"] is False
    assert adapter.stats()["dpdk_adapter_stalled"] is False
    assert adapter.to_dict()["dpdk_adapter_stopped_by"] == "max_polls"
    assert source.in_flight == 0
    assert peer.delivered == 5
    assert sink.transmitted + sink.dropped_freed == 2


def test_adapter_reports_stall_instead_of_spinning():
    ruleset = parse_rules_text(RULES)
    payload = pcapgen.ethernet(
        pcapgen.ipv4("10.0.0.1", "10.0.0.2", 6, pcapgen.tcp(40000, 80))
    ) + b"x" * 50
    frames = [_raw_frame(payload, 0)]
    adapter, source, sink, _path, peer, _port_obj = _make_adapter(
        frames,
        ruleset,
        port_kwargs={
            "mbuf_size": 64,
            "pool_size": 1,
            "max_segments": 2,
            "rx_queues": 1,
            "tx_queues": 1,
        },
    )
    decisions = adapter.run()

    assert decisions == []
    assert adapter.stats()["dpdk_adapter_receives"] == 1
    assert adapter.stats()["dpdk_adapter_empty_receives"] == 1
    assert adapter.stats()["dpdk_adapter_frames_received"] == 0
    assert adapter.stats()["dpdk_adapter_stalled"] is True
    assert adapter.stats()["dpdk_adapter_exhausted"] is False
    assert adapter.to_dict()["dpdk_adapter_stopped_by"] == "stalled"
    assert peer.frames_pending == 1
    assert peer.rx_nombuf == [1]
    assert source.in_flight == 0
    assert sink.transmitted == 0


def test_adapter_reload_out_of_range_raises_after_draining():
    ruleset = parse_rules_text(RULES)
    reload_rules = parse_rules_text(RELOAD_RULES)
    adapter, source, _sink, _path, _peer, port = _make_adapter(
        _frames(),
        ruleset,
        batch_size=2,
        reloads=[(5, reload_rules, "late.yaml")],
    )
    with pytest.raises(ValueError, match="reload index 5 is out of range"):
        adapter.run()
    assert source.in_flight == 0
    assert port.pool.in_use == 0
    assert adapter.stats()["dpdk_adapter_frames_received"] == 5
    assert adapter.stats()["dpdk_adapter_reloads_applied"] == 0


def test_adapter_constructor_validation_and_single_run():
    ruleset = parse_rules_text(RULES)
    port = _port()
    peer = DpdkQueuePeer(port, _frames())
    source = DpdkQueueSource(port, peer)
    sink = DpdkQueueVerdictSink(source)
    path = LivePath(CpuBatchClassifier(ruleset))

    with pytest.raises(ValueError, match="expected DpdkQueueSource"):
        DpdkPumpAdapter(object(), sink, path)
    with pytest.raises(ValueError, match="expected DpdkQueueVerdictSink"):
        DpdkPumpAdapter(source, object(), path)
    with pytest.raises(ValueError, match="expected LivePath"):
        DpdkPumpAdapter(source, sink, object())
    other_source = DpdkQueueSource(_port(), DpdkQueuePeer(_port(), []))
    with pytest.raises(ValueError, match="sink must wrap the source"):
        DpdkPumpAdapter(other_source, sink, path)
    with pytest.raises(ValueError, match="batch_size"):
        DpdkPumpAdapter(source, sink, path, batch_size=0)
    with pytest.raises(ValueError, match="max_polls"):
        DpdkPumpAdapter(source, sink, path, max_polls=0)
    with pytest.raises(ValueError, match="reload index"):
        DpdkPumpAdapter(
            source, sink, path, reloads=[(-1, ruleset, "bad.yaml")]
        )
    with pytest.raises(ValueError, match="each reload must be"):
        DpdkPumpAdapter(source, sink, path, reloads=[(0, ruleset)])

    adapter = DpdkPumpAdapter(source, sink, path)
    adapter.run()
    with pytest.raises(RuntimeError, match="only be called once"):
        adapter.run()


def test_adapter_with_sharded_verdict_map_matches_plain_sink():
    ruleset = parse_rules_text(RULES)
    plain, _source, _sink, _path, _peer, _port_obj = _make_adapter(
        _frames(), ruleset
    )
    plain_decisions = plain.run()

    port = _port()
    peer = DpdkQueuePeer(port, _frames(), capture_tx=True)
    source = DpdkQueueSource(port, peer)
    sharded = ShardedVerdictMap(port.rx_queues, 8)
    sink = DpdkQueueVerdictSink(
        source, verdict_map=sharded, shim=ShardedActionShim(sharded)
    )
    path = LivePath(CpuBatchClassifier(ruleset), max_inflight_batches=2)
    adapter = DpdkPumpAdapter(source, sink, path, batch_size=2)
    decisions = adapter.run()

    assert [d.to_dict() for d in decisions] == [
        d.to_dict() for d in plain_decisions
    ]
    metrics = dpdk_queue_metrics(port, peer, source, sink)
    assert metrics["dpdk_mq_verdict_published"] == 5
    assert metrics["dpdk_mq_verdict_fail_closed_drops"] == 0
    assert len(peer.captured_tx) == 3
    assert port.pool.in_use == 0


def test_dpdk_adapter_cli_text_and_json(tmp_path, capsys):
    rules_path, _reload_path, pcap_path = _write_cli_fixtures(tmp_path)
    common = [
        "--rules", str(rules_path), "--batch-size", "2",
        "--mbuf-size", "256", "--pool-size", "8",
        "--rx-queues", "2", "--tx-queues", "2",
        "--rx-desc-size", "4", "--tx-desc-size", "4",
    ]
    rc = main(["dpdk-adapter", *common, str(pcap_path)])
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    lines = captured.out.splitlines()
    decision_lines = [
        line for line in lines if line and line.split()[0].isdigit()
    ]
    assert {
        (int(line.split()[0]), line.split()[1]) for line in decision_lines
    } == {(0, "pass"), (1, "drop"), (2, "pass"), (3, "pass"),
          (4, "drop")}
    assert any(
        line.startswith("Packets: 5 (3 passed, 2 dropped") for line in lines
    )
    assert any(
        line.startswith(
            "Adapter: 5 frames received, 3 receives, 3 batches, "
            "0 backpressure retries, 0 reloads applied, 0 in flight, "
            "stopped exhausted"
        )
        for line in lines
    )
    assert any(
        line.startswith(
            "DPDK-MQ: 5 received, 3 transmitted, 2 dropped, "
            "0 tx-full drops, 0 of 8 x 256-byte mbufs in use, "
            "2 RX / 2 TX queues, 1 RSS fallbacks"
        )
        for line in lines
    )

    rc = main(["dpdk-adapter", *common, "--json", str(pcap_path)])
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    doc = json.loads(captured.out)
    assert doc["engine"] == "cpu-live"
    assert doc["batch_size"] == 2
    assert doc["max_polls"] is None
    assert doc["packets"] == 5
    assert doc["passed"] == 3
    assert doc["dropped"] == 2
    assert doc["dpdk_mq_frames_received"] == 5
    assert doc["dpdk_mq_enforced_passed"] == 3
    assert doc["dpdk_mq_enforced_dropped"] == 2
    assert doc["dpdk_mq_mbufs_in_use"] == 0
    adapter_doc = doc["adapter"]
    assert adapter_doc["dpdk_adapter_frames_received"] == 5
    assert adapter_doc["dpdk_adapter_receives"] == 3
    assert adapter_doc["dpdk_adapter_batches"] == 3
    assert adapter_doc["dpdk_adapter_submit_retries"] == 0
    assert adapter_doc["dpdk_adapter_reloads_applied"] == 0
    assert adapter_doc["dpdk_adapter_decisions"] == 5
    assert adapter_doc["dpdk_adapter_exhausted"] is True
    assert adapter_doc["dpdk_adapter_stalled"] is False
    assert adapter_doc["dpdk_adapter_stopped_by"] == "exhausted"
    assert adapter_doc["dpdk_adapter_max_polls"] is None
    assert len(doc["decisions"]) == 5
    assert len(doc["queues"]["rx"]) == 2
    assert len(doc["queues"]["tx"]) == 2


def test_dpdk_adapter_cli_reload_and_max_polls(tmp_path, capsys):
    rules_path, reload_path, pcap_path = _write_cli_fixtures(tmp_path)
    rc = main(
        [
            "dpdk-adapter", "--rules", str(rules_path),
            "--batch-size", "2", "--rx-queues", "1", "--tx-queues", "1",
            "--mbuf-size", "256", "--pool-size", "8",
            "--rx-desc-size", "4", "--tx-desc-size", "4",
            "--reload", f"2={reload_path}", "--json", str(pcap_path),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    doc = json.loads(captured.out)
    by_index = {d["index"]: d for d in doc["decisions"]}
    assert by_index[0]["generation"] == 1
    assert by_index[1]["generation"] == 1
    assert by_index[2]["generation"] == 2
    assert by_index[3]["generation"] == 2
    assert by_index[4]["generation"] == 2
    assert doc["policy_reloads"] == 1
    assert doc["adapter"]["dpdk_adapter_reloads_applied"] == 1
    assert doc["adapter"]["dpdk_adapter_applied_reload_indexes"] == [2]

    rc = main(
        [
            "dpdk-adapter", "--rules", str(rules_path),
            "--batch-size", "2", "--max-polls", "1",
            "--mbuf-size", "256", "--pool-size", "8",
            "--rx-desc-size", "4", "--tx-desc-size", "4",
            "--json", str(pcap_path),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    doc = json.loads(captured.out)
    assert len(doc["decisions"]) == 2
    assert doc["adapter"]["dpdk_adapter_stopped_by"] == "max_polls"
    assert doc["adapter"]["dpdk_adapter_exhausted"] is False


def test_dpdk_adapter_cli_sharded_and_prometheus(tmp_path, capsys):
    rules_path, _reload_path, pcap_path = _write_cli_fixtures(tmp_path)
    prom_path = tmp_path / "adapter.prom"
    rc = main(
        [
            "dpdk-adapter", "--rules", str(rules_path),
            "--batch-size", "2", "--verdict-map-slots", "8",
            "--mbuf-size", "256", "--pool-size", "8",
            "--rx-desc-size", "4", "--tx-desc-size", "4",
            "--prometheus", str(prom_path), str(pcap_path),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    assert any(
        line.startswith("Sharded verdict map: 2 shards x 8 slots, 5 ")
        for line in captured.out.splitlines()
    )
    text = prom_path.read_text(encoding="utf-8")
    assert "firebreak_dpdk_adapter_receives_total" in text
    assert "firebreak_dpdk_adapter_frames_received_total" in text
    assert "firebreak_dpdk_adapter_exhausted" in text
    assert "firebreak_dpdk_mq_verdict_published_total" in text


def test_dpdk_adapter_cli_error_paths(tmp_path, capsys):
    rules_path, reload_path, pcap_path = _write_cli_fixtures(tmp_path)
    base = [
        "--rules", str(rules_path), "--mbuf-size", "256",
        "--pool-size", "8", "--rx-desc-size", "4",
        "--tx-desc-size", "4",
    ]
    rc = main(
        [
            "dpdk-adapter", *base,
            "--reload", f"5={reload_path}", str(pcap_path),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 2
    assert "reload index 5 is out of range for 5 packets" in captured.err

    rc = main(
        [
            "dpdk-adapter", "--rules", str(rules_path),
            "--rx-desc-size", "3", "--mbuf-size", "256",
            "--pool-size", "8", "--tx-desc-size", "4",
            str(pcap_path),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 2
    assert captured.err.startswith("error: ")

    rc = main(
        [
            "dpdk-adapter", *base, "--batch-size", "2",
            "--rx-queues", "1", "--tx-queues", "1",
            "--max-polls", "1", "--reload", f"4={reload_path}",
            str(pcap_path),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 2
    assert "reload index 4 is out of range for 2 received frames" in (
        captured.err
    )

    rc = main(["dpdk-adapter", *base, "--serve-seconds", "1", str(pcap_path)])
    captured = capsys.readouterr()
    assert rc == 2


def test_dpdk_adapter_metrics_family_validation():
    ruleset = parse_rules_text(RULES)
    adapter, _source, _sink, _path, _peer, _port = _make_adapter(
        _frames(), ruleset
    )
    adapter.run()
    samples = dpdk_adapter_metrics(
        adapter.stats(), engine="cpu-test", include_build_info=False
    )
    names = {sample.name for sample in samples}
    assert "firebreak_dpdk_adapter_receives_total" in names
    assert "firebreak_dpdk_adapter_exhausted" in names
    assert all(
        sample.labels == (("engine", "cpu-test"),) for sample in samples
    )
    bad = dict(adapter.stats())
    bad.pop("dpdk_adapter_receives")
    with pytest.raises(ValueError, match="DPDK adapter"):
        dpdk_adapter_metrics(bad)
    bad = dict(adapter.stats())
    bad["dpdk_adapter_exhausted"] = 1
    with pytest.raises(ValueError, match="must be a boolean"):
        dpdk_adapter_metrics(bad)
