"""Tests for the AF_XDP pump adapter wired to the ingest contract (CPU)."""

from __future__ import annotations

import pytest

from firebreak.ingest import IngestLoop
from firebreak.livepath import (
    CpuBatchClassifier,
    LiveDecision,
    LivePath,
)
from firebreak.pcap import RawFrame
from firebreak.rules import parse_rules_text
from firebreak.xdp import (
    XdpPeer,
    XdpSocket,
    XdpSource,
    XdpVerdictSink,
    pump_xdp,
)
from firebreak.xdpaction import (
    VerdictShimPath,
    XdpAction,
    XdpActionShim,
    XdpVerdictEntry,
    XdpVerdictMap,
)
from firebreak.xdpadapter import (
    XdpAdapterError,
    XdpPumpSink,
    XdpPumpSource,
    run_xdp_adapter,
)
from firebreak.xdpabi import XDP_COPY, XDP_USE_SG
from firebreak.xdpexec import XdpExecError, execute_xdp_socket
from firebreak.xdpio import POLLERR
from firebreak.xdppump import XdpRingPump
from tests.test_xdppump import (
    RELOAD_RULES,
    RULES,
    FakeRingKernel,
    make_plan,
    sample_payloads,
)


def raw_frames(payloads):
    return [
        RawFrame(
            index=index,
            ts_sec=1700000000,
            ts_frac=index + 1,
            ts_resolution=1_000_000,
            orig_len=len(payload),
            data=payload,
        )
        for index, payload in enumerate(payloads)
    ]


def make_adapter(
    payloads=(),
    *,
    auto_service=True,
    idle_polls=1,
    poll_timeout_ms=0,
    verdict_path=None,
    segment_bytes=None,
    **plan_overrides,
):
    options = {
        "chunk_size": 2048,
        "chunk_count": 8,
        "rx_ring_size": 4,
        "tx_ring_size": 4,
    }
    options.update(plan_overrides)
    if segment_bytes is not None:
        options.setdefault("bind_flags", XDP_COPY | XDP_USE_SG)
    plan = make_plan(**options)
    kernel = FakeRingKernel(
        plan, payloads, segment_bytes=segment_bytes
    )
    kernel.auto_service = auto_service
    session = execute_xdp_socket(plan, syscall=kernel)
    pump = XdpRingPump(session)
    source = XdpPumpSource(
        pump, idle_polls=idle_polls, poll_timeout_ms=poll_timeout_ms
    )
    sink = XdpPumpSink(source, verdict_path=verdict_path)
    return source, sink, pump, kernel, session


def run_model(payloads, ruleset, *, batch_size=2):
    socket = XdpSocket(
        chunk_size=2048,
        chunk_count=8,
        rx_ring_size=4,
        tx_ring_size=4,
    )
    peer = XdpPeer(socket, raw_frames(payloads), capture_tx=True)
    source = XdpSource(socket, peer)
    sink = XdpVerdictSink(source)
    path = LivePath(CpuBatchClassifier(ruleset), max_inflight_batches=2)
    loop = IngestLoop(source, path, batch_size=batch_size, sink=sink)
    decisions = pump_xdp(loop, source)
    return decisions, peer.captured_tx


def test_adapter_loop_matches_xdp_model_reference():
    payloads = sample_payloads()
    ruleset = parse_rules_text(RULES)
    model_decisions, model_tx = run_model(payloads, ruleset)

    source, sink, pump, kernel, _session = make_adapter(payloads)
    path = LivePath(CpuBatchClassifier(ruleset), max_inflight_batches=2)
    decisions = run_xdp_adapter(
        source, sink, path, batch_size=4, max_polls=50
    )

    assert [d.to_dict() for d in decisions] == [
        d.to_dict() for d in model_decisions
    ]
    assert [d.action for d in decisions] == [
        "pass",
        "drop",
        "pass",
        "pass",
        "drop",
    ]
    assert [d.index for d in decisions] == [0, 1, 2, 3, 4]
    assert [d.log for d in decisions] == [
        False,
        False,
        False,
        True,
        True,
    ]
    assert decisions[4].reason == "unparsed-frame"
    assert [d.mark for d in decisions] == [
        False,
        False,
        True,
        False,
        False,
    ]
    assert kernel.captured_tx == model_tx
    assert kernel.captured_tx == [payloads[0], payloads[2], payloads[3]]

    assert sink.metrics() == {
        "adapter_transmitted": 3,
        "adapter_dropped_freed": 2,
        "adapter_tx_full_drops": 0,
        "adapter_unmatched_decisions": 0,
        "adapter_segmented_frames": 0,
        "adapter_logged": 2,
        "adapter_marked": 1,
        "adapter_verdict_map_slots": 0,
        "adapter_verdict_map_overwrites": 0,
        "adapter_verdict_published": 0,
        "adapter_verdict_invalid_decisions": 0,
        "adapter_verdict_fail_closed_drops": 0,
        "adapter_verdict_missing_verdicts": 0,
        "adapter_verdict_stale_verdicts": 0,
        "adapter_verdict_mismatched_verdicts": 0,
        "adapter_verdict_invalid_actions": 0,
    }
    stats = source.stats()
    assert stats["frames_received"] == 5
    assert stats["receives"] == 3
    assert stats["empty_receives"] == 1
    assert stats["in_flight"] == 0
    assert stats["exhausted"] is True
    assert pump.rx_consumed == 5
    assert pump.tx_submitted == 3
    assert pump.completions_recycled == 3
    assert pump.chunks_freed == 2
    # the final idle receive re-posted free chunks on the FILL ring
    assert pump.owned_chunks == pump.fill.available == 4
    assert pump.free_chunks == 4
    assert path.metrics()["passed"] == 3
    assert path.metrics()["dropped"] == 2
    assert path.metrics()["fault_batches"] == 0


def test_source_exhausts_after_idle_polls():
    source, _sink, _pump, kernel, _session = make_adapter(
        (), idle_polls=2
    )
    assert source.receive(4) == []
    assert source.exhausted is False
    assert source.stats()["idle_streak"] == 1
    assert source.receive(4) == []
    assert source.exhausted is True
    assert source.stats()["idle_streak"] == 2
    assert source.stats()["empty_receives"] == 2
    assert source.poll_ready == 0
    polls = kernel.polls
    assert polls == 2
    # further receives short-circuit without polling the socket again
    assert source.receive(4) == []
    assert kernel.polls == polls
    assert source.stats()["receives"] == 2


def test_live_source_never_exhausts_without_closing():
    payloads = sample_payloads()[:1]
    ruleset = parse_rules_text(RULES)
    source, sink, pump, kernel, session = make_adapter(
        payloads, idle_polls=None
    )
    path = LivePath(CpuBatchClassifier(ruleset), max_inflight_batches=2)
    decisions = run_xdp_adapter(
        source, sink, path, batch_size=4, max_polls=5
    )
    assert [d.action for d in decisions] == ["pass"]
    assert source.exhausted is False
    assert source.stats()["receives"] == 5
    assert source.stats()["empty_receives"] == 4
    assert kernel.polls == 5
    assert kernel.captured_tx == payloads
    session.close()
    assert source.exhausted is True
    assert source.receive(4) == []


def test_closed_session_is_exhausted_and_returns_no_frames():
    payloads = sample_payloads()
    ruleset = parse_rules_text(RULES)
    source, sink, _pump, _kernel, session = make_adapter(payloads)
    session.close()
    assert source.exhausted is True
    assert source.receive(4) == []
    path = LivePath(CpuBatchClassifier(ruleset))
    assert run_xdp_adapter(source, sink, path) == []
    assert source.stats()["receives"] == 0


class ErrorPollKernel(FakeRingKernel):
    def poll(self, fd, events, timeout_ms):
        self.polls += 1
        return POLLERR


def test_poll_error_flags_raise_adapter_error():
    plan = make_plan(
        chunk_size=2048,
        chunk_count=8,
        rx_ring_size=4,
        tx_ring_size=4,
    )
    kernel = ErrorPollKernel(plan, sample_payloads())
    session = execute_xdp_socket(plan, syscall=kernel)
    pump = XdpRingPump(session)
    source = XdpPumpSource(pump, idle_polls=1)
    with pytest.raises(XdpAdapterError) as excinfo:
        source.receive(4)
    assert "POLLERR" in str(excinfo.value)
    assert isinstance(excinfo.value, XdpExecError)
    assert source.exhausted is False
    assert source.frames_received == 0


def test_sink_tx_full_fails_closed_and_releases_chunk():
    payloads = [sample_payloads()[0], sample_payloads()[2], sample_payloads()[3]]
    source, sink, pump, kernel, _session = make_adapter(
        payloads,
        tx_ring_size=1,
        idle_polls=1,
    )
    frames = source.receive(4)
    assert [frame.index for frame in frames] == [0, 1, 2]
    # the kernel stops draining TX from here on, so the TX ring fills
    kernel.auto_service = False
    for index in (0, 1, 2):
        sink.emit(LiveDecision(index=index, action="pass"))
    assert sink.transmitted == 1
    assert sink.tx_full_drops == 2
    assert sink.dropped_freed == 0
    assert pump.tx_submitted == 1
    assert pump.chunks_freed == 2
    assert source.in_flight == 0
    assert pump.free_chunks == 6
    assert pump.owned_chunks == 2
    # the kernel eventually consumes the queued TX descriptor
    kernel.service()
    assert kernel.captured_tx == [payloads[0]]
    assert pump.recycle_completions() == 1
    assert pump.free_chunks == 7
    assert pump.owned_chunks == 1


class FlakyTxPump(XdpRingPump):
    """Pump whose TX ring refuses the first transmit of a chunk."""

    def __init__(self, session):
        super().__init__(session)
        self.refuse = 0

    def transmit(self, addr, length, options=0):
        if self.refuse > 0:
            self.refuse -= 1
            return False
        return super().transmit(addr, length, options)


def test_sink_recycles_completions_and_retries_once():
    payloads = sample_payloads()
    plan = make_plan(
        chunk_size=2048,
        chunk_count=8,
        rx_ring_size=4,
        tx_ring_size=4,
    )
    kernel = FakeRingKernel(plan, payloads)
    session = execute_xdp_socket(plan, syscall=kernel)
    pump = FlakyTxPump(session)
    source = XdpPumpSource(pump, idle_polls=1)
    sink = XdpPumpSink(source)
    frames = source.receive(4)
    assert [frame.index for frame in frames] == [0, 1, 2, 3]
    pump.refuse = 1
    sink.emit(LiveDecision(index=0, action="pass"))
    assert sink.transmitted == 1
    assert sink.tx_full_drops == 0
    assert pump.tx_submitted == 1
    assert kernel.captured_tx == [payloads[0]]


def test_sink_ignores_unmatched_decisions():
    payloads = sample_payloads()[:1]
    source, sink, pump, _kernel, _session = make_adapter(payloads)
    frames = source.receive(4)
    assert [frame.index for frame in frames] == [0]
    sink.emit(LiveDecision(index=7, action="pass"))
    sink.emit(LiveDecision(index=0, action="pass"))
    # a duplicate decision for an already-applied frame is unmatched too
    sink.emit(LiveDecision(index=0, action="drop"))
    assert sink.unmatched_decisions == 2
    assert sink.transmitted == 1
    assert sink.dropped_freed == 0
    assert pump.tx_submitted == 1
    assert source.in_flight == 0


def test_adapter_loop_fails_closed_on_classifier_fault():
    class FaultyClassifier:
        engine = "cpu-live"
        generation = 1

        def classify_batch(self, frames):
            raise RuntimeError("classifier exploded")

    payloads = sample_payloads()[:3]
    source, sink, pump, kernel, _session = make_adapter(payloads)
    path = LivePath(FaultyClassifier(), max_inflight_batches=2)
    decisions = run_xdp_adapter(
        source, sink, path, batch_size=4, max_polls=50
    )
    assert [d.action for d in decisions] == ["drop", "drop", "drop"]
    assert all(d.reason == "fault" for d in decisions)
    assert kernel.captured_tx == []
    assert sink.dropped_freed == 3
    assert sink.transmitted == 0
    assert pump.chunks_freed == 3
    assert pump.tx_submitted == 0
    assert source.in_flight == 0
    assert path.metrics()["fault_packets"] == 3
    assert path.metrics()["dropped"] == 3


def test_run_retries_submit_after_live_path_backpressure():
    payloads = sample_payloads()[:2]
    ruleset = parse_rules_text(RULES)
    source, sink, _pump, kernel, _session = make_adapter(payloads)
    path = LivePath(
        CpuBatchClassifier(ruleset), max_inflight_batches=1
    )
    # occupy the only in-flight slot so the first submit backpressures
    queued = path.submit([
        RawFrame(
            index=99,
            ts_sec=1700000000,
            ts_frac=1,
            ts_resolution=1_000_000,
            orig_len=len(payloads[0]),
            data=payloads[0],
        )
    ])
    assert queued is True
    decisions = run_xdp_adapter(
        source, sink, path, batch_size=4, max_polls=50
    )
    assert path.metrics()["backpressure_events"] == 1
    assert [d.index for d in decisions] == [99, 0, 1]
    assert [d.action for d in decisions] == ["pass", "pass", "drop"]
    # the pre-queued frame 99 is not in flight on the source
    assert sink.unmatched_decisions == 1
    assert sink.transmitted == 1
    assert sink.dropped_freed == 1
    assert kernel.captured_tx == [payloads[0]]
    assert source.in_flight == 0


def test_adapter_argument_validation():
    source, sink, pump, _kernel, _session = make_adapter(sample_payloads()[:1])
    ruleset = parse_rules_text(RULES)
    path = LivePath(CpuBatchClassifier(ruleset))
    with pytest.raises(ValueError):
        XdpPumpSource("not-a-pump")
    with pytest.raises(ValueError):
        XdpPumpSource(pump, poll_timeout_ms=-2)
    with pytest.raises(ValueError):
        XdpPumpSource(pump, poll_timeout_ms=True)
    with pytest.raises(ValueError):
        XdpPumpSource(pump, poll_events=POLLERR)
    with pytest.raises(ValueError):
        XdpPumpSource(pump, idle_polls=0)
    with pytest.raises(ValueError):
        XdpPumpSource(pump, ts_sec=-1)
    with pytest.raises(ValueError):
        XdpPumpSource(pump, ts_resolution=0)
    with pytest.raises(ValueError):
        XdpPumpSink("not-a-source")
    with pytest.raises(ValueError):
        source.receive(0)
    with pytest.raises(ValueError):
        run_xdp_adapter(source, sink, path, batch_size=0)
    with pytest.raises(ValueError):
        run_xdp_adapter(source, sink, path, max_polls=0)
    with pytest.raises(ValueError):
        run_xdp_adapter(source, sink, "not-a-path")
    other_source = XdpPumpSource(pump, idle_polls=1)
    with pytest.raises(ValueError):
        run_xdp_adapter(
            source, XdpPumpSink(other_source), path
        )
    assert source.exhausted is False
    assert sink.metrics()["adapter_transmitted"] == 0


def _run_shimmed_adapter(payloads, *, verdict_path=None):
    ruleset = parse_rules_text(RULES)
    source, sink, pump, kernel, _session = make_adapter(
        payloads, verdict_path=verdict_path
    )
    path = LivePath(CpuBatchClassifier(ruleset), max_inflight_batches=2)
    decisions = run_xdp_adapter(
        source, sink, path, batch_size=4, max_polls=50
    )
    return decisions, sink, pump, kernel, source


def test_adapter_verdict_path_matches_direct_enforcement():
    payloads = sample_payloads()
    direct = _run_shimmed_adapter(payloads)
    shimmed = _run_shimmed_adapter(
        payloads, verdict_path=VerdictShimPath(slots=64)
    )
    assert [d.to_dict() for d in shimmed[0]] == [
        d.to_dict() for d in direct[0]
    ]
    assert shimmed[3].captured_tx == direct[3].captured_tx
    direct_metrics, shim_metrics = direct[1].metrics(), shimmed[1].metrics()
    for key in (
        "adapter_transmitted",
        "adapter_dropped_freed",
        "adapter_tx_full_drops",
        "adapter_unmatched_decisions",
        "adapter_logged",
        "adapter_marked",
    ):
        assert shim_metrics[key] == direct_metrics[key], key
    assert direct_metrics["adapter_verdict_map_slots"] == 0
    assert direct_metrics["adapter_verdict_published"] == 0
    assert shim_metrics["adapter_verdict_map_slots"] == 64
    assert shim_metrics["adapter_verdict_published"] == 5
    assert shim_metrics["adapter_verdict_map_overwrites"] == 0
    assert shim_metrics["adapter_verdict_invalid_decisions"] == 0
    assert shim_metrics["adapter_verdict_fail_closed_drops"] == 0
    assert shimmed[1].verdict_path.stats()["published"] == 5
    assert shimmed[2].free_chunks == direct[2].free_chunks
    assert shimmed[4].in_flight == 0


def test_adapter_verdict_path_small_map_overwrites_are_harmless():
    payloads = sample_payloads()
    direct = _run_shimmed_adapter(payloads)
    shimmed = _run_shimmed_adapter(
        payloads, verdict_path=VerdictShimPath(slots=2)
    )
    metrics = shimmed[1].metrics()
    assert shimmed[3].captured_tx == direct[3].captured_tx
    assert metrics["adapter_transmitted"] == direct[1].metrics()[
        "adapter_transmitted"
    ]
    assert metrics["adapter_dropped_freed"] == direct[1].metrics()[
        "adapter_dropped_freed"
    ]
    assert metrics["adapter_verdict_map_slots"] == 2
    assert metrics["adapter_verdict_published"] == 5
    assert metrics["adapter_verdict_map_overwrites"] == 3
    assert metrics["adapter_verdict_mismatched_verdicts"] == 0
    assert metrics["adapter_verdict_fail_closed_drops"] == 0


@pytest.mark.parametrize(
    "entry,expected_key",
    [
        (None, "adapter_verdict_missing_verdicts"),
        (
            XdpVerdictEntry(
                action=int(XdpAction.PASS), frame=0, generation=9
            ),
            "adapter_verdict_stale_verdicts",
        ),
        (
            XdpVerdictEntry(
                action=int(XdpAction.PASS), frame=4, generation=0
            ),
            "adapter_verdict_mismatched_verdicts",
        ),
        (
            XdpVerdictEntry(
                action=int(XdpAction.TX), frame=0, generation=0
            ),
            "adapter_verdict_invalid_actions",
        ),
    ],
)
def test_adapter_verdict_path_fails_closed_on_shim_result(
    entry, expected_key
):
    payloads = sample_payloads()[:1]
    publish_map = XdpVerdictMap(4)
    shim_map = XdpVerdictMap(4)
    if entry is not None:
        shim_map.put(entry)
    verdict_path = VerdictShimPath(
        verdict_map=publish_map, shim=XdpActionShim(shim_map)
    )
    source, sink, pump, kernel, _session = make_adapter(
        payloads, verdict_path=verdict_path
    )
    frames = source.receive(4)
    assert [frame.index for frame in frames] == [0]
    sink.emit(LiveDecision(index=0, action="pass", mark=True))
    metrics = sink.metrics()
    assert sink.transmitted == 0
    assert sink.dropped_freed == 1
    assert sink.logged == 1
    assert sink.marked == 0
    assert metrics["adapter_verdict_fail_closed_drops"] == 1
    assert metrics[expected_key] == 1
    assert metrics["adapter_verdict_published"] == 1
    assert source.in_flight == 0
    assert pump.chunks_freed == 1
    assert kernel.captured_tx == []


def test_adapter_verdict_path_invalid_decision_is_published_fail_closed():
    source, sink, pump, kernel, _session = make_adapter(
        sample_payloads()[:1], verdict_path=VerdictShimPath(slots=4)
    )
    frames = source.receive(4)
    assert [frame.index for frame in frames] == [0]
    sink.emit(LiveDecision(index=0, action="allow", verdict_action=None))
    metrics = sink.metrics()
    assert sink.transmitted == 0
    assert sink.dropped_freed == 1
    assert sink.logged == 1
    assert sink.marked == 0
    assert metrics["adapter_verdict_invalid_decisions"] == 1
    assert metrics["adapter_verdict_published"] == 1
    assert metrics["adapter_verdict_fail_closed_drops"] == 0
    assert source.in_flight == 0
    assert pump.chunks_freed == 1
    assert kernel.captured_tx == []


def test_adapter_verdict_path_unmatched_decision_not_published():
    _source, sink, _pump, _kernel, _session = make_adapter(
        (), verdict_path=VerdictShimPath(slots=8)
    )
    sink.emit(LiveDecision(index=7, action="drop"))
    metrics = sink.metrics()
    assert sink.unmatched_decisions == 1
    assert metrics["adapter_verdict_map_slots"] == 8
    assert metrics["adapter_verdict_published"] == 0
    assert sink.verdict_path.shim.applied == 0


def test_adapter_verdict_path_stamps_producing_generation():
    payloads = sample_payloads()[:1]
    verdict_path = VerdictShimPath(slots=8, generation=0)
    source, sink, _pump, kernel, _session = make_adapter(
        payloads, verdict_path=verdict_path
    )
    frames = source.receive(4)
    assert [frame.index for frame in frames] == [0]
    sink.emit(LiveDecision(index=0, action="pass", generation=3))
    entry = verdict_path.verdict_map.get(0)
    assert entry is not None
    assert entry.frame == 0
    assert entry.generation == 3
    assert entry.action == int(XdpAction.PASS)
    assert verdict_path.stats()["fail_closed_drops"] == 0
    assert verdict_path.stats()["stale_verdicts"] == 0
    assert sink.transmitted == 1
    assert kernel.captured_tx == payloads


def test_adapter_verdict_path_follows_live_policy_reload():
    payloads = sample_payloads()
    ruleset = parse_rules_text(RULES)
    verdict_path = VerdictShimPath(slots=64)
    source, sink, _pump, _kernel, _session = make_adapter(
        payloads, verdict_path=verdict_path
    )
    path = LivePath(CpuBatchClassifier(ruleset), max_inflight_batches=2)
    old_generation = path.metrics()["policy_generation"]
    first = source.receive(2)
    assert [frame.index for frame in first] == [0, 1]
    first_decisions = path.process_batch(first)
    for decision in first_decisions:
        assert decision.generation == old_generation
        sink.emit(decision)
    path.stage(ruleset, source="reload")
    snapshot = path.activate()
    assert snapshot is not None
    assert snapshot.generation == old_generation + 1
    rest = source.receive(4)
    assert [frame.index for frame in rest] == [2, 3, 4]
    for decision in path.process_batch(rest):
        assert decision.generation == snapshot.generation
        sink.emit(decision)
    assert verdict_path.verdict_map.get(0).generation == old_generation
    assert verdict_path.verdict_map.get(1).generation == old_generation
    for index in (2, 3, 4):
        assert verdict_path.verdict_map.get(index).generation == (
            snapshot.generation
        )
    metrics = sink.metrics()
    assert metrics["adapter_verdict_published"] == 5
    assert metrics["adapter_verdict_map_slots"] == 64
    assert metrics["adapter_verdict_fail_closed_drops"] == 0
    assert metrics["adapter_verdict_stale_verdicts"] == 0
    assert sink.transmitted == 3
    assert sink.dropped_freed == 2


def test_run_xdp_adapter_applies_staged_reload_at_batch_boundary():
    payloads = sample_payloads()
    first_rules = parse_rules_text(RULES)
    reload_rules = parse_rules_text(RELOAD_RULES)
    source, sink, _pump, kernel, _session = make_adapter(payloads)
    path = LivePath(CpuBatchClassifier(first_rules), max_inflight_batches=2)
    decisions = run_xdp_adapter(
        source,
        sink,
        path,
        batch_size=2,
        max_polls=50,
        reloads=[(2, reload_rules, "reload.yaml")],
    )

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
    assert [d.log for d in decisions] == [False, False, False, False, True]
    assert [d.mark for d in decisions] == [False, False, False, False, False]
    assert decisions[4].reason == "unparsed-frame"
    assert kernel.captured_tx == [payloads[0], payloads[2], payloads[3]]

    metrics = path.metrics()
    assert metrics["policy_generation"] == 2
    assert metrics["policy_reloads"] == 1
    assert metrics["policy_rollbacks"] == 0
    assert metrics["staged_policy"] == 0
    assert metrics["reloads"] == [
        {
            "generation": 2,
            "previous_generation": 1,
            "rule_count": 2,
            "default_action": "accept",
            "source": "reload.yaml",
            "activated_at": 1,
        }
    ]
    assert sink.transmitted == 3
    assert sink.dropped_freed == 2
    assert sink.logged == 1
    assert sink.marked == 0
    assert source.in_flight == 0


def test_run_xdp_adapter_reload_before_first_frame_applies_to_all():
    payloads = sample_payloads()
    first_rules = parse_rules_text(RULES)
    reload_rules = parse_rules_text(RELOAD_RULES)
    source, sink, _pump, kernel, _session = make_adapter(payloads)
    path = LivePath(CpuBatchClassifier(first_rules), max_inflight_batches=2)
    decisions = run_xdp_adapter(
        source,
        sink,
        path,
        batch_size=2,
        max_polls=50,
        reloads=[(0, reload_rules, "reload.yaml")],
    )

    assert [d.generation for d in decisions] == [2, 2, 2, 2, 2]
    assert [d.rule for d in decisions] == [
        None,
        "block-telnet",
        None,
        "allow-icmp",
        None,
    ]
    assert [d.action for d in decisions] == [
        "pass",
        "drop",
        "pass",
        "pass",
        "drop",
    ]
    assert [d.mark for d in decisions] == [False, False, False, False, False]
    assert [d.log for d in decisions] == [False, False, False, False, True]
    assert kernel.captured_tx == [payloads[0], payloads[2], payloads[3]]
    metrics = path.metrics()
    assert metrics["policy_generation"] == 2
    assert metrics["policy_reloads"] == 1
    assert metrics["reloads"][0]["activated_at"] == 0
    assert sink.transmitted == 3
    assert sink.dropped_freed == 2
    assert sink.logged == 1
    assert sink.marked == 0


def test_run_xdp_adapter_applies_multiple_reloads_in_same_batch():
    payloads = sample_payloads()
    first_rules = parse_rules_text(RULES)
    reload_rules = parse_rules_text(RELOAD_RULES)
    source, sink, _pump, _kernel, _session = make_adapter(payloads)
    path = LivePath(CpuBatchClassifier(first_rules), max_inflight_batches=2)
    decisions = run_xdp_adapter(
        source,
        sink,
        path,
        batch_size=2,
        max_polls=50,
        reloads=[
            (1, first_rules, "second.yaml"),
            (0, reload_rules, "first.yaml"),
        ],
    )

    assert [d.generation for d in decisions] == [3, 3, 3, 3, 3]
    assert [d.rule for d in decisions] == [
        "allow-web",
        None,
        "dns-mark",
        "log-icmp",
        None,
    ]
    assert [d.mark for d in decisions] == [False, False, True, False, False]
    assert [d.log for d in decisions] == [False, False, False, True, True]
    metrics = path.metrics()
    assert metrics["policy_generation"] == 3
    assert metrics["policy_reloads"] == 2
    assert [event["source"] for event in metrics["reloads"]] == [
        "first.yaml",
        "second.yaml",
    ]
    assert [event["generation"] for event in metrics["reloads"]] == [2, 3]
    assert [event["activated_at"] for event in metrics["reloads"]] == [0, 0]


def test_run_xdp_adapter_reload_tags_verdict_map_generations():
    payloads = sample_payloads()
    first_rules = parse_rules_text(RULES)
    reload_rules = parse_rules_text(RELOAD_RULES)
    verdict_path = VerdictShimPath(slots=64)
    source, sink, _pump, kernel, _session = make_adapter(
        payloads, verdict_path=verdict_path
    )
    path = LivePath(CpuBatchClassifier(first_rules), max_inflight_batches=2)
    decisions = run_xdp_adapter(
        source,
        sink,
        path,
        batch_size=2,
        max_polls=50,
        reloads=[(2, reload_rules, "reload.yaml")],
    )

    assert [d.generation for d in decisions] == [1, 1, 2, 2, 2]
    for index, decision in enumerate(decisions):
        entry = verdict_path.verdict_map.get(index)
        assert entry is not None
        assert entry.frame == index
        assert entry.generation == decision.generation
    assert verdict_path.stats()["fail_closed_drops"] == 0
    assert verdict_path.stats()["stale_verdicts"] == 0
    assert sink.metrics()["adapter_verdict_published"] == 5
    assert sink.metrics()["adapter_verdict_fail_closed_drops"] == 0
    assert kernel.captured_tx == [payloads[0], payloads[2], payloads[3]]
    assert sink.transmitted == 3
    assert sink.dropped_freed == 2


def test_run_xdp_adapter_reload_validation():
    payloads = sample_payloads()[:1]
    ruleset = parse_rules_text(RULES)
    source, sink, _pump, _kernel, _session = make_adapter(payloads)
    path = LivePath(CpuBatchClassifier(ruleset), max_inflight_batches=2)
    for reloads in (
        [(1,)],
        [(-1, ruleset, None)],
        [(True, ruleset, None)],
        [("0", ruleset, "reload.yaml")],
    ):
        with pytest.raises(ValueError):
            run_xdp_adapter(
                source, sink, path, batch_size=2, reloads=reloads
            )
    assert source.stats()["receives"] == 0
    with pytest.raises(ValueError, match="out of range for 1 received frame"):
        run_xdp_adapter(
            source,
            sink,
            path,
            batch_size=2,
            reloads=[(5, ruleset, None)],
        )
    assert source.stats()["frames_received"] == 1
    assert source.in_flight == 0


def test_run_xdp_adapter_reload_requires_reloadable_classifier():
    class PlainClassifier:
        engine = "cpu-live"
        generation = 1

        def classify_batch(self, frames):
            return []

    payloads = sample_payloads()[:1]
    ruleset = parse_rules_text(RULES)
    source, sink, _pump, _kernel, _session = make_adapter(payloads)
    path = LivePath(PlainClassifier(), max_inflight_batches=2)
    with pytest.raises(TypeError, match="does not support live rule reload"):
        run_xdp_adapter(
            source,
            sink,
            path,
            batch_size=2,
            reloads=[(0, ruleset, None)],
        )


def test_adapter_loop_multibuffer_matches_model_reference():
    payloads = sample_payloads()
    ruleset = parse_rules_text(RULES)
    model_decisions, model_tx = run_model(payloads, ruleset)
    source, sink, pump, kernel, _session = make_adapter(
        payloads, idle_polls=1, segment_bytes=16
    )
    path = LivePath(CpuBatchClassifier(ruleset), max_inflight_batches=2)
    decisions = run_xdp_adapter(
        source, sink, path, batch_size=4, max_polls=50
    )
    assert [d.to_dict() for d in decisions] == [
        d.to_dict() for d in model_decisions
    ]
    assert [d.action for d in decisions] == [
        "pass",
        "drop",
        "pass",
        "pass",
        "drop",
    ]
    assert kernel.captured_tx == model_tx == [
        payloads[0],
        payloads[2],
        payloads[3],
    ]
    segments = [(len(payload) + 15) // 16 for payload in payloads]
    total_rx = sum(segments)
    tx_segments = sum(segments[index] for index in (0, 2, 3))
    assert pump.use_sg is True
    assert pump.rx_consumed == total_rx
    assert pump.rx_frames == 5
    assert pump.rx_segmented_frames == 5
    assert pump.tx_submitted == tx_segments
    assert pump.tx_descriptors == tx_segments
    assert pump.tx_frames == 3
    assert pump.tx_segmented_frames == 3
    assert pump.completions_recycled == tx_segments
    assert pump.chunks_freed == sum(segments[index] for index in (1, 4))
    assert pump.free_chunks + pump.owned_chunks == 8
    assert kernel.segmented_frames == 5
    assert kernel.rx_segments_delivered == total_rx
    assert kernel.tx_consumed == tx_segments
    assert kernel.completions_posted == tx_segments
    assert kernel.tx_segmented_frames == 3
    assert kernel.stats()["captured_tx_bytes"] == sum(
        len(payloads[index]) for index in (0, 2, 3)
    )
    stats = source.stats()
    assert stats["frames_received"] == 5
    assert stats["segments_received"] == total_rx
    assert stats["segmented_frames"] == 5
    assert stats["in_flight"] == 0
    assert stats["exhausted"] is True
    assert sink.segmented_frames == 5
    assert sink.metrics()["adapter_segmented_frames"] == 5


def test_adapter_multibuffer_drop_releases_all_chunks():
    payloads = sample_payloads()[:2]
    source, sink, pump, kernel, _session = make_adapter(
        payloads, idle_polls=1, segment_bytes=16
    )
    first = source.receive(4)
    assert [frame.index for frame in first] == [0]
    sink.emit(LiveDecision(index=0, action="drop"))
    assert sink.dropped_freed == 1
    assert pump.chunks_freed == 4
    assert pump.free_chunks == 8
    assert pump.owned_chunks == 0
    assert kernel.captured_tx == []
    second = source.receive(4)
    assert [frame.index for frame in second] == [1]
    sink.emit(LiveDecision(index=1, action="drop"))
    assert sink.dropped_freed == 2
    assert pump.chunks_freed == 8
    assert pump.free_chunks + pump.owned_chunks == 8
    assert source.in_flight == 0


def test_adapter_multibuffer_tx_full_fails_closed_and_releases():
    payloads = [sample_payloads()[0]]
    source, sink, pump, kernel, _session = make_adapter(
        payloads, idle_polls=1, segment_bytes=16, tx_ring_size=2
    )
    frames = source.receive(4)
    assert [frame.index for frame in frames] == [0]
    sink.emit(LiveDecision(index=0, action="pass"))
    assert sink.transmitted == 0
    assert sink.tx_full_drops == 1
    assert sink.dropped_freed == 0
    assert pump.tx_submitted == 0
    assert pump.chunks_freed == 4
    assert pump.free_chunks == 8
    assert pump.owned_chunks == 0
    assert source.in_flight == 0
    assert kernel.captured_tx == []


def test_adapter_multibuffer_sink_retries_after_tx_full():
    payload = sample_payloads()[0]
    plan = make_plan(
        chunk_size=2048,
        chunk_count=8,
        rx_ring_size=4,
        tx_ring_size=4,
        bind_flags=XDP_COPY | XDP_USE_SG,
    )
    kernel = FakeRingKernel(plan, [payload], segment_bytes=16)
    session = execute_xdp_socket(plan, syscall=kernel)

    class FlakyMultiTxPump(XdpRingPump):
        def __init__(self, sock_session):
            super().__init__(sock_session)
            self.refuse = 0

        def transmit_chunks(self, chunks):
            if self.refuse > 0:
                self.refuse -= 1
                return False
            return super().transmit_chunks(chunks)

    pump = FlakyMultiTxPump(session)
    source = XdpPumpSource(pump, idle_polls=1, poll_timeout_ms=0)
    sink = XdpPumpSink(source)
    frames = source.receive(4)
    assert [frame.index for frame in frames] == [0]
    pump.refuse = 1
    sink.emit(LiveDecision(index=0, action="pass"))
    assert sink.transmitted == 1
    assert sink.tx_full_drops == 0
    assert pump.tx_segmented_frames == 1
    assert kernel.captured_tx == [payload]
    assert pump.recycle_completions() == 4
    assert pump.free_chunks == 8
    assert source.in_flight == 0


def test_adapter_multibuffer_verdict_shim():
    payloads = sample_payloads()
    verdict_path = VerdictShimPath(slots=64)
    source, sink, pump, kernel, _session = make_adapter(
        payloads,
        idle_polls=1,
        segment_bytes=16,
        verdict_path=verdict_path,
    )
    path = LivePath(
        CpuBatchClassifier(parse_rules_text(RULES)),
        max_inflight_batches=2,
    )
    decisions = run_xdp_adapter(
        source, sink, path, batch_size=4, max_polls=50
    )
    assert [d.action for d in decisions] == [
        "pass",
        "drop",
        "pass",
        "pass",
        "drop",
    ]
    assert sink.transmitted == 3
    assert sink.dropped_freed == 2
    assert kernel.captured_tx == [payloads[0], payloads[2], payloads[3]]
    assert sink.metrics()["adapter_verdict_fail_closed_drops"] == 0
    assert sink.metrics()["adapter_segmented_frames"] == 5
    assert source.in_flight == 0
    assert pump.free_chunks + pump.owned_chunks == 8
