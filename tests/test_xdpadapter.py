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
from firebreak.xdpadapter import (
    XdpAdapterError,
    XdpPumpSink,
    XdpPumpSource,
    run_xdp_adapter,
)
from firebreak.xdpexec import XdpExecError, execute_xdp_socket
from firebreak.xdpio import POLLERR
from firebreak.xdppump import XdpRingPump
from tests.test_xdppump import (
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
    **plan_overrides,
):
    options = {
        "chunk_size": 2048,
        "chunk_count": 8,
        "rx_ring_size": 4,
        "tx_ring_size": 4,
    }
    options.update(plan_overrides)
    plan = make_plan(**options)
    kernel = FakeRingKernel(plan, payloads)
    kernel.auto_service = auto_service
    session = execute_xdp_socket(plan, syscall=kernel)
    pump = XdpRingPump(session)
    source = XdpPumpSource(
        pump, idle_polls=idle_polls, poll_timeout_ms=poll_timeout_ms
    )
    sink = XdpPumpSink(source)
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
        "adapter_logged": 2,
        "adapter_marked": 1,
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
