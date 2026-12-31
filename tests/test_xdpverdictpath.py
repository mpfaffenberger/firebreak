"""Tests for the program-backed verdict path (CPU)."""

from __future__ import annotations

import json

import pytest

from firebreak.bpfabi import DEFAULT_XDP_MAP_SLOTS
from firebreak.bpfexec import BpfExecError
from firebreak.bpfsim import SimulatedBpfKernel
from firebreak.cli import main
from firebreak.livepath import (
    CpuBatchClassifier,
    LiveDecision,
    LivePath,
)
from firebreak.rules import parse_rules_text
from firebreak.xdpaction import (
    REASON_DROP,
    REASON_PASS,
    REASON_STALE_VERDICT,
    VerdictShimPath,
    XdpAction,
    verdict_shim_metrics,
)
from firebreak.xdpadapter import XdpPumpSink, run_xdp_adapter
from firebreak.xdpprogram import unpack_verdict_value
from firebreak.xdpload import (
    REASON_PROGRAM_ERROR,
    ProgramVerdictPath,
    ReloadableProgramVerdictPath,
    load_xdp_program,
    program_session_loader,
)
from tests.test_xdpadapter import make_adapter
from tests.test_xdpsim import _write_cli_fixtures
from tests.test_xdppump import RELOAD_RULES, RULES, sample_payloads


def make_program_path(map_slots=16, generation=1):
    kernel = SimulatedBpfKernel()
    session = load_xdp_program(
        ifindex=1,
        map_slots=map_slots,
        generation=generation,
        syscall=kernel,
        close_fd=kernel.close_fd,
    )
    return ProgramVerdictPath(session), session, kernel


def decision(index, action, generation=1, *, log=False, mark=False):
    return LiveDecision(
        index=index,
        action=action,
        generation=generation,
        log=log,
        mark=mark,
    )


def test_program_verdict_path_publishes_and_evaluates_program():
    program_path, session, kernel = make_program_path()
    assert program_path.generation == 1
    assert program_path.closed is False

    result = program_path.apply(decision(0, "pass"))
    assert result.passed is True
    assert result.action is XdpAction.PASS
    assert result.log is False and result.mark is False
    assert result.reason == REASON_PASS
    entry = session.lookup(0)
    assert entry is not None
    assert entry.frame == 0
    assert entry.generation == 1
    assert entry.action == int(XdpAction.PASS)
    assert entry.flags == 0

    result = program_path.apply(
        decision(1, "drop", log=True, mark=True)
    )
    assert result.passed is False
    assert result.action is XdpAction.DROP
    assert result.log is True and result.mark is False
    assert result.reason == REASON_DROP
    entry = session.lookup(1)
    assert entry.flags & 2 and entry.flags & 1

    result = program_path.apply(decision(2, "pass", mark=True))
    assert result.passed is True and result.mark is True
    assert result.log is False
    assert result.reason == REASON_PASS

    result = program_path.apply(decision(3, "pass", log=True))
    assert result.passed is True and result.log is True
    assert result.reason == REASON_PASS

    assert program_path.applied == 4
    assert program_path.published == 4
    assert program_path.passed == 3
    assert program_path.verdict_drops == 1
    assert program_path.dropped == 1
    assert program_path.logged == 2
    assert program_path.marked == 1
    assert program_path.mark_ignored == 1
    assert program_path.stats() == {
        "map_slots": 16,
        "map_overwrites": 0,
        "published": 4,
        "invalid_decisions": 0,
        "fail_closed_drops": 0,
        "missing_verdicts": 0,
        "stale_verdicts": 0,
        "mismatched_verdicts": 0,
        "invalid_actions": 0,
    }
    # 3 load calls + 4 publish updates + 4 evaluates + 2 test lookups
    assert kernel.stats()["calls"] == 13
    assert kernel.map_values(session.map_fd)[(0).to_bytes(4, "little")]
    session.close()
    assert program_path.closed is True
    assert kernel.stats()["open_fds"] == 0


def test_program_verdict_path_slot_overwrites():
    program_path, session, _kernel = make_program_path(map_slots=2)
    assert program_path.apply(decision(0, "pass")).passed
    assert program_path.apply(decision(2, "drop")).passed is False
    assert program_path.map_overwrites == 1
    assert program_path.stats()["map_overwrites"] == 1
    assert session.lookup(0) is None
    assert session.lookup(2) is not None
    assert session.lookup(2).frame == 2
    assert session.lookup(2).action == int(XdpAction.DROP)
    assert program_path.passed == 1
    assert program_path.verdict_drops == 1
    session.close()


def test_program_verdict_path_stale_generation_fails_closed():
    program_path, session, _kernel = make_program_path(generation=1)
    stale = decision(0, "pass", generation=2, log=True, mark=True)
    result = program_path.apply(stale, generation=2)
    assert result.passed is False
    assert result.action is XdpAction.DROP
    assert result.log is True and result.mark is False
    assert result.reason == REASON_STALE_VERDICT
    assert program_path.stale_verdicts == 1
    assert program_path.fail_closed_drops == 1
    assert program_path.published == 1
    assert program_path.dropped == 1
    assert program_path.logged == 1
    assert program_path.marked == 0
    assert program_path.stats()["stale_verdicts"] == 1
    assert program_path.stats()["fail_closed_drops"] == 1
    entry = session.lookup(0)
    assert entry is not None
    assert entry.generation == 2

    result = program_path.apply(decision(1, "pass"), generation=3)
    assert result.reason == REASON_STALE_VERDICT
    assert program_path.stale_verdicts == 2
    assert program_path.fail_closed_drops == 2
    session.close()


def test_program_verdict_path_invalid_and_closed_fail_closed():
    program_path, session, _kernel = make_program_path(generation=1)
    invalid = LiveDecision(index=0, action="bogus", generation=1)
    result = program_path.apply(invalid)
    assert result.passed is False
    assert result.log is True and result.mark is False
    assert result.reason == REASON_DROP
    assert program_path.invalid_decisions == 1
    assert program_path.verdict_drops == 1
    assert program_path.fail_closed_drops == 0
    session.close()

    program_path, session, _kernel = make_program_path(generation=1)
    session.close()
    result = program_path.apply(
        decision(0, "pass", mark=True)
    )
    assert result.passed is False
    assert result.log is True and result.mark is False
    assert result.reason == REASON_PROGRAM_ERROR
    assert program_path.fail_closed_drops == 1
    assert program_path.published == 0
    assert program_path.dropped == 1
    assert program_path.logged == 1
    assert program_path.stats()["fail_closed_drops"] == 1


def test_program_verdict_path_validation_and_metrics():
    program_path, session, _kernel = make_program_path(map_slots=16)
    shim = VerdictShimPath(slots=16)
    assert set(program_path.stats()) == set(shim.stats())
    metrics = verdict_shim_metrics("adapter", program_path)
    assert metrics == {
        "adapter_verdict_map_slots": 16,
        "adapter_verdict_map_overwrites": 0,
        "adapter_verdict_published": 0,
        "adapter_verdict_invalid_decisions": 0,
        "adapter_verdict_fail_closed_drops": 0,
        "adapter_verdict_missing_verdicts": 0,
        "adapter_verdict_stale_verdicts": 0,
        "adapter_verdict_mismatched_verdicts": 0,
        "adapter_verdict_invalid_actions": 0,
    }
    assert isinstance(program_path.apply(decision(0, "pass")), object)
    assert verdict_shim_metrics("adapter", program_path)[
        "adapter_verdict_published"
    ] == 1
    with pytest.raises(ValueError):
        ProgramVerdictPath("not-a-session")
    with pytest.raises(ValueError):
        ProgramVerdictPath(session, generation=-1)
    with pytest.raises(ValueError):
        ProgramVerdictPath(session, generation=True)
    with pytest.raises(ValueError):
        program_path.apply("not-a-decision")
    with pytest.raises(ValueError):
        program_path.apply(decision(0, "pass"), generation=-1)
    with pytest.raises(ValueError):
        program_path.apply(decision(0, "pass"), generation=True)
    assert program_path.stats()["published"] == 1
    session.close()


def test_adapter_program_path_matches_direct_path():
    payloads = sample_payloads()
    ruleset = parse_rules_text(RULES)
    base_source, base_sink, _base_pump, base_kernel, _base_session = (
        make_adapter(payloads)
    )
    base_path = LivePath(CpuBatchClassifier(ruleset), max_inflight_batches=2)
    baseline = run_xdp_adapter(
        base_source, base_sink, base_path, batch_size=2, max_polls=50
    )

    program_path, program_session, bpf_kernel = make_program_path(
        map_slots=64, generation=1
    )
    source, sink, pump, kernel, xdp_session = make_adapter(
        payloads, verdict_path=program_path
    )
    path = LivePath(CpuBatchClassifier(ruleset), max_inflight_batches=2)
    assert path.policy_generation == 1
    decisions = run_xdp_adapter(
        source, sink, path, batch_size=2, max_polls=50
    )
    assert [d.to_dict() for d in decisions] == [
        d.to_dict() for d in baseline
    ]
    assert kernel.captured_tx == base_kernel.captured_tx
    assert kernel.captured_tx == [payloads[0], payloads[2], payloads[3]]
    assert sink.metrics() == {
        "adapter_transmitted": 3,
        "adapter_dropped_freed": 2,
        "adapter_tx_full_drops": 0,
        "adapter_unmatched_decisions": 0,
        "adapter_segmented_frames": 0,
        "adapter_logged": 2,
        "adapter_marked": 1,
        "adapter_verdict_map_slots": 64,
        "adapter_verdict_map_overwrites": 0,
        "adapter_verdict_published": 5,
        "adapter_verdict_invalid_decisions": 0,
        "adapter_verdict_fail_closed_drops": 0,
        "adapter_verdict_missing_verdicts": 0,
        "adapter_verdict_stale_verdicts": 0,
        "adapter_verdict_mismatched_verdicts": 0,
        "adapter_verdict_invalid_actions": 0,
    }
    assert program_path.passed == 3
    assert program_path.verdict_drops == 2
    assert program_path.fail_closed_drops == 0
    assert program_path.logged == 2
    assert program_path.marked == 1
    assert source.stats()["in_flight"] == 0
    assert pump.free_chunks == 4
    for index, item in enumerate(decisions):
        entry = program_session.lookup(index)
        assert entry is not None
        assert entry.frame == index
        assert entry.generation == item.generation == 1
        expected = (
            int(XdpAction.PASS) if item.action == "pass" else int(XdpAction.DROP)
        )
        assert entry.action == expected
    assert program_session.close() == [102, 101, 100]
    assert bpf_kernel.stats()["open_fds"] == 0
    xdp_session.close()
    assert program_path.closed is True


def test_adapter_program_path_stale_generation_after_reload():
    payloads = sample_payloads()
    ruleset = parse_rules_text(RULES)
    reload_rules = parse_rules_text(RELOAD_RULES)
    program_path, program_session, _kernel = make_program_path(
        map_slots=64, generation=1
    )
    source, sink, _pump, kernel, _session = make_adapter(
        payloads, verdict_path=program_path
    )
    path = LivePath(CpuBatchClassifier(ruleset), max_inflight_batches=2)
    decisions = run_xdp_adapter(
        source,
        sink,
        path,
        batch_size=2,
        max_polls=50,
        reloads=[(2, reload_rules, "reload.yaml")],
    )
    assert [d.generation for d in decisions] == [1, 1, 2, 2, 2]
    assert [d.action for d in decisions] == [
        "pass",
        "drop",
        "pass",
        "pass",
        "drop",
    ]
    assert kernel.captured_tx == [payloads[0]]
    assert sink.transmitted == 1
    assert sink.dropped_freed == 4
    assert sink.logged == 3
    assert sink.marked == 0
    assert program_path.published == 5
    assert program_path.passed == 1
    assert program_path.verdict_drops == 1
    assert program_path.stale_verdicts == 3
    assert program_path.fail_closed_drops == 3
    metrics = sink.metrics()
    assert metrics["adapter_verdict_stale_verdicts"] == 3
    assert metrics["adapter_verdict_fail_closed_drops"] == 3
    assert metrics["adapter_transmitted"] == 1
    assert metrics["adapter_dropped_freed"] == 4
    program_session.close()


def test_adapter_rejects_unknown_verdict_path():
    source, sink, _pump, _kernel, _session = make_adapter(sample_payloads())
    assert isinstance(sink, XdpPumpSink)
    with pytest.raises(
        ValueError,
        match=(
            "VerdictShimPath, ProgramVerdictPath, or "
            "ReloadableProgramVerdictPath"
        ),
    ):
        XdpPumpSink(source, verdict_path=object())


def test_cli_xdp_adapter_verdict_program_json_and_text(tmp_path, capsys):
    rules_path, pcap_path = _write_cli_fixtures(tmp_path)
    common = [
        "--rules",
        str(rules_path),
        "--batch-size",
        "2",
        "--chunk-size",
        "2048",
        "--chunks",
        "8",
        "--rx-ring-size",
        "4",
        "--tx-ring-size",
        "4",
    ]
    rc = main(["xdp-adapter", *common, "--json", str(pcap_path)])
    plain = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert "verdict_program" not in plain

    rc = main(
        [
            "xdp-adapter",
            *common,
            "--verdict-program",
            "--verdict-map-slots",
            "64",
            "--json",
            str(pcap_path),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    document = json.loads(captured.out)
    assert document["decisions"] == plain["decisions"]
    assert document["packets"] == 5
    assert document["passed"] == 3
    assert document["dropped"] == 2
    assert document["closed"] is True
    sink = document["sink"]
    assert sink["adapter_transmitted"] == 3
    assert sink["adapter_dropped_freed"] == 2
    assert sink["adapter_verdict_map_slots"] == 64
    assert sink["adapter_verdict_published"] == 5
    assert sink["adapter_verdict_fail_closed_drops"] == 0
    assert sink["adapter_verdict_stale_verdicts"] == 0
    program = document["verdict_program"]
    assert program["ifindex"] == 1
    assert program["generation"] == 1
    assert program["map_fd"] == 100
    assert program["prog_fd"] == 101
    assert program["link_fd"] == 102
    assert program["closed"] is True
    assert program["program"]["map_slots"] == 64
    assert program["program"]["slot_mask"] == 63
    assert program["program"]["generation"] == 1
    assert program["program"]["insn_count"] == 23
    bpf = program["bpf_kernel"]
    assert bpf["maps"] == 1
    assert bpf["programs"] == 1
    assert bpf["links"] == 1
    assert bpf["closed_fds"] == 3
    assert bpf["open_fds"] == 0
    assert bpf["failed_calls"] == 0
    assert bpf["calls"] == 3 + 5 + 5
    assert bpf["call_names"][:3] == [
        "BPF_MAP_CREATE",
        "BPF_PROG_LOAD",
        "BPF_LINK_CREATE",
    ]

    rc = main(
        [
            "xdp-adapter",
            *common,
            "--verdict-program",
            "--verdict-map-slots",
            "64",
            str(pcap_path),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    lines = captured.out.splitlines()
    program_line = next(
        line for line in lines if line.startswith("Verdict program:")
    )
    assert program_line.startswith(
        "Verdict program: 64 slots (slot mask 0x3f), generation 1, "
        "map_fd 100, prog_fd 101, link_fd 102, 5 published, "
        "0 fail-closed, closed yes"
    )
    assert not any(line.startswith("Verdict shim:") for line in lines)
    assert any(line.startswith("Adapter: 5 frames received") for line in lines)


def test_cli_xdp_adapter_verdict_program_default_slots(tmp_path, capsys):
    rules_path, pcap_path = _write_cli_fixtures(tmp_path)
    rc = main(
        [
            "xdp-adapter",
            "--rules",
            str(rules_path),
            "--batch-size",
            "2",
            "--verdict-program",
            "--json",
            str(pcap_path),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    document = json.loads(captured.out)
    assert document["sink"]["adapter_verdict_map_slots"] == (
        DEFAULT_XDP_MAP_SLOTS
    )
    assert document["verdict_program"]["program"]["map_slots"] == (
        DEFAULT_XDP_MAP_SLOTS
    )
    assert document["verdict_program"]["closed"] is True


def make_reloadable_path(map_slots=16, generation=1):
    kernel = SimulatedBpfKernel()
    loader = program_session_loader(
        ifindex=1,
        map_slots=map_slots,
        syscall=kernel,
        close_fd=kernel.close_fd,
    )
    path = ReloadableProgramVerdictPath(loader, generation=generation)
    return path, kernel


def test_reloadable_program_path_switches_generations():
    path, kernel = make_reloadable_path(map_slots=16, generation=1)
    first = path.session
    assert path.generation == 1
    assert path.reloads == 0
    assert path.applied == 0

    result = path.apply(decision(0, "pass"), generation=1)
    assert result.passed is True
    assert result.reason == REASON_PASS
    assert first.lookup(0).generation == 1

    result = path.apply(
        decision(1, "drop", log=True), generation=2
    )
    assert result.passed is False
    assert result.action is XdpAction.DROP
    assert result.log is True
    assert result.reason == REASON_DROP
    assert path.reloads == 1
    assert path.generation == 2
    assert path.session is not first
    assert first.closed is True
    assert path.session.generation == 2
    assert path.session.map_fd == 103
    assert path.session.prog_fd == 104
    assert path.session.link_fd == 105
    assert path.session.lookup(1).generation == 2
    first_entries = [
        unpack_verdict_value(raw)
        for raw in kernel.map_values(first.map_fd).values()
    ]
    assert [(entry.frame, entry.generation) for entry in first_entries] == [
        (0, 1)
    ]

    result = path.apply(
        decision(2, "pass", mark=True), generation=3
    )
    assert result.passed is True and result.mark is True
    assert path.reloads == 2
    assert path.generation == 3
    assert path.session.lookup(2).generation == 3

    assert kernel.stats()["open_fds"] == 3
    assert kernel.stats()["maps"] == 3
    assert kernel.stats()["programs"] == 3
    assert path.published == 3
    assert path.passed == 2
    assert path.verdict_drops == 1
    assert path.fail_closed_drops == 0
    shim = VerdictShimPath(slots=16)
    assert set(path.stats()) == set(shim.stats())
    assert path.stats() == {
        "map_slots": 16,
        "map_overwrites": 0,
        "published": 3,
        "invalid_decisions": 0,
        "fail_closed_drops": 0,
        "missing_verdicts": 0,
        "stale_verdicts": 0,
        "mismatched_verdicts": 0,
        "invalid_actions": 0,
    }
    document = path.to_dict()
    assert document["generation"] == 3
    assert document["reloads"] == 2
    assert document["load_failures"] == 0
    assert document["closed_sessions"] == 2
    assert [entry["generation"] for entry in document["generations"]] == [
        1,
        2,
        3,
    ]
    assert [entry["active"] for entry in document["generations"]] == [
        False,
        False,
        True,
    ]
    assert [entry["closed"] for entry in document["generations"]] == [
        True,
        True,
        False,
    ]
    last = path.session
    assert path.close() == [last.link_fd, last.prog_fd, last.map_fd]
    assert path.closed is True
    assert path.close() == []
    assert kernel.stats()["open_fds"] == 0

    result = path.apply(decision(3, "pass"), generation=3)
    assert result.passed is False
    assert result.action is XdpAction.DROP
    assert result.log is True
    assert result.reason == REASON_PROGRAM_ERROR
    assert path.fail_closed_drops == 1
    assert path.applied == 4


def test_reloadable_program_path_fails_closed_on_load_failure():
    kernel = SimulatedBpfKernel()
    base_loader = program_session_loader(
        ifindex=1,
        map_slots=16,
        syscall=kernel,
        close_fd=kernel.close_fd,
    )
    attempts = []

    def loader(generation):
        attempts.append(generation)
        if generation == 2:
            raise BpfExecError("simulated generation 2 load failure")
        return base_loader(generation)

    path = ReloadableProgramVerdictPath(loader, generation=1)
    assert path.apply(decision(0, "pass"), generation=1).passed is True
    first = path.session

    result = path.apply(decision(1, "pass"), generation=2)
    assert result.passed is False
    assert result.action is XdpAction.DROP
    assert result.log is True
    assert result.reason == REASON_PROGRAM_ERROR
    assert path.load_failures == 1
    assert path.last_load_error == "simulated generation 2 load failure"
    assert path.reloads == 0
    assert path.generation == 1
    assert path.session is first
    assert first.closed is False
    assert attempts == [1, 2]

    result = path.apply(decision(2, "drop"), generation=2)
    assert result.passed is False
    assert result.reason == REASON_PROGRAM_ERROR
    assert path.load_failures == 1
    assert attempts == [1, 2]

    result = path.apply(decision(3, "pass"), generation=3)
    assert result.passed is True
    assert path.reloads == 1
    assert path.generation == 3
    assert first.closed is True
    assert attempts == [1, 2, 3]
    assert path.fail_closed_drops == 2
    assert path.applied == 4
    assert path.published == 2
    assert path.stats()["fail_closed_drops"] == 2
    path.close()
    assert kernel.stats()["open_fds"] == 0


def test_reloadable_program_path_validates_loader_and_arguments():
    with pytest.raises(ValueError, match="callable"):
        ReloadableProgramVerdictPath("not-a-loader", generation=1)
    with pytest.raises(ValueError):
        ReloadableProgramVerdictPath(lambda gen: None, generation=-1)
    with pytest.raises(ValueError):
        ReloadableProgramVerdictPath(lambda gen: None, generation=True)

    def failing(generation):
        raise BpfExecError("initial load failed")

    with pytest.raises(BpfExecError, match="initial load failed"):
        ReloadableProgramVerdictPath(failing, generation=1)

    kernel = SimulatedBpfKernel()
    base = program_session_loader(
        ifindex=1,
        map_slots=16,
        syscall=kernel,
        close_fd=kernel.close_fd,
    )
    path = ReloadableProgramVerdictPath(base, generation=1)

    def wrong_generation(generation):
        return base(generation + 1)

    path.loader = wrong_generation
    result = path.apply(decision(0, "pass"), generation=2)
    assert result.reason == REASON_PROGRAM_ERROR
    assert path.load_failures == 1
    assert "expected 2" in (path.last_load_error or "")
    assert kernel.stats()["open_fds"] == 3

    def wrong_slots(generation):
        return program_session_loader(
            ifindex=1,
            map_slots=8,
            syscall=kernel,
            close_fd=kernel.close_fd,
        )(generation)

    path.loader = wrong_slots
    result = path.apply(decision(1, "pass"), generation=4)
    assert result.reason == REASON_PROGRAM_ERROR
    assert path.load_failures == 2
    assert "expected 16" in (path.last_load_error or "")
    assert kernel.stats()["open_fds"] == 3

    path.loader = lambda generation: object()
    result = path.apply(decision(2, "pass"), generation=5)
    assert result.reason == REASON_PROGRAM_ERROR
    assert path.load_failures == 3
    assert "XdpProgramSession" in (path.last_load_error or "")

    def wrong_ifindex(generation):
        return program_session_loader(
            ifindex=2,
            map_slots=16,
            syscall=kernel,
            close_fd=kernel.close_fd,
        )(generation)

    path.loader = wrong_ifindex
    result = path.apply(decision(3, "pass"), generation=6)
    assert result.reason == REASON_PROGRAM_ERROR
    assert path.load_failures == 4
    assert "ifindex" in (path.last_load_error or "")
    assert kernel.stats()["open_fds"] == 3

    with pytest.raises(ValueError):
        path.apply("not-a-decision")
    with pytest.raises(ValueError):
        path.apply(decision(0, "pass"), generation=-1)
    with pytest.raises(ValueError):
        path.apply(decision(0, "pass"), generation=True)
    path.close()
    assert kernel.stats()["open_fds"] == 0


def test_reloadable_program_path_close_failure_is_reported():
    path, kernel = make_reloadable_path(map_slots=16, generation=1)
    session = path.session
    original_close = session.close

    def fail_close():
        raise BpfExecError("close boom")

    session.close = fail_close
    with pytest.raises(BpfExecError, match="close boom"):
        path.close()
    assert path.closed is True
    assert path.close_failures == 1
    assert kernel.stats()["open_fds"] == 3
    session.close = original_close
    assert path.close() == [102, 101, 100]
    assert kernel.stats()["open_fds"] == 0


def test_adapter_reloadable_program_path_follows_policy_reload():
    payloads = sample_payloads()
    ruleset = parse_rules_text(RULES)
    reload_rules = parse_rules_text(RELOAD_RULES)

    base_source, base_sink, _base_pump, base_kernel, base_session = (
        make_adapter(payloads)
    )
    base_path = LivePath(CpuBatchClassifier(ruleset), max_inflight_batches=2)
    baseline = run_xdp_adapter(
        base_source,
        base_sink,
        base_path,
        batch_size=2,
        max_polls=50,
        reloads=[(2, reload_rules, "reload.yaml")],
    )

    kernel = SimulatedBpfKernel()
    loader = program_session_loader(
        ifindex=1,
        map_slots=64,
        syscall=kernel,
        close_fd=kernel.close_fd,
    )
    program_path = ReloadableProgramVerdictPath(loader, generation=1)
    source, sink, pump, xdp_kernel, xdp_session = make_adapter(
        payloads, verdict_path=program_path
    )
    path = LivePath(CpuBatchClassifier(ruleset), max_inflight_batches=2)
    decisions = run_xdp_adapter(
        source,
        sink,
        path,
        batch_size=2,
        max_polls=50,
        reloads=[(2, reload_rules, "reload.yaml")],
    )
    assert [d.to_dict() for d in decisions] == [
        d.to_dict() for d in baseline
    ]
    assert [d.generation for d in decisions] == [1, 1, 2, 2, 2]
    assert [d.action for d in decisions] == [
        "pass",
        "drop",
        "pass",
        "pass",
        "drop",
    ]
    assert xdp_kernel.captured_tx == base_kernel.captured_tx
    assert xdp_kernel.captured_tx == [
        payloads[0],
        payloads[2],
        payloads[3],
    ]
    assert program_path.reloads == 1
    assert program_path.generation == 2
    assert program_path.load_failures == 0
    assert len(program_path.sessions) == 2
    old_session, new_session = program_path.sessions
    assert old_session.generation == 1
    assert old_session.closed is True
    assert new_session.generation == 2
    assert new_session.closed is False
    old_entries = [
        unpack_verdict_value(raw)
        for raw in kernel.map_values(old_session.map_fd).values()
    ]
    assert sorted(
        (entry.frame, entry.generation) for entry in old_entries
    ) == [(0, 1), (1, 1)]
    for index in (2, 3, 4):
        entry = new_session.lookup(index)
        assert entry is not None
        assert entry.generation == 2
    assert program_path.stats() == {
        "map_slots": 64,
        "map_overwrites": 0,
        "published": 5,
        "invalid_decisions": 0,
        "fail_closed_drops": 0,
        "missing_verdicts": 0,
        "stale_verdicts": 0,
        "mismatched_verdicts": 0,
        "invalid_actions": 0,
    }
    metrics = sink.metrics()
    assert metrics["adapter_transmitted"] == 3
    assert metrics["adapter_dropped_freed"] == 2
    assert metrics["adapter_verdict_published"] == 5
    assert metrics["adapter_verdict_fail_closed_drops"] == 0
    assert metrics["adapter_verdict_stale_verdicts"] == 0
    assert source.stats()["in_flight"] == 0
    assert pump.free_chunks == 4
    program_path.close()
    assert kernel.stats()["open_fds"] == 0
    xdp_session.close()
    base_session.close()


def test_cli_xdp_adapter_verdict_program_reload(tmp_path, capsys):
    rules_path, pcap_path = _write_cli_fixtures(tmp_path)
    reload_path = tmp_path / "reload.yaml"
    reload_path.write_text(RELOAD_RULES, encoding="utf-8")
    common = [
        "--rules",
        str(rules_path),
        "--batch-size",
        "2",
        "--chunk-size",
        "2048",
        "--chunks",
        "8",
        "--rx-ring-size",
        "4",
        "--tx-ring-size",
        "4",
        "--reload",
        f"2={reload_path}",
    ]
    rc = main(["xdp-adapter", *common, "--json", str(pcap_path)])
    captured = capsys.readouterr()
    assert rc == 0
    plain = json.loads(captured.out)

    rc = main(
        [
            "xdp-adapter",
            *common,
            "--verdict-program",
            "--verdict-map-slots",
            "64",
            "--json",
            str(pcap_path),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    document = json.loads(captured.out)
    assert document["decisions"] == plain["decisions"]
    assert [d["generation"] for d in document["decisions"]] == [
        1,
        1,
        2,
        2,
        2,
    ]
    assert [d["action"] for d in document["decisions"]] == [
        "pass",
        "drop",
        "pass",
        "pass",
        "drop",
    ]
    sink = document["sink"]
    assert sink["adapter_transmitted"] == plain["sink"][
        "adapter_transmitted"
    ] == 3
    assert sink["adapter_dropped_freed"] == plain["sink"][
        "adapter_dropped_freed"
    ] == 2
    assert sink["adapter_verdict_map_slots"] == 64
    assert sink["adapter_verdict_published"] == 5
    assert sink["adapter_verdict_fail_closed_drops"] == 0
    assert sink["adapter_verdict_stale_verdicts"] == 0
    program = document["verdict_program"]
    assert program["generation"] == 2
    assert program["reloads"] == 1
    assert program["load_failures"] == 0
    assert program["closed"] is True
    assert program["closed_sessions"] == 2
    assert [entry["generation"] for entry in program["generations"]] == [
        1,
        2,
    ]
    assert [entry["closed"] for entry in program["generations"]] == [
        True,
        True,
    ]
    assert [entry["active"] for entry in program["generations"]] == [
        False,
        True,
    ]
    assert [entry["map_fd"] for entry in program["generations"]] == [
        100,
        103,
    ]
    assert program["program"]["generation"] == 2
    assert program["program"]["map_slots"] == 64
    bpf = program["bpf_kernel"]
    assert bpf["maps"] == 2
    assert bpf["programs"] == 2
    assert bpf["links"] == 2
    assert bpf["closed_fds"] == 6
    assert bpf["open_fds"] == 0
    assert bpf["failed_calls"] == 0
    assert bpf["calls"] == 2 * 3 + 5 + 5

    rc = main(
        [
            "xdp-adapter",
            *common,
            "--verdict-program",
            "--verdict-map-slots",
            "64",
            str(pcap_path),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    lines = captured.out.splitlines()
    program_line = next(
        line for line in lines if line.startswith("Verdict program:")
    )
    assert program_line.startswith(
        "Verdict program: 64 slots (slot mask 0x3f), generation 2, "
    )
    assert "5 published, 0 fail-closed, closed yes" in program_line
    assert program_line.endswith("1 program reload(s), 0 load failure(s)")

    rc = main(
        [
            "xdp-adapter",
            "--rules",
            str(rules_path),
            "--verdict-program",
            "--reload",
            f"9={reload_path}",
            str(pcap_path),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 2
    assert "reload index 9 is out of range" in captured.err
