"""Generate the Blood parity fixture for the AF_XDP simulated kernel and
pump adapter (xdpsim.blood / xdpadapter.blood).

Run from the repository root:

    python blood/parity/make_xdp_adapter_fixtures.py

The transcript is deterministic: the Python simulated kernel allocates a
ctypes UMEM, so `umem_addr` is normalized to the Blood modeled base (1048576)
just like the xdp-pump fixture.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from firebreak.livepath import CpuBatchClassifier, LiveDecision, LivePath  # noqa: E402
from firebreak.rules import parse_rules_text  # noqa: E402
from firebreak.xdpabi import XDP_COPY, XDP_USE_SG  # noqa: E402
from firebreak.xdpaction import VerdictShimPath  # noqa: E402
from firebreak.xdpadapter import XdpPumpSink, XdpPumpSource, run_xdp_adapter  # noqa: E402
from firebreak.xdpexec import execute_xdp_socket  # noqa: E402
from firebreak.xdpio import POLLIN, XdpSocketIo  # noqa: E402
from firebreak.xdppump import XdpRingPump  # noqa: E402
from firebreak.xdpsim import SimulatedXdpKernel  # noqa: E402
from tests.test_xdppump import RELOAD_RULES, RULES, make_plan, sample_payloads  # noqa: E402

UMEM_BASE = 1048576


def compact(value: object) -> str:
    return json.dumps(value, separators=(",", ":"))


def kernel_json(kernel: SimulatedXdpKernel) -> str:
    data = kernel.to_dict()
    data["umem_addr"] = UMEM_BASE
    return compact(data)


def pump_json(pump: XdpRingPump, kernel: SimulatedXdpKernel) -> str:
    data = pump.stats()
    data["umem_addr"] = UMEM_BASE
    for name, ring in data["rings"].items():
        kring = kernel.kernel_rings.get(name)
        if kring is not None:
            kstats = kring.stats()
            ring["entries_produced"] += kstats["entries_produced"]
            ring["entries_consumed"] += kstats["entries_consumed"]
    return compact(data)


def frames_text(frames: list) -> str:
    parts = [
        f"{f.index},{f.ts_sec},{f.ts_frac},{f.ts_resolution},"
        f"{f.orig_len},{f.data.hex()}"
        for f in frames
    ]
    return f"{len(parts)}|{'|'.join(parts)}"


def decision_text(decision: LiveDecision) -> str:
    rule = "-" if decision.rule is None else decision.rule
    generation = "none" if decision.generation is None else str(decision.generation)
    log = "true" if decision.log else "false"
    mark = "true" if decision.mark else "false"
    return (
        f"{decision.index},{decision.action},{decision.reason},"
        f"{log},{mark},{generation},{rule}"
    )


def decisions_text(decisions: list) -> str:
    parts = [decision_text(d) for d in decisions]
    return f"{len(parts)}|{'|'.join(parts)}"


def make_sim(frames, *, auto_service: bool = True, **plan_overrides):
    plan = make_plan(**plan_overrides)
    kernel = SimulatedXdpKernel(plan, frames)
    kernel.auto_service = auto_service
    session = execute_xdp_socket(plan, syscall=kernel)
    io = XdpSocketIo(session)
    pump = XdpRingPump(session, io=io)
    return pump, kernel, session


def kernel_error_lines() -> list[str]:
    plan = make_plan()
    sg_plan = make_plan(bind_flags=XDP_COPY | XDP_USE_SG)
    cases = [
        ("segment-zero", sg_plan, [b"a"], 0),
        ("segment-large", sg_plan, [b"a"], 2049),
        ("segment-no-sg", plan, [b"a"], 8),
        ("frame-large", plan, [b"x" * 2049], None),
        (
            "frame-chunks",
            make_plan(bind_flags=XDP_COPY | XDP_USE_SG, chunk_count=8),
            [b"x" * 65],
            8,
        ),
        (
            "frame-rx-desc",
            make_plan(
                bind_flags=XDP_COPY | XDP_USE_SG,
                chunk_count=8,
                rx_ring_size=4,
            ),
            [b"x" * 33],
            8,
        ),
    ]
    lines = []
    for name, case_plan, frames, segment in cases:
        try:
            SimulatedXdpKernel(case_plan, frames, segment_bytes=segment)
        except ValueError as exc:
            lines.append(f"kernel-error-{name} {exc}")
        else:
            lines.append(f"kernel-error-{name} <ok>")
    empty_plan = make_plan(bind_flags=XDP_COPY | XDP_USE_SG)
    ok = SimulatedXdpKernel(empty_plan, [b"", b"abcdef"], segment_bytes=2)
    ok_stats = ok.stats()
    lines.append(
        "kernel-accept "
        + compact(
            {
                "frames_queued": ok_stats["frames_queued"],
                "frames_pending": ok_stats["frames_pending"],
                "segment_bytes": ok_stats["segment_bytes"],
            }
        )
    )
    return lines


def adapter_error_lines() -> list[str]:
    frames = sample_payloads()[:1]
    lines = []
    cases = [
        ("timeout", {"poll_timeout_ms": -2}),
        ("events", {"poll_events": 8}),
        ("idle", {"idle_polls": 0}),
        ("tsres", {"ts_resolution": 0}),
    ]
    for name, kwargs in cases:
        pump, _kernel, _session = make_sim(frames)
        try:
            XdpPumpSource(pump, **kwargs)
        except ValueError as exc:
            lines.append(f"adapter-error-{name} {exc}")
        else:
            lines.append(f"adapter-error-{name} <ok>")
    pump, _kernel, _session = make_sim(frames)
    source = XdpPumpSource(pump)
    try:
        source.receive(0)
    except ValueError as exc:
        lines.append(f"adapter-error-max-frames {exc}")
    else:
        lines.append("adapter-error-max-frames <ok>")
    return lines


def basic_lines() -> list[str]:
    payloads = sample_payloads()
    frames = [payloads[0], payloads[1], payloads[2], payloads[3]]
    pump, kernel, session = make_sim(frames)
    source = XdpPumpSource(
        pump,
        poll_timeout_ms=5,
        poll_events=POLLIN,
        idle_polls=2,
        ts_sec=1000,
        ts_resolution=1000000,
    )
    sink = XdpPumpSink(source)
    lines = [
        "basic-kernel-setup " + kernel_json(kernel),
        "basic-pump-setup " + pump_json(pump, kernel),
        "basic-source-setup " + compact(source.stats()),
        "basic-metrics-setup " + compact(sink.metrics()),
    ]
    got = source.receive(2)
    lines.append("basic-recv1-frames " + frames_text(got))
    lines.append("basic-recv1-source " + compact(source.stats()))
    lines.append("basic-recv1-kernel " + kernel_json(kernel))
    lines.append("basic-recv1-pump " + pump_json(pump, kernel))
    sink.emit(LiveDecision(index=0, action="pass"))
    lines.append("basic-pass0-metrics " + compact(sink.metrics()))
    lines.append("basic-pass0-kernel " + kernel_json(kernel))
    lines.append("basic-pass0-pump " + pump_json(pump, kernel))
    sink.emit(LiveDecision(index=1, action="drop"))
    lines.append("basic-drop1-metrics " + compact(sink.metrics()))
    lines.append("basic-drop1-kernel " + kernel_json(kernel))
    lines.append("basic-drop1-pump " + pump_json(pump, kernel))
    sink.emit(LiveDecision(index=99, action="pass"))
    lines.append("basic-unmatched-metrics " + compact(sink.metrics()))
    got = source.receive(2)
    lines.append("basic-recv2-frames " + frames_text(got))
    lines.append("basic-recv2-source " + compact(source.stats()))
    sink.emit(LiveDecision(index=2, action="pass", log=True, mark=True))
    sink.emit(LiveDecision(index=3, action="pass"))
    lines.append("basic-pass23-metrics " + compact(sink.metrics()))
    lines.append("basic-pass23-kernel " + kernel_json(kernel))
    lines.append("basic-pass23-pump " + pump_json(pump, kernel))
    got = source.receive(2)
    lines.append("basic-recv3-frames " + frames_text(got))
    got = source.receive(2)
    lines.append("basic-recv4-frames " + frames_text(got))
    lines.append("basic-recv4-source " + compact(source.stats()))
    got = source.receive(2)
    lines.append("basic-recv5-frames " + frames_text(got))
    lines.append("basic-recv5-source " + compact(source.stats()))
    session.close()
    lines.append("basic-closed-kernel " + kernel_json(kernel))
    lines.append("basic-closed-source " + compact(source.stats()))
    got = source.receive(4)
    lines.append("basic-closed-recv-frames " + frames_text(got))
    lines.append("basic-closed-recv-source " + compact(source.stats()))
    return lines


def verdict_lines() -> list[str]:
    payloads = sample_payloads()
    pump, kernel, session = make_sim(payloads[:3])
    source = XdpPumpSource(pump, idle_polls=1, ts_sec=9)
    verdict = VerdictShimPath(slots=64)
    sink = XdpPumpSink(source, verdict)
    got = source.receive(4)
    lines = ["verdict-frames " + frames_text(got)]
    sink.emit(LiveDecision(index=0, action="pass"))
    sink.emit(LiveDecision(index=1, action="drop", generation=3))
    sink.emit(LiveDecision(index=2, action="pass", verdict_action="drop"))
    lines.append("verdict-metrics " + compact(sink.metrics()))
    lines.append("verdict-kernel " + kernel_json(kernel))
    lines.append("verdict-pump " + pump_json(pump, kernel))
    lines.append("verdict-source " + compact(source.stats()))
    return lines


def run_lines() -> list[str]:
    payloads = sample_payloads()
    pump, kernel, session = make_sim(payloads)
    source = XdpPumpSource(pump, idle_polls=1, ts_sec=7)
    sink = XdpPumpSink(source)
    ruleset = parse_rules_text(RULES, "rules.yaml")
    path = LivePath(CpuBatchClassifier(ruleset), max_inflight_batches=2)
    reload_ruleset = parse_rules_text(RELOAD_RULES, "reload.yaml")
    decisions = run_xdp_adapter(
        source,
        sink,
        path,
        batch_size=2,
        max_polls=10,
        reloads=[(2, reload_ruleset, "reload-1")],
    )
    lines = [
        "run-decisions " + decisions_text(decisions),
        "run-source " + compact(source.stats()),
        "run-metrics " + compact(sink.metrics()),
        "run-kernel " + kernel_json(kernel),
        "run-pump " + pump_json(pump, kernel),
    ]
    pump2, _kernel2, _session2 = make_sim(payloads[:2])
    source2 = XdpPumpSource(pump2, idle_polls=1)
    sink2 = XdpPumpSink(source2)
    path2 = LivePath(CpuBatchClassifier(parse_rules_text(RULES)), max_inflight_batches=2)
    late = parse_rules_text(RELOAD_RULES)
    try:
        run_xdp_adapter(
            source2,
            sink2,
            path2,
            batch_size=2,
            max_polls=10,
            reloads=[(9, late, "late")],
        )
    except ValueError as exc:
        lines.append(f"run-error-reload {exc}")
    else:
        lines.append("run-error-reload <ok>")
    pump3, _kernel3, _session3 = make_sim(payloads[:2])
    source3 = XdpPumpSource(pump3, idle_polls=1)
    sink3 = XdpPumpSink(source3)
    path3 = LivePath(CpuBatchClassifier(parse_rules_text(RULES)), max_inflight_batches=2)
    try:
        run_xdp_adapter(source3, sink3, path3, batch_size=0, max_polls=10)
    except ValueError as exc:
        lines.append(f"run-error-batch {exc}")
    else:
        lines.append("run-error-batch <ok>")
    return lines


def shim_run_lines() -> list[str]:
    payloads = sample_payloads()
    pump, kernel, session = make_sim(payloads)
    source = XdpPumpSource(pump, idle_polls=1, ts_sec=11)
    verdict = VerdictShimPath(slots=2)
    sink = XdpPumpSink(source, verdict)
    ruleset = parse_rules_text(RULES)
    path = LivePath(CpuBatchClassifier(ruleset), max_inflight_batches=2)
    decisions = run_xdp_adapter(source, sink, path, batch_size=4, max_polls=50)
    lines = [
        "shim-run-decisions " + decisions_text(decisions),
        "shim-run-source " + compact(source.stats()),
        "shim-run-metrics " + compact(sink.metrics()),
        "shim-run-kernel " + kernel_json(kernel),
        "shim-run-pump " + pump_json(pump, kernel),
    ]
    return lines


def build_transcript() -> str:
    lines: list[str] = []
    lines.extend(kernel_error_lines())
    lines.extend(adapter_error_lines())
    lines.extend(basic_lines())
    lines.extend(verdict_lines())
    lines.extend(run_lines())
    lines.extend(shim_run_lines())
    return "\n".join(lines) + "\n"


def main() -> int:
    target = ROOT / "blood" / "fixtures" / "xdp-adapter.expected.txt"
    text = build_transcript()
    target.write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {target.relative_to(ROOT)} ({len(text)} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
