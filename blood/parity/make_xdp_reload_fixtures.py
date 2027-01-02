#!/usr/bin/env python3
"""Generate the Python-oracle fixture for the Blood reloadable XDP verdict
program path (``blood/xdpreload.blood``: ``ReloadableProgramVerdictPath``,
``program_session_loader``, generation switching, fail-closed reload errors,
close aggregation, and the session+history JSON document).

Run from the repository root:

    python blood/parity/make_xdp_reload_fixtures.py

Drives ``firebreak.xdpload.ReloadableProgramVerdictPath`` against a simulated
BPF kernel and writes the transcript to
``blood/fixtures/xdp-reload.expected.txt``.
``blood/xdp_reload_parity_tests.blood`` replays the same scenario over the
Blood port and asserts the identical transcript.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Callable

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "blood" / "fixtures"

if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from firebreak.bpfabi import BPF_MAP_CREATE, BPF_PROG_LOAD  # noqa: E402
from firebreak.bpfsim import SimulatedBpfKernel  # noqa: E402
from firebreak.livepath import LiveDecision  # noqa: E402
from firebreak.xdpprogram import unpack_verdict_value  # noqa: E402
from firebreak.xdpaction import (  # noqa: E402
    REASON_DROP,
    REASON_INVALID_ACTION,
    REASON_MISMATCHED_VERDICT,
    REASON_MISSING_VERDICT,
    REASON_PASS,
    REASON_STALE_VERDICT,
)
from firebreak.xdpload import (  # noqa: E402
    REASON_PROGRAM_ERROR,
    ReloadableProgramVerdictPath,
    program_session_loader,
)

REASON_CODES = {
    REASON_PASS: 0,
    REASON_DROP: 1,
    REASON_MISSING_VERDICT: 2,
    REASON_STALE_VERDICT: 3,
    REASON_MISMATCHED_VERDICT: 4,
    REASON_INVALID_ACTION: 5,
    REASON_PROGRAM_ERROR: 6,
}

CLOSE_PREFIXES = (
    "failed to close bpf fd(s): ",
    "failed to close loaded XDP program sessions: ",
)


def bool_text(value: bool) -> str:
    return "true" if value else "false"


def make_kernel(fail_on: dict[int, int] | None = None) -> SimulatedBpfKernel:
    return SimulatedBpfKernel(fail_on=fail_on)


def make_loader(
    kernel: SimulatedBpfKernel, ifindex: int = 1, map_slots: int = 16
) -> Callable[[int], Any]:
    return program_session_loader(
        ifindex=ifindex,
        map_slots=map_slots,
        syscall=kernel,
        close_fd=kernel.close_fd,
    )


def decision(
    index: int, action: str, log: bool = False, mark: bool = False
) -> LiveDecision:
    return LiveDecision(index=index, action=action, log=log, mark=mark)


def state_line(path: ReloadableProgramVerdictPath) -> str:
    active = 0
    for i, session in enumerate(path.sessions):
        if session is path.session:
            active = i
    return (
        f"state: generation={path.generation} reloads={path.reloads} "
        f"load_failures={path.load_failures} "
        f"close_failures={path.close_failures} "
        f"closed={bool_text(path.closed)} sessions={len(path.sessions)} "
        f"active={active}"
    )


def session_line(path: ReloadableProgramVerdictPath, index: int) -> str:
    session = path.sessions[index]
    return (
        f"session[{index}]: ifindex={session.ifindex} "
        f"map_slots={session.map_slots} generation={session.generation} "
        f"fds={session.map_fd},{session.prog_fd},{session.link_fd} "
        f"closed={bool_text(session.closed)} "
        f"active={bool_text(session is path.session)}"
    )


def kernel_line(kernel: SimulatedBpfKernel) -> str:
    stats = kernel.stats()
    return (
        f"kernel: open_fds={stats['open_fds']} maps={stats['maps']} "
        f"programs={stats['programs']} links={stats['links']} "
        f"closed_fds={stats['closed_fds']} "
        f"failed_calls={stats['failed_calls']}"
    )


def counters_line(path: ReloadableProgramVerdictPath) -> str:
    return (
        f"counters: applied={path.applied} passed={path.passed} "
        f"verdict_drops={path.verdict_drops} dropped={path.dropped} "
        f"logged={path.logged} marked={path.marked} "
        f"mark_ignored={path.mark_ignored} published={path.published} "
        f"map_overwrites={path.map_overwrites} "
        f"fail_closed_drops={path.fail_closed_drops}"
    )


def stats_line(path: ReloadableProgramVerdictPath) -> str:
    stats = path.stats()
    keys = (
        "map_slots",
        "map_overwrites",
        "published",
        "invalid_decisions",
        "fail_closed_drops",
        "missing_verdicts",
        "stale_verdicts",
        "mismatched_verdicts",
        "invalid_actions",
    )
    return "stats: " + " ".join(f"{key}={stats[key]}" for key in keys)


def result_line(label: str, result: Any) -> str:
    return (
        f"{label} -> index={result.index} action={int(result.action)} "
        f"flags={result.flags} reason={REASON_CODES[result.reason]}"
    )


def lookup_line(
    label: str,
    path: ReloadableProgramVerdictPath,
    kernel: SimulatedBpfKernel,
    session_index: int,
    frame: int,
) -> str:
    entry = path.sessions[session_index].lookup(frame)
    if entry is None:
        return f"{label}: none"
    return (
        f"{label}: frame={entry.frame} action={int(entry.action)} "
        f"generation={entry.generation} flags={entry.flags}"
    )


def map_lookup_line(
    label: str,
    kernel: SimulatedBpfKernel,
    map_fd: int,
    frame: int,
) -> str:
    values = kernel.map_values(map_fd)
    value = values.get(frame.to_bytes(4, "little"))
    if value is None:
        return f"{label}: none"
    entry = unpack_verdict_value(value)
    return (
        f"{label}: frame={entry.frame} action={int(entry.action)} "
        f"generation={entry.generation} flags={entry.flags}"
    )


def last_error_line(path: ReloadableProgramVerdictPath) -> str:
    error = path.last_load_error
    if error is None:
        return "last_load_error: none"
    if error.startswith(CLOSE_PREFIXES):
        return "last_load_error: close"
    return f"last_load_error: {error}"


def error_kind(exc: Exception) -> str:
    text = str(exc)
    if text.startswith(CLOSE_PREFIXES):
        return "close"
    return text


def doc_line(path: ReloadableProgramVerdictPath) -> str:
    doc = path.to_dict()
    generations = ";".join(
        f"{entry['generation']}:{entry['map_fd']},{entry['prog_fd']},"
        f"{entry['link_fd']},{bool_text(entry['closed'])},"
        f"{bool_text(entry['active'])}"
        for entry in doc["generations"]
    )
    program = doc["program"]
    load = doc["load"]
    calls = ",".join(
        f"{call['name']}:{call['length']}" for call in load["calls"]
    )
    disassembly = program["disassembly"]
    return (
        f"doc: ifindex={doc['ifindex']} generation={doc['generation']} "
        f"fds={doc['map_fd']},{doc['prog_fd']},{doc['link_fd']} "
        f"closed={bool_text(doc['closed'])} reloads={doc['reloads']} "
        f"load_failures={doc['load_failures']} "
        f"closed_sessions={doc['closed_sessions']} "
        f"last_load_error={'none' if doc['last_load_error'] is None else 'set'} "
        f"program={program['insn_count']}insn/"
        f"{program['program_size']}b/map_fd={program['map_fd']}/"
        f"slots={program['map_slots']}/mask={program['slot_mask']}/"
        f"gen={program['generation']}/value={program['value_size']} "
        f"program_hex={program['program_hex']} "
        f"disasm={len(disassembly)}:{disassembly[0] if disassembly else ''}|"
        f"{disassembly[-1] if disassembly else ''} "
        f"map={load['map']['name']}/{load['map']['slots']}/"
        f"{load['map']['slot_mask']}/{load['map']['key_size']}/"
        f"{load['map']['value_size']} "
        f"load_program={load['program']['name']}/"
        f"{load['program']['insn_count']}/"
        f"{load['program']['program_size']}/"
        f"{load['program']['license']} "
        f"calls={calls} generations={generations}"
    )


def build_transcript() -> str:
    lines: list[str] = []

    def section(name: str) -> None:
        lines.append(f"== {name} ==")

    section("generation-switch")
    kernel = make_kernel()
    loader = make_loader(kernel)
    path = ReloadableProgramVerdictPath(loader, generation=1)
    lines.append(state_line(path))
    lines.append(session_line(path, 0))
    lines.append(kernel_line(kernel))
    lines.append(doc_line(path))

    lines.append("-- apply")
    result = path.apply(decision(0, "pass"), generation=1)
    lines.append(result_line("g1 i0 pass", result))
    lines.append(lookup_line("lookup[0][0]", path, kernel, 0, 0))
    lines.append(counters_line(path))
    result = path.apply(decision(1, "drop", log=True), generation=2)
    lines.append(result_line("g2 i1 drop+log", result))
    lines.append(state_line(path))
    lines.append(session_line(path, 0))
    lines.append(session_line(path, 1))
    lines.append(map_lookup_line("map[100][0]", kernel, 100, 0))
    lines.append(lookup_line("lookup[1][1]", path, kernel, 1, 1))
    lines.append(counters_line(path))
    lines.append(stats_line(path))
    result = path.apply(decision(2, "pass", mark=True), generation=3)
    lines.append(result_line("g3 i2 pass+mark", result))
    lines.append(lookup_line("lookup[2][2]", path, kernel, 2, 2))
    lines.append(lookup_line("lookup[2][3]", path, kernel, 2, 3))
    lines.append(counters_line(path))
    lines.append(stats_line(path))
    lines.append(kernel_line(kernel))
    lines.append(doc_line(path))

    lines.append("-- close")
    closed = path.close()
    lines.append("close fds: " + ",".join(str(fd) for fd in closed))
    lines.append(state_line(path))
    lines.append(counters_line(path))
    lines.append(kernel_line(kernel))
    result = path.apply(decision(3, "pass"), generation=None)
    lines.append(result_line("after-close i3 pass", result))
    lines.append(counters_line(path))
    lines.append(stats_line(path))
    lines.append("close again: " + ",".join(str(fd) for fd in path.close()))

    section("reload-errors")
    kernel = make_kernel()
    loader = make_loader(kernel)
    path = ReloadableProgramVerdictPath(loader, generation=1)
    kernel.fail_on[BPF_PROG_LOAD] = 5
    lines.append(state_line(path))
    lines.append(kernel_line(kernel))
    result = path.apply(decision(0, "pass"), generation=2)
    lines.append(result_line("g2 loadfail", result))
    lines.append(state_line(path))
    lines.append(last_error_line(path))
    lines.append(kernel_line(kernel))
    lines.append(session_line(path, 0))
    result = path.apply(decision(1, "drop", log=True), generation=2)
    lines.append(result_line("g2 loadfail retry", result))
    lines.append(state_line(path))
    lines.append(last_error_line(path))
    lines.append(kernel_line(kernel))
    kernel.fail_on.clear()
    result = path.apply(decision(2, "pass"), generation=3)
    lines.append(result_line("g3 recovered", result))
    lines.append(state_line(path))
    lines.append(last_error_line(path))
    lines.append(session_line(path, 1))
    lines.append(kernel_line(kernel))

    path.loader = make_loader(kernel, map_slots=8)
    result = path.apply(decision(3, "pass"), generation=4)
    lines.append(result_line("g4 wrong-slots", result))
    lines.append(state_line(path))
    lines.append(last_error_line(path))
    lines.append(kernel_line(kernel))

    path.loader = make_loader(kernel, ifindex=2)
    result = path.apply(decision(4, "pass"), generation=5)
    lines.append(result_line("g5 wrong-ifindex", result))
    lines.append(state_line(path))
    lines.append(last_error_line(path))
    lines.append(kernel_line(kernel))

    lines.append("-- invalid generation")
    try:
        ReloadableProgramVerdictPath(loader, generation=4294967296)
    except Exception as exc:
        lines.append("ctor g-big error: " + str(exc))
    else:
        lines.append("ctor g-big ok")
    try:
        path.apply(decision(5, "pass"), generation=4294967296)
    except Exception as exc:
        lines.append("apply g-big error: " + str(exc))
    else:
        lines.append("apply g-big ok")
    lines.append(state_line(path))

    lines.append("-- initial load failure")
    kernel = make_kernel(fail_on={BPF_MAP_CREATE: 1})
    loader = make_loader(kernel)
    try:
        ReloadableProgramVerdictPath(loader, generation=1)
    except Exception as exc:
        lines.append("ctor load error: " + str(exc))
    else:
        lines.append("ctor load ok")
    lines.append(kernel_line(kernel))

    section("close-errors")
    kernel = make_kernel()
    loader = make_loader(kernel)
    path = ReloadableProgramVerdictPath(loader, generation=1)
    kernel.close_fd(102)
    result = path.apply(decision(0, "pass"), generation=2)
    lines.append(result_line("g2 after-external-link-close", result))
    lines.append(state_line(path))
    lines.append(last_error_line(path))
    lines.append(session_line(path, 0))
    lines.append(session_line(path, 1))
    lines.append(kernel_line(kernel))
    closed = path.close()
    lines.append("close fds: " + ",".join(str(fd) for fd in closed))
    lines.append(state_line(path))
    lines.append(kernel_line(kernel))

    lines.append("-- close aggregation")
    kernel = make_kernel()
    loader = make_loader(kernel)
    path = ReloadableProgramVerdictPath(loader, generation=1)
    kernel.close_fd(102)
    try:
        path.close()
    except Exception as exc:
        lines.append("close error: " + error_kind(exc))
    else:
        lines.append("close error: none")
    lines.append(state_line(path))
    lines.append(session_line(path, 0))
    lines.append(kernel_line(kernel))
    lines.append("close again: " + ",".join(str(fd) for fd in path.close()))
    lines.append(state_line(path))
    return "\n".join(lines) + "\n"


def main() -> int:
    output = FIXTURES / "xdp-reload.expected.txt"
    FIXTURES.mkdir(parents=True, exist_ok=True)
    transcript = build_transcript()
    output.write_text(transcript, encoding="utf-8", newline="\n")
    print(f"wrote {output} ({len(transcript.splitlines())} lines)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
