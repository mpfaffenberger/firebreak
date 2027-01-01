#!/usr/bin/env python3
"""Generate the Python-oracle fixture for the Blood AF_XDP I/O layer
(``blood/xdpio.blood``: ``XdpSocketIo`` kick/poll/ring/kick_if_needed/stats
and the ``XdpWakeupRecord`` / ``XdpPollResult`` JSON documents).

Run from the repository root:

    python blood/parity/make_xdp_io_fixtures.py

Drives ``firebreak.xdpio.XdpSocketIo`` through a deterministic scripted
session (the same plan/offsets the Blood in-memory tests use) and writes the
transcript to ``blood/fixtures/xdp-io.expected.txt``.
``blood/xdpio_parity_tests.blood`` replays the same scenario and asserts the
identical transcript. The ring buffer view itself is already covered by
``make_xdp_ring_fixtures.py``.
"""

from __future__ import annotations

import ctypes
import errno
import json
import sys
from pathlib import Path
from typing import Any, Callable

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "blood" / "fixtures"

if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from firebreak.xdp import XdpDescriptor  # noqa: E402
from firebreak.xdpabi import (  # noqa: E402
    XDP_COPY,
    XDP_RING_NEED_WAKEUP,
    XDP_USE_NEED_WAKEUP,
    XdpSocketPlan,
    pack_mmap_offsets,
    reference_mmap_offsets,
)
from firebreak.xdpexec import (  # noqa: E402
    XdpSyscallError,
    execute_xdp_socket,
)
from firebreak.xdpio import (  # noqa: E402
    POLLERR,
    POLLHUP,
    POLLIN,
    POLLOUT,
    XdpSocketIo,
    XdpWakeupRecord,
)


def compact(value: Any) -> str:
    return json.dumps(value, separators=(",", ":"))


def bool_text(value: bool) -> str:
    return "true" if value else "false"


def opt_text(value: int | None) -> str:
    return "none" if value is None else str(value)


def wakeup_text(record: XdpWakeupRecord | None) -> str:
    return "none" if record is None else compact(record.to_dict())


def err_text(exc: BaseException) -> str:
    if isinstance(exc, XdpSyscallError):
        return (
            f"{exc.operation} failed: errno {exc.errno} ({exc.errno_name})"
        )
    if isinstance(exc, KeyError):
        return str(exc.args[0])
    return str(exc)


def attempt_text(action: Callable[[], Any]) -> str:
    try:
        action()
    except Exception as exc:  # noqa: BLE001 - oracle records exact text
        return err_text(exc)
    return "ok"


def make_plan() -> XdpSocketPlan:
    return XdpSocketPlan(
        ifindex=2,
        queue_id=1,
        chunk_size=2048,
        chunk_count=64,
        rx_ring_size=64,
        tx_ring_size=64,
        bind_flags=XDP_COPY | XDP_USE_NEED_WAKEUP,
    )


class FakeIoSyscall:
    """Simulated Linux AF_XDP kernel with real mapped ring memory."""

    def __init__(
        self,
        *,
        version: int = 2,
        poll_revents: list[int] | None = None,
        poll_errno: int | None = None,
        sendto_rc: int = 0,
        sendto_errno: int | None = None,
    ) -> None:
        self.offsets = reference_mmap_offsets(version)
        self.payload = pack_mmap_offsets(self.offsets)
        self.fd = None
        self.poll_revents = list(poll_revents or [])
        self.poll_errno = poll_errno
        self.sendto_rc = sendto_rc
        self.sendto_errno = sendto_errno
        self.poll_calls: list[tuple[int, int, int]] = []
        self.sendto_calls: list[Any] = []
        self.closed: list[int] = []
        self._buffers: list[Any] = []

    def socket(self, domain: int, sock_type: int, protocol: int) -> int:
        assert (domain, sock_type, protocol) == (44, 3, 0)
        self.fd = 11
        return self.fd

    def setsockopt(self, fd: int, level: int, option: int, payload: Any) -> None:
        assert fd == self.fd
        assert level == 283

    def getsockopt(self, fd: int, level: int, option: int, length: int) -> bytes:
        assert fd == self.fd
        assert (level, option) == (283, 1)
        return self.payload

    def mmap(
        self,
        addr: int,
        length: int,
        prot: int,
        flags: int,
        fd: int,
        offset: int,
    ) -> int:
        assert fd == self.fd
        assert addr == 0
        storage = (ctypes.c_ubyte * length)()
        self._buffers.append(storage)
        return ctypes.addressof(storage)

    def munmap(self, addr: int, length: int) -> None:
        pass

    def bind(self, fd: int, address: Any) -> None:
        assert fd == self.fd

    def close(self, fd: int) -> None:
        self.closed.append(fd)

    def poll(self, fd: int, events: int, timeout_ms: int) -> int:
        assert fd == self.fd
        self.poll_calls.append((fd, events, timeout_ms))
        if self.poll_errno is not None:
            raise OSError(self.poll_errno, "poll")
        if not self.poll_revents:
            return 0
        return self.poll_revents.pop(0)

    def sendto(
        self, fd: int, data: bytes, flags: int, address: Any
    ) -> int:
        assert fd == self.fd
        self.sendto_calls.append((fd, bytes(data), flags, address))
        if self.sendto_errno is not None:
            raise OSError(self.sendto_errno, "sendto")
        return self.sendto_rc


def _kick_scenario(lines: list[str]) -> None:
    fake = FakeIoSyscall()
    session = execute_xdp_socket(make_plan(), syscall=fake)
    io = XdpSocketIo(session)
    lines.append("== kick ==")
    lines.append("stats-fresh " + compact(io.stats()))
    record = io.kick()
    lines.append("kick-default " + compact(record.to_dict()))
    lines.append("stats-after-kick " + compact(io.stats()))
    fake.sendto_rc = 4
    record = io.kick(reason="tx ring")
    lines.append("kick-custom " + compact(record.to_dict()))
    lines.append("stats-after-custom " + compact(io.stats()))
    fake.sendto_rc = 0
    lines.append(
        "kick-empty-reason error "
        + attempt_text(lambda: io.kick(reason=""))
    )
    fake.sendto_rc = -2
    lines.append(
        "kick-negative-rc error " + attempt_text(lambda: io.kick())
    )
    fake.sendto_rc = 0
    fake.sendto_errno = errno.EAGAIN
    lines.append(
        "kick-errno error " + attempt_text(lambda: io.kick())
    )
    fake.sendto_errno = None


def _poll_scenario(lines: list[str]) -> None:
    fake = FakeIoSyscall()
    session = execute_xdp_socket(make_plan(), syscall=fake)
    io = XdpSocketIo(session)
    lines.append("== poll ==")
    first = io.poll()
    lines.append("poll-default " + compact(first.to_dict()))
    lines.append("stats-after-poll-default " + compact(io.stats()))
    fake.poll_revents = [POLLIN | POLLOUT, 0, POLLERR | POLLHUP]
    ready = io.poll(timeout_ms=10)
    lines.append("poll-ready " + compact(ready.to_dict()))
    missed = io.poll(events=POLLOUT)
    lines.append("poll-missed " + compact(missed.to_dict()))
    failed = io.poll(events=POLLIN, timeout_ms=-1)
    lines.append("poll-error " + compact(failed.to_dict()))
    lines.append("stats-after-polls " + compact(io.stats()))
    lines.append(
        "poll-bad-events error "
        + attempt_text(lambda: io.poll(events=0x2))
    )
    lines.append(
        "poll-timeout-low error "
        + attempt_text(lambda: io.poll(timeout_ms=-2))
    )
    lines.append(
        "poll-timeout-high error "
        + attempt_text(lambda: io.poll(timeout_ms=1 << 31))
    )
    fake.poll_errno = errno.EINVAL
    lines.append(
        "poll-errno error " + attempt_text(lambda: io.poll())
    )
    fake.poll_errno = None
    fake.poll_revents = [70000]
    lines.append(
        "poll-revents-range error "
        + attempt_text(lambda: io.poll())
    )
    fake.poll_revents = []


def _rings_scenario(lines: list[str]) -> None:
    fake = FakeIoSyscall()
    session = execute_xdp_socket(make_plan(), syscall=fake)
    io = XdpSocketIo(session)
    lines.append("== rings ==")
    rx = io.ring("rx")
    again = io.ring("rx")
    assert again is rx
    lines.append("ring-rx-stats " + compact(rx.stats()))
    tx = io.ring("tx")
    lines.append("ring-tx-stats " + compact(tx.stats()))
    start = tx.reserve(2)
    lines.append("ring-tx-reserve " + opt_text(start))
    tx.write_descs(
        start,
        [
            XdpDescriptor(addr=0x1000, length=60, options=0),
            XdpDescriptor(addr=0x2000, length=61, options=0),
        ],
    )
    tx.submit(2)
    peek = tx.peek(4)
    lines.append(f"ring-tx-peek start={peek[0]} count={peek[1]}")
    for desc in tx.read_descs(peek[0], peek[1]):
        lines.append(
            f"desc addr={desc.addr} length={desc.length} "
            f"options={desc.options}"
        )
    tx.release(2)
    lines.append("ring-tx-stats-after " + compact(tx.stats()))
    lines.append(
        "ring-tx-reserve-zero error "
        + attempt_text(lambda: tx.reserve(0))
    )
    fill = io.ring("fill")
    lines.append("ring-fill-stats " + compact(fill.stats()))
    fstart = fill.reserve(1)
    lines.append("ring-fill-reserve " + opt_text(fstart))
    fill.write_addrs(fstart, [0x4000])
    fill.submit(1)
    fpeek = fill.peek(2)
    lines.append(f"ring-fill-peek start={fpeek[0]} count={fpeek[1]}")
    for addr in fill.read_addrs(fpeek[0], fpeek[1]):
        lines.append(f"addr={addr}")
    fill.release(1)
    lines.append("ring-fill-stats-after " + compact(fill.stats()))
    completion = io.ring("completion")
    lines.append("ring-completion-stats " + compact(completion.stats()))
    lines.append("stats-after-rings " + compact(io.stats()))
    lines.append(
        "ring-unknown error "
        + attempt_text(lambda: io.ring("other"))
    )


def _wakeup_scenario(lines: list[str]) -> None:
    fake = FakeIoSyscall()
    session = execute_xdp_socket(make_plan(), syscall=fake)
    io = XdpSocketIo(session)
    lines.append("== wakeup ==")
    fill = io.ring("fill")
    lines.append(
        "fill-needs-wakeup-before " + bool_text(fill.needs_wakeup)
    )
    lines.append(
        "kick-if-needed-none " + wakeup_text(io.kick_if_needed("fill"))
    )
    fill.ring_flags = XDP_RING_NEED_WAKEUP
    lines.append(
        "fill-needs-wakeup-after " + bool_text(fill.needs_wakeup)
    )
    lines.append(
        "kick-if-needed-default "
        + wakeup_text(io.kick_if_needed("fill"))
    )
    lines.append(
        "kick-if-needed-custom "
        + wakeup_text(io.kick_if_needed("fill", reason="custom wakeup"))
    )
    lines.append("stats-after-wakeup " + compact(io.stats()))


def _v1_scenario(lines: list[str]) -> None:
    fake = FakeIoSyscall(version=1)
    session = execute_xdp_socket(make_plan(), syscall=fake)
    io = XdpSocketIo(session)
    lines.append("== v1 ==")
    tx = io.ring("tx")
    lines.append("v1-tx-flags " + opt_text(tx.ring_flags))
    lines.append("v1-tx-needs-wakeup " + bool_text(tx.needs_wakeup))
    lines.append(
        "v1-kick-if-needed " + wakeup_text(io.kick_if_needed("tx"))
    )

    def _set_flags() -> None:
        tx.ring_flags = 1

    lines.append(
        "v1-set-flags error " + attempt_text(_set_flags)
    )
    lines.append("v1-stats " + compact(io.stats()))


def _closed_scenario(lines: list[str]) -> None:
    fake = FakeIoSyscall()
    session = execute_xdp_socket(make_plan(), syscall=fake)
    io = XdpSocketIo(session)
    lines.append("== closed ==")
    io.kick()
    io.poll()
    io.ring("rx")
    session.close()
    lines.append(
        "closed-kick error " + attempt_text(lambda: io.kick())
    )
    lines.append(
        "closed-poll error " + attempt_text(lambda: io.poll())
    )
    lines.append(
        "closed-ring error " + attempt_text(lambda: io.ring("tx"))
    )
    lines.append(
        "closed-kick-if-needed error "
        + attempt_text(lambda: io.kick_if_needed("tx"))
    )
    lines.append("closed-stats " + compact(io.stats()))


def build_transcript() -> str:
    lines: list[str] = []
    _kick_scenario(lines)
    _poll_scenario(lines)
    _rings_scenario(lines)
    _wakeup_scenario(lines)
    _v1_scenario(lines)
    _closed_scenario(lines)
    return "\n".join(lines) + "\n"


def main() -> int:
    transcript = build_transcript()
    FIXTURES.mkdir(parents=True, exist_ok=True)
    out = FIXTURES / "xdp-io.expected.txt"
    out.write_text(transcript, encoding="utf-8", newline="\n")
    sys.stdout.write(transcript)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
