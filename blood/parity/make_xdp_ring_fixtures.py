#!/usr/bin/env python3
"""Generate the Python-oracle fixture for the Blood ``XdpRingBuffer`` and
``firebreak.xdpio`` poll/pollfd port.

Run from the repository root:

    python blood/parity/make_xdp_ring_fixtures.py

Drives ``firebreak.xdpabi.XdpRingBuffer`` and the pure ``firebreak.xdpio``
poll helpers through a deterministic scenario and writes the transcript to
``blood/fixtures/xdp-ring.expected.txt``. ``blood/xdpring_tests.blood``
replays the same scenario and asserts the identical transcript.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "blood" / "fixtures"

if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from firebreak.xdpabi import (  # noqa: E402
    XdpDescriptor,
    XdpRingBuffer,
    XdpRingOffset,
    reference_mmap_offsets,
)
from firebreak.xdpio import (  # noqa: E402
    MSG_DONTWAIT,
    POLLERR,
    POLLHUP,
    POLLIN,
    POLLNVAL,
    POLLOUT,
    XdpPollResult,
    pack_pollfd,
    poll_flag_names,
    unpack_pollfd,
)


def _flag_text(value: int | None) -> str:
    return "none" if value is None else str(value)


def _stats_line(ring: XdpRingBuffer) -> str:
    s = ring.stats()
    return (
        f"stats {s['name']} {s['kind']} entries={s['entries']} "
        f"producer={s['producer']} consumer={s['consumer']} "
        f"occupied={s['occupied']} free={s['free']} "
        f"available={s['available']} ring_flags={_flag_text(s['ring_flags'])} "
        f"reserve_failures={s['reserve_failures']} "
        f"entries_produced={s['entries_produced']} "
        f"entries_consumed={s['entries_consumed']}"
    )


def _desc_line(desc: XdpDescriptor) -> str:
    return f"desc addr={desc.addr} length={desc.length} options={desc.options}"


def _poll_line(result: XdpPollResult) -> str:
    event_names = ",".join(poll_flag_names(result.events))
    flag_names = ",".join(result.flag_names)
    return (
        f"poll fd={result.fd} events=0x{result.events:x}[{event_names}] "
        f"revents=0x{result.revents:x}[{flag_names}] "
        f"timeout_ms={result.timeout_ms} "
        f"timed_out={'true' if result.timed_out else 'false'} "
        f"ready={'true' if result.ready else 'false'} "
        f"rx_ready={'true' if result.rx_ready else 'false'} "
        f"tx_ready={'true' if result.tx_ready else 'false'} "
        f"error={'true' if result.error else 'false'} "
        f"hangup={'true' if result.hangup else 'false'} "
        f"invalid={'true' if result.invalid else 'false'}"
    )


def _err(fn, *args) -> str:
    try:
        fn(*args)
    except (ValueError, KeyError, IndexError) as exc:
        return str(exc)
    return "ok"


def _reserve(lines: list[str], ring: XdpRingBuffer, count: int) -> int | None:
    start = ring.reserve(count)
    lines.append(f"reserve count={count} start={'none' if start is None else start}")
    return start


def _peek(lines: list[str], ring: XdpRingBuffer, max_count: int) -> tuple[int, int]:
    start, count = ring.peek(max_count)
    lines.append(f"peek max={max_count} start={start} count={count}")
    return start, count


def _drain_desc(lines: list[str], ring: XdpRingBuffer, max_count: int) -> None:
    while True:
        start, count = _peek(lines, ring, max_count)
        if count == 0:
            return
        for desc in ring.read_descs(start, count):
            lines.append(_desc_line(desc))
        ring.release(count)


def _drain_addr(lines: list[str], ring: XdpRingBuffer, max_count: int) -> None:
    while True:
        start, count = _peek(lines, ring, max_count)
        if count == 0:
            return
        for addr in ring.read_addrs(start, count):
            lines.append(f"addr={addr}")
        ring.release(count)


def _set_producer_err(ring: XdpRingBuffer, value: int) -> str:
    try:
        ring.producer = value
    except ValueError as exc:
        return str(exc)
    return "ok"


def _set_consumer_err(ring: XdpRingBuffer, value: int) -> str:
    try:
        ring.consumer = value
    except ValueError as exc:
        return str(exc)
    return "ok"


def _desc_scenario(lines: list[str], offsets) -> None:
    ring = XdpRingBuffer(bytearray(1024), 8, offsets.rx, kind="desc", name="rx")
    lines.append(_stats_line(ring))
    start = _reserve(lines, ring, 3)
    ring.write_descs(
        start,
        [
            XdpDescriptor(addr=2048, length=64, options=0),
            XdpDescriptor(addr=4096, length=128, options=1),
            XdpDescriptor(addr=6144, length=256, options=2),
        ],
    )
    ring.submit(3)
    lines.append(_stats_line(ring))
    _drain_desc(lines, ring, 2)
    lines.append(_stats_line(ring))
    start = _reserve(lines, ring, 6)
    ring.write_descs(
        start,
        [
            XdpDescriptor(addr=8192 + 2048 * i, length=64 + i, options=i)
            for i in range(6)
        ],
    )
    ring.submit(6)
    lines.append(_stats_line(ring))
    _drain_desc(lines, ring, 100)
    lines.append(_stats_line(ring))
    # errors with a clean, drained ring
    lines.append(f"producer-ok {_set_producer_err(ring, 12)}")
    lines.append(f"consumer-ok {_set_consumer_err(ring, 12)}")
    lines.append(_stats_line(ring))
    lines.append(f"reserve-zero error {_err(ring.reserve, 0)}")
    lines.append(f"peek-zero error {_err(ring.peek, 0)}")
    lines.append(
        "write-no-reserve error "
        f"{_err(ring.write_descs, 0, [XdpDescriptor(addr=1, length=1, options=0)])}"
    )
    lines.append(f"submit-no-reserve error {_err(ring.submit, 1)}")
    lines.append(f"release-too-many error {_err(ring.release, 1)}")
    lines.append(f"read-unpeeked error {_err(ring.read_descs, 0, 1)}")
    lines.append(f"write-addrs-on-desc error {_err(ring.write_addrs, 0, [2048])}")
    lines.append(f"read-addrs-on-desc error {_err(ring.read_addrs, 0, 1)}")
    # pending-write checks
    start = _reserve(lines, ring, 2)
    lines.append(f"producer-pending error {_set_producer_err(ring, 5)}")
    lines.append(
        "write-short error "
        f"{_err(ring.write_descs, start, [XdpDescriptor(addr=1, length=1, options=0)])}"
    )
    wrong_start = [
        XdpDescriptor(addr=1, length=1, options=0),
        XdpDescriptor(addr=2, length=2, options=0),
    ]
    lines.append(
        "write-wrong-start error "
        f"{_err(ring.write_descs, start + 1, wrong_start)}"
    )
    ring.write_descs(
        start,
        [
            XdpDescriptor(addr=20480, length=64, options=0),
            XdpDescriptor(addr=22528, length=96, options=1),
        ],
    )
    lines.append(f"submit-short error {_err(ring.submit, 1)}")
    lines.append(f"reserve-pending error {_err(ring.reserve, 1)}")
    ring.submit(2)
    _drain_desc(lines, ring, 2)
    lines.append(_stats_line(ring))
    # full-ring reserve failure
    start = _reserve(lines, ring, 8)
    ring.write_descs(
        start,
        [
            XdpDescriptor(addr=32768 + 64 * i, length=32, options=0)
            for i in range(8)
        ],
    )
    ring.submit(8)
    lines.append(_stats_line(ring))
    _reserve(lines, ring, 1)
    lines.append(_stats_line(ring))
    _drain_desc(lines, ring, 8)
    lines.append(_stats_line(ring))


def _addr_scenario(lines: list[str], offsets) -> None:
    ring = XdpRingBuffer(bytearray(512), 4, offsets.fill, kind="addr", name="fill")
    lines.append(_stats_line(ring))
    start = _reserve(lines, ring, 2)
    ring.write_addrs(start, [2048, 4096])
    ring.submit(2)
    _drain_addr(lines, ring, 4)
    lines.append(_stats_line(ring))
    start = _reserve(lines, ring, 3)
    ring.write_addrs(start, [6144, 8192, 10240])
    ring.submit(3)
    _drain_addr(lines, ring, 4)
    lines.append(_stats_line(ring))
    start = _reserve(lines, ring, 4)
    ring.write_addrs(start, [2048, 4096, 6144, 8192])
    ring.submit(4)
    lines.append(_stats_line(ring))
    _reserve(lines, ring, 1)
    lines.append(_stats_line(ring))
    lines.append(
        "write-descs-on-addr error "
        f"{_err(ring.write_descs, 0, [XdpDescriptor(addr=1, length=1, options=0)])}"
    )
    lines.append(f"read-descs-on-addr error {_err(ring.read_descs, 0, 1)}")
    lines.append(f"write-addrs-no-reserve error {_err(ring.write_addrs, 0, [2048])}")
    _drain_addr(lines, ring, 4)
    lines.append(_stats_line(ring))
    start = _reserve(lines, ring, 2)
    lines.append(
        f"write-addrs-wrong-start error {_err(ring.write_addrs, start + 1, [1, 2])}"
    )
    lines.append(f"write-addrs-short error {_err(ring.write_addrs, start, [1])}")
    ring.write_addrs(start, [1, 2])
    lines.append(f"submit-wrong-count error {_err(ring.submit, 1)}")
    ring.submit(2)
    _drain_addr(lines, ring, 2)
    lines.append(_stats_line(ring))
    lines.append(f"read-out-of-peek error {_err(ring.read_addrs, 0, 1)}")
    lines.append(f"release-zero-ok {_err(ring.release, 0)}")


def _flags_scenario(lines: list[str], offsets) -> None:
    v2 = XdpRingBuffer(bytearray(1024), 8, offsets.rx, kind="desc", name="rx")
    lines.append(_stats_line(v2))
    v2.ring_flags = 1
    lines.append(f"needs_wakeup={'true' if v2.needs_wakeup else 'false'}")
    lines.append(_stats_line(v2))
    v2.ring_flags = 0
    lines.append(f"needs_wakeup={'true' if v2.needs_wakeup else 'false'}")
    v2.ring_flags = 0xFFFFFFFF
    lines.append(f"ring_flags-max error {_err(setattr, v2, 'ring_flags', 0x100000000)}")
    lines.append(_stats_line(v2))
    v1_offsets = reference_mmap_offsets(1)
    v1 = XdpRingBuffer(bytearray(1024), 8, v1_offsets.rx, kind="desc", name="rx")
    lines.append(_stats_line(v1))
    lines.append(f"needs_wakeup={'true' if v1.needs_wakeup else 'false'}")
    lines.append(f"v1-flags error {_err(setattr, v1, 'ring_flags', 1)}")


def _constructor_scenario(lines: list[str], offsets) -> None:
    cases = [
        (
            "bad-kind",
            lambda: XdpRingBuffer(
                bytearray(1024), 8, offsets.rx, kind="bogus", name="rx"
            ),
        ),
        (
            "bad-entries",
            lambda: XdpRingBuffer(
                bytearray(1024), 3, offsets.rx, kind="desc", name="rx"
            ),
        ),
        (
            "zero-entries",
            lambda: XdpRingBuffer(
                bytearray(1024), 0, offsets.rx, kind="desc", name="rx"
            ),
        ),
        (
            "short-buffer",
            lambda: XdpRingBuffer(
                bytearray(400), 8, offsets.rx, kind="desc", name="rx"
            ),
        ),
        (
            "short-producer",
            lambda: XdpRingBuffer(
                bytearray(104),
                8,
                XdpRingOffset(producer=200, consumer=208, desc=320, flags=None),
                kind="desc",
                name="rx",
            ),
        ),
        (
            "short-flags",
            lambda: XdpRingBuffer(
                bytearray(1024),
                8,
                XdpRingOffset(producer=0, consumer=128, desc=320, flags=1022),
                kind="desc",
                name="rx",
            ),
        ),
    ]
    for label, build in cases:
        lines.append(f"ctor-{label} error {_err(build)}")


def _poll_scenario(lines: list[str]) -> None:
    packed = pack_pollfd(3, POLLIN | POLLOUT)
    lines.append(f"pollfd-hex {packed.hex()}")
    lines.append(f"pollfd-msg-dontwait {MSG_DONTWAIT}")
    fd, events, revents = unpack_pollfd(packed)
    lines.append(f"pollfd fd={fd} events={events} revents={revents}")
    big = pack_pollfd(0x7FFFFFFF, 0xFFFF)
    lines.append(f"pollfd-big-hex {big.hex()}")
    lines.append(f"pollfd-fd-range error {_err(pack_pollfd, 0x80000000, 1)}")
    lines.append(f"pollfd-events-range error {_err(pack_pollfd, 1, 0x10000)}")
    lines.append(f"pollfd-short error {_err(unpack_pollfd, b'1234567')}")
    for bits in (0, POLLIN, POLLIN | POLLOUT, POLLERR | POLLHUP | POLLNVAL, 0x3F):
        names = ",".join(poll_flag_names(bits))
        lines.append(f"flags bits=0x{bits:x} names=[{names}]")
    lines.append(f"flags-range error {_err(poll_flag_names, 0x10000)}")
    lines.append(
        _poll_line(
            XdpPollResult(
                fd=3,
                events=POLLIN | POLLOUT,
                revents=POLLIN | POLLHUP,
                timeout_ms=10,
            )
        )
    )
    lines.append(
        _poll_line(
            XdpPollResult(
                fd=3, events=POLLIN | POLLOUT, revents=0, timeout_ms=10
            )
        )
    )
    lines.append(
        _poll_line(
            XdpPollResult(
                fd=7,
                events=POLLIN,
                revents=POLLERR | POLLNVAL,
                timeout_ms=0,
            )
        )
    )


def build_transcript() -> str:
    offsets = reference_mmap_offsets(2)
    lines: list[str] = []
    lines.append("== desc ring ==")
    _desc_scenario(lines, offsets)
    lines.append("== addr ring ==")
    _addr_scenario(lines, offsets)
    lines.append("== flags ==")
    _flags_scenario(lines, offsets)
    lines.append("== constructor ==")
    _constructor_scenario(lines, offsets)
    lines.append("== poll ==")
    _poll_scenario(lines)
    return "\n".join(lines) + "\n"


def main() -> int:
    transcript = build_transcript()
    FIXTURES.mkdir(parents=True, exist_ok=True)
    out = FIXTURES / "xdp-ring.expected.txt"
    out.write_text(transcript, encoding="utf-8", newline="\n")
    sys.stdout.write(transcript)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
