#!/usr/bin/env python3
"""Generate the Python-oracle fixture for the Blood AF_XDP ring packet pump
(``blood/xdppump.blood``: ``XdpRingPump`` FILL posting, RX frame consumption
including multi-buffer chains, app TX allocation/transmit, chunk release,
completion recycling, poll/kick and stats JSON).

Run from the repository root:

    python blood/parity/make_xdp_pump_fixtures.py

Drives ``firebreak.xdppump.XdpRingPump`` with a scripted simulated kernel
(the oracle script itself plays the kernel side over the mapped ring memory,
the same way the Blood in-memory test plays it over the modeled rings) and
writes the transcript to ``blood/fixtures/xdp-pump.expected.txt``.
``blood/xdppump_parity_tests.blood`` replays the same scenario and asserts
the identical transcript.

The Python UMEM lives at a real (page-aligned) ctypes buffer address; the
transcript normalizes ``stats()["umem_addr"]`` to the fixed modeled
``UMEM_ADDR`` the Blood test uses.
"""

from __future__ import annotations

import ctypes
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
    XDP_PKT_CONTD,
    XDP_USE_SG,
    XdpSocketPlan,
    pack_mmap_offsets,
    reference_mmap_offsets,
)
from firebreak.xdpexec import execute_xdp_socket  # noqa: E402
from firebreak.xdpio import POLLIN, XdpSocketIo  # noqa: E402
from firebreak.xdppump import XdpRingPump  # noqa: E402

UMEM_ADDR = 1048576
CHUNK_SIZE = 2048
CHUNK_COUNT = 8

_UMEM_LENGTH = CHUNK_SIZE * CHUNK_COUNT
_RAW_UMEM = (ctypes.c_ubyte * (_UMEM_LENGTH + 4096))()
_UMEM_BASE = (ctypes.addressof(_RAW_UMEM) + 4095) & ~4095


def compact(value: Any) -> str:
    return json.dumps(value, separators=(",", ":"))


def bool_text(value: bool) -> str:
    return "true" if value else "false"


def opt_text(value: int | None) -> str:
    return "none" if value is None else str(value)


def attempt(action: Callable[[], Any]) -> str:
    try:
        action()
    except Exception as exc:  # noqa: BLE001 - oracle records exact text
        return str(exc)
    return "ok"


def stats_text(pump: XdpRingPump) -> str:
    document = pump.stats()
    document["umem_addr"] = UMEM_ADDR
    return compact(document)


def owner_text(pump: XdpRingPump, addr: int) -> str:
    return pump._owners.get(addr, "free")  # noqa: SLF001 - oracle probe


def captured_text(frames: list[list[bytes]]) -> str:
    return compact(
        [[segment.decode("ascii") for segment in frame] for frame in frames]
    )


class FakeIoSyscall:
    """Simulated Linux AF_XDP kernel with real mapped ring memory."""

    def __init__(self, version: int = 2) -> None:
        self.offsets = reference_mmap_offsets(version)
        self.payload = pack_mmap_offsets(self.offsets)
        self.fd: int | None = None
        self.poll_revents: list[int] = []
        self._buffers: list[Any] = []

    def socket(self, domain: int, sock_type: int, protocol: int) -> int:
        assert (domain, sock_type, protocol) == (44, 3, 0)
        self.fd = 11
        return 11

    def setsockopt(
        self, fd: int, level: int, option: int, payload: Any
    ) -> None:
        assert fd == self.fd
        assert level == 283

    def getsockopt(
        self, fd: int, level: int, option: int, length: int
    ) -> bytes:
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
        pass

    def poll(self, fd: int, events: int, timeout_ms: int) -> int:
        assert fd == self.fd
        if not self.poll_revents:
            return 0
        return self.poll_revents.pop(0)

    def sendto(
        self, fd: int, data: bytes, flags: int, address: Any
    ) -> int:
        assert fd == self.fd
        return 0


def make_plan(bind_flags: int, tx_ring_size: int) -> XdpSocketPlan:
    return XdpSocketPlan(
        ifindex=2,
        queue_id=1,
        chunk_size=CHUNK_SIZE,
        chunk_count=CHUNK_COUNT,
        rx_ring_size=8,
        tx_ring_size=tx_ring_size,
        umem_addr=_UMEM_BASE,
        bind_flags=bind_flags,
    )


def new_pump(
    bind_flags: int, tx_ring_size: int
) -> tuple[Any, XdpRingPump]:
    fake = FakeIoSyscall()
    session = execute_xdp_socket(make_plan(bind_flags, tx_ring_size), syscall=fake)
    io = XdpSocketIo(session)
    pump = XdpRingPump(session, io=io)
    return fake, pump


class ScriptedKernel:
    """Kernel side of the modeled rings, played by the oracle script."""

    def __init__(self, pump: XdpRingPump) -> None:
        self.pump = pump

    def fill_addrs(self, max_count: int) -> list[int]:
        ring = self.pump.rings["fill"]
        start, count = ring.peek(max_count)
        if count == 0:
            return []
        addrs = list(ring.read_addrs(start, count))
        ring.release(count)
        return addrs

    def write_umem(self, addr: int, payload: bytes) -> None:
        ctypes.memmove(self.pump.umem_addr + addr, payload, len(payload))

    def read_umem(self, addr: int, length: int) -> bytes:
        return ctypes.string_at(self.pump.umem_addr + addr, length)

    def post_rx(self, addr: int, length: int, options: int) -> None:
        ring = self.pump.rings["rx"]
        start = ring.reserve(1)
        assert start is not None
        ring.write_descs(
            start, [XdpDescriptor(addr=addr, length=length, options=options)]
        )
        ring.submit(1)

    def deliver_fill(self, payload: bytes) -> int:
        addr = self.fill_addrs(1)[0]
        self.write_umem(addr, payload)
        self.post_rx(addr, len(payload), 0)
        return addr

    def post_completions(self, addrs: list[int]) -> None:
        ring = self.pump.rings["completion"]
        start = ring.reserve(len(addrs))
        assert start is not None
        ring.write_addrs(start, list(addrs))
        ring.submit(len(addrs))

    def post_completion(self, addr: int) -> None:
        self.post_completions([addr])

    def drain_tx(self) -> list[list[bytes]]:
        ring = self.pump.rings["tx"]
        start, count = ring.peek(ring.entries)
        if count == 0:
            return []
        descs = ring.read_descs(start, count)
        ring.release(count)
        frames: list[list[bytes]] = []
        current: list[bytes] = []
        for desc in descs:
            current.append(self.read_umem(desc.addr, desc.length))
            if not (desc.options & XDP_PKT_CONTD):
                frames.append(current)
                current = []
        self.post_completions([desc.addr for desc in descs])
        return frames


def single_scenario(lines: list[str]) -> None:
    fake, pump = new_pump(XDP_COPY, 2)
    kernel = ScriptedKernel(pump)
    lines.append("== single ==")
    lines.append("stats-fresh " + stats_text(pump))
    result = pump.poll(timeout_ms=0, events=POLLIN)
    lines.append("poll-timeout " + compact(result.to_dict()))
    fake.poll_revents = [POLLIN]
    result = pump.poll(timeout_ms=10, events=POLLIN)
    lines.append("poll-ready " + compact(result.to_dict()))
    lines.append("fill-first " + str(pump.provide_fill(5)))
    lines.append("stats-after-fill " + stats_text(pump))
    alpha_addr = kernel.deliver_fill(b"alpha")
    bravo_addr = kernel.deliver_fill(b"bravo")
    lines.append(f"deliver {alpha_addr} {bravo_addr}")
    lines.append("stats-after-deliver " + stats_text(pump))
    first = pump.consume_rx(1)
    frame_alpha = first[0]
    lines.append("consume-1 " + compact([frame.to_dict() for frame in first]))
    lines.append("consume-1-data " + frame_alpha.data.decode("ascii"))
    lines.append("stats-after-rx-1 " + stats_text(pump))
    rest = pump.consume_rx(4)
    lines.append("consume-rest " + compact([frame.to_dict() for frame in rest]))
    lines.append(
        "consume-rest-data "
        + "".join(frame.data.decode("ascii") for frame in rest)
    )
    lines.append("stats-after-rx " + stats_text(pump))
    empty = pump.consume_rx(1)
    lines.append("consume-empty " + compact([frame.to_dict() for frame in empty]))
    c1 = pump.alloc_chunk()
    c2 = pump.alloc_chunk()
    c3 = pump.alloc_chunk()
    lines.append(
        "alloc " + opt_text(c1) + " " + opt_text(c2) + " " + opt_text(c3)
    )
    assert c1 is not None and c2 is not None and c3 is not None
    lines.append("write-1 " + str(pump.write_chunk(c1, b"ping")))
    lines.append("transmit-1 " + bool_text(pump.transmit(c1, 4, 0)))
    lines.append("write-2 " + str(pump.write_chunk(c2, b"pong")))
    lines.append("transmit-2 " + bool_text(pump.transmit(c2, 4, 0)))
    lines.append("write-3 " + str(pump.write_chunk(c3, b"snap")))
    lines.append("transmit-full " + bool_text(pump.transmit(c3, 4, 0)))
    lines.append("stats-after-tx-full " + stats_text(pump))
    lines.append("drain-tx-1 " + captured_text(kernel.drain_tx()))
    lines.append("recycle-1 " + str(pump.recycle_completions()))
    lines.append("stats-after-recycle " + stats_text(pump))
    lines.append("transmit-retry " + bool_text(pump.transmit(c3, 4, 0)))
    record = pump.kick(reason="manual")
    lines.append("kick " + compact(record.to_dict()))
    lines.append("drain-tx-2 " + captured_text(kernel.drain_tx()))
    lines.append("recycle-2 " + str(pump.recycle_completions()))
    lines.append("transmit-frame " + bool_text(pump.transmit_frame(frame_alpha)))
    lines.append("drain-tx-3 " + captured_text(kernel.drain_tx()))
    lines.append("recycle-3 " + str(pump.recycle_completions()))
    lines.append(
        "release-chunk " + attempt(lambda: pump.release_chunk(rest[0].addr))
    )
    lines.append("stats-final " + stats_text(pump))


def errors_scenario(lines: list[str]) -> None:
    _fake, pump = new_pump(XDP_COPY, 4)
    kernel = ScriptedKernel(pump)
    lines.append("== errors ==")
    lines.append("fill-zero error " + attempt(lambda: pump.provide_fill(0)))
    lines.append("rx-zero error " + attempt(lambda: pump.consume_rx(0)))
    lines.append("fill " + str(pump.provide_fill(4)))
    lines.append("deliver-one " + str(kernel.deliver_fill(b"one")))
    consumed_one = pump.consume_rx(1)
    frame_one = consumed_one[0]
    lines.append(
        "consume-one " + compact([frame.to_dict() for frame in consumed_one])
    )
    lines.append("consume-one-data " + frame_one.data.decode("ascii"))
    kernel.post_rx(100, 4, 0)
    lines.append("rx-bad-addr error " + attempt(lambda: pump.consume_rx(1)))
    kernel.post_rx(2048, 4, 2)
    lines.append("rx-bad-options error " + attempt(lambda: pump.consume_rx(1)))
    kernel.post_rx(2048, 4, 1)
    lines.append(
        "rx-contd-without-sg error " + attempt(lambda: pump.consume_rx(1))
    )
    kernel.post_rx(2048, 2049, 0)
    lines.append("rx-too-long error " + attempt(lambda: pump.consume_rx(1)))
    kernel.post_rx(12288, 4, 0)
    lines.append("rx-free-owner error " + attempt(lambda: pump.consume_rx(1)))
    kernel.post_rx(frame_one.addr, 4, 0)
    lines.append("rx-rx-owner error " + attempt(lambda: pump.consume_rx(1)))
    kernel.post_rx(2048, 4, 0)
    kernel.post_rx(2048, 4, 0)
    lines.append("rx-duplicate error " + attempt(lambda: pump.consume_rx(2)))
    lines.append("stats-after-errors " + stats_text(pump))
    c1 = pump.alloc_chunk()
    c2 = pump.alloc_chunk()
    lines.append("alloc-ab " + opt_text(c1) + " " + opt_text(c2))
    assert c1 is not None and c2 is not None
    lines.append(
        "write-too-long error "
        + attempt(lambda: pump.write_chunk(c1, b"x" * 2049))
    )
    lines.append(
        "write-free error " + attempt(lambda: pump.write_chunk(12288, b"x"))
    )
    lines.append(
        "write-fill error " + attempt(lambda: pump.write_chunk(4096, b"x"))
    )
    lines.append("tx-zero-len error " + attempt(lambda: pump.transmit(c1, 0, 0)))
    lines.append(
        "tx-too-long error " + attempt(lambda: pump.transmit(c1, 2049, 0))
    )
    lines.append(
        "tx-options error " + attempt(lambda: pump.transmit(c1, 1, 4294967296))
    )
    lines.append(
        "tx-not-owned error " + attempt(lambda: pump.transmit(12288, 1, 0))
    )
    lines.append("write-a " + str(pump.write_chunk(c1, b"ok")))
    lines.append("tx-a " + bool_text(pump.transmit(c1, 2, 0)))
    lines.append("dump-tx " + captured_text(kernel.drain_tx()))
    kernel.post_completion(4096)
    lines.append("recycle-owner error " + attempt(lambda: pump.recycle_completions()))
    kernel.post_completion(c1)
    kernel.post_completion(c1)
    lines.append(
        "recycle-duplicate error " + attempt(lambda: pump.recycle_completions())
    )
    kernel.post_completion(100)
    lines.append(
        "recycle-bad-addr error " + attempt(lambda: pump.recycle_completions())
    )
    kernel.post_completion(c1)
    lines.append("recycle-ok " + str(pump.recycle_completions()))
    lines.append("release-free error " + attempt(lambda: pump.release_chunk(12288)))
    lines.append("release-fill error " + attempt(lambda: pump.release_chunk(4096)))
    lines.append("release-app " + attempt(lambda: pump.release_chunk(c2)))
    lines.append(
        "release-chunks-empty error "
        + attempt(lambda: pump.release_chunks([]))
    )
    a = pump.alloc_chunk()
    b = pump.alloc_chunk()
    lines.append("alloc-cd " + opt_text(a) + " " + opt_text(b))
    assert a is not None and b is not None
    lines.append(
        "release-chunks-dup error "
        + attempt(lambda: pump.release_chunks([a, a]))
    )
    lines.append(
        "release-chunks-bad error "
        + attempt(lambda: pump.release_chunks([a, 4096]))
    )
    lines.append("owner-a-after-bad " + owner_text(pump, a))
    lines.append(
        "release-chunks-ok " + attempt(lambda: pump.release_chunks([a, b]))
    )
    lines.append("owner-a-after " + owner_text(pump, a))
    lines.append(
        "txchunks-empty error " + attempt(lambda: pump.transmit_chunks([]))
    )
    d = pump.alloc_chunk()
    e = pump.alloc_chunk()
    lines.append("alloc-de " + opt_text(d) + " " + opt_text(e))
    assert d is not None and e is not None
    lines.append(
        "txchunks-dup error "
        + attempt(lambda: pump.transmit_chunks([(d, 1), (d, 1)]))
    )
    lines.append(
        "txchunks-nosg error "
        + attempt(lambda: pump.transmit_chunks([(d, 1), (e, 1)]))
    )
    lines.append(
        "txchunks-notowned error "
        + attempt(lambda: pump.transmit_chunks([(4096, 1)]))
    )
    lines.append(
        "txchunks-zero-len error "
        + attempt(lambda: pump.transmit_chunks([(d, 0)]))
    )
    lines.append(
        "txchunks-too-long error "
        + attempt(lambda: pump.transmit_chunks([(d, 2049)]))
    )
    exhausted = 0
    while True:
        got = pump.alloc_chunk()
        if got is None:
            break
        exhausted += 1
    lines.append("alloc-exhausted " + str(exhausted))
    lines.append("alloc-none " + opt_text(pump.alloc_chunk()))
    lines.append("stats-before-close " + stats_text(pump))
    pump.session.close()
    lines.append("closed-fill error " + attempt(lambda: pump.provide_fill(1)))
    lines.append("closed-rx error " + attempt(lambda: pump.consume_rx(1)))
    lines.append("closed-alloc error " + attempt(lambda: pump.alloc_chunk()))
    lines.append(
        "closed-write error " + attempt(lambda: pump.write_chunk(d, b"x"))
    )
    lines.append(
        "closed-tx error " + attempt(lambda: pump.transmit(d, 1, 0))
    )
    lines.append(
        "closed-txchunks error "
        + attempt(lambda: pump.transmit_chunks([(d, 1)]))
    )
    lines.append(
        "closed-txframe error " + attempt(lambda: pump.transmit_frame(frame_one))
    )
    lines.append(
        "closed-release error " + attempt(lambda: pump.release_chunk(d))
    )
    lines.append(
        "closed-releasechunks error "
        + attempt(lambda: pump.release_chunks([d]))
    )
    lines.append(
        "closed-recycle error " + attempt(lambda: pump.recycle_completions())
    )
    lines.append(
        "closed-poll error "
        + attempt(lambda: pump.poll(timeout_ms=0, events=POLLIN))
    )
    lines.append("closed-kick error " + attempt(lambda: pump.kick()))
    lines.append("closed-stats " + stats_text(pump))


def sg_scenario(lines: list[str]) -> None:
    _fake, pump = new_pump(XDP_COPY | XDP_USE_SG, 4)
    kernel = ScriptedKernel(pump)
    lines.append("== sg ==")
    lines.append("stats-fresh " + stats_text(pump))
    lines.append("fill " + str(pump.provide_fill(6)))
    head, tail = kernel.fill_addrs(2)
    kernel.write_umem(head, b"head")
    kernel.write_umem(tail, b"tail")
    kernel.post_rx(head, 4, XDP_PKT_CONTD)
    kernel.post_rx(tail, 4, 0)
    s1, s2, s3 = kernel.fill_addrs(3)
    kernel.write_umem(s1, b"a")
    kernel.write_umem(s2, b"bb")
    kernel.write_umem(s3, b"ccc")
    kernel.post_rx(s1, 1, XDP_PKT_CONTD)
    kernel.post_rx(s2, 2, XDP_PKT_CONTD)
    kernel.post_rx(s3, 3, 0)
    lines.append("deliver-single " + str(kernel.deliver_fill(b"done")))
    lines.append("stats-after-deliver " + stats_text(pump))
    chain1 = pump.consume_rx(1)
    frame_chain1 = chain1[0]
    lines.append("consume-chain1 " + compact([frame.to_dict() for frame in chain1]))
    lines.append("consume-chain1-data " + frame_chain1.data.decode("ascii"))
    lines.append(
        "consume-chain1-addrs "
        + compact(list(frame_chain1.chunk_addrs()))
    )
    rest = pump.consume_rx(4)
    lines.append("consume-rest " + compact([frame.to_dict() for frame in rest]))
    frame_chain2 = rest[0]
    frame_single = rest[1]
    lines.append(
        "consume-rest-data "
        + " ".join(frame.data.decode("ascii") for frame in rest)
    )
    lines.append("stats-after-rx " + stats_text(pump))
    lines.append(
        "tx-frame-chain1 " + bool_text(pump.transmit_frame(frame_chain1))
    )
    lines.append("dump-tx-1 " + captured_text(kernel.drain_tx()))
    lines.append("recycle-1 " + str(pump.recycle_completions()))
    lines.append(
        "tx-frame-chain2 " + bool_text(pump.transmit_frame(frame_chain2))
    )
    lines.append("dump-tx-2 " + captured_text(kernel.drain_tx()))
    lines.append("recycle-2 " + str(pump.recycle_completions()))
    lines.append("fill-more " + str(pump.provide_fill(2)))
    dangling, spare = kernel.fill_addrs(2)
    kernel.write_umem(dangling, b"half")
    kernel.post_rx(dangling, 4, XDP_PKT_CONTD)
    lines.append(
        "rx-incomplete-chain error " + attempt(lambda: pump.consume_rx(1))
    )
    kernel.write_umem(spare, b"ok!")
    kernel.post_rx(spare, 3, 0)
    tail_frames = pump.consume_rx(1)
    frame_tail = tail_frames[0]
    lines.append(
        "consume-tail " + compact([frame.to_dict() for frame in tail_frames])
    )
    lines.append("consume-tail-data " + frame_tail.data.decode("ascii"))
    lines.append(
        "tx-chunks-two "
        + bool_text(
            pump.transmit_chunks(
                [(frame_single.addr, 4), (frame_tail.addr, 3)]
            )
        )
    )
    lines.append("dump-tx-3 " + captured_text(kernel.drain_tx()))
    lines.append("recycle-3 " + str(pump.recycle_completions()))
    lines.append("stats-final " + stats_text(pump))


def ctor_scenario(lines: list[str]) -> None:
    lines.append("== ctor ==")
    fake = FakeIoSyscall()
    session = execute_xdp_socket(make_plan(XDP_COPY, 4), syscall=fake)
    session.close()
    lines.append(
        "closed-ctor error " + attempt(lambda: XdpRingPump(session))
    )
    fake2 = FakeIoSyscall()
    session2 = execute_xdp_socket(make_plan(XDP_COPY, 4), syscall=fake2)
    session2.umem_addr = 0
    lines.append("no-umem-ctor error " + attempt(lambda: XdpRingPump(session2)))


def build_transcript() -> str:
    lines: list[str] = []
    ctor_scenario(lines)
    single_scenario(lines)
    errors_scenario(lines)
    sg_scenario(lines)
    return "\n".join(lines) + "\n"


def main() -> int:
    text = build_transcript()
    FIXTURES.mkdir(parents=True, exist_ok=True)
    (FIXTURES / "xdp-pump.expected.txt").write_text(text, encoding="ascii")
    sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
