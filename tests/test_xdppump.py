"""Tests for the AF_XDP ring I/O pump over mapped rings (CPU reference)."""

from __future__ import annotations

import ctypes

import pytest

from firebreak.livepath import CpuBatchClassifier, LivePath
from firebreak.pcap import RawFrame
from firebreak.rules import parse_rules_text
from firebreak.xdp import XdpPeer, XdpSocket
from firebreak.xdpabi import (
    XDP_COPY,
    XDP_PKT_CONTD,
    XDP_USE_SG,
    XdpDescriptor,
    XdpSocketPlan,
)
from firebreak.xdpsim import SimulatedXdpKernel
from firebreak.xdpexec import (
    XdpExecError,
    XdpSyscallError,
    execute_xdp_socket,
)
from firebreak.xdpio import POLLIN, XdpSocketIo
from firebreak.xdppump import XdpRingPump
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


def make_plan(**overrides):
    options = {
        "ifindex": 2,
        "queue_id": 0,
        "chunk_size": 2048,
        "chunk_count": 8,
        "rx_ring_size": 4,
        "tx_ring_size": 4,
        "bind_flags": XDP_COPY,
    }
    options.update(overrides)
    return XdpSocketPlan(**options)


# Production simulated AF_XDP kernel reference model.
FakeRingKernel = SimulatedXdpKernel


def make_pump(frames=(), *, auto_service=True, **plan_overrides):
    plan = make_plan(**plan_overrides)
    kernel = FakeRingKernel(plan, frames)
    kernel.auto_service = auto_service
    session = execute_xdp_socket(plan, syscall=kernel)
    pump = XdpRingPump(session)
    return pump, kernel, session


def sample_payloads():
    return [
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


def test_pump_builds_ring_views_from_session():
    pump, kernel, session = make_pump()
    assert pump.session is session
    assert pump.io.session is session
    assert pump.io.syscall is kernel
    assert pump.chunk_size == 2048
    assert pump.chunk_count == 8
    assert pump.umem_length == 16384
    assert pump.free_chunks == 8
    assert pump.owned_chunks == 0
    assert (pump.fill.kind, pump.fill.entries) == ("addr", 4)
    assert (pump.rx.kind, pump.rx.entries) == ("desc", 4)
    assert (pump.tx.kind, pump.tx.entries) == ("desc", 4)
    assert (pump.completion.kind, pump.completion.entries) == ("addr", 4)
    assert pump.fill.offsets == session.offsets.fill
    assert pump.rx.offsets == session.offsets.rx
    assert pump.tx.offsets == session.offsets.tx
    assert pump.completion.offsets == session.offsets.completion
    assert pump.umem_addr == session.umem_addr == kernel.umem_addr
    stats = pump.stats()
    assert stats["free_chunks"] == 8
    assert stats["kicks"] == 0
    assert stats["polls"] == 0
    assert stats["rings"]["rx"]["entries"] == 4
    assert stats["rings"]["completion"]["available"] == 0


def test_pump_rejects_bad_sessions_and_boundaries():
    with pytest.raises(ValueError):
        XdpRingPump(object())
    pump, kernel, session = make_pump()
    with pytest.raises(ValueError):
        XdpRingPump(session, io=object())
    other_plan = make_plan()
    other_kernel = FakeRingKernel(other_plan)
    other_session = execute_xdp_socket(other_plan, syscall=other_kernel)
    with pytest.raises(ValueError):
        XdpRingPump(session, io=XdpSocketIo(other_session))

    class PartialBoundary:
        def sendto(self, fd, payload, flags, address=None):
            return 0

    with pytest.raises(ValueError) as exc_info:
        XdpSocketIo(session, syscall=PartialBoundary())
    assert "poll()" in str(exc_info.value)
    session.close()
    with pytest.raises(ValueError):
        XdpRingPump(session)
    with pytest.raises(XdpExecError):
        pump.provide_fill(1)
    with pytest.raises(XdpExecError):
        pump.consume_rx(1)
    with pytest.raises(XdpExecError):
        pump.alloc_chunk()
    with pytest.raises(XdpExecError):
        pump.write_chunk(0, b"x")
    with pytest.raises(XdpExecError):
        pump.transmit(0, 1)
    with pytest.raises(XdpExecError):
        pump.release_chunk(0)
    with pytest.raises(XdpExecError):
        pump.recycle_completions()
    with pytest.raises(XdpExecError):
        pump.poll(0)
    with pytest.raises(XdpExecError):
        pump.kick()


def test_pump_provide_fill_and_consume_rx():
    payloads = sample_payloads()[:2]
    pump, kernel, session = make_pump(payloads)
    assert pump.poll(0).timed_out
    assert pump.polls == 1
    assert pump.poll_ready == 0
    assert kernel.poll_timeouts == 1
    posted = pump.provide_fill(4)
    assert posted == 4
    assert pump.fill_posted == 4
    assert pump.kicks == 1
    assert kernel.kicks == 1
    assert [w.reason for w in pump.io.wakeups] == ["fill"]
    assert pump.io.wakeups[0].to_dict() == {
        "fd": session.fd,
        "flags": 0x40,
        "bytes_sent": 0,
        "reason": "fill",
    }
    assert kernel.delivered == 2
    assert pump.owned_chunks == 4
    assert pump.free_chunks == 4
    assert pump.fill.available == 2
    result = pump.poll(10)
    assert result.revents == POLLIN
    assert result.rx_ready
    assert pump.poll_ready == 1
    frames = pump.consume_rx(2)
    assert [frame.data for frame in frames] == payloads
    assert [frame.addr for frame in frames] == [0, 2048]
    assert [frame.length for frame in frames] == [len(p) for p in payloads]
    assert all(frame.options == 0 for frame in frames)
    assert frames[0].to_dict() == {
        "addr": 0,
        "length": len(payloads[0]),
        "options": 0,
        "data_length": len(payloads[0]),
        "segment_count": 1,
        "segments": [
            {
                "addr": 0,
                "length": len(payloads[0]),
                "options": 0,
            }
        ],
    }
    assert pump.rx_consumed == 2
    assert pump.rx_bytes == sum(len(p) for p in payloads)
    assert pump.rx.available == 0
    assert pump.kicks == 1
    assert pump.consume_rx(2) == []
    # two chunks went back on the FILL ring after delivery, two are held
    assert pump.owned_chunks == 4
    assert pump.free_chunks == 4


def test_pump_release_transmit_and_recycle():
    payloads = sample_payloads()[:3]
    pump, kernel, session = make_pump(payloads)
    pump.provide_fill(4)
    frames = pump.consume_rx(3)
    assert [frame.addr for frame in frames] == [0, 2048, 4096]
    pump.release_chunk(frames[1].addr)
    assert pump.free_chunks == 5
    assert pump.chunks_freed == 1
    assert pump.write_chunk(frames[0].addr, payloads[0]) == len(payloads[0])
    assert pump.transmit(frames[0].addr, frames[0].length, options=4) is True
    assert pump.transmit(frames[2].addr, frames[2].length) is True
    assert pump.kicks == 3
    assert kernel.kicks == 3
    assert [w.reason for w in pump.io.wakeups] == ["fill", "tx", "tx"]
    assert kernel.tx_consumed == 2
    assert kernel.completions_posted == 2
    assert [d.addr for d in kernel.tx_descriptors] == [0, 4096]
    assert [d.options for d in kernel.tx_descriptors] == [4, 0]
    assert kernel.captured_tx == [payloads[0], payloads[2]]
    assert pump.tx_submitted == 2
    assert pump.tx_bytes == len(payloads[0]) + len(payloads[2])
    assert pump.tx.available == 0
    assert pump.recycle_completions() == 2
    assert pump.completions_recycled == 2
    assert pump.completion.available == 0
    assert pump.free_chunks == 7
    assert pump.owned_chunks == 1
    assert pump.recycle_completions() == 0


def test_pump_app_owned_chunk_tx():
    pump, kernel, session = make_pump()
    addr = pump.alloc_chunk()
    assert addr == 0
    assert pump.write_chunk(addr, b"hello-af-xdp") == 12
    assert pump.transmit(addr, 12) is True
    assert kernel.captured_tx == [b"hello-af-xdp"]
    assert pump.recycle_completions() == 1
    assert pump.free_chunks == 8
    assert pump.owned_chunks == 0
    assert pump.stats()["tx_submitted"] == 1


def test_pump_alloc_chunk_exhaustion():
    pump, kernel, session = make_pump(chunk_count=2)
    assert pump.alloc_chunk() == 0
    assert pump.alloc_chunk() == 2048
    assert pump.alloc_chunk() is None
    assert pump.alloc_chunk() is None
    assert pump.alloc_failures == 2
    assert pump.free_chunks == 0
    assert pump.owned_chunks == 2
    assert pump.stats()["alloc_failures"] == 2


def test_pump_tx_ring_full_returns_false():
    pump, kernel, session = make_pump(
        rx_ring_size=4, tx_ring_size=2, auto_service=False
    )
    addrs = [pump.alloc_chunk() for _ in range(3)]
    for addr in addrs:
        pump.write_chunk(addr, b"frame")
    assert pump.transmit(addrs[0], 5) is True
    assert pump.transmit(addrs[1], 5) is True
    assert pump.tx.available == 2
    assert pump.transmit(addrs[2], 5) is False
    assert pump.tx.reserve_failures == 1
    assert pump.tx_submitted == 2
    assert pump.kicks == 2
    kernel.service()
    assert kernel.tx_consumed == 2
    assert pump.recycle_completions() == 2
    assert pump.transmit(addrs[2], 5) is True
    kernel.service()
    assert pump.recycle_completions() == 1
    assert kernel.captured_tx == [b"frame", b"frame", b"frame"]
    assert pump.free_chunks == 8
    assert pump.owned_chunks == 0


def test_pump_provide_fill_limits_and_idle():
    pump, kernel, session = make_pump(sample_payloads(), rx_ring_size=4)
    # the FILL ring size caps one provide_fill below the request
    assert pump.provide_fill(8) == 4
    assert kernel.delivered == 4
    frames = pump.consume_rx(4)
    assert len(frames) == 4
    assert pump.provide_fill(8) == 4
    assert kernel.delivered == 5
    frames.extend(pump.consume_rx(4))
    assert len(frames) == 5
    # every chunk is now held by the pump, so nothing more can be posted
    assert pump.free_chunks == 0
    assert pump.owned_chunks == 8
    assert pump.provide_fill(8) == 0


def test_pump_poll_times_out_when_idle():
    pump, kernel, session = make_pump()
    assert pump.poll(5).timed_out
    assert pump.polls == 1
    assert pump.poll_ready == 0
    assert pump.poll(-1).timed_out
    assert pump.polls == 2
    assert pump.io.timed_out_polls == 2
    assert pump.stats()["timed_out_polls"] == 2


def test_pump_validates_arguments():
    pump, kernel, session = make_pump()
    for bad in (0, -1, True, 1.5, "2"):
        with pytest.raises(ValueError):
            pump.provide_fill(bad)
        with pytest.raises(ValueError):
            pump.consume_rx(bad)
    for bad in (-2, True, 1.5, "0"):
        with pytest.raises(ValueError):
            pump.poll(bad)
    for bad in (-1, 1, 17, 2049, 16384, 16385, True, 1.0, "0"):
        with pytest.raises(ValueError):
            pump.chunk_offset(bad)
    addr = pump.alloc_chunk()
    with pytest.raises(ValueError):
        pump.write_chunk(addr, "not-bytes")
    with pytest.raises(ValueError):
        pump.write_chunk(addr, b"x" * 2049)
    for bad in (0, -1, 2049, True, "5"):
        with pytest.raises(ValueError):
            pump.transmit(addr, bad)
    for bad in (-1, 2**32, True, "0"):
        with pytest.raises(ValueError):
            pump.transmit(addr, 5, options=bad)
    with pytest.raises(ValueError):
        pump.transmit(2048, 5)
    with pytest.raises(ValueError):
        pump.release_chunk(2048)
    with pytest.raises(ValueError):
        pump.write_chunk(2048, b"x")
    assert pump.free_chunks == 7
    assert pump.owned_chunks == 1


def test_pump_rejects_malformed_rx_descriptors():
    pump, kernel, session = make_pump()
    pump.provide_fill(4)
    rx_kernel = kernel.kernel_rings["rx"]

    def push(descriptors):
        start = rx_kernel.reserve(len(descriptors))
        rx_kernel.write_descs(start, descriptors)
        rx_kernel.submit(len(descriptors))

    push([XdpDescriptor(addr=17, length=20)])
    with pytest.raises(ValueError) as exc_info:
        pump.consume_rx(1)
    assert "chunk boundary" in str(exc_info.value)
    assert pump.rx.available == 0
    assert pump.owned_chunks == 4
    assert pump.free_chunks == 4
    push([XdpDescriptor(addr=0, length=2049)])
    with pytest.raises(ValueError) as exc_info:
        pump.consume_rx(1)
    assert "outside the 2048-byte UMEM chunk" in str(exc_info.value)
    push([XdpDescriptor(addr=5 * 2048, length=20)])
    with pytest.raises(ValueError) as exc_info:
        pump.consume_rx(1)
    assert "not owned by the kernel" in str(exc_info.value)
    push(
        [
            XdpDescriptor(addr=0, length=20),
            XdpDescriptor(addr=0, length=20),
        ]
    )
    with pytest.raises(ValueError) as exc_info:
        pump.consume_rx(2)
    assert "duplicate RX descriptor" in str(exc_info.value)
    assert pump.rx.available == 0
    assert pump.owned_chunks == 4
    assert pump.free_chunks == 4
    ctypes.memmove(kernel.umem_addr, b"ok", 2)
    push([XdpDescriptor(addr=0, length=2)])
    frames = pump.consume_rx(1)
    assert [(frame.addr, frame.data) for frame in frames] == [(0, b"ok")]
    assert pump.rx_consumed == 1
    assert pump.owned_chunks == 4
    assert pump.free_chunks == 4


def test_pump_rejects_malformed_completions():
    pump, kernel, session = make_pump(auto_service=False)
    sent = pump.alloc_chunk()
    pump.write_chunk(sent, b"abc")
    assert pump.transmit(sent, 3) is True
    other = pump.alloc_chunk()
    completion = kernel.kernel_rings["completion"]

    def push(addresses):
        start = completion.reserve(len(addresses))
        completion.write_addrs(start, addresses)
        completion.submit(len(addresses))

    push([other])
    with pytest.raises(ValueError) as exc_info:
        pump.recycle_completions()
    assert "does not match a queued TX chunk" in str(exc_info.value)
    assert pump.completion.available == 0
    assert pump.completions_recycled == 0
    push([7])
    with pytest.raises(ValueError) as exc_info:
        pump.recycle_completions()
    assert "chunk boundary" in str(exc_info.value)
    assert pump.completion.available == 0
    push([sent, sent])
    with pytest.raises(ValueError) as exc_info:
        pump.recycle_completions()
    assert "duplicate completion" in str(exc_info.value)
    assert pump.completion.available == 0
    pump.release_chunk(other)
    kernel.service()
    assert pump.recycle_completions() == 1
    assert pump.free_chunks == 8
    assert pump.owned_chunks == 0
    assert kernel.captured_tx == [b"abc"]


def test_pump_surfaces_syscall_failures():
    pump, kernel, session = make_pump()

    class BrokenBoundary:
        def sendto(self, fd, payload, flags, address=None):
            raise OSError(1, "Operation not permitted")

        def poll(self, fd, events, timeout_ms):
            raise OSError(9, "Bad file descriptor")

    broken = XdpRingPump(
        session, io=XdpSocketIo(session, syscall=BrokenBoundary())
    )
    with pytest.raises(XdpSyscallError) as exc_info:
        broken.kick()
    assert exc_info.value.operation == "sendto(AF_XDP kick)"
    with pytest.raises(XdpSyscallError) as exc_info:
        broken.poll(0)
    assert exc_info.value.operation == "poll(AF_XDP)"
    assert broken.kicks == 0
    assert broken.polls == 0

    class BadReturnBoundary:
        def sendto(self, fd, payload, flags, address=None):
            return "nope"

        def poll(self, fd, events, timeout_ms):
            return -1

    bad = XdpRingPump(
        session, io=XdpSocketIo(session, syscall=BadReturnBoundary())
    )
    with pytest.raises(XdpExecError):
        bad.kick()
    with pytest.raises(XdpExecError):
        bad.poll(0)
    assert kernel.kicks == 0
    assert kernel.polls == 0


class ModelBackend:
    """``firebreak.xdp`` reference model driven like the ring pump."""

    def __init__(self, payloads, **plan):
        self.socket = XdpSocket(**plan)
        self.peer = XdpPeer(
            self.socket, raw_frames(payloads), capture_tx=True
        )

    @property
    def pending_frames(self):
        return self.peer.frames_pending

    @property
    def captured_tx(self):
        return self.peer.captured_tx

    def provide_fill(self, count):
        return self.socket.provide_fill(count)

    def service(self):
        self.peer.deliver()

    def consume_rx(self, max_frames):
        return [
            (
                descriptor.addr,
                descriptor.length,
                descriptor.options,
                self.socket.umem.read(
                    descriptor.addr, descriptor.length
                ),
            )
            for descriptor in self.socket.consume_rx(max_frames)
        ]

    def transmit(self, addr, length, options=0):
        return self.socket.transmit(addr, length, options)

    def release_chunk(self, addr):
        self.socket.umem.free(addr)

    def service_tx(self):
        self.peer.poll_tx()

    def recycle_completions(self):
        return self.socket.recycle_completions()

    def counters(self):
        return {
            "fill_posted": self.socket.fill_posted,
            "rx_consumed": self.socket.rx_consumed,
            "tx_submitted": self.socket.tx_submitted,
            "completions_recycled": self.socket.completions_recycled,
        }

    def chunk_state(self):
        return {
            "free_chunks": self.socket.umem.free_chunks,
            "owned_chunks": self.socket.umem.in_use,
        }


class PumpBackend:
    """``XdpRingPump`` over a simulated kernel with real ring memory."""

    def __init__(self, payloads, **plan):
        self.plan = make_plan(**plan)
        self.kernel = FakeRingKernel(self.plan, payloads)
        self.session = execute_xdp_socket(self.plan, syscall=self.kernel)
        self.pump = XdpRingPump(self.session)

    @property
    def pending_frames(self):
        return len(self.kernel.pending)

    @property
    def captured_tx(self):
        return self.kernel.captured_tx

    def provide_fill(self, count):
        return self.pump.provide_fill(count)

    def service(self):
        pass

    def consume_rx(self, max_frames):
        return [
            (frame.addr, frame.length, frame.options, frame.data)
            for frame in self.pump.consume_rx(max_frames)
        ]

    def transmit(self, addr, length, options=0):
        return self.pump.transmit(addr, length, options)

    def release_chunk(self, addr):
        self.pump.release_chunk(addr)

    def service_tx(self):
        pass

    def recycle_completions(self):
        return self.pump.recycle_completions()

    def counters(self):
        return {
            "fill_posted": self.pump.fill_posted,
            "rx_consumed": self.pump.rx_consumed,
            "tx_submitted": self.pump.tx_submitted,
            "completions_recycled": self.pump.completions_recycled,
        }

    def chunk_state(self):
        return {
            "free_chunks": self.pump.free_chunks,
            "owned_chunks": self.pump.owned_chunks,
        }


def run_live_pump(backend, classifier, *, batch_size=2, chunk_count=8):
    """Consume RX frames, classify them, and transmit or release chunks."""
    path = LivePath(classifier, max_inflight_batches=2)
    decisions = []
    held = []
    next_index = 0
    while True:
        received = backend.consume_rx(4)
        if received:
            for addr, length, _options, data in received:
                held.append((next_index, addr, length, data))
                next_index += 1
            continue
        if held:
            batch = held[:batch_size]
            held = held[batch_size:]
            frames = [
                RawFrame(
                    index=index,
                    ts_sec=1700000000,
                    ts_frac=index + 1,
                    ts_resolution=1_000_000,
                    orig_len=length,
                    data=data,
                )
                for index, _addr, length, data in batch
            ]
            owners = {
                index: (addr, length)
                for index, addr, length, _data in batch
            }
            batch_decisions = path.process_batch(frames)
            decisions.extend(batch_decisions)
            for decision in batch_decisions:
                addr, length = owners[decision.index]
                if decision.passed:
                    assert backend.transmit(addr, length) is True
                else:
                    backend.release_chunk(addr)
            continue
        if backend.pending_frames == 0:
            break
        assert backend.provide_fill(4) > 0
        backend.service()
    backend.service_tx()
    backend.recycle_completions()
    return decisions, path


class FaultyClassifier:
    engine = "cpu-live"
    generation = 1

    def classify_batch(self, frames):
        raise RuntimeError("classifier exploded")


def test_pump_matches_xdp_model_reference():
    payloads = sample_payloads()
    plan = {
        "chunk_size": 2048,
        "chunk_count": 8,
        "rx_ring_size": 4,
        "tx_ring_size": 4,
    }
    model = ModelBackend(payloads, **plan)
    pump = PumpBackend(payloads, **plan)
    ruleset = parse_rules_text(RULES)
    model_decisions, _ = run_live_pump(
        model, CpuBatchClassifier(ruleset)
    )
    pump_decisions, pump_path = run_live_pump(
        pump, CpuBatchClassifier(ruleset)
    )
    assert [d.to_dict() for d in pump_decisions] == [
        d.to_dict() for d in model_decisions
    ]
    assert [d.action for d in pump_decisions] == [
        "pass",
        "drop",
        "pass",
        "pass",
        "drop",
    ]
    assert [d.log for d in pump_decisions] == [
        False,
        False,
        False,
        True,
        True,
    ]
    assert pump_decisions[4].reason == "unparsed-frame"
    assert [d.mark for d in pump_decisions] == [
        False,
        False,
        True,
        False,
        False,
    ]
    assert pump.captured_tx == model.captured_tx
    assert pump.captured_tx == [
        payloads[0],
        payloads[2],
        payloads[3],
    ]
    assert pump.counters() == model.counters()
    assert pump.counters() == {
        "fill_posted": 8,
        "rx_consumed": 5,
        "tx_submitted": 3,
        "completions_recycled": 3,
    }
    assert pump.chunk_state() == model.chunk_state()
    assert pump.chunk_state() == {"free_chunks": 5, "owned_chunks": 3}
    assert pump.pump.fill.available == 3
    assert pump.pump.rx.available == 0
    assert pump.pump.tx.available == 0
    assert pump.pump.completion.available == 0
    assert pump_path.metrics()["passed"] == 3
    assert pump_path.metrics()["dropped"] == 2
    assert pump_path.metrics()["fault_batches"] == 0


def test_pump_driver_fails_closed_on_classifier_fault():
    payloads = sample_payloads()[:3]
    pump = PumpBackend(
        payloads,
        chunk_size=2048,
        chunk_count=8,
        rx_ring_size=4,
        tx_ring_size=4,
    )
    decisions, path = run_live_pump(pump, FaultyClassifier())
    assert [d.action for d in decisions] == ["drop", "drop", "drop"]
    assert all(d.reason == "fault" for d in decisions)
    assert all(d.verdict_action is None for d in decisions)
    assert pump.captured_tx == []
    assert pump.kernel.delivered == 3
    # every received chunk went back to the free pool, nothing reached TX
    assert pump.pump.chunks_freed == 3
    assert pump.pump.tx_submitted == 0
    assert pump.pump.owned_chunks == 1
    assert pump.pump.free_chunks == 7
    assert path.metrics()["fault_batches"] == 2
    assert path.metrics()["fault_packets"] == 3
    assert path.metrics()["passed"] == 0
    assert path.metrics()["dropped"] == 3


def make_sg_pump(frames=(), *, segment_bytes=16, **plan_overrides):
    options = {
        "chunk_size": 2048,
        "chunk_count": 8,
        "rx_ring_size": 4,
        "tx_ring_size": 4,
    }
    options.update(plan_overrides)
    options["bind_flags"] = XDP_COPY | XDP_USE_SG
    plan = make_plan(**options)
    kernel = FakeRingKernel(plan, frames, segment_bytes=segment_bytes)
    session = execute_xdp_socket(plan, syscall=kernel)
    return XdpRingPump(session), kernel, session


def test_pump_multi_buffer_rx_and_tx_round_trip():
    payloads = sample_payloads()[:2]
    pump, kernel, session = make_sg_pump(payloads, segment_bytes=16)
    assert pump.use_sg is True
    assert pump.provide_fill(4) == 4
    frames = pump.consume_rx(1)
    assert len(frames) == 1
    frame = frames[0]
    parts = [
        payloads[0][offset : offset + 16]
        for offset in range(0, len(payloads[0]), 16)
    ]
    assert frame.segment_count == len(parts)
    assert frame.data == payloads[0]
    assert frame.length == len(payloads[0])
    assert frame.addr == 0
    assert frame.options == XDP_PKT_CONTD
    assert frame.chunk_addrs() == (0, 2048, 4096, 6144)
    assert [segment.length for segment in frame.segments] == [
        len(part) for part in parts
    ]
    assert [segment.options for segment in frame.segments] == [
        XDP_PKT_CONTD
    ] * (len(parts) - 1) + [0]
    document = frame.to_dict()
    assert document["segment_count"] == len(parts)
    assert document["segments"][0] == {
        "addr": 0,
        "length": len(parts[0]),
        "options": XDP_PKT_CONTD,
    }
    assert document["segments"][-1]["options"] == 0
    assert pump.rx_consumed == len(parts)
    assert pump.rx_frames == 1
    assert pump.rx_segmented_frames == 1
    assert pump.rx_bytes == len(payloads[0])
    stats = pump.stats()
    assert stats["use_sg"] is True
    assert stats["rx_frames"] == 1
    assert stats["rx_segmented_frames"] == 1

    assert pump.transmit_frame(frame) is True
    assert kernel.captured_tx == [payloads[0]]
    assert [d.options for d in kernel.tx_descriptors] == [
        XDP_PKT_CONTD
    ] * (len(parts) - 1) + [0]
    assert [d.length for d in kernel.tx_descriptors] == [
        len(part) for part in parts
    ]
    assert pump.tx_submitted == len(parts)
    assert pump.tx_descriptors == len(parts)
    assert pump.tx_frames == 1
    assert pump.tx_segmented_frames == 1
    assert pump.tx_bytes == len(payloads[0])
    assert kernel.tx_consumed == len(parts)
    assert kernel.tx_segmented_frames == 1
    assert pump.recycle_completions() == len(parts)
    assert pump.free_chunks == 8
    assert pump.owned_chunks == 0

    assert pump.provide_fill(4) == 4
    frames = pump.consume_rx(1)
    assert len(frames) == 1
    assert frames[0].data == payloads[1]
    pump.release_chunks(frames[0].chunk_addrs())
    assert pump.free_chunks == 8
    assert pump.owned_chunks == 0
    assert pump.chunks_freed == len(parts)
    session.close()


def test_pump_multi_buffer_tx_ring_full_is_atomic():
    payload = sample_payloads()[0]
    pump, kernel, session = make_sg_pump(
        [payload], segment_bytes=16, tx_ring_size=2
    )
    pump.provide_fill(4)
    frame = pump.consume_rx(1)[0]
    assert frame.segment_count == 4
    assert pump.transmit_frame(frame) is False
    assert pump.tx.available == 0
    assert kernel.captured_tx == []
    assert pump.tx_submitted == 0
    assert pump.tx_frames == 0
    assert pump.tx.reserve_failures == 1
    assert pump.free_chunks == 4
    pump.release_chunks(frame.chunk_addrs())
    assert pump.free_chunks == 8
    assert pump.owned_chunks == 0


def test_pump_multi_buffer_consume_keeps_extra_chains():
    pump, kernel, session = make_sg_pump()
    pump.provide_fill(4)
    rx = kernel.kernel_rings["rx"]

    def push(descriptors):
        start = rx.reserve(len(descriptors))
        assert start is not None
        rx.write_descs(start, descriptors)
        rx.submit(len(descriptors))

    push(
        [
            XdpDescriptor(addr=0, length=5, options=XDP_PKT_CONTD),
            XdpDescriptor(addr=2048, length=5, options=0),
            XdpDescriptor(addr=4096, length=5, options=XDP_PKT_CONTD),
            XdpDescriptor(addr=6144, length=5, options=0),
        ]
    )
    first = pump.consume_rx(1)
    assert len(first) == 1
    assert first[0].chunk_addrs() == (0, 2048)
    assert first[0].data == b"\x00" * 10
    assert pump.rx.available == 2
    second = pump.consume_rx(1)
    assert len(second) == 1
    assert second[0].chunk_addrs() == (4096, 6144)
    assert pump.rx_frames == 2
    assert pump.rx_segmented_frames == 2
    pump.release_chunks(first[0].chunk_addrs() + second[0].chunk_addrs())
    assert pump.free_chunks == 8
    assert pump.owned_chunks == 0


def test_pump_multi_buffer_rejects_bad_rx_options_and_chains():
    pump, kernel, session = make_sg_pump()
    pump.provide_fill(4)
    rx = kernel.kernel_rings["rx"]

    def push(descriptors):
        start = rx.reserve(len(descriptors))
        assert start is not None
        rx.write_descs(start, descriptors)
        rx.submit(len(descriptors))

    push([XdpDescriptor(addr=0, length=5, options=0x2)])
    with pytest.raises(ValueError, match="unsupported options"):
        pump.consume_rx(1)
    assert pump.rx.available == 0
    push([XdpDescriptor(addr=0, length=5, options=XDP_PKT_CONTD)])
    with pytest.raises(ValueError, match="incomplete multi-buffer RX chain"):
        pump.consume_rx(1)
    assert pump.rx.available == 0
    push(
        [
            XdpDescriptor(addr=0, length=5, options=XDP_PKT_CONTD),
            XdpDescriptor(addr=0, length=5, options=0),
        ]
    )
    with pytest.raises(ValueError, match="duplicate RX descriptor"):
        pump.consume_rx(1)
    assert pump.rx.available == 0
    assert pump.free_chunks == 4
    assert pump.owned_chunks == 4


def test_pump_rejects_sg_options_without_use_sg_bind_flag():
    pump, kernel, session = make_pump()
    assert pump.use_sg is False
    pump.provide_fill(2)
    rx = kernel.kernel_rings["rx"]
    start = rx.reserve(1)
    assert start is not None
    rx.write_descs(
        start,
        [XdpDescriptor(addr=0, length=5, options=XDP_PKT_CONTD)],
    )
    rx.submit(1)
    with pytest.raises(ValueError, match="XDP_USE_SG"):
        pump.consume_rx(1)
    assert pump.rx.available == 0


def test_pump_multi_buffer_tx_and_release_validation():
    pump, kernel, session = make_sg_pump()
    plain, plain_kernel, plain_session = make_pump()
    first = pump.alloc_chunk()
    second = pump.alloc_chunk()
    pump.write_chunk(first, b"hello")
    pump.write_chunk(second, b"world")
    with pytest.raises(ValueError, match="expected XdpRxFrame"):
        pump.transmit_frame("nope")
    with pytest.raises(ValueError, match="at least one UMEM chunk"):
        pump.transmit_chunks([])
    with pytest.raises(ValueError, match="addr, length"):
        pump.transmit_chunks("bad")
    with pytest.raises(ValueError, match="duplicate UMEM chunk"):
        pump.transmit_chunks([(first, 5), (first, 5)])
    with pytest.raises(ValueError, match="outside the 2048-byte UMEM chunk"):
        pump.transmit_chunks([(first, 2049)])
    with pytest.raises(ValueError, match="not owned by userspace"):
        pump.transmit_chunks([(7 * 2048, 5)])
    with pytest.raises(ValueError, match="not owned by userspace"):
        pump.release_chunks([first, 7 * 2048])
    assert pump.free_chunks == 6
    with pytest.raises(ValueError, match="at least one UMEM chunk"):
        pump.release_chunks([])
    with pytest.raises(ValueError, match="duplicate UMEM chunk"):
        pump.release_chunks([first, first])
    assert pump.transmit_chunks([(first, 5), (second, 5)]) is True
    assert kernel.captured_tx == [b"helloworld"]
    assert pump.recycle_completions() == 2
    assert pump.free_chunks == 8

    third = pump.alloc_chunk()
    pump.write_chunk(third, b"one")
    assert pump.transmit_chunks([(third, 3)]) is True
    assert kernel.captured_tx[-1] == b"one"
    assert pump.recycle_completions() == 1

    p0 = plain.alloc_chunk()
    p1 = plain.alloc_chunk()
    plain.write_chunk(p0, b"a")
    plain.write_chunk(p1, b"b")
    with pytest.raises(ValueError, match="XDP_USE_SG"):
        plain.transmit_chunks([(p0, 1), (p1, 1)])
    assert plain.tx_submitted == 0
    assert plain.free_chunks == 6
    assert plain.transmit_chunks([(p0, 1)]) is True
    assert plain_kernel.captured_tx == [b"a"]
    plain_session.close()
    session.close()
