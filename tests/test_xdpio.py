import ctypes
import errno
import struct

import pytest

from firebreak.xdp import XdpDescriptor
from firebreak.xdpabi import (
    XDP_COPY,
    XDP_RING_NEED_WAKEUP,
    XDP_USE_NEED_WAKEUP,
    XdpSocketPlan,
    pack_mmap_offsets,
    reference_mmap_offsets,
)
from firebreak.xdpexec import (
    LinuxXdpSocketSyscall,
    XdpExecError,
    XdpPlatformError,
    XdpSyscallError,
    execute_xdp_socket,
)
from firebreak.xdpio import (
    MSG_DONTWAIT,
    POLLERR,
    POLLHUP,
    POLLIN,
    POLLNVAL,
    POLLOUT,
    XDP_POLLFD_SIZE,
    LinuxXdpIoSyscall,
    XdpPollResult,
    XdpSocketIo,
    XdpWakeupRecord,
    pack_pollfd,
    poll_flag_names,
    unpack_pollfd,
)

_RING_OFFSETS = {
    "rx": 0,
    "tx": 0x80000000,
    "fill": 0x100000000,
    "completion": 0x180000000,
}
_OFFSET_NAMES = {offset: name for name, offset in _RING_OFFSETS.items()}


def make_plan(**overrides):
    options = {
        "ifindex": 2,
        "queue_id": 1,
        "chunk_size": 2048,
        "chunk_count": 64,
        "rx_ring_size": 64,
        "tx_ring_size": 64,
        "bind_flags": XDP_COPY | XDP_USE_NEED_WAKEUP,
    }
    options.update(overrides)
    return XdpSocketPlan(**options)


class FakeIoSyscall:
    """Simulated Linux AF_XDP kernel with real mapped ring memory."""

    def __init__(
        self,
        *,
        offsets=None,
        next_fd=11,
        poll_revents=None,
        poll_errno=None,
        sendto_rc=0,
        sendto_errno=None,
    ):
        self.offsets = (
            offsets if offsets is not None else reference_mmap_offsets(2)
        )
        self.payload = pack_mmap_offsets(self.offsets)
        self.next_fd = next_fd
        self.fd = None
        self.poll_revents = list(poll_revents or [])
        self.poll_errno = poll_errno
        self.sendto_rc = sendto_rc
        self.sendto_errno = sendto_errno
        self.poll_calls = []
        self.sendto_calls = []
        self.mmap_records = []
        self.munmaps = []
        self.closed = []
        self._buffers = []

    def socket(self, domain, sock_type, protocol):
        assert (domain, sock_type, protocol) == (44, 3, 0)
        self.fd = self.next_fd
        return self.fd

    def setsockopt(self, fd, level, option, payload):
        assert fd == self.fd
        assert level == 283

    def getsockopt(self, fd, level, option, length):
        assert fd == self.fd
        assert (level, option) == (283, 1)
        return self.payload

    def mmap(self, addr, length, prot, flags, fd, offset):
        assert fd == self.fd
        assert addr == 0
        storage = (ctypes.c_ubyte * length)()
        self._buffers.append(storage)
        address = ctypes.addressof(storage)
        name = _OFFSET_NAMES.get(offset, f"offset 0x{offset:x}")
        self.mmap_records.append((name, length, offset, address, storage))
        return address

    def munmap(self, addr, length):
        self.munmaps.append((addr, length))

    def bind(self, fd, address):
        assert fd == self.fd

    def close(self, fd):
        self.closed.append(fd)

    def poll(self, fd, events, timeout_ms):
        assert fd == self.fd
        self.poll_calls.append((fd, events, timeout_ms))
        if self.poll_errno is not None:
            raise OSError(self.poll_errno, "poll")
        if not self.poll_revents:
            return 0
        value = self.poll_revents.pop(0)
        return value

    def sendto(self, fd, data, flags, address):
        assert fd == self.fd
        self.sendto_calls.append(
            (fd, bytes(data), flags, None if address is None else bytes(address))
        )
        if self.sendto_errno is not None:
            raise OSError(self.sendto_errno, "sendto")
        return self.sendto_rc


class FakeLibc:
    """Minimal libc stand-in for LinuxXdpIoSyscall tests."""

    def __init__(self):
        self.calls = []
        self.errno_value = 0
        self.socket_rc = 9
        self.poll_rc = 0
        self.poll_revents = 0
        self.sendto_rc = 0

        def failed(rc):
            if rc < 0:
                ctypes.set_errno(self.errno_value)
            return rc

        def socket(domain, sock_type, protocol):
            self.calls.append(("socket", domain, sock_type, protocol))
            return failed(self.socket_rc)

        def setsockopt(fd, level, option, ptr, length):
            self.calls.append(("setsockopt", fd, level, option))
            return 0

        def getsockopt(fd, level, option, ptr, optlen_ptr):
            self.calls.append(("getsockopt", fd, level, option))
            return 0

        def mmap(addr, length, prot, flags, fd, offset):
            self.calls.append(("mmap", length, offset))
            return 0x70000000

        def munmap(addr, length):
            self.calls.append(("munmap", addr, length))
            return 0

        def bind(fd, ptr, length):
            self.calls.append(("bind", fd, length))
            return 0

        def close(fd):
            self.calls.append(("close", fd))
            return 0

        def poll(ptr, nfds, timeout):
            fd, events, _revents = unpack_pollfd(
                ctypes.string_at(ptr, XDP_POLLFD_SIZE)
            )
            self.calls.append(("poll", fd, events, timeout, nfds))
            rc = self.poll_rc
            if rc < 0:
                ctypes.set_errno(self.errno_value)
                return rc
            packed = struct.pack("<iHH", fd, events, self.poll_revents)
            ctypes.memmove(ptr, packed, XDP_POLLFD_SIZE)
            return 1 if self.poll_revents else 0

        def sendto(fd, ptr, length, flags, addr_ptr, addrlen):
            data = ctypes.string_at(ptr, length) if ptr else b""
            addr = ctypes.string_at(addr_ptr, addrlen) if addr_ptr else b""
            self.calls.append(
                ("sendto", fd, data, length, flags, addr, addrlen)
            )
            return failed(self.sendto_rc)

        self.socket = socket
        self.setsockopt = setsockopt
        self.getsockopt = getsockopt
        self.mmap = mmap
        self.munmap = munmap
        self.bind = bind
        self.close = close
        self.poll = poll
        self.sendto = sendto


def make_session(fake=None, plan=None):
    if fake is None:
        fake = FakeIoSyscall()
    if plan is None:
        plan = make_plan()
    session = execute_xdp_socket(plan, syscall=fake)
    return session, fake, plan


def test_pack_unpack_pollfd_round_trip():
    packed = pack_pollfd(7, POLLIN | POLLOUT)
    assert len(packed) == XDP_POLLFD_SIZE == 8
    assert packed == struct.pack("<iHH", 7, POLLIN | POLLOUT, 0)
    assert unpack_pollfd(packed) == (7, POLLIN | POLLOUT, 0)
    assert unpack_pollfd(b"\x01\x00\x00\x00\x01\x00\x05\x00") == (
        1,
        POLLIN,
        POLLIN | POLLOUT,
    )


def test_pack_unpack_pollfd_validation():
    with pytest.raises(ValueError):
        pack_pollfd(-1, POLLIN)
    with pytest.raises(ValueError):
        pack_pollfd(True, POLLIN)
    with pytest.raises(ValueError):
        pack_pollfd(3, 0x10000)
    with pytest.raises(ValueError) as exc_info:
        unpack_pollfd(b"\x00" * 7)
    assert "at least 8 bytes" in str(exc_info.value)


def test_poll_flag_names():
    assert poll_flag_names(0) == []
    assert poll_flag_names(POLLIN | POLLERR) == ["POLLIN", "POLLERR"]
    assert poll_flag_names(POLLOUT | POLLHUP | POLLNVAL) == [
        "POLLOUT",
        "POLLHUP",
        "POLLNVAL",
    ]
    assert poll_flag_names(POLLIN | 0x0040) == ["POLLIN", "0x40"]
    with pytest.raises(ValueError):
        poll_flag_names(-1)


def test_poll_result_decodes_flags():
    result = XdpPollResult(
        fd=9,
        events=POLLIN | POLLOUT,
        revents=POLLIN | POLLOUT,
        timeout_ms=25,
    )
    assert result.ready
    assert not result.timed_out
    assert result.rx_ready
    assert result.tx_ready
    assert not result.error
    assert not result.hangup
    assert not result.invalid
    assert result.flag_names == ["POLLIN", "POLLOUT"]
    document = result.to_dict()
    assert document["fd"] == 9
    assert document["event_names"] == ["POLLIN", "POLLOUT"]
    assert document["flag_names"] == ["POLLIN", "POLLOUT"]
    assert document["ready"] is True
    assert document["timed_out"] is False
    assert document["timeout_ms"] == 25

    timed_out = XdpPollResult(
        fd=9, events=POLLIN, revents=0, timeout_ms=0
    )
    assert timed_out.timed_out
    assert not timed_out.ready
    assert timed_out.flag_names == []

    failed = XdpPollResult(
        fd=9,
        events=POLLIN,
        revents=POLLERR | POLLHUP | POLLNVAL,
        timeout_ms=-1,
    )
    assert failed.ready
    assert failed.error
    assert failed.hangup
    assert failed.invalid
    assert not failed.rx_ready
    assert not failed.tx_ready
    assert failed.to_dict()["error"] is True


def test_wakeup_record_to_dict():
    record = XdpWakeupRecord(
        fd=11, flags=MSG_DONTWAIT, bytes_sent=0, reason="tx ring"
    )
    assert record.to_dict() == {
        "fd": 11,
        "flags": MSG_DONTWAIT,
        "bytes_sent": 0,
        "reason": "tx ring",
    }


def test_linux_io_wrapper_requires_linux():
    with pytest.raises(XdpPlatformError) as exc_info:
        LinuxXdpIoSyscall(platform_name="win32")
    assert "require Linux" in str(exc_info.value)
    wrapper = LinuxXdpIoSyscall(
        platform_name="linux", libc=FakeLibc()
    )
    assert isinstance(wrapper, LinuxXdpSocketSyscall)
    assert wrapper.platform_name == "linux"
    assert wrapper.socket(44, 3, 0) == 9


def test_linux_io_wrapper_polls_and_decodes_revents():
    libc = FakeLibc()
    libc.poll_rc = 1
    libc.poll_revents = POLLIN
    wrapper = LinuxXdpIoSyscall(platform_name="linux", libc=libc)
    assert wrapper.poll(9, POLLIN | POLLOUT, 25) == POLLIN
    call = libc.calls[-1]
    assert call == ("poll", 9, POLLIN | POLLOUT, 25, 1)

    libc.poll_rc = 0
    libc.poll_revents = 0
    assert wrapper.poll(9, POLLIN, 0) == 0


def test_linux_io_wrapper_poll_and_sendto_translate_errno():
    libc = FakeLibc()
    libc.poll_rc = -1
    libc.errno_value = errno.EINTR
    wrapper = LinuxXdpIoSyscall(platform_name="linux", libc=libc)
    with pytest.raises(XdpSyscallError) as exc_info:
        wrapper.poll(9, POLLIN, 0)
    assert exc_info.value.operation == "poll(AF_XDP)"
    assert exc_info.value.errno_name == "EINTR"
    with pytest.raises(ValueError):
        wrapper.poll(9, POLLIN, -2)

    libc = FakeLibc()
    libc.sendto_rc = -1
    libc.errno_value = errno.EAGAIN
    wrapper = LinuxXdpIoSyscall(platform_name="linux", libc=libc)
    with pytest.raises(XdpSyscallError) as exc_info:
        wrapper.sendto(9, b"", MSG_DONTWAIT, None)
    assert exc_info.value.operation == "sendto(AF_XDP)"
    assert exc_info.value.errno_name == "EAGAIN"
    with pytest.raises(ValueError):
        wrapper.sendto(9, "text", MSG_DONTWAIT, None)


def test_linux_io_wrapper_sendto_kick_and_payload():
    libc = FakeLibc()
    wrapper = LinuxXdpIoSyscall(platform_name="linux", libc=libc)
    assert wrapper.sendto(9, b"", MSG_DONTWAIT, None) == 0
    assert libc.calls[-1] == (
        "sendto",
        9,
        b"",
        0,
        MSG_DONTWAIT,
        b"",
        0,
    )
    libc.sendto_rc = 2
    assert wrapper.sendto(9, b"hi", 0, b"\x01\x02") == 2
    assert libc.calls[-1] == (
        "sendto",
        9,
        b"hi",
        2,
        0,
        b"\x01\x02",
        2,
    )


def test_io_requires_session_and_io_boundary():
    with pytest.raises(ValueError) as exc_info:
        XdpSocketIo("not-a-session")
    assert "expected XdpSocketSession" in str(exc_info.value)

    session, fake, _plan = make_session()
    assert session.syscall is fake
    io = XdpSocketIo(session)
    assert io.syscall is fake
    assert io.kicks == 0
    assert io.polls == 0
    with pytest.raises(ValueError) as exc_info:
        XdpSocketIo(session, syscall=object())
    assert "I/O syscall boundary" in str(exc_info.value)
    assert "poll()" in str(exc_info.value)


def test_kick_issues_sendto_wakeup():
    session, fake, _plan = make_session()
    io = XdpSocketIo(session)
    record = io.kick()
    assert record == XdpWakeupRecord(
        fd=session.fd,
        flags=MSG_DONTWAIT,
        bytes_sent=0,
        reason="wakeup",
    )
    assert fake.sendto_calls == [
        (session.fd, b"", MSG_DONTWAIT, None)
    ]
    assert io.kicks == 1
    assert io.wakeups == [record]
    assert io.stats()["last_kick"] == record.to_dict()

    record = io.kick(reason="fill ring")
    assert record.reason == "fill ring"
    assert io.kicks == 2
    with pytest.raises(ValueError):
        io.kick(reason="")


def test_kick_validates_return_and_translates_errors():
    session, fake, _plan = make_session()
    io = XdpSocketIo(session)
    fake.sendto_rc = 4
    assert io.kick().bytes_sent == 4
    fake.sendto_rc = "bad"
    with pytest.raises(XdpExecError) as exc_info:
        io.kick()
    assert "expected an integer" in str(exc_info.value)
    fake.sendto_rc = -2
    with pytest.raises(XdpExecError) as exc_info:
        io.kick()
    assert "non-negative" in str(exc_info.value)

    fake.sendto_rc = 0
    fake.sendto_errno = errno.EAGAIN
    before = io.kicks
    with pytest.raises(XdpSyscallError) as exc_info:
        io.kick()
    assert exc_info.value.operation == "sendto(AF_XDP kick)"
    assert exc_info.value.errno_name == "EAGAIN"
    assert io.kicks == before


def test_poll_decodes_results_and_counts():
    fake = FakeIoSyscall(
        poll_revents=[POLLIN, 0, POLLERR | POLLHUP]
    )
    session, _fake, _plan = make_session(fake)
    io = XdpSocketIo(session)

    first = io.poll(timeout_ms=10)
    assert first.fd == session.fd
    assert first.events == POLLIN | POLLOUT
    assert first.timeout_ms == 10
    assert first.rx_ready
    assert not first.tx_ready
    assert fake.poll_calls[-1] == (
        session.fd, POLLIN | POLLOUT, 10
    )

    second = io.poll(events=POLLOUT, timeout_ms=0)
    assert second.timed_out
    assert fake.poll_calls[-1] == (session.fd, POLLOUT, 0)

    third = io.poll()
    assert third.error
    assert third.hangup
    assert not third.rx_ready
    assert io.polls == 3
    assert io.timed_out_polls == 1
    assert io.error_polls == 1
    assert [result.revents for result in io.poll_results] == [
        POLLIN,
        0,
        POLLERR | POLLHUP,
    ]
    assert io.stats()["last_poll"] == third.to_dict()


def test_poll_validates_arguments_and_results():
    session, fake, _plan = make_session()
    io = XdpSocketIo(session)
    with pytest.raises(ValueError):
        io.poll(events=POLLERR)
    with pytest.raises(ValueError):
        io.poll(events=-1)
    with pytest.raises(ValueError):
        io.poll(events=True)
    with pytest.raises(ValueError):
        io.poll(timeout_ms=-2)
    with pytest.raises(ValueError):
        io.poll(timeout_ms=1 << 31)

    fake.poll_revents = ["bad"]
    with pytest.raises(XdpExecError) as exc_info:
        io.poll()
    assert "expected an integer" in str(exc_info.value)
    fake.poll_revents = [0x10000]
    with pytest.raises(XdpExecError) as exc_info:
        io.poll()
    assert "out-of-range revents" in str(exc_info.value)

    fake.poll_errno = errno.EINTR
    with pytest.raises(XdpSyscallError) as exc_info:
        io.poll()
    assert exc_info.value.operation == "poll(AF_XDP)"
    assert exc_info.value.errno_name == "EINTR"


def test_ring_attaches_ring_buffers_to_mapped_memory():
    session, _fake, plan = make_session()
    io = XdpSocketIo(session)
    rx = io.ring("rx")
    tx = io.ring("tx")
    fill = io.ring("fill")
    completion = io.ring("completion")
    assert io.ring("rx") is rx
    assert (rx.kind, tx.kind) == ("desc", "desc")
    assert (fill.kind, completion.kind) == ("addr", "addr")
    assert rx.entries == plan.rx_ring_size
    assert tx.entries == plan.tx_ring_size
    assert fill.entries == plan.rx_ring_size
    assert completion.entries == plan.tx_ring_size
    assert rx.offsets == session.offsets.rx
    assert tx.offsets == session.offsets.tx
    assert fill.offsets == session.offsets.fill
    assert completion.offsets == session.offsets.completion

    start = tx.reserve(2)
    assert start == 0
    descs = [
        XdpDescriptor(addr=0, length=64),
        XdpDescriptor(addr=2048, length=128),
    ]
    tx.write_descs(start, descs)
    tx.submit(2)
    assert tx.producer == 2
    assert tx.occupied == 2
    read_start, count = tx.peek(2)
    assert (read_start, count) == (0, 2)
    assert tx.read_descs(read_start, count) == descs
    tx.release(2)
    assert tx.consumer == 2

    start = fill.reserve(1)
    fill.write_addrs(start, [4096])
    fill.submit(1)
    assert fill.producer == 1
    assert fill.read_addrs(*fill.peek(1)) == [4096]

    with pytest.raises(KeyError) as exc_info:
        io.ring("other")
    assert "unknown ring" in str(exc_info.value)
    assert io.stats()["rings"] == [
        "rx",
        "tx",
        "fill",
        "completion",
    ]


def test_kick_if_needed_uses_ring_wakeup_flag():
    session, fake, _plan = make_session()
    io = XdpSocketIo(session)
    assert io.kick_if_needed("fill") is None
    assert fake.sendto_calls == []

    fill = io.ring("fill")
    fill.ring_flags = XDP_RING_NEED_WAKEUP
    assert fill.needs_wakeup
    record = io.kick_if_needed("fill")
    assert record is not None
    assert record.reason == "fill ring"
    assert len(fake.sendto_calls) == 1
    record = io.kick_if_needed("fill", reason="custom wakeup")
    assert record is not None
    assert record.reason == "custom wakeup"
    assert len(fake.sendto_calls) == 2


def test_kick_if_needed_with_v1_offsets_never_kicks():
    fake = FakeIoSyscall(offsets=reference_mmap_offsets(1))
    session, _fake, _plan = make_session(fake)
    io = XdpSocketIo(session)
    tx = io.ring("tx")
    assert tx.ring_flags is None
    assert tx.needs_wakeup is False
    assert io.kick_if_needed("tx") is None
    assert fake.sendto_calls == []


def test_closed_session_guards_and_stats():
    session, fake, _plan = make_session()
    io = XdpSocketIo(session)
    io.kick()
    io.poll()
    io.ring("rx")
    session.close()
    for action in (
        lambda: io.kick(),
        lambda: io.poll(),
        lambda: io.ring("rx"),
        lambda: io.kick_if_needed("tx"),
    ):
        with pytest.raises(XdpExecError) as exc_info:
            action()
        assert "session is closed" in str(exc_info.value)
    stats = io.stats()
    assert stats["closed"] is True
    assert stats["kicks"] == 1
    assert stats["polls"] == 1
    assert stats["timed_out_polls"] == 1
    assert stats["rings"] == ["rx"]
    assert stats["fd"] == session.fd
    assert fake.closed == [session.fd]
