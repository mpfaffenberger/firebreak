import ctypes
import errno
import json
import sys

import pytest

import firebreak.xdpabi as xdpabi
from firebreak.cli import format_xdp_exec_session_lines, main
from firebreak.xdpabi import (
    AF_XDP,
    SOL_XDP,
    XDP_COPY,
    XDP_MMAP_OFFSETS,
    XDP_OPTION_NAMES,
    XDP_OPTIONS,
    XDP_OPTIONS_SIZE,
    XDP_OPTIONS_ZEROCOPY,
    XDP_STATISTICS,
    XDP_STATISTICS_SIZE,
    XdpMmapOffsets,
    XdpOptions,
    XdpRingOffset,
    XdpSocketPlan,
    XdpStatistics,
    pack_mmap_offsets,
    pack_options,
    pack_statistics,
    reference_mmap_offsets,
    unpack_umem_reg,
)
from firebreak.xdpexec import (
    MAP_SHARED,
    PROT_READ,
    PROT_WRITE,
    SOCK_RAW,
    LinuxXdpSocketSyscall,
    XdpCallRecord,
    XdpExecError,
    XdpPlatformError,
    XdpSyscallError,
    describe_xdp_socket,
    execute_xdp_socket,
)

_RING_OFFSETS = {
    "rx": 0,
    "tx": 0x80000000,
    "fill": 0x100000000,
    "completion": 0x180000000,
}

_OFFSET_NAMES = {offset: name for name, offset in _RING_OFFSETS.items()}

_OPTION_ORDER = [
    "XDP_UMEM_REG",
    "XDP_UMEM_FILL_RING",
    "XDP_UMEM_COMPLETION_RING",
    "XDP_RX_RING",
    "XDP_TX_RING",
]


def make_plan(**overrides):
    options = {
        "ifindex": 2,
        "queue_id": 1,
        "chunk_size": 2048,
        "chunk_count": 64,
        "rx_ring_size": 64,
        "tx_ring_size": 64,
        "bind_flags": XDP_COPY,
    }
    options.update(overrides)
    return XdpSocketPlan(**options)


class FakeSocketKernel:
    """Simulated Linux AF_XDP socket boundary for executor tests."""

    def __init__(
        self,
        *,
        fail_on=None,
        offsets=None,
        next_fd=11,
        mmap_base=0x70000000,
        mmap_step=0x10000,
        extra_payloads=None,
    ):
        self.fail_on = dict(fail_on or {})
        self.extra_payloads = dict(extra_payloads or {})
        self.offsets = (
            offsets if offsets is not None else reference_mmap_offsets(2)
        )
        self.payload = pack_mmap_offsets(self.offsets)
        self.next_fd = next_fd
        self.next_mmap = mmap_base
        self.mmap_step = mmap_step
        self.events = []
        self.setsockopts = []
        self.getsockopt_requests = []
        self.queries = []
        self.mmaps = []
        self.munmaps = []
        self.binds = []
        self.closed = []
        self.fd = None

    def _check(self, operation):
        if operation in self.fail_on:
            raise XdpSyscallError(operation, self.fail_on[operation])

    def socket(self, domain, sock_type, protocol):
        self._check("socket(AF_XDP)")
        assert (domain, sock_type, protocol) == (AF_XDP, SOCK_RAW, 0)
        self.events.append(("socket", (domain, sock_type, protocol)))
        self.fd = self.next_fd
        return self.fd

    def setsockopt(self, fd, level, option, payload):
        name = XDP_OPTION_NAMES[option]
        self._check(f"setsockopt({name})")
        assert fd == self.fd
        assert level == SOL_XDP
        data = bytes(payload)
        self.setsockopts.append((option, data))
        self.events.append((f"setsockopt({name})", len(data)))

    def getsockopt(self, fd, level, option, length):
        name = XDP_OPTION_NAMES[option]
        self._check(f"getsockopt({name})")
        assert fd == self.fd
        assert level == SOL_XDP
        if option == XDP_MMAP_OFFSETS:
            self.getsockopt_requests.append(length)
            self.events.append(("getsockopt(XDP_MMAP_OFFSETS)", length))
            return self.payload
        if option not in self.extra_payloads:
            raise XdpSyscallError(
                f"getsockopt({name})", errno.ENOPROTOOPT
            )
        self.queries.append((option, length))
        self.events.append((f"getsockopt({name})", length))
        return self.extra_payloads[option]

    def mmap(self, addr, length, prot, flags, fd, offset):
        name = _OFFSET_NAMES.get(offset, f"offset 0x{offset:x}")
        self._check(f"mmap({name})")
        assert fd == self.fd
        assert addr == 0
        address = self.next_mmap
        self.next_mmap += self.mmap_step
        self.mmaps.append((fd, length, prot, flags, offset, address))
        self.events.append(
            (
                f"mmap({name})",
                {"offset": offset, "length": length, "address": address},
            )
        )
        return address

    def munmap(self, addr, length):
        name = None
        for record in reversed(self.mmaps):
            if record[5] == addr:
                name = _OFFSET_NAMES.get(record[4])
                break
        self._check(f"munmap({name})")
        self.munmaps.append((addr, length))
        self.events.append((f"munmap({name})", addr))

    def bind(self, fd, address):
        self._check("bind(sockaddr_xdp)")
        assert fd == self.fd
        data = bytes(address)
        self.binds.append(data)
        self.events.append(("bind(sockaddr_xdp)", len(data)))

    def close(self, fd):
        self._check("close")
        self.closed.append(fd)
        self.events.append(("close", fd))


class FakeLibc:
    """Minimal libc stand-in for LinuxXdpSocketSyscall tests."""

    def __init__(self):
        self.calls = []
        self.socket_rc = 9
        self.setsockopt_rc = 0
        self.getsockopt_rc = 0
        self.getsockopt_data = b""
        self.mmap_rc = 0x70000000
        self.munmap_rc = 0
        self.bind_rc = 0
        self.close_rc = 0
        self.errno_value = 0

        def failed(rc):
            if rc < 0:
                ctypes.set_errno(self.errno_value)
            return rc

        def socket(domain, sock_type, protocol):
            self.calls.append(("socket", domain, sock_type, protocol))
            return failed(self.socket_rc)

        def setsockopt(fd, level, option, ptr, length):
            payload = ctypes.string_at(ptr, length) if ptr else b""
            self.calls.append(
                ("setsockopt", fd, level, option, payload, length)
            )
            return failed(self.setsockopt_rc)

        def getsockopt(fd, level, option, ptr, optlen_ptr):
            self.calls.append(("getsockopt", fd, level, option))
            if self.getsockopt_rc < 0:
                ctypes.set_errno(self.errno_value)
                return self.getsockopt_rc
            data = self.getsockopt_data
            ctypes.memmove(ptr, data, len(data))
            optlen_ptr[0] = len(data)
            return 0

        def mmap(addr, length, prot, flags, fd, offset):
            self.calls.append(
                ("mmap", addr, length, prot, flags, fd, offset)
            )
            return failed(self.mmap_rc)

        def munmap(addr, length):
            self.calls.append(("munmap", addr, length))
            return failed(self.munmap_rc)

        def bind(fd, ptr, length):
            data = ctypes.string_at(ptr, length) if ptr else b""
            self.calls.append(("bind", fd, data, length))
            return failed(self.bind_rc)

        def close(fd):
            self.calls.append(("close", fd))
            return failed(self.close_rc)

        self.socket = socket
        self.setsockopt = setsockopt
        self.getsockopt = getsockopt
        self.mmap = mmap
        self.munmap = munmap
        self.bind = bind
        self.close = close


def test_linux_wrapper_requires_linux():
    with pytest.raises(XdpPlatformError) as exc_info:
        LinuxXdpSocketSyscall(platform_name="win32")
    assert "require Linux" in str(exc_info.value)
    assert "'win32'" in str(exc_info.value)
    wrapper = LinuxXdpSocketSyscall(
        platform_name="linux", libc=FakeLibc()
    )
    assert wrapper.platform_name == "linux"


def test_linux_wrapper_issues_libc_calls():
    libc = FakeLibc()
    libc.getsockopt_data = b"\x01" * 128
    wrapper = LinuxXdpSocketSyscall(platform_name="linux", libc=libc)
    assert wrapper.socket(AF_XDP, SOCK_RAW, 0) == 9
    wrapper.setsockopt(9, SOL_XDP, 4, b"abcd")
    assert wrapper.getsockopt(9, SOL_XDP, 1, 128) == b"\x01" * 128
    assert wrapper.mmap(
        0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, 9, 0
    ) == 0x70000000
    wrapper.munmap(0x70000000, 4096)
    wrapper.bind(9, b"\x00" * 16)
    wrapper.close(9)
    assert libc.calls[0] == ("socket", AF_XDP, SOCK_RAW, 0)
    assert libc.calls[1] == (
        "setsockopt", 9, SOL_XDP, 4, b"abcd", 4
    )
    assert libc.calls[2] == ("getsockopt", 9, SOL_XDP, 1)
    assert libc.calls[3] == (
        "mmap", 0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, 9, 0
    )
    assert libc.calls[4] == ("munmap", 0x70000000, 4096)
    assert libc.calls[5] == ("bind", 9, b"\x00" * 16, 16)
    assert libc.calls[6] == ("close", 9)


def test_linux_wrapper_translates_errno():
    libc = FakeLibc()
    libc.socket_rc = -1
    libc.errno_value = errno.EPERM
    wrapper = LinuxXdpSocketSyscall(platform_name="linux", libc=libc)
    with pytest.raises(XdpSyscallError) as exc_info:
        wrapper.socket(AF_XDP, SOCK_RAW, 0)
    exc = exc_info.value
    assert exc.operation == "socket(AF_XDP)"
    assert exc.errno == errno.EPERM
    assert exc.errno_name == "EPERM"
    assert "socket(AF_XDP) failed" in str(exc)
    assert "Operation not permitted" in str(exc)

    libc = FakeLibc()
    libc.setsockopt_rc = -1
    libc.errno_value = errno.ENOPROTOOPT
    wrapper = LinuxXdpSocketSyscall(platform_name="linux", libc=libc)
    with pytest.raises(XdpSyscallError) as exc_info:
        wrapper.setsockopt(9, SOL_XDP, 4, b"abcd")
    assert exc_info.value.operation == "setsockopt(XDP_UMEM_REG)"
    assert exc_info.value.errno_name == "ENOPROTOOPT"

    libc = FakeLibc()
    libc.mmap_rc = -1
    libc.errno_value = errno.ENOMEM
    wrapper = LinuxXdpSocketSyscall(platform_name="linux", libc=libc)
    with pytest.raises(XdpSyscallError) as exc_info:
        wrapper.mmap(0, 4096, 3, 1, 9, 0)
    assert exc_info.value.operation == "mmap"
    assert exc_info.value.errno_name == "ENOMEM"
    map_failed = (1 << (ctypes.sizeof(ctypes.c_void_p) * 8)) - 1
    libc.mmap_rc = map_failed
    with pytest.raises(XdpSyscallError):
        wrapper.mmap(0, 4096, 3, 1, 9, 0)

    libc = FakeLibc()
    libc.getsockopt_rc = -1
    libc.errno_value = errno.EFAULT
    wrapper = LinuxXdpSocketSyscall(platform_name="linux", libc=libc)
    with pytest.raises(XdpSyscallError) as exc_info:
        wrapper.getsockopt(9, SOL_XDP, 1, 128)
    assert exc_info.value.operation == "getsockopt(XDP_MMAP_OFFSETS)"
    assert exc_info.value.errno_name == "EFAULT"

    libc = FakeLibc()
    libc.munmap_rc = -1
    libc.bind_rc = -1
    libc.close_rc = -1
    libc.errno_value = errno.EBADF
    wrapper = LinuxXdpSocketSyscall(platform_name="linux", libc=libc)
    for call, operation in (
        (lambda: wrapper.munmap(0x70000000, 4096), "munmap"),
        (lambda: wrapper.bind(9, b"\x00" * 16), "bind(sockaddr_xdp)"),
        (lambda: wrapper.close(9), "close"),
    ):
        with pytest.raises(XdpSyscallError) as exc_info:
            call()
        assert exc_info.value.operation == operation
        assert exc_info.value.errno_name == "EBADF"


def test_linux_wrapper_getsockopt_rejects_bad_length():
    libc = FakeLibc()
    libc.getsockopt_data = b"\x00" * 128

    def oversized(fd, level, option, ptr, optlen_ptr):
        optlen_ptr[0] = 129
        return 0

    libc.getsockopt = oversized
    wrapper = LinuxXdpSocketSyscall(platform_name="linux", libc=libc)
    with pytest.raises(XdpExecError) as exc_info:
        wrapper.getsockopt(9, SOL_XDP, 1, 128)
    assert "129 bytes for a 128-byte buffer" in str(exc_info.value)


def test_syscall_error_validation():
    with pytest.raises(ValueError):
        XdpSyscallError("socket(AF_XDP)", True)
    exc = XdpSyscallError("mmap(rx)", 12, detail="out of memory")
    assert exc.errno_name == "ENOMEM"
    assert str(exc).endswith("out of memory")


def test_execute_socket_setup_end_to_end():
    plan = make_plan()
    kernel = FakeSocketKernel()
    with execute_xdp_socket(plan, syscall=kernel) as session:
        assert session.fd == 11
        assert session.closed is False
        assert session.umem_allocated is True
        assert session.umem_size == plan.umem_allocation_length
        assert session.umem_addr % plan.page_size == 0
        assert session.umem_reg_version == 2
        names = [
            XDP_OPTION_NAMES[option] for option, _ in kernel.setsockopts
        ]
        assert names == _OPTION_ORDER
        reg = unpack_umem_reg(kernel.setsockopts[0][1])
        assert reg.addr == session.umem_addr
        assert reg.length == plan.umem_length
        assert reg.chunk_size == plan.chunk_size
        assert reg.headroom == plan.headroom
        assert len(kernel.setsockopts[0][1]) == 32
        assert kernel.setsockopts[1][1] == (64).to_bytes(4, "little")
        assert kernel.setsockopts[2][1] == (64).to_bytes(4, "little")
        assert kernel.setsockopts[3][1] == (64).to_bytes(4, "little")
        assert kernel.setsockopts[4][1] == (64).to_bytes(4, "little")
        assert kernel.getsockopt_requests == [128]
        assert session.offsets.version == 2
        assert session.offsets == reference_mmap_offsets(2)
        regions = plan.mmap_regions(kernel.offsets)
        assert [m.name for m in session.mappings] == [
            "rx",
            "tx",
            "fill",
            "completion",
        ]
        for mapping, region, record in zip(
            session.mappings, regions, kernel.mmaps
        ):
            assert mapping.offset == region.offset
            assert mapping.pgoff == region.pgoff
            assert mapping.length == region.length
            assert mapping.address == record[5]
            assert record[1:5] == (
                region.length,
                PROT_READ | PROT_WRITE,
                MAP_SHARED,
                region.offset,
            )
        assert [record[5] for record in kernel.mmaps] == [
            0x70000000,
            0x70010000,
            0x70020000,
            0x70030000,
        ]
        assert kernel.mmaps[0][1] == 4096
        assert kernel.binds == [plan.bind_bytes()]
        assert [record.operation for record in session.calls] == (
            ["socket"]
            + ["setsockopt"] * 5
            + ["getsockopt"]
            + ["mmap"] * 4
            + ["bind"]
        )
        assert len(session.calls) == 12
        assert session.mapping("rx").address == 0x70000000
        with pytest.raises(KeyError):
            session.mapping("bogus")
        document = session.to_dict()
        assert document["fd"] == 11
        assert document["closed"] is False
        assert document["umem"]["addr"] == session.umem_addr
        assert document["umem"]["allocated"] is True
        assert document["umem"]["size"] == plan.umem_allocation_length
        assert document["mmap_offsets_source"] == "kernel"
        assert document["mmap_offsets"]["version"] == 2
        assert [m["name"] for m in document["mappings"]] == [
            "rx",
            "tx",
            "fill",
            "completion",
        ]
        assert len(document["calls"]) == 12
        assert document["calls"][0] == {
            "operation": "socket",
            "name": "AF_XDP",
            "length": 0,
            "result": "fd=11",
        }
        assert document["calls"][-1]["name"] == "sockaddr_xdp"
    assert session.closed is True
    assert session.closed_fd == 11
    assert session.closed_mappings == [
        "completion",
        "fill",
        "tx",
        "rx",
    ]
    assert kernel.closed == [11]
    assert kernel.munmaps == [
        (0x70030000, 4096),
        (0x70020000, 4096),
        (0x70010000, 4096),
        (0x70000000, 4096),
    ]
    tail = [event[0] for event in kernel.events[-5:]]
    assert tail == [
        "munmap(completion)",
        "munmap(fill)",
        "munmap(tx)",
        "munmap(rx)",
        "close",
    ]
    closed_doc = session.to_dict()
    assert closed_doc["closed"] is True
    assert closed_doc["closed_fd"] == 11
    assert closed_doc["closed_mappings"] == [
        "completion",
        "fill",
        "tx",
        "rx",
    ]


def test_execute_patches_umem_reg_preserving_metadata():
    flags = xdpabi.XDP_UMEM_TX_SW_CSUM | xdpabi.XDP_UMEM_TX_METADATA_LEN
    plan = make_plan(
        headroom=64,
        umem_flags=flags,
        tx_metadata_len=32,
        rx_ring_size=32,
        tx_ring_size=16,
        page_size=8192,
    )
    kernel = FakeSocketKernel()
    with execute_xdp_socket(plan, syscall=kernel) as session:
        reg = unpack_umem_reg(kernel.setsockopts[0][1])
        assert reg.addr == session.umem_addr
        assert reg.addr % 8192 == 0
        assert reg.length == plan.umem_length
        assert reg.chunk_size == 2048
        assert reg.headroom == 64
        assert reg.flags == flags
        assert reg.tx_metadata_len == 32
    kernel.events.clear()
    with pytest.raises(ValueError) as exc_info:
        execute_xdp_socket(plan, syscall=kernel, umem_reg_version=1)
    assert "xdp_umem_reg" in str(exc_info.value)
    assert kernel.events == []


def test_execute_umem_reg_version_one():
    plan = make_plan()
    kernel = FakeSocketKernel()
    with execute_xdp_socket(
        plan, syscall=kernel, umem_reg_version=1
    ) as session:
        assert session.umem_reg_version == 1
        assert len(kernel.setsockopts[0][1]) == 24
        reg = unpack_umem_reg(kernel.setsockopts[0][1])
        assert reg.addr == session.umem_addr
        assert reg.length == plan.umem_length
        assert session.to_dict()["umem"]["reg_size"] == 24


def test_execute_seeds_umem_data():
    plan = make_plan(chunk_count=4)
    data = b"firebreak-umem"
    kernel = FakeSocketKernel()
    with execute_xdp_socket(
        plan, syscall=kernel, umem_data=data
    ) as session:
        assert ctypes.string_at(session.umem_addr, len(data)) == data
        tail = session.umem_addr + len(data)
        assert ctypes.string_at(tail, 4) == b"\x00" * 4


def test_execute_external_umem_addr():
    plan = make_plan(umem_addr=0x200000)
    kernel = FakeSocketKernel()
    with execute_xdp_socket(plan, syscall=kernel) as session:
        assert session.umem_allocated is False
        assert session.umem_size == 0
        assert session.umem_addr == 0x200000
        reg = unpack_umem_reg(kernel.setsockopts[0][1])
        assert reg.addr == 0x200000
        document = session.to_dict()
        assert document["umem"]["allocated"] is False
        assert document["umem"]["addr"] == 0x200000
        assert document["umem"]["size"] == 0
    kernel.events.clear()
    with pytest.raises(ValueError) as exc_info:
        execute_xdp_socket(plan, syscall=kernel, umem_data=b"x")
    assert "umem_data requires plan.umem_addr == 0" in str(exc_info.value)
    assert kernel.events == []


def test_execute_validates_umem_data():
    plan = make_plan(chunk_count=1)
    kernel = FakeSocketKernel()
    with pytest.raises(ValueError) as exc_info:
        execute_xdp_socket(
            plan, syscall=kernel, umem_data=b"x" * 4097
        )
    assert "UMEM allocation is 4096 bytes" in str(exc_info.value)
    with pytest.raises(ValueError) as exc_info:
        execute_xdp_socket(plan, syscall=kernel, umem_data="nope")
    assert "umem_data must be bytes" in str(exc_info.value)
    assert kernel.events == []


def test_execute_kernel_v1_offsets():
    offsets = reference_mmap_offsets(1)
    kernel = FakeSocketKernel(offsets=offsets)
    plan = make_plan()
    with execute_xdp_socket(plan, syscall=kernel) as session:
        assert session.offsets.version == 1
        assert session.offsets.to_dict()["version"] == 1
        record = session.calls[6]
        assert record.operation == "getsockopt"
        assert record.result == "96 bytes, v1 layout"
        assert kernel.getsockopt_requests == [128]
        assert [m.length for m in session.mappings] == [4096] * 4


def test_execute_uses_kernel_reported_offsets():
    def ring(desc):
        return XdpRingOffset(
            producer=0, consumer=64, desc=desc, flags=128
        )

    offsets = XdpMmapOffsets(
        rx=ring(512), tx=ring(384), fill=ring(320), completion=ring(320)
    )
    kernel = FakeSocketKernel(offsets=offsets)
    plan = make_plan(rx_ring_size=256, tx_ring_size=32)
    with execute_xdp_socket(plan, syscall=kernel) as session:
        assert [m.length for m in session.mappings] == [
            8192,
            4096,
            4096,
            4096,
        ]
        assert [m.offset for m in session.mappings] == [
            0,
            0x80000000,
            0x100000000,
            0x180000000,
        ]
        assert [m.pgoff for m in session.mappings] == [
            0,
            0x80000,
            0x100000,
            0x180000,
        ]


def test_execute_validates_boundary_and_plan():
    plan = make_plan()
    with pytest.raises(ValueError) as exc_info:
        execute_xdp_socket("not-a-plan", syscall=FakeSocketKernel())
    assert "expected XdpSocketPlan" in str(exc_info.value)
    with pytest.raises(ValueError) as exc_info:
        execute_xdp_socket(plan, syscall=object())
    assert "callable socket() method" in str(exc_info.value)

    class Partial:
        def socket(self, domain, sock_type, protocol):
            return 5

    with pytest.raises(ValueError) as exc_info:
        execute_xdp_socket(plan, syscall=Partial())
    assert "callable setsockopt() method" in str(exc_info.value)

    class BadSocket(FakeSocketKernel):
        def socket(self, domain, sock_type, protocol):
            return "nope"

    with pytest.raises(XdpExecError) as exc_info:
        execute_xdp_socket(plan, syscall=BadSocket())
    assert "expected a file descriptor" in str(exc_info.value)

    class NegativeSocket(FakeSocketKernel):
        def socket(self, domain, sock_type, protocol):
            return -errno.EBADF

    with pytest.raises(XdpSyscallError) as exc_info:
        execute_xdp_socket(plan, syscall=NegativeSocket())
    assert exc_info.value.operation == "socket(AF_XDP)"
    assert exc_info.value.errno_name == "EBADF"

    def raise_oserror(domain, sock_type, protocol):
        raise OSError(errno.EACCES, "denied")

    kernel = FakeSocketKernel()
    kernel.socket = raise_oserror
    with pytest.raises(XdpSyscallError) as exc_info:
        execute_xdp_socket(plan, syscall=kernel)
    assert exc_info.value.operation == "socket(AF_XDP)"
    assert exc_info.value.errno_name == "EACCES"


def test_rollback_on_setsockopt_failure():
    plan = make_plan()
    kernel = FakeSocketKernel(
        fail_on={"setsockopt(XDP_RX_RING)": errno.EPERM}
    )
    with pytest.raises(XdpSyscallError) as exc_info:
        execute_xdp_socket(plan, syscall=kernel)
    assert exc_info.value.operation == "setsockopt(XDP_RX_RING)"
    assert exc_info.value.errno_name == "EPERM"
    assert kernel.closed == [11]
    assert kernel.munmaps == []
    assert kernel.binds == []


def test_rollback_on_getsockopt_failure():
    plan = make_plan()
    kernel = FakeSocketKernel(
        fail_on={"getsockopt(XDP_MMAP_OFFSETS)": errno.EOPNOTSUPP}
    )
    with pytest.raises(XdpSyscallError) as exc_info:
        execute_xdp_socket(plan, syscall=kernel)
    assert exc_info.value.operation == "getsockopt(XDP_MMAP_OFFSETS)"
    assert kernel.closed == [11]
    assert kernel.munmaps == []


def test_rollback_on_mmap_failure():
    plan = make_plan()
    kernel = FakeSocketKernel(fail_on={"mmap(fill)": errno.ENOMEM})
    with pytest.raises(XdpSyscallError) as exc_info:
        execute_xdp_socket(plan, syscall=kernel)
    assert exc_info.value.operation == "mmap(fill)"
    assert exc_info.value.errno_name == "ENOMEM"
    assert kernel.munmaps == [
        (0x70010000, 4096),
        (0x70000000, 4096),
    ]
    assert kernel.closed == [11]
    tail = [event[0] for event in kernel.events[-3:]]
    assert tail == ["munmap(tx)", "munmap(rx)", "close"]
    assert kernel.binds == []


def test_rollback_on_bind_failure():
    plan = make_plan()
    kernel = FakeSocketKernel(
        fail_on={"bind(sockaddr_xdp)": errno.EADDRINUSE}
    )
    with pytest.raises(XdpSyscallError) as exc_info:
        execute_xdp_socket(plan, syscall=kernel)
    assert exc_info.value.operation == "bind(sockaddr_xdp)"
    assert exc_info.value.errno_name == "EADDRINUSE"
    assert kernel.munmaps == [
        (0x70030000, 4096),
        (0x70020000, 4096),
        (0x70010000, 4096),
        (0x70000000, 4096),
    ]
    assert kernel.closed == [11]
    tail = [event[0] for event in kernel.events[-5:]]
    assert tail == [
        "munmap(completion)",
        "munmap(fill)",
        "munmap(tx)",
        "munmap(rx)",
        "close",
    ]


def test_rollback_on_socket_failure():
    plan = make_plan()
    kernel = FakeSocketKernel(
        fail_on={"socket(AF_XDP)": errno.EAFNOSUPPORT}
    )
    with pytest.raises(XdpSyscallError) as exc_info:
        execute_xdp_socket(plan, syscall=kernel)
    assert exc_info.value.operation == "socket(AF_XDP)"
    assert kernel.closed == []
    assert kernel.munmaps == []


def test_rollback_ignores_cleanup_errors():
    plan = make_plan()
    kernel = FakeSocketKernel(
        fail_on={
            "bind(sockaddr_xdp)": errno.EADDRINUSE,
            "munmap(tx)": errno.EINVAL,
            "close": errno.EBADF,
        }
    )
    with pytest.raises(XdpSyscallError) as exc_info:
        execute_xdp_socket(plan, syscall=kernel)
    assert exc_info.value.operation == "bind(sockaddr_xdp)"
    assert kernel.closed == []
    assert kernel.munmaps == [
        (0x70030000, 4096),
        (0x70020000, 4096),
        (0x70000000, 4096),
    ]


def test_execute_rejects_bad_getsockopt_payload():
    plan = make_plan()

    kernel = FakeSocketKernel()
    kernel.payload = b"\x00" * 10
    with pytest.raises(XdpExecError) as exc_info:
        execute_xdp_socket(plan, syscall=kernel)
    assert "invalid XDP_MMAP_OFFSETS payload" in str(exc_info.value)
    assert kernel.closed == [11]
    assert kernel.munmaps == []

    kernel = FakeSocketKernel()
    kernel.payload = b"\x00" * 129
    with pytest.raises(XdpExecError) as exc_info:
        execute_xdp_socket(plan, syscall=kernel)
    assert "returned 129 bytes for a 128-byte request" in str(
        exc_info.value
    )
    assert kernel.closed == [11]

    kernel = FakeSocketKernel()
    kernel.payload = "nope"
    with pytest.raises(XdpExecError) as exc_info:
        execute_xdp_socket(plan, syscall=kernel)
    assert "expected bytes" in str(exc_info.value)
    assert kernel.closed == [11]


class SilentMmapKernel(FakeSocketKernel):
    def __init__(self, *args, bad_address, **kwargs):
        super().__init__(*args, **kwargs)
        self.bad_address = bad_address

    def mmap(self, addr, length, prot, flags, fd, offset):
        super().mmap(addr, length, prot, flags, fd, offset)
        return self.bad_address


def test_execute_rejects_bad_mmap_address():
    plan = make_plan()
    kernel = SilentMmapKernel(bad_address=0)
    with pytest.raises(XdpExecError) as exc_info:
        execute_xdp_socket(plan, syscall=kernel)
    assert "mmap(rx) returned 0" in str(exc_info.value)
    assert "expected a mapped address" in str(exc_info.value)
    assert kernel.closed == [11]
    assert kernel.munmaps == []


def test_session_close_is_idempotent():
    plan = make_plan()
    kernel = FakeSocketKernel()
    session = execute_xdp_socket(plan, syscall=kernel)
    closed = session.close()
    assert closed == ["completion", "fill", "tx", "rx"]
    assert session.closed is True
    assert session.closed_fd == 11
    assert kernel.closed == [11]
    events_after_close = len(kernel.events)
    assert session.close() == []
    assert len(kernel.events) == events_after_close
    assert kernel.closed == [11]


def test_session_close_collects_errors():
    plan = make_plan()
    kernel = FakeSocketKernel(
        fail_on={"munmap(tx)": errno.EINVAL, "close": errno.EBADF}
    )
    session = execute_xdp_socket(plan, syscall=kernel)
    with pytest.raises(XdpExecError) as exc_info:
        session.close()
    message = str(exc_info.value)
    assert message.startswith("failed to close AF_XDP socket:")
    assert "tx mapping" in message
    assert "fd 11" in message
    assert session.closed is True
    assert session.closed_fd is None
    assert session.closed_mappings == ["completion", "fill", "rx"]
    assert kernel.closed == []
    assert kernel.munmaps == [
        (0x70030000, 4096),
        (0x70020000, 4096),
        (0x70000000, 4096),
    ]
    document = session.to_dict()
    assert document["closed"] is True
    assert document["closed_fd"] is None
    assert document["closed_mappings"] == ["completion", "fill", "rx"]
    events_after_close = len(kernel.events)
    assert session.close() == []
    assert len(kernel.events) == events_after_close


def test_describe_default_plan():
    plan = make_plan()
    document = describe_xdp_socket(plan)
    assert document["ifindex"] == 2
    assert document["queue_id"] == 1
    assert document["page_size"] == 4096
    assert document["umem"]["allocated"] is True
    assert document["umem"]["addr"] == 0
    assert document["umem"]["reg_version"] == 2
    assert document["umem"]["reg_size"] == 32
    names = [call["name"] for call in document["setsockopt"]]
    assert names == _OPTION_ORDER
    assert document["setsockopt"][0]["length"] == 32
    assert document["getsockopt"]["name"] == "XDP_MMAP_OFFSETS"
    assert document["getsockopt"]["length"] == 128
    assert document["mmap_offsets_source"] == "reference-v2"
    assert document["mmap_offsets"]["version"] == 2
    assert [r["name"] for r in document["mmap_regions"]] == [
        "rx",
        "tx",
        "fill",
        "completion",
    ]
    assert document["bind"]["family"] == AF_XDP
    sequence = document["sequence"]
    assert len(sequence) == 12
    assert sequence[0] == "socket(AF_XDP, SOCK_RAW, 0) -> xdp_fd"
    assert "allocated 131072-byte page-aligned UMEM buffer" in sequence[1]
    assert sequence[6] == (
        "getsockopt(XDP_MMAP_OFFSETS, 128 bytes) -> ring offsets"
    )
    assert sequence[7].startswith("mmap(rx, offset 0x0, 4096 bytes)")
    assert sequence[-1] == (
        "bind(sockaddr_xdp, ifindex 2, queue 1) -> ok"
    )


def test_describe_custom_offsets_and_v1_reg():
    def ring(desc):
        return XdpRingOffset(
            producer=0, consumer=64, desc=desc, flags=128
        )

    offsets = XdpMmapOffsets(
        rx=ring(512), tx=ring(384), fill=ring(320), completion=ring(320)
    )
    plan = make_plan(rx_ring_size=256, tx_ring_size=32)
    document = describe_xdp_socket(
        plan, offsets=offsets, umem_reg_version=1
    )
    assert document["umem"]["reg_version"] == 1
    assert document["umem"]["reg_size"] == 24
    assert document["setsockopt"][0]["length"] == 24
    assert document["mmap_offsets_source"] == "provided"
    assert [r["length"] for r in document["mmap_regions"]] == [
        8192,
        4096,
        4096,
        4096,
    ]
    assert document["sequence"][1].startswith(
        "setsockopt(XDP_UMEM_REG, 24 bytes) -> ok"
    )


def test_describe_with_v1_offsets():
    plan = make_plan()
    document = describe_xdp_socket(
        plan, offsets=reference_mmap_offsets(1)
    )
    assert document["mmap_offsets"]["version"] == 1
    assert document["getsockopt"]["length"] == 96
    assert "getsockopt(XDP_MMAP_OFFSETS, 96 bytes)" in (
        document["sequence"][6]
    )


def test_describe_rejects_bad_inputs():
    with pytest.raises(ValueError) as exc_info:
        describe_xdp_socket("not-a-plan")
    assert "expected XdpSocketPlan" in str(exc_info.value)
    plan = make_plan()
    with pytest.raises(ValueError):
        describe_xdp_socket(plan, umem_reg_version=3)
    flagged = make_plan(umem_flags=xdpabi.XDP_UMEM_TX_SW_CSUM)
    with pytest.raises(ValueError) as exc_info:
        describe_xdp_socket(flagged, umem_reg_version=1)
    assert "xdp_umem_reg" in str(exc_info.value)


def _run_cli(capsys, argv):
    rc = main(argv)
    captured = capsys.readouterr()
    return rc, captured.out, captured.err


def test_cli_xdp_exec_dry_run_text(capsys):
    rc, out, err = _run_cli(
        capsys,
        [
            "xdp-exec",
            "--dry-run",
            "--ifindex",
            "2",
            "--queue",
            "1",
            "--rx-ring-size",
            "32",
            "--tx-ring-size",
            "16",
        ],
    )
    assert rc == 0
    assert err == ""
    lines = out.strip().splitlines()
    assert lines[0] == (
        "AF_XDP exec (dry run): ifindex 2, queue 1, page size 4096, "
        "bind flags copy (0x2)"
    )
    assert lines[1] == (
        "UMEM: 256 x 2048-byte chunks = 524288 bytes (allocation "
        "524288), addr 0x0 (allocated page-aligned at run time)"
    )
    assert lines[2] == "Setup sequence:"
    assert lines[3] == "  1. socket(AF_XDP, SOCK_RAW, 0) -> xdp_fd"
    assert lines[4] == (
        "  2. setsockopt(XDP_UMEM_REG, 32 bytes) -> ok "
        "(xdp_umem_reg.addr patched with the allocated 524288-byte "
        "page-aligned UMEM buffer)"
    )
    assert lines[9] == (
        "  7. getsockopt(XDP_MMAP_OFFSETS, 128 bytes) -> ring offsets"
    )
    assert "  12. bind(sockaddr_xdp, ifindex 2, queue 1) -> ok" in lines
    assert "Ring mmaps (reference-v2 offsets):" in lines
    assert "  rx: offset 0x0 (pgoff 0x0), 4096 bytes" in lines
    assert (
        "  tx: offset 0x80000000 (pgoff 0x80000), 4096 bytes" in lines
    )


def test_cli_xdp_exec_dry_run_json(capsys):
    rc, out, err = _run_cli(
        capsys,
        [
            "xdp-exec",
            "--dry-run",
            "--json",
            "--ifindex",
            "3",
            "--queue",
            "1",
            "--chunk-size",
            "4096",
            "--chunks",
            "128",
            "--bind-flags",
            "copy,need-wakeup",
            "--umem-flags",
            "tx-sw-csum",
            "--rx-ring-size",
            "32",
            "--tx-ring-size",
            "16",
        ],
    )
    assert rc == 0, err
    document = json.loads(out)
    assert document["ifindex"] == 3
    assert document["queue_id"] == 1
    assert document["umem"]["chunk_size"] == 4096
    assert document["umem"]["chunk_count"] == 128
    assert document["umem"]["length"] == 524288
    assert document["umem"]["allocated"] is True
    assert document["umem"]["reg_version"] == 2
    assert document["umem"]["reg_size"] == 32
    assert document["umem"]["flag_names"] == ["tx-sw-csum"]
    assert document["bind"]["flag_names"] == ["copy", "need-wakeup"]
    assert len(document["setsockopt"]) == 5
    assert document["getsockopt"]["length"] == 128
    assert document["mmap_offsets_source"] == "reference-v2"
    assert [r["name"] for r in document["mmap_regions"]] == [
        "rx",
        "tx",
        "fill",
        "completion",
    ]
    assert len(document["sequence"]) == 12


def test_cli_xdp_exec_dry_run_v1_reg(capsys):
    rc, out, err = _run_cli(
        capsys, ["xdp-exec", "--dry-run", "--json", "--umem-reg-version", "1"]
    )
    assert rc == 0, err
    document = json.loads(out)
    assert document["umem"]["reg_version"] == 1
    assert document["umem"]["reg_size"] == 24
    assert document["setsockopt"][0]["length"] == 24
    assert document["sequence"][1].startswith(
        "setsockopt(XDP_UMEM_REG, 24 bytes) -> ok"
    )


def test_cli_xdp_exec_errors(capsys):
    rc, out, err = _run_cli(
        capsys, ["xdp-exec", "--dry-run", "--chunk-size", "1000"]
    )
    assert rc == 2
    assert out == ""
    assert err.startswith("error:")
    assert "power of two" in err

    rc, out, err = _run_cli(
        capsys, ["xdp-exec", "--dry-run", "--umem-addr", "123"]
    )
    assert rc == 2
    assert out == ""
    assert "page" in err

    rc, out, err = _run_cli(
        capsys,
        [
            "xdp-exec",
            "--dry-run",
            "--umem-reg-version",
            "1",
            "--umem-flags",
            "tx-sw-csum",
        ],
    )
    assert rc == 2
    assert out == ""
    assert err.startswith("error:")

    with pytest.raises(SystemExit) as exc_info:
        main(["xdp-exec", "--dry-run", "--bind-flags", "bogus"])
    assert exc_info.value.code == 2
    captured = capsys.readouterr()
    assert "unknown bind flag" in captured.err


@pytest.mark.skipif(
    sys.platform.startswith("linux"),
    reason="Linux hosts can attempt real AF_XDP socket setup",
)
def test_cli_xdp_exec_without_dry_run_requires_linux(capsys):
    rc, out, err = _run_cli(capsys, ["xdp-exec"])
    assert rc == 2
    assert out == ""
    assert "require Linux" in err
    assert err.startswith("error:")


def _stats():
    return XdpStatistics(
        rx_dropped=10,
        rx_invalid_descs=2,
        tx_invalid_descs=3,
        rx_ring_full=4,
        rx_fill_ring_empty_descs=5,
        tx_ring_empty_descs=6,
    )


def test_session_queries_statistics_and_options():
    kernel = FakeSocketKernel(
        extra_payloads={
            XDP_STATISTICS: pack_statistics(_stats()),
            XDP_OPTIONS: pack_options(
                XdpOptions(flags=XDP_OPTIONS_ZEROCOPY)
            ),
        }
    )
    session = execute_xdp_socket(make_plan(), syscall=kernel)
    assert session.statistics_result is None
    assert session.options_result is None
    assert session.statistics() == _stats()
    assert session.statistics_result == _stats()
    options = session.options()
    assert options.flags == XDP_OPTIONS_ZEROCOPY
    assert options.zerocopy is True
    assert options.flag_names == ["zerocopy"]
    assert session.options_result == options
    assert kernel.queries == [
        (XDP_STATISTICS, XDP_STATISTICS_SIZE),
        (XDP_OPTIONS, XDP_OPTIONS_SIZE),
    ]
    records = session.calls[-2:]
    assert records[0] == XdpCallRecord(
        "getsockopt", "XDP_STATISTICS", 48, "48 bytes"
    )
    assert records[1] == XdpCallRecord(
        "getsockopt", "XDP_OPTIONS", 4, "flags=0x1"
    )
    document = session.to_dict()
    assert document["statistics"] == _stats().to_dict()
    assert document["statistics"]["rx_dropped"] == 10
    assert document["statistics"]["tx_ring_empty_descs"] == 6
    assert document["options"] == {
        "flags": 1,
        "flag_names": ["zerocopy"],
        "zerocopy": True,
        "unknown_flags": 0,
    }
    session.close()
    assert kernel.closed == [11]
    assert len(kernel.munmaps) == 4


def test_session_default_document_has_null_queries():
    kernel = FakeSocketKernel()
    session = execute_xdp_socket(make_plan(), syscall=kernel)
    document = session.to_dict()
    assert document["statistics"] is None
    assert document["options"] is None
    session.close()


def test_session_short_statistics_payload_zero_fills():
    kernel = FakeSocketKernel(
        extra_payloads={
            XDP_STATISTICS: b"\x01\x00\x00\x00\x00\x00\x00\x00" * 3
        }
    )
    session = execute_xdp_socket(make_plan(), syscall=kernel)
    stats = session.statistics()
    assert stats.rx_dropped == 1
    assert stats.rx_invalid_descs == 1
    assert stats.tx_invalid_descs == 1
    assert stats.rx_ring_full == 0
    assert stats.rx_fill_ring_empty_descs == 0
    assert stats.tx_ring_empty_descs == 0
    session.close()


def test_session_query_on_closed_session_raises():
    kernel = FakeSocketKernel(
        extra_payloads={
            XDP_STATISTICS: pack_statistics(_stats()),
            XDP_OPTIONS: pack_options(XdpOptions()),
        }
    )
    session = execute_xdp_socket(make_plan(), syscall=kernel)
    session.close()
    with pytest.raises(XdpExecError) as exc_info:
        session.statistics()
    assert "getsockopt(XDP_STATISTICS) on a closed" in str(exc_info.value)
    with pytest.raises(XdpExecError) as exc_info:
        session.options()
    assert "getsockopt(XDP_OPTIONS) on a closed" in str(exc_info.value)
    assert kernel.queries == []


def test_session_query_syscall_and_payload_errors():
    kernel = FakeSocketKernel()
    session = execute_xdp_socket(make_plan(), syscall=kernel)
    with pytest.raises(XdpSyscallError) as exc_info:
        session.statistics()
    assert exc_info.value.operation == "getsockopt(XDP_STATISTICS)"
    assert exc_info.value.errno_name == "ENOPROTOOPT"
    with pytest.raises(XdpSyscallError) as exc_info:
        session.options()
    assert exc_info.value.operation == "getsockopt(XDP_OPTIONS)"
    session.close()

    kernel = FakeSocketKernel(
        extra_payloads={
            XDP_STATISTICS: b"\x00" * 10,
            XDP_OPTIONS: b"\x00" * 3,
        }
    )
    session = execute_xdp_socket(make_plan(), syscall=kernel)
    with pytest.raises(XdpExecError) as exc_info:
        session.statistics()
    assert "invalid XDP_STATISTICS payload" in str(exc_info.value)
    with pytest.raises(XdpExecError) as exc_info:
        session.options()
    assert "invalid XDP_OPTIONS payload" in str(exc_info.value)
    session.close()

    kernel = FakeSocketKernel(
        extra_payloads={
            XDP_STATISTICS: b"\x00" * 49,
            XDP_OPTIONS: "nope",
        }
    )
    session = execute_xdp_socket(make_plan(), syscall=kernel)
    with pytest.raises(XdpExecError) as exc_info:
        session.statistics()
    assert "returned 49 bytes for a 48-byte request" in str(exc_info.value)
    with pytest.raises(XdpExecError) as exc_info:
        session.options()
    assert "expected bytes" in str(exc_info.value)
    session.close()


def test_describe_with_queries():
    document = describe_xdp_socket(
        make_plan(), query_statistics=True, query_options=True
    )
    assert document["queries"] == [
        {
            "option": XDP_STATISTICS,
            "name": "XDP_STATISTICS",
            "length": XDP_STATISTICS_SIZE,
        },
        {
            "option": XDP_OPTIONS,
            "name": "XDP_OPTIONS",
            "length": XDP_OPTIONS_SIZE,
        },
    ]
    assert len(document["sequence"]) == 14
    assert document["sequence"][-1] == (
        "getsockopt(XDP_OPTIONS, 4 bytes) -> xdp_options flags"
    )
    assert document["sequence"][-2] == (
        "getsockopt(XDP_STATISTICS, 48 bytes) -> xdp_statistics counters"
    )
    only_stats = describe_xdp_socket(make_plan(), query_statistics=True)
    assert len(only_stats["sequence"]) == 13
    assert [q["name"] for q in only_stats["queries"]] == ["XDP_STATISTICS"]
    default = describe_xdp_socket(make_plan())
    assert default["queries"] == []
    assert len(default["sequence"]) == 12


def test_session_query_lines_formatting():
    kernel = FakeSocketKernel(
        extra_payloads={
            XDP_STATISTICS: pack_statistics(_stats()),
            XDP_OPTIONS: pack_options(
                XdpOptions(flags=XDP_OPTIONS_ZEROCOPY)
            ),
        }
    )
    session = execute_xdp_socket(make_plan(), syscall=kernel)
    session.statistics()
    session.options()
    session.close()
    lines = format_xdp_exec_session_lines(session.to_dict())
    assert lines[-3] == (
        "Statistics: rx_dropped 10, rx_invalid_descs 2, "
        "tx_invalid_descs 3, rx_ring_full 4, rx_fill_ring_empty_descs 5, "
        "tx_ring_empty_descs 6"
    )
    assert lines[-2] == "Options: flags 0x1 (zerocopy), zerocopy true"
    assert lines[-1] == (
        "Closed: unmapped 4 regions and closed fd 11"
    )


def test_cli_xdp_exec_dry_run_with_queries(capsys):
    rc, out, err = _run_cli(
        capsys,
        [
            "xdp-exec",
            "--dry-run",
            "--query-statistics",
            "--query-options",
            "--ifindex",
            "2",
        ],
    )
    assert rc == 0
    assert err == ""
    assert (
        "getsockopt(XDP_STATISTICS, 48 bytes) -> xdp_statistics counters"
        in out
    )
    assert (
        "getsockopt(XDP_OPTIONS, 4 bytes) -> xdp_options flags" in out
    )

    rc, out, err = _run_cli(
        capsys,
        [
            "xdp-exec",
            "--dry-run",
            "--json",
            "--query-statistics",
            "--query-options",
        ],
    )
    assert rc == 0, err
    document = json.loads(out)
    assert document["queries"] == [
        {
            "option": XDP_STATISTICS,
            "name": "XDP_STATISTICS",
            "length": XDP_STATISTICS_SIZE,
        },
        {
            "option": XDP_OPTIONS,
            "name": "XDP_OPTIONS",
            "length": XDP_OPTIONS_SIZE,
        },
    ]
    assert len(document["sequence"]) == 14

    rc, out, err = _run_cli(capsys, ["xdp-exec", "--dry-run", "--json"])
    assert rc == 0
    assert json.loads(out)["queries"] == []
