import ctypes
import errno
import json
import sys

import pytest

from firebreak import cli, xdpabi, xdpexec
from firebreak.cli import main

RING = xdpabi.XdpRingOffset(producer=0, consumer=32, desc=64, flags=48)
OFFSETS = xdpabi.XdpMmapOffsets(rx=RING, tx=RING, fill=RING, completion=RING)
BIG_RING = xdpabi.XdpRingOffset(producer=0, consumer=32, desc=4096, flags=48)
BIG_OFFSETS = xdpabi.XdpMmapOffsets(
    rx=BIG_RING, tx=BIG_RING, fill=BIG_RING, completion=BIG_RING
)
V1_RING = xdpabi.XdpRingOffset(producer=0, consumer=32, desc=64)
V1_OFFSETS = xdpabi.XdpMmapOffsets(
    rx=V1_RING, tx=V1_RING, fill=V1_RING, completion=V1_RING
)

OP_SOCKET = "socket(AF_XDP)"
OP_GETSOCKOPT = "getsockopt(XDP_MMAP_OFFSETS)"
OP_BIND = "bind(sockaddr_xdp)"
PGOFF_TO_RING = {
    xdpabi.XDP_PGOFF_RX_RING: "rx",
    xdpabi.XDP_PGOFF_TX_RING: "tx",
    xdpabi.XDP_UMEM_PGOFF_FILL_RING: "fill",
    xdpabi.XDP_UMEM_PGOFF_COMPLETION_RING: "completion",
}
OPTION_NAMES = [
    xdpabi.XDP_OPTION_NAMES[option]
    for option in (
        xdpabi.XDP_UMEM_REG,
        xdpabi.XDP_UMEM_FILL_RING,
        xdpabi.XDP_UMEM_COMPLETION_RING,
        xdpabi.XDP_RX_RING,
        xdpabi.XDP_TX_RING,
    )
]


def make_plan(**overrides):
    options = {
        "ifindex": 2,
        "queue_id": 3,
        "chunk_size": 2048,
        "chunk_count": 2,
        "rx_ring_size": 4,
        "tx_ring_size": 4,
        "headroom": 0,
        "page_size": 4096,
    }
    options.update(overrides)
    return xdpabi.XdpSocketPlan(**options)


class FakeKernel:
    """Simulated Linux AF_XDP syscall boundary over real payloads."""

    def __init__(
        self, *, offsets=None, raw_offsets=None, fail_on=None, page_size=4096
    ):
        self.offsets = offsets or OFFSETS
        self.raw_offsets = raw_offsets
        self.fail_on = dict(fail_on or {})
        self.page_size = page_size
        self.next_fd = 40
        self.next_addr = 0x10000000
        self.operations = []
        self.payloads = []
        self.getsockopt_calls = []
        self.mmaps = []
        self.unmaps = []
        self.binds = []
        self.closed = []
        self.open_fds = set()

    def _check(self, operation):
        self.operations.append(operation)
        failure = self.fail_on.get(operation)
        if failure is None:
            return
        if isinstance(failure, BaseException):
            raise failure
        raise xdpexec.XdpSyscallError(operation, failure)

    def socket(self, domain, sock_type, protocol):
        self._check(OP_SOCKET)
        assert (domain, sock_type, protocol) == (
            xdpabi.AF_XDP,
            xdpexec.SOCK_RAW,
            0,
        )
        fd = self.next_fd
        self.next_fd += 1
        self.open_fds.add(fd)
        return fd

    def setsockopt(self, fd, level, option, payload):
        data = bytes(payload)
        self.payloads.append((fd, level, option, data))
        self._check(f"setsockopt({xdpabi.XDP_OPTION_NAMES[option]})")

    def getsockopt(self, fd, level, option, length):
        self.getsockopt_calls.append((fd, level, option, length))
        self._check(OP_GETSOCKOPT)
        if self.raw_offsets is not None:
            return bytes(self.raw_offsets)
        return xdpabi.pack_mmap_offsets(self.offsets)

    def mmap(self, addr, length, prot, flags, fd, offset):
        name = PGOFF_TO_RING.get(offset, f"ring@{offset:#x}")
        self._check(f"mmap({name})")
        address = self.next_addr
        self.next_addr += 0x10000
        self.mmaps.append((name, address, length, prot, flags, fd, offset))
        return address

    def munmap(self, addr, length):
        name = next(
            (m[0] for m in self.mmaps if m[1] == addr), f"addr@{addr:#x}"
        )
        self.unmaps.append((name, addr, length))
        self._check(f"munmap({name})")

    def bind(self, fd, address):
        self.binds.append((fd, bytes(address)))
        self._check(OP_BIND)

    def close(self, fd):
        self.closed.append(fd)
        self._check("close")
        self.open_fds.discard(fd)


class FakeLibc:
    """Fake libc whose socket calls record arguments and can fail."""

    def __init__(self, *, fail=None, errno_value=errno.EPERM, optlen=None):
        self.fail = fail
        self.errno_value = errno_value
        self.optlen = optlen
        self.offsets_bytes = xdpabi.pack_mmap_offsets(OFFSETS)
        self.mmap_address = 0x50000000
        self.socket_calls = []
        self.setsockopt_calls = []
        self.getsockopt_calls = []
        self.mmap_calls = []
        self.munmap_calls = []
        self.bind_calls = []
        self.close_calls = []

        def fail_call(name):
            if self.fail == name:
                ctypes.set_errno(self.errno_value)
                return True
            return False

        def socket(domain, sock_type, protocol):
            self.socket_calls.append((domain, sock_type, protocol))
            if fail_call("socket"):
                return -1
            return 7

        def setsockopt(fd, level, option, ptr, length):
            address = ptr.value if hasattr(ptr, "value") else int(ptr)
            payload = ctypes.string_at(address, length)
            self.setsockopt_calls.append((fd, level, option, payload))
            if fail_call("setsockopt"):
                return -1
            return 0

        def getsockopt(fd, level, option, ptr, optlen_ptr):
            self.getsockopt_calls.append((fd, level, option))
            if fail_call("getsockopt"):
                return -1
            data = self.offsets_bytes
            written = len(data) if self.optlen is None else self.optlen
            if written > 0:
                address = ptr.value if hasattr(ptr, "value") else int(ptr)
                ctypes.memmove(address, data, min(written, len(data)))
            optlen_ptr.contents.value = written & 0xFFFFFFFF
            return 0

        def mmap(addr, length, prot, flags, fd, offset):
            self.mmap_calls.append((addr, length, prot, flags, fd, offset))
            if fail_call("mmap"):
                return xdpexec._MAP_FAILED
            return self.mmap_address

        def munmap(addr, length):
            self.munmap_calls.append((addr, length))
            if fail_call("munmap"):
                return -1
            return 0

        def bind(fd, ptr, length):
            address = ptr.value if hasattr(ptr, "value") else int(ptr)
            self.bind_calls.append((fd, ctypes.string_at(address, length)))
            if fail_call("bind"):
                return -1
            return 0

        def close(fd):
            self.close_calls.append(fd)
            if fail_call("close"):
                return -1
            return 0

        self.socket = socket
        self.setsockopt = setsockopt
        self.getsockopt = getsockopt
        self.mmap = mmap
        self.munmap = munmap
        self.bind = bind
        self.close = close


def test_syscall_error_fields():
    error = xdpexec.XdpSyscallError("bind(sockaddr_xdp)", errno.EADDRINUSE)
    assert error.operation == "bind(sockaddr_xdp)"
    assert error.errno == errno.EADDRINUSE
    assert error.errno_name == "EADDRINUSE"
    assert "bind(sockaddr_xdp) failed" in str(error)
    assert "EADDRINUSE" in str(error)
    assert xdpexec.XdpSyscallError("close", 999, "detail").detail == "detail"
    with pytest.raises(ValueError):
        xdpexec.XdpSyscallError("close", "EBADF")
    with pytest.raises(ValueError):
        xdpexec.XdpSyscallError("close", True)


def test_linux_syscall_platform_guard():
    with pytest.raises(xdpexec.XdpPlatformError) as info:
        xdpexec.LinuxXdpSocketSyscall(platform_name="win32")
    assert "requires Linux" in str(info.value)
    assert "win32" in str(info.value)
    wrapper = xdpexec.LinuxXdpSocketSyscall(
        platform_name="linux2", libc=FakeLibc()
    )
    assert wrapper.platform_name == "linux2"
    assert xdpexec.XdpPlatformError.__mro__[1] is xdpexec.XdpExecError


def test_linux_syscall_wraps_libc_calls():
    libc = FakeLibc()
    wrapper = xdpexec.LinuxXdpSocketSyscall(
        platform_name="linux", libc=libc
    )
    fd = wrapper.socket(xdpabi.AF_XDP, xdpexec.SOCK_RAW, 0)
    assert fd == 7
    assert libc.socket_calls == [(xdpabi.AF_XDP, xdpexec.SOCK_RAW, 0)]
    payload = xdpabi.XdpSocketPlan().setsockopt_calls()[1].payload
    wrapper.setsockopt(
        fd, xdpabi.SOL_XDP, xdpabi.XDP_UMEM_FILL_RING, payload
    )
    assert libc.setsockopt_calls == [
        (fd, xdpabi.SOL_XDP, xdpabi.XDP_UMEM_FILL_RING, payload)
    ]
    raw = wrapper.getsockopt(
        fd, xdpabi.SOL_XDP, xdpabi.XDP_MMAP_OFFSETS, 128
    )
    assert raw == libc.offsets_bytes
    assert len(raw) == 128
    assert libc.getsockopt_calls == [
        (fd, xdpabi.SOL_XDP, xdpabi.XDP_MMAP_OFFSETS)
    ]
    address = wrapper.mmap(0, 4096, 3, 1, fd, 0)
    assert address == libc.mmap_address
    assert libc.mmap_calls == [(0, 4096, 3, 1, fd, 0)]
    wrapper.munmap(address, 4096)
    bind_bytes = make_plan().bind_bytes()
    wrapper.bind(fd, bind_bytes)
    wrapper.close(fd)
    assert libc.munmap_calls == [(address, 4096)]
    assert libc.bind_calls == [(fd, bind_bytes)]
    assert libc.close_calls == [fd]


@pytest.mark.parametrize(
    "step, operation, invoke",
    [
        (
            "socket",
            "socket(AF_XDP)",
            lambda w: w.socket(xdpabi.AF_XDP, xdpexec.SOCK_RAW, 0),
        ),
        (
            "setsockopt",
            "setsockopt(XDP_UMEM_FILL_RING)",
            lambda w: w.setsockopt(
                7, xdpabi.SOL_XDP, xdpabi.XDP_UMEM_FILL_RING, b"\x04\x00\x00\x00"
            ),
        ),
        (
            "getsockopt",
            "getsockopt(XDP_MMAP_OFFSETS)",
            lambda w: w.getsockopt(
                7, xdpabi.SOL_XDP, xdpabi.XDP_MMAP_OFFSETS, 128
            ),
        ),
        (
            "mmap",
            "mmap",
            lambda w: w.mmap(0, 4096, 3, 1, 7, 0),
        ),
        (
            "munmap",
            "munmap",
            lambda w: w.munmap(0x50000000, 4096),
        ),
        (
            "bind",
            "bind(sockaddr_xdp)",
            lambda w: w.bind(7, make_plan().bind_bytes()),
        ),
        ("close", "close", lambda w: w.close(7)),
    ],
)
def test_linux_syscall_errno_translation(step, operation, invoke):
    libc = FakeLibc(fail=step, errno_value=errno.ENOBUFS)
    wrapper = xdpexec.LinuxXdpSocketSyscall(
        platform_name="linux", libc=libc
    )
    with pytest.raises(xdpexec.XdpSyscallError) as info:
        invoke(wrapper)
    assert info.value.operation == operation
    assert info.value.errno == errno.ENOBUFS
    assert info.value.errno_name == "ENOBUFS"


@pytest.mark.parametrize("optlen", [200, -1])
def test_linux_syscall_getsockopt_bad_length(optlen):
    libc = FakeLibc(optlen=optlen)
    wrapper = xdpexec.LinuxXdpSocketSyscall(
        platform_name="linux", libc=libc
    )
    with pytest.raises(xdpexec.XdpExecError) as info:
        wrapper.getsockopt(7, xdpabi.SOL_XDP, xdpabi.XDP_MMAP_OFFSETS, 128)
    assert "128-byte buffer" in str(info.value)


def test_execute_setup_sequence_and_umem_patching():
    plan = make_plan()
    kernel = FakeKernel()
    session = xdpexec.execute_xdp_socket(plan, syscall=kernel)
    try:
        assert kernel.operations[0] == OP_SOCKET
        assert [p[0] for p in kernel.payloads] == [session.fd] * 5
        assert [p[1] for p in kernel.payloads] == [xdpabi.SOL_XDP] * 5
        assert [p[2] for p in kernel.payloads] == [
            xdpabi.XDP_UMEM_REG,
            xdpabi.XDP_UMEM_FILL_RING,
            xdpabi.XDP_UMEM_COMPLETION_RING,
            xdpabi.XDP_RX_RING,
            xdpabi.XDP_TX_RING,
        ]
        assert [
            xdpabi.XDP_OPTION_NAMES[p[2]] for p in kernel.payloads
        ] == OPTION_NAMES
        reg = xdpabi.unpack_umem_reg(kernel.payloads[0][3])
        assert reg.addr == session.umem_addr
        assert reg.addr != 0
        assert reg.addr % plan.page_size == 0
        assert reg.length == plan.umem_length
        assert reg.chunk_size == plan.chunk_size
        assert reg.headroom == plan.headroom
        assert session.umem_allocated is True
        assert session.umem_size == plan.umem_allocation_length
        assert session.umem_reg_version == 2
        assert kernel.getsockopt_calls == [
            (
                session.fd,
                xdpabi.SOL_XDP,
                xdpabi.XDP_MMAP_OFFSETS,
                xdpabi.XDP_MMAP_OFFSETS_SIZE,
            )
        ]
        regions = plan.mmap_regions(session.offsets)
        assert [m[0] for m in kernel.mmaps] == [
            "rx",
            "tx",
            "fill",
            "completion",
        ]
        assert [m[2] for m in kernel.mmaps] == [r.length for r in regions]
        assert [m[6] for m in kernel.mmaps] == [r.offset for r in regions]
        assert all(
            m[3] == xdpexec.PROT_READ | xdpexec.PROT_WRITE
            and m[4] == xdpexec.MAP_SHARED
            and m[5] == session.fd
            for m in kernel.mmaps
        )
        assert session.offsets == kernel.offsets
        assert kernel.binds == [(session.fd, plan.bind_bytes())]
        assert kernel.operations[-1] == OP_BIND
        assert session.fd in kernel.open_fds
        assert [call.operation for call in session.calls] == [
            "socket",
            "setsockopt",
            "setsockopt",
            "setsockopt",
            "setsockopt",
            "setsockopt",
            "getsockopt",
            "mmap",
            "mmap",
            "mmap",
            "mmap",
            "bind",
        ]
        document = session.to_dict()
        assert document["fd"] == session.fd
        assert document["closed"] is False
        assert document["umem"]["addr"] == session.umem_addr
        assert document["umem"]["allocated"] is True
        assert document["umem"]["size"] == plan.umem_allocation_length
        assert document["mmap_offsets_source"] == "kernel"
        assert len(document["mappings"]) == 4
        assert document["mappings"][0]["name"] == "rx"
        assert document["mappings"][0]["address_hex"] == (
            f"0x{session.mapping('rx').address:x}"
        )
        assert len(document["calls"]) == 12
        assert document["calls"][0]["result"] == f"fd={session.fd}"
    finally:
        session.close()


def test_execute_uses_kernel_reported_offsets():
    plan = make_plan()
    kernel = FakeKernel(offsets=BIG_OFFSETS)
    session = xdpexec.execute_xdp_socket(plan, syscall=kernel)
    try:
        assert session.offsets == BIG_OFFSETS
        assert session.mapping("rx").length == 8192
        assert session.mapping("fill").length == 8192
        assert [m[2] for m in kernel.mmaps] == [8192] * 4
    finally:
        session.close()


def test_execute_decodes_v1_offsets():
    raw = xdpabi.pack_mmap_offsets(V1_OFFSETS)
    assert len(raw) == xdpabi.XDP_MMAP_OFFSETS_V1_SIZE
    kernel = FakeKernel(raw_offsets=raw)
    session = xdpexec.execute_xdp_socket(make_plan(), syscall=kernel)
    try:
        assert session.offsets.version == 1
        assert session.offsets == V1_OFFSETS
        assert session.to_dict()["mmap_offsets"]["version"] == 1
        assert kernel.getsockopt_calls[0][3] == xdpabi.XDP_MMAP_OFFSETS_SIZE
    finally:
        session.close()


def test_execute_umem_data_is_seeded():
    seed = b"firebreak-umem-seed" * 8
    kernel = FakeKernel()
    session = xdpexec.execute_xdp_socket(
        make_plan(chunk_count=4), syscall=kernel, umem_data=seed
    )
    try:
        assert ctypes.string_at(session.umem_addr, len(seed)) == seed
        reg = xdpabi.unpack_umem_reg(kernel.payloads[0][3])
        assert reg.addr == session.umem_addr
    finally:
        session.close()


def test_execute_explicit_umem_address():
    plan = make_plan(umem_addr=0x20000000)
    kernel = FakeKernel()
    session = xdpexec.execute_xdp_socket(plan, syscall=kernel)
    try:
        reg = xdpabi.unpack_umem_reg(kernel.payloads[0][3])
        assert reg.addr == 0x20000000
        assert session.umem_addr == 0x20000000
        assert session.umem_allocated is False
        assert session.umem_size == 0
        assert session.to_dict()["umem"]["allocated"] is False
    finally:
        session.close()
    kernel = FakeKernel()
    with pytest.raises(ValueError) as info:
        xdpexec.execute_xdp_socket(
            plan, syscall=kernel, umem_data=b"x"
        )
    assert "umem_addr == 0" in str(info.value)
    assert kernel.operations == []


def test_execute_rejects_bad_inputs():
    kernel = FakeKernel()
    with pytest.raises(ValueError):
        xdpexec.execute_xdp_socket(object(), syscall=kernel)
    plan = make_plan(chunk_count=2)
    with pytest.raises(ValueError) as info:
        xdpexec.execute_xdp_socket(
            plan, syscall=kernel, umem_data=b"x" * (plan.umem_length + 1)
        )
    assert "UMEM allocation" in str(info.value)
    with pytest.raises(ValueError) as info:
        xdpexec.execute_xdp_socket(
            plan, syscall=kernel, umem_data="not bytes"
        )
    assert "must be bytes" in str(info.value)
    assert kernel.operations == []
    broken = FakeKernel()
    broken.bind = None
    with pytest.raises(ValueError) as info:
        xdpexec.execute_xdp_socket(plan, syscall=broken)
    assert "bind()" in str(info.value)
    assert broken.operations == []


def _run_cli(capsys, argv):
    rc = main(argv)
    captured = capsys.readouterr()
    return rc, captured.out, captured.err


def test_cli_xdp_exec_dry_run_text_full(capsys):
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


def test_cli_xdp_exec_dry_run_json_full(capsys):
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
    assert "requires Linux" in err
    assert err.startswith("error:")


@pytest.mark.parametrize(
    "failure, expected_unmaps",
    [
        ("setsockopt(XDP_UMEM_FILL_RING)", []),
        (OP_GETSOCKOPT, []),
        ("mmap(tx)", ["rx"]),
        (OP_BIND, ["completion", "fill", "tx", "rx"]),
    ],
)
def test_execute_rolls_back_on_failure(failure, expected_unmaps):
    kernel = FakeKernel(fail_on={failure: errno.EPERM})
    with pytest.raises(xdpexec.XdpSyscallError) as info:
        xdpexec.execute_xdp_socket(make_plan(), syscall=kernel)
    assert info.value.operation == failure
    assert info.value.errno == errno.EPERM
    assert [m[0] for m in kernel.unmaps] == expected_unmaps
    assert kernel.closed == [40]
    assert kernel.open_fds == set()


def test_execute_rollback_ignores_close_failure():
    kernel = FakeKernel(
        fail_on={"mmap(fill)": errno.ENOMEM, "close": errno.EBADF}
    )
    with pytest.raises(xdpexec.XdpSyscallError) as info:
        xdpexec.execute_xdp_socket(make_plan(), syscall=kernel)
    assert info.value.operation == "mmap(fill)"
    assert [m[0] for m in kernel.unmaps] == ["tx", "rx"]
    assert kernel.closed == [40]


def test_execute_translates_oserror_to_syscall_error():
    kernel = FakeKernel(
        fail_on={OP_BIND: OSError(errno.ENODEV, "no such device")}
    )
    with pytest.raises(xdpexec.XdpSyscallError) as info:
        xdpexec.execute_xdp_socket(make_plan(), syscall=kernel)
    assert info.value.operation == OP_BIND
    assert info.value.errno == errno.ENODEV
    assert info.value.errno_name == "ENODEV"
    assert len(kernel.closed) == 1


def test_execute_validates_boundary_return_values():
    kernel = FakeKernel()
    kernel.socket = lambda *args: -24
    with pytest.raises(xdpexec.XdpSyscallError) as info:
        xdpexec.execute_xdp_socket(make_plan(), syscall=kernel)
    assert info.value.errno == 24
    kernel = FakeKernel()
    kernel.socket = lambda *args: "40"
    with pytest.raises(xdpexec.XdpExecError) as info:
        xdpexec.execute_xdp_socket(make_plan(), syscall=kernel)
    assert "expected a file descriptor" in str(info.value)
    kernel = FakeKernel()
    kernel.getsockopt = lambda *args: "bytes"
    with pytest.raises(xdpexec.XdpExecError) as info:
        xdpexec.execute_xdp_socket(make_plan(), syscall=kernel)
    assert "expected bytes" in str(info.value)
    assert kernel.closed == [40]
    kernel = FakeKernel()
    kernel.getsockopt = lambda *args: b"\x00" * 200
    with pytest.raises(xdpexec.XdpExecError) as info:
        xdpexec.execute_xdp_socket(make_plan(), syscall=kernel)
    assert "128-byte request" in str(info.value)
    kernel = FakeKernel()
    kernel.getsockopt = lambda *args: b"\x00" * 10
    with pytest.raises(xdpexec.XdpExecError) as info:
        xdpexec.execute_xdp_socket(make_plan(), syscall=kernel)
    assert "invalid XDP_MMAP_OFFSETS payload" in str(info.value)
    kernel = FakeKernel()
    kernel.mmap = lambda *args: 0
    with pytest.raises(xdpexec.XdpExecError) as info:
        xdpexec.execute_xdp_socket(make_plan(), syscall=kernel)
    assert "expected a mapped address" in str(info.value)


def test_session_mapping_lookup():
    kernel = FakeKernel()
    session = xdpexec.execute_xdp_socket(make_plan(), syscall=kernel)
    try:
        for name in ("rx", "tx", "fill", "completion"):
            assert session.mapping(name).name == name
        with pytest.raises(KeyError) as info:
            session.mapping("other")
        assert "other" in str(info.value)
    finally:
        session.close()


def test_session_close_unmaps_reverse_and_closes_fd():
    kernel = FakeKernel()
    session = xdpexec.execute_xdp_socket(make_plan(), syscall=kernel)
    closed = session.close()
    assert closed == ["completion", "fill", "tx", "rx"]
    assert [m[0] for m in kernel.unmaps] == closed
    assert kernel.closed == [session.fd]
    assert kernel.open_fds == set()
    assert session.closed is True
    assert session.closed_fd == session.fd
    assert session.closed_mappings == closed
    assert session.close() == []
    assert len(kernel.closed) == 1
    assert len(kernel.unmaps) == 4
    document = session.to_dict()
    assert document["closed"] is True
    assert document["closed_fd"] == session.fd
    assert document["closed_mappings"] == closed


def test_session_close_attempts_every_cleanup():
    kernel = FakeKernel()
    session = xdpexec.execute_xdp_socket(make_plan(), syscall=kernel)
    kernel.fail_on["munmap(rx)"] = errno.EBUSY
    kernel.fail_on["close"] = errno.EBADF
    with pytest.raises(xdpexec.XdpExecError) as info:
        session.close()
    message = str(info.value)
    assert "failed to close AF_XDP socket" in message
    assert "munmap(rx)" in message
    assert "close" in message
    assert [m[0] for m in kernel.unmaps] == [
        "completion",
        "fill",
        "tx",
        "rx",
    ]
    assert kernel.closed == [session.fd]
    assert session.closed is True
    assert session.closed_mappings == ["completion", "fill", "tx"]
    assert session.closed_fd is None


def test_session_context_manager():
    kernel = FakeKernel()
    with xdpexec.execute_xdp_socket(make_plan(), syscall=kernel) as session:
        assert session.closed is False
    assert session.closed is True
    assert kernel.closed == [session.fd]
    assert len(kernel.unmaps) == 4


def test_describe_xdp_socket_defaults_to_reference_layout():
    plan = make_plan()
    document = xdpexec.describe_xdp_socket(plan)
    assert document["mmap_offsets_source"] == "reference-v2"
    assert document["umem"]["allocated"] is True
    sequence = document["sequence"]
    assert sequence[0] == "socket(AF_XDP, SOCK_RAW, 0) -> xdp_fd"
    assert any("patched with the allocated 4096-byte" in s for s in sequence)
    assert sequence[1].startswith("setsockopt(XDP_UMEM_REG, 32 bytes)")
    assert sequence[6].startswith(
        "getsockopt(XDP_MMAP_OFFSETS, 128 bytes)"
    )
    assert [s.split("(")[0] for s in sequence].count("mmap") == 4
    assert sequence[-1] == (
        "bind(sockaddr_xdp, ifindex 2, queue 3) -> ok"
    )
    assert [r["name"] for r in document["mmap_regions"]] == [
        "rx",
        "tx",
        "fill",
        "completion",
    ]


def test_describe_xdp_socket_provided_offsets_and_explicit_addr():
    plan = make_plan(umem_addr=0x10000000)
    document = xdpexec.describe_xdp_socket(
        plan,
        offsets=BIG_OFFSETS,
        offsets_source="custom",
        umem_reg_version=1,
    )
    assert document["mmap_offsets_source"] == "custom"
    assert document["umem"]["allocated"] is False
    assert document["umem"]["reg_version"] == 1
    assert document["umem"]["reg_size"] == 24
    assert "patched" not in " ".join(document["sequence"])
    assert [r["length"] for r in document["mmap_regions"]] == [8192] * 4
    with pytest.raises(ValueError):
        xdpexec.describe_xdp_socket(object())


def test_cli_xdp_exec_dry_run_text(capsys):
    rc = main(
        [
            "xdp-exec",
            "--ifindex",
            "2",
            "--queue",
            "1",
            "--chunks",
            "8",
            "--rx-ring-size",
            "8",
            "--tx-ring-size",
            "4",
            "--dry-run",
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    lines = captured.out.splitlines()
    assert lines[0] == (
        "AF_XDP exec (dry run): ifindex 2, queue 1, page size 4096, "
        "bind flags copy (0x2)"
    )
    assert "8 x 2048-byte chunks = 16384 bytes" in captured.out
    assert "allocated page-aligned at run time" in captured.out
    assert "setsockopt(XDP_UMEM_REG, 32 bytes)" in captured.out
    assert "mmap(completion, offset 0x180000000" in captured.out
    assert "bind(sockaddr_xdp, ifindex 2, queue 1)" in captured.out
    assert "Ring mmaps (reference-v2 offsets):" in captured.out


def test_cli_xdp_exec_dry_run_json(capsys):
    rc = main(
        [
            "xdp-exec",
            "--dry-run",
            "--json",
            "--umem-reg-version",
            "1",
            "--chunks",
            "4",
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    document = json.loads(captured.out)
    assert document["mmap_offsets_source"] == "reference-v2"
    assert document["umem"]["allocated"] is True
    assert document["umem"]["reg_version"] == 1
    assert document["umem"]["reg_size"] == 24
    assert len(document["sequence"]) == 12
    assert len(document["mmap_regions"]) == 4


def test_cli_xdp_exec_bad_config(capsys):
    rc = main(["xdp-exec", "--rx-ring-size", "3", "--dry-run"])
    captured = capsys.readouterr()
    assert rc == 2
    assert captured.out == ""
    assert "error:" in captured.err
    assert "power of two" in captured.err
    rc = main(["xdp-exec", "--umem-addr", "1", "--dry-run"])
    assert rc == 2


@pytest.mark.skipif(
    sys.platform.startswith("linux"),
    reason="non-dry-run execution succeeds on Linux",
)
def test_cli_xdp_exec_platform_error(capsys):
    rc = main(["xdp-exec"])
    captured = capsys.readouterr()
    assert rc == 2
    assert captured.out == ""
    assert "error:" in captured.err
    assert "requires Linux" in captured.err


def test_cli_xdp_exec_text_session(monkeypatch, capsys):
    kernel = FakeKernel()

    def fake_execute(plan, **kwargs):
        return xdpexec.execute_xdp_socket(plan, syscall=kernel, **kwargs)

    monkeypatch.setattr(cli, "execute_xdp_socket", fake_execute)
    rc = main(
        ["xdp-exec", "--ifindex", "2", "--queue", "1", "--chunks", "4"]
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    assert "AF_XDP socket: ifindex 2, queue 1, fd 40" in captured.out
    assert "UMEM: addr 0x" in captured.out
    assert "Ring mmaps (kernel offsets, v2 layout):" in captured.out
    assert "Calls: 12; socket closed on exit" in captured.out
    assert "Closed: unmapped 4 regions and closed fd 40" in captured.out
    assert kernel.closed == [40]


def test_cli_xdp_exec_json_session(monkeypatch, capsys):
    kernel = FakeKernel()

    def fake_execute(plan, **kwargs):
        return xdpexec.execute_xdp_socket(plan, syscall=kernel, **kwargs)

    monkeypatch.setattr(cli, "execute_xdp_socket", fake_execute)
    rc = main(["xdp-exec", "--json", "--chunks", "4"])
    captured = capsys.readouterr()
    assert rc == 0
    document = json.loads(captured.out)
    assert document["closed"] is True
    assert document["closed_fd"] == 40
    assert len(document["mappings"]) == 4
    assert len(document["calls"]) == 12
    assert document["umem"]["allocated"] is True


def test_cli_xdp_exec_close_failure(monkeypatch, capsys):
    kernel = FakeKernel(
        fail_on={"munmap(rx)": errno.EBUSY, "close": errno.EBADF}
    )

    def fake_execute(plan, **kwargs):
        return xdpexec.execute_xdp_socket(plan, syscall=kernel, **kwargs)

    monkeypatch.setattr(cli, "execute_xdp_socket", fake_execute)
    rc = main(["xdp-exec", "--chunks", "4"])
    captured = capsys.readouterr()
    assert rc == 1
    assert captured.out == ""
    assert "failed to close AF_XDP socket" in captured.err


def test_execute_default_boundary_on_non_linux():
    if sys.platform.startswith("linux"):
        pytest.skip("Linux host has a real syscall boundary")
    with pytest.raises(xdpexec.XdpPlatformError):
        xdpexec.execute_xdp_socket(make_plan())
