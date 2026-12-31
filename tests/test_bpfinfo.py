import ctypes
import errno
import json
import struct
import sys

import pytest

from firebreak import bpfabi, bpfexec, bpfinfo
from firebreak.cli import main


class FakeObjectKernel:
    """Simulated bpf() boundary for object-info, pin, and get calls."""

    def __init__(
        self,
        *,
        map_info=None,
        prog_info=None,
        errno_on=None,
        result_on=None,
        map_fd=7,
        prog_fd=9,
        new_fd=101,
    ):
        self.map_info = map_info
        self.prog_info = prog_info
        self.errno_on = dict(errno_on or {})
        self.result_on = dict(result_on or {})
        self.map_fd = map_fd
        self.prog_fd = prog_fd
        self.new_fd = new_fd
        self.calls = []
        self.pinned = []
        self.get_paths = []

    def __call__(self, command, payload):
        self.calls.append((command, bytes(payload)))
        if command in self.errno_on:
            raise bpfexec.BpfSyscallError(command, self.errno_on[command])
        if command in self.result_on:
            return self.result_on[command]
        if command == bpfabi.BPF_OBJ_GET_INFO_BY_FD:
            attr = bpfinfo.unpack_obj_info_attr(payload)
            if attr.bpf_fd == self.map_fd and self.map_info is not None:
                raw = bpfinfo.pack_map_info(self.map_info)
                assert attr.info_len == len(raw) == 88
                ctypes.memmove(attr.info, raw, len(raw))
                return 0
            if attr.bpf_fd == self.prog_fd and self.prog_info is not None:
                raw = bpfinfo.pack_prog_info(self.prog_info)
                assert attr.info_len == len(raw) == 232
                ctypes.memmove(attr.info, raw, len(raw))
                return 0
            raise AssertionError(
                "unexpected info query for fd "
                f"{attr.bpf_fd} (len {attr.info_len})"
            )
        if command == bpfabi.BPF_OBJ_PIN:
            attr = bpfinfo.unpack_obj_pin_attr(payload)
            path = ctypes.string_at(attr.pathname)
            assert attr.file_flags == 0
            self.pinned.append((attr.bpf_fd, path))
            return 0
        if command == bpfabi.BPF_OBJ_GET:
            attr = bpfinfo.unpack_obj_pin_attr(payload)
            assert attr.bpf_fd == 0
            self.get_paths.append(ctypes.string_at(attr.pathname))
            return self.new_fd
        raise AssertionError(f"unexpected bpf command {command}")


def make_plan(**overrides):
    kwargs = {"insn_count": 23, "ifindex": 2}
    kwargs.update(overrides)
    return bpfabi.BpfXdpLoadPlan(**kwargs)


def make_map_info(**overrides):
    kwargs = {
        "type": bpfabi.BPF_MAP_TYPE_ARRAY,
        "id": 12,
        "key_size": 4,
        "value_size": 16,
        "max_entries": 256,
        "map_flags": 0,
        "name": "firebreak_vmap",
        "ifindex": 0,
        "netns_dev": 8,
        "netns_ino": 4026531840,
        "btf_id": 0,
    }
    kwargs.update(overrides)
    return bpfinfo.BpfMapInfo(**kwargs)


def make_prog_info(**overrides):
    kwargs = {
        "type": bpfabi.BPF_PROG_TYPE_XDP,
        "id": 21,
        "tag": bytes(range(1, 9)),
        "jited_prog_len": 304,
        "xlated_prog_len": 184,
        "load_time": 123456789,
        "created_by_uid": 1000,
        "nr_map_ids": 1,
        "name": "firebreak_xdp",
        "ifindex": 0,
        "gpl_compatible": True,
        "verified_insns": 23,
    }
    kwargs.update(overrides)
    return bpfinfo.BpfProgInfo(**kwargs)


def test_obj_info_attr_round_trip_and_layout():
    attr = bpfinfo.BpfObjInfoAttr(bpf_fd=7, info_len=88, info=0x7FFF12345678)
    raw = bpfinfo.pack_obj_info_attr(attr)
    assert len(raw) == bpfinfo.BPF_MAP_INFO_ATTR_SIZE == 16
    assert raw == struct.pack("<IIQ", 7, 88, 0x7FFF12345678)
    assert bpfinfo.unpack_obj_info_attr(raw) == attr
    assert bpfinfo.unpack_obj_info_attr(raw + b"\x00\x00") == attr


def test_obj_info_attr_validation():
    with pytest.raises(ValueError, match="obj_info.info_len must be at least 4"):
        bpfinfo.BpfObjInfoAttr(bpf_fd=7, info_len=3)
    with pytest.raises(ValueError, match="obj_info.bpf_fd"):
        bpfinfo.BpfObjInfoAttr(bpf_fd=-1, info_len=88)
    with pytest.raises(ValueError, match="must be an integer"):
        bpfinfo.BpfObjInfoAttr(bpf_fd=True, info_len=88)
    with pytest.raises(ValueError, match="obj_info.info must fit in 64 bits"):
        bpfinfo.BpfObjInfoAttr(bpf_fd=7, info_len=88, info=1 << 64)
    with pytest.raises(ValueError, match="needs at least 16 bytes"):
        bpfinfo.unpack_obj_info_attr(b"\x00" * 15)
    with pytest.raises(ValueError, match="trailing byte"):
        bpfinfo.unpack_obj_info_attr(
            bpfinfo.pack_obj_info_attr(
                bpfinfo.BpfObjInfoAttr(bpf_fd=7, info_len=88)
            )
            + b"\x01"
        )
    with pytest.raises(ValueError, match="expected BpfObjInfoAttr"):
        bpfinfo.pack_obj_info_attr(b"nope")


def test_obj_pin_attr_round_trip_and_layout():
    attr = bpfinfo.BpfObjPinAttr(pathname=0x1000, bpf_fd=5)
    raw = bpfinfo.pack_obj_pin_attr(attr)
    assert len(raw) == bpfinfo.BPF_OBJ_PIN_ATTR_SIZE == 16
    assert raw == struct.pack("<QII", 0x1000, 5, 0)
    assert bpfinfo.unpack_obj_pin_attr(raw) == attr
    assert bpfinfo.unpack_obj_pin_attr(raw + b"\x00") == attr


def test_obj_pin_attr_validation():
    with pytest.raises(ValueError, match="file_flags must be 0"):
        bpfinfo.BpfObjPinAttr(pathname=0x1000, bpf_fd=5, file_flags=1)
    with pytest.raises(ValueError, match="obj_pin.bpf_fd"):
        bpfinfo.BpfObjPinAttr(pathname=0x1000, bpf_fd=1 << 32)
    with pytest.raises(ValueError, match="needs at least 16 bytes"):
        bpfinfo.unpack_obj_pin_attr(b"\x00" * 10)
    with pytest.raises(ValueError, match="trailing byte"):
        bpfinfo.unpack_obj_pin_attr(
            bpfinfo.pack_obj_pin_attr(
                bpfinfo.BpfObjPinAttr(pathname=0x1000, bpf_fd=5)
            )
            + b"\x01"
        )
    with pytest.raises(ValueError, match="expected BpfObjPinAttr"):
        bpfinfo.pack_obj_pin_attr(7)


def test_map_info_layout_and_round_trip():
    info = make_map_info()
    raw = bpfinfo.pack_map_info(info)
    assert len(raw) == bpfinfo.BPF_MAP_INFO_SIZE == 88
    assert struct.unpack_from("<I", raw, 0)[0] == bpfabi.BPF_MAP_TYPE_ARRAY
    assert struct.unpack_from("<I", raw, 4)[0] == 12
    assert struct.unpack_from("<I", raw, 8)[0] == 4
    assert struct.unpack_from("<I", raw, 12)[0] == 16
    assert struct.unpack_from("<I", raw, 16)[0] == 256
    assert raw[24:40] == b"firebreak_vmap\x00\x00"
    assert struct.unpack_from("<I", raw, 40)[0] == 0
    assert struct.unpack_from("<Q", raw, 48)[0] == 8
    assert struct.unpack_from("<Q", raw, 56)[0] == 4026531840
    assert struct.unpack_from("<I", raw, 76)[0] == 0
    assert struct.unpack_from("<Q", raw, 80)[0] == 0
    assert bpfinfo.unpack_map_info(raw) == info
    assert bpfinfo.unpack_map_info(raw + b"\x00" * 8) == info


def test_map_info_validation_and_document():
    info = make_map_info(
        map_flags=bpfabi.MAP_FLAG_NAMES["rdonly"] | (1 << 20),
        name="",
        type=bpfabi.BPF_MAP_TYPE_HASH,
    )
    doc = info.to_dict()
    assert doc["type"] == bpfabi.BPF_MAP_TYPE_HASH
    assert doc["type_name"] == "BPF_MAP_TYPE_HASH"
    assert doc["flag_names"] == ["rdonly"]
    assert doc["unknown_flags"] == 1 << 20
    assert doc["name"] == ""
    assert doc["size"] == 88
    with pytest.raises(ValueError, match="map_info.type"):
        make_map_info(type=-1)
    with pytest.raises(ValueError, match="map_info.name"):
        make_map_info(name="bad name")
    with pytest.raises(ValueError, match="at most 15 characters"):
        make_map_info(name="a" * 16)
    with pytest.raises(ValueError, match="must be ASCII"):
        make_map_info(name="m\u00e4p")
    with pytest.raises(ValueError, match="map_info.map_extra"):
        make_map_info(map_extra=1 << 64)


def test_map_info_unpack_rejects_bad_buffers():
    raw = bpfinfo.pack_map_info(make_map_info())
    with pytest.raises(ValueError, match="needs at least 88 bytes"):
        bpfinfo.unpack_map_info(raw[:-1])
    with pytest.raises(ValueError, match="trailing byte"):
        bpfinfo.unpack_map_info(raw + b"\x01")
    bad_pad = bytearray(raw)
    bad_pad[76] = 1
    with pytest.raises(ValueError, match="alignment pad must be zero"):
        bpfinfo.unpack_map_info(bytes(bad_pad))
    bad_name = bytearray(raw)
    bad_name[24] = 0xFF
    with pytest.raises(ValueError, match="not ASCII"):
        bpfinfo.unpack_map_info(bytes(bad_name))
    with pytest.raises(ValueError, match="expected BpfMapInfo"):
        bpfinfo.pack_map_info(b"nope")


def test_prog_info_layout_and_round_trip():
    info = make_prog_info()
    raw = bpfinfo.pack_prog_info(info)
    assert len(raw) == bpfinfo.BPF_PROG_INFO_SIZE == 232
    assert struct.unpack_from("<I", raw, 0)[0] == bpfabi.BPF_PROG_TYPE_XDP
    assert struct.unpack_from("<I", raw, 4)[0] == 21
    assert raw[8:16] == bytes(range(1, 9))
    assert struct.unpack_from("<I", raw, 16)[0] == 304
    assert struct.unpack_from("<I", raw, 20)[0] == 184
    assert struct.unpack_from("<Q", raw, 40)[0] == 123456789
    assert struct.unpack_from("<I", raw, 48)[0] == 1000
    assert raw[64:80] == b"firebreak_xdp\x00\x00\x00"
    assert struct.unpack_from("<I", raw, 80)[0] == 0
    assert struct.unpack_from("<I", raw, 84)[0] == 1
    assert struct.unpack_from("<I", raw, 216)[0] == 23
    assert raw[228:232] == b"\x00" * 4
    assert bpfinfo.unpack_prog_info(raw) == info
    assert bpfinfo.unpack_prog_info(raw + b"\x00" * 8) == info


def test_prog_info_validation_and_document():
    info = make_prog_info(gpl_compatible=False, tag=b"\xde\xad\xbe\xef" * 2)
    doc = info.to_dict()
    assert doc["tag"] == "deadbeefdeadbeef"
    assert doc["type_name"] == "BPF_PROG_TYPE_XDP"
    assert doc["gpl_compatible"] is False
    assert doc["size"] == 232
    with pytest.raises(ValueError, match="prog_info.tag must be 8 bytes"):
        make_prog_info(tag=b"\x00" * 7)
    with pytest.raises(ValueError, match="prog_info.tag must be bytes"):
        make_prog_info(tag="12345678")
    with pytest.raises(ValueError, match="gpl_compatible must be a bool"):
        make_prog_info(gpl_compatible=1)
    with pytest.raises(ValueError, match="prog_info.name"):
        make_prog_info(name="bad-name")
    with pytest.raises(ValueError, match="prog_info.verified_insns"):
        make_prog_info(verified_insns=1 << 32)
    with pytest.raises(ValueError, match="prog_info.run_cnt"):
        make_prog_info(run_cnt=1 << 64)


def test_prog_info_unpack_rejects_bad_buffers():
    raw = bpfinfo.pack_prog_info(make_prog_info())
    with pytest.raises(ValueError, match="needs at least 232 bytes"):
        bpfinfo.unpack_prog_info(raw[:-1])
    with pytest.raises(ValueError, match="trailing byte"):
        bpfinfo.unpack_prog_info(raw + b"\x01")
    bad_gpl = bytearray(raw)
    bad_gpl[84] = 0x03
    with pytest.raises(ValueError, match="gpl_compatible bitfield"):
        bpfinfo.unpack_prog_info(bytes(bad_gpl))
    with pytest.raises(ValueError, match="expected BpfProgInfo"):
        bpfinfo.pack_prog_info(7)


def test_identity_matches_plan():
    plan = make_plan()
    identity = bpfinfo.check_verdict_identity(
        plan, map_info=make_map_info(), prog_info=make_prog_info()
    )
    assert identity.ok is True
    assert identity.mismatches == ()
    assert len(identity.checks) == 9
    assert all(check["ok"] for check in identity.checks)
    doc = identity.to_dict()
    assert doc["ok"] is True
    assert doc["mismatches"] == []
    assert doc["map"]["max_entries"] == 256
    assert doc["program"]["tag"] == "0102030405060708"
    assert doc["checks"][0] == {
        "object": "map",
        "field": "type",
        "expected": "BPF_MAP_TYPE_ARRAY (2)",
        "actual": "BPF_MAP_TYPE_ARRAY (2)",
        "ok": True,
    }
    assert bpfinfo.require_verdict_identity(
        plan, map_info=make_map_info(), prog_info=make_prog_info()
    ).ok


def test_identity_reports_all_map_mismatches():
    plan = make_plan()
    info = make_map_info(
        type=bpfabi.BPF_MAP_TYPE_HASH,
        key_size=8,
        value_size=8,
        max_entries=128,
        map_flags=bpfabi.MAP_FLAG_NAMES["rdonly"],
        name="other_map",
    )
    identity = bpfinfo.check_verdict_identity(plan, map_info=info)
    assert identity.ok is False
    assert identity.mismatches == (
        "map.type: expected BPF_MAP_TYPE_ARRAY (2), "
        "got BPF_MAP_TYPE_HASH (1)",
        "map.key_size: expected 4, got 8",
        "map.value_size: expected 16, got 8",
        "map.max_entries: expected 256, got 128",
        "map.map_flags: expected 0x0 (none), got 0x8 (rdonly)",
        "map.name: expected 'firebreak_vmap', got 'other_map'",
    )
    assert len(identity.checks) == 6
    assert all(not check["ok"] for check in identity.checks)
    with pytest.raises(bpfinfo.BpfIdentityError) as excinfo:
        bpfinfo.require_verdict_identity(plan, map_info=info)
    assert str(excinfo.value).startswith(
        "kernel BPF object identity does not match the verdict plan: "
        "map.type: "
    )
    assert excinfo.value.mismatches == identity.mismatches
    assert excinfo.value.identity.ok is False


def test_identity_reports_program_mismatches():
    plan = make_plan()
    info = make_prog_info(
        type=bpfabi.BPF_PROG_TYPE_UNSPEC,
        name="other_prog",
        xlated_prog_len=160,
    )
    identity = bpfinfo.check_verdict_identity(plan, prog_info=info)
    assert identity.ok is False
    assert identity.mismatches == (
        "program.type: expected BPF_PROG_TYPE_XDP (6), "
        "got BPF_PROG_TYPE_UNSPEC (0)",
        "program.name: expected 'firebreak_xdp', got 'other_prog'",
        "program.xlated_prog_len: expected 184, got 160",
    )
    assert len(identity.checks) == 3


def test_identity_validation():
    plan = make_plan()
    with pytest.raises(ValueError, match="requires map_info, prog_info"):
        bpfinfo.check_verdict_identity(plan)
    with pytest.raises(ValueError, match="expected BpfXdpLoadPlan"):
        bpfinfo.check_verdict_identity("plan", map_info=make_map_info())
    with pytest.raises(ValueError, match="expected BpfMapInfo"):
        bpfinfo.check_verdict_identity(plan, map_info=b"nope")
    with pytest.raises(ValueError, match="expected BpfProgInfo"):
        bpfinfo.check_verdict_identity(plan, prog_info=b"nope")
    ok_identity = bpfinfo.check_verdict_identity(
        plan, map_info=make_map_info()
    )
    assert ok_identity.ok
    with pytest.raises(ValueError, match="requires a failed identity check"):
        bpfinfo.BpfIdentityError(ok_identity)
    with pytest.raises(ValueError, match="expected VerdictIdentity"):
        bpfinfo.BpfIdentityError("nope")


def test_identity_map_only_and_program_only():
    plan = make_plan(map_slots=64, value_size=24)
    map_info = make_map_info(max_entries=64, value_size=24)
    assert bpfinfo.check_verdict_identity(plan, map_info=map_info).ok
    prog_info = make_prog_info(xlated_prog_len=184)
    assert bpfinfo.check_verdict_identity(plan, prog_info=prog_info).ok
    changed = make_plan(map_slots=64, value_size=24, insn_count=22)
    identity = bpfinfo.check_verdict_identity(changed, prog_info=prog_info)
    assert identity.mismatches == (
        "program.xlated_prog_len: expected 176, got 184",
    )


def test_pin_path_validation():
    good = "/sys/fs/bpf/firebreak/vmap"
    assert bpfinfo.validate_bpf_pin_path(good) == good
    assert bpfinfo.pin_path_bytes(good) == (
        b"/sys/fs/bpf/firebreak/vmap\x00"
    )
    assert bpfinfo.pin_path_bytes("/sys/fs/bpf/firebreak/caf\u00e9") == (
        "/sys/fs/bpf/firebreak/caf\u00e9".encode("utf-8") + b"\x00"
    )
    for bad, match in (
        ("", "must not be empty"),
        ("sys/fs/bpf/vmap", "must be absolute"),
        ("/", "must name an object"),
        ("/sys/fs/bpf/", "must not end with '/'"),
        ("/sys//bpf/vmap", "empty components"),
        ("/sys/fs/bpf/./vmap", "'.' or '..'"),
        ("/sys/fs/bpf/../vmap", "'.' or '..'"),
        ("/sys/fs/bpf/vm\x00ap", "NUL"),
        ("/sys/fs/bpf/vm\nap", "control characters"),
        ("/" + "a" * 4095, "at most 4095 bytes"),
        (7, "must be a string"),
    ):
        with pytest.raises(ValueError, match=match):
            bpfinfo.validate_bpf_pin_path(bad)


def test_query_map_and_prog_info_simulated():
    map_info = make_map_info(id=44)
    prog_info = make_prog_info(id=55)
    kernel = FakeObjectKernel(map_info=map_info, prog_info=prog_info)
    query = bpfinfo.BpfObjectQuery(syscall=kernel)
    assert query.map_info(7) == map_info
    assert query.prog_info(9) == prog_info
    assert len(query.calls) == 2
    assert query.calls[0].command == bpfabi.BPF_OBJ_GET_INFO_BY_FD
    assert query.calls[0].name == "BPF_OBJ_GET_INFO_BY_FD"
    assert query.calls[0].length == 16
    first = bpfinfo.unpack_obj_info_attr(kernel.calls[0][1])
    assert first.bpf_fd == 7
    assert first.info_len == 88
    assert first.info != 0
    second = bpfinfo.unpack_obj_info_attr(kernel.calls[1][1])
    assert second.bpf_fd == 9
    assert second.info_len == 232
    assert [cmd for cmd, _ in kernel.calls] == [
        bpfabi.BPF_OBJ_GET_INFO_BY_FD,
        bpfabi.BPF_OBJ_GET_INFO_BY_FD,
    ]


def test_query_info_errors():
    with pytest.raises(bpfexec.BpfSyscallError, match="EBADF"):
        bpfinfo.query_map_info(
            7,
            syscall=FakeObjectKernel(errno_on={15: errno.EBADF}, map_info=make_map_info()),
        )
    with pytest.raises(bpfexec.BpfExecError, match="expected 0"):
        bpfinfo.query_prog_info(
            9,
            syscall=FakeObjectKernel(result_on={15: 1}, prog_info=make_prog_info()),
        )
    with pytest.raises(bpfexec.BpfExecError, match="expected 0"):
        bpfinfo.query_map_info(
            7, syscall=FakeObjectKernel(result_on={15: "nope"})
        )
    with pytest.raises(ValueError, match="map_fd must be non-negative"):
        bpfinfo.BpfObjectQuery(syscall=FakeObjectKernel()).map_info(-1)
    with pytest.raises(ValueError, match="map_fd must be an integer"):
        bpfinfo.BpfObjectQuery(syscall=FakeObjectKernel()).map_info(True)
    with pytest.raises(ValueError, match="prog_fd must be non-negative"):
        bpfinfo.BpfObjectQuery(syscall=FakeObjectKernel()).prog_info(-2)
    with pytest.raises(ValueError, match="syscall must be callable"):
        bpfinfo.BpfObjectQuery(syscall="nope")


def test_pin_object_simulated():
    kernel = FakeObjectKernel()
    query = bpfinfo.BpfObjectQuery(syscall=kernel)
    call = query.pin(7, "/sys/fs/bpf/firebreak/vmap")
    assert kernel.pinned == [(7, b"/sys/fs/bpf/firebreak/vmap")]
    assert call.command == bpfabi.BPF_OBJ_PIN
    assert call.name == "BPF_OBJ_PIN"
    assert len(call.payload) == 16
    attr = bpfinfo.unpack_obj_pin_attr(call.payload)
    assert attr.bpf_fd == 7
    assert attr.file_flags == 0
    assert attr.pathname != 0
    assert query.calls == [call]


def test_pin_object_errors():
    kernel = FakeObjectKernel(errno_on={6: errno.EEXIST})
    with pytest.raises(bpfexec.BpfSyscallError, match="EEXIST"):
        bpfinfo.pin_object(
            7, "/sys/fs/bpf/firebreak/vmap", syscall=kernel
        )
    kernel = FakeObjectKernel(result_on={6: 3})
    with pytest.raises(bpfexec.BpfExecError, match="expected 0"):
        bpfinfo.pin_object(
            7, "/sys/fs/bpf/firebreak/vmap", syscall=kernel
        )
    kernel = FakeObjectKernel()
    with pytest.raises(ValueError, match="must be absolute"):
        bpfinfo.pin_object(7, "relative/path", syscall=kernel)
    assert kernel.calls == []
    with pytest.raises(ValueError, match="bpf_fd must be non-negative"):
        bpfinfo.pin_object(-1, "/sys/fs/bpf/x", syscall=kernel)
    assert kernel.calls == []


def test_get_pinned_object_simulated_and_errors():
    kernel = FakeObjectKernel(new_fd=123)
    fd = bpfinfo.get_pinned_object(
        "/sys/fs/bpf/firebreak/vmap", syscall=kernel
    )
    assert fd == 123
    assert kernel.get_paths == [b"/sys/fs/bpf/firebreak/vmap"]
    assert [cmd for cmd, _ in kernel.calls] == [bpfabi.BPF_OBJ_GET]
    attr = bpfinfo.unpack_obj_pin_attr(kernel.calls[0][1])
    assert attr.bpf_fd == 0
    assert attr.pathname != 0
    with pytest.raises(bpfexec.BpfSyscallError, match="ENOENT"):
        bpfinfo.get_pinned_object(
            "/sys/fs/bpf/missing",
            syscall=FakeObjectKernel(errno_on={7: errno.ENOENT}),
        )
    with pytest.raises(bpfexec.BpfExecError, match="expected a file descriptor"):
        bpfinfo.get_pinned_object(
            "/sys/fs/bpf/vmap",
            syscall=FakeObjectKernel(result_on={7: "fd"}),
        )


def test_query_default_syscall_boundary():
    if sys.platform == "win32":
        with pytest.raises(bpfexec.BpfExecError):
            bpfinfo.BpfObjectQuery()
    else:
        query = bpfinfo.BpfObjectQuery()
        assert query.calls == []


def test_describe_bpf_info_full():
    plan = make_plan(ifindex=2)
    map_info = make_map_info()
    prog_info = make_prog_info()
    doc = bpfinfo.describe_bpf_info(
        plan,
        map_info=map_info,
        prog_info=prog_info,
        pin_map="/sys/fs/bpf/firebreak/vmap",
        pin_prog="/sys/fs/bpf/firebreak/xdp",
        get_path="/sys/fs/bpf/firebreak/vmap",
    )
    assert doc["plan"]["ifindex"] == 2
    assert doc["plan"]["map"]["slot_mask"] == 255
    assert doc["plan"]["map"]["info_size"] == 88
    assert doc["plan"]["program"]["insn_count"] == 23
    assert doc["plan"]["program"]["program_size"] == 184
    assert doc["plan"]["program"]["info_size"] == 232
    assert doc["map_info"]["id"] == 12
    assert doc["program_info"]["id"] == 21
    assert doc["identity"]["ok"] is True
    calls = doc["calls"]
    assert [call["action"] for call in calls] == [
        "pin-map",
        "pin-prog",
        "get",
    ]
    assert [call["name"] for call in calls] == [
        "BPF_OBJ_PIN",
        "BPF_OBJ_PIN",
        "BPF_OBJ_GET",
    ]
    assert [call["command"] for call in calls] == [6, 6, 7]
    assert calls[0]["fd_source"] == "map_fd"
    assert calls[0]["result"] == "0"
    assert calls[1]["fd_source"] == "prog_fd"
    assert calls[2]["fd_source"] is None
    assert calls[2]["result"] == "fd"
    assert calls[0]["path"] == "/sys/fs/bpf/firebreak/vmap"
    assert calls[0]["path_len"] == 27
    assert bytes.fromhex(calls[0]["path_bytes"]) == (
        b"/sys/fs/bpf/firebreak/vmap\x00"
    )
    assert calls[0]["payload_hex"] == "00" * 16


def test_describe_bpf_info_mismatch_and_pin_only():
    plan = make_plan()
    bad_map = make_map_info(max_entries=128)
    doc = bpfinfo.describe_bpf_info(plan, map_info=bad_map)
    assert doc["identity"]["ok"] is False
    assert doc["identity"]["mismatches"] == [
        "map.max_entries: expected 256, got 128"
    ]
    assert doc["calls"] == []
    pin_only = bpfinfo.describe_bpf_info(
        plan, pin_map="/sys/fs/bpf/firebreak/vmap"
    )
    assert pin_only["identity"] is None
    assert pin_only["map_info"] is None
    assert pin_only["program_info"] is None
    assert len(pin_only["calls"]) == 1


def test_describe_bpf_info_validation():
    plan = make_plan()
    with pytest.raises(ValueError, match="requires at least one of"):
        bpfinfo.describe_bpf_info(plan)
    with pytest.raises(ValueError, match="expected BpfXdpLoadPlan"):
        bpfinfo.describe_bpf_info("plan", pin_map="/sys/fs/bpf/x")
    with pytest.raises(ValueError, match="expected BpfMapInfo"):
        bpfinfo.describe_bpf_info(plan, map_info="nope")
    with pytest.raises(ValueError, match="expected BpfProgInfo"):
        bpfinfo.describe_bpf_info(plan, prog_info="nope")
    with pytest.raises(ValueError, match="must be absolute"):
        bpfinfo.describe_bpf_info(plan, pin_map="relative")
    with pytest.raises(ValueError, match="'.' or '..'"):
        bpfinfo.describe_bpf_info(plan, get_path="/sys/fs/bpf/../vmap")


def test_parse_hex_helpers():
    map_info = make_map_info()
    prog_info = make_prog_info()
    map_hex = bpfinfo.pack_map_info(map_info).hex()
    prog_hex = bpfinfo.pack_prog_info(prog_info).hex()
    assert bpfinfo.parse_map_info_hex(map_hex) == map_info
    assert bpfinfo.parse_map_info_hex("0x" + map_hex) == map_info
    spaced = ":".join(
        map_hex[i:i + 2] for i in range(0, len(map_hex), 2)
    )
    assert bpfinfo.parse_map_info_hex(" " + spaced + " ") == map_info
    assert bpfinfo.parse_prog_info_hex(prog_hex) == prog_info
    with pytest.raises(ValueError, match="map info hex is not valid hex"):
        bpfinfo.parse_map_info_hex("zz" * 88)
    with pytest.raises(ValueError, match="must be 88 bytes"):
        bpfinfo.parse_map_info_hex("00" * 87)
    with pytest.raises(ValueError, match="must be 232 bytes"):
        bpfinfo.parse_prog_info_hex("00" * 231)
    with pytest.raises(ValueError, match="must be a hex string"):
        bpfinfo.parse_map_info_hex(88)


def test_cli_bpf_info_text_match(capsys):
    map_hex = bpfinfo.pack_map_info(make_map_info()).hex()
    prog_hex = bpfinfo.pack_prog_info(make_prog_info()).hex()
    rc = main([
        "bpf-info",
        "--map-info-hex",
        map_hex,
        "--prog-info-hex",
        prog_hex,
        "--insn-count",
        "23",
        "--ifindex",
        "2",
    ])
    assert rc == 0
    out = capsys.readouterr().out
    lines = out.strip().splitlines()
    assert lines[0] == (
        "BPF info plan: map firebreak_vmap (slots 256, slot mask 0xff, "
        "key size 4, value size 16), program firebreak_xdp "
        "(23 instructions, 184 bytes)"
    )
    assert "Map info (88 bytes): id 12, name firebreak_vmap, type " in lines[1]
    assert "max entries 256, flags none, ifindex 0" in lines[1]
    assert "Program info (232 bytes): id 21, name firebreak_xdp, type " in lines[2]
    assert "tag 0102030405060708" in lines[2]
    assert "xlated 184 bytes, jited 304 bytes, verified insns 23" in lines[2]
    assert "gpl compatible yes, ifindex 0" in lines[2]
    assert lines[3] == "Identity: matches the verdict plan (9 checks)"


def test_cli_bpf_info_json_with_pins(capsys):
    map_hex = bpfinfo.pack_map_info(make_map_info()).hex()
    rc = main([
        "bpf-info",
        "--map-info-hex",
        map_hex,
        "--pin-map",
        "/sys/fs/bpf/firebreak/vmap",
        "--pin-prog",
        "/sys/fs/bpf/firebreak/xdp",
        "--get-path",
        "/sys/fs/bpf/firebreak/vmap",
        "--json",
    ])
    assert rc == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["identity"]["ok"] is True
    assert doc["program_info"] is None
    assert [call["action"] for call in doc["calls"]] == [
        "pin-map",
        "pin-prog",
        "get",
    ]
    assert doc["calls"][1]["path"] == "/sys/fs/bpf/firebreak/xdp"


def test_cli_bpf_info_pin_text(capsys):
    rc = main([
        "bpf-info",
        "--pin-map",
        "/sys/fs/bpf/firebreak/vmap",
        "--get-path",
        "/sys/fs/bpf/firebreak/vmap",
    ])
    assert rc == 0
    lines = capsys.readouterr().out.strip().splitlines()
    assert lines[1] == "Planned calls:"
    assert lines[2].startswith("  1. BPF_OBJ_PIN (6): 16 bytes, path ")
    assert "/sys/fs/bpf/firebreak/vmap (27 bytes NUL-terminated)" in lines[2]
    assert lines[2].endswith("fd from map_fd -> 0")
    assert lines[3].startswith("  2. BPF_OBJ_GET (7): 16 bytes, path ")
    assert lines[3].endswith("-> fd")


def test_cli_bpf_info_mismatch_exits_2(capsys):
    map_hex = bpfinfo.pack_map_info(make_map_info(max_entries=128)).hex()
    rc = main(["bpf-info", "--map-info-hex", map_hex])
    assert rc == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.startswith(
        "error: kernel BPF object identity does not match the verdict plan: "
    )
    assert "map.max_entries: expected 256, got 128" in captured.err


def test_cli_bpf_info_plan_flag_mismatch(capsys):
    prog_hex = bpfinfo.pack_prog_info(make_prog_info()).hex()
    rc = main([
        "bpf-info",
        "--prog-info-hex",
        prog_hex,
        "--insn-count",
        "24",
        "--ifindex",
        "2",
    ])
    assert rc == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert (
        "program.xlated_prog_len: expected 192, got 184" in captured.err
    )


def test_cli_bpf_info_errors(capsys):
    rc = main(["bpf-info"])
    assert rc == 2
    assert "requires at least one of" in capsys.readouterr().err
    rc = main(["bpf-info", "--map-info-hex", "zz" * 88])
    assert rc == 2
    assert "map info hex is not valid hex" in capsys.readouterr().err
    rc = main(["bpf-info", "--prog-info-hex", "00" * 231])
    assert rc == 2
    assert "program info hex must be 232 bytes" in capsys.readouterr().err
    rc = main(["bpf-info", "--pin-map", "relative/path"])
    assert rc == 2
    assert "pin path must be absolute" in capsys.readouterr().err
    rc = main(
        ["bpf-info", "--map-name", "bad name", "--get-path", "/sys/fs/bpf/x"]
    )
    assert rc == 2
    assert "map_name" in capsys.readouterr().err
    rc = main(
        ["bpf-info", "--map-slots", "250", "--get-path", "/sys/fs/bpf/x"]
    )
    assert rc == 2
    assert "power of two" in capsys.readouterr().err
