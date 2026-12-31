import json
import struct

import pytest

from firebreak import bpfabi
from firebreak.cli import main


def make_program(insns=2):
    return b"".join(
        struct.pack("<BBhi", 0x95, 0, 0, 0) for _ in range(insns)
    )


def test_uapi_constants_and_attr_sizes():
    assert bpfabi.BPF_SYSCALL_X86_64 == 321
    assert bpfabi.BPF_SYSCALL_AARCH64 == 280
    assert bpfabi.BPF_SYSCALL_NUMBERS == {
        "x86_64": 321,
        "aarch64": 280,
    }
    assert (
        bpfabi.BPF_MAP_CREATE,
        bpfabi.BPF_MAP_LOOKUP_ELEM,
        bpfabi.BPF_MAP_UPDATE_ELEM,
        bpfabi.BPF_MAP_DELETE_ELEM,
        bpfabi.BPF_MAP_GET_NEXT_KEY,
        bpfabi.BPF_PROG_LOAD,
    ) == (0, 1, 2, 3, 4, 5)
    assert (bpfabi.BPF_MAP_TYPE_ARRAY, bpfabi.BPF_PROG_TYPE_XDP) == (2, 6)
    assert bpfabi.BPF_XDP == 37
    assert (bpfabi.BPF_ANY, bpfabi.BPF_NOEXIST, bpfabi.BPF_EXIST) == (
        0,
        1,
        2,
    )
    assert bpfabi.BPF_F_LOCK == 4
    assert bpfabi.BPF_LINK_CREATE == 28
    assert bpfabi.BPF_OBJ_NAME_LEN == 16
    assert bpfabi.BPF_INSN_SIZE == 8
    assert bpfabi.BPF_MAXINSNS == 1_000_000
    assert bpfabi.BPF_LICENSE_MAX_LEN == 127
    assert bpfabi.BPF_MAP_CREATE_ATTR_SIZE == 72
    assert bpfabi.BPF_MAP_ELEM_ATTR_SIZE == 32
    assert bpfabi.BPF_PROG_LOAD_ATTR_SIZE == 72
    assert bpfabi.BPF_LINK_CREATE_ATTR_SIZE == 16
    assert bpfabi.BPF_COMMAND_NAMES[bpfabi.BPF_LINK_CREATE] == (
        "BPF_LINK_CREATE"
    )
    assert bpfabi.MAP_TYPE_NAMES[bpfabi.BPF_MAP_TYPE_ARRAY] == (
        "BPF_MAP_TYPE_ARRAY"
    )
    assert bpfabi.PROG_TYPE_NAMES[bpfabi.BPF_PROG_TYPE_XDP] == (
        "BPF_PROG_TYPE_XDP"
    )
    assert bpfabi.ATTACH_TYPE_NAMES[bpfabi.BPF_XDP] == "BPF_XDP"


def test_map_create_pack_layout_and_roundtrip():
    attr = bpfabi.BpfMapCreateAttr(
        map_type=bpfabi.BPF_MAP_TYPE_ARRAY,
        key_size=4,
        value_size=16,
        max_entries=256,
        map_flags=bpfabi.MAP_FLAG_NAMES["mmapable"],
        map_name="verdict",
        map_extra=0x1122334455667788,
    )
    data = bpfabi.pack_map_create(attr)
    assert len(data) == 72
    assert data == struct.pack(
        "<IIIIIII16sIIIIIQ",
        2,
        4,
        16,
        256,
        1 << 10,
        0,
        0,
        b"verdict".ljust(16, b"\x00"),
        0,
        0,
        0,
        0,
        0,
        0x1122334455667788,
    )
    assert data[28:44] == b"verdict".ljust(16, b"\x00")
    assert struct.unpack_from("<Q", data, 64)[0] == 0x1122334455667788
    assert bpfabi.unpack_map_create(data) == attr


def test_map_create_unpack_accepts_zero_tail():
    attr = bpfabi.BpfMapCreateAttr(
        map_type=bpfabi.BPF_MAP_TYPE_ARRAY,
        key_size=4,
        value_size=16,
        max_entries=8,
    )
    data = bpfabi.pack_map_create(attr)
    assert bpfabi.unpack_map_create(data + b"\x00" * 8) == attr
    with pytest.raises(ValueError, match="trailing byte"):
        bpfabi.unpack_map_create(data + b"\x01")
    with pytest.raises(ValueError, match="at least 72 bytes"):
        bpfabi.unpack_map_create(data[:-1])


@pytest.mark.parametrize(
    "kwargs, message",
    [
        ({"key_size": 0}, "key_size must be at least 1"),
        ({"value_size": 0}, "value_size must be at least 1"),
        ({"max_entries": 0}, "max_entries must be at least 1"),
        ({"map_flags": 1 << 7}, "unknown bits"),
        ({"map_name": "sixteen_chars_xx"}, "at most 15"),
        ({"map_name": "caf\u00e9"}, "must be ASCII"),
        ({"map_type": -1}, "must fit in 32 bits"),
        ({"map_extra": 1 << 64}, "must fit in 64 bits"),
        ({"key_size": True}, "must be an integer"),
    ],
)
def test_map_create_validation(kwargs, message):
    base = dict(
        map_type=bpfabi.BPF_MAP_TYPE_ARRAY,
        key_size=4,
        value_size=16,
        max_entries=8,
    )
    base.update(kwargs)
    with pytest.raises(ValueError, match=message):
        bpfabi.BpfMapCreateAttr(**base)


def test_map_create_rejects_non_attr():
    with pytest.raises(ValueError, match="expected BpfMapCreateAttr"):
        bpfabi.pack_map_create({"map_type": 2})


def test_map_elem_pack_layout_and_roundtrip():
    attr = bpfabi.BpfMapElemAttr(
        map_fd=3,
        key=0x1000,
        value=0x2000,
        flags=bpfabi.BPF_EXIST,
    )
    data = bpfabi.pack_map_elem(attr)
    assert len(data) == 32
    assert data == struct.pack("<I4xQQQ", 3, 0x1000, 0x2000, 2)
    assert struct.unpack_from("<I", data, 0)[0] == 3
    assert struct.unpack_from("<Q", data, 8)[0] == 0x1000
    assert struct.unpack_from("<Q", data, 16)[0] == 0x2000
    assert struct.unpack_from("<Q", data, 24)[0] == 2
    assert bpfabi.unpack_map_elem(data) == attr


def test_map_elem_validation():
    with pytest.raises(ValueError, match="cannot combine"):
        bpfabi.BpfMapElemAttr(
            map_fd=1,
            key=0,
            value=0,
            flags=bpfabi.BPF_NOEXIST | bpfabi.BPF_EXIST,
        )
    with pytest.raises(ValueError, match="unknown bits"):
        bpfabi.BpfMapElemAttr(map_fd=1, key=0, flags=1 << 6)
    with pytest.raises(ValueError, match="must fit in 64 bits"):
        bpfabi.BpfMapElemAttr(map_fd=1, key=1 << 64)
    with pytest.raises(ValueError, match="must fit in 32 bits"):
        bpfabi.BpfMapElemAttr(map_fd=-1, key=0)
    attr = bpfabi.BpfMapElemAttr(map_fd=1, key=0, flags=bpfabi.BPF_F_LOCK)
    assert bpfabi.unpack_map_elem(bpfabi.pack_map_elem(attr)) == attr
    with pytest.raises(ValueError, match="at least 32 bytes"):
        bpfabi.unpack_map_elem(b"\x00" * 31)
    with pytest.raises(ValueError, match="expected BpfMapElemAttr"):
        bpfabi.pack_map_elem(b"\x00" * 32)


def test_map_element_call_helpers():
    update = bpfabi.map_update_call(4, 0x10, 0x20, bpfabi.BPF_NOEXIST)
    assert update.command == bpfabi.BPF_MAP_UPDATE_ELEM
    assert update.name == "BPF_MAP_UPDATE_ELEM"
    assert update.length == 32
    decoded = bpfabi.unpack_map_elem(update.payload)
    assert decoded == bpfabi.BpfMapElemAttr(
        map_fd=4, key=0x10, value=0x20, flags=bpfabi.BPF_NOEXIST
    )
    lookup = bpfabi.map_lookup_call(4, 0x10, 0x30)
    assert lookup.command == bpfabi.BPF_MAP_LOOKUP_ELEM
    assert bpfabi.unpack_map_elem(lookup.payload).value == 0x30
    delete = bpfabi.map_delete_call(4, 0x10)
    assert delete.command == bpfabi.BPF_MAP_DELETE_ELEM
    assert bpfabi.unpack_map_elem(delete.payload) == bpfabi.BpfMapElemAttr(
        map_fd=4, key=0x10, value=0, flags=0
    )


def test_prog_load_pack_layout_and_roundtrip():
    attr = bpfabi.BpfProgLoadAttr(
        prog_type=bpfabi.BPF_PROG_TYPE_XDP,
        insn_cnt=3,
        insns=0x7F0000001000,
        license=0x7F0000002000,
        log_level=1,
        log_size=4096,
        log_buf=0x7F0000003000,
        kern_version=0,
        prog_flags=bpfabi.PROG_FLAG_NAMES["strict-alignment"],
        prog_name="fb_xdp",
        expected_attach_type=bpfabi.BPF_XDP,
    )
    data = bpfabi.pack_prog_load(attr)
    assert len(data) == 72
    assert data == struct.pack(
        "<IIQQIIQII16sII",
        6,
        3,
        0x7F0000001000,
        0x7F0000002000,
        1,
        4096,
        0x7F0000003000,
        0,
        1,
        b"fb_xdp".ljust(16, b"\x00"),
        0,
        37,
    )
    assert struct.unpack_from("<Q", data, 8)[0] == 0x7F0000001000
    assert struct.unpack_from("<Q", data, 16)[0] == 0x7F0000002000
    assert struct.unpack_from("<I", data, 68)[0] == 37
    assert bpfabi.unpack_prog_load(data) == attr
    with pytest.raises(ValueError, match="expected BpfProgLoadAttr"):
        bpfabi.pack_prog_load(b"\x00" * 72)
    with pytest.raises(ValueError, match="at least 72 bytes"):
        bpfabi.unpack_prog_load(data[:71])


@pytest.mark.parametrize(
    "kwargs, message",
    [
        ({"insn_cnt": 0}, "must be 1.."),
        ({"insn_cnt": bpfabi.BPF_MAXINSNS + 1}, "must be 1.."),
        ({"prog_flags": 1 << 5}, "unknown bits"),
        ({"prog_name": "x" * 16}, "at most 15"),
        ({"license": 1 << 64}, "must fit in 64 bits"),
        ({"expected_attach_type": -1}, "must fit in 32 bits"),
    ],
)
def test_prog_load_validation(kwargs, message):
    base = dict(
        prog_type=bpfabi.BPF_PROG_TYPE_XDP,
        insn_cnt=1,
        insns=0,
        license=0,
    )
    base.update(kwargs)
    with pytest.raises(ValueError, match=message):
        bpfabi.BpfProgLoadAttr(**base)


def test_link_create_pack_layout_and_roundtrip():
    attr = bpfabi.BpfLinkCreateAttr(
        prog_fd=9,
        target_ifindex=5,
        attach_type=bpfabi.BPF_XDP,
        flags=0,
    )
    data = bpfabi.pack_link_create(attr)
    assert len(data) == 16
    assert data == struct.pack("<IIII", 9, 5, 37, 0)
    assert bpfabi.unpack_link_create(data) == attr
    with pytest.raises(ValueError, match="expected BpfLinkCreateAttr"):
        bpfabi.pack_link_create(b"\x00" * 16)
    with pytest.raises(ValueError, match="at least 16 bytes"):
        bpfabi.unpack_link_create(data[:15])
    with pytest.raises(ValueError, match="must fit in 32 bits"):
        bpfabi.BpfLinkCreateAttr(prog_fd=1 << 32, target_ifindex=1, attach_type=37)


def test_bpf_syscall_call_validation():
    call = bpfabi.bpf_syscall_call(bpfabi.BPF_MAP_CREATE, b"\x01\x02")
    assert call.length == 2
    assert call.to_dict() == {
        "command": 0,
        "name": "BPF_MAP_CREATE",
        "length": 2,
        "payload_hex": "0102",
    }
    with pytest.raises(ValueError, match="unknown bpf command"):
        bpfabi.bpf_syscall_call(99, b"\x00")
    with pytest.raises(ValueError, match="must be bytes"):
        bpfabi.bpf_syscall_call(bpfabi.BPF_MAP_CREATE, "nope")
    with pytest.raises(ValueError, match="must not be empty"):
        bpfabi.bpf_syscall_call(bpfabi.BPF_MAP_CREATE, b"")


def test_flag_parsers():
    assert bpfabi.parse_map_flags("none") == 0
    assert bpfabi.parse_map_flags("") == 0
    assert bpfabi.parse_map_flags("mmapable,rdonly") == (
        bpfabi.MAP_FLAG_NAMES["mmapable"] | bpfabi.MAP_FLAG_NAMES["rdonly"]
    )
    assert bpfabi.parse_prog_flags("strict-alignment") == 1
    with pytest.raises(ValueError, match="unknown map flag"):
        bpfabi.parse_map_flags("bogus")
    with pytest.raises(ValueError, match="unknown program flag"):
        bpfabi.parse_prog_flags("bogus")


def test_plan_defaults_and_syscalls():
    plan = bpfabi.BpfXdpLoadPlan()
    assert plan.map_slots == 256
    assert plan.slot_mask == 0xFF
    assert plan.value_size == 16
    assert len(plan.map_name) <= 15
    map_attr = plan.map_create_attr()
    assert map_attr.map_type == bpfabi.BPF_MAP_TYPE_ARRAY
    assert map_attr.key_size == 4
    assert map_attr.value_size == 16
    assert map_attr.max_entries == 256
    assert map_attr.map_name == plan.map_name
    prog_attr = plan.prog_load_attr()
    assert prog_attr.prog_type == bpfabi.BPF_PROG_TYPE_XDP
    assert prog_attr.insn_cnt == 1
    assert prog_attr.expected_attach_type == bpfabi.BPF_XDP
    link_attr = plan.link_create_attr()
    assert link_attr.target_ifindex == 1
    assert link_attr.attach_type == bpfabi.BPF_XDP
    calls = plan.syscalls()
    assert [call.command for call in calls] == [
        bpfabi.BPF_MAP_CREATE,
        bpfabi.BPF_PROG_LOAD,
        bpfabi.BPF_LINK_CREATE,
    ]
    assert [call.name for call in calls] == [
        "BPF_MAP_CREATE",
        "BPF_PROG_LOAD",
        "BPF_LINK_CREATE",
    ]
    assert [call.length for call in calls] == [72, 72, 16]
    assert bpfabi.unpack_map_create(calls[0].payload) == map_attr
    assert bpfabi.unpack_prog_load(calls[1].payload) == prog_attr
    assert bpfabi.unpack_link_create(calls[2].payload) == link_attr


def test_plan_fills_addresses_and_prog_fd():
    plan = bpfabi.BpfXdpLoadPlan(
        ifindex=4,
        map_slots=64,
        value_size=8,
        map_flags=bpfabi.MAP_FLAG_NAMES["no-prealloc"],
        map_name="fb_map",
        insn_count=5,
        license="Dual BSD/GPL",
        prog_name="fb_prog",
        prog_flags=bpfabi.PROG_FLAG_NAMES["any-alignment"],
        insns_addr=0x7F1234000,
        license_addr=0x7F1235000,
    )
    assert plan.slot_mask == 63
    assert plan.program_size == 40
    calls = plan.syscalls(prog_fd=11)
    assert bpfabi.unpack_map_create(calls[0].payload) == (
        bpfabi.BpfMapCreateAttr(
            map_type=bpfabi.BPF_MAP_TYPE_ARRAY,
            key_size=4,
            value_size=8,
            max_entries=64,
            map_flags=1,
            map_name="fb_map",
        )
    )
    prog_attr = bpfabi.unpack_prog_load(calls[1].payload)
    assert prog_attr.insns == 0x7F1234000
    assert prog_attr.license == 0x7F1235000
    assert prog_attr.insn_cnt == 5
    assert prog_attr.prog_flags == 2
    assert prog_attr.prog_name == "fb_prog"
    link_attr = bpfabi.unpack_link_create(calls[2].payload)
    assert link_attr == bpfabi.BpfLinkCreateAttr(
        prog_fd=11,
        target_ifindex=4,
        attach_type=bpfabi.BPF_XDP,
        flags=0,
    )


def test_plan_from_program_bytes():
    program = make_program(3)
    plan = bpfabi.BpfXdpLoadPlan(program=program, insn_count=3)
    assert plan.insn_count == 3
    assert plan.program_size == 24
    assert plan.prog_load_attr().insn_cnt == 3
    assert bpfabi.BpfXdpLoadPlan(program=program).insn_count == 3
    with pytest.raises(ValueError, match="does not match"):
        bpfabi.BpfXdpLoadPlan(program=program, insn_count=4)
    with pytest.raises(ValueError, match="multiple of 8"):
        bpfabi.BpfXdpLoadPlan(program=b"\x00" * 7)
    with pytest.raises(ValueError, match="at least one instruction"):
        bpfabi.BpfXdpLoadPlan(program=b"")
    with pytest.raises(ValueError, match="must be bytes"):
        bpfabi.BpfXdpLoadPlan(program="nope")


@pytest.mark.parametrize(
    "kwargs, message",
    [
        ({"ifindex": 0}, "ifindex must be at least 1"),
        ({"map_slots": 0}, "power of two"),
        ({"map_slots": 3}, "power of two"),
        ({"map_slots": 1 << 32}, "must fit in 32 bits"),
        ({"value_size": 0}, "value_size must be at least 1"),
        ({"map_flags": 1 << 30}, "unknown bits"),
        ({"map_name": "x" * 16}, "at most 15"),
        ({"map_name": ""}, "must not be empty"),
        ({"insn_count": 0}, "must be 1.."),
        ({"insn_count": bpfabi.BPF_MAXINSNS + 1}, "must be 1.."),
        ({"license": ""}, "must not be empty"),
        ({"license": "G\u00dcPL"}, "must be ASCII"),
        ({"license": "x" * 128}, "at most 127"),
        ({"prog_name": "x" * 16}, "at most 15"),
        ({"prog_flags": 1 << 20}, "unknown bits"),
        ({"insns_addr": -1}, "must fit in 64 bits"),
        ({"license_addr": 1 << 64}, "must fit in 64 bits"),
    ],
)
def test_plan_validation(kwargs, message):
    with pytest.raises(ValueError, match=message):
        bpfabi.BpfXdpLoadPlan(**kwargs)


def test_plan_rejects_bad_prog_fd():
    plan = bpfabi.BpfXdpLoadPlan()
    with pytest.raises(ValueError, match="must fit in 32 bits"):
        plan.syscalls(prog_fd=-1)
    with pytest.raises(ValueError, match="must fit in 32 bits"):
        plan.link_create_attr(prog_fd=1 << 32)


def test_plan_to_dict():
    plan = bpfabi.BpfXdpLoadPlan(
        ifindex=2,
        map_slots=32,
        map_flags=bpfabi.MAP_FLAG_NAMES["mmapable"],
        prog_flags=bpfabi.PROG_FLAG_NAMES["sleepable"],
        insn_count=2,
    )
    doc = plan.to_dict(prog_fd=7)
    assert doc["ifindex"] == 2
    assert doc["map"] == {
        "name": plan.map_name,
        "type": 2,
        "type_name": "BPF_MAP_TYPE_ARRAY",
        "slots": 32,
        "slot_mask": 31,
        "key_size": 4,
        "value_size": 16,
        "max_entries": 32,
        "flags": 1 << 10,
        "flag_names": ["mmapable"],
        "attr_size": 72,
    }
    program = doc["program"]
    assert program["type_name"] == "BPF_PROG_TYPE_XDP"
    assert program["insn_count"] == 2
    assert program["program_size"] == 16
    assert program["expected_attach_type"] == 37
    assert program["attach_type_name"] == "BPF_XDP"
    assert program["flag_names"] == ["sleepable"]
    assert doc["link"]["prog_fd"] == 7
    assert doc["link"]["target_ifindex"] == 2
    assert doc["link"]["attach_type"] == 37
    assert doc["link"]["attr_size"] == 16
    assert [call["length"] for call in doc["syscalls"]] == [72, 72, 16]
    assert [call["name"] for call in doc["syscalls"]] == [
        "BPF_MAP_CREATE",
        "BPF_PROG_LOAD",
        "BPF_LINK_CREATE",
    ]
    for rendered, call in zip(doc["syscalls"], plan.syscalls(7)):
        assert bytes.fromhex(rendered["payload_hex"]) == call.payload
    json.dumps(doc)


def test_cli_bpf_plan_text(capsys):
    rc = main(["bpf-plan"])
    assert rc == 0
    out = capsys.readouterr().out
    lines = out.strip().splitlines()
    assert lines[0] == (
        "BPF plan: ifindex 1, map slots 256 (slot mask 0xff), "
        "key size 4, value size 16"
    )
    assert lines[1].startswith("Map: firebreak_vmap, type BPF_MAP_TYPE_ARRAY")
    assert "flags none (0x0), bpf_attr 72 bytes" in lines[1]
    assert "BPF_PROG_TYPE_XDP (6), 1 instructions (8 bytes)" in lines[2]
    assert "attach type BPF_XDP (37)" in lines[2]
    assert lines[3] == "Syscalls:"
    assert lines[4] == "  1. BPF_MAP_CREATE (0): 72 bytes"
    assert lines[5] == "  2. BPF_PROG_LOAD (5): 72 bytes"
    assert lines[6] == "  3. BPF_LINK_CREATE (28): 16 bytes"


def test_cli_bpf_plan_json(capsys, tmp_path):
    rc = main(
        [
            "bpf-plan",
            "--json",
            "--ifindex",
            "5",
            "--map-slots",
            "64",
            "--value-size",
            "8",
            "--map-flags",
            "rdonly,mmapable",
            "--map-name",
            "fb_verdict",
            "--insn-count",
            "4",
            "--license",
            "Dual BSD/GPL",
            "--prog-name",
            "fb_xdp",
            "--prog-flags",
            "sleepable",
            "--insns-addr",
            "4096",
            "--license-addr",
            "8192",
        ]
    )
    assert rc == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["ifindex"] == 5
    assert doc["map"]["slots"] == 64
    assert doc["map"]["slot_mask"] == 63
    assert doc["map"]["value_size"] == 8
    assert doc["map"]["flag_names"] == ["rdonly", "mmapable"]
    assert doc["map"]["name"] == "fb_verdict"
    assert doc["program"]["insn_count"] == 4
    assert doc["program"]["program_size"] == 32
    assert doc["program"]["license"] == "Dual BSD/GPL"
    assert doc["program"]["license_addr"] == 8192
    assert doc["program"]["insns_addr"] == 4096
    assert doc["program"]["name"] == "fb_xdp"
    assert doc["program"]["flag_names"] == ["sleepable"]
    assert doc["link"]["target_ifindex"] == 5
    prog_attr = bpfabi.unpack_prog_load(
        bytes.fromhex(doc["syscalls"][1]["payload_hex"])
    )
    assert prog_attr.insns == 4096
    assert prog_attr.license == 8192
    assert prog_attr.expected_attach_type == bpfabi.BPF_XDP

    program_path = tmp_path / "prog.bpf"
    program_path.write_bytes(make_program(3))
    rc = main(["bpf-plan", "--json", "--program", str(program_path)])
    assert rc == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["program"]["insn_count"] == 3
    assert doc["program"]["program_size"] == 24
    rc = main(
        [
            "bpf-plan",
            "--json",
            "--program",
            str(program_path),
            "--insn-count",
            "4",
        ]
    )
    assert rc == 2
    assert "does not match" in capsys.readouterr().err


def test_cli_bpf_plan_errors(capsys, tmp_path):
    assert main(["bpf-plan", "--map-slots", "3"]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "error:" in captured.err
    assert "power of two" in captured.err
    assert main(["bpf-plan", "--map-name", "x" * 16]) == 2
    assert "at most 15" in capsys.readouterr().err
    with pytest.raises(SystemExit) as exc_info:
        main(["bpf-plan", "--ifindex", "0"])
    assert exc_info.value.code == 2
    assert "positive integer" in capsys.readouterr().err
    assert main(["bpf-plan", "--program", str(tmp_path / "nope.bpf")]) == 1
    assert "cannot read program file" in capsys.readouterr().err
    bad = tmp_path / "bad.bpf"
    bad.write_bytes(b"\x00" * 7)
    assert main(["bpf-plan", "--program", str(bad)]) == 2
    assert "multiple of 8" in capsys.readouterr().err
    with pytest.raises(SystemExit) as exc_info:
        main(["bpf-plan", "--map-flags", "bogus"])
    assert exc_info.value.code == 2
    assert "unknown map flag" in capsys.readouterr().err
    with pytest.raises(SystemExit) as exc_info:
        main(["bpf-plan", "--prog-flags", "bogus"])
    assert exc_info.value.code == 2
    assert "unknown program flag" in capsys.readouterr().err
