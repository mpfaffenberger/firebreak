import json
import struct

import pytest

from firebreak import xdpabi
from firebreak.cli import main
from firebreak.xdp import XdpDescriptor

RING = xdpabi.XdpRingOffset(producer=0, consumer=32, desc=64, flags=48)
OFFSETS = xdpabi.XdpMmapOffsets(
    rx=RING, tx=RING, fill=RING, completion=RING
)


def make_ring(kind="desc", entries=4, offsets=RING, name="ring"):
    entry_size = 16 if kind == "desc" else 8
    buffer = bytearray(offsets.desc + entries * entry_size)
    return xdpabi.XdpRingBuffer(
        buffer, entries, offsets, kind=kind, name=name
    )


def test_uapi_constants_and_struct_sizes():
    assert xdpabi.AF_XDP == 44
    assert xdpabi.PF_XDP == 44
    assert xdpabi.SOL_XDP == 283
    assert (
        xdpabi.XDP_MMAP_OFFSETS,
        xdpabi.XDP_RX_RING,
        xdpabi.XDP_TX_RING,
        xdpabi.XDP_UMEM_REG,
        xdpabi.XDP_UMEM_FILL_RING,
        xdpabi.XDP_UMEM_COMPLETION_RING,
        xdpabi.XDP_STATISTICS,
        xdpabi.XDP_OPTIONS,
    ) == (1, 2, 3, 4, 5, 6, 7, 8)
    assert (xdpabi.XDP_SHARED_UMEM, xdpabi.XDP_COPY) == (1, 2)
    assert (xdpabi.XDP_ZEROCOPY, xdpabi.XDP_USE_NEED_WAKEUP) == (4, 8)
    assert xdpabi.XDP_USE_SG == 16
    assert xdpabi.XDP_PGOFF_RX_RING == 0
    assert xdpabi.XDP_PGOFF_TX_RING == 0x80000000
    assert xdpabi.XDP_UMEM_PGOFF_FILL_RING == 0x100000000
    assert xdpabi.XDP_UMEM_PGOFF_COMPLETION_RING == 0x180000000
    assert xdpabi.XDP_UMEM_MIN_CHUNK_SIZE == 2048
    assert xdpabi.XDP_UMEM_REG_V1_SIZE == 24
    assert xdpabi.XDP_UMEM_REG_SIZE == 32
    assert xdpabi.XDP_RING_OFFSET_V1_SIZE == 24
    assert xdpabi.XDP_RING_OFFSET_SIZE == 32
    assert xdpabi.XDP_MMAP_OFFSETS_V1_SIZE == 96
    assert xdpabi.XDP_MMAP_OFFSETS_SIZE == 128
    assert xdpabi.XDP_SOCKADDR_XDP_SIZE == 16
    assert xdpabi.XDP_DESC_SIZE == 16
    assert xdpabi.XDP_UMEM_DESC_SIZE == 8
    assert xdpabi.XDP_STATISTICS_MIN_SIZE == 24
    assert xdpabi.XDP_STATISTICS_SIZE == 48
    assert xdpabi.XDP_OPTIONS_SIZE == 4
    assert xdpabi.XDP_OPTIONS_ZEROCOPY == 1
    assert xdpabi.OPTIONS_FLAG_NAMES == {"zerocopy": xdpabi.XDP_OPTIONS_ZEROCOPY}
    assert xdpabi.DEFAULT_PAGE_SIZE == 4096


def test_page_align():
    assert xdpabi.page_align(0) == 0
    assert xdpabi.page_align(1) == 4096
    assert xdpabi.page_align(4096) == 4096
    assert xdpabi.page_align(4097, 2048) == 6144
    with pytest.raises(ValueError):
        xdpabi.page_align(1, page_size=4095)
    with pytest.raises(ValueError):
        xdpabi.page_align(-1)


def test_umem_reg_versions_round_trip():
    reg = xdpabi.XdpUmemReg(
        addr=0x1000,
        length=4096 * 64,
        chunk_size=2048,
        headroom=128,
        flags=xdpabi.XDP_UMEM_TX_METADATA_LEN,
        tx_metadata_len=32,
    )
    data = xdpabi.pack_umem_reg(reg, version=2)
    assert data == struct.pack(
        "<QQIIII",
        0x1000,
        4096 * 64,
        2048,
        128,
        xdpabi.XDP_UMEM_TX_METADATA_LEN,
        32,
    )
    assert xdpabi.unpack_umem_reg(data) == reg
    plain = xdpabi.XdpUmemReg(
        addr=0x4000, length=8192, chunk_size=2048, headroom=64
    )
    v1 = xdpabi.pack_umem_reg(plain, version=1)
    assert v1 == struct.pack("<QQII", 0x4000, 8192, 2048, 64)
    assert xdpabi.unpack_umem_reg(v1) == plain
    assert xdpabi.unpack_umem_reg(v1 + b"\x00" * 7) == plain
    assert xdpabi.unpack_umem_reg(v1 + b"\x00" * 8) == plain
    with pytest.raises(ValueError):
        xdpabi.unpack_umem_reg(v1[:-1])
    with pytest.raises(ValueError):
        xdpabi.pack_umem_reg(
            xdpabi.XdpUmemReg(addr=0, length=4096, chunk_size=2048, flags=1),
            version=1,
        )
    with pytest.raises(ValueError):
        xdpabi.pack_umem_reg(
            xdpabi.XdpUmemReg(
                addr=0,
                length=4096,
                chunk_size=2048,
                tx_metadata_len=16,
            ),
            version=1,
        )
    with pytest.raises(ValueError):
        xdpabi.pack_umem_reg(plain, version=3)


def test_umem_reg_rejects_out_of_range_fields():
    with pytest.raises(ValueError):
        xdpabi.XdpUmemReg(addr=-1, length=4096, chunk_size=2048)
    with pytest.raises(ValueError):
        xdpabi.XdpUmemReg(addr=0, length=1 << 64, chunk_size=2048)
    with pytest.raises(ValueError):
        xdpabi.XdpUmemReg(addr=0, length=4096, chunk_size=1 << 32)


def test_sockaddr_xdp_codec():
    addr = xdpabi.SockaddrXdp(
        ifindex=7,
        queue_id=3,
        flags=xdpabi.XDP_COPY | xdpabi.XDP_USE_NEED_WAKEUP,
        shared_umem_fd=0,
    )
    data = xdpabi.pack_sockaddr_xdp(addr)
    assert data == struct.pack("<HHIII", 44, 10, 7, 3, 0)
    assert xdpabi.unpack_sockaddr_xdp(data) == addr
    with pytest.raises(ValueError):
        xdpabi.unpack_sockaddr_xdp(
            struct.pack("<HHIII", 2, 2, 7, 3, 0)
        )
    with pytest.raises(ValueError):
        xdpabi.unpack_sockaddr_xdp(data[:-1])
    with pytest.raises(ValueError):
        xdpabi.pack_sockaddr_xdp(xdpabi.SockaddrXdp(ifindex=-1))
    with pytest.raises(ValueError):
        xdpabi.pack_sockaddr_xdp(
            xdpabi.SockaddrXdp(ifindex=1, flags=0x10000)
        )


def test_xdp_desc_codec():
    desc = XdpDescriptor(addr=0x2000, length=128, options=1)
    data = xdpabi.pack_xdp_desc(desc)
    assert data == struct.pack("<QII", 0x2000, 128, 1)
    assert xdpabi.unpack_xdp_desc(data) == desc
    assert xdpabi.unpack_xdp_desc(b"\x00" + data, 1) == desc
    with pytest.raises(ValueError):
        xdpabi.unpack_xdp_desc(data[:-1])
    with pytest.raises(ValueError):
        xdpabi.unpack_xdp_desc(data, -1)
    with pytest.raises(ValueError):
        xdpabi.unpack_xdp_desc(data, 1)
    with pytest.raises(ValueError):
        xdpabi.pack_xdp_desc(XdpDescriptor(addr=-1, length=1, options=0))


def test_ring_offset_validation_and_dict():
    assert RING.to_dict() == {
        "producer": 0,
        "consumer": 32,
        "desc": 64,
        "flags": 48,
    }
    assert xdpabi.XdpRingOffset(0, 32, 64).to_dict() == {
        "producer": 0,
        "consumer": 32,
        "desc": 64,
    }
    with pytest.raises(ValueError):
        xdpabi.XdpRingOffset(-1, 32, 64)
    with pytest.raises(ValueError):
        xdpabi.XdpRingOffset(0, 2, 64)
    with pytest.raises(ValueError):
        xdpabi.XdpRingOffset(0, 32, 16)
    with pytest.raises(ValueError):
        xdpabi.XdpRingOffset(0, 0, 64)
    with pytest.raises(ValueError):
        xdpabi.XdpRingOffset(0, 32, 64, 34)


def test_mmap_offsets_v1_v2_round_trip_and_validation():
    data = xdpabi.pack_mmap_offsets(OFFSETS)
    assert len(data) == 128
    assert xdpabi.unpack_mmap_offsets(data) == OFFSETS
    assert OFFSETS.version == 2
    v1 = xdpabi.reference_mmap_offsets(1)
    assert v1.version == 1
    assert v1.rx.flags is None
    data1 = xdpabi.pack_mmap_offsets(v1)
    assert len(data1) == 96
    assert xdpabi.unpack_mmap_offsets(data1) == v1
    assert xdpabi.unpack_mmap_offsets(data1 + b"\x00" * 20) == v1
    with pytest.raises(ValueError):
        xdpabi.unpack_mmap_offsets(data1[:-1])
    with pytest.raises(ValueError):
        xdpabi.pack_mmap_offsets(v1, version=2)
    with pytest.raises(ValueError):
        xdpabi.pack_mmap_offsets(OFFSETS, version=3)
    v1_ring = xdpabi.XdpRingOffset(0, 32, 64)
    with pytest.raises(ValueError):
        xdpabi.XdpMmapOffsets(
            rx=v1_ring, tx=RING, fill=v1_ring, completion=v1_ring
        )
    with pytest.raises(ValueError):
        xdpabi.pack_ring_offset(v1_ring, include_flags=True)


def test_reference_mmap_offsets():
    offsets = xdpabi.reference_mmap_offsets()
    assert offsets.version == 2
    assert offsets.rx.producer == 0
    assert offsets.rx.consumer == 128
    assert offsets.rx.flags == 196
    assert offsets.rx.desc == 320
    assert offsets.fill == offsets.rx
    v1 = xdpabi.reference_mmap_offsets(1)
    assert v1.version == 1
    assert v1.rx.flags is None
    assert v1.rx.desc == 320
    with pytest.raises(ValueError):
        xdpabi.reference_mmap_offsets(3)


def test_flag_parsing_and_formatting():
    assert xdpabi.parse_bind_flags("none") == 0
    assert xdpabi.parse_bind_flags("") == 0
    assert xdpabi.parse_bind_flags(" copy , need-wakeup ") == (
        xdpabi.XDP_COPY | xdpabi.XDP_USE_NEED_WAKEUP
    )
    assert xdpabi.parse_bind_flags("copy+sg") == (
        xdpabi.XDP_COPY | xdpabi.XDP_USE_SG
    )
    assert xdpabi.parse_umem_flags("unaligned,tx-metadata") == (
        xdpabi.XDP_UMEM_UNALIGNED_CHUNK_FLAG
        | xdpabi.XDP_UMEM_TX_METADATA_LEN
    )
    with pytest.raises(ValueError):
        xdpabi.parse_bind_flags("bogus")
    with pytest.raises(ValueError):
        xdpabi.parse_umem_flags("copy")
    assert xdpabi.format_flags(
        xdpabi.XDP_SHARED_UMEM | xdpabi.XDP_USE_SG, xdpabi.BIND_FLAG_NAMES
    ) == ["shared-umem", "sg"]
    assert xdpabi.format_flags(0, xdpabi.BIND_FLAG_NAMES) == []


def test_plan_defaults_and_setsockopt_calls():
    plan = xdpabi.XdpSocketPlan()
    assert plan.ifindex == 1
    assert plan.queue_id == 0
    assert plan.chunk_size == 2048
    assert plan.chunk_count == 256
    assert plan.umem_length == 524288
    assert plan.umem_allocation_length == 524288
    assert plan.bind_flag_names == ["copy"]
    assert plan.umem_flag_names == []
    reg = plan.umem_reg()
    assert reg == xdpabi.XdpUmemReg(
        addr=0, length=524288, chunk_size=2048, headroom=0
    )
    assert plan.umem_reg_bytes() == struct.pack(
        "<QQIIII", 0, 524288, 2048, 0, 0, 0
    )
    assert len(plan.umem_reg_bytes(1)) == 24
    calls = plan.setsockopt_calls()
    assert [(c.option, c.name, c.length) for c in calls] == [
        (4, "XDP_UMEM_REG", 32),
        (5, "XDP_UMEM_FILL_RING", 4),
        (6, "XDP_UMEM_COMPLETION_RING", 4),
        (2, "XDP_RX_RING", 4),
        (3, "XDP_TX_RING", 4),
    ]
    assert calls[0].payload == plan.umem_reg_bytes()
    for call in calls[1:]:
        assert call.payload == struct.pack("<I", 64)
    assert plan.bind_address() == xdpabi.SockaddrXdp(
        ifindex=1, queue_id=0, flags=xdpabi.XDP_COPY, shared_umem_fd=0
    )
    assert plan.bind_bytes() == struct.pack("<HHIII", 44, 2, 1, 0, 0)
    with pytest.raises(ValueError):
        plan.setsockopt_calls(0)
    with pytest.raises(ValueError):
        plan.umem_reg_bytes(3)


def test_plan_custom_config_and_v1_ring_reg():
    plan = xdpabi.XdpSocketPlan(
        ifindex=7,
        queue_id=3,
        chunk_size=4096,
        chunk_count=3,
        rx_ring_size=2,
        tx_ring_size=4,
        headroom=256,
        umem_addr=0x1000,
        bind_flags=xdpabi.XDP_COPY | xdpabi.XDP_USE_NEED_WAKEUP,
    )
    assert plan.umem_length == 12288
    assert plan.umem_allocation_length == 12288
    calls = plan.setsockopt_calls(umem_reg_version=1)
    assert calls[0].length == 24
    assert calls[0].payload == struct.pack(
        "<QQII", 0x1000, 12288, 4096, 256
    )
    assert calls[1].payload == struct.pack("<I", 2)
    assert calls[2].payload == struct.pack("<I", 4)
    assert calls[3].payload == struct.pack("<I", 2)
    assert calls[4].payload == struct.pack("<I", 4)
    assert plan.bind_bytes() == struct.pack("<HHIII", 44, 10, 7, 3, 0)
    assert plan.bind_flag_names == ["copy", "need-wakeup"]


def test_plan_shared_umem_metadata_and_rounding():
    plan = xdpabi.XdpSocketPlan(
        ifindex=2,
        queue_id=1,
        chunk_size=2048,
        chunk_count=3,
        bind_flags=xdpabi.XDP_SHARED_UMEM | xdpabi.XDP_USE_SG,
        shared_umem_fd=9,
        umem_flags=(
            xdpabi.XDP_UMEM_TX_METADATA_LEN | xdpabi.XDP_UMEM_TX_SW_CSUM
        ),
        tx_metadata_len=32,
    )
    assert plan.umem_length == 6144
    assert plan.umem_allocation_length == 8192
    assert plan.bind_flag_names == ["shared-umem", "sg"]
    assert plan.umem_flag_names == ["tx-sw-csum", "tx-metadata"]
    assert plan.bind_bytes() == struct.pack(
        "<HHIII", 44, 1 | 16, 2, 1, 9
    )
    data = plan.umem_reg_bytes()
    assert data == struct.pack(
        "<QQIIII",
        0,
        6144,
        2048,
        0,
        xdpabi.XDP_UMEM_TX_METADATA_LEN | xdpabi.XDP_UMEM_TX_SW_CSUM,
        32,
    )
    assert xdpabi.unpack_umem_reg(data) == plan.umem_reg()
    with pytest.raises(ValueError):
        plan.umem_reg_bytes(1)


def test_plan_valid_boundaries():
    plan = xdpabi.XdpSocketPlan(
        chunk_size=4096,
        chunk_count=1,
        umem_flags=xdpabi.XDP_UMEM_TX_METADATA_LEN,
        tx_metadata_len=248,
        bind_flags=0,
    )
    assert plan.umem_length == 4096
    assert plan.bind_flag_names == []
    assert plan.umem_reg_bytes()[28:32] == struct.pack("<I", 248)
    plan = xdpabi.XdpSocketPlan(
        bind_flags=xdpabi.XDP_SHARED_UMEM,
        shared_umem_fd=1,
        umem_flags=xdpabi.XDP_UMEM_TX_METADATA_LEN,
        tx_metadata_len=16,
    )
    assert plan.bind_flag_names == ["shared-umem"]
    assert plan.umem_flag_names == ["tx-metadata"]


@pytest.mark.parametrize(
    "kwargs",
    [
        {"ifindex": 0},
        {"ifindex": 2**32},
        {"queue_id": -1},
        {"page_size": 0},
        {"page_size": 4095},
        {"chunk_size": 1024},
        {"chunk_size": 3000},
        {"chunk_size": 8192},
        {"chunk_count": 0},
        {"headroom": -1},
        {"headroom": 2048},
        {"umem_addr": 2048},
        {"rx_ring_size": 3},
        {"tx_ring_size": 0},
        {"bind_flags": xdpabi.XDP_COPY | xdpabi.XDP_ZEROCOPY},
        {"bind_flags": 0x20},
        {"bind_flags": xdpabi.XDP_SHARED_UMEM},
        {"shared_umem_fd": 3},
        {"umem_flags": 0x10},
        {
            "umem_flags": xdpabi.XDP_UMEM_TX_METADATA_LEN,
            "tx_metadata_len": 8,
        },
        {
            "umem_flags": xdpabi.XDP_UMEM_TX_METADATA_LEN,
            "tx_metadata_len": 256,
        },
        {
            "umem_flags": xdpabi.XDP_UMEM_TX_METADATA_LEN,
            "tx_metadata_len": 20,
        },
        {"tx_metadata_len": 16},
    ],
)
def test_plan_rejects_invalid_config(kwargs):
    with pytest.raises(ValueError):
        xdpabi.XdpSocketPlan(**kwargs)


def test_plan_mmap_regions_follow_kernel_offsets():
    ring = xdpabi.XdpRingOffset(
        producer=0, consumer=32, desc=4096, flags=48
    )
    offsets = xdpabi.XdpMmapOffsets(
        rx=ring, tx=ring, fill=ring, completion=ring
    )
    plan = xdpabi.XdpSocketPlan(
        chunk_size=2048, chunk_count=4, rx_ring_size=4, tx_ring_size=2
    )
    regions = plan.mmap_regions(offsets)
    assert [
        (r.name, r.offset, r.pgoff, r.length) for r in regions
    ] == [
        ("rx", 0, 0, 8192),
        ("tx", 0x80000000, 0x80000, 8192),
        ("fill", 0x100000000, 0x100000, 8192),
        ("completion", 0x180000000, 0x180000, 8192),
    ]
    small_plan = xdpabi.XdpSocketPlan(rx_ring_size=2, tx_ring_size=4)
    small_regions = small_plan.mmap_regions(OFFSETS)
    assert [r.length for r in small_regions] == [4096, 4096, 4096, 4096]
    page_plan = xdpabi.XdpSocketPlan(
        chunk_size=2048,
        chunk_count=4,
        rx_ring_size=4,
        tx_ring_size=2,
        page_size=2048,
    )
    page_regions = page_plan.mmap_regions(offsets)
    assert [
        (r.name, r.offset, r.pgoff, r.length) for r in page_regions
    ] == [
        ("rx", 0, 0, 6144),
        ("tx", 0x80000000, 0x100000, 6144),
        ("fill", 0x100000000, 0x200000, 6144),
        ("completion", 0x180000000, 0x300000, 6144),
    ]


def test_plan_to_dict():
    plan = xdpabi.XdpSocketPlan(
        ifindex=4,
        queue_id=2,
        chunk_size=4096,
        chunk_count=8,
        rx_ring_size=2,
        tx_ring_size=4,
        bind_flags=xdpabi.XDP_COPY | xdpabi.XDP_USE_NEED_WAKEUP,
    )
    offsets = xdpabi.reference_mmap_offsets(2)
    doc = plan.to_dict(
        offsets=offsets,
        umem_reg_version=2,
        offsets_source="reference-v2",
    )
    assert doc["ifindex"] == 4
    assert doc["queue_id"] == 2
    assert doc["page_size"] == 4096
    assert doc["umem"] == {
        "addr": 0,
        "length": 32768,
        "allocation_length": 32768,
        "chunk_size": 4096,
        "chunk_count": 8,
        "headroom": 0,
        "flags": 0,
        "flag_names": [],
        "tx_metadata_len": 0,
        "reg_version": 2,
        "reg_size": 32,
        "reg_hex": plan.umem_reg_bytes(2).hex(),
    }
    assert doc["rings"] == {
        "rx_ring_size": 2,
        "tx_ring_size": 4,
        "fill_ring_size": 2,
        "completion_ring_size": 4,
    }
    assert [c["option"] for c in doc["setsockopt"]] == [4, 5, 6, 2, 3]
    assert doc["setsockopt"][0]["payload_hex"] == (
        plan.umem_reg_bytes(2).hex()
    )
    assert doc["getsockopt"] == {
        "option": 1,
        "name": "XDP_MMAP_OFFSETS",
        "length": 128,
    }
    assert doc["bind"] == {
        "family": 44,
        "ifindex": 4,
        "queue_id": 2,
        "flags": 10,
        "flag_names": ["copy", "need-wakeup"],
        "shared_umem_fd": 0,
        "length": 16,
        "bytes_hex": plan.bind_bytes().hex(),
    }
    assert doc["mmap_offsets"]["version"] == 2
    assert doc["mmap_offsets"]["rx"] == {
        "producer": 0,
        "consumer": 128,
        "desc": 320,
        "flags": 196,
    }
    assert doc["mmap_offsets_source"] == "reference-v2"
    assert [r["name"] for r in doc["mmap_regions"]] == [
        "rx",
        "tx",
        "fill",
        "completion",
    ]
    assert [r["pgoff"] for r in doc["mmap_regions"]] == [
        0,
        0x80000,
        0x100000,
        0x180000,
    ]
    assert json.loads(json.dumps(doc)) == doc
    bare = plan.to_dict()
    assert bare["mmap_offsets"] is None
    assert bare["mmap_offsets_source"] is None
    assert bare["mmap_regions"] == []
    assert bare["getsockopt"]["length"] == 128
    v1 = plan.to_dict(offsets=xdpabi.reference_mmap_offsets(1))
    assert v1["getsockopt"]["length"] == 96
    assert v1["mmap_offsets"]["version"] == 1
    assert "flags" not in v1["mmap_offsets"]["rx"]
    assert v1["mmap_offsets_source"] == "provided"
    v1_plan = xdpabi.XdpSocketPlan()
    v1_doc = v1_plan.to_dict(umem_reg_version=1)
    assert v1_doc["umem"]["reg_size"] == 24
    with pytest.raises(ValueError):
        xdpabi.XdpSocketPlan(umem_flags=1).to_dict(umem_reg_version=1)


def test_ring_buffer_layout_and_slots():
    ring = make_ring()
    desc = XdpDescriptor(addr=0x2000, length=64, options=1)
    assert ring.reserve(1) == 0
    ring.write_descs(0, [desc])
    assert ring.buffer[64:80] == struct.pack("<QII", 0x2000, 64, 1)
    ring.submit(1)
    assert ring.buffer[0:4] == struct.pack("<I", 1)
    assert ring.peek(4) == (0, 1)
    assert ring.read_descs(0, 1) == [desc]
    ring.release(1)
    assert ring.buffer[32:36] == struct.pack("<I", 1)
    ring.ring_flags = xdpabi.XDP_RING_NEED_WAKEUP
    assert ring.buffer[48:52] == struct.pack("<I", 1)


def test_ring_buffer_reserve_write_submit_and_peek_release():
    ring = make_ring(entries=4)
    descs = [
        XdpDescriptor(addr=0x1000 + i * 0x800, length=60 + i, options=i)
        for i in range(4)
    ]
    assert ring.available == 0
    assert ring.free == 4
    assert ring.reserve(3) == 0
    assert ring.free == 1
    ring.write_descs(0, descs[:3])
    ring.submit(3)
    assert ring.producer == 3
    assert ring.consumer == 0
    assert ring.occupied == 3
    assert ring.free == 1
    assert ring.entries_produced == 3
    assert ring.available == 3
    assert ring.reserve(2) is None
    assert ring.reserve_failures == 1
    start, count = ring.peek(10)
    assert (start, count) == (0, 3)
    assert ring.available == 0
    assert ring.read_descs(start, count) == descs[:3]
    ring.release(2)
    assert ring.consumer == 2
    assert ring.entries_consumed == 2
    assert ring.occupied == 1
    assert ring.free == 3
    assert ring.peek(1) == (3, 0)
    ring.release(0)
    assert ring.reserve(1) == 3
    ring.write_descs(3, [descs[3]])
    ring.submit(1)
    assert ring.producer == 4
    assert ring.peek(10) == (3, 1)
    assert ring.read_descs(3, 1) == [descs[3]]
    ring.release(1)
    assert ring.consumer == 3
    assert ring.entries_consumed == 3
    assert ring.occupied == 1


def test_ring_buffer_two_views_share_counters():
    buffer = bytearray(128)
    kernel = xdpabi.XdpRingBuffer(
        buffer, 4, RING, kind="desc", name="rx-kernel"
    )
    user = xdpabi.XdpRingBuffer(
        buffer, 4, RING, kind="desc", name="rx-user"
    )
    descs = [
        XdpDescriptor(addr=0x1000 + i * 0x800, length=64, options=0)
        for i in range(3)
    ]
    assert kernel.reserve(3) == 0
    kernel.write_descs(0, descs)
    kernel.submit(3)
    assert user.available == 3
    assert kernel.free == 1
    assert user.peek(2) == (0, 2)
    assert user.read_descs(0, 2) == descs[:2]
    user.release(1)
    assert user.consumer == 1
    assert user.available == 1
    assert kernel.free == 2
    assert user.peek(5) == (2, 1)
    assert user.read_descs(2, 1) == [descs[2]]
    user.release(2)
    assert user.consumer == 3
    assert kernel.free == 4
    assert user.peek(1) == (3, 0)
    user.release(0)
    assert user.entries_consumed == 3
    assert kernel.entries_produced == 3
    assert user.stats()["available"] == 0


def test_ring_buffer_wrap_and_partial_reads():
    ring = make_ring(entries=4)
    total = 0
    for round_index in range(3):
        descs = [
            XdpDescriptor(
                addr=round_index * 0x10000 + i * 0x100,
                length=40 + i,
                options=i,
            )
            for i in range(3)
        ]
        assert ring.reserve(3) == total
        ring.write_descs(total, descs)
        ring.submit(3)
        total += 3
        assert ring.peek(1) == (total - 3, 1)
        assert ring.read_descs(total - 3, 1) == [descs[0]]
        ring.release(1)
        start, count = ring.peek(10)
        assert (start, count) == (total - 2, 2)
        assert ring.read_descs(start, count) == descs[1:]
        assert ring.read_descs(start, 1) == [descs[1]]
        with pytest.raises(ValueError):
            ring.read_descs(start, 3)
        ring.release(2)
        assert ring.consumer == total
        assert ring.occupied == 0
        assert ring.free == 4
        assert ring.available == 0
    assert ring.entries_produced == 9
    assert ring.entries_consumed == 9
    assert ring.producer == 9


def test_ring_buffer_addr_ring():
    ring = make_ring(kind="addr", entries=4)
    addrs = [0x1000, 0x1800, 0x2000, 0x2800]
    assert ring.reserve(4) == 0
    ring.write_addrs(0, addrs)
    assert ring.buffer[64:72] == struct.pack("<Q", 0x1000)
    ring.submit(4)
    assert ring.peek(10) == (0, 4)
    assert ring.read_addrs(0, 4) == addrs
    ring.release(4)
    assert ring.consumer == 4
    with pytest.raises(ValueError):
        ring.write_addrs(4, [0x3000])
    desc_ring = make_ring(kind="desc")
    assert desc_ring.reserve(1) == 0
    with pytest.raises(ValueError):
        desc_ring.write_addrs(0, [0x1000])
    with pytest.raises(ValueError):
        ring.reserve(0)
    with pytest.raises(ValueError):
        ring.reserve(-1)


def test_ring_buffer_errors():
    with pytest.raises(ValueError):
        xdpabi.XdpRingBuffer(bytearray(256), 3, RING)
    with pytest.raises(ValueError):
        xdpabi.XdpRingBuffer(bytearray(126), 4, RING)
    with pytest.raises(ValueError):
        xdpabi.XdpRingBuffer(b"\x00" * 128, 4, RING)
    with pytest.raises(ValueError):
        make_ring(kind="packet")
    ring = make_ring()
    desc = XdpDescriptor(addr=0x1000, length=64, options=0)
    with pytest.raises(ValueError):
        ring.write_descs(0, [desc])
    with pytest.raises(ValueError):
        ring.submit(1)
    with pytest.raises(ValueError):
        ring.peek(0)
    assert ring.peek(1) == (0, 0)
    with pytest.raises(ValueError):
        ring.read_descs(1, 1)
    assert ring.read_descs(0, 0) == []
    ring.release(0)
    assert ring.reserve(2) == 0
    with pytest.raises(ValueError):
        ring.write_descs(1, [desc])
    with pytest.raises(ValueError):
        ring.write_descs(0, [desc])
    with pytest.raises(ValueError):
        ring.submit(1)
    with pytest.raises(ValueError):
        ring.producer = 1
    with pytest.raises(ValueError):
        ring.reserve(1)
    other = make_ring()
    with pytest.raises(ValueError):
        other.write_descs(0, [desc])
    with pytest.raises(ValueError):
        other.read_descs(1, 0)
    fill = make_ring(entries=4)
    fill.reserve(2)
    with pytest.raises(ValueError):
        fill.write_descs(0, [desc, "bad"])
    with pytest.raises(ValueError):
        fill.submit(3)
    ring2 = make_ring()
    ring2.reserve(4)
    ring2.write_descs(0, [desc] * 4)
    ring2.submit(4)
    assert ring2.peek(1) == (0, 1)
    with pytest.raises(ValueError):
        ring2.release(2)
    with pytest.raises(ValueError):
        ring2.release(-1)
    with pytest.raises(ValueError):
        ring2.producer = 2**32
    with pytest.raises(ValueError):
        ring2.consumer = -1
    with pytest.raises(ValueError):
        other.read_addrs(0, 0)
    with pytest.raises(ValueError):
        other.read_descs(1, 0)


def test_ring_buffer_ring_flags_and_stats():
    ring = make_ring(entries=4)
    assert ring.ring_flags == 0
    assert ring.needs_wakeup is False
    ring.ring_flags = xdpabi.XDP_RING_NEED_WAKEUP
    assert ring.ring_flags == 1
    assert ring.needs_wakeup is True
    ring.ring_flags = 0
    assert ring.needs_wakeup is False
    v1_offsets = xdpabi.XdpRingOffset(producer=0, consumer=32, desc=64)
    buffer = bytearray(64 + 4 * 16)
    v1_ring = xdpabi.XdpRingBuffer(
        buffer, 4, v1_offsets, kind="desc", name="v1-ring"
    )
    assert v1_ring.ring_flags is None
    assert v1_ring.needs_wakeup is False
    with pytest.raises(ValueError):
        v1_ring.ring_flags = 1
    descs = [
        XdpDescriptor(addr=0x1000, length=64, options=0),
        XdpDescriptor(addr=0x1800, length=64, options=0),
    ]
    ring.reserve(2)
    ring.write_descs(0, descs)
    ring.submit(2)
    ring.peek(1)
    stats = ring.stats()
    assert stats == {
        "name": "ring",
        "kind": "desc",
        "entries": 4,
        "producer": 2,
        "consumer": 0,
        "occupied": 2,
        "free": 2,
        "available": 1,
        "ring_flags": 0,
        "reserve_failures": 0,
        "entries_produced": 2,
        "entries_consumed": 0,
    }
    ring.release(1)
    stats = ring.stats()
    assert stats["consumer"] == 1
    assert stats["entries_consumed"] == 1
    assert stats["available"] == 1
    assert stats["free"] == 3


def test_ring_buffer_inconsistent_counters():
    ring = make_ring(entries=4)
    ring.producer = 5
    with pytest.raises(ValueError):
        _ = ring.occupied
    with pytest.raises(ValueError):
        _ = ring.free
    with pytest.raises(ValueError):
        _ = ring.available
    with pytest.raises(ValueError):
        ring.peek(1)
    ring.consumer = 2
    assert ring.occupied == 3
    assert ring.free == 1
    ring.producer = 2
    ring.consumer = 5
    with pytest.raises(ValueError):
        _ = ring.occupied


def test_cli_xdp_config_text(capsys):
    assert main(["xdp-config"]) == 0
    out = capsys.readouterr().out
    assert "AF_XDP plan: ifindex 1, queue 0" in out
    assert "bind flags copy (0x2)" in out
    assert "UMEM: 256 x 2048-byte chunks = 524288 bytes" in out
    assert "xdp_umem_reg v2 (32 bytes)" in out
    assert "Setsockopt (SOL_XDP 283):" in out
    assert "1. XDP_UMEM_REG (4): 32 bytes" in out
    assert "2. XDP_UMEM_FILL_RING (5): 4 bytes" in out
    assert "3. XDP_UMEM_COMPLETION_RING (6): 4 bytes" in out
    assert "4. XDP_RX_RING (2): 4 bytes" in out
    assert "5. XDP_TX_RING (3): 4 bytes" in out
    assert "Getsockopt: XDP_MMAP_OFFSETS (1): 128 bytes" in out
    assert "rx: producer 0 consumer 128 desc 320 flags 196" in out
    assert "Bind: sockaddr_xdp (16 bytes) family 44" in out
    assert "Ring mmaps (reference-v2 offsets):" in out
    assert "rx: offset 0x0 (pgoff 0x0), 4096 bytes" in out
    assert (
        "completion: offset 0x180000000 (pgoff 0x180000), 4096 bytes"
        in out
    )


def test_cli_xdp_config_json(capsys):
    rc = main(
        [
            "xdp-config",
            "--json",
            "--ifindex",
            "5",
            "--queue",
            "2",
            "--chunk-size",
            "4096",
            "--chunks",
            "8",
            "--rx-ring-size",
            "256",
            "--tx-ring-size",
            "64",
            "--bind-flags",
            "copy,need-wakeup",
            "--umem-flags",
            "tx-sw-csum",
        ]
    )
    assert rc == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["ifindex"] == 5
    assert doc["queue_id"] == 2
    assert doc["umem"]["chunk_size"] == 4096
    assert doc["umem"]["length"] == 32768
    assert doc["umem"]["reg_version"] == 2
    assert doc["umem"]["reg_size"] == 32
    assert doc["umem"]["flag_names"] == ["tx-sw-csum"]
    assert doc["rings"] == {
        "rx_ring_size": 256,
        "tx_ring_size": 64,
        "fill_ring_size": 256,
        "completion_ring_size": 64,
    }
    assert doc["bind"]["flag_names"] == ["copy", "need-wakeup"]
    assert [r["length"] for r in doc["mmap_regions"]] == [
        8192,
        4096,
        4096,
        4096,
    ]
    assert doc["setsockopt"][0]["length"] == 32
    assert doc["getsockopt"]["length"] == 128
    rc = main(["xdp-config", "--json", "--umem-reg-version", "1"])
    assert rc == 0
    v1_doc = json.loads(capsys.readouterr().out)
    assert v1_doc["umem"]["reg_version"] == 1
    assert v1_doc["umem"]["reg_size"] == 24
    assert v1_doc["setsockopt"][0]["length"] == 24


def test_cli_xdp_config_errors(capsys):
    assert main(["xdp-config", "--rx-ring-size", "3"]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "error:" in captured.err
    assert "power of two" in captured.err
    assert main(["xdp-config", "--bind-flags", "copy,zerocopy"]) == 2
    err = capsys.readouterr().err
    assert "error:" in err
    assert "both" in err
    assert main(["xdp-config", "--umem-flags", "tx-metadata"]) == 2
    err = capsys.readouterr().err
    assert "tx_metadata_len" in err
    with pytest.raises(SystemExit) as exc_info:
        main(["xdp-config", "--bind-flags", "bogus"])
    assert exc_info.value.code == 2
    assert "unknown bind flag" in capsys.readouterr().err


def test_cli_xdp_config_shared_umem_json(capsys):
    rc = main(
        [
            "xdp-config",
            "--json",
            "--bind-flags",
            "shared-umem,sg",
            "--shared-umem-fd",
            "7",
        ]
    )
    assert rc == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["bind"]["flags"] == xdpabi.XDP_SHARED_UMEM | xdpabi.XDP_USE_SG
    assert doc["bind"]["flag_names"] == ["shared-umem", "sg"]
    assert doc["bind"]["shared_umem_fd"] == 7
    assert doc["bind"]["bytes_hex"] == struct.pack(
        "<HHIII", 44, xdpabi.XDP_SHARED_UMEM | xdpabi.XDP_USE_SG, 1, 0, 7
    ).hex()


def test_statistics_codec_round_trip_and_compat():
    stats = xdpabi.XdpStatistics(
        rx_dropped=1,
        rx_invalid_descs=2,
        tx_invalid_descs=3,
        rx_ring_full=4,
        rx_fill_ring_empty_descs=5,
        tx_ring_empty_descs=6,
    )
    data = xdpabi.pack_statistics(stats)
    assert len(data) == xdpabi.XDP_STATISTICS_SIZE == 48
    assert data == struct.pack("<6Q", 1, 2, 3, 4, 5, 6)
    assert xdpabi.unpack_statistics(data) == stats
    assert xdpabi.unpack_statistics(data + b"\xff" * 4) == stats
    assert stats.to_dict() == {
        "rx_dropped": 1,
        "rx_invalid_descs": 2,
        "tx_invalid_descs": 3,
        "rx_ring_full": 4,
        "rx_fill_ring_empty_descs": 5,
        "tx_ring_empty_descs": 6,
    }
    short = xdpabi.unpack_statistics(struct.pack("<3Q", 7, 8, 9))
    assert short == xdpabi.XdpStatistics(
        rx_dropped=7, rx_invalid_descs=8, tx_invalid_descs=9
    )
    assert short.rx_ring_full == 0
    assert short.rx_fill_ring_empty_descs == 0
    assert short.tx_ring_empty_descs == 0
    four = xdpabi.unpack_statistics(struct.pack("<4Q", 1, 2, 3, 4))
    assert four.rx_dropped == 1
    assert four.rx_ring_full == 4
    assert four.rx_fill_ring_empty_descs == 0
    five = xdpabi.unpack_statistics(struct.pack("<5Q", 1, 2, 3, 4, 5))
    assert five.rx_fill_ring_empty_descs == 5
    assert five.tx_ring_empty_descs == 0
    with pytest.raises(ValueError) as exc_info:
        xdpabi.unpack_statistics(b"\x00" * 23)
    assert "at least 24 bytes" in str(exc_info.value)
    with pytest.raises(ValueError):
        xdpabi.pack_statistics("nope")


def test_statistics_rejects_out_of_range_fields():
    with pytest.raises(ValueError):
        xdpabi.XdpStatistics(rx_dropped=-1)
    with pytest.raises(ValueError):
        xdpabi.XdpStatistics(tx_ring_empty_descs=1 << 64)
    with pytest.raises(ValueError):
        xdpabi.XdpStatistics(rx_dropped=True)


def test_options_codec_and_validation():
    options = xdpabi.XdpOptions(flags=xdpabi.XDP_OPTIONS_ZEROCOPY)
    data = xdpabi.pack_options(options)
    assert len(data) == xdpabi.XDP_OPTIONS_SIZE == 4
    assert data == struct.pack("<I", 1)
    assert xdpabi.unpack_options(data) == options
    assert xdpabi.unpack_options(data + b"\x00\x00") == options
    assert options.zerocopy is True
    assert options.flag_names == ["zerocopy"]
    assert options.unknown_flags == 0
    assert options.to_dict() == {
        "flags": 1,
        "flag_names": ["zerocopy"],
        "zerocopy": True,
        "unknown_flags": 0,
    }
    plain = xdpabi.unpack_options(struct.pack("<I", 0))
    assert plain.zerocopy is False
    assert plain.flag_names == []
    assert plain.unknown_flags == 0
    future = xdpabi.unpack_options(struct.pack("<I", 0x6))
    assert future.zerocopy is False
    assert future.flag_names == []
    assert future.unknown_flags == 0x6
    mixed = xdpabi.unpack_options(struct.pack("<I", 0x5))
    assert mixed.zerocopy is True
    assert mixed.flag_names == ["zerocopy"]
    assert mixed.unknown_flags == 0x4
    with pytest.raises(ValueError) as exc_info:
        xdpabi.unpack_options(b"\x00" * 3)
    assert "at least 4 bytes" in str(exc_info.value)
    with pytest.raises(ValueError):
        xdpabi.pack_options("nope")
    with pytest.raises(ValueError):
        xdpabi.XdpOptions(flags=-1)
    with pytest.raises(ValueError):
        xdpabi.XdpOptions(flags=1 << 32)
