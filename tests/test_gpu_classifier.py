"""CPU-vs-GPU differential tests for the Phase 1 GPU rule classifier."""

from __future__ import annotations

import json
import random

import pytest

np = pytest.importorskip("numpy")

from firebreak.classifier import Classifier  # noqa: E402
from firebreak.cli import main  # noqa: E402
from firebreak.flow import flow_hash, flow_hash_packet  # noqa: E402
from firebreak.gpu import (  # noqa: E402
    ACTION_INDEX,
    COL_ACTION,
    COL_DST_MASK,
    COL_DST_NETWORK,
    COL_DST_PORT_HI,
    COL_DST_PORT_LO,
    COL_PREDICATES,
    COL_PROTOCOL,
    COL_SRC_MASK,
    COL_SRC_NETWORK,
    COL_SRC_PORT_HI,
    COL_SRC_PORT_LO,
    COL_TCP_FLAGS,
    DST_PORT_PREDICATE,
    DST_PREDICATE,
    PROTOCOL_PREDICATE,
    RULE_META_COLUMNS,
    SRC_PORT_PREDICATE,
    SRC_PREDICATE,
    TCP_FLAGS_PREDICATE,
    GpuUnavailableError,
    classify_frames_gpu,
    compile_rule_table,
    gpu_available,
)
from firebreak.pcap import iter_pcap_frames_file, parse_frame  # noqa: E402
from firebreak.rules import VALID_ACTIONS, parse_rules_text  # noqa: E402
from tests import pcapgen  # noqa: E402

GPU_REASON = "CUDA GPU or Numba CUDA toolchain unavailable"
requires_gpu = pytest.mark.skipif(not gpu_available(), reason=GPU_REASON)

MAIN_RULES = """
version: 1
default_action: drop
rules:
  - name: allow-web
    action: accept
    src: 10.0.0.0/8
    dst: 192.168.1.10/32
    protocol: tcp
    src_port: 1024-65535
    dst_port: 443
    tcp_flags: syn+ack
  - name: log-icmp
    action: log
    protocol: icmp
  - name: dns-udp
    action: accept
    protocol: udp
    dst_port: 53
  - name: syn-only
    action: mark
    protocol: tcp
    tcp_flags: syn
  - name: catch-all
    action: mark
"""


def _tcp_frame(src, dst, sport, dport, flags=pcapgen.TCP_SYN, **kwargs):
    return pcapgen.ethernet(
        pcapgen.ipv4(
            src, dst, 6, pcapgen.tcp(sport, dport, flags=flags), **kwargs
        )
    )


def _fixture_frames() -> list[bytes]:
    syn_ack = pcapgen.TCP_SYN | pcapgen.TCP_ACK
    return [
        # Matches allow-web (syn+ack, src 10/8, dst .10/32, sport >= 1024).
        _tcp_frame("10.1.2.3", "192.168.1.10", 40000, 443, flags=syn_ack),
        # Same flow but SYN only: falls through to syn-only.
        _tcp_frame("10.1.2.3", "192.168.1.10", 40000, 443, flags=pcapgen.TCP_SYN),
        # Wrong source prefix and wrong dst port: the catch-all matches.
        _tcp_frame("11.0.0.1", "192.168.1.10", 40000, 443, flags=syn_ack),
        _tcp_frame("10.1.2.3", "192.168.1.11", 40000, 443, flags=syn_ack),
        # Port boundary: source port 1023 is below allow-web's range.
        _tcp_frame("10.1.2.3", "192.168.1.10", 1023, 443, flags=syn_ack),
        # VLAN-tagged web flow.
        pcapgen.ethernet(
            pcapgen.ipv4(
                "10.1.2.3",
                "192.168.1.10",
                6,
                pcapgen.tcp(40000, 443, flags=syn_ack),
            ),
            vlans=(100,),
        ),
        # IPv4 options web flow.
        _tcp_frame(
            "10.1.2.3", "192.168.1.10", 40000, 443, flags=syn_ack, ihl=6
        ),
        # DNS over UDP.
        pcapgen.ethernet(
            pcapgen.ipv4("10.0.0.1", "8.8.8.8", 17, pcapgen.udp(5353, 53))
        ),
        # ICMP.
        pcapgen.ethernet(
            pcapgen.ipv4("10.0.0.1", "8.8.8.8", 1, pcapgen.icmp())
        ),
        # TCP ACK only (no SYN) on port 80: catch-all.
        _tcp_frame(
            "10.0.0.1", "8.8.8.8", 1234, 80, flags=pcapgen.TCP_ACK
        ),
        # All flag bits set, matched by syn-only before the catch-all.
        _tcp_frame("10.0.0.1", "8.8.8.8", 30000, 81, flags=0xFF),
        # First fragment exposes ports and flags.
        _tcp_frame(
            "10.1.2.3",
            "192.168.1.10",
            40000,
            443,
            flags=syn_ack,
            flags_fragment=0x2000,
        ),
        # Non-first fragment: parsed, no ports, no flags, matches catch-all.
        _tcp_frame(
            "10.0.0.1",
            "8.8.8.8",
            1234,
            80,
            flags=pcapgen.TCP_ACK,
            flags_fragment=0x0001,
        ),
        # Unparsed frames never match even the catch-all rule.
        pcapgen.ethernet(b"\x00" * 28, ethertype=0x0806),
        b"",
        b"\x00" * 13,
        _tcp_frame("10.0.0.1", "8.8.8.8", 1234, 80)[:30],
        pcapgen.ethernet(b"\x45" + b"\x00" * 10),
        pcapgen.ethernet(
            pcapgen.ipv4("10.0.0.1", "8.8.8.8", 6, b"\x00" * 10)
        ),
        pcapgen.ethernet(
            pcapgen.ipv4("10.0.0.1", "8.8.8.8", 17, b"\x00" * 4)
        ),
    ]


def _assert_matches_cpu(frames, ruleset, *, threads_per_block=256):
    batch = classify_frames_gpu(
        frames, ruleset, threads_per_block=threads_per_block
    )
    classifier = Classifier(ruleset)
    verdicts = []
    for index, frame in enumerate(frames):
        packet = parse_frame(frame, index=index)
        verdicts.append(classifier.classify_packet(packet))
        assert int(batch.flow_hash[index]) == flow_hash_packet(packet), (
            f"frame {index}: flow hash mismatch"
        )
        assert bool(batch.headers.parsed[index]) == packet.parsed
    assert batch.count == len(frames)
    assert batch.rule_names == ruleset.rule_names()
    for index, verdict in enumerate(verdicts):
        assert batch.rule_name(index) == verdict.rule, f"frame {index}: rule"
        assert batch.action_name(index) == verdict.action, (
            f"frame {index}: action"
        )
        if verdict.rule is None:
            expected_index = -1
        else:
            expected_index = batch.rule_names.index(verdict.rule)
        assert int(batch.rule_index[index]) == expected_index
        assert int(batch.action[index]) == ACTION_INDEX[verdict.action]
    summary = classifier.summary()
    assert batch.default_hits == summary["default_hits"]
    assert batch.rule_hits.tolist() == [rule["hits"] for rule in summary["rules"]]
    return batch


def test_compile_rule_table_layout():
    ruleset = parse_rules_text(MAIN_RULES)
    table = compile_rule_table(ruleset)
    assert table.rule_count == 5
    assert table.rule_names == (
        "allow-web",
        "log-icmp",
        "dns-udp",
        "syn-only",
        "catch-all",
    )
    assert table.meta.dtype == np.int64
    assert table.meta.shape == (5, RULE_META_COLUMNS)
    web = table.meta[0]
    assert web[COL_ACTION] == ACTION_INDEX["accept"]
    assert web[COL_PREDICATES] == (
        SRC_PREDICATE
        | DST_PREDICATE
        | PROTOCOL_PREDICATE
        | SRC_PORT_PREDICATE
        | DST_PORT_PREDICATE
        | TCP_FLAGS_PREDICATE
    )
    assert web[COL_SRC_NETWORK] == 0x0A000000
    assert web[COL_SRC_MASK] == 0xFF000000
    assert web[COL_DST_NETWORK] == 0xC0A8010A
    assert web[COL_DST_MASK] == 0xFFFFFFFF
    assert web[COL_PROTOCOL] == 6
    assert web[COL_SRC_PORT_LO] == 1024
    assert web[COL_SRC_PORT_HI] == 65535
    assert web[COL_DST_PORT_LO] == 443
    assert web[COL_DST_PORT_HI] == 443
    assert web[COL_TCP_FLAGS] == 0x12
    icmp = table.meta[1]
    assert icmp[COL_PREDICATES] == PROTOCOL_PREDICATE
    assert icmp[COL_PROTOCOL] == 1
    assert icmp[COL_ACTION] == ACTION_INDEX["log"]
    dns = table.meta[2]
    assert dns[COL_PREDICATES] == PROTOCOL_PREDICATE | DST_PORT_PREDICATE
    assert dns[COL_DST_PORT_LO] == 53 and dns[COL_DST_PORT_HI] == 53
    catch_all = table.meta[4]
    assert catch_all[COL_PREDICATES] == 0
    assert catch_all[COL_ACTION] == ACTION_INDEX["mark"]


def test_compile_rule_table_empty_ruleset():
    ruleset = parse_rules_text("default_action: accept\nrules: []\n")
    table = compile_rule_table(ruleset)
    assert table.rule_count == 0
    assert table.rule_names == ()
    assert table.meta.shape == (0, RULE_META_COLUMNS)


def test_flow_hash_reference_vectors():
    # FNV-1a over the five 32-bit words (src, dst, proto, sport, dport).
    assert flow_hash(0, 0, 0, None, None) == flow_hash(None, None, None, None, None)
    assert flow_hash(0x0A000001, 0x0A000002, 6, 1234, 80) == (
        flow_hash_packet(
            parse_frame(
                pcapgen.ethernet(
                    pcapgen.ipv4(
                        "10.0.0.1", "10.0.0.2", 6, pcapgen.tcp(1234, 80)
                    )
                )
            )
        )
    )
    value = flow_hash(0x0A000001, 0x0A000002, 6, 1234, 80)
    assert 0 <= value <= 0xFFFFFFFFFFFFFFFF
    assert value == flow_hash(0x0A000001, 0x0A000002, 6, 1234, 80)


def test_flow_hash_directional_and_absent_ports():
    forward = flow_hash(0x0A000001, 0x0A000002, 6, 1234, 80)
    reverse = flow_hash(0x0A000002, 0x0A000001, 6, 80, 1234)
    assert forward != reverse
    assert flow_hash(0x0A000001, 0x0A000002, 6, None, None) != flow_hash(
        0x0A000001, 0x0A000002, 6, 0, 0
    )
    assert flow_hash(0x0A000001, 0x0A000002, 6, None, None) != flow_hash(
        0x0A000001, 0x0A000002, 6, 0, None
    )
    assert flow_hash(0x0A000001, 0x0A000002, 6, -1, -1) == flow_hash(
        0x0A000001, 0x0A000002, 6, None, None
    )


def test_classify_empty_batch_returns_empty_arrays():
    ruleset = parse_rules_text(MAIN_RULES)
    batch = classify_frames_gpu([], ruleset)
    assert batch.count == 0
    assert batch.headers.count == 0
    assert batch.headers.width == 1
    assert batch.rule_names == ruleset.rule_names()
    assert batch.rule_index.shape == (0,)
    assert batch.action.shape == (0,)
    assert batch.flow_hash.shape == (0,)
    assert batch.rule_hits.tolist() == [0, 0, 0, 0, 0]
    assert batch.default_hits == 0


def test_classify_requires_device(monkeypatch):
    import firebreak.gpu as gpu_module

    monkeypatch.setattr(gpu_module, "gpu_available", lambda: False)
    ruleset = parse_rules_text(MAIN_RULES)
    with pytest.raises(GpuUnavailableError):
        classify_frames_gpu([b"\x00" * 14], ruleset)


def test_classify_rejects_invalid_threads():
    ruleset = parse_rules_text(MAIN_RULES)
    with pytest.raises(ValueError):
        classify_frames_gpu([], ruleset, threads_per_block=0)


@requires_gpu
def test_gpu_classifier_matches_cpu_on_fixture_frames():
    ruleset = parse_rules_text(MAIN_RULES)
    frames = _fixture_frames()
    batch = _assert_matches_cpu(frames, ruleset)
    expected_rules = [
        "allow-web",
        "syn-only",
        "syn-only",
        "syn-only",
        "syn-only",
        "allow-web",
        "allow-web",
        "dns-udp",
        "log-icmp",
        "catch-all",
        "syn-only",
        "allow-web",
        "catch-all",
        None,
        None,
        None,
        None,
        None,
        None,
        None,
    ]
    assert [batch.rule_name(i) for i in range(len(frames))] == expected_rules
    assert batch.default_hits == 7
    assert batch.rule_hits.tolist() == [4, 1, 1, 5, 2]


BOUNDARY_RULES = """
version: 1
default_action: drop
rules:
  - name: net-zero
    action: accept
    src: 0.0.0.0/0
    dst: 255.255.255.255/32
  - name: host-32
    action: accept
    src: 10.1.2.9/32
  - name: pair-31
    action: log
    src: 10.1.2.2/31
  - name: net-24
    action: mark
    src: 10.1.2.3/24
  - name: port-edges
    action: mark
    src_port: 0-0
    dst_port: 65535
  - name: port-range
    action: accept
    src_port: 1024-65535
    dst_port: 1023-1024
  - name: flags-syn
    action: log
    tcp_flags: syn
  - name: proto-47
    action: accept
    protocol: 47
  - name: proto-any
    action: mark
    protocol: any
    dst_port: 80
"""


@requires_gpu
def test_gpu_classifier_cidr_port_and_flag_boundaries():
    ruleset = parse_rules_text(BOUNDARY_RULES)
    ack = pcapgen.TCP_ACK
    frames = [
        # 0.0.0.0/0 matches everything, 255.255.255.255/32 is exact.
        _tcp_frame("0.0.0.0", "255.255.255.255", 1, 2, flags=ack),
        # /32 host rule wins before the wider prefixes.
        _tcp_frame("10.1.2.9", "1.1.1.1", 5000, 5000, flags=ack),
        # /31 covers exactly .2 and .3.
        _tcp_frame("10.1.2.3", "1.1.1.1", 5000, 5000, flags=ack),
        # .4 is outside the /31 but inside the host-bit-masked /24.
        _tcp_frame("10.1.2.4", "1.1.1.1", 5000, 5000, flags=ack),
        # .255 is the top address of 10.1.2.0/24.
        pcapgen.ethernet(
            pcapgen.ipv4("10.1.2.255", "1.1.1.1", 17, pcapgen.udp(1111, 2222))
        ),
        # 10.1.3.0 is outside the /24 and matches no port or flag rule.
        _tcp_frame("10.1.3.0", "1.1.1.1", 5000, 5000, flags=ack),
        # Port edge: source port 0 and destination port 65535.
        _tcp_frame("10.1.3.0", "1.1.1.1", 0, 65535, flags=ack),
        # Source port 1023 is below port-range; destination 1024 is not enough.
        _tcp_frame("10.1.3.0", "1.1.1.1", 1023, 1024, flags=ack),
        # Lower source boundary 1024 matches port-range.
        _tcp_frame("10.1.3.0", "1.1.1.1", 1024, 1024, flags=ack),
        # Lower destination boundary 1023 matches port-range.
        _tcp_frame("10.1.3.0", "1.1.1.1", 1024, 1023, flags=ack),
        # Upper source boundary 65535 matches port-range.
        _tcp_frame("10.1.3.0", "1.1.1.1", 65535, 1023, flags=ack),
        # SYN matches the flags-syn subset rule.
        _tcp_frame("10.1.3.0", "1.1.1.1", 40000, 81, flags=pcapgen.TCP_SYN),
        # SYN+ACK also contains SYN.
        _tcp_frame(
            "10.1.3.0",
            "1.1.1.1",
            40000,
            81,
            flags=pcapgen.TCP_SYN | pcapgen.TCP_ACK,
        ),
        # FIN on port 80: falls through to proto-any (protocol any, port 80).
        _tcp_frame("10.1.3.0", "1.1.1.1", 40000, 80, flags=pcapgen.TCP_FIN),
        # FIN on port 81: nothing matches.
        _tcp_frame("10.1.3.0", "1.1.1.1", 40000, 81, flags=pcapgen.TCP_FIN),
        # Numeric protocol 47.
        pcapgen.ethernet(
            pcapgen.ipv4("10.1.3.0", "1.1.1.1", 47, b"\x00" * 8)
        ),
        # Non-first fragment has no ports, so port-constrained rules skip it.
        _tcp_frame(
            "10.1.3.0",
            "1.1.1.1",
            10,
            80,
            flags=ack,
            flags_fragment=0x0001,
        ),
        # First fragment exposes ports 10:80 and matches proto-any.
        _tcp_frame(
            "10.1.3.0",
            "1.1.1.1",
            10,
            80,
            flags=ack,
            flags_fragment=0x2000,
        ),
        # ICMP: no port or flag predicates can match.
        pcapgen.ethernet(
            pcapgen.ipv4("10.1.3.0", "1.1.1.1", 1, pcapgen.icmp())
        ),
        # Unparsed frame: default action even though proto-any exists.
        pcapgen.ethernet(b"\x00" * 28, ethertype=0x0806),
    ]
    batch = _assert_matches_cpu(frames, ruleset)
    expected = [
        "net-zero",
        "host-32",
        "pair-31",
        "net-24",
        "net-24",
        None,
        "port-edges",
        None,
        "port-range",
        "port-range",
        "port-range",
        "flags-syn",
        "flags-syn",
        "proto-any",
        None,
        "proto-47",
        None,
        "proto-any",
        None,
        None,
    ]
    assert [batch.rule_name(i) for i in range(len(frames))] == expected


@requires_gpu
def test_gpu_classifier_empty_rules_uses_default():
    ruleset = parse_rules_text("default_action: log\nrules: []\n")
    frames = _fixture_frames()[:8]
    batch = _assert_matches_cpu(frames, ruleset)
    assert all(batch.action_name(i) == "log" for i in range(len(frames)))
    assert all(int(v) == -1 for v in batch.rule_index)
    assert batch.rule_hits.tolist() == []
    assert batch.default_hits == len(frames)


@requires_gpu
def test_gpu_classifier_handles_multiple_blocks():
    ruleset = parse_rules_text(MAIN_RULES)
    frames = [
        _tcp_frame(
            "10.1.2.3",
            "192.168.1.10",
            40000,
            443,
            flags=pcapgen.TCP_SYN | pcapgen.TCP_ACK,
        ),
        _tcp_frame("10.0.0.1", "8.8.8.8", 1234, 80, flags=pcapgen.TCP_ACK),
    ] * 550
    batch = _assert_matches_cpu(frames, ruleset, threads_per_block=128)
    assert batch.count == 1100
    assert batch.rule_hits.tolist() == [550, 0, 0, 0, 550]
    assert batch.default_hits == 0


_CIDR_POOL = [
    "0.0.0.0/0",
    "10.0.0.0/8",
    "10.1.2.0/24",
    "10.1.2.3/32",
    "192.168.0.0/16",
    "172.16.0.1",
    "255.255.255.255/32",
]
_PORT_POOL = [0, 53, 80, 443, "1024-65535", "0-1024", "53-53", 65535]
_FLAG_POOL = ["syn", "syn+ack", "ack", "fin", "rst", "psh,ack"]


def _fuzz_ruleset(rng: random.Random):
    lines = ["version: 1", f"default_action: {rng.choice(VALID_ACTIONS)}"]
    rule_count = rng.randrange(0, 13)
    if rule_count:
        lines.append("rules:")
    for index in range(rule_count):
        lines.append(f"  - name: r{index}")
        lines.append(f"    action: {rng.choice(VALID_ACTIONS)}")
        if rng.random() < 0.45:
            lines.append(f"    src: {rng.choice(_CIDR_POOL)}")
        if rng.random() < 0.45:
            lines.append(f"    dst: {rng.choice(_CIDR_POOL)}")
        if rng.random() < 0.45:
            lines.append(
                f"    protocol: {rng.choice(['tcp', 'udp', 'icmp', 'any', '47', '6'])}"
            )
        if rng.random() < 0.35:
            lines.append(f"    src_port: {rng.choice(_PORT_POOL)}")
        if rng.random() < 0.35:
            lines.append(f"    dst_port: {rng.choice(_PORT_POOL)}")
        if rng.random() < 0.3:
            lines.append(f"    tcp_flags: {rng.choice(_FLAG_POOL)}")
    return parse_rules_text("\n".join(lines) + "\n", source="<fuzz>")


def _fuzz_frames(rng: random.Random, count: int = 600) -> list[bytes]:
    srcs = [
        "10.0.0.1",
        "10.1.2.3",
        "10.1.2.255",
        "192.168.0.5",
        "172.16.0.1",
        "8.8.8.8",
        "0.0.0.0",
    ]
    dsts = [
        "10.0.0.2",
        "10.1.2.9",
        "192.168.1.10",
        "172.16.0.1",
        "255.255.255.255",
        "1.1.1.1",
    ]
    ports = [0, 53, 80, 443, 1024, 65535, 40000]
    flags = [
        0,
        pcapgen.TCP_SYN,
        pcapgen.TCP_ACK,
        pcapgen.TCP_SYN | pcapgen.TCP_ACK,
        0xFF,
        pcapgen.TCP_FIN | pcapgen.TCP_PSH,
    ]
    bases = [
        _tcp_frame(
            "10.1.2.3",
            "192.168.1.10",
            40000,
            443,
            flags=pcapgen.TCP_SYN | pcapgen.TCP_ACK,
        ),
        pcapgen.ethernet(
            pcapgen.ipv4("10.0.0.1", "8.8.8.8", 17, pcapgen.udp(5353, 53))
        ),
        pcapgen.ethernet(
            pcapgen.ipv4("10.1.2.3", "172.16.0.1", 1, pcapgen.icmp())
        ),
        pcapgen.ethernet(
            pcapgen.ipv4("10.0.0.1", "8.8.8.8", 47, b"\x00" * 8)
        ),
        _tcp_frame(
            "10.1.2.9",
            "1.1.1.1",
            1024,
            80,
            flags=pcapgen.TCP_ACK,
            flags_fragment=0x0001,
        ),
        pcapgen.ethernet(
            pcapgen.ipv4(
                "10.1.2.255",
                "255.255.255.255",
                6,
                pcapgen.tcp(0, 65535, flags=0xFF),
            ),
            vlans=(7,),
        ),
    ]
    frames: list[bytes] = []
    for _ in range(count):
        roll = rng.random()
        if roll < 0.55:
            proto = rng.choice([6, 17, 1, 47])
            if proto == 6:
                payload = pcapgen.tcp(
                    rng.choice(ports),
                    rng.choice(ports),
                    flags=rng.choice(flags),
                )
            elif proto == 17:
                payload = pcapgen.udp(rng.choice(ports), rng.choice(ports))
            elif proto == 1:
                payload = pcapgen.icmp()
            else:
                payload = b"\x00" * 8
            kwargs = {}
            if rng.random() < 0.2:
                kwargs["ihl"] = 6
            if rng.random() < 0.1:
                kwargs["flags_fragment"] = 0x2000
            elif rng.random() < 0.05:
                kwargs["flags_fragment"] = 0x0001
            vlans = (7,) if rng.random() < 0.15 else ()
            frames.append(
                pcapgen.ethernet(
                    pcapgen.ipv4(
                        rng.choice(srcs),
                        rng.choice(dsts),
                        proto,
                        payload,
                        **kwargs,
                    ),
                    vlans=vlans,
                )
            )
        elif roll < 0.75:
            base = bytearray(rng.choice(bases))
            for _ in range(rng.randrange(1, 4)):
                if not base:
                    break
                if rng.random() < 0.6:
                    base[rng.randrange(len(base))] = rng.randrange(256)
                else:
                    del base[rng.randrange(len(base)) :]
            frames.append(bytes(base))
        elif roll < 0.9:
            frames.append(
                bytes(rng.randrange(256) for _ in range(rng.randrange(0, 80)))
            )
        else:
            frame = rng.choice(bases)
            frames.append(frame[: rng.randrange(0, len(frame) + 1)])
    return frames


@requires_gpu
def test_gpu_classifier_matches_cpu_on_fuzz():
    rng = random.Random(20261230)
    frames = _fuzz_frames(rng)
    assert len(frames) == 600
    matched_seen = 0
    default_seen = 0
    for _ in range(12):
        ruleset = _fuzz_ruleset(rng)
        batch = _assert_matches_cpu(frames, ruleset)
        matched_seen += int(np.count_nonzero(batch.rule_index >= 0))
        default_seen += batch.default_hits
    assert matched_seen > 0
    assert default_seen > 0


def _write_sample_pcap(tmp_path):
    frames = [
        (
            1700000000,
            1,
            _tcp_frame(
                "10.1.2.3",
                "192.168.1.10",
                40000,
                443,
                flags=pcapgen.TCP_SYN | pcapgen.TCP_ACK,
            ),
        ),
        (
            1700000000,
            2,
            pcapgen.ethernet(
                pcapgen.ipv4("10.0.0.1", "8.8.8.8", 17, pcapgen.udp(5353, 53))
            ),
        ),
        (
            1700000000,
            3,
            pcapgen.ethernet(
                pcapgen.ipv4("10.0.0.1", "8.8.8.8", 1, pcapgen.icmp())
            ),
        ),
        (1700000000, 4, pcapgen.ethernet(b"\x00" * 28, ethertype=0x0806)),
    ]
    pcap_path = tmp_path / "sample.pcap"
    pcap_path.write_bytes(pcapgen.pcap(frames))
    rules_path = tmp_path / "rules.yaml"
    rules_path.write_text(MAIN_RULES, encoding="utf-8")
    return pcap_path, rules_path


@requires_gpu
def test_gpu_classify_cli_text_matches_pcap_output(tmp_path, capsys):
    pcap_path, rules_path = _write_sample_pcap(tmp_path)
    assert main(["pcap", "--rules", str(rules_path), str(pcap_path)]) == 0
    cpu_out = capsys.readouterr().out
    assert main(["gpu-classify", "--rules", str(rules_path), str(pcap_path)]) == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    gpu_out = captured.out
    gpu_lines = [
        line for line in gpu_out.splitlines() if not line.startswith("GPU: ")
    ]
    assert gpu_lines == cpu_out.splitlines()
    assert any(
        line.startswith("GPU: ") and line != "GPU: "
        for line in gpu_out.splitlines()
    )


@requires_gpu
def test_gpu_classify_cli_json_matches_pcap_output(tmp_path, capsys):
    pcap_path, rules_path = _write_sample_pcap(tmp_path)
    assert main(["pcap", "--json", "--rules", str(rules_path), str(pcap_path)]) == 0
    cpu_doc = json.loads(capsys.readouterr().out)
    assert (
        main(["gpu-classify", "--json", "--rules", str(rules_path), str(pcap_path)])
        == 0
    )
    captured = capsys.readouterr()
    assert captured.err == ""
    gpu_doc = json.loads(captured.out)
    assert gpu_doc["engine"] == "gpu-classifier"
    assert gpu_doc["gpu"]
    for key in ("packets", "default_action", "default_hits", "rules"):
        assert gpu_doc[key] == cpu_doc[key], key
    assert len(gpu_doc["verdicts"]) == len(cpu_doc["verdicts"])
    raw = list(iter_pcap_frames_file(pcap_path))
    for position, (gpu_verdict, cpu_verdict) in enumerate(
        zip(gpu_doc["verdicts"], cpu_doc["verdicts"])
    ):
        expected_hash = f"0x{int(gpu_verdict['flow_hash'], 16):016x}"
        assert gpu_verdict["flow_hash"] == expected_hash
        assert {k: v for k, v in gpu_verdict.items() if k != "flow_hash"} == cpu_verdict
        packet = parse_frame(
            raw[position].data,
            index=raw[position].index,
            ts_sec=raw[position].ts_sec,
            ts_frac=raw[position].ts_frac,
            ts_resolution=raw[position].ts_resolution,
            orig_len=raw[position].orig_len,
        )
        assert gpu_verdict["flow_hash"] == f"0x{flow_hash_packet(packet):016x}"
    assert gpu_doc["verdicts"][3]["flow_hash"] == (
        f"0x{flow_hash_packet(parse_frame(raw[3].data)):016x}"
    )


def test_gpu_classify_cli_reports_missing_gpu(tmp_path, capsys, monkeypatch):
    import firebreak.gpu as gpu_module

    monkeypatch.setattr(gpu_module, "gpu_available", lambda: False)
    pcap_path, rules_path = _write_sample_pcap(tmp_path)
    rc = main(["gpu-classify", "--rules", str(rules_path), str(pcap_path)])
    captured = capsys.readouterr()
    assert rc == 2
    assert captured.out == ""
    assert "no CUDA device" in captured.err


def test_gpu_classify_cli_reports_invalid_rules(tmp_path, capsys):
    pcap_path, rules_path = _write_sample_pcap(tmp_path)
    bad_rules = tmp_path / "bad.yaml"
    bad_rules.write_text("default_action: drop\nrules: {}\n", encoding="utf-8")
    rc = main(["gpu-classify", "--rules", str(bad_rules), str(pcap_path)])
    captured = capsys.readouterr()
    assert rc == 2
    assert "error:" in captured.err


def test_gpu_classify_cli_rejects_bad_threads(tmp_path):
    pcap_path, rules_path = _write_sample_pcap(tmp_path)
    with pytest.raises(SystemExit) as excinfo:
        main(
            ["gpu-classify", "--threads", "0", "--rules", str(rules_path), str(pcap_path)]
        )
    assert excinfo.value.code == 2
