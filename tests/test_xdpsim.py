"""Tests for the simulated AF_XDP kernel and the xdp-adapter CLI (CPU)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from firebreak.cli import main
from firebreak.pcap import RawFrame
from firebreak.xdpabi import (
    XDP_COPY,
    XDP_PKT_CONTD,
    XDP_USE_SG,
    XdpDescriptor,
    XdpSocketPlan,
)
from firebreak.xdpexec import execute_xdp_socket
from firebreak.xdppump import XdpRingPump
from firebreak.xdpsim import SimulatedXdpKernel
from tests import pcapgen
from tests.test_xdppump import RELOAD_RULES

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


def _raw_frame(data: bytes, index: int) -> RawFrame:
    return RawFrame(
        index=index,
        ts_sec=1700000000,
        ts_frac=index + 1,
        ts_resolution=1_000_000,
        orig_len=len(data),
        data=data,
    )


def _payloads() -> list[bytes]:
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


def _frames() -> list[RawFrame]:
    return [
        _raw_frame(data, index)
        for index, data in enumerate(_payloads())
    ]


def _write_pcap(tmp_path: Path, frames: list[RawFrame]) -> Path:
    pcap_path = tmp_path / "sample.pcap"
    pcap_path.write_bytes(
        pcapgen.pcap([(f.ts_sec, f.ts_frac, f.data) for f in frames])
    )
    return pcap_path


def _write_cli_fixtures(tmp_path: Path):
    rules_path = tmp_path / "rules.yaml"
    rules_path.write_text(RULES, encoding="utf-8")
    pcap_path = _write_pcap(tmp_path, _frames())
    return rules_path, pcap_path


def _plan(**overrides) -> XdpSocketPlan:
    options = {
        "chunk_size": 2048,
        "chunk_count": 4,
        "rx_ring_size": 2,
        "tx_ring_size": 2,
    }
    options.update(overrides)
    return XdpSocketPlan(**options)


def test_simulated_kernel_validates_plan_and_frames():
    with pytest.raises(ValueError, match="expected XdpSocketPlan"):
        SimulatedXdpKernel(object())
    plan = _plan()
    with pytest.raises(ValueError, match="must be bytes"):
        SimulatedXdpKernel(plan, ["not-bytes"])
    with pytest.raises(ValueError, match="UMEM chunk"):
        SimulatedXdpKernel(plan, [b"x" * 2049])


def test_simulated_kernel_services_rings_and_closes():
    payload = b"hello-af-xdp"
    plan = _plan()
    kernel = SimulatedXdpKernel(plan, [payload])
    session = execute_xdp_socket(plan, syscall=kernel)
    pump = XdpRingPump(session)

    assert pump.provide_fill(1) == 1
    frames = pump.consume_rx(1)
    assert [frame.data for frame in frames] == [payload]
    addr = frames[0].addr
    assert pump.transmit(addr, len(payload)) is True
    assert kernel.captured_tx == [payload]
    assert pump.recycle_completions() == 1

    document = kernel.to_dict()
    assert document["frames_queued"] == 1
    assert document["frames_pending"] == 0
    assert document["delivered"] == 1
    assert document["tx_consumed"] == 1
    assert document["completions_posted"] == 1
    assert document["captured_tx_frames"] == 1
    assert document["captured_tx_bytes"] == len(payload)
    assert document["closed"] is False
    assert document["fd"] == 31
    assert document["call_names"][0] == "socket"
    assert "mmap" in document["call_names"]
    assert "bind" in document["call_names"]

    session.close()
    assert kernel.closed is True
    assert kernel.to_dict()["closed"] is True
    assert "munmap" in kernel.to_dict()["call_names"]
    assert kernel.to_dict()["call_names"][-1] == "close"


def test_simulated_kernel_rejects_bad_boundary_calls():
    plan = _plan()
    kernel = SimulatedXdpKernel(plan)
    with pytest.raises(ValueError, match="AF_XDP"):
        kernel.socket(2, 1, 6)
    with pytest.raises(ValueError, match="unexpected bind"):
        kernel.bind(99, b"")


def test_xdp_adapter_cli_text(tmp_path, capsys):
    rules_path, pcap_path = _write_cli_fixtures(tmp_path)
    rc = main(
        [
            "xdp-adapter",
            "--rules",
            str(rules_path),
            "--batch-size",
            "2",
            "--chunk-size",
            "2048",
            "--chunks",
            "8",
            "--rx-ring-size",
            "4",
            "--tx-ring-size",
            "4",
            str(pcap_path),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    lines = captured.out.splitlines()
    assert lines[0] == "0 pass accept allow-web"
    assert "4 drop drop - log reason=unparsed-frame" in lines
    assert any(
        line.startswith("Packets: 5 (3 passed, 2 dropped") for line in lines
    )
    assert any(
        line.startswith(
            "Adapter: 5 frames received, 3 transmitted, 2 dropped/freed, "
            "0 tx-full drops"
        )
        for line in lines
    )
    assert any(
        line.startswith(
            "Pump: 5 RX consumed, 3 TX submitted, 3 completions recycled, "
            "2 chunks freed"
        )
        for line in lines
    )
    kernel_line = next(
        line for line in lines if line.startswith("Simulated kernel:")
    )
    assert kernel_line.startswith(
        "Simulated kernel: 5 delivered, 3 TX consumed, "
        "3 completions posted"
    )
    assert kernel_line.endswith("closed yes")
    assert not any(line.startswith("Verdict shim:") for line in lines)


def test_xdp_adapter_cli_json_matches_xdp_replay(tmp_path, capsys):
    rules_path, pcap_path = _write_cli_fixtures(tmp_path)
    common = [
        "--rules",
        str(rules_path),
        "--batch-size",
        "2",
        "--chunk-size",
        "2048",
        "--chunks",
        "8",
        "--rx-ring-size",
        "4",
        "--tx-ring-size",
        "4",
        "--json",
    ]
    rc = main(["xdp-adapter", *common, str(pcap_path)])
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    document = json.loads(captured.out)
    assert document["engine"] == "cpu-live"
    assert document["gpu"] is None
    assert document["batch_size"] == 2
    assert document["max_polls"] == 1000
    assert document["idle_polls"] == 1
    assert document["closed"] is True
    assert document["packets"] == 5
    assert document["passed"] == 3
    assert document["dropped"] == 2
    assert document["source"]["frames_received"] == 5
    assert document["source"]["in_flight"] == 0
    assert document["source"]["exhausted"] is True
    assert document["source"]["closed"] is True
    assert document["sink"]["adapter_transmitted"] == 3
    assert document["sink"]["adapter_dropped_freed"] == 2
    assert document["sink"]["adapter_tx_full_drops"] == 0
    assert document["sink"]["adapter_unmatched_decisions"] == 0
    assert document["sink"]["adapter_verdict_map_slots"] == 0
    assert document["pump"]["rx_consumed"] == 5
    assert document["pump"]["tx_submitted"] == 3
    assert document["pump"]["completions_recycled"] == 3
    assert document["pump"]["chunks_freed"] == 2
    assert document["kernel"]["delivered"] == 5
    assert document["kernel"]["tx_consumed"] == 3
    assert document["kernel"]["completions_posted"] == 3
    assert document["kernel"]["frames_pending"] == 0
    assert document["kernel"]["closed"] is True
    assert document["kernel"]["call_names"][-1] == "close"
    assert [d["action"] for d in document["decisions"]] == [
        "pass",
        "drop",
        "pass",
        "pass",
        "drop",
    ]

    rc = main(["xdp-replay", *common, str(pcap_path)])
    replay_doc = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert document["decisions"] == replay_doc["decisions"]


def test_xdp_adapter_cli_verdict_shim(tmp_path, capsys):
    rules_path, pcap_path = _write_cli_fixtures(tmp_path)
    common = [
        "--rules",
        str(rules_path),
        "--verdict-map-slots",
        "64",
        "--batch-size",
        "2",
        "--chunk-size",
        "2048",
        "--chunks",
        "8",
        "--rx-ring-size",
        "4",
        "--tx-ring-size",
        "4",
    ]
    rc = main(["xdp-adapter", *common, "--json", str(pcap_path)])
    captured = capsys.readouterr()
    assert rc == 0
    document = json.loads(captured.out)
    assert document["sink"]["adapter_verdict_map_slots"] == 64
    assert document["sink"]["adapter_verdict_published"] == 5
    assert document["sink"]["adapter_verdict_fail_closed_drops"] == 0
    assert document["sink"]["adapter_transmitted"] == 3
    assert document["sink"]["adapter_dropped_freed"] == 2

    rc = main(["xdp-adapter", *common, str(pcap_path)])
    captured = capsys.readouterr()
    assert rc == 0
    assert any(
        line.startswith("Verdict shim: 64 slots, 5 published")
        for line in captured.out.splitlines()
    )


def test_xdp_adapter_cli_empty_pcap(tmp_path, capsys):
    rules_path = tmp_path / "rules.yaml"
    rules_path.write_text(RULES, encoding="utf-8")
    pcap_path = _write_pcap(tmp_path, [])
    rc = main(
        ["xdp-adapter", "--rules", str(rules_path), "--json", str(pcap_path)]
    )
    captured = capsys.readouterr()
    assert rc == 0
    document = json.loads(captured.out)
    assert document["packets"] == 0
    assert document["decisions"] == []
    assert document["source"]["frames_received"] == 0
    assert document["kernel"]["delivered"] == 0
    assert document["closed"] is True

    rc = main(["xdp-adapter", "--rules", str(rules_path), str(pcap_path)])
    captured = capsys.readouterr()
    assert rc == 0
    lines = captured.out.splitlines()
    assert any(line.startswith("Adapter: 0 frames received") for line in lines)
    assert any(line.startswith("Simulated kernel: 0 delivered") for line in lines)


def test_xdp_adapter_cli_errors(tmp_path, capsys):
    rules_path, pcap_path = _write_cli_fixtures(tmp_path)
    bad_rules = tmp_path / "bad.yaml"
    bad_rules.write_text("version: 1\n", encoding="utf-8")
    rc = main(["xdp-adapter", "--rules", str(bad_rules), str(pcap_path)])
    assert rc == 2
    assert "error:" in capsys.readouterr().err

    rc = main(
        [
            "xdp-adapter",
            "--rules",
            str(rules_path),
            str(tmp_path / "nope.pcap"),
        ]
    )
    assert rc == 1
    assert "error:" in capsys.readouterr().err

    bad_pcap = tmp_path / "bad.pcap"
    bad_pcap.write_bytes(b"not a pcap")
    rc = main(["xdp-adapter", "--rules", str(rules_path), str(bad_pcap)])
    assert rc == 2
    assert "error:" in capsys.readouterr().err

    rc = main(
        [
            "xdp-adapter",
            "--rules",
            str(rules_path),
            "--rx-ring-size",
            "3",
            str(pcap_path),
        ]
    )
    assert rc == 2
    assert "power of two" in capsys.readouterr().err

    rc = main(
        [
            "xdp-adapter",
            "--rules",
            str(rules_path),
            "--chunk-size",
            "16",
            str(pcap_path),
        ]
    )
    assert rc == 2
    assert "error:" in capsys.readouterr().err

    big_pcap = tmp_path / "big.pcap"
    big_pcap.write_bytes(
        pcapgen.pcap([(1700000000, 1, b"x" * 2049)])
    )
    rc = main(["xdp-adapter", "--rules", str(rules_path), str(big_pcap)])
    assert rc == 2
    assert "UMEM chunk" in capsys.readouterr().err

    with pytest.raises(SystemExit):
        main(
            [
                "xdp-adapter",
                "--rules",
                str(rules_path),
                "--chunks",
                "0",
                str(pcap_path),
            ]
        )


def test_xdp_adapter_cli_reload_text_and_json(tmp_path, capsys):
    rules_path, pcap_path = _write_cli_fixtures(tmp_path)
    reload_path = tmp_path / "reload.yaml"
    reload_path.write_text(RELOAD_RULES, encoding="utf-8")
    common = [
        "xdp-adapter",
        "--rules",
        str(rules_path),
        "--reload",
        f"2={reload_path}",
        "--batch-size",
        "2",
        "--chunk-size",
        "2048",
        "--chunks",
        "8",
        "--rx-ring-size",
        "4",
        "--tx-ring-size",
        "4",
    ]

    rc = main([*common, "--json", str(pcap_path)])
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    document = json.loads(captured.out)
    assert [d["generation"] for d in document["decisions"]] == [
        1,
        1,
        2,
        2,
        2,
    ]
    assert [d["rule"] for d in document["decisions"]] == [
        "allow-web",
        None,
        None,
        "allow-icmp",
        None,
    ]
    assert [d["action"] for d in document["decisions"]] == [
        "pass",
        "drop",
        "pass",
        "pass",
        "drop",
    ]
    assert document["policy_generation"] == 2
    assert document["policy_reloads"] == 1
    assert document["policy_rollbacks"] == 0
    assert document["staged_policy"] == 0
    assert document["reloads"] == [
        {
            "generation": 2,
            "previous_generation": 1,
            "rule_count": 2,
            "default_action": "accept",
            "source": str(reload_path),
            "activated_at": 1,
        }
    ]
    assert document["sink"]["adapter_transmitted"] == 3
    assert document["sink"]["adapter_dropped_freed"] == 2
    assert document["sink"]["adapter_logged"] == 1
    assert document["sink"]["adapter_marked"] == 0
    assert document["kernel"]["tx_consumed"] == 3
    assert document["source"]["frames_received"] == 5

    rc = main([*common, str(pcap_path)])
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    lines = captured.out.splitlines()
    assert lines[0] == "0 pass accept allow-web generation=1"
    assert "1 drop drop - generation=1" in lines
    assert "2 pass accept - generation=2" in lines
    assert "3 pass accept allow-icmp generation=2" in lines
    assert (
        "4 drop accept - log reason=unparsed-frame generation=2" in lines
    )
    assert any(
        line.startswith(
            "Policy: generation 2 (reloads 1, rollbacks 0, staged no)"
        )
        for line in lines
    )
    assert any(
        line.startswith(
            "Adapter: 5 frames received, 3 transmitted, 2 dropped/freed"
        )
        for line in lines
    )


def test_xdp_adapter_cli_reload_multiple_in_batch(tmp_path, capsys):
    rules_path, pcap_path = _write_cli_fixtures(tmp_path)
    reload_path = tmp_path / "reload.yaml"
    reload_path.write_text(RELOAD_RULES, encoding="utf-8")
    rc = main(
        [
            "xdp-adapter",
            "--rules",
            str(rules_path),
            "--reload",
            f"0={reload_path}",
            "--reload",
            f"1={rules_path}",
            "--batch-size",
            "2",
            "--chunk-size",
            "2048",
            "--chunks",
            "8",
            "--rx-ring-size",
            "4",
            "--tx-ring-size",
            "4",
            "--json",
            str(pcap_path),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    document = json.loads(captured.out)
    assert [d["generation"] for d in document["decisions"]] == [
        3,
        3,
        3,
        3,
        3,
    ]
    assert document["policy_reloads"] == 2
    assert [event["source"] for event in document["reloads"]] == [
        str(reload_path),
        str(rules_path),
    ]
    assert [event["activated_at"] for event in document["reloads"]] == [0, 0]
    assert document["sink"]["adapter_marked"] == 1


def test_xdp_adapter_cli_reload_errors(tmp_path, capsys):
    rules_path, pcap_path = _write_cli_fixtures(tmp_path)
    reload_path = tmp_path / "reload.yaml"
    reload_path.write_text(RELOAD_RULES, encoding="utf-8")
    common = [
        "xdp-adapter",
        "--rules",
        str(rules_path),
        "--chunk-size",
        "2048",
        "--chunks",
        "8",
        "--rx-ring-size",
        "4",
        "--tx-ring-size",
        "4",
    ]

    rc = main([*common, "--reload", f"5={reload_path}", str(pcap_path)])
    captured = capsys.readouterr()
    assert rc == 2
    assert captured.out == ""
    assert "reload index 5 is out of range for 5 packets" in captured.err

    missing = tmp_path / "missing.yaml"
    rc = main([*common, "--reload", f"2={missing}", str(pcap_path)])
    captured = capsys.readouterr()
    assert rc == 1
    assert captured.out == ""
    assert "cannot read rules file" in captured.err

    bad_reload = tmp_path / "bad-reload.yaml"
    bad_reload.write_text("version: 1\n", encoding="utf-8")
    rc = main([*common, "--reload", f"2={bad_reload}", str(pcap_path)])
    captured = capsys.readouterr()
    assert rc == 2
    assert captured.out == ""
    assert "error:" in captured.err

    with pytest.raises(SystemExit):
        main([*common, "--reload", "2", str(pcap_path)])


def _sg_plan(**overrides) -> XdpSocketPlan:
    options = {
        "chunk_size": 2048,
        "chunk_count": 8,
        "rx_ring_size": 4,
        "tx_ring_size": 4,
        "bind_flags": XDP_COPY | XDP_USE_SG,
    }
    options.update(overrides)
    return XdpSocketPlan(**options)


def test_simulated_kernel_segment_bytes_validation():
    plain = _plan()
    for bad in (0, -1, 2049, True, "16", 1.5):
        with pytest.raises(ValueError, match="segment_bytes"):
            SimulatedXdpKernel(plain, [b"x" * 10], segment_bytes=bad)
    with pytest.raises(ValueError, match="XDP_USE_SG"):
        SimulatedXdpKernel(plain, [b"x" * 10], segment_bytes=16)
    sg = _sg_plan()
    kernel = SimulatedXdpKernel(sg, [b"x" * 10], segment_bytes=16)
    assert kernel.stats()["segment_bytes"] == 16
    with pytest.raises(ValueError, match="only 8"):
        SimulatedXdpKernel(sg, [b"x" * (16 * 9)], segment_bytes=16)
    with pytest.raises(ValueError, match="rx_ring_size"):
        SimulatedXdpKernel(sg, [b"x" * (16 * 5)], segment_bytes=16)


def test_simulated_kernel_multibuffer_delivery_and_tx_reassembly():
    payload = b"A" * 3000
    plan = _sg_plan()
    kernel = SimulatedXdpKernel(plan, [payload], segment_bytes=2048)
    session = execute_xdp_socket(plan, syscall=kernel)
    pump = XdpRingPump(session)
    assert pump.provide_fill(4) == 4
    frames = pump.consume_rx(1)
    assert [frame.data for frame in frames] == [payload]
    assert frames[0].segment_count == 2
    assert [segment.length for segment in frames[0].segments] == [
        2048,
        952,
    ]
    assert pump.transmit_frame(frames[0]) is True
    assert kernel.captured_tx == [payload]
    assert kernel.tx_consumed == 2
    assert kernel.completions_posted == 2
    assert pump.recycle_completions() == 2
    document = kernel.to_dict()
    assert document["segment_bytes"] == 2048
    assert document["delivered"] == 1
    assert document["rx_segments_delivered"] == 2
    assert document["segmented_frames"] == 1
    assert document["tx_segmented_frames"] == 1
    assert document["captured_tx_frames"] == 1
    assert document["captured_tx_bytes"] == len(payload)
    session.close()


def test_simulated_kernel_rejects_bad_tx_chains():
    plan = _sg_plan()
    kernel = SimulatedXdpKernel(plan)
    session = execute_xdp_socket(plan, syscall=kernel)
    pump = XdpRingPump(session)
    addr = pump.alloc_chunk()
    pump.write_chunk(addr, b"x")
    start = pump.tx.reserve(1)
    assert start is not None
    pump.tx.write_descs(
        start,
        [XdpDescriptor(addr=addr, length=1, options=XDP_PKT_CONTD)],
    )
    pump.tx.submit(1)
    with pytest.raises(ValueError, match="incomplete multi-buffer TX chain"):
        pump.kick()

    plain_plan = _plan()
    plain_kernel = SimulatedXdpKernel(plain_plan)
    plain_session = execute_xdp_socket(plain_plan, syscall=plain_kernel)
    plain_pump = XdpRingPump(plain_session)
    bad_addr = plain_pump.alloc_chunk()
    plain_pump.write_chunk(bad_addr, b"y")
    plain_start = plain_pump.tx.reserve(1)
    assert plain_start is not None
    plain_pump.tx.write_descs(
        plain_start,
        [
            XdpDescriptor(
                addr=bad_addr, length=1, options=XDP_PKT_CONTD
            )
        ],
    )
    plain_pump.tx.submit(1)
    with pytest.raises(ValueError, match="XDP_USE_SG"):
        plain_pump.kick()
    plain_session.close()
    session.close()


def test_xdp_adapter_cli_segment_bytes_matches_default(tmp_path, capsys):
    rules_path, pcap_path = _write_cli_fixtures(tmp_path)
    common = [
        "--rules",
        str(rules_path),
        "--batch-size",
        "2",
        "--chunk-size",
        "2048",
        "--chunks",
        "8",
        "--rx-ring-size",
        "4",
        "--tx-ring-size",
        "4",
        "--json",
    ]
    rc = main(["xdp-adapter", *common, str(pcap_path)])
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    default_document = json.loads(captured.out)

    prom = tmp_path / "segments.prom"
    rc = main(
        [
            "xdp-adapter",
            *common,
            "--segment-bytes",
            "16",
            "--prometheus",
            str(prom),
            str(pcap_path),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    document = json.loads(captured.out)
    assert document["decisions"] == default_document["decisions"]
    assert document["segment_bytes"] == 16

    segments = [(len(data) + 15) // 16 for data in _payloads()]
    total_rx = sum(segments)
    tx_segments = sum(segments[index] for index in (0, 2, 3))
    assert document["source"]["frames_received"] == 5
    assert document["source"]["segments_received"] == total_rx
    assert document["source"]["segmented_frames"] == 5
    assert document["source"]["in_flight"] == 0
    assert document["sink"]["adapter_transmitted"] == 3
    assert document["sink"]["adapter_dropped_freed"] == 2
    assert document["sink"]["adapter_segmented_frames"] == 5
    assert document["pump"]["use_sg"] is True
    assert document["pump"]["rx_consumed"] == total_rx
    assert document["pump"]["rx_frames"] == 5
    assert document["pump"]["rx_segmented_frames"] == 5
    assert document["pump"]["tx_submitted"] == tx_segments
    assert document["pump"]["tx_descriptors"] == tx_segments
    assert document["pump"]["tx_frames"] == 3
    assert document["pump"]["tx_segmented_frames"] == 3
    assert document["pump"]["completions_recycled"] == tx_segments
    assert document["pump"]["free_chunks"] + document["pump"]["owned_chunks"] == 8
    assert document["kernel"]["segment_bytes"] == 16
    assert document["kernel"]["delivered"] == 5
    assert document["kernel"]["rx_segments_delivered"] == total_rx
    assert document["kernel"]["segmented_frames"] == 5
    assert document["kernel"]["tx_consumed"] == tx_segments
    assert document["kernel"]["tx_segmented_frames"] == 3
    assert document["kernel"]["captured_tx_frames"] == 3
    assert document["kernel"]["completions_posted"] == tx_segments

    text = prom.read_text(encoding="utf-8")
    assert (
        'firebreak_xdp_adapter_pump_rx_segmented_frames_total'
        '{engine="cpu-live"} 5'
    ) in text
    assert (
        'firebreak_xdp_adapter_kernel_tx_segmented_frames_total'
        '{engine="cpu-live"} 3'
    ) in text
    assert (
        'firebreak_xdp_adapter_source_segments_received_total'
        f'{{engine="cpu-live"}} {total_rx}'
    ) in text
    assert (
        'firebreak_xdp_adapter_segmented_frames_total'
        '{engine="cpu-live"} 5'
    ) in text

    rc = main(
        [
            "xdp-adapter",
            "--rules",
            str(rules_path),
            "--batch-size",
            "2",
            "--chunk-size",
            "2048",
            "--chunks",
            "8",
            "--rx-ring-size",
            "4",
            "--tx-ring-size",
            "4",
            "--segment-bytes",
            "16",
            str(pcap_path),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    assert (
        "Segments: 16 bytes/chunk, 5 RX frames (5 segmented), "
        "3 TX frames (3 segmented)"
    ) in captured.out.splitlines()


def test_xdp_adapter_cli_segment_bytes_errors(tmp_path, capsys):
    rules_path, pcap_path = _write_cli_fixtures(tmp_path)
    rc = main(
        [
            "xdp-adapter",
            "--rules",
            str(rules_path),
            "--segment-bytes",
            "4096",
            str(pcap_path),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 2
    assert captured.out == ""
    assert "segment_bytes must be an integer from 1 to 2048" in captured.err
    rc = main(
        [
            "xdp-adapter",
            "--rules",
            str(rules_path),
            "--chunk-size",
            "2048",
            "--chunks",
            "2",
            "--rx-ring-size",
            "4",
            "--tx-ring-size",
            "4",
            "--segment-bytes",
            "16",
            str(pcap_path),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 2
    assert captured.out == ""
    assert "only 2" in captured.err
