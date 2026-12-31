"""Real RTX 3090 tests for the XDP verdict map and action shim model."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

np = pytest.importorskip("numpy")

import firebreak.gpu as gpu_module  # noqa: E402
from firebreak.cli import main  # noqa: E402
from firebreak.gpu import gpu_available  # noqa: E402
from firebreak.livepath import (  # noqa: E402
    CpuBatchClassifier,
    GpuBatchClassifier,
    LivePath,
    run_live,
)
from firebreak.pcap import RawFrame  # noqa: E402
from firebreak.rules import parse_rules_text  # noqa: E402
from firebreak.xdpaction import (  # noqa: E402
    REASON_MISMATCHED_VERDICT,
    VerdictMapSink,
    XdpAction,
    XdpActionShim,
    XdpVerdictMap,
    run_xdp_actions,
    xdp_action_metrics,
)
from tests import pcapgen  # noqa: E402

GPU_REASON = "CUDA GPU or Numba CUDA toolchain unavailable"
requires_gpu = pytest.mark.skipif(not gpu_available(), reason=GPU_REASON)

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


def _frames(count: int = 1) -> list[RawFrame]:
    base = [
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
    data = base * count
    return [_raw_frame(frame, index) for index, frame in enumerate(data)]


def _write_fixtures(tmp_path: Path):
    rules_path = tmp_path / "rules.yaml"
    rules_path.write_text(RULES, encoding="utf-8")
    pcap_path = tmp_path / "sample.pcap"
    pcap_path.write_bytes(
        pcapgen.pcap(
            [(frame.ts_sec, frame.ts_frac, frame.data) for frame in _frames()]
        )
    )
    return rules_path, pcap_path


def _run_pipeline(classifier, frames, *, batch_size, slots):
    path = LivePath(classifier, max_inflight_batches=2)
    verdict_map = XdpVerdictMap(slots)
    sink = VerdictMapSink(verdict_map)
    shim = XdpActionShim(verdict_map)
    results = run_xdp_actions(
        path,
        frames,
        batch_size=batch_size,
        verdict_map=verdict_map,
        sink=sink,
        shim=shim,
    )
    return results, xdp_action_metrics(verdict_map, sink, shim)


@requires_gpu
def test_gpu_action_shim_matches_cpu_actions():
    ruleset = parse_rules_text(RULES)
    frames = _frames(count=2)
    cpu_results, cpu_metrics = _run_pipeline(
        CpuBatchClassifier(ruleset), frames, batch_size=3, slots=16
    )
    gpu_results, gpu_metrics = _run_pipeline(
        GpuBatchClassifier(ruleset, threads_per_block=256),
        frames,
        batch_size=3,
        slots=16,
    )
    assert [r.to_dict() for r in gpu_results] == [
        r.to_dict() for r in cpu_results
    ]
    assert gpu_metrics == cpu_metrics
    assert gpu_metrics["xdp_action_applied"] == 10
    assert gpu_metrics["xdp_action_passed"] == 6
    assert gpu_metrics["xdp_action_dropped"] == 4
    assert gpu_metrics["xdp_action_fail_closed_drops"] == 0
    assert gpu_metrics["xdp_action_marked"] == 2
    assert gpu_metrics["xdp_action_logged"] == 4

    live_ref = run_live(
        LivePath(CpuBatchClassifier(ruleset)), frames, batch_size=3
    )
    assert [r.action for r in gpu_results] == [
        XdpAction.PASS if d.passed else XdpAction.DROP for d in live_ref
    ]


@requires_gpu
def test_gpu_action_shim_small_map_fails_closed():
    ruleset = parse_rules_text(RULES)
    frames = _frames()
    cpu_results, cpu_metrics = _run_pipeline(
        CpuBatchClassifier(ruleset), frames, batch_size=5, slots=2
    )
    gpu_results, gpu_metrics = _run_pipeline(
        GpuBatchClassifier(ruleset, threads_per_block=256),
        frames,
        batch_size=5,
        slots=2,
    )
    assert [r.to_dict() for r in gpu_results] == [
        r.to_dict() for r in cpu_results
    ]
    assert gpu_metrics == cpu_metrics
    mismatched = [
        r.index for r in gpu_results if r.reason == REASON_MISMATCHED_VERDICT
    ]
    assert mismatched == [0, 1, 2]
    assert all(r.dropped and r.log and not r.mark for r in gpu_results[:3])
    assert gpu_metrics["xdp_action_fail_closed_drops"] == 3
    assert gpu_metrics["xdp_action_mismatched_verdicts"] == 3


@requires_gpu
def test_gpu_xdp_apply_cli_json(tmp_path, capsys):
    rules_path, pcap_path = _write_fixtures(tmp_path)
    common = ["--rules", str(rules_path), "--batch-size", "2", "--json"]
    rc = main(["xdp-apply", "--engine", "gpu", *common, str(pcap_path)])
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    gpu_doc = json.loads(captured.out)
    assert gpu_doc["engine"] == "gpu-live"
    assert gpu_doc["gpu"] and "RTX 3090" in gpu_doc["gpu"]
    assert gpu_doc["xdp_action_applied"] == 5
    assert gpu_doc["xdp_action_passed"] == 3
    assert gpu_doc["xdp_action_dropped"] == 2
    assert gpu_doc["xdp_action_fail_closed_drops"] == 0
    assert gpu_doc["packets"] == 5
    assert gpu_doc["gpu"] == gpu_module.gpu_device_name()

    rc = main(["xdp-apply", *common, str(pcap_path)])
    cpu_doc = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert cpu_doc["engine"] == "cpu-live"
    assert cpu_doc["gpu"] is None
    assert gpu_doc["actions"] == cpu_doc["actions"]
    action_keys = [k for k in gpu_doc if k.startswith("xdp_action_")]
    for key in action_keys:
        assert gpu_doc[key] == cpu_doc[key]


@requires_gpu
def test_gpu_xdp_apply_cli_text_and_exports(tmp_path, capsys):
    rules_path, pcap_path = _write_fixtures(tmp_path)
    prometheus = tmp_path / "actions.prom"
    rc = main(
        [
            "xdp-apply",
            "--engine",
            "gpu",
            "--rules",
            str(rules_path),
            "--prometheus",
            str(prometheus),
            str(pcap_path),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    assert "RTX 3090" in captured.out
    assert "0 XDP_PASS pass" in captured.out
    assert "Verdict map: 256 slots, 5 occupied" in captured.out
    prom_text = prometheus.read_text(encoding="utf-8")
    assert (
        'firebreak_xdp_action_applied_total{engine="gpu-live"} 5'
        in prom_text
    )
    assert "RTX 3090" in prom_text
