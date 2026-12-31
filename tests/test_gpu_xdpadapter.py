"""Real RTX 3090 tests for the AF_XDP pump adapter with GPU classification.

Drives the adapter loop over the simulated-kernel ring memory, classifies every
RX frame on the RTX 3090 through ``GpuBatchClassifier`` / ``LivePath``, and
compares decisions, captured TX payloads, sink counters, and chunk state with
the CPU reference over the same ring memory:

    python -m pytest tests/test_gpu_xdpadapter.py -v
"""

from __future__ import annotations

import json

import pytest

np = pytest.importorskip("numpy")

from firebreak.gpu import gpu_device_name  # noqa: E402
from firebreak.cli import main  # noqa: E402
from firebreak.livepath import (  # noqa: E402
    CpuBatchClassifier,
    GpuBatchClassifier,
    LivePath,
)
from firebreak.rules import parse_rules_text  # noqa: E402
from firebreak.xdpaction import VerdictShimPath  # noqa: E402
from firebreak.xdpadapter import run_xdp_adapter  # noqa: E402
from tests.test_xdpadapter import (  # noqa: E402
    make_adapter,
    sample_payloads,
)
from tests.test_xdppump import RELOAD_RULES, RULES  # noqa: E402
from tests import pcapgen  # noqa: E402

GPU_REASON = "CUDA GPU or Numba CUDA toolchain unavailable"
requires_gpu = pytest.mark.skipif(
    gpu_device_name() is None, reason=GPU_REASON
)


def _run(classifier, payloads):
    source, sink, pump, kernel, _session = make_adapter(
        payloads, idle_polls=1
    )
    path = LivePath(classifier, max_inflight_batches=2)
    decisions = run_xdp_adapter(
        source, sink, path, batch_size=4, max_polls=50
    )
    return decisions, sink, pump, kernel, path, source


@requires_gpu
def test_gpu_pump_adapter_matches_cpu_reference():
    device = gpu_device_name()
    assert device
    assert "RTX 3090" in device
    payloads = sample_payloads()
    cpu = _run(CpuBatchClassifier(parse_rules_text(RULES)), payloads)
    gpu = _run(GpuBatchClassifier(parse_rules_text(RULES)), payloads)
    cpu_decisions, cpu_sink, cpu_pump, cpu_kernel, cpu_path, _ = cpu
    gpu_decisions, gpu_sink, gpu_pump, gpu_kernel, gpu_path, gpu_source = gpu
    assert [d.to_dict() for d in gpu_decisions] == [
        d.to_dict() for d in cpu_decisions
    ]
    assert [d.action for d in gpu_decisions] == [
        "pass",
        "drop",
        "pass",
        "pass",
        "drop",
    ]
    assert gpu_kernel.captured_tx == cpu_kernel.captured_tx
    assert gpu_kernel.captured_tx == [
        payloads[0],
        payloads[2],
        payloads[3],
    ]
    assert gpu_sink.metrics() == cpu_sink.metrics()
    assert gpu_sink.metrics() == {
        "adapter_transmitted": 3,
        "adapter_dropped_freed": 2,
        "adapter_tx_full_drops": 0,
        "adapter_unmatched_decisions": 0,
        "adapter_segmented_frames": 0,
        "adapter_logged": 2,
        "adapter_marked": 1,
        "adapter_verdict_map_slots": 0,
        "adapter_verdict_map_overwrites": 0,
        "adapter_verdict_published": 0,
        "adapter_verdict_invalid_decisions": 0,
        "adapter_verdict_fail_closed_drops": 0,
        "adapter_verdict_missing_verdicts": 0,
        "adapter_verdict_stale_verdicts": 0,
        "adapter_verdict_mismatched_verdicts": 0,
        "adapter_verdict_invalid_actions": 0,
    }
    assert gpu_pump.rx_consumed == cpu_pump.rx_consumed == 5
    assert gpu_pump.tx_submitted == cpu_pump.tx_submitted == 3
    assert gpu_pump.completions_recycled == cpu_pump.completions_recycled == 3
    assert gpu_pump.free_chunks == cpu_pump.free_chunks == 4
    assert gpu_pump.owned_chunks == cpu_pump.owned_chunks == 4
    assert gpu_pump.rx_bytes == cpu_pump.rx_bytes
    assert gpu_source.exhausted is True
    assert gpu_source.stats()["in_flight"] == 0
    for key in (
        "packets",
        "passed",
        "dropped",
        "logged",
        "marked",
        "unparsed_frames",
        "fault_batches",
    ):
        assert gpu_path.metrics()[key] == cpu_path.metrics()[key], key
    assert gpu_path.metrics()["passed"] == 3
    assert gpu_path.metrics()["dropped"] == 2


@requires_gpu
def test_gpu_pump_adapter_verdict_shim_matches_cpu_reference():
    device = gpu_device_name()
    assert device
    assert "RTX 3090" in device
    payloads = sample_payloads()
    ruleset = parse_rules_text(RULES)

    def run_shimmed(classifier):
        verdict_path = VerdictShimPath(slots=64)
        source, sink, pump, kernel, _session = make_adapter(
            payloads, idle_polls=1, verdict_path=verdict_path
        )
        path = LivePath(classifier, max_inflight_batches=2)
        decisions = run_xdp_adapter(
            source, sink, path, batch_size=4, max_polls=50
        )
        return decisions, sink, pump, kernel, path, source, verdict_path

    cpu = run_shimmed(CpuBatchClassifier(ruleset))
    gpu = run_shimmed(GpuBatchClassifier(ruleset))
    cpu_decisions, cpu_sink, cpu_pump, cpu_kernel, cpu_live, _, cpu_shim = cpu
    gpu_decisions, gpu_sink, gpu_pump, gpu_kernel, gpu_live, gpu_source, gpu_shim = gpu
    assert [d.to_dict() for d in gpu_decisions] == [
        d.to_dict() for d in cpu_decisions
    ]
    assert gpu_kernel.captured_tx == cpu_kernel.captured_tx
    assert gpu_kernel.captured_tx == [
        payloads[0],
        payloads[2],
        payloads[3],
    ]
    assert gpu_sink.metrics() == cpu_sink.metrics()
    metrics = gpu_sink.metrics()
    assert metrics["adapter_transmitted"] == 3
    assert metrics["adapter_dropped_freed"] == 2
    assert metrics["adapter_verdict_map_slots"] == 64
    assert metrics["adapter_verdict_published"] == 5
    assert metrics["adapter_verdict_fail_closed_drops"] == 0
    assert metrics["adapter_verdict_stale_verdicts"] == 0
    assert gpu_shim.stats() == cpu_shim.stats()
    assert gpu_pump.free_chunks == cpu_pump.free_chunks == 4
    assert gpu_pump.owned_chunks == cpu_pump.owned_chunks == 4
    assert gpu_source.in_flight == 0
    assert gpu_source.exhausted is True
    generation = gpu_live.metrics()["policy_generation"]
    assert cpu_live.metrics()["policy_generation"] == generation
    for index in range(5):
        entry = gpu_shim.verdict_map.get(index)
        assert entry is not None
        assert entry == cpu_shim.verdict_map.get(index)
        assert entry.frame == index
        assert entry.generation == generation


@requires_gpu
def test_gpu_xdp_adapter_cli_matches_cpu_reference(tmp_path, capsys):
    device = gpu_device_name()
    assert device
    assert "RTX 3090" in device
    rules_path = tmp_path / "rules.yaml"
    rules_path.write_text(RULES, encoding="utf-8")
    payloads = sample_payloads()
    pcap_path = tmp_path / "sample.pcap"
    pcap_path.write_bytes(
        pcapgen.pcap(
            [
                (1700000000, index + 1, payload)
                for index, payload in enumerate(payloads)
            ]
        )
    )
    common = [
        "--rules",
        str(rules_path),
        "--batch-size",
        "4",
        "--chunks",
        "8",
        "--rx-ring-size",
        "4",
        "--tx-ring-size",
        "4",
        "--json",
        str(pcap_path),
    ]
    rc = main(["xdp-adapter", "--engine", "cpu", *common])
    cpu_doc = json.loads(capsys.readouterr().out)
    assert rc == 0
    rc = main(["xdp-adapter", "--engine", "gpu", *common])
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    gpu_doc = json.loads(captured.out)
    assert gpu_doc["engine"] == "gpu-live"
    assert gpu_doc["gpu"] == device
    assert gpu_doc["decisions"] == cpu_doc["decisions"]
    assert [d["action"] for d in gpu_doc["decisions"]] == [
        "pass",
        "drop",
        "pass",
        "pass",
        "drop",
    ]
    for key in (
        "packets",
        "passed",
        "dropped",
        "logged",
        "marked",
        "unparsed_frames",
        "fault_batches",
    ):
        assert gpu_doc[key] == cpu_doc[key], key
    assert gpu_doc["sink"] == cpu_doc["sink"]
    assert gpu_doc["source"] == cpu_doc["source"]
    for key in (
        "delivered",
        "tx_consumed",
        "completions_posted",
        "captured_tx_frames",
        "captured_tx_bytes",
        "closed",
    ):
        assert gpu_doc["kernel"][key] == cpu_doc["kernel"][key], key
    assert gpu_doc["pump"]["rx_consumed"] == cpu_doc["pump"]["rx_consumed"] == 5
    assert gpu_doc["pump"]["tx_submitted"] == cpu_doc["pump"]["tx_submitted"] == 3
    assert gpu_doc["pump"]["completions_recycled"] == 3
    assert gpu_doc["pump"]["chunks_freed"] == 2
    assert gpu_doc["closed"] is True


@requires_gpu
def test_gpu_pump_adapter_reload_matches_cpu_reference():
    device = gpu_device_name()
    assert device
    assert "RTX 3090" in device
    payloads = sample_payloads()
    first_rules = parse_rules_text(RULES)
    reload_rules = parse_rules_text(RELOAD_RULES)

    def run_reloaded(classifier):
        verdict_path = VerdictShimPath(slots=64)
        source, sink, pump, kernel, _session = make_adapter(
            payloads, idle_polls=1, verdict_path=verdict_path
        )
        path = LivePath(classifier, max_inflight_batches=2)
        decisions = run_xdp_adapter(
            source,
            sink,
            path,
            batch_size=2,
            max_polls=50,
            reloads=[(2, reload_rules, "reload.yaml")],
        )
        return decisions, sink, pump, kernel, path, source, verdict_path

    cpu = run_reloaded(CpuBatchClassifier(first_rules))
    gpu = run_reloaded(GpuBatchClassifier(first_rules))
    cpu_decisions, cpu_sink, cpu_pump, cpu_kernel, cpu_live, _, cpu_shim = cpu
    (
        gpu_decisions,
        gpu_sink,
        gpu_pump,
        gpu_kernel,
        gpu_live,
        gpu_source,
        gpu_shim,
    ) = gpu

    assert [d.to_dict() for d in gpu_decisions] == [
        d.to_dict() for d in cpu_decisions
    ]
    assert [d.generation for d in gpu_decisions] == [1, 1, 2, 2, 2]
    assert gpu_kernel.captured_tx == cpu_kernel.captured_tx
    assert gpu_kernel.captured_tx == [
        payloads[0],
        payloads[2],
        payloads[3],
    ]
    assert gpu_sink.metrics() == cpu_sink.metrics()
    metrics = gpu_sink.metrics()
    assert metrics["adapter_verdict_map_slots"] == 64
    assert metrics["adapter_verdict_published"] == 5
    assert metrics["adapter_verdict_fail_closed_drops"] == 0
    assert metrics["adapter_verdict_stale_verdicts"] == 0
    assert metrics["adapter_transmitted"] == 3
    assert metrics["adapter_dropped_freed"] == 2
    assert metrics["adapter_logged"] == 1
    assert metrics["adapter_marked"] == 0
    assert gpu_shim.stats() == cpu_shim.stats()
    assert gpu_pump.free_chunks == cpu_pump.free_chunks == 4
    assert gpu_pump.owned_chunks == cpu_pump.owned_chunks == 4
    assert gpu_source.in_flight == 0
    assert gpu_source.exhausted is True
    cpu_metrics = cpu_live.metrics()
    gpu_metrics = gpu_live.metrics()
    assert gpu_metrics["policy_generation"] == 2
    assert cpu_metrics["policy_generation"] == 2
    assert gpu_metrics["policy_reloads"] == 1
    assert cpu_metrics["policy_reloads"] == 1
    assert gpu_metrics["reloads"] == cpu_metrics["reloads"]
    assert gpu_metrics["reloads"] == [
        {
            "generation": 2,
            "previous_generation": 1,
            "rule_count": 2,
            "default_action": "accept",
            "source": "reload.yaml",
            "activated_at": 1,
        }
    ]
    for index, decision in enumerate(gpu_decisions):
        entry = gpu_shim.verdict_map.get(index)
        assert entry is not None
        assert entry == cpu_shim.verdict_map.get(index)
        assert entry.frame == index
        assert entry.generation == decision.generation


@requires_gpu
def test_gpu_xdp_adapter_cli_reload_matches_cpu_reference(tmp_path, capsys):
    device = gpu_device_name()
    assert device
    assert "RTX 3090" in device
    rules_path = tmp_path / "rules.yaml"
    rules_path.write_text(RULES, encoding="utf-8")
    reload_path = tmp_path / "reload.yaml"
    reload_path.write_text(RELOAD_RULES, encoding="utf-8")
    payloads = sample_payloads()
    pcap_path = tmp_path / "sample.pcap"
    pcap_path.write_bytes(
        pcapgen.pcap(
            [
                (1700000000, index + 1, payload)
                for index, payload in enumerate(payloads)
            ]
        )
    )
    common = [
        "--rules",
        str(rules_path),
        "--reload",
        f"2={reload_path}",
        "--batch-size",
        "2",
        "--chunks",
        "8",
        "--rx-ring-size",
        "4",
        "--tx-ring-size",
        "4",
        "--verdict-map-slots",
        "64",
        "--json",
        str(pcap_path),
    ]
    rc = main(["xdp-adapter", "--engine", "cpu", *common])
    cpu_captured = capsys.readouterr()
    assert rc == 0
    assert cpu_captured.err == ""
    cpu_doc = json.loads(cpu_captured.out)
    rc = main(["xdp-adapter", "--engine", "gpu", *common])
    gpu_captured = capsys.readouterr()
    assert rc == 0
    assert gpu_captured.err == ""
    gpu_doc = json.loads(gpu_captured.out)
    assert gpu_doc["engine"] == "gpu-live"
    assert gpu_doc["gpu"] == device
    assert gpu_doc["decisions"] == cpu_doc["decisions"]
    assert [d["generation"] for d in gpu_doc["decisions"]] == [
        1,
        1,
        2,
        2,
        2,
    ]
    assert gpu_doc["reloads"] == cpu_doc["reloads"]
    assert gpu_doc["policy_generation"] == 2
    assert cpu_doc["policy_generation"] == 2
    assert gpu_doc["policy_reloads"] == 1
    assert cpu_doc["policy_reloads"] == 1
    assert gpu_doc["sink"] == cpu_doc["sink"]
    assert gpu_doc["sink"]["adapter_verdict_published"] == 5
    assert gpu_doc["sink"]["adapter_verdict_stale_verdicts"] == 0
    assert gpu_doc["sink"]["adapter_transmitted"] == 3
    assert gpu_doc["source"] == cpu_doc["source"]
    for key in (
        "delivered",
        "tx_consumed",
        "completions_posted",
        "captured_tx_frames",
        "captured_tx_bytes",
        "closed",
    ):
        assert gpu_doc["kernel"][key] == cpu_doc["kernel"][key], key
    assert gpu_doc["closed"] is True


@requires_gpu
def test_gpu_pump_adapter_multibuffer_matches_cpu_reference():
    device = gpu_device_name()
    assert device
    assert "RTX 3090" in device
    payloads = sample_payloads()
    ruleset = parse_rules_text(RULES)

    def run_multibuffer(classifier):
        source, sink, pump, kernel, _session = make_adapter(
            payloads, idle_polls=1, segment_bytes=16
        )
        path = LivePath(classifier, max_inflight_batches=2)
        decisions = run_xdp_adapter(
            source, sink, path, batch_size=4, max_polls=50
        )
        return decisions, sink, pump, kernel, path, source

    cpu = run_multibuffer(CpuBatchClassifier(ruleset))
    gpu = run_multibuffer(GpuBatchClassifier(ruleset))
    cpu_decisions, cpu_sink, cpu_pump, cpu_kernel, cpu_path, _ = cpu
    (
        gpu_decisions,
        gpu_sink,
        gpu_pump,
        gpu_kernel,
        gpu_path,
        gpu_source,
    ) = gpu
    assert [d.to_dict() for d in gpu_decisions] == [
        d.to_dict() for d in cpu_decisions
    ]
    assert [d.action for d in gpu_decisions] == [
        "pass",
        "drop",
        "pass",
        "pass",
        "drop",
    ]
    assert gpu_kernel.captured_tx == cpu_kernel.captured_tx == [
        payloads[0],
        payloads[2],
        payloads[3],
    ]
    assert gpu_sink.metrics() == cpu_sink.metrics()
    assert gpu_sink.metrics()["adapter_transmitted"] == 3
    assert gpu_sink.metrics()["adapter_dropped_freed"] == 2
    assert gpu_sink.metrics()["adapter_segmented_frames"] == 5
    segments = [(len(payload) + 15) // 16 for payload in payloads]
    total_rx = sum(segments)
    tx_segments = sum(segments[index] for index in (0, 2, 3))
    assert gpu_pump.use_sg is True and cpu_pump.use_sg is True
    assert gpu_pump.rx_consumed == cpu_pump.rx_consumed == total_rx
    assert gpu_pump.rx_frames == cpu_pump.rx_frames == 5
    assert (
        gpu_pump.rx_segmented_frames
        == cpu_pump.rx_segmented_frames
        == 5
    )
    assert gpu_pump.tx_submitted == cpu_pump.tx_submitted == tx_segments
    assert gpu_pump.tx_frames == cpu_pump.tx_frames == 3
    assert (
        gpu_pump.tx_segmented_frames
        == cpu_pump.tx_segmented_frames
        == 3
    )
    assert (
        gpu_pump.completions_recycled
        == cpu_pump.completions_recycled
        == tx_segments
    )
    assert gpu_pump.free_chunks == cpu_pump.free_chunks == 4
    assert gpu_pump.owned_chunks == cpu_pump.owned_chunks == 4
    assert gpu_kernel.segmented_frames == cpu_kernel.segmented_frames == 5
    assert gpu_kernel.rx_segments_delivered == total_rx
    assert gpu_kernel.tx_consumed == tx_segments
    assert gpu_kernel.tx_segmented_frames == 3
    assert gpu_kernel.completions_posted == tx_segments
    assert gpu_source.exhausted is True
    assert gpu_source.in_flight == 0
    assert gpu_source.stats()["segments_received"] == total_rx
    assert gpu_source.stats()["segmented_frames"] == 5
    for key in (
        "packets",
        "passed",
        "dropped",
        "logged",
        "marked",
        "unparsed_frames",
        "fault_batches",
    ):
        assert gpu_path.metrics()[key] == cpu_path.metrics()[key], key
    assert gpu_path.metrics()["passed"] == 3
    assert gpu_path.metrics()["dropped"] == 2


@requires_gpu
def test_gpu_xdp_adapter_cli_multibuffer_matches_cpu_reference(
    tmp_path, capsys
):
    device = gpu_device_name()
    assert device
    assert "RTX 3090" in device
    rules_path = tmp_path / "rules.yaml"
    rules_path.write_text(RULES, encoding="utf-8")
    payloads = sample_payloads()
    pcap_path = tmp_path / "sample.pcap"
    pcap_path.write_bytes(
        pcapgen.pcap(
            [
                (1700000000, index + 1, payload)
                for index, payload in enumerate(payloads)
            ]
        )
    )
    common = [
        "--rules",
        str(rules_path),
        "--batch-size",
        "4",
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
        "--json",
        str(pcap_path),
    ]
    rc = main(["xdp-adapter", "--engine", "cpu", *common])
    cpu_captured = capsys.readouterr()
    assert rc == 0
    assert cpu_captured.err == ""
    cpu_doc = json.loads(cpu_captured.out)
    rc = main(["xdp-adapter", "--engine", "gpu", *common])
    gpu_captured = capsys.readouterr()
    assert rc == 0
    assert gpu_captured.err == ""
    gpu_doc = json.loads(gpu_captured.out)
    assert gpu_doc["engine"] == "gpu-live"
    assert gpu_doc["gpu"] == device
    assert gpu_doc["decisions"] == cpu_doc["decisions"]
    assert gpu_doc["segment_bytes"] == 16
    assert gpu_doc["source"] == cpu_doc["source"]
    assert gpu_doc["sink"] == cpu_doc["sink"]
    segments = [(len(payload) + 15) // 16 for payload in payloads]
    total_rx = sum(segments)
    tx_segments = sum(segments[index] for index in (0, 2, 3))
    assert gpu_doc["pump"]["rx_consumed"] == total_rx
    assert gpu_doc["pump"]["rx_frames"] == 5
    assert gpu_doc["pump"]["rx_segmented_frames"] == 5
    assert gpu_doc["pump"]["tx_submitted"] == tx_segments
    assert gpu_doc["pump"]["tx_frames"] == 3
    assert gpu_doc["pump"]["tx_segmented_frames"] == 3
    assert gpu_doc["kernel"]["segmented_frames"] == 5
    assert gpu_doc["kernel"]["tx_segmented_frames"] == 3
    assert gpu_doc["kernel"]["rx_segments_delivered"] == total_rx
    assert gpu_doc["kernel"]["tx_consumed"] == tx_segments
    assert gpu_doc["sink"]["adapter_segmented_frames"] == 5
    for key in ("pump", "source", "sink"):
        for field, value in cpu_doc[key].items():
            assert gpu_doc[key][field] == value, f"{key}.{field}"
    for key in (
        "delivered",
        "rx_segments_delivered",
        "segmented_frames",
        "tx_consumed",
        "tx_segmented_frames",
        "completions_posted",
    ):
        assert gpu_doc["kernel"][key] == cpu_doc["kernel"][key], key
    assert gpu_doc["closed"] is True
