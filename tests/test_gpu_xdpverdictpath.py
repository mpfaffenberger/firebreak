"""Real RTX 3090 tests for the program-backed AF_XDP verdict path.

Drives the adapter loop with ``ProgramVerdictPath`` over the loaded eBPF
verdict program and its simulated bpf() map, classifies every RX frame on
the RTX 3090 through ``GpuBatchClassifier`` / ``LivePath``, and compares
decisions, captured TX payloads, sink and program counters, verdict-map
entries, and chunk state with the CPU reference:

    python -m pytest tests/test_gpu_xdpverdictpath.py -v
"""

from __future__ import annotations

import json

import pytest

np = pytest.importorskip("numpy")

from firebreak.bpfsim import SimulatedBpfKernel  # noqa: E402
from firebreak.cli import main  # noqa: E402
from firebreak.gpu import gpu_device_name  # noqa: E402
from firebreak.livepath import (  # noqa: E402
    CpuBatchClassifier,
    GpuBatchClassifier,
    LivePath,
)
from firebreak.rules import parse_rules_text  # noqa: E402
from firebreak.xdpaction import XdpAction  # noqa: E402
from firebreak.xdpadapter import run_xdp_adapter  # noqa: E402
from firebreak.xdpload import (  # noqa: E402
    ProgramVerdictPath,
    load_xdp_program,
)
from tests import pcapgen  # noqa: E402
from tests.test_xdpadapter import make_adapter, sample_payloads  # noqa: E402
from tests.test_xdppump import RELOAD_RULES, RULES  # noqa: E402

GPU_REASON = "CUDA GPU or Numba CUDA toolchain unavailable"
requires_gpu = pytest.mark.skipif(
    gpu_device_name() is None, reason=GPU_REASON
)


def _run_program(classifier, payloads):
    bpf_kernel = SimulatedBpfKernel()
    program_session = load_xdp_program(
        ifindex=1,
        map_slots=64,
        generation=1,
        syscall=bpf_kernel,
        close_fd=bpf_kernel.close_fd,
    )
    program_path = ProgramVerdictPath(program_session)
    source, sink, pump, kernel, _xdp_session = make_adapter(
        payloads, idle_polls=1, verdict_path=program_path
    )
    path = LivePath(classifier, max_inflight_batches=2)
    decisions = run_xdp_adapter(
        source, sink, path, batch_size=4, max_polls=50
    )
    return {
        "decisions": decisions,
        "sink": sink,
        "pump": pump,
        "kernel": kernel,
        "live": path,
        "source": source,
        "program_path": program_path,
        "program_session": program_session,
        "bpf_kernel": bpf_kernel,
    }


@requires_gpu
def test_gpu_program_verdict_path_matches_cpu_reference():
    device = gpu_device_name()
    assert device
    assert "RTX 3090" in device
    payloads = sample_payloads()
    ruleset = parse_rules_text(RULES)
    cpu = _run_program(CpuBatchClassifier(ruleset), payloads)
    gpu = _run_program(GpuBatchClassifier(ruleset), payloads)
    assert [d.to_dict() for d in gpu["decisions"]] == [
        d.to_dict() for d in cpu["decisions"]
    ]
    assert [d.action for d in gpu["decisions"]] == [
        "pass",
        "drop",
        "pass",
        "pass",
        "drop",
    ]
    assert gpu["kernel"].captured_tx == cpu["kernel"].captured_tx
    assert gpu["kernel"].captured_tx == [
        payloads[0],
        payloads[2],
        payloads[3],
    ]
    assert gpu["sink"].metrics() == cpu["sink"].metrics()
    metrics = gpu["sink"].metrics()
    assert metrics["adapter_transmitted"] == 3
    assert metrics["adapter_dropped_freed"] == 2
    assert metrics["adapter_logged"] == 2
    assert metrics["adapter_marked"] == 1
    assert metrics["adapter_verdict_map_slots"] == 64
    assert metrics["adapter_verdict_published"] == 5
    assert metrics["adapter_verdict_fail_closed_drops"] == 0
    assert metrics["adapter_verdict_stale_verdicts"] == 0
    gpu_program = gpu["program_path"]
    cpu_program = cpu["program_path"]
    assert gpu_program.stats() == cpu_program.stats()
    assert gpu_program.stats()["published"] == 5
    assert gpu_program.stats()["fail_closed_drops"] == 0
    assert gpu_program.passed == 3
    assert gpu_program.verdict_drops == 2
    assert gpu_program.logged == 2
    assert gpu_program.marked == 1
    assert gpu_program.fail_closed_drops == 0
    assert gpu_program.stale_verdicts == 0
    assert gpu_program.map_overwrites == 0
    for index, item in enumerate(gpu["decisions"]):
        gpu_entry = gpu["program_session"].lookup(index)
        cpu_entry = cpu["program_session"].lookup(index)
        assert gpu_entry is not None and gpu_entry == cpu_entry
        assert gpu_entry.frame == index
        assert gpu_entry.generation == item.generation == 1
        expected = (
            int(XdpAction.PASS)
            if item.action == "pass"
            else int(XdpAction.DROP)
        )
        assert gpu_entry.action == expected
    assert gpu["pump"].rx_consumed == cpu["pump"].rx_consumed == 5
    assert gpu["pump"].tx_submitted == cpu["pump"].tx_submitted == 3
    assert gpu["pump"].free_chunks == cpu["pump"].free_chunks == 4
    assert gpu["pump"].owned_chunks == cpu["pump"].owned_chunks == 4
    assert gpu["source"].in_flight == 0
    assert gpu["source"].exhausted is True
    for key in (
        "packets",
        "passed",
        "dropped",
        "logged",
        "marked",
        "unparsed_frames",
        "fault_batches",
    ):
        assert gpu["live"].metrics()[key] == cpu["live"].metrics()[key], key
    assert gpu["program_session"].close() == [102, 101, 100]
    assert cpu["program_session"].close() == [102, 101, 100]
    assert gpu["bpf_kernel"].stats()["open_fds"] == 0
    assert cpu["bpf_kernel"].stats()["open_fds"] == 0
    assert gpu_program.closed is True


@requires_gpu
def test_gpu_xdp_adapter_cli_verdict_program_matches_cpu(tmp_path, capsys):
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
        "--verdict-program",
        "--verdict-map-slots",
        "64",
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
    assert gpu_doc["sink"]["adapter_verdict_map_slots"] == 64
    assert gpu_doc["sink"]["adapter_verdict_published"] == 5
    assert gpu_doc["sink"]["adapter_verdict_fail_closed_drops"] == 0
    assert gpu_doc["source"] == cpu_doc["source"]
    assert gpu_doc["pump"]["rx_consumed"] == 5
    assert gpu_doc["pump"]["tx_submitted"] == 3
    assert gpu_doc["closed"] is True
    gpu_program = gpu_doc["verdict_program"]
    cpu_program = cpu_doc["verdict_program"]
    assert gpu_program["generation"] == cpu_program["generation"] == 1
    assert gpu_program["closed"] is True
    assert gpu_program["program"]["map_slots"] == 64
    assert gpu_program["program"]["insn_count"] == 23
    assert gpu_program["bpf_kernel"]["calls"] == 13
    assert gpu_program["bpf_kernel"]["maps"] == 1
    assert gpu_program["bpf_kernel"]["programs"] == 1
    assert gpu_program["bpf_kernel"]["links"] == 1
    assert gpu_program["bpf_kernel"]["closed_fds"] == 3
    assert gpu_program["bpf_kernel"]["open_fds"] == 0
    assert gpu_program["bpf_kernel"]["failed_calls"] == 0

    rc = main(["xdp-adapter", "--engine", "gpu", *common[:-2], str(pcap_path)])
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    lines = captured.out.splitlines()
    assert any(
        line.startswith(
            "Verdict program: 64 slots (slot mask 0x3f), generation 1"
        )
        for line in lines
    )
    assert any(
        line.endswith("5 published, 0 fail-closed, closed yes")
        for line in lines
    )


@requires_gpu
def test_gpu_xdp_adapter_cli_verdict_program_reload_matches_cpu(
    tmp_path, capsys
):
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
        "--batch-size",
        "2",
        "--chunks",
        "8",
        "--rx-ring-size",
        "4",
        "--tx-ring-size",
        "4",
        "--reload",
        f"2={reload_path}",
        "--verdict-program",
        "--verdict-map-slots",
        "64",
        "--json",
        str(pcap_path),
    ]
    rc = main(["xdp-adapter", "--engine", "cpu", *common])
    captured = capsys.readouterr()
    assert rc == 0
    cpu_doc = json.loads(captured.out)
    rc = main(["xdp-adapter", "--engine", "gpu", *common])
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    gpu_doc = json.loads(captured.out)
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
    assert gpu_doc["sink"]["adapter_transmitted"] == 3
    assert gpu_doc["sink"]["adapter_dropped_freed"] == 2
    assert gpu_doc["sink"]["adapter_verdict_published"] == 5
    assert gpu_doc["sink"]["adapter_verdict_fail_closed_drops"] == 0
    assert gpu_doc["sink"]["adapter_verdict_stale_verdicts"] == 0
    gpu_program = gpu_doc["verdict_program"]
    cpu_program = cpu_doc["verdict_program"]
    # The "load" block contains per-process instruction buffer addresses.
    gpu_stable = {
        key: value
        for key, value in gpu_program.items()
        if key != "load"
    }
    cpu_stable = {
        key: value
        for key, value in cpu_program.items()
        if key != "load"
    }
    assert gpu_stable == cpu_stable
    assert gpu_program["generation"] == 2
    assert gpu_program["reloads"] == 1
    assert gpu_program["load_failures"] == 0
    assert gpu_program["closed"] is True
    assert [entry["generation"] for entry in gpu_program["generations"]] == [
        1,
        2,
    ]
    assert [entry["closed"] for entry in gpu_program["generations"]] == [
        True,
        True,
    ]
    bpf = gpu_program["bpf_kernel"]
    assert bpf["maps"] == 2
    assert bpf["programs"] == 2
    assert bpf["links"] == 2
    assert bpf["closed_fds"] == 6
    assert bpf["open_fds"] == 0
    assert bpf["calls"] == 16
