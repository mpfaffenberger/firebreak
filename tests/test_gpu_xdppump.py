"""Real RTX 3090 tests for the AF_XDP ring pump with GPU classification.

Drives the kernel-mapped ring pump over a simulated kernel whose ring and
UMEM memory is real ctypes memory, classifies every RX frame on the RTX 3090
through ``GpuBatchClassifier`` / ``LivePath``, and reinjects ``pass`` frames
on the TX ring or releases ``drop`` chunks. Results are compared with the
CPU reference over the same ring memory:

    python -m pytest tests/test_gpu_xdppump.py -v
"""

from __future__ import annotations

import pytest

np = pytest.importorskip("numpy")

from firebreak.gpu import gpu_device_name  # noqa: E402
from firebreak.livepath import (  # noqa: E402
    CpuBatchClassifier,
    GpuBatchClassifier,
)
from firebreak.rules import parse_rules_text  # noqa: E402
from tests.test_xdppump import (  # noqa: E402
    RULES,
    PumpBackend,
    run_live_pump,
    sample_payloads,
)

GPU_REASON = "CUDA GPU or Numba CUDA toolchain unavailable"
requires_gpu = pytest.mark.skipif(
    gpu_device_name() is None, reason=GPU_REASON
)


def _run_pump(classifier):
    payloads = sample_payloads()
    backend = PumpBackend(
        payloads,
        chunk_size=2048,
        chunk_count=8,
        rx_ring_size=4,
        tx_ring_size=4,
    )
    decisions, path = run_live_pump(backend, classifier)
    return payloads, backend, decisions, path


@requires_gpu
def test_gpu_ring_pump_matches_cpu_reference():
    device = gpu_device_name()
    assert device
    assert "RTX 3090" in device
    ruleset = parse_rules_text(RULES)
    _, cpu_backend, cpu_decisions, cpu_path = _run_pump(
        CpuBatchClassifier(ruleset)
    )
    _, gpu_backend, gpu_decisions, gpu_path = _run_pump(
        GpuBatchClassifier(parse_rules_text(RULES))
    )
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
    assert gpu_backend.captured_tx == cpu_backend.captured_tx
    assert gpu_backend.captured_tx == [
        sample_payloads()[0],
        sample_payloads()[2],
        sample_payloads()[3],
    ]
    assert gpu_backend.counters() == cpu_backend.counters()
    assert gpu_backend.counters() == {
        "fill_posted": 8,
        "rx_consumed": 5,
        "tx_submitted": 3,
        "completions_recycled": 3,
    }
    assert gpu_backend.chunk_state() == cpu_backend.chunk_state()
    assert gpu_backend.chunk_state() == {
        "free_chunks": 5,
        "owned_chunks": 3,
    }
    assert gpu_backend.pump.rx_bytes == cpu_backend.pump.rx_bytes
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
