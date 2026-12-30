"""Real RTX 3090 tests for the `firebreak doctor` environment self-check.

Skipped automatically when no CUDA device or toolchain is available.
"""

from __future__ import annotations

import json

import pytest

from firebreak.cli import main
from firebreak.gpu import gpu_available, gpu_device_name
from firebreak.setupcheck import FAIL, OK, run_checks

GPU_REASON = "CUDA GPU or Numba CUDA toolchain unavailable"
requires_gpu = pytest.mark.skipif(not gpu_available(), reason=GPU_REASON)


@requires_gpu
def test_doctor_probe_reports_real_device():
    report = run_checks(gpu_required=True)
    assert report.ok
    assert report.gpu_required is True
    assert not [check for check in report.checks if check.status == FAIL]
    gpu_check = report.checks[-1]
    assert gpu_check.name == "gpu"
    assert gpu_check.status == OK
    assert gpu_check.required is True
    assert gpu_check.hint is None
    device = gpu_device_name()
    assert device
    assert device in gpu_check.detail
    assert "RTX 3090" in gpu_check.detail
    assert "compute capability " in gpu_check.detail
    capability = gpu_check.detail.split("compute capability ", 1)[1].rstrip(")")
    major, minor = capability.split(".")
    assert major.isdigit() and minor.isdigit()


@requires_gpu
def test_doctor_probe_optional_gpu_still_ok():
    report = run_checks()
    assert report.ok
    gpu_check = report.checks[-1]
    assert gpu_check.status == OK
    assert gpu_check.required is False


@requires_gpu
def test_doctor_cli_json_on_gpu_host(capsys):
    assert main(["doctor", "--require-gpu", "--json"]) == 0
    document = json.loads(capsys.readouterr().out)
    assert document["ok"] is True
    assert document["gpu_required"] is True
    gpu_check = document["checks"][-1]
    assert gpu_check["name"] == "gpu"
    assert gpu_check["status"] == OK
    assert gpu_check["required"] is True
    assert "RTX 3090" in gpu_check["detail"]
    assert document["summary"]["failures"] == 0


@requires_gpu
def test_doctor_cli_text_on_gpu_host(capsys):
    assert main(["doctor", "--require-gpu"]) == 0
    out = capsys.readouterr().out
    gpu_lines = [line for line in out.splitlines() if "RTX 3090" in line]
    assert gpu_lines
    assert gpu_lines[0].startswith("[ok]")
    assert "compute capability" in gpu_lines[0]
    assert "Environment ok" in out
