"""Tests for the environment self-check and `firebreak doctor` CLI."""

from __future__ import annotations

import json

from firebreak import __version__, setupcheck
from firebreak.cli import main
from firebreak.setupcheck import (
    FAIL,
    OK,
    WARN,
    CheckResult,
    DoctorReport,
    GpuProbe,
    doctor_exit_code,
    render_report,
    run_checks,
)

ALL_VERSIONS = {
    "yaml": "6.0.1",
    "numpy": "1.26.4",
    "numba": "0.59.1",
    "pytest": "7.4.4",
}


def _patch_all(monkeypatch, *, versions=None, gpu=None, python=(3, 12), installed=None):
    table = dict(ALL_VERSIONS if versions is None else versions)
    monkeypatch.setattr(setupcheck, "python_version", lambda: python)
    monkeypatch.setattr(
        setupcheck, "installed_distribution_version", lambda: installed
    )
    monkeypatch.setattr(
        setupcheck,
        "module_version",
        lambda module_name, dist_name=None: table.get(module_name),
    )
    probe = GpuProbe(True, "NVIDIA GeForce RTX 3090", "8.6") if gpu is None else gpu
    monkeypatch.setattr(setupcheck, "probe_gpu", lambda: probe)


def test_all_checks_pass_on_gpu_host(monkeypatch):
    _patch_all(monkeypatch)
    report = run_checks()
    assert report.ok
    assert report.gpu_required is False
    assert [check.name for check in report.checks] == [
        "python",
        "firebreak",
        "host",
        "yaml",
        "numpy",
        "numba",
        "pytest",
        "gpu",
    ]
    assert all(check.status == OK for check in report.checks)
    gpu_check = report.checks[-1]
    assert "NVIDIA GeForce RTX 3090" in gpu_check.detail
    assert "compute capability 8.6" in gpu_check.detail
    text = render_report(report)
    assert "[ok]" in text
    assert "NVIDIA GeForce RTX 3090 (compute capability 8.6)" in text
    assert "Environment ok: 8 ok, 0 warning(s), 0 failure(s)" in text
    assert doctor_exit_code(report) == 0


def test_report_to_dict_shape(monkeypatch):
    _patch_all(monkeypatch)
    document = run_checks(gpu_required=True).to_dict()
    assert document["version"] == __version__
    assert document["ok"] is True
    assert document["gpu_required"] is True
    assert document["summary"] == {"ok": 8, "warnings": 0, "failures": 0}
    assert len(document["checks"]) == 8
    assert document["checks"][-1] == {
        "name": "gpu",
        "status": OK,
        "detail": "NVIDIA GeForce RTX 3090 (compute capability 8.6)",
        "required": True,
        "hint": None,
    }


def test_old_python_fails(monkeypatch):
    _patch_all(monkeypatch, python=(3, 8))
    monkeypatch.setattr(setupcheck, "MIN_PYTHON", (3, 10))
    report = run_checks()
    python_check = report.checks[0]
    assert python_check.name == "python"
    assert python_check.status == FAIL
    assert python_check.required is True
    assert python_check.hint is not None
    assert report.ok is False
    assert doctor_exit_code(report) == 1


def test_missing_required_dependency_fails(monkeypatch):
    versions = dict(ALL_VERSIONS)
    del versions["yaml"]
    _patch_all(monkeypatch, versions=versions)
    report = run_checks()
    yaml_check = next(check for check in report.checks if check.name == "yaml")
    assert yaml_check.status == FAIL
    assert yaml_check.required is True
    assert "PyYAML" in (yaml_check.hint or "")
    assert report.ok is False
    assert doctor_exit_code(report) == 1


def test_missing_optional_modules_warn_instead_of_fail(monkeypatch):
    _patch_all(
        monkeypatch,
        versions={"yaml": "6.0.1"},
        gpu=GpuProbe(False, error="no CUDA device"),
    )
    report = run_checks()
    assert report.ok is True
    by_name = {check.name: check for check in report.checks}
    for name in ("numpy", "numba", "pytest", "gpu"):
        assert by_name[name].status == WARN
        assert by_name[name].required is False
        assert by_name[name].hint is not None
    assert "CPU results only" in by_name["gpu"].detail
    assert "[warn]" in render_report(report)


def test_require_gpu_turns_missing_gpu_into_failure(monkeypatch):
    _patch_all(monkeypatch, gpu=GpuProbe(False, error="no CUDA device"))
    report = run_checks(gpu_required=True)
    assert report.ok is False
    gpu_check = report.checks[-1]
    assert gpu_check.status == FAIL
    assert gpu_check.required is True
    assert "docs/setup.md" in (gpu_check.hint or "")
    assert doctor_exit_code(report) == 1
    assert "Environment failed" in render_report(report)


def test_gpu_check_without_capability(monkeypatch):
    _patch_all(monkeypatch, gpu=GpuProbe(True, "Generic GPU", None))
    report = run_checks(gpu_required=True)
    gpu_check = report.checks[-1]
    assert gpu_check.status == OK
    assert gpu_check.detail == "Generic GPU"


def test_installed_distribution_has_no_install_hint(monkeypatch):
    _patch_all(monkeypatch, installed=__version__)
    report = run_checks()
    firebreak_check = next(c for c in report.checks if c.name == "firebreak")
    assert "installed" in firebreak_check.detail
    assert firebreak_check.hint is None


def test_source_tree_suggests_editable_install(monkeypatch):
    _patch_all(monkeypatch, installed=None)
    report = run_checks()
    firebreak_check = next(c for c in report.checks if c.name == "firebreak")
    assert "source tree" in firebreak_check.detail
    assert "pip install -e" in (firebreak_check.hint or "")


def test_doctor_cli_text_and_json(monkeypatch, capsys):
    _patch_all(monkeypatch)
    assert main(["doctor"]) == 0
    out = capsys.readouterr().out
    assert "NVIDIA GeForce RTX 3090" in out
    assert "Environment ok" in out

    assert main(["doctor", "--json", "--require-gpu"]) == 0
    document = json.loads(capsys.readouterr().out)
    assert document["ok"] is True
    assert document["gpu_required"] is True
    assert document["checks"][-1]["status"] == OK


def test_doctor_cli_exit_code_without_gpu(monkeypatch, capsys):
    _patch_all(monkeypatch, gpu=GpuProbe(False, error="no CUDA device"))
    assert main(["doctor"]) == 0
    capsys.readouterr()
    assert main(["doctor", "--require-gpu"]) == 1
    assert "Environment failed" in capsys.readouterr().out
    assert main(["doctor", "--require-gpu", "--json"]) == 1
    document = json.loads(capsys.readouterr().out)
    assert document["ok"] is False
    assert document["summary"]["failures"] == 1


def test_render_report_unknown_status_and_empty():
    report = DoctorReport(
        (
            CheckResult("weird", "bogus", "something odd", required=False),
            CheckResult("hinted", WARN, "needs setup", required=False, hint="do it"),
        ),
        gpu_required=False,
    )
    text = render_report(report)
    assert "[?]" in text
    assert "hint: do it" in text
    empty = DoctorReport((), gpu_required=False)
    assert render_report(empty) == "Environment ok: 0 ok, 0 warning(s), 0 failure(s)"
    assert doctor_exit_code(empty) == 0


def test_default_probes_run_on_this_host():
    report = run_checks()
    names = [check.name for check in report.checks]
    assert names[0] == "python"
    assert names[-1] == "gpu"
    assert "yaml" in names
    assert report.ok
    assert all(check.status in (OK, WARN) for check in report.checks)
