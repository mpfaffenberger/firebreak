"""Environment and packaging self-check for Firebreak hosts (Phase 5).

``firebreak doctor`` reports whether the current machine can run the CPU
reference path, the optional GPU path, and the test suite. It checks the
Python version, the ``firebreak`` package location, the required dependency
(PyYAML), the optional ``dev``/``gpu`` extras (pytest, NumPy, Numba), and
the Numba CUDA device stack (availability, device name, compute capability).

Exact checks, output, and exit codes are in docs/setup.md.
"""

from __future__ import annotations

import importlib
import importlib.metadata
import platform
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import __version__

MIN_PYTHON = (3, 10)

OK = "ok"
WARN = "warn"
FAIL = "fail"
STATUSES = (OK, WARN, FAIL)

# (import name, distribution name) for the hard runtime dependency.
REQUIRED_MODULES: tuple[tuple[str, str], ...] = (("yaml", "PyYAML"),)

# (import name, distribution name, extra, setup hint) for optional extras.
OPTIONAL_MODULES: tuple[tuple[str, str, str, str], ...] = (
    ("numpy", "numpy", "gpu", "pip install -e \".[gpu]\""),
    ("numba", "numba", "gpu", "pip install -e \".[gpu]\""),
    ("pytest", "pytest", "dev", "pip install -e \".[dev]\""),
)

GPU_SETUP_HINT = (
    "install the gpu extra (pip install -e \".[gpu]\") and the Numba CUDA "
    "libraries (conda install -y -c nvidia cuda-nvvm=12.6.85 "
    "cuda-cudart=12.6.77); see docs/setup.md"
)

INSTALL_HINT = "optional: pip install -e \".[dev]\" for the firebreak console script"


@dataclass(frozen=True)
class CheckResult:
    """Outcome of one environment check."""

    name: str
    status: str
    detail: str
    required: bool
    hint: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "status": self.status,
            "detail": self.detail,
            "required": self.required,
            "hint": self.hint,
        }


@dataclass(frozen=True)
class GpuProbe:
    """Result of probing the Numba CUDA device stack."""

    available: bool
    device: str | None = None
    compute_capability: str | None = None
    error: str | None = None


@dataclass(frozen=True)
class DoctorReport:
    """Ordered check results plus the overall environment verdict."""

    checks: tuple[CheckResult, ...]
    gpu_required: bool = False

    @property
    def ok(self) -> bool:
        return not any(check.status == FAIL for check in self.checks)

    @property
    def failures(self) -> tuple[CheckResult, ...]:
        return tuple(c for c in self.checks if c.status == FAIL)

    @property
    def warnings(self) -> tuple[CheckResult, ...]:
        return tuple(c for c in self.checks if c.status == WARN)

    @property
    def passed(self) -> tuple[CheckResult, ...]:
        return tuple(c for c in self.checks if c.status == OK)

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": __version__,
            "ok": self.ok,
            "gpu_required": self.gpu_required,
            "summary": {
                "ok": len(self.passed),
                "warnings": len(self.warnings),
                "failures": len(self.failures),
            },
            "checks": [check.to_dict() for check in self.checks],
        }


def module_version(module_name: str, dist_name: str | None = None) -> str | None:
    """Return the version of an installed module, or None when missing."""

    try:
        module = importlib.import_module(module_name)
    except Exception:
        return None
    version = getattr(module, "__version__", None)
    if isinstance(version, tuple):
        version = ".".join(str(part) for part in version)
    if version is None:
        try:
            version = importlib.metadata.version(dist_name or module_name)
        except Exception:
            version = None
    return str(version) if version else "unknown"


def python_version() -> tuple[int, int]:
    """Return the running Python major/minor version."""

    return (sys.version_info[0], sys.version_info[1])


def installed_distribution_version() -> str | None:
    """Return the installed firebreak distribution version, if any."""

    try:
        return importlib.metadata.version("firebreak")
    except importlib.metadata.PackageNotFoundError:
        return None
    except Exception:
        return None


def probe_gpu() -> GpuProbe:
    """Probe Numba CUDA availability and, if usable, device identity."""

    try:
        from .gpu import gpu_available, gpu_device_name
    except Exception as exc:
        return GpuProbe(available=False, error=f"GPU dependencies unavailable: {exc}")
    try:
        if not gpu_available():
            return GpuProbe(
                available=False,
                error="no CUDA device or Numba CUDA toolchain found",
            )
    except Exception as exc:
        return GpuProbe(available=False, error=str(exc))
    device = gpu_device_name()
    capability: str | None = None
    try:
        from numba import cuda

        cap = cuda.get_current_device().compute_capability
        capability = f"{int(cap[0])}.{int(cap[1])}"
    except Exception:
        capability = None
    return GpuProbe(available=True, device=device, compute_capability=capability)


def _python_check() -> CheckResult:
    major, minor = python_version()
    detail = f"{platform.python_version()} (requires >= {MIN_PYTHON[0]}.{MIN_PYTHON[1]})"
    if (major, minor) >= MIN_PYTHON:
        return CheckResult("python", OK, detail, required=True)
    return CheckResult(
        "python",
        FAIL,
        detail,
        required=True,
        hint="install Python "
        f"{MIN_PYTHON[0]}.{MIN_PYTHON[1]} or newer, then reinstall firebreak",
    )


def _firebreak_check() -> CheckResult:
    root = Path(__file__).resolve().parent.parent
    dist_version = installed_distribution_version()
    if dist_version is not None:
        detail = f"{__version__} installed ({root})"
        return CheckResult("firebreak", OK, detail, required=True)
    detail = f"{__version__} from source tree ({root})"
    return CheckResult("firebreak", OK, detail, required=True, hint=INSTALL_HINT)


def _host_check() -> CheckResult:
    detail = f"{platform.system()} {platform.release()} ({platform.machine()})"
    return CheckResult("host", OK, detail, required=False)


def _module_check(
    module_name: str,
    dist_name: str,
    *,
    required: bool,
    hint: str | None = None,
    extra: str | None = None,
) -> CheckResult:
    version = module_version(module_name, dist_name)
    if version is not None:
        detail = version if extra is None else f"{version} ({extra} extra)"
        return CheckResult(module_name, OK, detail, required=required)
    label = f"{dist_name} not installed"
    if extra is not None:
        label += f" ({extra} extra)"
    if required:
        return CheckResult(module_name, FAIL, label, required=True, hint=hint)
    return CheckResult(module_name, WARN, label, required=False, hint=hint)


def _gpu_check(gpu_required: bool) -> CheckResult:
    probe = probe_gpu()
    if probe.available:
        detail = probe.device or "CUDA device"
        if probe.compute_capability:
            detail += f" (compute capability {probe.compute_capability})"
        return CheckResult("gpu", OK, detail, required=gpu_required)
    detail = probe.error or "CUDA GPU unavailable"
    if gpu_required:
        return CheckResult(
            "gpu", FAIL, detail, required=True, hint=GPU_SETUP_HINT
        )
    return CheckResult(
        "gpu", WARN, f"{detail}; CPU results only", required=False, hint=GPU_SETUP_HINT
    )


def run_checks(*, gpu_required: bool = False) -> DoctorReport:
    """Run every environment check and return the ordered report."""

    checks: list[CheckResult] = [
        _python_check(),
        _firebreak_check(),
        _host_check(),
    ]
    for module_name, dist_name in REQUIRED_MODULES:
        checks.append(
            _module_check(
                module_name,
                dist_name,
                required=True,
                hint=(
                    "PyYAML is a runtime dependency: pip install -e \".\""
                    if module_name == "yaml"
                    else None
                ),
            )
        )
    for module_name, dist_name, extra, hint in OPTIONAL_MODULES:
        checks.append(
            _module_check(
                module_name,
                dist_name,
                required=False,
                hint=hint,
                extra=extra,
            )
        )
    checks.append(_gpu_check(gpu_required))
    return DoctorReport(tuple(checks), gpu_required=gpu_required)


_TAGS = {OK: "[ok]", WARN: "[warn]", FAIL: "[fail]"}


def render_report(report: DoctorReport) -> str:
    """Render a doctor report as plain text, one line per check."""

    width = max((len(check.name) for check in report.checks), default=0)
    lines: list[str] = []
    for check in report.checks:
        tag = _TAGS.get(check.status, "[?]")
        lines.append(f"{tag:<6} {check.name:<{width}}  {check.detail}")
        if check.hint:
            lines.append(f"{'':<6} {'':<{width}}  hint: {check.hint}")
    passed = len(report.passed)
    warnings = len(report.warnings)
    failures = len(report.failures)
    verdict = "ok" if report.ok else "failed"
    lines.append(
        f"Environment {verdict}: {passed} ok, {warnings} warning(s), "
        f"{failures} failure(s)"
    )
    return "\n".join(lines)


def doctor_exit_code(report: DoctorReport) -> int:
    """Return the CLI exit code for a report (0 pass, 1 failure)."""

    return 0 if report.ok else 1
