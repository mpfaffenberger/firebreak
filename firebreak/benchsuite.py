"""Benchmark suite regression checks (Phase 5).

A suite manifest pairs baseline and candidate benchmark reports produced by
``firebreak bench --json`` (CPU reference) or ``firebreak gpu-bench --json``
(GPU classifier) and applies regression thresholds to each pair.  See
docs/bench-suite.md for the manifest format, thresholds and CLI behavior.
"""

from __future__ import annotations

import json
import math
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

import yaml

SUITE_VERSION = 1
DEFAULT_MAX_THROUGHPUT_REGRESSION = 0.10
DEFAULT_MAX_LATENCY_REGRESSION = 0.10
TOP_LEVEL_KEYS = {"version", "name", "description", "defaults", "checks"}
THRESHOLD_KEYS = (
    "max_throughput_regression",
    "max_latency_regression",
    "min_packets_per_second",
)
CHECK_KEYS = set(THRESHOLD_KEYS) | {"name", "baseline", "candidate", "batch_size"}
ENGINES = ("cpu-reference", "gpu-classifier")

_EPSILON = 1e-12


class BenchSuiteError(ValueError):
    """Raised when a benchmark suite manifest or report is invalid."""


@dataclass(frozen=True)
class Thresholds:
    """Regression limits applied to one baseline/candidate report pair."""

    max_throughput_regression: float = DEFAULT_MAX_THROUGHPUT_REGRESSION
    max_latency_regression: float = DEFAULT_MAX_LATENCY_REGRESSION
    min_packets_per_second: float = 0.0


@dataclass(frozen=True)
class BenchReport:
    """The fields extracted from one benchmark JSON report."""

    engine: str
    pcap: str | None
    rules: str | None
    packets: int
    rules_count: int | None
    packets_per_second: float
    mean_total_seconds: float
    counters: dict[str, Any]
    batch_size: int | None = None
    gpu: str | None = None


@dataclass(frozen=True)
class SuiteCheck:
    """One baseline/candidate comparison from a suite manifest."""

    name: str
    baseline: Path
    candidate: Path
    thresholds: Thresholds
    batch_size: int | None = None


@dataclass(frozen=True)
class BenchSuite:
    """A validated benchmark suite manifest."""

    name: str
    description: str
    path: Path
    checks: tuple[SuiteCheck, ...]


@dataclass(frozen=True)
class CheckResult:
    """Evaluation outcome for one suite check."""

    check: SuiteCheck
    baseline: BenchReport
    candidate: BenchReport
    counters_match: bool
    throughput_change_fraction: float | None
    latency_change_fraction: float | None
    failures: tuple[str, ...]

    @property
    def passed(self) -> bool:
        return not self.failures


@dataclass(frozen=True)
class SuiteResult:
    """Evaluation outcome for every check in a suite."""

    suite: BenchSuite
    results: tuple[CheckResult, ...]

    @property
    def passed(self) -> bool:
        return all(result.passed for result in self.results)

    @property
    def failures(self) -> tuple[CheckResult, ...]:
        return tuple(result for result in self.results if not result.passed)


def _number(value: Any, field: str, source: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise BenchSuiteError(f"{source}: {field} must be a number, got {value!r}")
    number = float(value)
    if not math.isfinite(number) or number < 0:
        raise BenchSuiteError(
            f"{source}: {field} must be a finite non-negative number, got {value!r}"
        )
    return number


def _mapping(value: Any, field: str, source: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise BenchSuiteError(f"{source}: {field} must be a mapping")
    return value


def _parse_thresholds(
    raw: Any,
    source: str,
    *,
    context: str,
    fallback: Thresholds | None = None,
) -> Thresholds:
    base = fallback if fallback is not None else Thresholds()
    if raw is None:
        return base
    if not isinstance(raw, Mapping):
        raise BenchSuiteError(f"{source}: {context} must be a mapping")
    unknown = sorted(set(raw) - set(THRESHOLD_KEYS))
    if unknown:
        raise BenchSuiteError(
            f"{source}: {context}: unknown key(s): {', '.join(unknown)}"
        )
    defaults = {
        "max_throughput_regression": base.max_throughput_regression,
        "max_latency_regression": base.max_latency_regression,
        "min_packets_per_second": base.min_packets_per_second,
    }
    values = {}
    for field in THRESHOLD_KEYS:
        if field in raw:
            values[field] = _number(raw[field], f"{context}.{field}", source)
        else:
            values[field] = defaults[field]
    return Thresholds(**values)


def load_suite_file(path: str | Path) -> BenchSuite:
    """Parse and validate a benchmark suite YAML manifest."""
    suite_path = Path(path)
    text = suite_path.read_text(encoding="utf-8")
    try:
        document = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise BenchSuiteError(f"{suite_path}: invalid YAML: {exc}") from exc
    if not isinstance(document, Mapping):
        raise BenchSuiteError(f"{suite_path}: top level must be a mapping")
    unknown = sorted(set(document) - TOP_LEVEL_KEYS)
    if unknown:
        raise BenchSuiteError(
            f"{suite_path}: unknown top-level key(s): {', '.join(unknown)}"
        )
    version = document.get("version", SUITE_VERSION)
    if isinstance(version, bool) or not isinstance(version, int) or version != SUITE_VERSION:
        raise BenchSuiteError(
            f"{suite_path}: unsupported suite version {version!r} "
            f"(expected {SUITE_VERSION})"
        )
    name = document.get("name")
    if not isinstance(name, str) or not name.strip():
        raise BenchSuiteError(
            f"{suite_path}: name must be a non-empty string, got {name!r}"
        )
    description = document.get("description", "")
    if not isinstance(description, str):
        raise BenchSuiteError(
            f"{suite_path}: description must be a string, got {description!r}"
        )
    defaults = _parse_thresholds(
        document.get("defaults"), str(suite_path), context="defaults"
    )
    raw_checks = document.get("checks")
    if not isinstance(raw_checks, list) or not raw_checks:
        raise BenchSuiteError(f"{suite_path}: checks must be a non-empty list")
    base_dir = suite_path.parent
    checks: list[SuiteCheck] = []
    names: set[str] = set()
    for index, raw in enumerate(raw_checks):
        source = f"{suite_path}: checks[{index}]"
        check_map = _mapping(raw, f"checks[{index}]", str(suite_path))
        unknown = sorted(set(check_map) - CHECK_KEYS)
        if unknown:
            raise BenchSuiteError(
                f"{source}: unknown key(s): {', '.join(unknown)}"
            )
        check_name = check_map.get("name")
        if not isinstance(check_name, str) or not check_name.strip():
            raise BenchSuiteError(
                f"{source}: name must be a non-empty string, got {check_name!r}"
            )
        check_name = check_name.strip()
        if check_name in names:
            raise BenchSuiteError(
                f"{source}: duplicate check name {check_name!r}"
            )
        names.add(check_name)
        paths: list[Path] = []
        for field in ("baseline", "candidate"):
            value = check_map.get(field)
            if not isinstance(value, str) or not value.strip():
                raise BenchSuiteError(
                    f"{source}: {field} must be a non-empty path string, "
                    f"got {value!r}"
                )
            report_path = Path(value)
            if not report_path.is_absolute():
                report_path = base_dir / report_path
            paths.append(report_path)
        threshold_raw = {
            key: check_map[key] for key in THRESHOLD_KEYS if key in check_map
        }
        thresholds = _parse_thresholds(
            threshold_raw, source, context=check_name, fallback=defaults
        )
        batch_size = check_map.get("batch_size")
        if batch_size is not None and (
            isinstance(batch_size, bool)
            or not isinstance(batch_size, int)
            or batch_size < 1
        ):
            raise BenchSuiteError(
                f"{source}: batch_size must be a positive integer, got {batch_size!r}"
            )
        checks.append(
            SuiteCheck(
                name=check_name,
                baseline=paths[0],
                candidate=paths[1],
                thresholds=thresholds,
                batch_size=batch_size,
            )
        )
    return BenchSuite(
        name=name.strip(),
        description=description.strip(),
        path=suite_path,
        checks=tuple(checks),
    )


def _parse_sweep(
    raw: Any, index: int, source: str
) -> tuple[int, float, float]:
    sweep = _mapping(raw, f"sweeps[{index}]", source)
    batch_size = sweep.get("batch_size")
    if isinstance(batch_size, bool) or not isinstance(batch_size, int) or batch_size < 1:
        raise BenchSuiteError(
            f"{source}: sweeps[{index}].batch_size must be a positive integer, "
            f"got {batch_size!r}"
        )
    throughput = _mapping(
        sweep.get("throughput"), f"sweeps[{index}].throughput", source
    )
    pps = _number(
        throughput.get("packets_per_second"),
        f"sweeps[{index}].throughput.packets_per_second",
        source,
    )
    timings = _mapping(
        sweep.get("timings_seconds"), f"sweeps[{index}].timings_seconds", source
    )
    total = _mapping(
        timings.get("total"), f"sweeps[{index}].timings_seconds.total", source
    )
    latency = _number(
        total.get("mean"),
        f"sweeps[{index}].timings_seconds.total.mean",
        source,
    )
    return batch_size, pps, latency


def parse_report_document(
    document: Any,
    source: str,
    *,
    batch_size: int | None = None,
) -> BenchReport:
    """Extract benchmark metrics from a parsed JSON report document."""
    doc = _mapping(document, "report", source)
    engine = doc.get("engine")
    if engine not in ENGINES:
        raise BenchSuiteError(
            f"{source}: unsupported engine {engine!r} "
            f"(expected one of {', '.join(ENGINES)})"
        )
    packets = doc.get("packets")
    if isinstance(packets, bool) or not isinstance(packets, int) or packets < 0:
        raise BenchSuiteError(
            f"{source}: packets must be a non-negative integer, got {packets!r}"
        )
    rules_count = doc.get("rules_count")
    if rules_count is not None and (
        isinstance(rules_count, bool) or not isinstance(rules_count, int)
    ):
        raise BenchSuiteError(
            f"{source}: rules_count must be an integer, got {rules_count!r}"
        )
    counters = _mapping(doc.get("counters"), "counters", source)
    counters_dict = json.loads(json.dumps(counters))
    pcap = doc.get("pcap")
    if pcap is not None and not isinstance(pcap, str):
        pcap = str(pcap)
    rules = doc.get("rules")
    if rules is not None and not isinstance(rules, str):
        rules = str(rules)

    if engine == "cpu-reference":
        throughput = _mapping(doc.get("throughput"), "throughput", source)
        pps = _number(
            throughput.get("packets_per_second"),
            "throughput.packets_per_second",
            source,
        )
        timings = _mapping(doc.get("timings_seconds"), "timings_seconds", source)
        total = _mapping(timings.get("total"), "timings_seconds.total", source)
        latency = _number(total.get("mean"), "timings_seconds.total.mean", source)
        return BenchReport(
            engine=engine,
            pcap=pcap,
            rules=rules,
            packets=packets,
            rules_count=rules_count,
            packets_per_second=pps,
            mean_total_seconds=latency,
            counters=counters_dict,
        )

    gpu = doc.get("gpu")
    if gpu is not None and not isinstance(gpu, str):
        gpu = str(gpu)
    raw_sweeps = doc.get("sweeps")
    if not isinstance(raw_sweeps, list) or not raw_sweeps:
        raise BenchSuiteError(f"{source}: sweeps must be a non-empty list")
    sweeps = [
        _parse_sweep(raw, index, source)
        for index, raw in enumerate(raw_sweeps)
    ]
    if batch_size is not None:
        matches = [item for item in sweeps if item[0] == batch_size]
        if not matches:
            raise BenchSuiteError(
                f"{source}: batch_size {batch_size} not present in sweeps"
            )
        chosen = matches[0]
    else:
        best = doc.get("best_batch_size")
        chosen = None
        if isinstance(best, int) and not isinstance(best, bool):
            for item in sweeps:
                if item[0] == best:
                    chosen = item
                    break
        if chosen is None:
            chosen = max(sweeps, key=lambda item: (item[1], -item[0]))
    return BenchReport(
        engine=engine,
        pcap=pcap,
        rules=rules,
        packets=packets,
        rules_count=rules_count,
        packets_per_second=chosen[1],
        mean_total_seconds=chosen[2],
        counters=counters_dict,
        batch_size=chosen[0],
        gpu=gpu,
    )


def load_report_file(
    path: str | Path, *, batch_size: int | None = None
) -> BenchReport:
    """Read and validate one benchmark JSON report file."""
    report_path = Path(path)
    text = report_path.read_text(encoding="utf-8")
    try:
        document = json.loads(text)
    except json.JSONDecodeError as exc:
        raise BenchSuiteError(f"{report_path}: invalid JSON: {exc}") from exc
    return parse_report_document(document, str(report_path), batch_size=batch_size)


def evaluate_check(check: SuiteCheck) -> CheckResult:
    """Compare one candidate report against its baseline thresholds."""
    baseline = load_report_file(check.baseline, batch_size=check.batch_size)
    candidate = load_report_file(check.candidate, batch_size=check.batch_size)
    failures: list[str] = []
    if baseline.engine != candidate.engine:
        failures.append(
            f"engine changed from {baseline.engine} to {candidate.engine}"
        )
    if baseline.batch_size != candidate.batch_size:
        failures.append(
            f"batch size changed from {baseline.batch_size} "
            f"to {candidate.batch_size}"
        )
    counters_match = candidate.counters == baseline.counters
    if not counters_match:
        failures.append("classification counters differ from the baseline")

    throughput_change: float | None = None
    if baseline.packets_per_second > 0:
        throughput_change = (
            candidate.packets_per_second - baseline.packets_per_second
        ) / baseline.packets_per_second
        limit = check.thresholds.max_throughput_regression
        if -throughput_change > limit + _EPSILON:
            failures.append(
                f"throughput regression {-throughput_change * 100:.1f}% "
                f"exceeds limit {limit * 100:.1f}%"
            )

    latency_change: float | None = None
    if baseline.mean_total_seconds > 0:
        latency_change = (
            candidate.mean_total_seconds - baseline.mean_total_seconds
        ) / baseline.mean_total_seconds
        limit = check.thresholds.max_latency_regression
        if latency_change > limit + _EPSILON:
            failures.append(
                f"mean latency regression {latency_change * 100:.1f}% "
                f"exceeds limit {limit * 100:.1f}%"
            )

    floor = check.thresholds.min_packets_per_second
    if floor > 0 and candidate.packets_per_second < floor - _EPSILON:
        failures.append(
            f"throughput {candidate.packets_per_second:.1f} packets/s is below "
            f"minimum {floor:g}"
        )

    return CheckResult(
        check=check,
        baseline=baseline,
        candidate=candidate,
        counters_match=counters_match,
        throughput_change_fraction=throughput_change,
        latency_change_fraction=latency_change,
        failures=tuple(failures),
    )


def evaluate_suite(suite: BenchSuite) -> SuiteResult:
    """Evaluate every check in a loaded benchmark suite."""
    return SuiteResult(
        suite=suite,
        results=tuple(evaluate_check(check) for check in suite.checks),
    )


def report_to_dict(report: BenchReport) -> dict[str, Any]:
    """Convert an extracted benchmark report into a JSON-safe mapping."""
    return {
        "engine": report.engine,
        "pcap": report.pcap,
        "rules": report.rules,
        "packets": report.packets,
        "rules_count": report.rules_count,
        "batch_size": report.batch_size,
        "gpu": report.gpu,
        "packets_per_second": report.packets_per_second,
        "mean_total_seconds": report.mean_total_seconds,
        "counters": report.counters,
    }


def check_result_to_dict(result: CheckResult) -> dict[str, Any]:
    """Convert one check result into the JSON report schema."""
    check = result.check
    return {
        "name": check.name,
        "passed": result.passed,
        "baseline_path": str(check.baseline),
        "candidate_path": str(check.candidate),
        "batch_size": check.batch_size,
        "thresholds": {
            "max_throughput_regression": check.thresholds.max_throughput_regression,
            "max_latency_regression": check.thresholds.max_latency_regression,
            "min_packets_per_second": check.thresholds.min_packets_per_second,
        },
        "baseline": report_to_dict(result.baseline),
        "candidate": report_to_dict(result.candidate),
        "throughput_change_fraction": result.throughput_change_fraction,
        "latency_change_fraction": result.latency_change_fraction,
        "counters_match": result.counters_match,
        "failures": list(result.failures),
    }


def suite_result_to_dict(result: SuiteResult) -> dict[str, Any]:
    """Convert a suite result into the JSON report document."""
    return {
        "suite": result.suite.name,
        "description": result.suite.description,
        "path": str(result.suite.path),
        "passed": result.passed,
        "checks": len(result.results),
        "failed": len(result.failures),
        "results": [check_result_to_dict(item) for item in result.results],
    }
