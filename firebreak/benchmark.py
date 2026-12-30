"""CPU reference replay benchmark harness.

Measures end-to-end classic pcap replay through the scalar reference
classifier so later GPU work has a repeatable baseline and a stable report
format. See docs/benchmarking.md for the CLI and JSON schema.
"""

from __future__ import annotations

import os
import platform
import statistics
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import __version__
from .classifier import Classifier
from .pcap import iter_pcap_file
from .rules import RuleSet


@dataclass(frozen=True)
class ReplayRun:
    """Timings and counters from one full classic pcap replay."""

    parse_seconds: float
    classify_seconds: float
    total_seconds: float
    packets: int
    summary: dict[str, Any]


@dataclass(frozen=True)
class BenchmarkResult:
    """Aggregate result of a warmup plus repeated CPU replay benchmark."""

    pcap_path: str
    rules_path: str | None
    rules_count: int
    default_action: str
    pcap_bytes: int
    repeats: int
    warmup: int
    runs: tuple[ReplayRun, ...]
    environment: dict[str, Any]

    @property
    def packets(self) -> int:
        return self.runs[0].packets

    @property
    def summary(self) -> dict[str, Any]:
        return self.runs[0].summary

    def timing_stats(self, field: str) -> dict[str, float]:
        values = [float(getattr(run, field)) for run in self.runs]
        return {
            "mean": statistics.fmean(values),
            "min": min(values),
            "max": max(values),
        }

    def throughput(self) -> dict[str, float]:
        """Throughput derived from the mean total replay time."""
        total = self.timing_stats("total_seconds")["mean"]
        if total <= 0:
            return {
                "packets_per_second": 0.0,
                "nanoseconds_per_packet": 0.0,
                "pcap_bytes_per_second": 0.0,
            }
        packets = self.packets
        return {
            "packets_per_second": (packets / total) if packets else 0.0,
            "nanoseconds_per_packet": ((total / packets) * 1e9) if packets else 0.0,
            "pcap_bytes_per_second": self.pcap_bytes / total,
        }


def detect_gpu() -> dict[str, str] | None:
    """Best-effort GPU identity through nvidia-smi; None when unavailable."""
    try:
        completed = subprocess.run(
            [
                "nvidia-smi",
                "--query-gpu=name,driver_version,compute_cap",
                "--format=csv,noheader",
            ],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if completed.returncode != 0:
        return None
    lines = [line.strip() for line in completed.stdout.splitlines() if line.strip()]
    if not lines:
        return None
    parts = [part.strip() for part in lines[0].split(",")]
    if len(parts) != 3 or not all(parts):
        return None
    name, driver_version, compute_capability = parts
    return {
        "name": name,
        "driver_version": driver_version,
        "compute_capability": compute_capability,
    }


def collect_environment() -> dict[str, Any]:
    """Capture host, Python and GPU fields recorded in benchmark reports."""
    return {
        "firebreak_version": __version__,
        "python_version": platform.python_version(),
        "python_implementation": platform.python_implementation(),
        "platform": platform.platform(),
        "machine": platform.machine(),
        "processor": platform.processor() or None,
        "cpu_count": os.cpu_count(),
        "gpu": detect_gpu(),
    }


def run_cpu_replay(ruleset: RuleSet, pcap_path: str | os.PathLike[str]) -> ReplayRun:
    """Read, parse and classify one entire pcap once, timing each stage."""
    start = time.perf_counter()
    packets = list(iter_pcap_file(pcap_path))
    parse_done = time.perf_counter()
    classifier = Classifier(ruleset)
    for _verdict in classifier.classify(packets):
        pass
    end = time.perf_counter()
    return ReplayRun(
        parse_seconds=parse_done - start,
        classify_seconds=end - parse_done,
        total_seconds=end - start,
        packets=len(packets),
        summary=classifier.summary(),
    )


def benchmark_cpu_replay(
    ruleset: RuleSet,
    pcap_path: str | os.PathLike[str],
    *,
    repeats: int = 3,
    warmup: int = 1,
    rules_path: str | os.PathLike[str] | None = None,
) -> BenchmarkResult:
    """Run warmup flights, then repeat and aggregate CPU replay timings."""
    if repeats < 1:
        raise ValueError(f"repeats must be at least 1, got {repeats}")
    if warmup < 0:
        raise ValueError(f"warmup must be zero or more, got {warmup}")
    path = Path(pcap_path)
    for _ in range(warmup):
        run_cpu_replay(ruleset, path)
    runs: list[ReplayRun] = []
    for _ in range(repeats):
        run = run_cpu_replay(ruleset, path)
        if runs and run.summary != runs[0].summary:
            raise RuntimeError(
                "classification counters changed between replay runs; "
                "benchmark output would not be trustworthy"
            )
        runs.append(run)
    environment = collect_environment()
    return BenchmarkResult(
        pcap_path=str(pcap_path),
        rules_path=str(rules_path) if rules_path is not None else None,
        rules_count=len(ruleset.rules),
        default_action=ruleset.default_action,
        pcap_bytes=path.stat().st_size,
        repeats=repeats,
        warmup=warmup,
        runs=tuple(runs),
        environment=environment,
    )


def result_to_dict(result: BenchmarkResult) -> dict[str, Any]:
    """Convert a benchmark result into the JSON report document."""
    return {
        "engine": "cpu-reference",
        "pcap": result.pcap_path,
        "rules": result.rules_path,
        "packets": result.packets,
        "pcap_bytes": result.pcap_bytes,
        "rules_count": result.rules_count,
        "default_action": result.default_action,
        "repeats": result.repeats,
        "warmup": result.warmup,
        "environment": result.environment,
        "timings_seconds": {
            "parse": result.timing_stats("parse_seconds"),
            "classify": result.timing_stats("classify_seconds"),
            "total": result.timing_stats("total_seconds"),
        },
        "throughput": result.throughput(),
        "runs": [
            {
                "parse_seconds": run.parse_seconds,
                "classify_seconds": run.classify_seconds,
                "total_seconds": run.total_seconds,
            }
            for run in result.runs
        ],
        "counters": result.summary,
    }
