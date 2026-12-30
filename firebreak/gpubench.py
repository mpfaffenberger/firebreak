"""GPU classification benchmark with batch-size sweeps (Phase 1).

Measures the offline GPU parse + classify pipeline across a configurable list
of batch sizes, separating host packing, host-to-device upload, GPU kernel
time (CUDA events), device-to-host download, and residual host/launch
overhead. Every pass is checked against the CPU reference counters so a
benchmark report can never silently measure the wrong classification output.
See docs/gpu-benchmarking.md for the CLI and JSON schema.
"""

from __future__ import annotations

import os
import statistics
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence

import numpy as np

from .benchmark import collect_environment
from .classifier import Classifier
from .gpu import (
    ACTION_INDEX,
    GpuUnavailableError,
    _classify_kernel,
    _parse_headers_kernel,
    compile_rule_table,
    gpu_available,
    gpu_device_name,
    pack_frames,
)
from .pcap import iter_pcap_file, iter_pcap_frames_file
from .rules import RuleSet

DEFAULT_BATCH_SIZES = (256, 1024, 4096)

# Bytes copied back per packet for the header fields (parsed uint8, src/dst
# uint32, protocol uint8, src/dst port and tcp flags int32) and for the
# verdict fields (rule_index int32, action uint8, flow_hash uint64).
HEADER_BYTES_PER_PACKET = 1 + 4 + 4 + 1 + 4 + 4 + 4
VERDICT_BYTES_PER_PACKET = 4 + 1 + 8


@dataclass(frozen=True)
class GpuPassResult:
    """Timings and counters from one full pass over the pcap at a batch size."""

    pack_seconds: float
    h2d_seconds: float
    kernel_seconds: float
    d2h_seconds: float
    host_seconds: float
    total_seconds: float
    upload_bytes: int
    download_bytes: int
    summary: dict[str, Any]

    @property
    def transfer_seconds(self) -> float:
        return self.h2d_seconds + self.d2h_seconds


@dataclass(frozen=True)
class GpuSweepResult:
    """Warmup plus repeated GPU benchmark passes at one batch size."""

    batch_size: int
    batches_per_run: int
    packets: int
    runs: tuple[GpuPassResult, ...]

    def timing_stats(self, field: str) -> dict[str, float]:
        values = [float(getattr(run, field)) for run in self.runs]
        return {
            "mean": statistics.fmean(values),
            "min": min(values),
            "max": max(values),
        }

    @property
    def upload_bytes(self) -> int:
        return self.runs[0].upload_bytes

    @property
    def download_bytes(self) -> int:
        return self.runs[0].download_bytes

    @property
    def summary(self) -> dict[str, Any]:
        return self.runs[0].summary

    def throughput(self) -> dict[str, float]:
        """Throughput derived from the mean total pass time."""
        total = self.timing_stats("total_seconds")["mean"]
        if total <= 0:
            return {
                "packets_per_second": 0.0,
                "nanoseconds_per_packet": 0.0,
            }
        packets = self.packets
        return {
            "packets_per_second": (packets / total) if packets else 0.0,
            "nanoseconds_per_packet": ((total / packets) * 1e9)
            if packets
            else 0.0,
        }

    def transfer_overhead_fraction(self) -> float:
        total = self.timing_stats("total_seconds")["mean"]
        if total <= 0:
            return 0.0
        transfer = self.timing_stats("transfer_seconds")["mean"]
        return transfer / total

    def kernel_fraction(self) -> float:
        total = self.timing_stats("total_seconds")["mean"]
        if total <= 0:
            return 0.0
        kernel = self.timing_stats("kernel_seconds")["mean"]
        return kernel / total


@dataclass(frozen=True)
class GpuBenchmarkResult:
    """Batch-size sweep report for GPU classification of one pcap."""

    pcap_path: str
    rules_path: str | None
    rules_count: int
    default_action: str
    pcap_bytes: int
    packets: int
    threads_per_block: int
    repeats: int
    warmup: int
    sweeps: tuple[GpuSweepResult, ...]
    rule_table_upload_bytes: int
    rule_table_upload_seconds: float
    gpu_device: str | None
    environment: dict[str, Any]

    @property
    def summary(self) -> dict[str, Any]:
        return self.sweeps[0].summary

    def best_batch_size(self) -> int | None:
        """Batch size with the highest mean throughput, or None when empty."""
        best: int | None = None
        best_pps = -1.0
        for sweep in self.sweeps:
            pps = sweep.throughput()["packets_per_second"]
            if pps > best_pps:
                best_pps = pps
                best = sweep.batch_size
        return best


def split_batches(
    frames: Sequence[bytes], batch_size: int
) -> list[list[bytes]]:
    """Split frames into consecutive batches of at most ``batch_size``."""
    if batch_size < 1:
        raise ValueError(f"batch_size must be at least 1, got {batch_size}")
    return [
        list(frames[start : start + batch_size])
        for start in range(0, len(frames), batch_size)
    ]


def parse_batch_sizes(text: str) -> tuple[int, ...]:
    """Parse a comma-separated list of positive batch sizes."""
    parts = [part.strip() for part in text.split(",")]
    if not parts or any(not part for part in parts):
        raise ValueError(f"expected comma-separated batch sizes, got {text!r}")
    sizes: list[int] = []
    for part in parts:
        try:
            value = int(part)
        except ValueError as exc:
            raise ValueError(
                f"batch size must be a positive integer, got {part!r}"
            ) from exc
        if value < 1:
            raise ValueError(
                f"batch size must be a positive integer, got {part!r}"
            )
        sizes.append(value)
    return tuple(sizes)


def _empty_pass(ruleset: RuleSet) -> GpuPassResult:
    return GpuPassResult(
        pack_seconds=0.0,
        h2d_seconds=0.0,
        kernel_seconds=0.0,
        d2h_seconds=0.0,
        host_seconds=0.0,
        total_seconds=0.0,
        upload_bytes=0,
        download_bytes=0,
        summary={
            "packets": 0,
            "default_action": ruleset.default_action,
            "default_hits": 0,
            "rules": [
                {"name": rule.name, "action": rule.action, "hits": 0}
                for rule in ruleset.rules
            ],
        },
    )


def _run_gpu_pass(
    chunks: Sequence[Sequence[bytes]],
    ruleset: RuleSet,
    d_meta: np.ndarray,
    default_action: np.uint8,
    threads_per_block: int,
) -> GpuPassResult:
    """Run one timed pass over every batch and return stage timings."""
    if not chunks:
        return _empty_pass(ruleset)
    from numba import cuda

    parse_kernel = _parse_headers_kernel()
    classify_kernel = _classify_kernel()
    rule_count = int(d_meta.shape[0])
    rule_hits = np.zeros(rule_count, dtype=np.int64)
    default_hits = 0
    pack_seconds = 0.0
    h2d_seconds = 0.0
    kernel_seconds = 0.0
    d2h_seconds = 0.0
    upload_bytes = 0
    download_bytes = 0

    pass_start = time.perf_counter()
    for chunk in chunks:
        count = len(chunk)

        t0 = time.perf_counter()
        matrix, lengths = pack_frames(chunk)
        width = int(matrix.shape[1])
        t1 = time.perf_counter()

        d_frames = cuda.to_device(matrix)
        d_lengths = cuda.to_device(lengths)
        d_parsed = cuda.device_array(count, dtype=np.uint8)
        d_src_ip = cuda.device_array(count, dtype=np.uint32)
        d_dst_ip = cuda.device_array(count, dtype=np.uint32)
        d_protocol = cuda.device_array(count, dtype=np.uint8)
        d_src_port = cuda.device_array(count, dtype=np.int32)
        d_dst_port = cuda.device_array(count, dtype=np.int32)
        d_tcp_flags = cuda.device_array(count, dtype=np.int32)
        d_rule = cuda.device_array(count, dtype=np.int32)
        d_action = cuda.device_array(count, dtype=np.uint8)
        d_hash = cuda.device_array(count, dtype=np.uint64)
        cuda.synchronize()
        t2 = time.perf_counter()

        start_event = cuda.event()
        end_event = cuda.event()
        start_event.record()
        blocks = (count + threads_per_block - 1) // threads_per_block
        parse_kernel[blocks, threads_per_block](
            d_frames,
            d_lengths,
            d_parsed,
            d_src_ip,
            d_dst_ip,
            d_protocol,
            d_src_port,
            d_dst_port,
            d_tcp_flags,
        )
        classify_kernel[blocks, threads_per_block](
            d_parsed,
            d_src_ip,
            d_dst_ip,
            d_protocol,
            d_src_port,
            d_dst_port,
            d_tcp_flags,
            d_meta,
            default_action,
            d_rule,
            d_action,
            d_hash,
        )
        end_event.record()
        end_event.synchronize()
        kernel_seconds += cuda.event_elapsed_time(start_event, end_event) / 1000.0
        t3 = time.perf_counter()

        d_parsed.copy_to_host()
        d_src_ip.copy_to_host()
        d_dst_ip.copy_to_host()
        d_protocol.copy_to_host()
        d_src_port.copy_to_host()
        d_dst_port.copy_to_host()
        d_tcp_flags.copy_to_host()
        rule_index = d_rule.copy_to_host()
        d_action.copy_to_host()
        d_hash.copy_to_host()
        t4 = time.perf_counter()

        if rule_count:
            matched = rule_index[rule_index >= 0]
            rule_hits += np.bincount(matched, minlength=rule_count).astype(
                np.int64
            )
        default_hits += int(np.count_nonzero(rule_index < 0))

        pack_seconds += t1 - t0
        h2d_seconds += t2 - t1
        d2h_seconds += t4 - t3
        upload_bytes += count * width + count * 4
        download_bytes += count * (
            HEADER_BYTES_PER_PACKET + VERDICT_BYTES_PER_PACKET
        )
    total_seconds = time.perf_counter() - pass_start
    host_seconds = max(
        0.0,
        total_seconds
        - pack_seconds
        - h2d_seconds
        - kernel_seconds
        - d2h_seconds,
    )
    summary = {
        "packets": sum(len(chunk) for chunk in chunks),
        "default_action": ruleset.default_action,
        "default_hits": default_hits,
        "rules": [
            {
                "name": rule.name,
                "action": rule.action,
                "hits": int(rule_hits[index]),
            }
            for index, rule in enumerate(ruleset.rules)
        ],
    }
    return GpuPassResult(
        pack_seconds=pack_seconds,
        h2d_seconds=h2d_seconds,
        kernel_seconds=kernel_seconds,
        d2h_seconds=d2h_seconds,
        host_seconds=host_seconds,
        total_seconds=total_seconds,
        upload_bytes=upload_bytes,
        download_bytes=download_bytes,
        summary=summary,
    )


def _cpu_reference_summary(
    ruleset: RuleSet, pcap_path: str | os.PathLike[str]
) -> dict[str, Any]:
    classifier = Classifier(ruleset)
    for _verdict in classifier.classify(iter_pcap_file(pcap_path)):
        pass
    return classifier.summary()


def benchmark_gpu_classify(
    ruleset: RuleSet,
    pcap_path: str | os.PathLike[str],
    *,
    batch_sizes: Sequence[int] = DEFAULT_BATCH_SIZES,
    repeats: int = 3,
    warmup: int = 1,
    threads_per_block: int = 256,
    rules_path: str | os.PathLike[str] | None = None,
) -> GpuBenchmarkResult:
    """Sweep batch sizes over a pcap and measure GPU pipeline stages."""
    if repeats < 1:
        raise ValueError(f"repeats must be at least 1, got {repeats}")
    if warmup < 0:
        raise ValueError(f"warmup must be zero or more, got {warmup}")
    if threads_per_block < 1:
        raise ValueError(
            f"threads_per_block must be at least 1, got {threads_per_block}"
        )
    sizes = tuple(int(size) for size in batch_sizes)
    if not sizes:
        raise ValueError("batch_sizes must contain at least one batch size")
    for size in sizes:
        if size < 1:
            raise ValueError(f"batch size must be at least 1, got {size}")
    if not gpu_available():
        raise GpuUnavailableError(
            "no CUDA device or Numba CUDA toolchain available; "
            "see docs/gpu-environment.md"
        )
    from numba import cuda

    path = Path(pcap_path)
    frames = [frame.data for frame in iter_pcap_frames_file(path)]
    cpu_summary = _cpu_reference_summary(ruleset, path)
    table = compile_rule_table(ruleset)
    default_action = np.uint8(ACTION_INDEX[ruleset.default_action])

    cuda.current_context()
    # Touch the device once before timing the rule-table upload so CUDA
    # context/driver setup is not reported as transfer time.
    probe = cuda.to_device(np.zeros(1, dtype=np.uint8))
    probe.copy_to_host()
    cuda.synchronize()
    upload_start = time.perf_counter()
    d_meta = cuda.to_device(table.meta)
    cuda.synchronize()
    rule_table_upload_seconds = time.perf_counter() - upload_start

    if frames:
        # Compile/load both kernels once before any timed pass so JIT compile
        # time is never reported as kernel time when warmup is 0.
        _run_gpu_pass(
            [frames[:1]], ruleset, d_meta, default_action, threads_per_block
        )

    sweeps: list[GpuSweepResult] = []
    for size in sizes:
        chunks = split_batches(frames, size)
        for _ in range(warmup):
            warm_pass = _run_gpu_pass(
                chunks, ruleset, d_meta, default_action, threads_per_block
            )
            if warm_pass.summary != cpu_summary:
                raise RuntimeError(
                    "GPU classification counters did not match the CPU "
                    "reference; benchmark output would not be trustworthy"
                )
        runs: list[GpuPassResult] = []
        for _ in range(repeats):
            run = _run_gpu_pass(
                chunks, ruleset, d_meta, default_action, threads_per_block
            )
            if run.summary != cpu_summary:
                raise RuntimeError(
                    "GPU classification counters did not match the CPU "
                    "reference; benchmark output would not be trustworthy"
                )
            runs.append(run)
        sweeps.append(
            GpuSweepResult(
                batch_size=size,
                batches_per_run=len(chunks),
                packets=len(frames),
                runs=tuple(runs),
            )
        )

    return GpuBenchmarkResult(
        pcap_path=str(pcap_path),
        rules_path=str(rules_path) if rules_path is not None else None,
        rules_count=len(ruleset.rules),
        default_action=ruleset.default_action,
        pcap_bytes=path.stat().st_size,
        packets=len(frames),
        threads_per_block=threads_per_block,
        repeats=repeats,
        warmup=warmup,
        sweeps=tuple(sweeps),
        rule_table_upload_bytes=int(table.meta.nbytes),
        rule_table_upload_seconds=rule_table_upload_seconds,
        gpu_device=gpu_device_name(),
        environment=collect_environment(),
    )


def _sweep_to_dict(sweep: GpuSweepResult) -> dict[str, Any]:
    stages = (
        "pack",
        "h2d",
        "kernel",
        "d2h",
        "host",
        "transfer",
        "total",
    )
    timings = {
        stage: sweep.timing_stats(f"{stage}_seconds") for stage in stages
    }
    return {
        "batch_size": sweep.batch_size,
        "batches_per_run": sweep.batches_per_run,
        "packets": sweep.packets,
        "timings_seconds": timings,
        "throughput": sweep.throughput(),
        "transfer_bytes": {
            "upload": sweep.upload_bytes,
            "download": sweep.download_bytes,
            "total": sweep.upload_bytes + sweep.download_bytes,
        },
        "transfer_overhead_fraction": sweep.transfer_overhead_fraction(),
        "kernel_fraction": sweep.kernel_fraction(),
        "counters": sweep.summary,
    }


def result_to_dict(result: GpuBenchmarkResult) -> dict[str, Any]:
    """Convert a GPU benchmark result into the JSON report document."""
    return {
        "engine": "gpu-classifier",
        "pcap": result.pcap_path,
        "rules": result.rules_path,
        "packets": result.packets,
        "pcap_bytes": result.pcap_bytes,
        "rules_count": result.rules_count,
        "default_action": result.default_action,
        "gpu": result.gpu_device,
        "threads_per_block": result.threads_per_block,
        "repeats": result.repeats,
        "warmup": result.warmup,
        "rule_table_upload_bytes": result.rule_table_upload_bytes,
        "rule_table_upload_seconds": result.rule_table_upload_seconds,
        "best_batch_size": result.best_batch_size(),
        "environment": result.environment,
        "sweeps": [_sweep_to_dict(sweep) for sweep in result.sweeps],
        "counters": result.summary,
    }
