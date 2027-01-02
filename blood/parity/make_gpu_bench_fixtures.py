#!/usr/bin/env python3
"""Generate the fixed-timing Python-oracle fixture test for `gpu-bench`.

Run from the repository root (no GPU needed, the fixture uses fixed timings):

    python blood/parity/make_gpu_bench_fixtures.py

Rewrites ``blood/gpubench_fixture_tests.blood`` with the expected text report
(``firebreak.cli.format_gpu_bench_text``) and pretty JSON document
(``firebreak.gpubench.result_to_dict`` + ``json.dumps(indent=2)``) for a
synthetic ``GpuBenchmarkResult`` with two sweeps and two runs per sweep.
"""

from __future__ import annotations

import json
import statistics
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BLOOD = ROOT / "blood"

if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from firebreak import gpubench as gpb  # noqa: E402
from firebreak.cli import format_gpu_bench_text  # noqa: E402


def blood_string_literal(text: str) -> str:
    return (
        text.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\n", "\\n")
    )


SUMMARY = {
    "packets": 7,
    "default_action": "drop",
    "default_hits": 2,
    "rules": [
        {"name": "allow-web", "action": "accept", "hits": 3},
        {"name": "allow-dns", "action": "accept", "hits": 2},
    ],
}

ENVIRONMENT = {
    "firebreak_version": "0.1.0",
    "runtime": "blood",
    "os": "windows",
    "gpu": {
        "name": "NVIDIA GeForce RTX 3090",
        "driver_version": "556.12",
        "compute_capability": "8.6",
    },
}

SWEEPS = (
    (
        5,
        2,
        (
            # pack, h2d, kernel, d2h, host, total, upload, download
            (0.001, 0.002, 0.004, 0.001, 0.0005, 0.0085, 300, 154),
            (0.0015, 0.0025, 0.0045, 0.0015, 0.0005, 0.0105, 300, 154),
        ),
    ),
    (
        3,
        3,
        (
            (0.001, 0.003, 0.005, 0.001, 0.001, 0.011, 320, 154),
            (0.001, 0.003, 0.005, 0.001, 0.001, 0.011, 320, 154),
        ),
    ),
)


def build_result() -> gpb.GpuBenchmarkResult:
    sweeps = []
    for batch_size, batches, runs in SWEEPS:
        pass_runs = tuple(
            gpb.GpuPassResult(
                pack_seconds=pack,
                h2d_seconds=h2d,
                kernel_seconds=kernel,
                d2h_seconds=d2h,
                host_seconds=host,
                total_seconds=total,
                upload_bytes=upload,
                download_bytes=download,
                summary=dict(SUMMARY),
            )
            for pack, h2d, kernel, d2h, host, total, upload, download in runs
        )
        sweeps.append(
            gpb.GpuSweepResult(
                batch_size=batch_size,
                batches_per_run=batches,
                packets=7,
                runs=pass_runs,
            )
        )
    return gpb.GpuBenchmarkResult(
        pcap_path="blood/fixtures/gpu-flavors.pcap",
        rules_path="blood/fixtures/gpu-rules.yaml",
        rules_count=2,
        default_action="drop",
        pcap_bytes=1451,
        packets=7,
        threads_per_block=128,
        repeats=2,
        warmup=1,
        sweeps=tuple(sweeps),
        rule_table_upload_bytes=192,
        rule_table_upload_seconds=0.00025,
        gpu_device="NVIDIA GeForce RTX 3090",
        environment=dict(ENVIRONMENT),
    )


def check_exact_means(result: gpb.GpuBenchmarkResult) -> None:
    """Blood averages stage values with a naive float sum; verify that the
    fixture's two-run means are bit-identical between naive sum and fmean."""
    for sweep in result.sweeps:
        for stage in ("pack", "h2d", "kernel", "d2h", "host", "total"):
            values = [getattr(run, f"{stage}_seconds") for run in sweep.runs]
            naive = sum(values) / len(values)
            if naive != statistics.fmean(values):
                raise SystemExit(
                    f"fixture mean mismatch for {sweep.batch_size} {stage}: "
                    f"naive={naive!r} fmean={statistics.fmean(values)!r}"
                )


TEMPLATE = '''namespace firebreak

// Generated from `blood/parity/make_gpu_bench_fixtures.py`; do not edit.
// Synthetic fixed-timing `gpu-bench` result rendered by the Python oracle
// (`firebreak.cli.format_gpu_bench_text` and `gpubench.result_to_dict`).

fn gpubench_tf_summary(
    packets: u64,
    default_hits: u64,
    web_hits: u64,
    dns_hits: u64,
) -> GpuBenchSummary {{
    let rules: Vec<RuleHitSummary> = []
    rules.push(RuleHitSummary {{
        name: "allow-web",
        action: ACTION_ACCEPT,
        hits: web_hits,
    }})
    rules.push(RuleHitSummary {{
        name: "allow-dns",
        action: ACTION_ACCEPT,
        hits: dns_hits,
    }})
    GpuBenchSummary {{
        packets: packets,
        default_action: ACTION_DROP,
        default_hits: default_hits,
        rules: rules,
    }}
}}

fn gpubench_tf_pass(
    pack: f64,
    h2d: f64,
    kernel: f64,
    d2h: f64,
    host: f64,
    total: f64,
    upload: u64,
    download: u64,
) -> GpuPassResult {{
    GpuPassResult {{
        pack_seconds: pack,
        h2d_seconds: h2d,
        kernel_seconds: kernel,
        d2h_seconds: d2h,
        host_seconds: host,
        total_seconds: total,
        upload_bytes: upload,
        download_bytes: download,
        summary: gpubench_tf_summary(7u64, 2u64, 3u64, 2u64),
    }}
}}

fn gpubench_tf_result() -> GpuBenchmarkResult {{
    let sweep1_runs: Vec<GpuPassResult> = []
    sweep1_runs.push(gpubench_tf_pass(0.001, 0.002, 0.004, 0.001, 0.0005, 0.0085, 300u64, 154u64))
    sweep1_runs.push(
        gpubench_tf_pass(0.0015, 0.0025, 0.0045, 0.0015, 0.0005, 0.0105, 300u64, 154u64)
    )
    let sweep2_runs: Vec<GpuPassResult> = []
    sweep2_runs.push(gpubench_tf_pass(0.001, 0.003, 0.005, 0.001, 0.001, 0.011, 320u64, 154u64))
    sweep2_runs.push(gpubench_tf_pass(0.001, 0.003, 0.005, 0.001, 0.001, 0.011, 320u64, 154u64))
    let sweeps: Vec<GpuSweepResult> = []
    sweeps.push(GpuSweepResult {{
        batch_size: 5u64,
        batches_per_run: 2u64,
        packets: 7u64,
        runs: sweep1_runs,
    }})
    sweeps.push(GpuSweepResult {{
        batch_size: 3u64,
        batches_per_run: 3u64,
        packets: 7u64,
        runs: sweep2_runs,
    }})
    GpuBenchmarkResult {{
        pcap_path: "blood/fixtures/gpu-flavors.pcap",
        rules_path: .Some("blood/fixtures/gpu-rules.yaml"),
        rules_count: 2u64,
        default_action: ACTION_DROP,
        pcap_bytes: 1451u64,
        packets: 7u64,
        threads_per_block: 128u64,
        repeats: 2u64,
        warmup: 1u64,
        sweeps: sweeps,
        rule_table_upload_bytes: 192u64,
        rule_table_upload_seconds: 0.00025,
        gpu_device: .Some("NVIDIA GeForce RTX 3090"),
        environment: Environment {{
            firebreak_version: "0.1.0",
            runtime: "blood",
            os: "windows",
            gpu_name: .Some("NVIDIA GeForce RTX 3090"),
            gpu_driver_version: .Some("556.12"),
            gpu_compute_capability: .Some("8.6"),
        }},
    }}
}}

test "gpu bench text matches python oracle" {{
    let result: GpuBenchmarkResult = gpubench_tf_result()
    let expected: str = "{expected_text}"
    assert format_gpu_bench_text(result) == expected
}}

test "gpu bench json matches python oracle" {{
    let result: GpuBenchmarkResult = gpubench_tf_result()
    let expected: str = "{expected_json}"
    assert gpu_bench_result_to_json(result) == expected
}}
'''


def main() -> int:
    result = build_result()
    check_exact_means(result)
    text = format_gpu_bench_text(result)
    document = json.dumps(gpb.result_to_dict(result), indent=2) + "\n"
    source = TEMPLATE.format(
        expected_text=blood_string_literal(text),
        expected_json=blood_string_literal(document),
    )
    out = BLOOD / "gpubench_fixture_tests.blood"
    out.write_text(source, encoding="utf-8", newline="\n")
    print(
        "wrote gpubench_fixture_tests.blood "
        f"(text {len(text)} chars, json {len(document)} chars)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
