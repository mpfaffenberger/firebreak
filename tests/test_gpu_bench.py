"""GPU classification benchmark (batch-size sweep) tests."""

from __future__ import annotations

import json

import pytest

np = pytest.importorskip("numpy")

from firebreak.cli import main  # noqa: E402
from firebreak.gpubench import (  # noqa: E402
    HEADER_BYTES_PER_PACKET,
    VERDICT_BYTES_PER_PACKET,
    GpuBenchmarkResult,
    GpuPassResult,
    GpuSweepResult,
    benchmark_gpu_classify,
    parse_batch_sizes,
    result_to_dict,
    split_batches,
)
from firebreak.gpu import (  # noqa: E402
    GpuUnavailableError,
    gpu_available,
    pack_frames,
)
from firebreak.rules import parse_rules_text  # noqa: E402
from tests import pcapgen  # noqa: E402

GPU_REASON = "CUDA GPU or Numba CUDA toolchain unavailable"
requires_gpu = pytest.mark.skipif(not gpu_available(), reason=GPU_REASON)

RULES = """
version: 1
default_action: drop
rules:
  - name: allow-web
    action: accept
    src: 10.0.0.0/8
    protocol: tcp
    dst_port: 80
  - name: log-icmp
    action: log
    protocol: icmp
  - name: dns-udp
    action: accept
    protocol: udp
    dst_port: 53
"""


def _sample_frames() -> list[bytes]:
    frames = [
        pcapgen.ethernet(
            pcapgen.ipv4("10.0.0.1", "10.0.0.2", 6, pcapgen.tcp(1234, 80))
        ),
        pcapgen.ethernet(
            pcapgen.ipv4("10.0.0.1", "10.0.0.2", 17, pcapgen.udp(5353, 53))
        ),
        pcapgen.ethernet(
            pcapgen.ipv4("10.0.0.1", "10.0.0.2", 1, pcapgen.icmp())
        ),
        pcapgen.ethernet(b"\x00" * 28, ethertype=0x0806),
        pcapgen.ethernet(
            pcapgen.ipv4("10.0.0.5", "10.0.0.6", 6, pcapgen.tcp(40000, 443))
        ),
        pcapgen.ethernet(
            pcapgen.ipv4("10.0.0.5", "10.0.0.6", 17, pcapgen.udp(1000, 53))
        ),
        pcapgen.ethernet(
            pcapgen.ipv4("10.0.0.5", "10.0.0.6", 1, pcapgen.icmp())
        ),
        b"",
        pcapgen.ethernet(
            pcapgen.ipv4("10.0.0.7", "10.0.0.8", 6, pcapgen.tcp(5555, 80))
        ),
        pcapgen.ethernet(b"\x00" * 20, ethertype=0x86DD),
    ]
    return frames


def _write_sample_pcap(tmp_path):
    frames = _sample_frames()
    records = [
        (1700000000, index + 1, frame) for index, frame in enumerate(frames)
    ]
    pcap_path = tmp_path / "sample.pcap"
    pcap_path.write_bytes(pcapgen.pcap(records))
    rules_path = tmp_path / "rules.yaml"
    rules_path.write_text(RULES, encoding="utf-8")
    return pcap_path, rules_path


def _expected_cpu_summary() -> dict:
    return {
        "packets": 10,
        "default_action": "drop",
        "default_hits": 4,
        "rules": [
            {"name": "allow-web", "action": "accept", "hits": 2},
            {"name": "log-icmp", "action": "log", "hits": 2},
            {"name": "dns-udp", "action": "accept", "hits": 2},
        ],
    }


# --- pure helpers -----------------------------------------------------------


def test_split_batches_preserves_order_and_remainder():
    frames = [b"a", b"b", b"c", b"d", b"e"]
    assert split_batches(frames, 2) == [[b"a", b"b"], [b"c", b"d"], [b"e"]]
    assert split_batches(frames, 5) == [frames]
    assert split_batches(frames, 10) == [frames]
    assert split_batches([], 4) == []
    with pytest.raises(ValueError, match="at least 1"):
        split_batches(frames, 0)


def test_parse_batch_sizes():
    assert parse_batch_sizes("256,1024,4096") == (256, 1024, 4096)
    assert parse_batch_sizes(" 1 , 64 ") == (1, 64)
    with pytest.raises(ValueError, match="comma-separated"):
        parse_batch_sizes("")
    with pytest.raises(ValueError, match="comma-separated"):
        parse_batch_sizes("1,,4")
    with pytest.raises(ValueError, match="positive integer"):
        parse_batch_sizes("0")
    with pytest.raises(ValueError, match="positive integer"):
        parse_batch_sizes("-4")
    with pytest.raises(ValueError, match="positive integer"):
        parse_batch_sizes("abc")


def test_benchmark_parameter_validation(tmp_path):
    pcap_path, _ = _write_sample_pcap(tmp_path)
    ruleset = parse_rules_text(RULES)
    with pytest.raises(ValueError, match="repeats must be at least 1"):
        benchmark_gpu_classify(ruleset, pcap_path, repeats=0)
    with pytest.raises(ValueError, match="warmup must be zero or more"):
        benchmark_gpu_classify(ruleset, pcap_path, warmup=-1)
    with pytest.raises(ValueError, match="threads_per_block must be at least 1"):
        benchmark_gpu_classify(ruleset, pcap_path, threads_per_block=0)
    with pytest.raises(ValueError, match="at least one batch size"):
        benchmark_gpu_classify(ruleset, pcap_path, batch_sizes=())
    with pytest.raises(ValueError, match="batch size must be at least 1"):
        benchmark_gpu_classify(ruleset, pcap_path, batch_sizes=(4, 0))


def test_benchmark_requires_device(tmp_path, monkeypatch):
    import firebreak.gpubench as gpubench_module

    monkeypatch.setattr(gpubench_module, "gpu_available", lambda: False)
    pcap_path, _ = _write_sample_pcap(tmp_path)
    ruleset = parse_rules_text(RULES)
    with pytest.raises(GpuUnavailableError):
        benchmark_gpu_classify(ruleset, pcap_path, batch_sizes=(4,))


def _fake_result() -> GpuBenchmarkResult:
    summary = _expected_cpu_summary()

    def make_run(total: float, h2d: float, kernel: float) -> GpuPassResult:
        return GpuPassResult(
            pack_seconds=0.0005,
            h2d_seconds=h2d,
            kernel_seconds=kernel,
            d2h_seconds=0.0008,
            host_seconds=max(
                0.0, total - 0.0005 - h2d - kernel - 0.0008
            ),
            total_seconds=total,
            upload_bytes=180,
            download_bytes=140,
            summary=summary,
        )

    sweeps = (
        GpuSweepResult(
            batch_size=4,
            batches_per_run=3,
            packets=10,
            runs=(make_run(0.003, 0.0010, 0.0002), make_run(0.004, 0.0012, 0.0002)),
        ),
        GpuSweepResult(
            batch_size=64,
            batches_per_run=1,
            packets=10,
            runs=(make_run(0.002, 0.0006, 0.0003), make_run(0.002, 0.0006, 0.0003)),
        ),
    )
    return GpuBenchmarkResult(
        pcap_path="sample.pcap",
        rules_path="rules.yaml",
        rules_count=3,
        default_action="drop",
        pcap_bytes=512,
        packets=10,
        threads_per_block=256,
        repeats=2,
        warmup=1,
        sweeps=sweeps,
        rule_table_upload_bytes=288,
        rule_table_upload_seconds=0.0001,
        gpu_device="NVIDIA GeForce RTX 3090",
        environment={"python_version": "3.12.4", "gpu": None},
    )


def test_result_to_dict_schema_and_metrics():
    result = _fake_result()
    document = result_to_dict(result)
    encoded = json.dumps(document)
    decoded = json.loads(encoded)
    assert decoded["engine"] == "gpu-classifier"
    assert decoded["gpu"] == "NVIDIA GeForce RTX 3090"
    assert decoded["packets"] == 10
    assert decoded["rules_count"] == 3
    assert decoded["threads_per_block"] == 256
    assert decoded["repeats"] == 2
    assert decoded["warmup"] == 1
    assert decoded["rule_table_upload_bytes"] == 288
    assert decoded["rule_table_upload_seconds"] == 0.0001
    assert decoded["counters"] == _expected_cpu_summary()
    # Batch size 64 has higher throughput (mean 0.002 s vs 0.0035 s).
    assert decoded["best_batch_size"] == 64
    sweeps = decoded["sweeps"]
    assert [sweep["batch_size"] for sweep in sweeps] == [4, 64]
    assert [sweep["batches_per_run"] for sweep in sweeps] == [3, 1]
    for sweep in sweeps:
        timings = sweep["timings_seconds"]
        assert set(timings) == {
            "pack",
            "h2d",
            "kernel",
            "d2h",
            "host",
            "transfer",
            "total",
        }
        for stats in timings.values():
            assert set(stats) == {"mean", "min", "max"}
            assert 0 <= stats["min"] <= stats["mean"] <= stats["max"]
        assert sweep["transfer_bytes"] == {
            "upload": 180,
            "download": 140,
            "total": 320,
        }
        assert sweep["counters"] == _expected_cpu_summary()
    first = sweeps[0]
    total_mean = first["timings_seconds"]["total"]["mean"]
    transfer_mean = first["timings_seconds"]["transfer"]["mean"]
    assert first["transfer_overhead_fraction"] == pytest.approx(
        transfer_mean / total_mean
    )
    assert first["kernel_fraction"] == pytest.approx(
        first["timings_seconds"]["kernel"]["mean"] / total_mean
    )
    assert first["throughput"]["packets_per_second"] == pytest.approx(10 / 0.0035)
    assert first["throughput"]["nanoseconds_per_packet"] == pytest.approx(
        (0.0035 / 10) * 1e9
    )


def test_empty_sweep_reports_zero_throughput():
    empty_run = GpuPassResult(
        pack_seconds=0.0,
        h2d_seconds=0.0,
        kernel_seconds=0.0,
        d2h_seconds=0.0,
        host_seconds=0.0,
        total_seconds=0.0,
        upload_bytes=0,
        download_bytes=0,
        summary={"packets": 0, "default_action": "drop", "default_hits": 0, "rules": []},
    )
    sweep = GpuSweepResult(
        batch_size=8, batches_per_run=0, packets=0, runs=(empty_run,)
    )
    assert sweep.throughput() == {
        "packets_per_second": 0.0,
        "nanoseconds_per_packet": 0.0,
    }
    assert sweep.transfer_overhead_fraction() == 0.0
    assert sweep.kernel_fraction() == 0.0


def test_gpu_bench_cli_rejects_bad_batch_sizes(tmp_path):
    pcap_path, rules_path = _write_sample_pcap(tmp_path)
    with pytest.raises(SystemExit) as excinfo:
        main(
            [
                "gpu-bench",
                "--rules",
                str(rules_path),
                "--batch-sizes",
                "4,0",
                str(pcap_path),
            ]
        )
    assert excinfo.value.code == 2


def test_gpu_bench_cli_reports_missing_gpu(tmp_path, capsys, monkeypatch):
    import firebreak.gpubench as gpubench_module

    monkeypatch.setattr(gpubench_module, "gpu_available", lambda: False)
    pcap_path, rules_path = _write_sample_pcap(tmp_path)
    rc = main(
        [
            "gpu-bench",
            "--rules",
            str(rules_path),
            "--batch-sizes",
            "4",
            "--repeat",
            "1",
            "--warmup",
            "0",
            str(pcap_path),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 2
    assert captured.out == ""
    assert "no CUDA device" in captured.err


def test_gpu_bench_cli_reports_invalid_rules(tmp_path, capsys):
    pcap_path, _ = _write_sample_pcap(tmp_path)
    bad_rules = tmp_path / "bad.yaml"
    bad_rules.write_text("default_action: nope\n", encoding="utf-8")
    rc = main(
        ["gpu-bench", "--rules", str(bad_rules), "--batch-sizes", "4", str(pcap_path)]
    )
    captured = capsys.readouterr()
    assert rc == 2
    assert "error:" in captured.err


def test_gpu_bench_cli_missing_pcap(tmp_path, capsys):
    _, rules_path = _write_sample_pcap(tmp_path)
    rc = main(
        [
            "gpu-bench",
            "--rules",
            str(rules_path),
            "--batch-sizes",
            "4",
            str(tmp_path / "missing.pcap"),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 1
    assert "cannot read pcap file" in captured.err


def test_gpu_bench_cli_bad_pcap(tmp_path, capsys):
    _, rules_path = _write_sample_pcap(tmp_path)
    bad_path = tmp_path / "bad.pcap"
    bad_path.write_bytes(b"\x0a\x0d\x0d\x0a" + b"\x00" * 24)
    rc = main(
        ["gpu-bench", "--rules", str(rules_path), "--batch-sizes", "4", str(bad_path)]
    )
    captured = capsys.readouterr()
    assert rc == 2
    assert "error:" in captured.err


# --- real RTX 3090 tests ----------------------------------------------------


@requires_gpu
def test_gpu_bench_sweeps_batch_sizes_and_matches_cpu(tmp_path):
    pcap_path, rules_path = _write_sample_pcap(tmp_path)
    ruleset = parse_rules_text(RULES)
    frames = _sample_frames()
    result = benchmark_gpu_classify(
        ruleset,
        pcap_path,
        batch_sizes=(1, 3, 10, 64),
        repeats=2,
        warmup=1,
        threads_per_block=128,
        rules_path=rules_path,
    )
    assert result.packets == 10
    assert result.rules_count == 3
    assert result.gpu_device and "RTX 3090" in result.gpu_device
    assert result.threads_per_block == 128
    assert result.repeats == 2
    assert result.warmup == 1
    assert result.rule_table_upload_bytes == 3 * 12 * 8
    assert result.rule_table_upload_seconds >= 0.0
    assert result.summary == _expected_cpu_summary()
    assert [sweep.batch_size for sweep in result.sweeps] == [1, 3, 10, 64]
    assert [sweep.batches_per_run for sweep in result.sweeps] == [10, 4, 1, 1]
    for sweep in result.sweeps:
        assert sweep.packets == 10
        assert len(sweep.runs) == 2
        assert sweep.summary == _expected_cpu_summary()
        expected_upload = 0
        for chunk in split_batches(frames, sweep.batch_size):
            chunk_width = max(1, max(len(frame) for frame in chunk))
            expected_upload += len(chunk) * chunk_width + len(chunk) * 4
        assert sweep.upload_bytes == expected_upload
        assert sweep.download_bytes == 10 * (
            HEADER_BYTES_PER_PACKET + VERDICT_BYTES_PER_PACKET
        )
        for run in sweep.runs:
            assert run.pack_seconds >= 0.0
            assert run.h2d_seconds >= 0.0
            assert run.kernel_seconds >= 0.0
            assert run.d2h_seconds >= 0.0
            assert run.host_seconds >= 0.0
            assert run.total_seconds > 0.0
            assert run.summary == _expected_cpu_summary()
            assert run.upload_bytes == sweep.upload_bytes
            assert run.download_bytes == sweep.download_bytes
        assert 0.0 <= sweep.transfer_overhead_fraction() <= 1.0
        assert 0.0 <= sweep.kernel_fraction() <= 1.0
        assert sweep.throughput()["packets_per_second"] > 0.0
        assert sweep.throughput()["nanoseconds_per_packet"] > 0.0
    assert result.best_batch_size() in (1, 3, 10, 64)


def test_pack_frames_width_used_for_upload_bytes(tmp_path):
    # Pure helper sanity check that does not need a GPU.
    frames = _sample_frames()
    matrix, lengths = pack_frames(frames)
    assert matrix.shape == (10, max(len(frame) for frame in frames))
    assert int(lengths.sum()) == sum(len(frame) for frame in frames)


@requires_gpu
def test_gpu_bench_empty_pcap(tmp_path):
    pcap_path = tmp_path / "empty.pcap"
    pcap_path.write_bytes(pcapgen.pcap([]))
    ruleset = parse_rules_text(RULES)
    result = benchmark_gpu_classify(
        ruleset, pcap_path, batch_sizes=(4,), repeats=1, warmup=0
    )
    assert result.packets == 0
    sweep = result.sweeps[0]
    assert sweep.batches_per_run == 0
    assert sweep.throughput()["packets_per_second"] == 0.0
    assert sweep.summary["packets"] == 0
    assert sweep.summary["default_hits"] == 0
    assert all(rule["hits"] == 0 for rule in sweep.summary["rules"])
    assert sweep.upload_bytes == 0
    assert sweep.download_bytes == 0


@requires_gpu
def test_gpu_bench_cli_text_and_json(tmp_path, capsys):
    pcap_path, rules_path = _write_sample_pcap(tmp_path)
    assert main(["pcap", "--json", "--rules", str(rules_path), str(pcap_path)]) == 0
    cpu_doc = json.loads(capsys.readouterr().out)

    rc = main(
        [
            "gpu-bench",
            "--rules",
            str(rules_path),
            "--batch-sizes",
            "4,10",
            "--repeat",
            "1",
            "--warmup",
            "0",
            "--json",
            str(pcap_path),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    doc = json.loads(captured.out)
    assert doc["engine"] == "gpu-classifier"
    assert doc["gpu"]
    assert doc["pcap"] == str(pcap_path)
    assert doc["rules"] == str(rules_path)
    assert doc["packets"] == 10
    assert doc["counters"] == {
        "packets": cpu_doc["packets"],
        "default_action": cpu_doc["default_action"],
        "default_hits": cpu_doc["default_hits"],
        "rules": cpu_doc["rules"],
    }
    assert [sweep["batch_size"] for sweep in doc["sweeps"]] == [4, 10]
    assert [sweep["batches_per_run"] for sweep in doc["sweeps"]] == [3, 1]
    assert doc["best_batch_size"] in (4, 10)
    for sweep in doc["sweeps"]:
        assert set(sweep["timings_seconds"]) == {
            "pack",
            "h2d",
            "kernel",
            "d2h",
            "host",
            "transfer",
            "total",
        }
        assert sweep["counters"] == doc["counters"]
        assert sweep["transfer_bytes"]["upload"] > 0
        assert sweep["transfer_bytes"]["download"] == (
            10 * (HEADER_BYTES_PER_PACKET + VERDICT_BYTES_PER_PACKET)
        )

    rc = main(
        [
            "gpu-bench",
            "--rules",
            str(rules_path),
            "--batch-sizes",
            "4,10",
            "--repeat",
            "1",
            "--warmup",
            "0",
            str(pcap_path),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    out = captured.out
    assert "Engine: gpu-classifier" in out
    assert "GPU: " in out
    assert f"Pcap: {pcap_path} (10 packets," in out
    assert f"Rules: {rules_path} (3 rules, default drop)" in out
    assert "Threads per block: 256" in out
    assert "Repeats: 1 (warmup 0)" in out
    assert "Rule table upload:" in out
    assert "Batch size 4: 3 batches/run" in out
    assert "Batch size 10: 1 batches/run" in out
    assert "Best batch size by throughput:" in out
    assert "Counters: 10 packets, default (drop) 4" in out
    assert "Rule allow-web (accept): 2" in out
