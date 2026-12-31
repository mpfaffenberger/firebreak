# GPU build/test environment on the RTX 3090 host

This records the minimal working GPU toolchain provisioned on the Windows test
host so later runs can reuse it instead of re-installing.
For packaging, editable installs, wheel builds, and the `firebreak doctor`
self-check, see [setup.md](setup.md).

## Host and device

- Host: Windows `Aureole` (host id `d2389ccd-a3d9-41d0-92a7-7eb7e7824208`)
- GPU: NVIDIA GeForce RTX 3090, 24 GB, compute capability 8.6
- Driver: 556.12 (`C:\Windows\System32\nvcuda.dll` present)
- Python: 3.12.4 (Anaconda base environment)
- NumPy: 1.26.4, Numba: 0.59.1, llvmlite: 0.42.0

## Starting state

- `nvidia-smi` could see the RTX 3090.
- No CUDA toolkit / `nvcc` was installed (`C:\Program Files\NVIDIA GPU Computing Toolkit` absent).
- Numba was installed, but `numba.cuda.is_available()` returned `False` because
  Numba could not find `libNVVM`, libdevice, or CUDA runtime DLLs.

## Minimal toolchain provisioning

The stack for Phase 1 is Python + Numba CUDA. Numba compiles CUDA kernels to
PTX with NVVM and loads/executes them through the installed NVIDIA driver; a
full CUDA Toolkit and `nvcc` are not required.

Installed into the existing Anaconda base environment from the `nvidia` conda
channel (~27 MB total):

```powershell
conda install -y -c nvidia cuda-nvvm=12.6.85 cuda-cudart=12.6.77
```

This provides:

- `%CONDA_PREFIX%\Library\nvvm\bin\nvvm64.dll` and `Library\nvvm\libdevice`
  (Numba auto-detects these NVIDIA conda package locations), and
- CUDA runtime DLLs in `%CONDA_PREFIX%\Library\bin`.

Note: on Windows the installer's activation hook can print a harmless
`'tivate" reactivate' is not recognized` warning and return a nonzero exit
code even when installation succeeds. Verify with `conda list | findstr cuda`
and the checks below.

Not installed (not needed for the Numba CUDA path): `nvcc`, CUDA C++ compiler,
CuPy, PyTorch. If a later phase needs `nvcc` or C++/CuPy kernels, install
`cuda-nvcc` / `cuda-toolkit` from the `nvidia` channel and update this document.

## Verification

```powershell
python -c "from numba import cuda; print(cuda.is_available())"
# True

python -m pytest tests/test_gpu_smoke.py -v
# 1 passed
```

`tests/test_gpu_smoke.py` uploads two NumPy arrays to the device, runs a Numba
CUDA vector-add kernel, copies the result back, and checks exact equality. It
is skipped automatically when no CUDA device/toolchain is available. Verified
on 2026-12-30 on the RTX 3090:

```
available: True
match: True [ 0.  3.  6.  9. 12.]
device: b'NVIDIA GeForce RTX 3090'
```

The Phase 1 GPU header parser uses the same stack (NumPy + Numba CUDA, no
`nvcc`). Verify it on the RTX 3090 with:

```powershell
python -m pytest tests/test_gpu_parser.py -v
# 13 passed
```

Verified on 2026-12-30 on the RTX 3090: `tests/test_gpu_parser.py` 13 passed
(CPU-vs-GPU differential fixtures, 400-frame mutation fuzz, multi-block batch,
CLI output) and the full suite 110 passed.

The Phase 1 GPU classifier and benchmark use the same stack. Verify them on
the RTX 3090 with:

```powershell
python -m pytest tests/test_gpu_classifier.py tests/test_gpu_bench.py -v
# 17 passed + 15 passed
```

Verified on 2026-12-30 on the RTX 3090: `tests/test_gpu_bench.py` 15 passed
(batch-size sweep against CPU counters, transfer byte accounting, empty pcap,
CLI text/JSON) and the full suite 142 passed.

The Phase 2 double-buffered GPU rule tables (`firebreak.gpu.GpuRuleBuffers`)
use the same stack. Verify them on the RTX 3090 with:

```powershell
python -m pytest tests/test_gpu_reload.py -v
# 4 passed
```

Verified on 2026-12-30 on the RTX 3090: `tests/test_gpu_reload.py` 4 passed
(staged rules leave the active device table and results unchanged, activation
switches each generation to the CPU reference output, pending replacement,
multi-block batches and the no-CUDA guard) and the full suite 179 passed.

The Phase 2 CPU reference NAT stage (`firebreak.nat`) uses no GPU code but
is verified with the same full-suite run on the RTX 3090 host:

```powershell
python -m pytest tests/test_nat.py -v
# 41 passed
```

Verified on 2026-12-30 on the RTX 3090: `tests/test_nat.py` 41 passed and
the full suite 220 passed (including the GPU parser/classifier/benchmark
and double-buffered rule-table tests on the device).

The Phase 4 live path stage (`firebreak.livepath`) has a CPU engine and a GPU
engine that reuses `firebreak.gpu.GpuRuleBuffers`. Verify the differential
live-decision tests on the RTX 3090 with:

```powershell
python -m pytest tests/test_gpu_livepath.py -v
# 8 passed
```

Verified on 2026-12-30 on the RTX 3090: `tests/test_gpu_livepath.py` 8 passed
(GPU vs CPU live decisions and counters, unparsed-frame fail-closed with an
`accept` default, 120-frame multi-block batch, simulated GPU fault drops the
batch and recovers, CLI CPU/GPU parity and GPU-unavailable guard) and the
full suite 343 passed.

The Phase 4 ingress ring and live path (`firebreak.ingest`) use the same
GPU engine through `firebreak ingest --engine gpu`. Verify them on the RTX
3090 with:

```powershell
python -m pytest tests/test_gpu_ingest.py -v
# 4 passed
```
Verified on 2026-12-30 on the RTX 3090: `tests/test_gpu_ingest.py` 4 passed
(GPU vs CPU ingest decisions and ring counters, GPU/CPU CLI JSON parity,
GPU text output naming the RTX 3090, GPU-unavailable guard).

The Phase 5 benchmark-suite metric families (`firebreak.telemetry.bench_suite_metrics`,
`firebreak bench-suite --prometheus/--dashboard/--otlp-file`) are verified with a
real RTX 3090 `firebreak gpu-bench --json` report through
`tests/test_gpu_benchsuite_export.py`. Verify on the RTX 3090 with:

```powershell
python -m pytest tests/test_telemetry_benchsuite.py tests/test_gpu_benchsuite_export.py -v
# 10 passed + 1 passed
```

Verified on 2026-12-30 on the RTX 3090: `tests/test_telemetry_benchsuite.py` 10
passed (suite/check labels, pass and fail gates, omitted null change fractions,
validation errors, CLI `--prometheus`/`--dashboard`/`--otlp-file` exports and
error exits) and `tests/test_gpu_benchsuite_export.py` 1 passed (`gpu-bench
--json` on the RTX 3090 feeding a `gpu-classifier` check through `bench-suite
--prometheus/--otlp-file`, with the check's candidate packets/s matching the
GPU sweep) and the full suite 634 passed.

The multi-queue DPDK telemetry export (`dpdk_queue_model_metrics`,
`firebreak dpdk-mq-replay --prometheus/--dashboard/--otlp-file`) is verified
on the RTX 3090 through `tests/test_gpu_pipeline_export.py`. Verified on
2026-12-30: `tests/test_gpu_pipeline_export.py` 4 passed (GPU/CPU export
parity for the `firebreak_dpdk_mq_*` family with GPU engine labels and one
`firebreak_build_info`), `tests/test_telemetry_pipeline.py` 15 passed, and
the full suite 723 passed.

The multi-queue DPDK HTTP scrape endpoint (`firebreak dpdk-mq-replay
--serve`) is verified on the RTX 3090 through
`tests/test_gpu_pipeline_serve.py`. Verified on 2026-12-30:
`tests/test_gpu_pipeline_serve.py` 7 passed (GPU markers including
`firebreak_dpdk_mq_mbuf_size`, `gpu-live` labels, `firebreak_live_gpu_info`,
and clean `--json` stdout for `dpdk-mq-replay`), `tests/test_pipeline_serve.py`
25 passed on the CPU reference, `tests/test_gpu_dpdkqueue.py` 4 passed, the
full suite 773 passed, and flake8 clean.


The multi-segment mbuf chain support in the multi-queue DPDK model
(`DpdkQueuePort(max_segments=3)` and `firebreak dpdk-mq-replay --mbuf-segments 3`)
is verified on the RTX 3090 through `tests/test_gpu_dpdkqueue.py`: jumbo frames
span multiple mbuf segments on the GPU engine and match the CPU reference for
decisions, queue counters, and transmitted payloads, and the CLI JSON/text
outputs match. Verified on 2026-12-31: `tests/test_gpu_dpdkqueue.py` 6 passed
(GPU: NVIDIA GeForce RTX 3090), `tests/test_dpdkqueue.py` 17 passed,
`tests/test_telemetry_pipeline.py` 17 passed, the full suite 807 passed, and
flake8 clean.
