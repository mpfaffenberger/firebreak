# Packaging and setup on the RTX 3090 host

This is the packaging and setup guide for running Firebreak on the Windows
RTX 3090 host (and on a fresh machine), plus the `firebreak doctor`
environment self-check that tells you whether a host is ready for the CPU
path, the GPU path, and the test suite.

For the record of what was provisioned once on the test host, see
[gpu-environment.md](gpu-environment.md).

## What you need

- Python 3.10 or newer (the 3090 host uses Anaconda base, Python 3.12.4).
- PyYAML (runtime dependency).
- Optional `gpu` extra: NumPy and Numba, plus the Numba CUDA libraries from
  the `nvidia` conda channel (no full CUDA Toolkit or `nvcc`).
- Optional `dev` extra: pytest.

The extras are declared in `pyproject.toml`:

```toml
[project.optional-dependencies]
dev = ["pytest>=7.0"]
gpu = ["numpy>=1.24", "numba>=0.59"]

[project.scripts]
firebreak = "firebreak.cli:main"
```

## Set up the 3090 host

1. Use the Anaconda base environment (`C:\Users\<user>\anaconda3`) for the
   GPU path. Numba locates `nvvm` and the CUDA runtime DLLs inside the active
   conda prefix; a plain `venv` without those DLLs on the path reports the GPU
   as unavailable even though `nvidia-smi` works.

2. Install the minimal Numba CUDA toolchain once into the conda prefix
   (about 27 MB, no `nvcc` needed):

   ```powershell
   conda install -y -c nvidia cuda-nvvm=12.6.85 cuda-cudart=12.6.77
   ```

   On Windows the activation hook can print a harmless
   `'tivate" reactivate' is not recognized` warning and return a nonzero exit
   code even when the install succeeded; verify with
   `conda list | findstr cuda` and `firebreak doctor`.

3. Install Firebreak from the repository root:

   ```powershell
   python -m pip install -e ".[dev,gpu]"
   ```

   This provides the `firebreak` console script (`firebreak.cli:main`).
   `python -m firebreak ...` works from the repo root without installing.
   When the dependencies are already present and there is no network access,
   skip build isolation and dependency resolution:

   ```powershell
   python -m pip install --no-deps --no-build-isolation -e .
   ```

4. Check the host:

   ```powershell
   firebreak doctor --require-gpu
   python -m pytest tests/test_gpu_smoke.py -v
   ```

## `firebreak doctor`

`firebreak doctor` runs the environment checks in `firebreak.setupcheck` and
prints one line per check. `--require-gpu` makes the CUDA stack a required
check; `--json` emits the same report as a JSON document.

| Check | Required | What it verifies |
| --- | --- | --- |
| `python` | yes | Python major/minor is at least 3.10 (`requires-python`). |
| `firebreak` | yes | Package version and import path, and whether it is installed as a distribution or run from the source tree. |
| `host` | no | OS, release, and machine type. |
| `yaml` | yes | PyYAML is importable (runtime dependency). |
| `numpy` | no | NumPy is importable (`gpu` extra). Warns when missing. |
| `numba` | no | Numba is importable (`gpu` extra). Warns when missing. |
| `pytest` | no | pytest is importable (`dev` extra). Warns when missing. |
| `gpu` | with `--require-gpu` | Numba CUDA sees a device; reports the device name and compute capability. Without `--require-gpu` a missing GPU is a warning, not a failure. |

Status values are `ok`, `warn`, and `fail`. Exit code is `0` when there are
no failures and `1` otherwise. Optional checks that are missing produce `warn`
(never `fail`) unless the GPU is required, and each warning/failure includes a
setup hint.

Example output on the 3090 host (2026-12-30):

```text
[ok]   python     3.12.4 (requires >= 3.10)
[ok]   firebreak  0.1.0 from source tree (C:\Users\mpfaffenberger\code\firebreak)
                  hint: optional: pip install -e ".[dev]" for the firebreak console script
[ok]   host       Windows 11 (AMD64)
[ok]   yaml       6.0.1
[ok]   numpy      1.26.4 (gpu extra)
[ok]   numba      0.59.1 (gpu extra)
[ok]   pytest     7.4.4 (dev extra)
[ok]   gpu        NVIDIA GeForce RTX 3090 (compute capability 8.6)
Environment ok: 8 ok, 0 warning(s), 0 failure(s)
```

`firebreak doctor --json` emits:

```json
{
  "version": "0.1.0",
  "ok": true,
  "gpu_required": true,
  "summary": {"ok": 8, "warnings": 0, "failures": 0},
  "checks": [
    {
      "name": "gpu",
      "status": "ok",
      "detail": "NVIDIA GeForce RTX 3090 (compute capability 8.6)",
      "required": true,
      "hint": null
    }
  ]
}
```

The real `checks` list contains all eight checks in the table order above.

## Build a wheel

From the repository root:

```powershell
python -m pip wheel --no-deps --no-build-isolation . -w dist
```

This produces `dist\firebreak-0.1.0-py3-none-any.whl` (verified on the 3090
host, setuptools 69.5.1 / wheel 0.43.0). Install it into a target environment
with `python -m pip install dist\firebreak-0.1.0-py3-none-any.whl`; the wheel
installs the `firebreak` console script plus the pure-Python package, and the
`gpu` extras still need NumPy, Numba, and the conda CUDA libraries above.

## Verification checklist

Run from the repository root on the 3090 host:

```powershell
python -m firebreak doctor --require-gpu
python -m pytest tests/test_setupcheck.py tests/test_gpu_setup.py -v
python -m pytest tests/test_gpu_smoke.py -v
python -m pytest -q
python -m flake8 firebreak tests
```

Verified on 2026-12-30 on the RTX 3090 host: `firebreak doctor --require-gpu`
reported the device and compute capability 8.6, `tests/test_setupcheck.py`
13 passed, `tests/test_gpu_setup.py` 4 passed, and the full suite and flake8
are clean (see the PR for the exact counts).

## Troubleshooting

- `gpu` check fails or warns with `no CUDA device or Numba CUDA toolchain
  found`: confirm `nvidia-smi` sees the GPU, confirm
  `conda list | findstr cuda` shows `cuda-nvvm` and `cuda-cudart`, and make
  sure Python is the conda prefix interpreter (not a separate venv). Add the
  `gpu` extra (`pip install -e ".[gpu]"`) if NumPy/Numba are missing too.
- `firebreak` is not recognized: install with `pip install -e ".[dev]"` or run
  `python -m firebreak doctor` from the repository root.
- `yaml` check fails: install PyYAML with `pip install -e "."` (it is the only
  hard runtime dependency).
- `pytest` check warns: install the `dev` extra (`pip install -e ".[dev]"`).