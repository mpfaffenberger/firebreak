"""Real CUDA smoke test for the RTX 3090 host.

Skipped automatically when no CUDA device or toolchain is available. On the
Aureole RTX 3090 host (see docs/gpu-environment.md) this must run for real:

    python -m pytest tests/test_gpu_smoke.py -v
"""

from __future__ import annotations

import numpy as np
import pytest

pytest.importorskip("numba")
from numba import cuda  # noqa: E402

pytestmark = pytest.mark.skipif(
    not cuda.is_available(), reason="CUDA GPU or Numba CUDA toolchain unavailable"
)


def _device_name() -> str:
    name = cuda.get_current_device().name
    if isinstance(name, bytes):
        name = name.decode("utf-8", "replace")
    return str(name)


def test_cuda_vector_add():
    @cuda.jit
    def add(a, b, out):
        i = cuda.grid(1)
        if i < a.size:
            out[i] = a[i] + b[i]

    n = 65536
    a = np.arange(n, dtype=np.float32)
    b = a * 2.0
    d_a = cuda.to_device(a)
    d_b = cuda.to_device(b)
    d_out = cuda.device_array_like(a)
    threads_per_block = 256
    blocks = (n + threads_per_block - 1) // threads_per_block
    add[blocks, threads_per_block](d_a, d_b, d_out)
    cuda.synchronize()
    result = d_out.copy_to_host()
    assert np.array_equal(result, a + b)
    assert _device_name()
