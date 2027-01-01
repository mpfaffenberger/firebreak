# AF_XDP socket setup executor (`firebreak.xdpexec`)

`firebreak.xdpabi` ([xdp-abi.md](xdp-abi.md)) encodes the `if_xdp.h`
structures and plans an AF_XDP socket setup - `XDP_UMEM_REG`, the four ring
size setsockopts, `XDP_MMAP_OFFSETS`, the four ring mmap regions, and the
bind `sockaddr_xdp` - but makes no syscalls. `firebreak.xdpexec` executes
that plan, mirroring `firebreak.bpfexec` on the `bpf()` side: it opens the
socket, allocates and registers UMEM, issues the ordered options, reads the
kernel's ring offsets, maps the rings, binds the socket, and returns an open
session that owns the fd and mappings.

## Syscall boundary

```python
from firebreak.xdpabi import XdpSocketPlan
from firebreak.xdpexec import execute_xdp_socket

plan = XdpSocketPlan(ifindex=2, chunk_count=2048, rx_ring_size=64, tx_ring_size=64)
with execute_xdp_socket(plan) as session:
    rx = session.mapping("rx")
```

- `LinuxXdpSocketSyscall` issues `socket(AF_XDP, SOCK_RAW, 0)`,
  `setsockopt(SOL_XDP, ...)`, `getsockopt(SOL_XDP, XDP_MMAP_OFFSETS)`,
  `mmap`/`munmap`, `bind`, and `close` through libc/ctypes, checks each return
  value, and turns a failure plus `errno` into `XdpSyscallError(operation,
  errno)` with the operation name, the errno value, and the errno name
  (`EPERM`). Instantiating it on a non-Linux host raises `XdpPlatformError`.
- The syscall boundary is a plain object with `socket`, `setsockopt`,
  `getsockopt`, `mmap`, `munmap`, `bind`, and `close` methods, so tests and
  other hosts pass a simulated kernel. `execute_xdp_socket(plan,
  syscall=None, umem_data=None, umem_reg_version=2)` defaults `syscall` to
  `LinuxXdpSocketSyscall`.

`execute_xdp_socket` issues the steps in this order:

1. `socket(AF_XDP, SOCK_RAW, 0)` and keeps the returned fd;
2. when `plan.umem_addr == 0`, allocates a page-aligned buffer of
   `plan.umem_allocation_length` bytes (over-allocated by one page so the
   base can be page-aligned; optionally seeded with `umem_data`) and patches
   its real address into the `XDP_UMEM_REG` payload; a non-zero
   `plan.umem_addr` is registered as-is;
3. the five ordered `setsockopt` calls (`XDP_UMEM_REG`,
   `XDP_UMEM_FILL_RING`, `XDP_UMEM_COMPLETION_RING`, `XDP_RX_RING`,
   `XDP_TX_RING`);
4. `getsockopt(XDP_MMAP_OFFSETS)` decoded into `XdpMmapOffsets` (v1 or v2);
5. `mmap` of the RX, TX, FILL, and COMPLETION regions at the byte offsets
   from `plan.mmap_regions(offsets)` with `PROT_READ|PROT_WRITE` and
   `MAP_SHARED`;
6. `bind(plan.bind_bytes())`.

If any step fails, the regions mapped so far are unmapped in reverse order
and the fd is closed before the error is re-raised, so a failed setup leaks
neither mappings nor the socket. A close error during rollback is ignored so
the original syscall error is reported.

## Session

`XdpSocketSession` holds `plan`, `fd`, the registered `umem_addr`, the
allocated `umem_size`/`umem_allocated` flag, the `XdpMmapOffsets` returned by
the kernel, the four `XdpMapping` records, and the executed `calls`
(`XdpCallRecord` records).

- `mapping(name)` returns the mapping for `"rx"`, `"tx"`, `"fill"`, or
  `"completion"`.
- `close()` unmaps every ring region (in reverse mapping order) and closes
  the fd last, attempting every cleanup even if one fails. Unmapped names are
  recorded in `closed_mappings` and the closed fd in `closed_fd`; closing
  twice is a no-op. If a cleanup failed, `XdpExecError` lists every failure
  after all cleanups were attempted. The session is also a context manager.
- `to_dict()` renders the session as one JSON-friendly document (plan
  document with the kernel offsets, fd, UMEM allocation, mappings with
  addresses, and executed calls).

## Statistics and options queries

`XdpSocketSession.statistics()` issues `getsockopt(fd, SOL_XDP,
XDP_STATISTICS)` through the same injectable boundary, decodes the
`xdp_statistics` counters (shorter payloads from older kernels zero-fill the
counters they did not report), appends an `XdpCallRecord` to `calls`, caches
the result in `statistics_result`, and returns the `XdpStatistics`.
`options()` does the same for `XDP_OPTIONS`, returning the decoded
`XdpOptions` flags (`zerocopy` for `XDP_OPTIONS_ZEROCOPY`). Both raise
`XdpSyscallError` when the kernel rejects the query, `XdpExecError` for a
malformed payload, and `XdpExecError` when the session is already closed.
`to_dict()` adds `statistics` and `options` (the decoded documents, or
`null` until the first query).

`describe_xdp_socket(plan, offsets=None, umem_reg_version=2)` resolves the
same setup without syscalls: the plan document plus the ordered `sequence`
of calls and ring mmaps. Without `offsets` it previews the reference x86_64
v2 layout (`reference_mmap_offsets(2)`) labeled `reference-v2`; a real run
always maps the kernel-reported offsets.

## CLI

```
python -m firebreak xdp-exec --ifindex 2 --chunks 2048 --dry-run
python -m firebreak xdp-exec --rx-ring-size 128 --tx-ring-size 32 --dry-run --json
python -m firebreak xdp-exec --query-statistics --query-options --dry-run
```

Options match `xdp-config`: `--ifindex N`, `--queue N`, `--chunk-size N`,
`--chunks N`, `--headroom N`, `--rx-ring-size N`, `--tx-ring-size N`,
`--umem-addr ADDR`, `--page-size N`, `--bind-flags FLAGS`,
`--shared-umem-fd FD`, `--umem-flags FLAGS`, `--tx-metadata-len N`,
`--umem-reg-version {1,2}`, plus `--query-statistics`, `--query-options`,
`--dry-run`, and `--json`.

- `--dry-run` prints the resolved setup without issuing syscalls (the
  ordered calls, UMEM allocation, ring mmaps from the reference layout, and
  bind), or the plan document with `--json`. Usable on any host.
- `--query-statistics` and `--query-options` query `XDP_STATISTICS` and
  `XDP_OPTIONS` after bind on Linux and include the decoded records in the
  session text/JSON output (`Statistics:` / `Options:` lines). With
  `--dry-run` the same flags preview the two getsockopt steps in the
  `sequence` and list them in `queries`; a failed query still closes the
  session and exits `1`.
- Without `--dry-run`, the setup is executed with the real syscalls and the
  CLI prints the session summary, or the session document with `--json`.
  The session is closed on exit (rings unmapped, fd closed), so `xdp-exec`
  proves the socket setup works rather than holding a socket open.
- On a non-Linux host without `--dry-run` it exits `2` with
  `error: AF_XDP socket syscalls require Linux, this host is 'win32' ...`. A
  bad config also exits `2`; a close failure exits `1`.

## Testing on the RTX 3090 host

The syscall boundary is injectable, so the executor is tested on Windows with
a simulated kernel (`firebreak.xdpsim.SimulatedXdpKernel` packages a
reusable one for the pump adapter and `firebreak xdp-adapter` CLI; see
[xdp-adapter.md](xdp-adapter.md)): the tests decode `xdp_umem_reg` from each setsockopt
payload, read the patched UMEM memory through `ctypes`, return a packed
`xdp_mmap_offsets` payload from `getsockopt`, records mmap offsets and bind bytes, and tracks unmaps/fd
closes. `tests/test_xdpexec.py` covers the ctypes wrapper (fake libc, errno
translation, platform guard), plan execution and UMEM address patching,
UMEM seeding, explicit addresses, v1/v2 offsets decode, rollback on failures
at every stage, close ordering and error reporting, `describe_xdp_socket`,
and the `xdp-exec` CLI text/JSON/error paths. It also covers the
`XDP_STATISTICS`/`XDP_OPTIONS` queries: the simulated kernel serves both
payloads, short statistics payloads zero-fill, closed-session queries raise,
kernel errors and malformed/oversized/non-bytes payloads surface as
`XdpSyscallError`/`XdpExecError`, `describe_xdp_socket` previews the query
steps, and the CLI dry-run and session text output include the decoded
records.

## Blood port

The offline `--dry-run` description (`describe_xdp_socket` and the
`firebreak xdp-exec` dry-run CLI: text, `--json`, `--query-statistics`,
`--query-options`) is ported to Blood in `blood/xdpexec.blood` and verified
against the Python oracle on shared fixtures; the non-dry-run executor, the
injectable syscall boundary and the simulated-kernel session tests remain
Python-only.

## Out of scope

The `poll()`/`sendto()` wakeup and readiness I/O layer lives in
`firebreak.xdpio` (see [xdp-io.md](xdp-io.md)) and the ring packet pump
loop lives in `firebreak.xdppump` (see [xdp-pump.md](xdp-pump.md)); a live
Linux adapter loop attaching them to `XdpSource`/`XdpVerdictSink`,
multi-queue AF_XDP, real AF_XDP syscalls against a live kernel from the
Windows host (there is none), and real kernel program loading remain out
of scope; the eBPF instruction model/interpreter is in
[xdp-program.md](xdp-program.md).
