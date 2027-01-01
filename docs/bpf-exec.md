# BPF syscall executor (`firebreak.bpfexec`)

`firebreak.bpfabi` ([bpf-abi.md](bpf-abi.md)) encodes the Linux
`union bpf_attr` payloads and plans the XDP verdict load as
`BPF_MAP_CREATE` -> `BPF_PROG_LOAD` -> `BPF_LINK_CREATE`, but the plan is
just bytes with placeholder addresses and fds. `firebreak.bpfexec` executes
that plan: it allocates the instruction and license buffers in the process
address space, patches their real addresses into the `BPF_PROG_LOAD`
attribute, passes the real file descriptors between the calls, and returns an
open session that owns the map, program, and link fds and publishes verdict
entries through the verdict map.

## Syscall boundary

```python
from firebreak.bpfabi import BpfXdpLoadPlan
from firebreak.bpfexec import execute_bpf_load

plan = BpfXdpLoadPlan(ifindex=2, map_slots=256, value_size=16, program=prog)
with execute_bpf_load(plan) as session:
    session.update_slot(frame_slot, entry_bytes)
```

- `LinuxBpfSyscall` issues `syscall(__NR_bpf, command, attr, len)` through
  libc/ctypes (x86_64 321, aarch64 280), checks the return value, and turns a
  negative return plus `errno` into `BpfSyscallError(command, errno)` with the
  command name (`BPF_PROG_LOAD`), the errno value, and the errno name
  (`EPERM`). Instantiating it on a non-Linux host raises `BpfPlatformError`.
- `bpf_syscall_number(machine=None)` resolves the `__NR_bpf` number for a
  machine name (`x86_64`/`amd64`, `aarch64`/`arm64`); anything else raises
  `BpfPlatformError`.
- The syscall boundary is a plain callable `(command, payload) -> int` that
  returns the fd (or `0` for map element commands) and raises
  `BpfSyscallError` on failure. `execute_bpf_load(plan, program=None,
  syscall=None, close_fd=None)` defaults `syscall` to `LinuxBpfSyscall` and
  `close_fd` to `os.close`; tests and other hosts pass a simulated kernel.

`execute_bpf_load` resolves the instruction bytes from `program`, falling
back to the bytes the plan was built from (`BpfXdpLoadPlan.program`), and
rejects a program that is not exactly `plan.program_size` bytes.
`program_for_map_fd`, when supplied, is called with the `map_fd` returned
by `BPF_MAP_CREATE` and must return replacement instruction bytes of the
same length; they are copied into the live instruction buffer before
`BPF_PROG_LOAD` and kept on the session, and a bad callback/result rolls
back the map fd. That is how [xdp-load.md](xdp-load.md) patches the verdict
program's `ld_map` map-fd immediate. It then:

1. allocates the instruction buffer and the NUL-terminated license buffer
   and reads their addresses (`insns_addr`/`license_addr`);
2. issues `BPF_MAP_CREATE` with the plan's array map attributes and keeps the
   returned `map_fd`;
3. issues `BPF_PROG_LOAD` with `insns`, `license`, and `insn_cnt` of the
   real buffers and the returned `prog_fd`;
4. issues `BPF_LINK_CREATE` with `prog_fd` and `target_ifindex` and keeps the
   returned `link_fd`.

If any call fails, every fd opened earlier is closed in reverse order (prog
before map) before the error is re-raised, so a failed load leaks neither the
verdict map nor the program. A close error during rollback is ignored so the
original syscall error is the one reported.

## Session

`BpfLoadSession` holds `plan`, `program`, the three fds (`map_fd`, `prog_fd`,
`link_fd`, also as `fds`), the buffer addresses and sizes, and the executed
`calls` (`BpfSyscallCall` records, including map element calls).

- `close()` closes link, prog, and map fds in that reverse order, attempting
  every close even if one fails. Closed fds are recorded in `closed_fds`;
  closing twice is a no-op. If a close failed, `BpfExecError` lists every
  failure after all three closes were attempted. The session is also a
  context manager.
- `update_slot(slot, value, flags=BPF_ANY)` writes exactly `value_size` bytes
  to the verdict-map slot via `BPF_MAP_UPDATE_ELEM`; `flags` accepts
  `BPF_ANY`/`BPF_NOEXIST`/`BPF_EXIST` (plus `BPF_F_LOCK`).
- `lookup_slot(slot)` reads `value_size` bytes via `BPF_MAP_LOOKUP_ELEM`.
- `delete_slot(slot)` removes the slot via `BPF_MAP_DELETE_ELEM`.

The slot index is the little-endian u32 map key and is bounds-checked
against `plan.map_slots`; a non-integer, negative, or out-of-range slot and a
wrong-sized value raise `ValueError` before any syscall. Element calls copy
through real key/value buffers, so the kernel writes straight into the
session's buffer. `to_dict()` renders the session as one JSON-friendly
document (fds, buffers, executed calls with payload hex).

`describe_bpf_load(plan, program=None)` resolves the same load without
issuing syscalls: map/program/link attributes, buffer sizes, expected
payload sizes and the fd flow (`BPF_MAP_CREATE -> map_fd`,
`BPF_PROG_LOAD(insns, license) -> prog_fd`,
`BPF_LINK_CREATE(prog_fd, ifindex) -> link_fd`).

## CLI

```
python -m firebreak bpf-exec --program prog.bin --ifindex 2 --map-slots 256
python -m firebreak bpf-exec --program prog.bin --dry-run --json
```

Options: `--ifindex N` (default 1), `--map-slots N` (power of two, default
256), `--value-size N` (default 16), `--map-flags FLAGS`, `--map-name NAME`,
`--program FILE` (required raw eBPF instruction bytes, 8 bytes per
instruction), `--license TEXT` (default `GPL`), `--prog-name NAME`,
`--prog-flags FLAGS`, `--dry-run`, and `--json`.

- `--dry-run` prints the resolved load without issuing syscalls: the plan
  summary, map/program/link attributes and `bpf_attr` sizes, buffer sizes,
  and the ordered syscalls with their result fds. Usable on any host.
- Without `--dry-run`, the load is executed with the real `bpf()` syscall and
the CLI prints `BPF loaded: ...` and the fds, or the session document with
`--json`. The fds are closed on exit (the link is detached again), so
`bpf-exec` proves the load works rather than holding the interface attached.
- On a non-Linux host without `--dry-run` it exits `2` with
  `error: bpf() syscalls require Linux, this host is 'win32' ...`. A missing
  `--program`, a bad config, or a syscall failure also exits `2`; an
  unreadable `--program` file exits `1`.

A reusable production simulated kernel,
`firebreak.bpfsim.SimulatedBpfKernel`, implements this same syscall and
`close_fd` boundary for offline CLI runs (it drives
`xdp-adapter --verdict-program`; see [xdp-program-path.md](xdp-program-path.md))
and is what the `tests/test_bpfsim.py` suite covers.

## Testing on the RTX 3090 host

The syscall boundary is injectable, so the executor is tested on Windows with
a simulated kernel: the fake decodes `union bpf_attr` from each payload and
reads the instruction, license, key, and value buffers through the patched
pointers (`ctypes.string_at`/`memmove`), proving the pointer plumbing, fd
flow, rollback, and map slot round-trips without a Linux kernel.
`tests/test_bpfexec.py` covers the per-machine syscall numbers, the ctypes
wrapper (fake libc, errno translation), plan execution and pointer patching,
rollback on `BPF_PROG_LOAD`/`BPF_LINK_CREATE` failures, close ordering and
error reporting, slot bounds/value validation, and the `bpf-exec` CLI
text/JSON/error paths.

## Blood port (dry run)

The Blood rewrite ports the dry-run description in `blood/bpfexec.blood` (`describe_bpf_load` and the `firebreak bpf-exec --dry-run` text / `--json` renderers); output is byte-identical to the Python CLI on the shared fixtures (`blood/fixtures/bpf-exec.*`). Real and simulated `bpf()` syscall execution (`BpfLoadSession`, `LinuxBpfSyscall`, `SimulatedBpfSyscall`) stays in Python for now; non-dry-run Blood runs exit 2.

## Out of scope

Real `bpf()` syscalls against a live kernel from the Windows host (there is
none), libbpf/SEC object generation, and the AF_XDP/DPDK socket adapters.
The eBPF instruction model, verdict program assembly, and in-process
interpreter are in [xdp-program.md](xdp-program.md)
(`firebreak xdp-program`; its `--output FILE` bytes are what
`bpf-plan`/`bpf-exec --program` accept).
Kernel object-info queries (`BPF_OBJ_GET_INFO_BY_FD`) and bpffs pinning
(`BPF_OBJ_PIN`/`BPF_OBJ_GET`) are in [bpf-info.md](bpf-info.md).
