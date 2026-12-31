# XDP verdict program loader (`firebreak.xdpload`)

`firebreak.xdpprogram` ([xdp-program.md](xdp-program.md)) builds the eBPF XDP
verdict program with a placeholder map fd, and `firebreak.bpfexec`
([bpf-exec.md](bpf-exec.md)) executes the `BPF_MAP_CREATE` ->
`BPF_PROG_LOAD` -> `BPF_LINK_CREATE` plan, but the placeholder is still in
the `ld_map` instruction when the program is loaded. The real map fd only
exists after `BPF_MAP_CREATE` returns, so loading the template bytes as-is
would make the program reference the wrong map. `firebreak.xdpload` (`firebreak xdp-load`)
closes that gap: it builds the verdict program and its load plan, re-emits
the program with the real map fd after `BPF_MAP_CREATE`, loads the patched
instructions, and returns a session that publishes and reads the 16-byte
verdict entries the program consumes.

This is still tested against an injectable `bpf()` syscall boundary (a
simulated kernel) on the Windows RTX 3090 host; a real Linux host runs the
same code through `LinuxBpfSyscall`, but no real-kernel load has been run
from this host.

## Load plan and map-fd patch

```python
from firebreak.xdpload import load_xdp_program

with load_xdp_program(ifindex=2, map_slots=256, generation=1) as session:
    session.publish(frame_index=7, action=2)  # XDP_PASS
    assert session.evaluate(7).name == "PASS"
```

- `build_program_load(ifindex=1, *, map_slots=256, generation=0, map_flags=0,
  map_name="firebreak_vmap", license="GPL", prog_name="firebreak_xdp",
  prog_flags=0)` returns an `XdpProgramLoad(program, plan)`: the
  `XdpVerdictProgram` template (map fd `0`) plus the matching
  `BpfXdpLoadPlan` (`value_size == VERDICT_VALUE_SIZE == 16`, same instruction
  bytes, slot count, ifindex, and names).
- `program_with_map_fd(program, map_fd)` re-emits the verdict program with
  its `ld_map`/`BPF_PSEUDO_MAP_FD` immediate set to a non-negative 32-bit
  `map_fd`, leaving slots and generation unchanged.
- `load_xdp_program(...)` runs `execute_bpf_load` with a
  `program_for_map_fd` callback: after `BPF_MAP_CREATE` returns `map_fd`, the
  callback returns the re-emitted instruction bytes, the live instruction
  buffer is rewritten in place before `BPF_PROG_LOAD`, and the patched bytes
  are kept as `session.program.program` and `session.load.program`. A bad
  callback result or any syscall failure rolls back every fd already opened.

`execute_bpf_load` itself gained the optional `program_for_map_fd` hook
(see [bpf-exec.md](bpf-exec.md)); callers that do not need post-create
patching are unchanged.

## Session

`XdpProgramSession` wraps the open `BpfLoadSession` as `session.load` and the
patched `XdpVerdictProgram` as `session.program`:

- `ifindex`, `map_fd`, `prog_fd`, `link_fd`, `fds`, `closed`, `map_slots`,
  `slot_mask`, `generation`, and `calls` delegate to the load/program.
- `slot_for(frame)` returns `frame & slot_mask` after checking `frame` is an
  unsigned 32-bit integer.
- `publish(frame, action, *, generation=None, flags=0)` packs an
  `XdpVerdictEntry(action, frame, generation, flags)` into the frame's masked
  slot with `BPF_MAP_UPDATE_ELEM`. `action` accepts an `XdpAction` or an
  integer code; `generation` defaults to the program's compiled policy
  generation, so entries published for another generation fail closed.
  `flags` carries the log/mark bits (any u32).
- `lookup(frame)` reads the entry back (`BPF_MAP_LOOKUP_ELEM`) and returns it,
  or `None` when the slot is zero-filled (never published or `clear`ed),
  missing (`ENOENT`), or currently holds a different frame's entry (slot
  collision). Other errno values propagate as `BpfSyscallError`.
- `clear(frame)` overwrites the slot with sixteen zero bytes instead of
  deleting it: array maps cannot delete entries, and an all-zero entry is
  fail-closed because action `0` is not `XDP_PASS`.
- `evaluate(frame_index)` runs the loaded instruction bytes through the
  in-process `BpfInterpreter` over the live map (its map-lookup boundary
  reads the session's map and checks the helper's map fd equals the loaded
  one). It returns `XDP_PASS` only when the published entry matches the
  frame and generation with action `XDP_PASS`; every other case (empty map,
  slot collision, stale generation, drop or invalid action, closed map)
  returns `XDP_DROP` or raises the underlying load error.
- `close()` closes link, program, and map fds in reverse order, attempting
  every close and raising `BpfExecError` if any failed; it is idempotent and
the session is a context manager.
- `to_dict()` renders the generation, fds, patched program document, and the
executed load document (including map element calls).

Slots read zero-filled on a fresh array map, which the program treats as
`XDP_DROP`; the program itself also checks `entry.frame` and
`entry.generation`, so a slot overwritten by another frame drops until the
new entry is published.

## Dry run

`describe_xdp_program_load(ifindex=1, ...)` returns the load document without
issuing syscalls: ifindex, generation, map/program/link attributes and
`bpf_attr` sizes, buffer sizes, the disassembly with map fd placeholder `0`,
the `map_fd_patch` record (`ld_map`/`BPF_PSEUDO_MAP_FD ldimm64`),
the fd flow (including the patch step between `BPF_MAP_CREATE` and
`BPF_PROG_LOAD`), and the ordered `MAP_CREATE`/`PROG_LOAD`/`LINK_CREATE`
syscalls. With `verify=True` the document also carries a `verification`
key with the `firebreak.xdpverify` result for the template program.

## CLI: `firebreak xdp-load`

```
python -m firebreak xdp-load --ifindex 2 --map-slots 64 --generation 1 --dry-run
python -m firebreak xdp-load --ifindex 2 --map-slots 64 --generation 1 --json
```

Options: `--ifindex N` (default 1), `--map-slots N` (power of two, default
256), `--generation N` (default 0), `--map-flags FLAGS`, `--map-name NAME`,
`--license TEXT`, `--prog-name NAME`, `--prog-flags FLAGS`, `--dry-run`,
`--verify`, and `--json`.

- `--dry-run` prints the resolved load, map-fd patch, fd flow, syscalls, and
  disassembly (or the JSON document); it works on any host.
- `--verify` runs `firebreak.xdpverify.verify_verdict_program` on the
  template (expecting placeholder map fd 0) before `BPF_MAP_CREATE` and on
  the map-fd-patched program (expecting the returned map fd) before
  `BPF_PROG_LOAD`; dry-run text output gains a `Verification: passed`
  block and JSON gains a `verification` key. Verification failures exit `2`
  with `error: pc N: ...` before any `bpf()` syscall.
- Without `--dry-run`, the load runs with the real `bpf()` syscall, prints the
  loaded fds and patched disassembly, then closes the fds (detaching the
  link) so the CLI proves the load rather than holding the interface
  attached. On a non-Linux host it exits `2` with
  `error: bpf() syscalls require Linux, this host is ...`.
- Invalid configurations exit `2` with `error: ...` on stderr.

## Testing on the RTX 3090 host

The syscall boundary is injectable, so the loader runs offline on Windows
against a simulated `bpf()` kernel that decodes every `union bpf_attr`,
reads the patched instruction buffer through the `insns` pointer, and stores
map elements through the real key/value buffers.

- `tests/test_xdpload.py` covers the load plan/template validation, map-fd
  re-emission, patched instruction bytes seen by `BPF_PROG_LOAD`, rollback on
  program/link failures, publish/lookup/clear/evaluate (including slot
  collisions, stale and invalid generations/actions), absent/errno lookup
  paths, teardown order and error aggregation, dry-run documents, and the
  CLI text/JSON/error/requires-Linux paths.
- `tests/test_gpu_xdpload.py` runs real RTX 3090 tests: GPU
  `GpuBatchClassifier` decisions are published into a loaded session's
  simulated map, evaluated through the patched instruction bytes, and
  matched against the CPU reference; stale generations and two-slot
  collisions fail closed.
- `tests/test_gpu_xdpverify.py` runs 2 real RTX 3090 tests: the program
  bytes loaded by a verified session are re-verified with the patched map
  fd, GPU decisions for 10- and 40-frame batches are published and
  evaluated to match the CPU reference, and a tampered exit action is
  rejected as `disallowed_return`.

The offline program-backed adapter verdict path (`ProgramVerdictPath`,
`ReloadableProgramVerdictPath`, `program_session_loader`,
`firebreak xdp-adapter --verdict-program`) routes `LivePath` decisions through
a loaded and verified session's map and bytecode and reloads the program and
verdict map per policy generation with `--reload`; see
[xdp-program-path.md](xdp-program-path.md).

## Out of scope

Real Linux kernel `bpf()` verification/attach results (no Linux kernel on the
Windows host), kernel verifier behavior beyond the modelled subset (the
offline pre-load model is [firebreak.xdpverify](xdp-verify.md)), and a
live AF_XDP packet loop wired to the loaded program (the offline
program-backed adapter path is in [xdp-program-path.md](xdp-program-path.md)).
