# XDP verdict program verifier (`firebreak.xdpverify`)

The eBPF verdict program emitted by `firebreak.xdpprogram` and patched by
`firebreak.xdpload` is loaded into a real Linux kernel with `BPF_PROG_LOAD`,
and the kernel runs its own eBPF verifier over those instruction bytes first.
`firebreak.xdpverify` is the offline model of that pre-load check over the
instruction subset Firebreak emits: `verify_xdp_program` statically explores
every reachable path with an abstract interpreter and rejects a bad program
with `XdpVerifyError` before any `bpf()` syscall. `verify_verdict_program`
adds the fail-closed contract of the verdict program (every reachable
`exit` must provably return `XDP_DROP` or `XDP_PASS`).

This is a static model, not the Linux kernel verifier. It makes no syscalls,
only covers the instruction subset in `firebreak.xdpprogram`, and rejects
anything outside that subset. The `firebreak xdp-verify` CLI verifies a raw
program file or the standard verdict program emitted for given map
parameters, and `firebreak xdp-load --verify` runs the same check on the
template and the map-fd-patched program before `BPF_PROG_LOAD`.

The instruction model, static verifier and the `firebreak xdp-verify` CLI
(text, `--json` and `error:` stderr behavior) are ported to Blood
(`blood/xdpverify.blood`, `firebreak xdp-verify`); the `xdp-load --verify`
wiring, the interpreter and the verdict value codecs remain Python-only for
now.

## What is checked

- **Encoding and size.** The program is non-empty, its length is a multiple
  of 8 bytes, it has at most `max_insns` instructions (default
  `BPF_MAXINSNS`), registers are `r0`..`r10`, and every `ldimm64` has a
  zeroed continuation slot (a map `ldimm64` must also have a zero high imm).
- **Opcode subset.** Only the opcodes the interpreter supports: ALU/ALU64
  `add`, `sub`, `mul`, `div`, `or`, `and`, `lsh`, `rsh`, `neg`, `mod`, `xor`,
  `mov`, `arsh`; memory `ldx`/`stx`/`st` with `MEM` mode (`W`, `H`, `B`, and
  `DW` for `ldx`/`stx`); `ldimm64` plain and `BPF_PSEUDO_MAP_FD`; the
  conditional jump ops, `ja`, `call`, and `exit`.
- **Control flow.** Only forward jumps are allowed (loops are rejected, so
  the exploration is finite and acyclic); jump targets must be in range and
  must not land on the second slot of an `ldimm64` pair; every reachable
  path must end in an `exit` (falling off the end is rejected).
- **Registers.** Reads of uninitialized registers are rejected, `r10` is
  read-only, and each register carries an abstract kind: scalar (with a
  known 64-bit constant when it can be folded), context pointer, stack
  pointer, map reference, map value pointer, or possibly-null map value.
  Kinds are joined at merge points: a register uninitialized on one path
  becomes uninitialized, differing constants become an unknown scalar, and
  differing pointer offsets become an unknown offset (which cannot be
  dereferenced).
- **Memory.** Context reads must be within the 24-byte `xdp_md`, naturally
  aligned, and the context is read-only. Stack accesses must be within the
  512-byte stack, naturally aligned, and reads must cover only bytes
  initialized on every path reaching the load. Map value accesses must be
  within `value_size` bytes (default 16), naturally aligned, and only after
  the possibly-null result of `map_lookup_elem` is checked against 0; writes
  to map values are allowed, writes to context or through map references
  are not. Pointer arithmetic is constant `add`/`sub` only.
- **Helpers.** Only `bpf_map_lookup_elem` (helper id 1) is allowed. `r1`
  must be a map reference from `ld_map`, `r2` a stack pointer to a 4-byte,
  naturally aligned, fully initialized key; the call clobbers `r1`..`r5` and
  sets `r0` to the possibly-null map value.
- **Exits.** `r0` must be a scalar. When `allowed_returns` is set, `r0` must
  be statically known (constant propagation) and in that set;
  `verify_verdict_program` uses `{XDP_DROP, XDP_PASS}`. An unknown scalar
  return is rejected as `unknown_return`, a known other action as
  `disallowed_return`.
- **Map fd pinning.** With `expect_map_fd`, every `ld_map` (and the `r1`
  map reference at the helper call) must use that map fd; a mismatch is
  `unexpected_map_fd`.

Errors carry a stable `reason` code and the instruction index `pc` (or
`None` for program-wide failures), and expose `to_dict()` with `pc`,
`reason`, and `message`.

## Python API

```python
from firebreak.xdpprogram import build_verdict_program
from firebreak.xdpverify import verify_verdict_program, verify_xdp_program

program = build_verdict_program(map_fd=7, map_slots=64, generation=9)
result = verify_verdict_program(program)
print(result.exit_pcs)        # (20, 22)
print(result.exit_actions)    # (1, 2)
print(result.helper_calls)    # (10,)
print(result.map_fds)         # (7,)
print(result.stack_bytes)     # 4
print(result.to_dict())       # verified summary, incl. unreachable_insns

raw = program.program         # raw instruction bytes also accepted
assert verify_verdict_program(raw, expect_map_fd=7).insn_count == 23
```

`verify_xdp_program(program, *, value_size=16, allowed_returns=None,
max_insns=BPF_MAXINSNS, expect_map_fd=None)` accepts raw program bytes
(`bytes` or `bytearray`), a `BpfInstruction` sequence, or an
`XdpVerdictProgram`. `allowed_returns` accepts `XdpAction` members or
integer XDP action codes. `XdpVerifyResult` fields are
`insn_count`, `reachable_insns`, `unreachable_insns`, `exit_pcs`,
`exit_actions` (aligned with `exit_pcs`; `None` means an unknown scalar exit
when `allowed_returns` is not set), `helper_calls`, `map_fds`, `stack_bytes`
(the most stack bytes initialized on any explored path), `value_size`, and
`max_insns`. `parse_xdp_action_list("pass,drop")` parses names (`aborted`,
`drop`, `pass`, `tx`, `redirect`, optionally `XDP_`-prefixed) or integer codes
into `(2, 1)`; `xdp_action_name(1)` is `XDP_DROP`.

## CLI

```text
firebreak xdp-verify [--program FILE]
                     [--map-fd FD] [--map-slots N] [--generation N]
                     [--expect-map-fd FD] [--value-size N] [--max-insns N]
                     [--allow-return LIST] [--json]
```

Without `--program`, the standard verdict program is built for `--map-fd`
(default 0), `--map-slots` (default 256, power of two), and `--generation`
(default 0), then verified. With `--program FILE`, raw instruction bytes
(for example from `firebreak xdp-program --output FILE`) are verified.
`--allow-return` defaults to `pass,drop` (the fail-closed verdict contract);
`--allow-return any` skips the return-value proof. Exit status is 0 when
verified, 2 for an invalid program or option, and 1 when the program file
cannot be read.

```text
$ python -m firebreak xdp-verify --map-fd 7 --map-slots 64 --generation 9
XDP program verified: 23 instructions (184 bytes), map value 16 bytes
  source: generated standard verdict program
  reachable instructions: 23 of 23
  exits: 2
    pc 0020 -> XDP_DROP (1)
    pc 0022 -> XDP_PASS (2)
  helper calls: map_lookup at pc 0010
  map fds: 7
  stack bytes initialized: 4
```

With `--json` the document is the `XdpVerifyResult.to_dict()` summary plus a
`source` key (the program path, or `generated standard verdict program`):
`verified`, `insn_count`, `program_size`, `value_size`, `max_insns`,
`reachable_insn_count`, `reachable_insns`, `unreachable_insn_count`,
`unreachable_insns`, `exit_count`, `exit_pcs`, `exit_actions`,
`exit_action_names`, `helper_calls`, `map_fds`, `stack_bytes`, and `source`.
Invalid programs print `error: pc N: ...` to stderr and exit 2:

```text
$ python -m firebreak xdp-verify --program tx.bin
error: pc 1: exit returns XDP_TX (3), allowed: XDP_DROP, XDP_PASS
$ echo $?
2
```

## `xdp-load --verify`

`load_xdp_program(..., verify=True)` verifies the template program before
`BPF_MAP_CREATE` (it must reference placeholder map fd 0) and verifies the
map-fd-patched program before `BPF_PROG_LOAD` with `expect_map_fd=map_fd`,
so a bad patch or bad bytecode fails before program load (and rolls back
already-opened fds). `describe_xdp_program_load(..., verify=True)` adds a
`verification` key (the template's `XdpVerifyResult.to_dict()`), and
`firebreak xdp-load --verify [--dry-run]` enables it from the CLI; dry-run
text output gains a `Verification: passed` block.

```text
$ python -m firebreak xdp-load --dry-run --verify --map-slots 64
...
Verification: passed
  XDP program verified: 23 instructions (184 bytes), map value 16 bytes
  ...
```

## Tests

- `tests/test_xdpverify.py` covers the emitted verdict program (including
  every map fd, slot count, and generation combination), minimal and folded
  programs (`ldimm64`, `ja`, statically folded and unknown branches, ALU
  constant folding, stack round-trips, valid lookup programs, map value
  writes), every rejection class (structural, register/stack, context and
  map memory, helper arguments, control flow, exits, argument validation),
  `parse_xdp_action_list`, the CLI text/JSON/error paths, and the
  `xdp-load --verify` integration.
- `tests/test_gpu_xdpverify.py` runs the verifier on the program bytes that
  a real RTX 3090 `GpuBatchClassifier` session loaded and published through
  `load_xdp_program(verify=True)`: the loaded 23-instruction program is
  re-verified with the patched map fd, GPU decisions for 10- and 40-frame
  batches are published and evaluated to match the CPU reference, and a
  tampered `XDP_DROP` exit changed to `XDP_TX` is rejected as
  `disallowed_return`.

## Out of scope

The Linux kernel verifier itself (real `bpf()` verification runs only when
loading into a real kernel, which remains open), loops and bounded-loop
analysis, packet data pointers and direct packet access, helpers other than
`bpf_map_lookup_elem`, privileged instruction forms outside the interpreter
subset, JIT/architecture-specific checks, and proving scalar bounds beyond
constant propagation. Variable-offset pointers are rejected unless a path
checks them, so some programs a real kernel would accept under a variable
bounds check are rejected here.
