# eBPF XDP verdict program model

`firebreak.xdpprogram` is the eBPF bytecode layer between the reference
action shim ([xdp-actions.md](xdp-actions.md)) and the Linux `bpf()` ABI
planner/executor ([bpf-abi.md](bpf-abi.md), [bpf-exec.md](bpf-exec.md)). It
models the XDP program the NIC would run: the 8-byte eBPF instruction
encoding, a small assembler/disassembler, the 16-byte verdict map value, and
an in-process interpreter that executes the emitted program on any host
(including the Windows RTX 3090 test host, which has no Linux kernel).

This is still a model: it makes no `bpf()` syscalls, creates no maps, and does
not load programs into a real kernel. `firebreak xdp-program --output FILE`
writes raw instruction bytes that `firebreak bpf-plan --program FILE` and
`firebreak bpf-exec --program FILE` accept directly, so the pieces compose
once a Linux host runs them. The placeholder map fd in those bytes is
replaced with the real `BPF_MAP_CREATE` fd by the end-to-end loader in
[xdp-load.md](xdp-load.md) (`firebreak.xdpload` / `firebreak xdp-load`).

The instruction codecs, assembler/disassembler, verdict program builder and the
`firebreak xdp-program` CLI (text, `--json` and `--output`) are ported to Blood
(`blood/xdpprogram.blood`, `firebreak xdp-program`); the in-process interpreter,
verdict value codecs and the `xdp-verify`/`xdp-load`/`bpf-exec` wiring remain
Python-only for now.

## Verdict map value

`XdpVerdictEntry` is encoded as a 16-byte little-endian value
(`VERDICT_VALUE_SIZE == DEFAULT_MAP_VALUE_SIZE == 16`):

| Offset | Field | Size |
| --- | --- | --- |
| 0 | `action` | u32 |
| 4 | `frame` | u32 |
| 8 | `generation` | u32 |
| 12 | `flags` | u32 |

`pack_verdict_value(entry)` / `unpack_verdict_value(data)` round-trip all four
fields; unpacking reads the first 16 bytes and ignores trailing value padding.

## Modelled `xdp_md` context

`XdpMd` keeps the six-field kernel `struct xdp_md` shape (24 bytes,
little-endian u32s: `data`, `data_end`, `data_meta`, `ingress_ifindex`,
`rx_queue_index`, `egress_ifindex`). In this model the `data_meta` field at
offset 8 carries the frame key the verdict program reads; `pack_xdp_md` /
`unpack_xdp_md` encode and decode it. Passing `ctx=None` to the interpreter
models a null metadata pointer: `r1` is 0 and the program fails closed.

## Generated program

`build_verdict_program(map_fd=0, map_slots=256, generation=0)` emits the same
verdict program as `XdpActionShim` (23 instructions, 184 bytes):

```asm
    jeq r1, 0, drop              ; null metadata pointer
    ldxw r6, [r1+8]              ; frame key from xdp_md.data_meta
    mov64 r7, 0                   ; compiled policy generation
    mov64 r2, r6
    and64 r2, 255                 ; key = frame & slot_mask
    stxw [r10-4], r2              ; stack key for the lookup
    ld_map r1, 0                  ; BPF_PSEUDO_MAP_FD map reference
    mov64 r2, r10
    add64 r2, -4
    call map_lookup               ; bpf_map_lookup_elem (helper 1)
    jeq r0, 0, drop               ; missing entry
    mov64 r9, r0
    ldxw r3, [r9+4]               ; entry.frame
    jne r3, r6, drop              ; mismatched frame (slot collision)
    ldxw r3, [r9+8]               ; entry.generation
    jne r3, r7, drop              ; stale policy generation
    ldxw r3, [r9+0]               ; entry.action
    jeq r3, 2, pass               ; only XDP_PASS passes
 drop:
    mov64 r0, 1                   ; XDP_DROP
    exit
 pass:
    mov64 r0, 2                   ; XDP_PASS
    exit
```

The parameters:

- `map_slots` must be a power of two (`1` allowed); `slot_mask = map_slots - 1`
  is masked into the key. `program.slot_mask` exposes it.
- `generation` must fit in the signed 32-bit `mov64` immediate (0 to
  `2**31 - 1`); entries whose generation differs fail closed.
- `map_fd` must be a non-negative signed 32-bit immediate (0 is a valid
  placeholder/template).

Everything except a matching entry with action `XDP_PASS` (2) returns
`XDP_DROP` (1): null context, missing map entry, mismatched frame, stale
generation, action `XDP_DROP`, and any invalid action code (0, 3, 4, 99, ...).
This matches `XdpActionShim.apply()` actions exactly; the shim additionally
reports log/mark flags and reasons, which the program does not transmit.

`XdpVerdictProgram` exposes `instructions`, `program` (raw bytes), `program_size`,
`insn_count`, `disassembly`, `to_dict()`, `interpreter(verdict_map)` and
`run(verdict_map, frame_index) -> XdpAction`. `run` packs `XdpMd(data_meta=frame_index)`
and rejects a verdict map whose slot count differs from `map_slots`.

## Instruction subset

Instructions are 8 bytes little-endian (`struct <BBhi`): `code` u8,
`dst:4 | src:4` u8, signed `off` s16, signed `imm` s32. `BpfInstruction`
validates all field ranges; `pack_instruction`/`unpack_instruction` and
`pack_program`/`unpack_program` are the encoder/decoder.

The modelled subset is the one the verdict shim needs plus the usual
companions for tests:

- ALU64 and ALU32: `add`, `sub`, `mul`, `div`, `mod`, `or`, `and`, `xor`,
  `lsh`, `rsh`, `arsh`, `mov`, `neg` (immediate or register source; ALU32
  zero-extends the 32-bit result; `mov` immediate sign-extends for ALU64).
- Jumps: `ja` (32-bit immediate offset), conditional `jeq`, `jne`, `jgt`,
  `jge`, `jlt`, `jle`, `jset`, `jsgt`, `jsge`, `jslt`, `jsle` (immediate or
  register source, 16-bit offset), `call` (helper id), `exit`.
- Loads/stores: `ldx`/`stx` with `b`/`h`/`w`/`dw` sizes, immediate `st` with
  `b`/`h`/`w`, and the two-slot `ldimm64` (`BPF_PSEUDO_MAP_FD` map load via
  `ld_map`, or a plain 64-bit immediate).
- Helpers: only `bpf_map_lookup_elem` (id 1, assembler name `map_lookup`).

Unsupported opcodes (including JMP32, legacy packet loads, `end` byte swap,
other helpers, atomics, and DW immediate stores) raise `BpfProgramError` or
`BpfHelperError` rather than returning garbage.

## Assembler and disassembler

`assemble_bpf(source)` accepts a string or a list of lines. One instruction
per line; `;` or `#` starts a comment. Labels are `name:` (alone or before an
instruction) and conditional jumps take a target label, resolved to a 16-bit
relative offset from the next instruction; `ja` uses the 32-bit immediate
offset, matching the kernel encoding. `ld_map rD, FD` expands to the two-slot
`BPF_PSEUDO_MAP_FD` `ldimm64` pair (`0x18` with `src=1`, followed by a zero
slot).

```text
start:
    mov64 r0, 0
loop:
    add64 r0, 1
    jlt r0, 3, loop
    ja done
    mov64 r0, 99
done:
    exit
```

Mnemonics: `<alu>64`/`<alu>32` (`mov rD, rS|imm`), `neg64`/`neg32`,
`ldxb`/`ldxh`/`ldxw`/`ldxdw rD, [rB+off]`, `stxb`/`stxh`/`stxw`/`stxdw
[rB+off], rS`, `stb`/`sth`/`stw [rB+off], imm`, `ja label`, `<jcc> rD,
rS|imm, label`, `call map_lookup|<id>`, `ld_map rD, fd`, `exit`. Memory
operands accept `[rN]`, `[rN+off]`, and `[rN-off]` with decimal or `0x`
offsets. Syntax, register, operand-count, range, duplicate-label, and unknown-
label errors raise `BpfAssemblyError` with the source line number.

`disassemble_bpf(program)` accepts raw bytes or instructions and returns
`pc: mnemonic` lines; jump targets are absolute instruction indexes in slot
numbering (both halves of a two-slot `ld_map`/`lddw` occupy slots, and the
pair prints once at its first slot). Unknown opcodes render as
`unknown 0x.. dst=.. src=.. off=.. imm=..` for inspection.

## In-process interpreter

`BpfInterpreter(program, map_lookup=None, max_steps=1_000_000)` executes the
program with registers `r0`..`r10`, a 512-byte stack with `r10` as the frame
pointer (writes to `r10` raise), a context region for `xdp_md`, and map value
regions allocated on lookup. `map_lookup(map_fd, key)` returns raw value
bytes or `None`; `verdict_map_lookup(verdict_map)` builds that boundary from
an `XdpVerdictMap`. A helper call clobbers `r1`..`r5` like the BPF calling
convention.

The safety model:

- out-of-bounds loads/stores (including reading past a context or map value)
  raise `BpfMemoryError`;
- unknown helpers, missing lookup handlers, non-map references, and bad
  handler results raise `BpfHelperError`;
- unknown opcodes, malformed `ldimm64` pairs, out-of-range jump targets,
  reads of uninitialized registers, invalid registers, division/modulo by
  zero, and exceeding `max_steps` raise `BpfProgramError`.

Differential tests run the emitted program against `XdpActionShim` over
pass/drop/missing entries, slot collisions, stale generations, invalid
action codes, and null contexts; the RTX 3090 GPU tests feed real
`GpuBatchClassifier` decisions into the verdict map and compare the program's
actions with both the shim and `XdpCpu`/live decisions, including the
small-map mismatch and stale-generation fail-closed cases.

## CLI: `firebreak xdp-program`

Options: `--map-fd FD` (default 0), `--map-slots N` (power of two, default
256), `--generation N` (default 0, signed 32-bit), `--output FILE` (write raw
instruction bytes, 8 per instruction), and `--json`.

Text output prints the instruction count and byte size, `map_fd`,
`map_slots` with the hex slot mask, `generation`, `value_size`, and the full
numbered disassembly. `--json` emits one document with `map_fd`, `map_slots`,
`slot_mask`, `generation`, `value_size`, `insn_count`, `program_size`,
`program_hex`, `disassembly`, and (when written) `output`. Validation errors
exit `2` with `error: ...` on stderr; a write failure exits `1`.

```text
$ firebreak xdp-program --map-fd 7 --map-slots 64 --generation 9 --output verdict.bpf
$ firebreak bpf-plan --program verdict.bpf --map-slots 64
```

## Out of scope

Making `bpf()` syscalls, creating real maps, loading or attaching the program
in a Linux kernel (that is `firebreak.bpfexec` on a Linux host), libbpf/BTF
object generation, and kernel verifier behavior beyond this subset. The
static pre-load check modelled over this subset is
[firebreak.xdpverify](xdp-verify.md) (`firebreak xdp-verify`).
