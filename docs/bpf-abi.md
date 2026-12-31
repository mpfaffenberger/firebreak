# BPF syscall ABI and XDP load plan

`firebreak.bpfabi` is the `bpf()` syscall side of the Phase 4 XDP verdict path,
the counterpart to [`firebreak.xdpabi`](xdp-abi.md) on the AF_XDP socket side.
It encodes the Linux `union bpf_attr` payloads a userspace loader needs to
create the verdict map, load the XDP verdict program, attach it to an
interface, and publish or read verdict entries, and it plans the ordered
syscalls that do so. No syscalls are made, so the codecs and plan can be
tested on any host (including the Windows RTX 3090 host, which has no
`bpf()`), and a Linux adapter only has to issue the planned calls and fill in
userspace pointers.

The eBPF instruction model and in-process interpreter for the verdict program
are in [`firebreak.xdpprogram`](xdp-program.md) (`firebreak xdp-program`,
whose `--output FILE` bytes this planner accepts); this module does not
encode or run eBPF instructions and does not generate libbpf/SEC objects.

## UAPI constants

- Commands: `BPF_MAP_CREATE` (0), `BPF_MAP_LOOKUP_ELEM` (1),
  `BPF_MAP_UPDATE_ELEM` (2), `BPF_MAP_DELETE_ELEM` (3),
  `BPF_MAP_GET_NEXT_KEY` (4), `BPF_PROG_LOAD` (5), `BPF_OBJ_PIN` (6),
  `BPF_OBJ_GET` (7), `BPF_PROG_ATTACH` (8), `BPF_PROG_DETACH` (9),
  `BPF_PROG_TEST_RUN` (10), `BPF_OBJ_GET_INFO_BY_FD` (15),
  `BPF_LINK_CREATE` (28), `BPF_LINK_UPDATE` (29),
  `BPF_LINK_DETACH` (34).
- Map types: `BPF_MAP_TYPE_UNSPEC` (0), `BPF_MAP_TYPE_HASH` (1),
  `BPF_MAP_TYPE_ARRAY` (2), `BPF_MAP_TYPE_PROG_ARRAY` (3).
- Program type: `BPF_PROG_TYPE_XDP` (6). Attach type: `BPF_XDP` (37).
- Element flags: `BPF_ANY` (0), `BPF_NOEXIST` (1), `BPF_EXIST` (2),
  `BPF_F_LOCK` (1 << 2).
- Map flags (names for `parse_map_flags`): `no-prealloc` (1 << 0),
  `numa-node` (1 << 2), `rdonly` (1 << 3), `wronly` (1 << 4),
  `mmapable` (1 << 10). Program flags (names for `parse_prog_flags`):
  `strict-alignment` (1 << 0), `any-alignment` (1 << 1),
  `test-state-freq` (1 << 3), `sleepable` (1 << 4).
- `bpf()` syscall numbers: 321 on x86_64, 280 on aarch64
  (`BPF_SYSCALL_NUMBERS`).

## `union bpf_attr` codecs

All payloads are little-endian and byte-exact; decoders accept trailing zero
bytes beyond the modelled layout (like the kernel's
`bpf_check_uarg_tail_zero`) and reject shorter buffers or non-zero tails.

| Command / struct | Size | Fields (offset) |
| --- | --- | --- |
| `BPF_MAP_CREATE` (`BpfMapCreateAttr`) | 72 | `map_type` 0, `key_size` 4, `value_size` 8, `max_entries` 12, `map_flags` 16, `inner_map_fd` 20, `numa_node` 24, `map_name[16]` 28, `map_ifindex` 44, `btf_fd` 48, `btf_key_type_id` 52, `btf_value_type_id` 56, `btf_vmlinux_value_type_id` 60, `map_extra` 64 |
| `BPF_MAP_LOOKUP_ELEM` / `BPF_MAP_UPDATE_ELEM` / `BPF_MAP_DELETE_ELEM` (`BpfMapElemAttr`) | 32 | `map_fd` 0, `key` 8, `value`/`next_key` 16, `flags` 24 |
| `BPF_PROG_LOAD` (`BpfProgLoadAttr`) | 72 | `prog_type` 0, `insn_cnt` 4, `insns` 8, `license` 16, `log_level` 24, `log_size` 28, `log_buf` 32, `kern_version` 40, `prog_flags` 44, `prog_name[16]` 48, `prog_ifindex` 64, `expected_attach_type` 68 |
| `BPF_LINK_CREATE` (`BpfLinkCreateAttr`) | 16 | `prog_fd` 0, `target_ifindex` 4 (the `target_fd` union member, read as an ifindex for `BPF_XDP`), `attach_type` 8, `flags` 12 |

Object names (`map_name`, `prog_name`) are limited to 15 characters from
`[A-Za-z0-9_.]` and are stored NUL-padded in `BPF_OBJ_NAME_LEN` (16) bytes.
Empty names encode as all zeroes. The license is a non-empty NUL-free ASCII
string of at most 127 bytes (`BPF_LICENSE_MAX_LEN`).

Codec functions: `pack_map_create` / `unpack_map_create`,
`pack_map_elem` / `unpack_map_elem`, `pack_prog_load` / `unpack_prog_load`,
`pack_link_create` / `unpack_link_create`. `bpf_syscall_call(command,
payload)` wraps an encoded payload as a `BpfSyscallCall` (`command`, `name`,
`payload`, `length`, `to_dict()`), and `map_update_call`, `map_lookup_call`,
and `map_delete_call` build planned element calls directly from
`map_fd`, `key`, `value`, and `flags`.

The `BPF_OBJ_GET_INFO_BY_FD`, `BPF_OBJ_PIN`, and `BPF_OBJ_GET` attr
codecs and the `struct bpf_map_info`/`struct bpf_prog_info` records live
in [`firebreak.bpfinfo`](bpf-info.md) (`firebreak bpf-info`).

## `BpfXdpLoadPlan`

`BpfXdpLoadPlan` validates the verdict map and program configuration and
emits the three ordered syscalls the loader issues:

1. `BPF_MAP_CREATE`: a `BPF_MAP_TYPE_ARRAY` verdict map named
   `firebreak_vmap` (default) with `key_size=4` (the u32 slot index),
   `value_size` bytes per verdict entry (default 16), and `max_entries =
   map_slots` (default 256, must be a power of two so the program can index
   with `slot_mask = map_slots - 1`).
2. `BPF_PROG_LOAD`: a `BPF_PROG_TYPE_XDP` program named `firebreak_xdp`
   (default) with `expected_attach_type = BPF_XDP`, the instruction count,
   and the license pointer. Pass raw instruction bytes as `program` (8 bytes
   per instruction, which sets `insn_count` and `program_size`) or an
   explicit `insn_count` (1 to 1,000,000, default 1).
3. `BPF_LINK_CREATE`: attaches the loaded program fd to `ifindex` (default 1)
   with `attach_type = BPF_XDP` and `flags = 0`.

Userspace pointer and fd fields (`insns_addr`, `license_addr`, and the
`prog_fd` argument to `syscalls(prog_fd=0)` / `to_dict(prog_fd=0)`) are the
adapter's to fill at syscall time; the default 0 is an unresolved template,
not a valid address or descriptor.

`plan.syscalls(prog_fd)` returns the three `BpfSyscallCall`s (with encoded
payloads), and `plan.to_dict(prog_fd)` renders the plan for `--json`: map
configuration and slot mask, program and attach types, instruction count and
license, link target, and each syscall's `command`, `name`, `length`, and
`payload_hex`.

## CLI: `firebreak bpf-plan`

```
python -m firebreak bpf-plan --ifindex 2 --map-slots 256 --value-size 24
python -m firebreak bpf-plan --program prog.bin --map-flags mmapable --json
```

Options: `--ifindex N` (default 1), `--map-slots N` (power of two, default
256), `--value-size N` (default 16), `--map-flags FLAGS`, `--map-name NAME`,
`--program FILE` (raw eBPF instruction bytes), `--insn-count N`,
`--license TEXT` (default `GPL`), `--prog-name NAME`, `--prog-flags FLAGS`,
`--insns-addr ADDR`, `--license-addr ADDR`, and `--json`. Text output prints
a BPF plan summary, the map and program lines with their types and
`bpf_attr` sizes, and the ordered syscall list. Validation errors exit `2`
with `error: ...` on stderr; an unreadable `--program` file exits `1`.

## Blood port

The codecs and XDP load plan are ported to the Blood workspace in
`blood/bpfabi.blood`, with the `firebreak bpf-plan` CLI wired in
`blood/main.blood`. Text output, pretty `--json` output, validation errors
and exit codes match `python -m firebreak bpf-plan` (verified by
`blood/parity/make_bpf_plan_fixtures.py` and `tests/test_blood_bpf.py`).
Like the Python model it makes no syscalls.

## Out of scope

Making `bpf()` syscalls, creating real maps, and generating libbpf object
files (the eBPF instruction model/interpreter is in
[xdp-program.md](xdp-program.md)). The Linux side that
executes `BpfXdpLoadPlan` is in [bpf-exec.md](bpf-exec.md)
(`firebreak.bpfexec`, `firebreak bpf-exec`); object-info queries and bpffs
pinning are in [bpf-info.md](bpf-info.md) (`firebreak.bpfinfo`,
`firebreak bpf-info`); the AF_XDP/DPDK socket adapters remain open.
