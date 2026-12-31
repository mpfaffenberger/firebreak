# BPF object info queries and bpffs pinning

`firebreak.bpfinfo` is the kernel-visible read side of the Phase 4 XDP
verdict load (`firebreak bpf-info`): it decodes the `struct bpf_map_info`
and `struct bpf_prog_info` records the kernel returns from
`BPF_OBJ_GET_INFO_BY_FD`, fails closed when those records do not match the
`BpfXdpLoadPlan` the loader intended, and issues `BPF_OBJ_PIN` /
`BPF_OBJ_GET` calls that keep the verdict map and program in bpffs beyond
the loader process so a restarted control plane can reopen them (recovery).
The codecs and dry-run planner make no syscalls, so they run on any host,
including the Windows RTX 3090 host (which has no `bpf()`).

Related: [`firebreak.bpfabi`](bpf-abi.md) (`firebreak bpf-plan`) encodes the
load plan, [`firebreak.bpfexec`](bpf-exec.md) (`firebreak bpf-exec`) loads
it and returns the map/program/link fds, and
[`firebreak.xdpload`](xdp-load.md) (`firebreak xdp-load`) wires the verdict
program to its map.

## `union bpf_attr` codecs

All payloads are little-endian and byte-exact; decoders accept trailing zero
bytes beyond the modelled layout and reject shorter buffers or non-zero
tails, like the other `bpf()` codecs.

| Command / struct | Size | Fields (offset) |
| --- | --- | --- |
| `BPF_OBJ_GET_INFO_BY_FD` (`BpfObjInfoAttr`) | 16 | `bpf_fd` 0, `info_len` 4, `info` 8 (userspace pointer the kernel writes the object info into) |
| `BPF_OBJ_PIN` / `BPF_OBJ_GET` (`BpfObjPinAttr`) | 16 | `pathname` 0 (userspace pointer to the NUL-terminated bpffs path), `bpf_fd` 8 (object fd to pin; 0 for get), `file_flags` 12 (must be 0; `BPF_F_PATH_FD` is out of scope) |

`info_len` must be at least 4 (the leading object `type` field).
`BpfObjInfoAttr` and `BpfObjPinAttr` validate uint ranges and reject
non-zero tails on unpack. Codec functions: `pack_obj_info_attr` /
`unpack_obj_info_attr` and `pack_obj_pin_attr` / `unpack_obj_pin_attr`.

## Object info structures

`BpfMapInfo` mirrors `struct bpf_map_info` (88 bytes, Linux 6.6
`include/uapi/linux/bpf.h`):

| Field | Offset | Size |
| --- | --- | --- |
| `type`, `id`, `key_size`, `value_size`, `max_entries`, `map_flags` | 0, 4, 8, 12, 16, 20 | 4 each |
| `name` (NUL-padded object name) | 24 | 16 |
| `ifindex`, `btf_vmlinux_value_type_id` | 40, 44 | 4 each |
| `netns_dev`, `netns_ino` | 48, 56 | 8 each |
| `btf_id`, `btf_key_type_id`, `btf_value_type_id`, pad | 64, 68, 72, 76 | 4 each |
| `map_extra` | 80 | 8 |

`BpfProgInfo` mirrors `struct bpf_prog_info` (232 bytes, Linux 6.6 UAPI):

| Field | Offset | Size |
| --- | --- | --- |
| `type`, `id`, `tag[8]` | 0, 4, 8 | 4, 4, 8 |
| `jited_prog_len`, `xlated_prog_len` | 16, 20 | 4 each |
| `jited_prog_insns`, `xlated_prog_insns`, `load_time` | 24, 32, 40 | 8 each |
| `created_by_uid`, `nr_map_ids`, `map_ids` | 48, 52, 56 | 4, 4, 8 |
| `name[16]` | 64 | 16 |
| `ifindex`, `gpl_compatible` (bit 0 of a u32 word) | 80, 84 | 4 each |
| `netns_dev`, `netns_ino` | 88, 96 | 8 each |
| `nr_jited_ksyms`, `nr_jited_func_lens`, `jited_ksyms`, `jited_func_lens` | 104, 108, 112, 120 | 4, 4, 8, 8 |
| `btf_id`, `func_info_rec_size`, `func_info` | 128, 132, 136 | 4, 4, 8 |
| `nr_func_info`, `nr_line_info`, `line_info`, `jited_line_info` | 144, 148, 152, 160 | 4, 4, 8, 8 |
| `nr_jited_line_info`, `line_info_rec_size`, `jited_line_info_rec_size`, `nr_prog_tags` | 168, 172, 176, 180 | 4 each |
| `prog_tags` | 184 | 8 |
| `run_time_ns`, `run_cnt`, `recursion_misses` | 192, 200, 208 | 8 each |
| `verified_insns`, `attach_btf_obj_id`, `attach_btf_id`, pad | 216, 220, 224, 228 | 4 each |

Codecs: `pack_map_info` / `unpack_map_info` and `pack_prog_info` /
`unpack_prog_info` (little-endian, byte-exact, reject short buffers and
non-zero tails; the map alignment pad and the upper 31 bits of the
`gpl_compatible` word must be zero). `parse_map_info_hex` and
`parse_prog_info_hex` decode hex strings (spaces, colons, and an optional
`0x` prefix allowed) into the dataclasses. `BpfMapInfo` and `BpfProgInfo`
validate all uint ranges, require object names to use `[A-Za-z0-9_.]` (empty
names are allowed because the kernel may report none), and expose
`to_dict()` for JSON output (`type_name`, `tag` hex for programs,
`flag_names`/`unknown_flags` for the map flags, and the layout `size`).

## Verdict identity checks

`check_verdict_identity(plan, map_info=..., prog_info=...)` compares the
kernel-reported records with a `BpfXdpLoadPlan` and records every check as
`{object, field, expected, actual, ok}`:

- Map: `type` is `BPF_MAP_TYPE_ARRAY` (2), `key_size` is 4, `value_size` is
the planned value size, `max_entries` is the planned slot count,
`map_flags` equals the planned flags, and `name` equals the planned map
name.
- Program: `type` is `BPF_PROG_TYPE_XDP` (6), `name` equals the planned
program name, and `xlated_prog_len` equals the planned program byte size
(instruction count times 8).

Any mismatch makes the result `ok=False` with every mismatch listed as
`<object>.<field>: expected ..., got ...`. `require_verdict_identity`
raises `BpfIdentityError` (a `BpfExecError`) carrying `mismatches` and the
`VerdictIdentity`; its message starts with `kernel BPF object identity does
not match the verdict plan:`. The document also reports the kernel-assigned
`id`s, program `tag`, `verified_insns`, and `load_time` for logging.

## Queries and pinning

`BpfObjectQuery(syscall=...)` issues the real calls over the injectable
`bpf()` syscall boundary (`SyscallFn` from `firebreak.bpfexec`, defaulting
to `LinuxBpfSyscall()`):

- `map_info(map_fd)` / `prog_info(prog_fd)` allocate a zeroed 88- or
232-byte buffer, encode `BPF_OBJ_GET_INFO_BY_FD` with its address and
length, call `bpf()`, and decode what the kernel wrote.
- `pin(bpf_fd, path)` encodes `BPF_OBJ_PIN` with the NUL-terminated UTF-8
path buffer and returns the recorded `BpfSyscallCall`.
- `get(path)` encodes `BPF_OBJ_GET` with `bpf_fd` 0 and returns the newly
opened fd.

`calls` keeps every issued `BpfSyscallCall` in order and the query object
keeps the userspace buffers alive. Negative results raise `BpfSyscallError`
with the errno; non-zero returns from pin/info and non-fd returns from get
raise `BpfExecError`. Module-level helpers `query_map_info`,
`query_prog_info`, `pin_object`, and `get_pinned_object` wrap the class.
`validate_bpf_pin_path` / `pin_path_bytes` require absolute, NUL-free,
control-character-free UTF-8 paths of at most 4095 bytes with no empty,
`.`, or `..` components (and not `/`); whether the path sits on a bpffs
mount is the kernel's check.

## `firebreak bpf-info`

```
python -m firebreak bpf-info --map-info-hex HEX --prog-info-hex HEX \
    --pin-map PATH --pin-prog PATH --get-path PATH \
    --map-slots 256 --value-size 16 --map-name firebreak_vmap \
    --prog-name firebreak_xdp --insn-count 23 --ifindex 1 --json
```

At least one of `--map-info-hex`, `--prog-info-hex`, `--pin-map`,
`--pin-prog`, or `--get-path` is required. The plan identity flags build
the `BpfXdpLoadPlan` used for the identity checks (defaults: 256 slots,
value size 16, map name `firebreak_vmap`, program name `firebreak_xdp`,
1 instruction, ifindex 1). The dry-run document has `plan` (expected map
and program identity), `map_info` and `program_info` (decoded records or
`null`), `identity` (`ok`, `mismatches`, `checks`, and the decoded records,
or `null` when no info hex was given), and `calls` (ordered `BPF_OBJ_PIN`
and `BPF_OBJ_GET` calls with command number, 16-byte payload hex, the
validated path and its NUL-terminated bytes, `fd_source` for the fd the
adapter will fill in, and `result`). Text output prints the plan summary,
map/program info lines, `Identity: matches the verdict plan (N checks)` or
`Identity: MISMATCH` with each mismatch, and the planned calls. Invalid
hex, wrong buffer sizes, invalid paths, or plan validation errors exit `2`
with `error: ...` on stderr; an identity mismatch also prints the
fail-closed error and exits `2`.

## Testing

`tests/test_bpfinfo.py` covers the attr codecs and validation, the 88- and
232-byte struct layouts and round trips, pack/unpack rejection paths, the
identity checks (one match case and every mismatch class), the simulated
`bpf()` syscall paths for map/prog info queries, pinning, and reopening
(including errno surfacing and recorded calls), pin path validation, the
dry-run document, and the `bpf-info` CLI text/JSON/error paths. The Windows
RTX 3090 host has no `bpf()` syscall, so the kernel boundary is simulated
with `ctypes` writing into the real info buffer; the full pytest suite and
the RTX 3090 GPU smoke test pass on that host.

## Out of scope

Real `bpf()` syscalls against a live Linux kernel, `bpf_link_info`, buffer
fetching for `jited_prog_insns` / `xlated_prog_insns` / `map_ids` / BTF
blobs, `BPF_F_PATH_FD` pinning, and wiring the query/pin calls into
`xdp-load` / `xdp-adapter` sessions (the query class and CLI planner are
the building blocks).
