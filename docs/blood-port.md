# Blood rewrite

Firebreak is being rewritten from Python into [Blood](https://blood-lang.org)
(`anomalyco/blood`). The Python implementation stays in place as the reference
oracle: each Blood slice is ported, tested, and differentially checked against
`python -m firebreak` before it lands.

The Blood package lives in [`blood/`](../blood/README.md).

## Toolchain

- Blood `0.0.28` (official Windows x86_64 release) installed on the `Aureole` host
  through `tools/install/install.ps1`.
- LLVM/Clang `23.1.7` (`scoop install llvm`) for `clang`/`lld-link`, with the
  pre-installed MSVC 14.44 Build Tools and Windows SDK 10.0.26100.0.
- GPU host: NVIDIA GeForce RTX 3090 (24 GB, compute capability 8.6, driver 556.12).

## Ported slice: core offline replay path

Status: implemented under `blood/` with `blood check`, `blood test`, `blood lint`
and `blood build` passing.

| Python reference | Blood module | Notes |
| --- | --- | --- |
| `firebreak.rules` | `firebreak.rules` | YAML rule model, parser, validation; uses Blood's `yaml` package |
| `firebreak.packet` | `firebreak.packet` | Ethernet / 802.1Q / 802.1ad, IPv4 options and fragments, TCP/UDP headers |
| `firebreak.pcap` | `firebreak.pcap` | Classic pcap reader: all four magics (LE/BE, micro/nano), v2.x, `DLT_EN10MB`, truncation errors |
| `firebreak.classifier` | `firebreak.classifier` | First-match scalar CPU classifier, per-rule and default counters, summary |
| `firebreak pcap` CLI | `firebreak.cli` | `pcap --rules/-r FILE [--json] PCAP`; text and JSON verdict output |

Parity details worth knowing:

- YAML scalar typing follows PyYAML's core schema: plain `null`/bool/int/float
  scalars are not strings, quoted scalars always are (so `version: '1'` is
  rejected, `protocol: "6"` and `dst_port: "8080"` are accepted).
- CIDR parsing normalizes host bits and rejects IPv6 and leading-zero octets,
  matching `ipaddress.ip_network(..., strict=False)` on the tested cases.
- Validation error messages keep the same `source: ...` prefix and the same text
  for the common rule errors (`missing required top-level key 'default_action'`,
  `unknown key(s): ...`, `invalid src CIDR`, `protocol must be a name ...`, etc.).
- Packet parsing matches the Python reference on VLAN/QinQ tags, IPv4 options,
  first/non-first fragments, Ethernet padding trimmed by IPv4 total length,
  ICMP/other protocols without L4 ports, and unparsed malformed/truncated frames.
- CLI text and `--json` output match `python -m firebreak pcap` byte-for-byte for
the generated fixtures, including counters, `null` fields, timestamp padding,
  and exit codes (0 ok, 2 rule/pcap/argument errors, 1 file read errors).

## Verification

From `blood/`:

```sh
blood check
blood test      # 34 tests: rules, packet/pcap parsing, classifier, CLI, MemFs/entrypoint
blood lint      # clean (no warnings or advice)
blood build firebreak.cli.main -o firebreak-blood.exe
```

From the repo root:

```sh
python blood/parity/check_parity.py --blood blood/firebreak-blood.exe
```

The parity script runs `python -m firebreak pcap` and the Blood binary on 4 rule
files (both example rule packs, a custom rule file covering every predicate, and
an empty rule set) x 5 pcaps (LE/BE x micro/nanosecond + empty, 167 frames each
including 150 randomized IPv4 frames) x text/JSON output, plus error paths. All
44 differential checks match (stdout compared after normalizing Windows Python's
CRLF line endings). The Python test suite (`python -m pytest -q`, 1523 tests)
still passes unchanged.

## Known differences and not-yet-ported pieces

- Packet payload bytes are not carried by the Blood parser yet; signature
  scanning and stream reassembly stay Python-reference only.
- Some malformed-input error details are worded differently (same `error:` prefix
  and exit code), for example `invalid src CIDR 'nope': not an IPv4 address` vs
  Python's `ipaddress` message.
- JSON output escapes control characters and prints non-ASCII bytes as UTF-8
  instead of Python's `\uXXXX` escapes; ASCII output is byte-identical.
- `pcap --reload` is rejected with a clear error (not ported yet); other CLI
  commands (`gpu-*`, `flows`, `nat`, `scan`, `live-apply`, ...) are not ported.
- `--version` prints `firebreak 0.1.0` (same version string as the Python CLI).

## Follow-ups

1. Payload signatures and stream reassembly in Blood.
2. Flow table, conntrack, NAT, and rule reload (`pcap --reload`).
3. Live-path models (ingest ring, AF_XDP, DPDK) and fail-closed `LivePath`.
4. GPU classifier/signature paths in Blood.
5. Wire the parity harness into CI so every slice keeps the Python oracle fed.
