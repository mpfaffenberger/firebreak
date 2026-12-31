# Blood rewrite

Firebreak is being rewritten from Python into [Blood](https://blood-lang.org), incrementally, with the existing Python implementation kept as the differential oracle. No new Python features are being added; every Blood slice must match the Python reference before it lands.

## Toolchain status

Blood 0.0.28 is installed on the Windows RTX 3090 host (`Aureole`, host id `d2389ccd`):

- Blood release `v0.0.28` from https://github.com/anomalyco/blood (installed with its official PowerShell installer)
- Scoop LLVM (`clang`, `lld-link`), MSVC Build-Tools, Windows SDK 10.0.26100
- `blood check`, `blood test`, `blood lint`, and `blood build` all verified locally; the `yaml` package also builds and tests

The Python implementation, pytest suite and Numba CUDA setup on the same host are unchanged.

## Phase 0 — core path (done)

The first Blood slice covers the CPU replay path in a real Blood package at [`blood/`](../blood/):

- v1 rule model and YAML rules parsing/validation (`rules.blood`, `rules_yaml.blood`) matching `docs/rule-format.md` and `firebreak.rules`
- classic pcap reader (all four magics, little/big endian, microsecond/nanosecond timestamps, Ethernet link type) and Ethernet/stacked-VLAN/IPv4/TCP/UDP/ICMP parser (`pcap.blood`) matching `firebreak.pcap`
- CPU first-match classifier with per-rule and default counters (`classifier.blood`) matching `firebreak.classifier`
- `firebreak pcap --rules RULES.yaml [--json] PCAPFILE` text and JSON output (`main.blood`) matching `firebreak pcap` text and `--json` modes

Parity verification:

- `fixtures/rules.yaml` + `fixtures/sample-us.pcap` (18 packets) and `fixtures/sample-ns-be.pcap` (big-endian nanosecond pcap) produce byte-identical text and `--json` output (LF-normalized) from the Blood binary and `python -m firebreak pcap`
- The same check passes against `examples/rulepacks/dns-guard` and `examples/rulepacks/web-baseline`
- `tests/test_blood_port.py` automates the differential run and runs `blood check`/`test`/`lint`; it skips when Blood is not installed
- The Blood package has pure in-memory tests (`*_tests.blood`) covering rule parsing/validation, CIDR/port/protocol/flag semantics, first-match order, counters, pcap byte order/timestamps, malformed frames, unparsed packets, and the golden fixtures

Known scope differences for this slice (all deliberate):

- only the `pcap` subcommand is ported (text and `--json` output); `--reload` and the other CLI commands are follow-ups
- pcapng and non-Ethernet link types remain unsupported, as in Python
- rule-validation error wording and `--help` text differ from Python's argparse/loader messages, while exit codes (1 for I/O, 2 for usage/format errors) match
- YAML parsing uses Blood's YAML 1.2 package; PyYAML's YAML 1.1 booleans (`yes`/`no`/`on`/`off`) are not treated as booleans, so those quoted-as-bare strings are accepted where Python would reject them as non-strings
- `--json` output reproduces Python's two-space pretty JSON byte-for-byte for ASCII data; strings are JSON-escaped (quotes, backslashes, control chars) but non-ASCII bytes stay UTF-8 instead of Python's `\uXXXX` escapes

## Phase 1 — flow hash, flow table and `flows` CLI (done)

- `flow.blood` — 64-bit FNV-1a 5-tuple flow hash matching `firebreak.flow` (directional; absent ports hash as `0xFFFFFFFF`, absent addresses/protocols as 0)
- `flowtable.blood` — bidirectional flow table and connection tracking matching `firebreak.flowtable` (with the core `pcap.Packet` adapter): canonical 5-tuple keys, forward/reverse packet and byte counters, initiator-side TCP state machine (SYN/SYN-ACK/ACK, FIN half-close, simultaneous and passive close, RST, TIME_WAIT), SYN reuse of closed 5-tuples, per-state idle timeouts and lazy expiration driven by packet timestamps
- `main.blood` — `firebreak flows PCAPFILE` text output (update lines, counters, active states, flow list); `--json` is still rejected with the CLI's not-supported error
- `flow_tests.blood`, `flowtable_tests.blood` — Blood tests mirroring `tests/test_flowtable.py` scenarios and Python-generated reference outputs (hash vectors, states, directions, counters, expiry order, summaries)

Parity verification:

- `fixtures/sample-us.pcap` and `fixtures/sample-ns-be.pcap` produce byte-identical `flows` text output from the Blood binary and `python -m firebreak flows` (`fixtures/*.flows.expected.txt`, checked by `tests/test_blood_port.py`)
- `blood check`, `blood test` and `blood lint` pass cleanly, and `blood build firebreak.main` builds the CLI

## Phase 3 — CPU payload signature scanner (done)

- `signatures.blood` — signature YAML model, parsing and validation matching
  `firebreak.signatures` and `docs/signatures.md` (`version: 1`, `name`,
  `content`/`hex`/`regex`, `nocase`, `severity`, `description`,
  `src`/`dst`/`protocol`/`src_port`/`dst_port`/`tcp_flags`, duplicate/unknown
  checks), plus CPU matching: literal byte search, hex byte search, byte-mode
  regex search with `nocase`, earliest non-empty match behavior (including
  Python's zero-length regex match skipping), header predicate matching with
  rule-format semantics, and scanner counters/summary (`SignatureScanner`
  equivalent)
- the scanner reuses the core rule-format CIDR/port types and matchers
  (`rules.blood`, `classifier.blood`) but takes a standalone `SignaturePacket`
  input struct because the core pcap `Packet` does not carry payload bytes yet;
  adding payload capture to `Packet` and wiring the `scan` CLI/alert output and
  stream-level scanning are follow-ups
- `tests/test_signatures.py` scenarios are mirrored in `signatures_tests.blood`;
  `blood/parity/check_signatures_parity.py` runs the Python reference
  parser/scanner over curated and generated signature docs + packets and writes
  `signatures_parity_tests.blood` with exact expected match spans/order and
  summary counters

Parity verification:

- `blood check`, `blood test` and `blood lint` pass cleanly (`0 lint findings`),
  and `blood build firebreak.main` builds the CLI with the signatures module in
  the package
- known scope note: YAML parsing uses Blood's YAML 1.2 package (as in Phase 0),
  and regex matching uses Blood's byte-mode regex package with ASCII `(?i)`
  folding for `nocase`

## Next Blood slices

1. `flows --json` output and `--reload` reload/rollback semantics
2. Payload capture, wiring the signature scanner to the core `Packet`/pcap/CLI and
   alert output, and stream-level scanning (`firebreak.scanner`)
3. NAT and stream helpers on top of the flow table
4. Live-path/executor models and the GPU batch path (`gpu-parse`, `gpu-classify`, `bench`)

Until parity is reached the Python tests and benchmarks remain the source of truth for the README.
