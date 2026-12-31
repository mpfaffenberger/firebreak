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

- only the `pcap` subcommand is ported (text and `--json` output, with `--reload`
  generations in the reload slice below) and `flows` (text and `--json`); the other
  CLI commands are follow-ups
- pcapng and non-Ethernet link types remain unsupported, as in Python
- rule-validation error wording and `--help` text differ from Python's argparse/loader messages, while exit codes (1 for I/O, 2 for usage/format errors) match
- YAML parsing uses Blood's YAML 1.2 package; PyYAML's YAML 1.1 booleans (`yes`/`no`/`on`/`off`) are not treated as booleans, so those quoted-as-bare strings are accepted where Python would reject them as non-strings
- `--json` output reproduces Python's two-space pretty JSON byte-for-byte for ASCII data; strings are JSON-escaped (quotes, backslashes, control chars) but non-ASCII bytes stay UTF-8 instead of Python's `\uXXXX` escapes

## Rule reload — double-buffered policy (done)

On top of the Phase 0 path, the Blood package ports the double-buffered rule reload model from `firebreak.policy` (`blood/policy.blood`) and wires it into `firebreak pcap --reload INDEX=FILE` (`blood/main.blood`):

- `PolicySnapshot` / `ReloadEvent` / `DoubleBufferedPolicy`: active + staging buffers, `stage` (replaces a pending stage and counts `discarded_pending`, generation = active + 1), `activate` (single-step swap, no-op when nothing is staged), `reload` (stage + activate), `rollback` (re-activates the previous rule set as a new generation), plus history, reload events and `reload_count`
- `ReloadableClassifier`: one `Classifier` (per-rule and default counters) per generation, verdicts stamped with the generation that produced them, and `summary` / `generation_summary` / `all_summaries`
- `firebreak pcap --reload INDEX=FILE` (repeatable): reload specs are validated up front (bad `INDEX=FILE` or invalid reload rules exit 2, unreadable file exit 1, nothing on stdout), sorted stably by packet index, staged and activated before the packet at that index, and text output gains the ` generation=N` verdict suffix plus one summary block per generation; with `--json` it emits Python's reload JSON document (`generation`, `generations`, `reloads` and a `generation` stamp on every verdict)

Parity verification:

- `fixtures/sample-us.pcap` and `fixtures/sample-ns-be.pcap` with `fixtures/reload-rules-a.yaml` / `fixtures/reload-rules-b.yaml` (out-of-order multiple reloads, reload at packet 0, big-endian nanosecond pcap) produce byte-identical LF-normalized text and `--json` output from the Blood binary and `python -m firebreak pcap --reload ...` (`fixtures/*.reload*.expected.txt` / `.expected.json`)
- `blood/policy_tests.blood` mirrors the `tests/test_policy.py` scenarios: buffer swaps, replacing a pending stage, alternating generations, rollback, per-generation counters and summaries, unused-generation summary, unknown generation error
- `tests/test_blood_port.py` runs the reload differential fixtures and checks error exit codes against the Python CLI

Known scope differences for this slice:

- the Blood policy model is single-threaded; the Python concurrent-reload test is not ported
- the Python `prepare` compile hook (compile/upload off the fast path) has no Blood equivalent yet and is left out
- `pcap --json --reload` reproduces the Python reload JSON document byte-for-byte for ASCII data (same escaping/ordering caveats as the non-reload `--json` output)
- `--reload` argument error wording differs from Python's argparse message (exit code 2 and empty stdout match), and the unreadable-rules message omits Python's OS detail (`[Errno 2] ...`)
- `blood/blood-lint.json` allows `blood lint`'s `unwired_export` rule: the binary target wires the `pcap --reload` path, while the rest of the ported policy API (rollback, generation summaries, `reloadable_reload`) is exercised by `blood test`

## Phase 1 — flow hash, flow table and `flows` CLI (done)

- `flow.blood` — 64-bit FNV-1a 5-tuple flow hash matching `firebreak.flow` (directional; absent ports hash as `0xFFFFFFFF`, absent addresses/protocols as 0)
- `flowtable.blood` — bidirectional flow table and connection tracking matching `firebreak.flowtable` (with the core `pcap.Packet` adapter): canonical 5-tuple keys, forward/reverse packet and byte counters, initiator-side TCP state machine (SYN/SYN-ACK/ACK, FIN half-close, simultaneous and passive close, RST, TIME_WAIT), SYN reuse of closed 5-tuples, per-state idle timeouts and lazy expiration driven by packet timestamps
- `main.blood` — `firebreak flows PCAPFILE` text output (update lines, counters, active states, flow list) and `firebreak flows --json PCAPFILE` (see the flows JSON slice below)
- `flow_tests.blood`, `flowtable_tests.blood` — Blood tests mirroring `tests/test_flowtable.py` scenarios and Python-generated reference outputs (hash vectors, states, directions, counters, expiry order, summaries)

Parity verification:

- `fixtures/sample-us.pcap` and `fixtures/sample-ns-be.pcap` produce byte-identical `flows` text output from the Blood binary and `python -m firebreak flows` (`fixtures/*.flows.expected.txt`, checked by `tests/test_blood_port.py`)
- `blood check`, `blood test` and `blood lint` pass cleanly, and `blood build firebreak.main` builds the CLI

## Flows `--json` output (done)

`firebreak flows --json PCAPFILE` in `blood/main.blood` ports the JSON document from
`firebreak.cli::_run_flows`: `engine` (`cpu-flow-table`), `pcap` (path as given),
the packet/flow counters, `active_states`, `updates` (one object per parsed packet
matching `firebreak.flowtable.flow_update_to_dict`: index, timestamp, protocol,
src/dst endpoints, direction, created, state, tcp_state, `flow_hash`, `expired`)
and `flows` (matching `flow_entry_to_dict`: canonical endpoints, initiator, state,
packet/byte counters, `flow_hash`, `first_seen`/`last_seen`), pretty-printed with
two-space indents and a trailing newline. Floats use Python `repr` formatting,
including signed two-digit exponents (`1e+16`, `1e-05`).

Parity verification:

- `fixtures/sample-us.pcap` and `fixtures/sample-ns-be.pcap` produce byte-identical
  LF-normalized `flows --json` output from the Blood binary and
  `python -m firebreak flows --json` (`fixtures/*.flows.expected.json`, checked by
  `tests/test_blood_port.py`), and an empty pcap matches too (empty `updates`/`flows`)
- `blood/flows_json_tests.blood` embeds Python-generated documents for a crafted pcap
  (expired flow, established reverse packet, empty expired lists) and an empty pcap,
  plus `push_json_f64` formatting cases
- error exit codes match Python: unreadable pcap 1, bad pcap/usage 2, nothing on stdout

Known scope differences for this slice:

- `flows` metric export/serve flags (`--prometheus`, `--dashboard`, `--otlp-file`,
  `--serve`) are not ported yet
- argument/error wording differs from Python's argparse and OS error text, while
  exit codes match; non-ASCII bytes stay UTF-8 in JSON strings (same as `pcap --json`)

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
  (`rules.blood`, `classifier.blood`) and takes a `SignaturePacket` view;
  `signature_packet_from_packet` adapts the core `Packet` (payload capture
  landed in the scan slice below). Stream-level scanning is a follow-up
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

## Payload capture, alerts and the CPU `scan` CLI (done)

- `pcap.blood` — `Packet` now carries the captured transport payload matching
  `docs/signatures.md` and `firebreak.pcap`: TCP bytes after the data-offset
  header, UDP bytes after the 8-byte header, all bytes after the IPv4 header
  for ICMP/other protocols and non-first fragments, Ethernet padding trimmed
  by the IPv4 total length, and an empty payload for unparsed packets, bare
  SYNs or a TCP data offset past the captured bytes
- `signatures.blood` — `signature_packet_from_packet` adapts the core `Packet`
  to the scanner's `SignaturePacket` view (parsed flag, addresses, protocol,
  ports, TCP flags, payload)
- `alerts.blood` — `Alert`, `AlertLog`, `SeverityCounts` and
  `format_alert_text` matching `firebreak.alerts`: sequential 1-based alert
  ids in scan order, signature severity/description/pattern metadata, all-five
  level severity counts, and the alert text line with the trailing
  `severity=<level>` suffix
- `main.blood` — `firebreak scan --signatures SIG.yaml PCAPFILE` (also `-s`)
  text output matching `python -m firebreak scan`: alert lines, blank line
  when non-empty, `Packets: N (M with matches, K unparsed)`, `Matches: N`,
  `Alerts: N (info ..., low ..., medium ..., high ..., critical ...)` and one
  `Signature <name> (<kind>, severity=<level>): N matches` line per signature
  in file order; exit codes match Python (unreadable file 1, bad YAML/pcap or
  usage 2, nothing on stdout)

Parity verification:

- `fixtures/signatures.yaml` (content, hex, regex, nocase, severities,
  descriptions, header predicates) scanned against `fixtures/scan.pcap`
  (TCP with payload and TCP options, UDP, ICMP, bare SYN, non-first fragment,
  unparsed ARP frame, Ethernet-padded UDP with `GET /` in the padding to prove
  total-length trimming) plus `sample-us.pcap` and `sample-ns-be.pcap` produce
  byte-identical LF-normalized text from the Blood binary and
  `python -m firebreak scan` (`fixtures/scan.expected.txt`,
  `fixtures/sample-us.scan.expected.txt`, `fixtures/sample-ns-be.scan.expected.txt`)
- `blood/scan_tests.blood` covers payload extraction per protocol, the packet
  adapter, alert ids/metadata/severity counts, the exact text report layout and
  the empty-signature summary
- `tests/test_blood_port.py` checks the scan differential fixtures and error
  exit codes (missing/unreadable files, bad YAML, bad pcap, usage) against the
  Python CLI

Known scope differences for this slice:

- only `scan` text mode is ported; `--json`, `--alerts FILE` (JSON Lines alert
  log), `--engine gpu`/`--batch-size`/`--threads`, and the metrics/serve export
  flags are follow-ups (unknown flags exit 2)
- alert/error wording omits Python's OS/argparse detail while exit codes and
  stdout match; matches only occur on parsed packets, so the unparsed protocol
  label is not exercised by the CLI

## Next Blood slices

1. `scan --json` and `--alerts` JSON Lines exports, stream-level scanning
   (`firebreak.scanner`), and the GPU signature engine
2. NAT and stream helpers on top of the flow table
3. Live-path/executor models and the GPU batch path (`gpu-parse`, `gpu-classify`, `bench`)

Until parity is reached the Python tests and benchmarks remain the source of truth for the README.
