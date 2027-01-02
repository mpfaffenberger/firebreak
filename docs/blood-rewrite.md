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

- `flows --serve` / `--serve-seconds` are not ported yet (`--prometheus`,
  `--dashboard` and `--otlp-file` landed in Phase 3h)
- argument/error wording differs from Python's argparse and OS error text, while
  exit codes match; non-ASCII bytes stay UTF-8 in JSON strings (same as `pcap --json`)

## Phase 2 — CPU reference NAT stage (done)

- `nat.blood` — SNAT/DNAT rule YAML model, parsing and validation matching
  `firebreak.nat` (`version: 1`, ordered first-match `snat`/`dnat` rules,
  `name`, `to`, `src`/`dst` CIDR, `protocol`, `src_port`/`dst_port`,
  `port` for dnat, `ports` pool for snat, duplicate/unknown checks,
  `NatTimeouts`), plus the stateful mapping table: unparsed passthrough,
  lazy idle expiry driven by packet timestamps (strictly greater than the
  timeout), reverse-key de-translation, forward-key reuse, first-match rule
  translation, SNAT port-pool allocation (keep the source port when in-pool
  and free, else lowest free port), `exhausted` outcomes, per-rule
  translation counters and summary
- `main.blood` — `firebreak nat --nat NAT.yaml [--json] PCAPFILE` text and
  JSON output matching `firebreak nat` (outcome lines, counters, rules,
  `Mappings:` list; JSON document with `engine`, `pcap`, `nat`, counters,
  `rules`, `outcomes`, `mappings`), plus exit-code parity (2 for invalid NAT
  rules / bad pcap / usage, 1 for unreadable files)
- `nat_tests.blood` — Blood tests mirroring `tests/test_nat.py` scenarios
  (rule parsing/validation, SNAT keep/allocate/exhaust, reverse collision,
  expired-port reuse and exact-boundary expiry, per-protocol timeouts, DNAT
  port forwarding and address-only rewriting, ICMP, first-match order,
  existing-mapping precedence, unparsed passthrough, text/JSON serialization)

Parity verification:

- `fixtures/nat-snat.yaml` and `fixtures/nat-dnat.yaml` replay against
  `fixtures/nat-sample.pcap` (SNAT/DNAT forward + reverse traffic, port pool
  allocation and exhaustion, expiry and port reuse, ICMP, ARP passthrough,
  UDP DNS) and `fixtures/sample-us.pcap`; the Blood binary produces
  byte-identical text and `--json` output to `python -m firebreak nat`
  (`fixtures/nat-*.expected.txt` / `*.expected.json`, checked by
  `tests/test_blood_port.py`)
- `python blood/parity/make_nat_fixtures.py` regenerates the NAT fixtures and
  Python-reference expected outputs
- `blood check`, `blood test` and `blood lint` pass cleanly, and
  `blood build firebreak.main` builds the CLI
- known scope note: the `nat` telemetry flags (`--prometheus`, `--otlp-file`,
  `--serve`), GPU NAT kernel, ICMP error payload translation, static 1:1
  mappings and checksum/frame rewriting are follow-ups, as in the Python CPU
  reference model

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
  (`rules.blood`, `classifier.blood`) and scans a `SignaturePacket` input struct;
  `SignaturePacket.from_packet` adapts the core pcap `Packet`, and the `scan`
  CLI/alert output lives in Phase 3b below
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

## Phase 3b — payload capture, `scan` text/JSON CLI and alert log (done)

- `pcap.blood` — `Packet` now carries the captured transport payload (`payload: Vec<u8>`),
  matching `firebreak.packet.Packet.payload`: TCP bytes after the data-offset header
  (empty when the header consumes the segment), UDP bytes after the 8-byte header,
  all bytes after the IPv4 header for ICMP/other protocols and non-first fragments,
  trimmed to the IPv4 total length, and empty for unparsed frames
- `signatures.blood` — `SignaturePacket.from_packet` adapts the core pcap `Packet`
  (parsed flag, IPs, protocol, ports, TCP flags, payload) into the scanner's input
- `alerts.blood` — alert log mirroring `firebreak.alerts.AlertLog`: 1-based alert ids
  in match order, severity/description/pattern copied from the matching signature,
  per-severity counts for all five `SEVERITIES` levels (including zero levels),
  separate parsed/src_ip/src_port/dst_ip/dst_port fields for JSON output, and
  `format_alert_text` matching `format_signature_match_text(..., severity=...)`
- `main.blood` — `firebreak scan --signatures SIG.yaml [--json] [--alerts FILE] PCAPFILE`
  (`-s` accepted): text output has one alert line per match, blank line after alerts,
  then `Packets:`, `Matches:`, `Alerts:` and per-signature `Signature ...` summary
  lines in file order; `--json` emits Python's scan JSON document (`engine`,
  `pcap`, `signature_file`, packet/match/alert counters, `severity_counts`,
  `signatures`, `matches`, `alerts`), pretty-printed with two-space indents;
  `--alerts FILE` writes Python's compact JSON Lines alert log (`alert_to_dict`
  field order, one object per line, created/truncated, empty file when no matches)
  before any stdout output; exit codes match Python (unwritable alerts file 1 with
  empty stdout, unreadable file 1, bad signatures/pcap/usage 2)

Parity verification:

- `blood/scan_tests.blood` covers per-protocol payload extraction (TCP options,
  empty TCP payload, UDP, ICMP, non-first fragment, unparsed frame, Ethernet/IP
  padding trimmed by total length), the `SignaturePacket` adapter, exact scan text
  output (matching and zero-match reports), alert-log severity counts, the scan
  JSON document and the JSON Lines alert log in matching and zero-match cases
- `blood/fixtures/signatures.yaml` + `blood/fixtures/scan-sample.pcap` (plus the
  existing `sample-us` / `sample-ns-be` pcaps) produce byte-identical LF-normalized
  `scan` text and `--json` output from the Blood binary and `python -m firebreak scan`,
  and identical `--alerts` files, generated by `blood/parity/make_scan_fixtures.py`
  and checked in `tests/test_blood_port.py` together with error exit-code parity
  (unwritable alerts path, missing/option-like values, unreadable or bad inputs)
- `blood check`, `blood test`, `blood lint` and `blood build firebreak.main` pass

Known scope differences for this slice:

- `scan --engine gpu` and the `--serve` export mode remain follow-ups
  (`--prometheus` landed in Phase 3d; `--dashboard`/`--otlp-file` and the
  `--engine`/`--batch-size`/`--threads` option surface landed in Phase 4v)
- JSON strings encode non-ASCII bytes as UTF-8 instead of Python's `\uXXXX` escapes
  (same caveat as the other Blood JSON outputs); usage/error wording differs from
  Python's argparse and OS error messages (exit codes and empty stdout match, and
  the alerts-write error keeps Python's `cannot write alerts file` prefix)

## Phase 3c — TCP stream reassembly and `stream-scan` text CLI (done)

- `streams.blood` — CPU directional TCP stream reassembly and stream-level
  signature scanning matching `firebreak.streams`: `StreamKey` (directional
  4-tuple, reverse, text), `TcpReassembler` (SYN anchor `seq + 1`, signed 32-bit
  sequence wrap, in-order delivery, out-of-order buffering drained when gaps
  fill, first-seen-wins retransmission/overlap trimming, repeated in-flight
  offsets, gaps stay gaps, per-stream + summary counters) and `StreamScanner`
  (header predicates evaluated per tracked packet for stream-level eligibility,
  every eligible signature evaluated in signature file order, earliest non-empty
  match per signature per stream, packet attribution via delivered chunks,
  idempotent `finish`)
- `main.blood` — `firebreak stream-scan --signatures SIG.yaml PCAPFILE` (`-s`
  accepted) text output matching `python -m firebreak stream-scan`: alert lines
  (`packet_index timestamp tcp src -> dst signature kind offset=N len=M
  severity=LEVEL`), blank line, `Packets:`, `Streams:`, `Matches:`, `Alerts:`
  and per-signature `Signature ...` rows; exit codes match Python (unreadable
  file 1, bad signatures/pcap/usage 2, nothing on stdout)

Parity verification:

- `blood/stream_tests.blood` mirrors the `tests/test_streams.py` scenarios
  (sequence wrap and key helpers, SYN anchor, out-of-order buffering, first-seen
  retransmissions/overlaps, mid-stream anchors, directional streams, stream-level
  predicates, earliest match and regex anchoring, idempotent `finish`) plus the
  exact `stream-scan` text report
- `blood/fixtures/stream-sample.pcap` (out-of-order, overlap, retransmission,
  sequence wrap, mid-stream anchor, permanent gap, UDP/ARP) plus
  `scan-sample.pcap`, `sample-us.pcap` and `sample-ns-be.pcap` produce
  byte-identical LF-normalized `stream-scan` text output from the Blood binary
  and `python -m firebreak stream-scan`, generated by
  `blood/parity/make_stream_fixtures.py` and checked in
  `tests/test_blood_port.py` together with error exit-code parity
- `blood check`, `blood test`, `blood lint` and `blood build firebreak.main` pass

Known scope differences for this slice:

- text mode was this slice's scope; `stream-scan --json` / `--alerts` JSONL
  landed in Phase 3d, while metrics export flags and the GPU stream path remain
  follow-ups
- usage/error wording differs from Python's argparse and OS error messages (exit
  codes and empty stdout match)

## Phase 3d — CPU `scan --prometheus` metrics export (done)

- `telemetry.blood` — integer Prometheus metric model (`Metric`,
  `MetricLabel`, `MetricKind`), `format_metric_value`, label/help escaping,
  `signature_metrics` sample construction and `render_prometheus` first-seen
  family grouping, matching `firebreak.telemetry.signature_metrics` and
  `render_prometheus`: the four `firebreak_ids_*_total` counters, per-signature
  `firebreak_ids_signature_matches_total{engine,signature,kind,severity}` rows
  in signature file order, per-severity `firebreak_ids_alerts_total` rows in
  `SEVERITIES` order, then `firebreak_build_info{version="0.1.0"}`
- `main.blood` — `firebreak scan --prometheus FILE` writes the Prometheus text
  file for the CPU engine before any stdout output (so `--json` and `--alerts`
  combine with it), with Python's `cannot write metrics file` exit-1 error and
  empty stdout, and the existing usage/input exit codes

Parity verification:

- `blood/telemetry_tests.blood` covers metric value formatting, label and HELP
  escaping, first-seen family grouping, and the exact signature metric sample
  set and rendered document for matching and zero-match scans
- `blood/fixtures/scan-sample.pcap`, `sample-us.pcap`, `sample-ns-be.pcap` and
  `scan-empty.pcap` produce byte-identical LF-normalized `--prometheus` files
  (and identical stdout) from the Blood binary and
  `python -m firebreak scan --prometheus`, generated by
  `blood/parity/make_scan_prom_fixtures.py` and checked in
  `tests/test_blood_port.py` together with `--json` and error exit-code parity

## Phase 3e — `stream-scan --json` and `--alerts` JSON Lines output (done)

- `main.blood` — `firebreak stream-scan --signatures SIG.yaml [--json]
  [--alerts FILE] PCAPFILE` adds the `--json` document from
  `firebreak.cli::_run_stream_scan` (`engine` `cpu-stream-signatures`, `pcap`,
  `signature_file`, packet/unparsed/ignored/tracked counters,
  streams/streams_with_matches/total_matches/total_alerts, `severity_counts`,
  `reassembly` summary, per-signature stats, stream `matches` matching
  `stream_match_to_dict` and `alerts` matching `alert_to_dict`), pretty-printed
  with two-space indents and a trailing newline
- `--alerts FILE` writes the Python compact JSON Lines alert log for stream
  matches (1-based alert ids in match order, TCP endpoints from the directional
  stream, packet index/timestamp attribution, signature kind/pattern/severity/
  description), created/truncated before stdout and empty when there are no
  matches; an unwritable path exits 1 with `cannot write alerts file` and empty
  stdout
- the scan runs once (`stream_scan_run`) and is shared by the text, `--json` and
  `--alerts` renderers; option-like values for `--signatures`/`--alerts` now exit
  2 like Python's argparse

Parity verification:

- `blood/fixtures/{stream-sample,scan-sample,sample-us,sample-ns-be}.pcap` produce
  byte-identical LF-normalized `stream-scan --json` output and identical `--alerts`
  JSON Lines files from the Blood binary and `python -m firebreak stream-scan`,
  generated by `blood/parity/make_stream_fixtures.py` and checked in
  `tests/test_blood_port.py` (including `--json` + `--alerts`, empty pcap, zero-match
  empty alerts file, write errors and usage errors)
- `blood/stream_tests.blood` covers the shared run, alert fields, severity counts,
  JSON Lines output and JSON document shape in memory
- `blood check`, `blood test`, `blood lint` and `blood build firebreak.main` pass

Known scope differences for the Prometheus slice:

- only the CPU signature-stage Prometheus export is ported; `--dashboard` and
  `--otlp-file` landed in Phase 3f, while `--serve`/`--serve-seconds`,
  `--engine gpu` and the NAT/stream telemetry exports remain follow-ups
- usage/error wording differs from Python's argparse and OS error messages while
  exit codes and empty stdout match (`cannot write metrics file` prefix matches)

Known scope differences for the stream-scan JSON slice:

- `stream-scan --otlp-file` / `--serve` and the GPU stream path remain
  follow-ups (`--prometheus` landed in Phase 3g)
- JSON strings encode non-ASCII bytes as UTF-8 instead of Python's `\uXXXX` escapes
  (same caveat as the other Blood JSON outputs); usage/error wording differs from
  Python's argparse and OS error messages (exit codes and empty stdout match)

## Phase 3e — Rule pack CLI (done)

- `rulepacks.blood` — port of `firebreak.rulepacks`: `pack.yaml`/`pack.yml`
  manifest discovery, directory scanning (non-pack dirs skipped, host-sorted),
  manifest parsing/validation (top-level mapping, unknown keys sorted,
  `version` must be integer 1, required lowercase `name`, string `description`,
  relative `rules`/`signatures` paths with no `..`, absolute-path and
  pack-directory escape checks, at least one of them required), rule/signature
  loading through the existing parsers, duplicate-name detection and
  `validate` entries with per-pack errors
- `main.blood` — `firebreak rulepack list|show|validate [--packs DIR] [--json]`
  matching `firebreak.cli::_run_rulepack`: list/show/validate text output and
  two-space JSON documents (`packs_dir`, `count` / `valid` / `validated`,
  `packs` with `rule_pack_to_dict` field order), Python error wording for
  manifest problems and exit codes (0 ok, 1 unreadable packs directory, 2 for
  bad pack / unknown name / usage errors)
- `rules_yaml.blood` — drive-by parity fix: missing `default_action` now reports
  Python's `missing required top-level key 'default_action'`

Parity verification:

- `blood/rulepack_tests.blood` covers manifest defaults/trimming/null handling
  and exact error messages for unknown keys, versions, names, descriptions,
  path fields and top-level shape
- `fixtures/rulepack-*.expected.txt` / `.json` match `python -m firebreak rulepack`
  byte-for-byte (LF-normalized, path separators folded to `/`) for `list`,
  `show dns-guard`, `show web-baseline` and `validate` on `examples/rulepacks`,
  generated by `blood/parity/make_rulepack_fixtures.py`
- `tests/test_blood_port.py` also compares both CLIs live on temporary pack
  directories (valid packs, `pack.yml`, duplicates, invalid manifests, rule and
  signature load errors, missing packs) and on usage errors
- `blood check`, `blood test`, `blood lint` and `blood build firebreak.main` pass

Known scope differences for this slice:

- OS error detail text in `cannot read rule packs directory ...` and `cannot read
  rules file ...` messages is omitted (exit codes and message prefixes match)
- `invalid YAML` wording comes from Blood's bundled YAML parser instead of PyYAML
- `Fs.resolve` keeps the caller's spelling of existing path aliases (for example
  8.3 short temp paths) where Python's `Path.resolve()` canonicalizes them

## Phase 3f — `scan --dashboard` and `--otlp-file` telemetry exports (done)

- `telemetry.blood` — `html_escape` (matching Python `html.escape(text,
  quote=True)`), `DASHBOARD_STYLE`, `format_percent` (one decimal, ties-to-even
  like Python `f"{percent:.1f}"`), `render_dashboard` (self-contained HTML with
  inline CSS, one row per sample, relative bar against the largest |value|,
  `Generated by firebreak 0.1.0 at YYYY-MM-DD HH:MM:SS UTC` meta line and footer)
  and `render_otlp_json` (compact OTLP/HTTP `ExportMetricsServiceRequest` body:
  resource `service.name`/`service.version`, scope `firebreak.telemetry`/`0.1.0`,
  one metric per family in first-seen order, counter `sum` points with
  `aggregationTemporality` 2 and `isMonotonic` true, gauge points, labels as
  data-point attributes, nanosecond string timestamps and `asInt` values)
- `main.blood` — `firebreak scan --signatures SIG.yaml [--dashboard FILE]
  [--otlp-file FILE] PCAPFILE` writes the same CPU signature-stage samples as
  `--prometheus`, in Python order (alerts, prometheus, dashboard, then otlp) and
  before any stdout output, with Python's `cannot write dashboard file` /
  `cannot write OTLP file` exit-1 errors and empty stdout; empty paths are
  skipped like Python's falsy check, and the wall clock comes from
  `std.time.wall_ns()` for the dashboard stamp and OTLP timestamps

Parity verification:

- `blood/telemetry_export_tests.blood` covers HTML escaping, one-decimal
  percentage formatting (including ties-to-even cases), the exact rendered
  dashboard (with and without a timestamp) and the exact OTLP JSON document for a
  multi-family sample set, all Python-generated
- `blood/fixtures/scan-sample.pcap`, `sample-us.pcap`, `sample-ns-be.pcap` and
  `scan-empty.pcap` produce byte-identical LF-normalized `--dashboard` HTML and
  `--otlp-file` JSON files (and identical stdout) from the Blood binary and
  `python -m firebreak scan`, ignoring only the wall-clock timestamps, generated
  by `blood/parity/make_scan_dashboard_fixtures.py` and checked in
  `tests/test_blood_port.py` together with the combined
  alerts/prometheus/dashboard/otlp/`--json` run and error exit-code parity

Known scope differences for this slice:

- only the CPU signature-stage dashboard and OTLP file exports are ported;
  `--serve`/`--serve-seconds`, `--otlp-endpoint`/`--otlp-header`, `--engine gpu`
  and the flow/NAT/stream metric families remain follow-ups
- usage/error wording differs from Python's argparse and OS error messages while
  exit codes and empty stdout match (`cannot write dashboard file` and
  `cannot write OTLP file` prefixes match)

## Phase 3g — `stream-scan --prometheus` metrics export (done)

- `telemetry.blood` — stream-stage Prometheus samples matching
  `firebreak.telemetry.stream_metrics`: the 16 `firebreak_stream_*` counter/gauge
  specs (including the nested `reassembly.*` counters and gauges),
  per-signature
  `firebreak_stream_signature_matches_total{engine,signature,kind,severity}`
  rows in signature file order, per-severity
  `firebreak_stream_alerts_total{engine,severity}` rows in `SEVERITIES` order,
  then `firebreak_build_info{version="0.1.0"}`, plus
  `render_stream_scan_prometheus`
- `main.blood` — `firebreak stream-scan --signatures SIG.yaml [--alerts FILE]
  [--prometheus FILE] [--json] PCAPFILE` writes the Prometheus text file after
  `--alerts` and before any stdout output (so it combines with text, `--json`
  and `--alerts`), with Python's `cannot write metrics file` exit-1 error and
  empty stdout, and the existing usage/input exit codes

Parity verification:

- `blood/telemetry_tests.blood` covers the stream metric sample order, nested
  reassembly counter mapping, labels, and the exact rendered document for
  matching and zero-match scans
- `blood/fixtures/{stream-sample,scan-sample,sample-us,sample-ns-be,scan-empty}.pcap`
  produce byte-identical LF-normalized `--prometheus` files (and identical
  stdout) from the Blood binary and `python -m firebreak stream-scan`,
  generated by `blood/parity/make_stream_prom_fixtures.py` and checked in
  `tests/test_blood_port.py` together with `--json` + `--alerts` combined runs
  and error exit-code parity
- `blood check`, `blood test`, `blood lint` and `blood build firebreak.main` pass

Known scope differences for this slice:

- `stream-scan --dashboard` / `--otlp-file` (Phase 3j) and the flow-table/NAT
  telemetry exports (Phases 3h–3i) landed later; `stream-scan --serve` remains
  a follow-up
- usage/error wording differs from Python's argparse and OS error messages while
  exit codes and empty stdout match (`cannot write metrics file` prefix matches)

## Phase 3h — `flows` telemetry exports (done)

- `telemetry.blood` — flow-table metric builder matching
  `firebreak.telemetry.flow_table_metrics` (`engine="cpu-flow-table"`): the 6
  `firebreak_flow_*` specs in order (packets, unparsed, created, expired, closed
  counters plus the active-flows gauge), one
  `firebreak_flow_state_active{engine,state}` gauge per flow state in
  `new, established, closing, closed` order (including zero states), then
  `firebreak_build_info{version="0.1.0"}`
- `main.blood` — `firebreak flows [--json] [--prometheus FILE]
  [--dashboard FILE] [--otlp-file FILE] PCAPFILE` shares one flow-table replay
  (`flows_run`) across the text, `--json` and export outputs; exports are written
  in Python order (prometheus, dashboard, then OTLP) before any stdout output so
  they combine with text and `--json`; empty export paths are skipped and
  unwritable paths exit 1 with Python's `cannot write metrics file` /
  `cannot write dashboard file` / `cannot write OTLP file` errors and empty
  stdout; missing or option-like export values exit 2

Parity verification:

- `blood/telemetry_tests.blood` covers the flow-table sample order and labels,
  the exact rendered Prometheus document and the zero-flow family set
- `blood/fixtures/{sample-us,sample-ns-be,nat-sample,scan-empty}.pcap` produce
  byte-identical LF-normalized `--prometheus`, `--dashboard` HTML and
  `--otlp-file` JSON files (and identical text / `--json` stdout) from the Blood
  binary and `python -m firebreak flows`, ignoring only the wall-clock
  timestamps, generated by `blood/parity/make_flows_telemetry_fixtures.py` and
  checked in `tests/test_blood_port.py` together with fail-fast export ordering,
  skipped empty paths and error exit-code parity
- `blood check`, `blood test`, `blood lint` and `blood build firebreak.main` pass

Known scope differences for this slice:

- `flows --serve` / `--serve-seconds` and the stream `--serve` mode remain
  follow-ups (the stream dashboard/OTLP exports landed in Phase 3j)
- usage/error wording differs from Python's argparse and OS error messages while
  exit codes and empty stdout match (`cannot write metrics file`,
  `cannot write dashboard file` and `cannot write OTLP file` prefixes match)

## Phase 3i — `nat --prometheus` / `--dashboard` / `--otlp-file` exports (done)

- `telemetry.blood` — `NAT_ENGINE` (`cpu-nat`),
  `NAT_RULE_METRIC_NAME`/`NAT_RULE_HELP_TEXT`, the ten NAT metric specs
  (`firebreak_nat_{packets,unparsed,translated,forward,reverse,passthrough,
exhausted,mappings_created,mappings_expired}_total` counters and the
  `firebreak_nat_mappings_active` gauge) and `nat_metrics`, which builds samples
  in Python order: the specs with the `engine` label,
  `firebreak_nat_rule_translations_total{engine,rule,action}` per rule in
  ruleset order, then `firebreak_build_info`; samples render through the shared
  `render_prometheus`, `render_dashboard` and `render_otlp_json` functions
- `nat.blood` — `NatRun`, `nat_run`, `render_nat_text` and `render_nat_json`
  share one NAT replay between text/`--json` output and metrics exports
- `main.blood` — `firebreak nat --nat NAT.yaml [--json] [--prometheus FILE]
  [--dashboard FILE] [--otlp-file FILE] PCAPFILE` writes the NAT samples before
  stdout in Python order (prometheus, dashboard, otlp), combines with text and
  `--json`, skips empty paths and exits 1 with Python's `cannot write metrics
  file` / `cannot write dashboard file` / `cannot write OTLP file` messages and
  empty stdout; missing or option-like export values exit 2

Parity verification:

- `blood/nat_telemetry_tests.blood` asserts the `nat_metrics` sample order,
  kinds, labels (including the per-rule `rule` and `action` labels) and values,
  the exact Python-rendered Prometheus text for a populated and a zero summary,
  and the custom engine label on every sample
- `nat-snat`/`nat-dnat` rules over `nat-sample.pcap` and `nat-snat` over
  `sample-us.pcap` produce byte-identical LF-normalized `--prometheus` text,
  `--dashboard` HTML and `--otlp-file` JSON files (and identical stdout) from
  the Blood binary and `python -m firebreak nat`, ignoring only the wall-clock
  timestamps, generated by `blood/parity/make_nat_telemetry_fixtures.py` and
  checked in `tests/test_blood_port.py` together with the combined
  prometheus/dashboard/otlp/`--json` run, export errors and empty-path skipping
- `blood check`, `blood test`, `blood lint` and `blood build firebreak.main` pass

Known scope differences for this slice:

- only the NAT metrics and offline exports are ported; `nat --serve` /
  `--serve-seconds` and `--otlp-endpoint`/`--otlp-header` remain follow-ups
- usage/error wording differs from Python's argparse and OS error messages while
  exit codes and empty stdout match (`cannot write metrics file`,
  `cannot write dashboard file` and `cannot write OTLP file` prefixes match)

## Phase 3j — `firebreak bench` CPU reference replay benchmark (done)

- `bench.blood` — port of `firebreak.benchmark`: `run_cpu_replay` (read + parse +
  classify one pcap, timing parse/classify stages), `benchmark_cpu_replay`
  (warmup runs then `--repeat` timed runs, counter-stability check across runs),
  timing aggregation (`TimingStats` mean/min/max), throughput derivation
  (packets/s, ns/packet, bytes/s), environment fingerprint (`firebreak_version`,
  `runtime` `blood`, target OS, best-effort `nvidia-smi` GPU identity),
  `format_benchmark_text` and `bench_result_to_json` (two-space pretty JSON,
  Python `repr` float formatting, trailing newline)
- `main.blood` — `firebreak bench --rules RULES.yaml [--repeat N] [--warmup N]
  [--json] PCAPFILE` (`-r` accepted) with Python defaults (`--repeat 3`,
  `--warmup 1`), usage/exit codes (0 ok, 1 unreadable rules/pcap, 2 invalid
  rules/pcap/usage/zero or negative repeat) and empty stdout on errors

Parity verification:

- deterministic fields (`engine`, `pcap`, `rules`, `packets`, `pcap_bytes`,
  `rules_count`, `default_action`, `repeats`, `warmup`, `counters`, key order and
  document layout) match `python -m firebreak bench --json` on
  `blood/fixtures/sample-us.pcap` and an empty pcap; text output matches the
  deterministic lines (`Engine`, `Pcap`, `Rules`, `Repeats`, `Counters`, per-rule
  rows) with identical `%.3f ms` / `%.0f` / `%.3f` formatting
- timing values are measured live: tests assert Blood's invariants
  (`total_seconds == parse_seconds + classify_seconds`, `min <= mean <= max`,
  throughput formulas) and that the Blood `--json` report loads cleanly into
  `firebreak.benchsuite.load_report_file`
- `blood/bench_tests.blood` covers timing aggregation, throughput (including zero
  packets and zero duration), counter matching, nvidia-smi CSV parsing, target OS
  naming, and exact Python-generated text and JSON reports;
  `tests/test_blood_bench.py` runs the CLI differential tests and error exit-code
  parity

Known scope differences for this slice:

- `environment` records the Blood runtime (`firebreak_version`, `runtime`, `os`,
  `gpu`) instead of Python's interpreter fingerprint (`python_version`,
  `platform`, `machine`, `processor`, `cpu_count`); timings and throughput are
  live measurements and are not byte-compared
- Blood runs re-clone the parsed rule set inside the classifier stage (move-only
  structs), and the pcap byte count comes from reading the file once before timed
  runs instead of `stat()`
- usage/error wording differs from Python's argparse and OS error messages while
  exit codes and empty stdout match (missing-file messages omit Python's OS
  detail)

## Phase 4a — `bench-suite` benchmark regression gate (done)

- `benchsuite.blood` — `firebreak bench-suite --suite SUITE.yaml [--json]`
  (also `-s` and `--suite=SUITE.yaml`) validates the YAML suite manifest
  (version 1, name/description, `defaults`, per-check threshold overrides,
  unknown-key and duplicate-name rejection, `batch_size`, relative report
  paths resolved against the suite directory) the same way as
  `firebreak.benchsuite` / `firebreak.cli::_run_bench_suite`
- parses `cpu-reference` (`throughput.packets_per_second`,
  `timings_seconds.total.mean`) and `gpu-classifier` reports (`sweeps` with a
  positive `batch_size`, explicit `batch_size` lookup, `best_batch_size` or
  highest-throughput sweep with Python's `(pps, -batch_size)` tie-break),
  including `packets`/`rules_count`/`counters` validation and Python's `str()`
  coercion for `pcap`/`rules`/`gpu`
- evaluates engine and batch-size changes, counters deep equality (Python dict
  semantics: key order ignored, `true == 1`), throughput/latency regression
  limits with the `1e-12` slack and the `min_packets_per_second` floor
- renders the text summary (`PASS`/`FAIL` lines, failure bullets, `Suite passed/failed: N/M checks passed`) and the `--json` document with Python's
  key order, two-space `indent=2` layout (including nested `counters`
  pretty-printing and float reprs via `push_json_f64`), and exits 0/1/2 like
  the Python CLI

Parity verification:

- `blood/fixtures/bench-suite.yaml` with `bench-cpu-*` and `bench-gpu-*`
  reports produces byte-identical LF-normalized text and `--json` output from
  the Blood binary and `python -m firebreak bench-suite`
  (`bench-suite.text.expected.txt`, `bench-suite.json.expected.json`), checked
  in `tests/test_blood_port.py` together with a passing suite (exit 0), nested
  suite paths from the repo root, `--suite=`/`-s` forms, manifest/report
  errors (exit 2, empty stdout) and usage errors
- `blood/benchsuite_tests.blood` covers manifest validation, report parsing,
  sweep selection, counter equality, regression/floor failures, text/JSON
  formatting and `format_g` helpers in memory
- `blood check`, `blood test`, `blood lint` and `blood build firebreak.main` pass

Known scope differences for the bench-suite slice:

- `bench-suite` telemetry exports (`--prometheus`, `--dashboard`, `--otlp-file`)
  landed in Phase 4b below
- `bench` and `gpu-bench` report generation remain follow-ups; report parsing
  accepts any JSON document matching the Python schema. Non-ASCII strings in
  `counters` encode as UTF-8 instead of Python's `\uXXXX` escapes, and Python
  accepts integers beyond `i64` where Blood reports a validation error. Usage/error
  wording differs from Python's argparse and OS error messages while exit codes
  and stdout parity hold

## Phase 3j — `stream-scan` dashboard and OTLP telemetry exports (done)

- `main.blood` — `firebreak stream-scan --signatures SIG.yaml [--json] [--alerts
  FILE] [--prometheus FILE] [--dashboard FILE] [--otlp-file FILE] PCAPFILE`
  feeds the same `stream_metrics(run.summary, run.severity_counts,
  "cpu-stream-signatures")` samples as `--prometheus` into `render_dashboard`
  (title `Firebreak live path`, wall-clock `Generated by firebreak 0.1.0 at
  YYYY-MM-DD HH:MM:SS UTC` stamp) and `render_otlp_json` (compact OTLP/HTTP body
  with a trailing newline), written in Python order (alerts, prometheus,
  dashboard, then OTLP) before any stdout output so they combine with text,
  `--json` and `--alerts`; empty export paths are skipped and unwritable paths
  exit 1 with Python's `cannot write dashboard file` / `cannot write OTLP file`
  errors and empty stdout; missing or option-like export values exit 2

Parity verification:

- `blood/telemetry_export_tests.blood` checks the stream samples render through
  `render_dashboard` and `render_otlp_json` with the stream metric names,
  labels, kinds and values
- `blood/fixtures/{stream-sample,scan-sample,sample-us,sample-ns-be,scan-empty}.pcap`
  produce byte-identical LF-normalized `--dashboard` HTML and `--otlp-file` JSON
  files (and identical text / `--json` stdout) from the Blood binary and
  `python -m firebreak stream-scan`, ignoring only the wall-clock timestamps,
  generated by `blood/parity/make_stream_dashboard_fixtures.py` and checked in
  `tests/test_blood_port.py` together with combined alerts/prometheus/dashboard/
  otlp/`--json` runs, fail-fast export ordering, skipped empty paths and error
  exit-code parity
- `blood check`, `blood test`, `blood lint` and `blood build firebreak.main` pass

Known scope differences for this slice:

- `stream-scan --serve` / `--serve-seconds`, `--otlp-endpoint` / `--otlp-header`
  and the GPU stream path remain follow-ups
- usage/error wording differs from Python's argparse and OS error messages while
  exit codes and empty stdout match (`cannot write dashboard file` and
  `cannot write OTLP file` prefixes match)

## Phase 4b — Live path and `live-apply` CPU CLI (done)

- `livepath.blood` — port of `firebreak.livepath`: `EngineVerdict` /
  `LiveDecision` / `LivePath` model over the existing single-threaded
  `ReloadableClassifier` CPU engine, fail-closed action mapping (`accept` ->
  pass, `drop` -> drop, `mark` -> pass+mark, `log` -> pass+log, default/rule
  reasons), unparsed frames always dropped with `reason=unparsed-frame` even
  with a default accept, unknown/missing verdict actions failed closed,
  positional verdict alignment with missing-verdict, mismatched-verdict and
  extra-verdict counters, bounded batch queue with backpressure events,
  classifier-fault batch drops with recovery counters, optional quarantine
  latch (`max_consecutive_faults`) plus `reset`, and `run_live` batching with
  backpressure drain, batch-boundary reload activation (stage/activate/
  rollback and policy history) and text/pretty-JSON renderers
- `main.blood` — `firebreak live-apply --rules RULES.yaml [--engine cpu]
  [--batch-size N] [--max-inflight N] [--quarantine-after N]
  [--reload INDEX=FILE]... [--threads N] [--json] PCAPFILE` matching
  `python -m firebreak live-apply`: decision lines (with ` generation=N`
  suffix when `--reload` is used), blank separator, then `Packets:`, `Batches:`,
  `Faults:`, `Quarantine:`, `Fail-closed:` and `Policy:` metrics; `--json`
  emits Python's document (`engine`, `gpu`, `pcap`, `rules`, `batch_size`,
  `max_inflight_batches`, `quarantine_after`, every live-path counter, `faults`,
  `reloads`, `decisions`) in Python key order; exit codes match Python (2 for
  bad rules/pcap/reload index/usage, 1 for unreadable files)

Parity verification:

- `fixtures/rules.yaml` with `sample-us.pcap`, `sample-ns-be.pcap`,
  `scan-empty.pcap` and the shared reload rule sets produce byte-identical
  LF-normalized text and `--json` output from the Blood binary and
  `python -m firebreak live-apply`, including batch-size/backpressure and
  out-of-order `--reload` cases (`fixtures/*.live*.expected.txt` /
  `.expected.json`), generated by `blood/parity/make_livepath_fixtures.py`
  and checked in `tests/test_blood_port.py` together with error exit-code parity
- `blood/livepath_tests.blood` covers action mapping, unparsed/invalid actions,
  verdict alignment counters, queue backpressure/drain, fault containment,
  quarantine latch/reset/recovery, batch-boundary reloads, stage/activate and
  rollback
- `blood check`, `blood test`, `blood lint` and `blood build firebreak.main` pass

Known scope differences for this slice:

- only the CPU engine is ported: `live-apply --engine gpu` exits 2 with an
  explicit out-of-scope message (`--threads` is accepted and validated for CLI
  compatibility but ignored); telemetry exports (`--prometheus`, `--dashboard`,
  `--otlp-file`, `--otlp-endpoint`, `--serve`) and `ingest` remain follow-ups
- the CPU engine cannot raise in this model, so the fault/quarantine branch is
  exposed as `live_process_batch_fault` (used by the in-memory Blood tests) and
  `run_live` retries a backpressured batch after one full drain, matching
  Python's `while not submit: drain` for valid queue limits
- usage/error wording differs from Python's argparse and OS error messages
  while exit codes and empty stdout match

## Phase 4c — `bench-suite` telemetry exports and float metric values (done)

- `telemetry.blood` — `Metric` now carries Python `int | float` values:
  integer samples set `value`, float samples set `float_value` (used by the
  bench-suite checks). `format_float_metric_value` mirrors Python's
  `format_metric_value` (integral floats print as integers such as
  `240000.0` -> `240000`, other floats use Python `repr` digits via
  `push_json_f64`); the dashboard scales with `abs(value)` for float samples and
  OTLP writes `asInt` for integers and integral floats and `asDouble` for
  non-integral floats
- `bench_suite_metrics` builds the same samples as
  `firebreak.telemetry.bench_suite_metrics`: suite gauges
  `firebreak_bench_suite_{passed,checks,failed}` labeled `engine=bench-suite`
  and `suite`, then per check `firebreak_bench_suite_check_{passed,failures,
  counters_match,baseline_packets_per_second,candidate_packets_per_second,
  baseline_mean_total_seconds,candidate_mean_total_seconds}` plus
  `throughput_change_fraction` / `latency_change_fraction` (omitted when the
  baseline value was zero), with `check` and `benchmark_engine` (the candidate
  report's engine) labels, then `firebreak_build_info{version="0.1.0"}`
- `benchsuite.blood` — `firebreak bench-suite --suite SUITE.yaml [--json]
  [--prometheus FILE] [--dashboard FILE] [--otlp-file FILE]` writes the
  prometheus, dashboard (title `Firebreak live path`, wall-clock `Generated by
  firebreak 0.1.0 at YYYY-MM-DD HH:MM:SS UTC` stamp) and OTLP (compact body
  with trailing newline) files in Python order before stdout, combining with
  text and `--json`; empty paths are skipped, unwritable paths exit 1 with
  Python's `cannot write metrics file` / `cannot write dashboard file` /
  `cannot write OTLP file` errors and empty stdout, suite errors exit 2 without
  writing exports, and missing/option-like export values exit 2 with Python's
  usage error

Parity verification:

- `blood/fixtures/bench-suite.yaml` with all seven checks produces
  byte-identical LF-normalized `bench-suite.expected.prom`,
  `bench-suite.expected.html` and `bench-suite.expected.otlp.json` files (and
  identical text/`--json` stdout) from the Blood binary and
  `python -m firebreak bench-suite`, ignoring only the wall-clock timestamps,
  generated by `blood/parity/make_bench_suite_fixtures.py` and checked in
  `tests/test_blood_port.py` together with combined text/`--json` runs, export
  error exit codes, empty-path skipping and suite-error export skipping
- `blood/bench_suite_telemetry_tests.blood` covers float value formatting,
  Prometheus/dashboard/OTLP float rendering and the bench-suite sample order,
  labels and values in memory
- `blood check`, `blood test`, `blood lint` and `blood build firebreak.main` pass

Known scope differences for this slice:

- integral floats beyond the `i64` range (`|x| >= 9e18`) fall back to Python's
  scientific repr in Prometheus/dashboard text instead of Python's expanded
  `str(int(x))`; non-finite values do not raise Python's `ValueError`
- usage/error wording differs from Python's argparse and OS error messages while
  exit codes and empty stdout match (`cannot write metrics file`,
  `cannot write dashboard file` and `cannot write OTLP file` prefixes match)

## Phase 4d — `firebreak dpdk-rss` RSS hash update planner (done)

- `dpdkrss.blood` — `firebreak dpdk-rss [--port N] [--rss-key HEX |
  --key-seed TEXT | --random-key] [--rss-hash FLAGS] [--rss-caps FLAGS]
  [--json]` (also `--flag=value` forms) ports `firebreak.dpdkrss`:
  RSS hash flag table and comma-list parse/format (`none`/empty, case folded,
  `_` -> `-`, whitespace trimming, unknown flag/bit errors), 24-byte
  little-endian `rte_eth_rss_conf` pack/unpack, SHA-256 counter-mode
  `derive_rss_key`, OS-entropy `random_rss_key`, the 40-byte default DPDK key,
  `DpdkRssHashPlan` validation (`port_id < 32`, 40-byte key, non-zero/known
  `rss_hf`, `rss_hash_caps` subset check), the two `rte_eth_dev_rss_hash_*`
  steps, and the text / `--json` reports with Python's key order and
  `indent=2` whitespace
- CLI defaults match Python (`--port 0`, default key, `rss_hf` 0x30); the three
  key options are mutually exclusive; bad hex keys, integers, flags and
  `rss_conf` payloads exit 2 with empty stdout and usage errors exit 2

Parity verification:

- `blood/fixtures/dpdk-rss.{default,seed,caps,key}.{text.expected.txt,json.expected.json}`
  generated by `blood/parity/make_dpdk_rss_fixtures.py` produce
  byte-identical stdout from the Blood binary and `python -m firebreak
  dpdk-rss`, checked in `tests/test_blood_port.py` together with flag-form
  coverage, 30 error exit-code cases and `--random-key` JSON shape/entropy
  checks
- `blood/dpdkrss_tests.blood` covers payload layout/round-trip, pack/unpack
  validation, key-derivation vectors, random-key length/uniqueness, plan
  validation, flag parsing/formatting and the text/JSON renderers
- `blood check`, `blood test`, `blood lint` and `blood build firebreak.main` pass

Known scope differences for the dpdk-rss slice:

- `DpdkRssHashPlan.build_rss()` (the `dpdk-queue` selector wrapper) and the
  sibling DPDK/XDP planner CLIs (`dpdk-init`, `dpdk-reta`, `xdp-config`, ...)
  remain follow-ups; Python's `int()` accepts numeric underscores (`--port
  1_0`) where Blood rejects them, and non-ASCII bytes in flag names render as
  `\xNN` in error messages while exit codes match
- usage/error wording differs from Python's argparse usage block while
  validation error messages and exit codes match

## Phase 4e — `bpf-plan` Linux bpf() ABI codecs and XDP load plan (done)

- `blood/bpfabi.blood` — ports `firebreak.bpfabi`: UAPI constants (bpf
  commands, map/prog/attach types, element/map/prog flags, x86_64/aarch64
  syscall numbers, attribute sizes) and little-endian `union bpf_attr`
  codecs: `bpf_pack_map_create`/`bpf_unpack_map_create` (72 bytes),
  `bpf_pack_map_elem`/`bpf_unpack_map_elem` (32 bytes),
  `bpf_pack_prog_load`/`bpf_unpack_prog_load` (72 bytes),
  `bpf_pack_link_create`/`bpf_unpack_link_create` (16 bytes), including
  object-name and license validation and trailing-zero decode rules;
  `bpf_syscall_call` plus `bpf_map_update_call` / `bpf_map_lookup_call` /
  `bpf_map_delete_call`; `bpf_parse_map_flags` / `bpf_parse_prog_flags` and
  flag-name formatting; `bpf_xdp_load_plan` validation and the ordered
  `BPF_MAP_CREATE` -> `BPF_PROG_LOAD` -> `BPF_LINK_CREATE` syscall plan
  (map/program/link attributes and payloads) with text and pretty `--json`
  renderers
- `main.blood` — `firebreak bpf-plan [--ifindex N] [--map-slots N]
  [--value-size N] [--map-flags FLAGS] [--map-name NAME] [--program FILE]
  [--insn-count N] [--license TEXT] [--prog-name NAME] [--prog-flags FLAGS]
  [--insns-addr ADDR] [--license-addr ADDR] [--json]`: raw eBPF program
  bytes (`--program`) derive the instruction count and are validated as a
  multiple of 8 bytes; exits 0 on success, 1 on an unreadable program file,
  and 2 on validation/usage errors with empty stdout

Parity verification:

- `blood/fixtures/bpf-program.bpf` (three raw eBPF `exit` instructions) and
  `blood/fixtures/bpf-plan*.expected.{txt,json}` produce byte-identical
  LF-normalized text and `--json` stdout from the Blood binary and
  `python -m firebreak bpf-plan` for default, custom-options and
  `--program` runs, generated by `blood/parity/make_bpf_plan_fixtures.py`
  and checked in `tests/test_blood_bpf.py` together with error exit codes,
  empty stdout and error-message fragments
- `blood/bpfabi_tests.blood` covers constants/attr sizes, pack/unpack
  layouts and round-trips, validation errors, call helpers, flag parsing
  and formatting, plan defaults/overrides/program bytes, text and JSON
  rendering in memory
- `blood check`, `blood test`, `blood lint` and `blood build
  firebreak.main` pass on Blood 0.0.28

Known scope differences for the `bpf-plan` slice:

- the plan model does not retain the raw program bytes (`program` is
  `None` in Python when only `insn_count` is given); only instruction
  count and program size are carried, which is all `bpf-plan` renders.
  A future `bpf-exec` slice will need the instruction bytes
- `prog_fd` is fixed to 0 in the rendered plan (the Python default); a
  non-zero `prog_fd` is exercised through `bpf_plan_syscalls` in tests
- error messages for non-ASCII object-name decode, invalid integer
  tokens and OS file-read failures differ in wording from Python while
  exit codes, stdout parity and checked message fragments match

## Phase 4f — AF_XDP UAPI codecs and `xdp-config` socket setup plan (done)

Ported `firebreak.xdpabi`'s UAPI ABI layer and the `firebreak xdp-config` CLI to
`blood/xdpabi.blood` and `blood/xdpabi_tests.blood`:

- constants for `if_xdp.h` (options, bind/UMEM/ring flags, mmap pgoffs, struct
  sizes and the reference 64-byte-cacheline ring layout)
- little-endian struct codecs with Python's validation messages:
  `xdp_umem_reg` v1 (24 bytes) / v2 (32 bytes, full round trip, short-buffer v1
  decode, trailing-byte tolerance), `xdp_ring_offset` v1/v2,
  `xdp_mmap_offsets` v1 (96 bytes) / v2 (128 bytes), `sockaddr_xdp` (16 bytes,
  `AF_XDP` family check), `xdp_desc` (16 bytes at a byte offset),
  `xdp_statistics` (48 bytes, 24..40-byte kernel compatibility) and
  `xdp_options` (4 bytes), plus `page_align` and the flag parse/format helpers
  (`shared-umem`, `copy`, `zerocopy`, `need-wakeup`, `sg`, `unaligned`,
  `tx-sw-csum`, `tx-metadata`)
- `XdpSocketPlan` field validation (ifindex, queue, page/chunk size, chunk
  count, headroom, page-aligned UMEM address, ring sizes, bind/UMEM flag
  combinations, shared UMEM fd, TX metadata length), the ordered `setsockopt`
  call plan (`XDP_UMEM_REG`, `XDP_UMEM_FILL_RING`, `XDP_UMEM_COMPLETION_RING`,
  `XDP_RX_RING`, `XDP_TX_RING`), `getsockopt` length (96 for v1 offsets, 128
  otherwise), the `sockaddr_xdp` bind bytes, `reference_mmap_offsets(1|2)` and
  the four page-aligned ring `mmap` regions
- `firebreak xdp-config [...]` in `blood/main.blood` / `blood/xdpabi.blood`
  matching `python -m firebreak xdp-config` text and two-space pretty `--json`
  output byte-for-byte (LF-normalized) for the default plan, a shared-UMEM +
  `tx-metadata` plan and a v1 `xdp_umem_reg` plan, with `--flag=value` forms
  and exit code 2 / empty stdout on validation and usage errors

Parity verification:

- `blood/parity/make_xdp_config_fixtures.py` generates
  `blood/fixtures/xdp-config.{default,shared-txmeta,v1}.{text,json}` from the
  Python reference; `tests/test_blood_port.py` checks the Blood binary against
  the fixtures and `python -m firebreak xdp-config`, plus `--flag=value` forms
  and 20 error cases (exit 2, empty stdout, matching reason text)
- `blood/xdpabi_tests.blood` mirrors `tests/test_xdpabi.py` codec/plan cases in
  memory (round trips, validation messages, flag parsing/formatting, plan call
  bytes, `mmap` regions, JSON and text document shape)
- `blood check`, `blood test`, `blood lint` and `blood build firebreak.main` pass

Known scope differences for this slice:

- `XdpRingBuffer` (the kernel-layout ring view) is not ported yet; it is a
  follow-up with the remaining `xdp-*` / `bpf-*` / `dpdk-*` CLI slices
- usage/error wording differs from Python's argparse preamble while exit codes,
  empty stdout and the reason text match

## Phase 4g — `firebreak dpdk-reta` RSS redirection-table planner (done)

- `dpdkreta.blood` — `firebreak dpdk-reta [--port N] [--rx-queues N]
  [--reta-size N] [--entries Q,Q,... | --weights W,W,...] [--json]` ports
  `firebreak.dpdkreta`: `RETA_GROUP_SIZE`/`RETA_MAX_SIZE`/
  `RETA_ENTRY64_SIZE` constants, `default_reta` round robin, smooth weighted
  round-robin `weighted_reta` (lowest-queue tie-break), `table_masks`,
  `RetaGroup` validation, little-endian 136-byte `encode_reta_conf` /
  `decode_reta_conf`, `pack_reta_groups` (optional RX queue bounds and
  per-group masks), `DpdkRetaPlan` validation (`port_id < 32`, RX queues
  1..64, power-of-two RETA size 1..512, entries/weights exclusivity,
  masks), and the text / `--json` reports plus the
  `rte_eth_dev_rss_reta_update` step matching Python's key order and
  `indent=2` whitespace
- CLI defaults match Python (`--port 0`, `--rx-queues 2`, `--reta-size 128`);
  `--entries` and `--weights` are mutually exclusive; invalid tables and
  usage errors exit 2 with empty stdout

Parity verification:

- `blood/fixtures/dpdk-reta.{default,entries,weights}.{text.expected.txt,json.expected.json}`
  generated by `blood/parity/make_dpdk_reta_fixtures.py` produce
  byte-identical stdout from the Blood binary and `python -m firebreak
  dpdk-reta`, checked in `tests/test_blood_reta.py` together with flag-form
  coverage and 24 error exit-code cases
- `blood/dpdkreta_tests.blood` covers payload layout/round-trip, pack/decode
  validation, default/weighted builders, masks, plan validation, argument
  parsing and the text/JSON renderers
- `blood check`, `blood test`, `blood lint` and `blood build firebreak.main` pass

Known scope differences for the dpdk-reta slice:

- `DpdkRetaPlan.build_rss()` steering cross-check is not ported yet because
  `DpdkRss` steering is still a follow-up; argparse's dash-prefixed negative
  list values (`--entries -1,0,...`) are rejected differently from Python,
  and numeric underscores in integers are rejected as in `dpdk-rss`
- usage/error wording differs from Python's argparse usage block while
  validation error messages and exit codes match


## Phase 4h — `firebreak dpdk-stats` port statistics and link-status model (done)

Ported `firebreak.dpdkstats` and the `firebreak dpdk-stats` CLI to
`blood/dpdkstats.blood` and `blood/dpdkstats_tests.blood`:

- constants (`RTE_ETHDEV_QUEUE_STAT_CNTRS` 16, `ETH_STATS_SIZE` 704,
  `ETH_LINK_SIZE` 8, `RTE_MAX_PORTS` 32, the known-speed table and names,
  duplex/autoneg/status masks and health states)
- `EthStats` (8 u64 scalars + 5x16 per-queue counters, 704-byte little-endian
  pack/unpack with Python's validation messages, `error_total` / `drop_total`,
  dict rendering) and `stats_delta` with decrease rejection naming the counter
- `EthLink` (8-byte little-endian pack/unpack over known speeds, unknown
  flag-bit rejection, `speed_name`, duplex name and dict rendering)
- `DpdkStatsPlan` validation (`port_id` 0..31) and ordered read steps
  (`rte_eth_stats_reset`, `rte_eth_stats_get`, `rte_eth_link_get` /
  `rte_eth_link_get_nowait`) as `DpdkInitStep` records
- `PortHealthMonitor` / `PortObservation` (fail-closed `up`/`degraded`/`down`
  verdicts, first-poll and later link transition events, speed/duplex/autoneg
  changes, stats delta with stats-reset recovery and poll-indexed event history)
- `describe_dpdk_stats` validation (previous stats require stats, health
  options require a link) and text / two-space pretty `--json` rendering
- `firebreak dpdk-stats [--port N] [--reset-stats] [--link-nowait]
  [--stats-hex HEX] [--stats-prev-hex HEX] [--link-hex HEX]
  [--expected-speed MBPS] [--require-full-duplex] [--json]` in
  `blood/main.blood`, exiting 2 with empty stdout on validation/usage/hex
  errors

Parity verification:

- `blood/fixtures/dpdk-stats.{default,plan,snapshot,degraded,down}.{text.expected.txt,json.expected.json}`
  generated by `blood/parity/make_dpdk_stats_fixtures.py` produce
  byte-identical stdout from the Blood binary and `python -m firebreak
  dpdk-stats`, checked in `tests/test_blood_port.py` together with
  flag-form coverage and error exit-code cases
- `blood/dpdkstats_tests.blood` covers codec layouts/round trips, validation
  messages, deltas, link flags/speeds, plan steps, monitor transitions and
  stats-reset recovery, and both renderers in memory
- `blood check`, `blood test`, `blood lint` and `blood build firebreak.main` pass

Known scope differences for the dpdk-stats slice:

- usage/error wording differs from Python's argparse preamble while exit codes,
  empty stdout, stdout parity and validation error messages match; numeric
  underscores in integers are rejected as in `dpdk-rss`
- real `libdpdk`/ethdev calls, xstats/`rte_eth_dev_info` queries and
  `dpdk-stats` telemetry exports remain follow-ups

## Phase 4i — `firebreak dpdk-plan` DPDK bring-up planner (done)

Ported `firebreak.dpdkinit` and the `firebreak dpdk-plan` CLI to
`blood/dpdkinit.blood` and `blood/dpdkinit_tests.blood`:

- `DpdkEalConfig` validation (lcores ranges/duplicates, channels, socket
  memory, prefix, IOVA mode, hugepage dir, allow/block BDFs with lowercase
  normalization and overlap rejection, vdevs, `--no-huge`, log level)
  and `rte_eal_init` argv rendering
- `DpdkMempoolConfig` validation and 64-byte-aligned element sizing plus
  `rte_pktmbuf_pool_create` step arguments
- `DpdkPortConfig` validation (MTU, RX/TX offload tables, RSS hash bits and
  40-byte key, queue counts, power-of-two descriptors, mempool name, socket)
  and `DpdkPortToggles` for promiscuous/RSS
- `DpdkInitPlan` cross-validation (unique mempools/ports, known mempool) and
  ordered `DpdkBringupStep` calls from `rte_eal_init` through
  `rte_eth_promiscuous_enable`, including RSS `rx_adv_conf`
- offload/RSS flag parse and format helpers with the Python table order and
  error messages
- `firebreak dpdk-plan [--lcores L] [--channels N] [--socket-mem MB]
  [--prefix P] [--iova-mode pa|va] [--hugepage-dir DIR] [--allow-device BDF]...
  [--block-device BDF]... [--vdev DEV]... [--no-huge] [--log-level LVL]
  [--mempool-name NAME] [--mbufs N] [--mbuf-cache N] [--data-room N]
  [--mbuf-priv N] [--mempool-socket ID] [--port N] [--mtu N] [--promiscuous]
  [--rx-queues N] [--tx-queues N] [--rx-desc N] [--tx-desc N]
  [--rx-offloads FLAGS] [--tx-offloads FLAGS] [--rss] [--rss-hash FLAGS]
  [--rss-key HEX] [--port-socket ID] [--json]` text report and
  two-space pretty JSON document, exiting 2 with empty stdout on
  validation/usage errors

Parity verification:

- `blood/fixtures/dpdk-plan.{default,full,rss,multi}.{text.expected.txt,json.expected.json}`
  generated by `blood/parity/make_dpdk_plan_fixtures.py` produce byte-identical
  stdout from the Blood binary and `python -m firebreak dpdk-plan`, checked in
  `tests/test_blood_dpdk_plan.py` together with flag-form and error exit-code
  cases
- `blood/dpdkinit_tests.blood` covers flag tables, EAL/mempool/port/plan
  validation messages, argv, step ordering and both renderers in memory
- `blood check`, `blood test`, `blood lint` and `blood build firebreak.main` pass

Known scope differences for the dpdk-plan slice:

- usage/error wording differs from Python argparse preamble while exit
  codes, empty stdout, stdout parity and validation error messages match;
  numeric underscores in integers are rejected as in `dpdk-rss`
- `DpdkBringupStep` is module-specific (the `dpdkstats` slice already owns a
  `DpdkInitStep` type); real `libdpdk` calls and `dpdk-exec` remain follow-ups

## Phase 4j — `firebreak bpf-exec` dry-run description (done)

- `bpfexec.blood` — `firebreak bpf-exec [--ifindex N] [--map-slots N]
  [--value-size N] [--map-flags FLAGS] [--map-name NAME] --program FILE
  [--license TEXT] [--prog-name NAME] [--prog-flags FLAGS] [--dry-run]
  [--json]` ports `firebreak.bpfexec.describe_bpf_load` and
  `firebreak.cli.format_bpf_exec_lines`: it reuses the `bpfabi.blood` plan
  (`bpf_xdp_load_plan`, `bpf_plan_map_create_attr` /
  `bpf_plan_prog_load_attr` / `bpf_plan_link_create_attr`, `bpf_pack_*`,
  `bpf_syscall_call`) and renders the map / program / link `bpf_attr` sizes,
  slot mask, license size, instruction buffer size, `fd_flow` and the
  ordered `BPF_MAP_CREATE` -> `BPF_PROG_LOAD` -> `BPF_LINK_CREATE` syscall
  preview, in Python's line format and `indent=2` JSON layout
- validation matches Python: missing `--program`, unreadable program file
  (exit 1), program length not a multiple of 8 bytes, empty program,
  `map_slots` power-of-two, `map_name` characters, map/program flag lists,
  positive-integer flags and unrecognized arguments (exit 2, empty stdout)

Parity verification:

- `blood/fixtures/bpf-exec.{default,flags,flags-only,wide}.{text.expected.txt,json.expected.json}`
  generated by `blood/parity/make_bpf_exec_fixtures.py` are byte-identical
  to the Blood binary and `python -m firebreak bpf-exec`, checked in
  `tests/test_blood_bpfexec.py` together with flag-form variants and 12
  error exit-code cases
- `blood/bpfexec_tests.blood` covers the dry-run document fields, the
  `bpf_attr` sizes for different slot/value/license settings, syscall
  preview fields, text/JSON renderers and describe/plan validation errors
- `blood check`, `blood test`, `blood lint` and `blood build firebreak.main` pass

Known scope limits for the bpf-exec slice:

- only the `--dry-run` description path is ported: the Python `BpfLoadSession`
  / `LinuxBpfSyscall` / `SimulatedBpfSyscall` execution layer needs syscalls
  that Blood has no surface for yet. Non-dry-run runs fail with exit 2,
  reproducing Python's `bpf() syscalls require Linux, this host is 'win32'; ...`
  message on Windows and reporting the missing port otherwise
- flag values must use the space-separated form (`--ifindex 2`); the
  `--ifindex=2` form follows the existing `bpf-plan` CLI and is not parsed
- unreadable program files report `cannot read program file: <path>` without
  Python's `OSError` detail (same exit code 1)

## Phase 4k — `live-apply` telemetry exports (done)

Ported `firebreak.telemetry.live_path_metrics` and the `live-apply` export
flags to `blood/telemetry.blood` and `blood/main.blood`:

- `live_path_metrics(path, engine, gpu)` builds the 28 live-path
  counter/gauge samples in `LIVE_PATH_METRIC_SPECS` order, each with the
  `engine` label (default `cpu-live`), followed by
  `firebreak_build_info{version=...}` and the optional
  `firebreak_live_gpu_info{engine,gpu}` gauge; values come from the
  `LivePath` counters (quarantine latch, queue depth, max inflight,
  staged policy flag and active policy generation, reload/rollback counts)
- `firebreak live-apply --prometheus FILE --dashboard FILE --otlp-file FILE`
  writes the Prometheus text exposition, static HTML dashboard (title
  `Firebreak live path`) and OTLP/HTTP JSON request body from the CPU live
  path before stdout output, skipping empty paths, with Python's `cannot
  write metrics file` / `cannot write dashboard file` / `cannot write OTLP
  file` exit-1 errors and exit-2 usage errors for missing/option-like values
- `blood/livepath_telemetry_tests.blood` covers spec order, engine/build
  labels, live counters, the staged-policy gauge and the GPU info sample

Parity verification:

- `blood/fixtures/*.live*.expected.prom` / `.expected.html` /
  `.expected.otlp.json` generated by
  `blood/parity/make_live_telemetry_fixtures.py` are byte-identical
  (LF-normalized, wall-clock stamps normalised) to both CLIs on the default,
  batch/backpressure/quarantine, `--reload` and empty-pcap cases;
  `tests/test_blood_port.py` also checks `--json` stdout parity with exports,
  error exit codes and empty-path skipping
- `blood check`, `blood test`, `blood lint` and `blood build firebreak.main`
  pass

Known scope differences for the live telemetry slice:

- `--serve` / `--serve-seconds`, `--otlp-endpoint` / `--otlp-header` and
  `--engine gpu` remain follow-ups (the CLI rejects `--engine gpu` with exit
  2); the Blood exporter writes the CPU engine label `cpu-live`
- write-failure stderr text omits the OS errno suffix Python appends, as in
  the other Blood export slices

## Phase 4l — `firebreak xdp-program` eBPF verdict program builder (done)

Ported the `firebreak.xdpprogram` instruction model, codecs, assembler,
disassembler and verdict program builder plus the `firebreak xdp-program` CLI
to `blood/xdpprogram.blood` and `blood/xdpprogram_tests.blood`:

- `BpfInstruction` validation (`code` byte, `dst`/`src` 0..15, signed 16-bit
  `off`, signed 32-bit `imm`) with Python's error messages, plus 8-byte
  little-endian `pack_instruction` / `unpack_instruction` and
  `pack_program` / `unpack_program` (empty program, non-multiple length and
  `BPF_MAXINSNS` checks)
- `assemble_bpf`: `;`/`#` comments, `label:` lines, ALU/ALU64 (register or
  immediate, `neg64`/`neg32`), jumps (register/immediate with label fixups),
  `ja`, `call` (`map_lookup` or numeric helper ids), `exit`,
  `ldx*`/`stx*`/`st*` memory operands (`[r10-4]`, `[r1 + 0x10]`), `ld_map`
  two-slot pseudo instructions, `int(text, 0)`-style immediates (hex/octal/
  binary prefixes and signs; numeric underscores rejected), duplicate and
  unknown label checks and 16/32-bit fixup range checks
- `disassemble_bpf`: zero-padded `pc: mnemonic` lines, two-slot `lddw` and
  `ld_map`, helper names, `{value:04d}` jump targets, unknown-opcode and
  truncated `ldimm64` lines
- `build_verdict_program(map_fd, map_slots, generation)` validation and the
  deterministic 23-instruction / 184-byte XDP verdict program (slot mask,
  entry frame/generation checks, `XDP_PASS` only)
- `firebreak xdp-program [--map-fd FD] [--map-slots N] [--generation N]
  [--output FILE] [--json]` text and two-space pretty `--json` documents, raw
  `--output` program bytes, `--flag=value` forms, exit 2 on validation/usage
  errors and exit 1 when `--output` cannot be written

Parity verification:

- `blood/fixtures/xdp-program.{default,custom,single}.{text.expected.txt,json.expected.json}`
  generated by `blood/parity/make_xdp_program_fixtures.py` produce
  byte-identical (LF-normalized) stdout from the Blood binary and
  `python -m firebreak xdp-program`, checked in `tests/test_blood_port.py`
  together with `--flag=value`, `--output` file bytes and error exit-code cases
- `blood/xdpprogram_tests.blood` covers codec layouts/round trips, validation
  messages, assembler/disassembler coverage and errors, verdict program
  disassembly and both renderers in memory
- `blood check`, `blood test`, `blood lint` and `blood build firebreak.main` pass

Known scope differences for the xdp-program slice:

- usage/error wording differs from Python's argparse preamble while exit codes,
  empty stdout, stdout parity and validation error messages match; numeric
  underscores in integers are rejected as in `dpdk-rss`, and integer literals
  beyond signed 64-bit range are rejected as invalid immediates
- `--output` write failures report `cannot write program file: <path>` rather
  than Python's `[Errno 2] ...` OS error text
- the in-process `BpfInterpreter`, `pack_verdict_value`/`unpack_verdict_value`
  and `XdpMd` codecs (tied to the unported `firebreak.xdpaction` models) and
  `xdp-verify` / `xdp-load` integration remain follow-ups

## Phase 4l — `ingest` ingress ring (done)

Ported `firebreak.ingest` (serial CPU pipeline) plus the `firebreak ingest`
CLI and telemetry exports to `blood/ingest.blood`, `blood/telemetry.blood`
and `blood/main.blood`:

- `IngestRing`: bounded FIFO of raw frames with push / push_many / pop_batch
  / clear / stats (capacity, enqueued, dequeued, full events, peak
  occupancy); frames at capacity are refused and counted without overwriting
  queued frames
- `IngestSource` keeps `PcapSource`'s lazy pull contract (`receive(max_frames)`
  in arrival order, `exhausted` flips after a short pull); `IngestLoop` fills
  only free ring slots, pops a batch when the ring holds `batch_size` frames,
  the ring is full, the source is exhausted or the source returned nothing,
  drains and retries the same batch on `LivePath.submit` backpressure
  (`live_backpressure_retries`), then flushes the live path once and returns
  the ordered decisions
- `ingest_metrics(counters, engine, include_build_info)` builds the ten
  `INGEST_METRIC_SPECS` samples in Python spec order with the `engine` label
  (the CLI passes `include_build_info = false` because `live_path_metrics`
  already emits `firebreak_build_info`)
- `firebreak ingest --rules RULES.yaml [--engine cpu] [--batch-size N]
  [--ring-capacity N] [--max-inflight N] [--quarantine-after N]
  [--pipeline serial] [--threads N] [--json] [--prometheus FILE]
  [--dashboard FILE] [--otlp-file FILE] PCAPFILE` prints decision lines, the
  live-path metrics block and the `Ring:` summary line, or the JSON ingest
  document (Python key order: header, ring counters, live-path metrics,
  decisions), with Python's export writers and exit-1/exit-2 errors
- `blood/ingest_tests.blood` covers ring FIFO/capacity/full events,
  `push_many`, validation messages, source chunking/exhaustion, loop batching
  against `live_run` decisions, backpressure retries, text/JSON renderers and
  `ingest_metrics` spec order/labels

Parity verification:

- `blood/fixtures/*.ingest*.expected.txt` / `.expected.json` /
  `.expected.prom` / `.expected.html` / `.expected.otlp.json` generated by
  `blood/parity/make_ingest_fixtures.py` are byte-identical (LF-normalized,
  wall-clock stamps normalised) to both CLIs on the batch/ring/backpressure,
  batch/ring/quarantine and empty-pcap cases; `tests/test_blood_port.py` also
  checks `--json` stdout parity with exports, error exit codes and empty-path
  skipping
- `blood check`, `blood test`, `blood lint` and `blood build firebreak.main` pass

Known scope differences for the ingest slice:

- only the CPU pipelines are ported (`--pipeline serial` and `--pipeline
  threaded`, see Phase 4s): `--engine gpu` fails with exit 2 and a "not
  available in the Blood port" message; `--serve` / `--serve-seconds` are
  rejected as unknown options (usage, exit 2)
- `IngestLoop`'s optional verdict sink (`RecordingSink` / custom `VerdictSink`)
  is not modelled; decisions are returned from `ingest_loop_run`
- unreadable rules/pcap files report `cannot read rules file <path>` /
  `cannot read pcap file <path>` without Python's `OSError` detail (same exit
  code 1)

## Phase 4m - `firebreak bpf-info` BPF object identity and pinning planner (done)

Ported the `firebreak.bpfinfo` object-info/pinning model and the
`firebreak bpf-info` dry-run CLI to `blood/bpfinfo.blood` and
`blood/bpfinfo_tests.blood`:

- `BpfObjInfoAttr` / `BpfObjPinAttr` 16-byte little-endian `union bpf_attr`
  codecs (`pack_obj_info_attr` / `unpack_obj_info_attr`,
  `pack_obj_pin_attr` / `unpack_obj_pin_attr`) with range, minimum `info_len`,
  zero `file_flags` and trailing-zero decode rules matching Python
- `BpfMapInfo` (88-byte `struct bpf_map_info`) and `BpfProgInfo` (232-byte
  `struct bpf_prog_info`) models, validation, pack/unpack, `parse_*_info_hex`
  (colon/space/`0x` separators) and JSON field order, plus map flag/type and
  program type/tag helpers
- `check_verdict_identity` / `require_verdict_identity` against a
  `BpfXdpLoadPlan` (map type/key/value/max-entries/flags/name and program
  type/name/xlated-length checks, label formatting including unknown map
  flags, mismatch list), `validate_bpf_pin_path` / `pin_path_bytes`, and
  `describe_bpf_info` with plan, info, identity and ordered `pin-map` /
  `pin-prog` / `get` call documents
- `firebreak bpf-info [--map-info-hex HEX] [--prog-info-hex HEX]
  [--pin-map PATH] [--pin-prog PATH] [--get-path PATH] [--ifindex N]
  [--map-slots N] [--value-size N] [--map-name NAME] [--prog-name NAME]
  [--insn-count N] [--json]` text report and two-space pretty `--json`
  output, `--flag=value` forms, exit 2 with `error: ...` on validation errors
  and identity mismatches

Parity verification:

- `blood/fixtures/bpf-map-info*.hex`, `bpf-prog-info*.hex` and
  `blood/fixtures/bpf-info-*.{text.expected.txt,json.expected.json}` generated
  by `blood/parity/make_bpf_info_fixtures.py` produce byte-identical
  (LF-normalized) stdout from the Blood binary and `python -m firebreak
  bpf-info` for combined, custom, map-only and pin/get-only cases, checked in
  `tests/test_blood_bpfinfo.py` together with exact identity-mismatch stderr
  parity, unicode pin-path JSON escaping (`\uXXXX` / surrogate pairs) and error
  exit codes
- `blood/bpfinfo_tests.blood` covers attr/map/prog codec layouts and round
  trips, validation and hex-parser errors, pin path rules, identity
  checks/mismatches and both renderers in memory
- `blood check`, `blood test`, `blood lint` and `blood build firebreak.main`
  pass

Known scope differences for the bpf-info slice:

- the live `BpfObjectQuery` syscall boundary (`LinuxBpfSyscall` / `ctypes`
  buffers, real `BPF_OBJ_GET_INFO_BY_FD` / `BPF_OBJ_PIN` / `BPF_OBJ_GET`
  calls) remains Python-only; the Blood port is the dry-run planner, so it
  runs on the Windows test host
- usage/argparse preamble wording differs from Python while exit codes, empty
  stdout, validation messages and identity-mismatch stderr text match; a
  missing flag value prints the Blood usage text instead of argparse's
  `expected one argument`

## Phase 4m - `firebreak xdp-exec --dry-run` AF_XDP setup description (done)

Ported the offline `describe_xdp_socket` setup description and the `firebreak xdp-exec` dry-run CLI to `blood/xdpexec.blood` and `blood/xdpexec_tests.blood`. `describe_xdp_socket` returns the plan document with `umem.allocated`, the ordered setup `sequence` (socket, patched `xdp_umem_reg.addr`, ring sizes, `XDP_MMAP_OFFSETS`, four ring mmaps, bind and optional `XDP_STATISTICS`/`XDP_OPTIONS` queries) and uses the reference v2 offsets when none are supplied. `xdp_doc_json_ext` in `blood/xdpabi.blood` reuses the `xdp-config` JSON renderer for the `allocated` flag and the `queries`/`sequence` tail. `firebreak xdp-exec --dry-run` accepts the `xdp-config` flags plus `--query-statistics`, `--query-options` and `--json`.

Parity: `blood/parity/make_xdp_exec_fixtures.py` writes `blood/fixtures/xdp-exec.*` from the Python oracle; `tests/test_blood_xdpexec.py` checks byte-identical (LF-normalized) stdout, `--flag=value` variants and error exit codes, while `blood/xdpexec_tests.blood` covers sequence, patching, queries, JSON tail and text lines in memory. `blood check`, `blood test`, `blood lint` and `blood build firebreak.main` pass.

Scope differences: usage/error wording differs from Python's argparse preamble while exit codes, empty stdout and validation messages match; live AF_XDP syscall execution (non-`--dry-run`) stays Python-only (`execute_xdp_socket`, `XdpSocketSession`, `LinuxXdpSocketSyscall`, simulated-kernel tests and session statistics/options output remain follow-ups), and the Blood CLI reports that the live path is not ported and exits 2.

## Phase 4n — `firebreak xdp-verify` static eBPF verifier (done)

`blood/xdpverify.blood` ports `firebreak/xdpverify.py` and the
`firebreak xdp-verify` CLI:

- Register abstraction (`Scalar` with optional folded 64-bit constant,
  `CtxPtr`, `StackPtr`, `MapPtr`, `MapValuePtr`, `MapValueOrNull`,
  uninitialized) and the Python branch joins: differing constants or
  pointer offsets become unknown, `MapValueOrNull` joining with
  `MapValuePtr` stays possibly-null, and any other mix collapses to an
  unknown scalar.
- `verify_xdp_program` / `verify_verdict_program` / `verify_xdp_instructions`
  over the `firebreak.xdpprogram` instruction subset: `ldimm64` and map-fd
  continuation-slot scan, ALU/ALU64 constant folding (`add`, `sub`, `mul`,
  `div`, `or`, `and`, `lsh`, `rsh`, `neg`, `mod`, `xor`, `mov`, `arsh` with
  32/64-bit masks and signed `arsh`), forward-only conditional jumps with
  `jeq`/`jne` zero and null-pointer branch narrowing, context/stack/map-value
  bounds, alignment and initialized-stack checks, `bpf_map_lookup_elem`
  `r1`/`r2` argument checks and `r1`..`r5` clobber, `r10` read-only, helper
  and opcode subsets, `expect_map_fd`, `allowed_returns` (`unknown_return`,
  `disallowed_return`), `too_many_instructions`, `no_exit`, `empty_program` /
  `malformed_program`, and the `XdpVerifyError` (`pc`, `reason`, `pc N: ...`
  message) contract.
- `xdp_action_name` and `parse_xdp_action_list` (`aborted`, `drop`, `pass`,
  `tx`, `redirect`, `XDP_`-prefixed names, `int(text, 0)` literals with
  0x/0o/0b prefixes and underscores, unsigned 32-bit range and duplicate
  handling, Python-compatible error messages).
- `XdpVerifyResult` summary (`insn_count`, `reachable_insns`,
  `unreachable_insns`, `exit_pcs`, `exit_actions`, `helper_calls`,
  `map_fds`, `stack_bytes`, `value_size`, `max_insns`) with
  `format_xdp_verify_lines` text and `render_xdp_verify_json` pretty JSON
  (including `exit_action_names` and the trailing `source` field).
- `firebreak xdp-verify [--program FILE] [--map-fd FD] [--map-slots N]
  [--generation N] [--expect-map-fd FD] [--value-size N] [--max-insns N]
  [--allow-return LIST] [--json]` in `blood/main.blood` and
  `blood/xdpverify.blood`: verifies a raw program file or the generated
  standard verdict program, exits 2 with `error: ...` on
  validation/verification failures and 1 when `--program` cannot be read.

The Blood CLI matches `python -m firebreak xdp-verify` byte-for-byte
(stdout, stderr and exit code) on the differential fixtures generated by
`blood/parity/make_xdp_verify_fixtures.py` (`blood/fixtures/xdp-verify-*`):
default and custom map parameters, `--allow-return any`, raw `--program`
fixtures (standard verdict program, a map-lookup/stack/branch program with
an unreachable tail, an `XDP_TX` exit, an unknown-scalar exit and a context
read), and verification/validation errors (`disallowed_return`,
`unexpected_map_fd`, `unknown_return`, `too_many_instructions`, map-slot
validation, bad/empty action lists, empty and truncated program files,
wrong `value_size`). Missing program files report the same exit code with
the same `cannot read program file <path>` prefix (the Python reference
appends the OSError text). Blood unit tests in `blood/xdpverify_tests.blood`
cover the action-name/list contract, result summaries and reports, and the
main rejection reasons. `xdp-load --verify` wiring landed in Phase 4o below;
`verify_xdp_instructions` remains exported for that caller.

## Phase 4o - `firebreak xdp-load --dry-run` XDP verdict program load planner (done)

Ported the offline `build_program_load` / `describe_xdp_program_load` planner
and the `firebreak xdp-load --dry-run` CLI to `blood/xdpload.blood` and
`blood/xdpload_tests.blood`:

- `build_program_load`: the 23-instruction verdict program template
  (`build_verdict_program(0, map_slots, generation)`) paired with its
  `BpfXdpLoadPlan` (`value_size == 16`, program bytes, license, map/prog names,
  flags, ifindex)
- `describe_xdp_program_load`: the `describe_bpf_load` document plus the
  inserted `patch map_fd into BPF_PSEUDO_MAP_FD instruction(s)` fd-flow step,
  `generation`, `program.map_fd_placeholder`, `program.disassembly`, the
  `map_fd_patch` record (`ld_map` / `BPF_PSEUDO_MAP_FD ldimm64`), and, with
  `verify=True`, `verification` from `verify_verdict_program` on the template
  program expecting placeholder map fd 0
- `firebreak xdp-load [--ifindex N] [--map-slots N] [--generation N]
  [--map-flags FLAGS] [--map-name NAME] [--license TEXT] [--prog-name NAME]
  [--prog-flags FLAGS] [--dry-run] [--verify] [--json]` in `blood/main.blood`:
  dry-run text report (load header, map/program/link lines, map-fd patch,
  fd flow, syscall preview, disassembly, optional `Verification: passed` block)
  and pretty `--json` document with Python key order, `--flag=value` forms,
  and exit 2 with `error: ...` on validation/verification failures. On
  non-Linux hosts a non-dry-run invocation reports Python's
  `bpf() syscalls require Linux ...` error; elsewhere it reports that live
  loading is not ported yet.

Parity verification:

- `blood/parity/make_xdp_load_fixtures.py` writes `blood/fixtures/xdp-load.*`
  from the Python oracle; `tests/test_blood_xdpload.py` checks byte-identical
  (LF-normalized) text and `--json` stdout plus validation error exit codes
  and messages
- `blood/xdpload_tests.blood` covers `build_program_load`, the default and
  `--verify` documents, both renderers and the validation error messages in
  memory
- `blood check`, `blood test`, `blood lint` and `blood build firebreak.main`
  pass

Known scope differences for the xdp-load slice:

- the live `load_xdp_program` / `XdpProgramSession` path (`bpf()` syscalls,
  runtime map-fd patching, verdict publication and lookup,
  `ProgramVerdictPath` / `ReloadableProgramVerdictPath`) stays Python-only;
  the Blood port is the dry-run planner
- usage/argparse preamble wording differs from Python while exit codes, empty
  stdout and `error: ...` message bodies match

## Phase 4p - `firebreak xdp-apply` verdict map and fail-closed action shim (done)

Ported `firebreak.xdpaction` and the `firebreak xdp-apply` CLI to
`blood/xdpaction.blood`, `blood/xdpaction_tests.blood` and the telemetry family
in `blood/telemetry.blood`:

- `XdpVerdictEntry` / `entry_from_decision`: `XDP_PASS`/`XDP_DROP` mapping with
  `VERDICT_FLAG_LOG`/`VERDICT_FLAG_MARK` side flags; unknown enforcement
  actions fail closed to `XDP_DROP` with log and never mark
- `XdpVerdictMap`: fixed-slot array map keyed by `frame_index % slots`,
  `put` validation (flags subset of `0x3`), `published`/`overwrites`/`occupied`
  counters, `get`, `reset`
- `VerdictMapSink`: publishes live decisions stamped with the active policy
  generation and counts `invalid_decisions`
- `XdpActionShim`: `apply`/`apply_batch` with the exact fail-closed check order
  (missing, mismatched frame, stale generation, invalid action) and the
  pass/drop flag rules (mark ignored on drop)
- `run_xdp_actions`: contiguous batches through `live_process_batch`, publish
  each batch into the map, apply that batch before the next batch can overwrite
  slots
- `xdp_action_metrics` flattened counters plus the 17-metric
  `firebreak_xdp_action_*` `engine`-labelled Prometheus/dashboard/OTLP family
  (`xdp_action_model_metrics`, no build info)
- `firebreak xdp-apply --rules RULES.yaml [--engine cpu] [--batch-size N]
  [--map-slots N] [--max-inflight N] [--quarantine-after N] [--threads N]
  [--json] [--prometheus FILE] [--dashboard FILE] [--otlp-file FILE] PCAP` in
  `blood/main.blood`: action lines, blank separator, live-path metrics block,
  `XDP actions:` / `XDP fail-closed:` / `Verdict map:` lines and the pretty
  `--json` document with Python key order and `--flag=value` forms

Parity verification:

- `blood/parity/make_xdp_apply_fixtures.py` writes `blood/fixtures/xdp-apply.*`
  (dedicated rules/pcap fixtures plus 5 cases: default, small map with
  collisions, `--quarantine-after`, `--flag=value`, long replay) from the
  Python oracle; `tests/test_blood_xdpapply.py` checks byte-identical
  (LF-normalized) text and `--json` stdout, the Prometheus fixture, dashboard /
  OTLP parity modulo timestamps, error exit codes/messages and export failures
- `blood/xdpaction_tests.blood` covers the entry mapping, map/sink/shim
  counters and fail-closed reasons, `run_xdp_actions` collisions and renders
- `blood check`, `blood test`, `blood lint` and `blood build firebreak.main`
  pass

Known scope differences for the xdp-apply slice:

- `ShardedVerdictMap` / `ShardedActionShim` (DPDK multi-queue slice),
  `VerdictShimPath` and the AF_XDP/DPDK pump wiring stay Python-only for now
- `--engine gpu` is not available in the Blood port and fails with exit 2
  (`--json` and text are CPU-live only); `--serve` / `--otlp-endpoint` live
  exporter modes stay Python-only
- usage/argparse preamble wording differs from Python for missing arguments
  while exit codes and empty stdout match

## Phase 4q - AF_XDP ring buffer view and poll()/pollfd codecs (done)

Ported `firebreak.xdpabi.XdpRingBuffer` and the pure `firebreak.xdpio`
poll layer to `blood/xdpring.blood` and `blood/xdpring_tests.blood`:

- `XdpRingBuffer` (`xdp_ring_buffer_*` in Blood): `desc` (16-byte
  `xdp_desc`) and `addr` (8-byte UMEM address) ring kinds over a ring
  mapping byte buffer, le32 producer/consumer counters and optional flags
  word read/written in place at `XDP_MMAP_OFFSETS` byte offsets,
  power-of-two entries and buffer/offset validation with the Python error
  messages, producer/consumer setters (cached consumer sync, pending-write
  guard), `occupied`/`free`/`available`, `reserve` (counts
  `reserve_failures` on a full ring), `write_descs`/`write_addrs`,
  `submit`, `peek`, `read_descs`/`read_addrs`, `release` (advances the
  consumer counter), `ring_flags`/`needs_wakeup` (`XDP_RING_NEED_WAKEUP`,
  absent on v1 layouts) and the `stats` line
- `firebreak.xdpio` pure layer: `POLLIN`/`POLLOUT`/`POLLERR`/`POLLHUP`/
  `POLLNVAL`, `POLL_EVENT_MASK`, `MSG_DONTWAIT`, `XDP_POLLFD_SIZE`,
  `pack_pollfd`/`unpack_pollfd` (8-byte little-endian `struct pollfd`),
  `poll_flag_names` (unknown bits as `0x..`) and `XdpPollResult` with
  `timed_out`/`ready`/`rx_ready`/`tx_ready`/`error`/`hangup`/`invalid`

Parity verification:

- `blood/parity/make_xdp_ring_fixtures.py` drives the Python oracle
  (`firebreak.xdpabi.XdpRingBuffer` and `firebreak.xdpio`) through desc,
  addr, flags, constructor and poll scenarios and writes
  `blood/fixtures/xdp-ring.expected.txt`; `tests/test_blood_xdpring.py`
  checks the fixture against a fresh oracle run and runs `blood test`
- `blood/xdpring_tests.blood` replays the same scenario in memory and
  asserts the byte-identical transcript (stats lines, descriptor/address
  reads, reserve failures, wraparound, every validation error message,
  pollfd bytes, flag names and poll result fields)
- `blood check`, `blood test`, `blood lint` and `blood build firebreak.main`
  pass

Known scope differences for the ring buffer slice:

- the Blood ring view owns its mapping buffer (`Vec<u8>`); the counter
  setters simulate the kernel side advancing a counter instead of two
  Python views sharing one `bytearray`
- negative counts are not representable in Blood, so the Python
  `count must not be negative` paths are unreachable
- `XdpSocketIo` / `SimulatedXdpKernel` (which need the live
  `XdpSocketSession` boundary from `firebreak.xdpexec`), the
  `--serve`/`--otlp-endpoint` exporters and the `xdp-replay`/`xdp-adapter`
  CLI wiring that consumes the ring view stay Python-only for now

## Phase 4r - `firebreak dpdk-exec` DPDK bring-up executor (done)

Ported the DPDK bring-up executor, rollback/teardown session and the
`firebreak dpdk-exec` CLI to `blood/dpdkexec.blood` and
`blood/dpdkexec_tests.blood`:

- `DpdkExecError` / `new_dpdk_runtime_error` with the DPDK errno name table,
  `dpx_exec_error`, and `<operation> failed: <ERRNO> (-<value>)[: detail]`
  messages
- `SimulatedDpdkRuntime`: in-process ethdev model with capability masks
  (RX/TX offloads, RSS hash flags), ordered `events` log, `fail_on` fault
  injection, mempool sizing/duplicate checks, port configure (queue counts,
  offload/RSS caps, 40-byte RSS key hex parsing), MTU 68-9600, RX/TX queue
  setup (queue range, power-of-two descriptors, mempool presence, TX
  offloads), start/stop, promiscuous, close and mempool free
- `DpdkInitSession` tracking calls, pools, ports, queues, RSS/promiscuous
  ports, rollback errors and idempotent close; `execute_dpdk_plan` runs the
  `dpdk-plan` steps against the runtime and rolls back on failure
  (`dpx_session_rollback` records cleanup errors in `rollback_errors`)
- `format_dpdk_exec_lines` and `render_dpdk_exec_json` (the `dpdk-plan`
  document plus the `execution` block)
- `firebreak dpdk-exec` in `blood/main.blood`: same bring-up flags as
  `dpdk-plan`, plus `--dry-run`, `--avail-ports N`, repeatable
  `--fault OP[:ERRNO]` and `--json`; exit 2 on validation errors, exit 1 with
  `error: ...` and (with `--json`) the failed session document on runtime or
  teardown failures

Parity verification:

- `blood/parity/make_dpdk_exec_fixtures.py` writes `blood/fixtures/dpdk-exec.*`
  from the Python oracle; `tests/test_blood_dpdk_exec.py` checks byte-identical
  (LF-normalized) success text/`--json` stdout, failure JSON stdout and
  stderr, runtime failure text stderr, flag forms and validation error exit
  codes and message fragments
- `blood/dpdkexec_tests.blood` covers runtime validation errors, full default
  and multi-port RSS/promiscuous execution, rollback after failures, cleanup
  failure aggregation, idempotent close, renderers and `--fault` parsing
- `blood check`, `blood test`, `blood lint` and `blood build firebreak.main`
  pass

Known scope differences for the dpdk-exec slice:

- the `dpdkqueue`-backed burst data plane (`eth_rx_burst` / `eth_tx_burst` /
  burst state from `firebreak.dpdkqueue`) and the real libdpdk ctypes runtime
  stay Python-only; the Blood port executes the bring-up slice against the
  simulated ethdev runtime
- Python exception type checks (e.g. `ValueError` for non-negative errno
  codes, malformed `port_conf` dicts) are modelled as typed arguments in
  Blood; usage/argparse preamble wording differs while exit codes, empty
  stdout and `error: ...` message bodies match

## Phase 4s - `firebreak ingest --pipeline threaded` producer/consumer pipeline (done)

Ported `firebreak.threaded` and the `firebreak ingest --pipeline threaded` mode
to `blood/threaded.blood`, `blood/threaded_tests.blood`, `blood/ingest.blood`
(test-seam sources, shared JSON emitter) and `blood/telemetry.blood`:

- `new_threaded_ingest` validates `batch_size`, then `poll_interval_ns`, then
  the ring capacity, and wraps `IngestSource`, `IngestRing` and `LivePath` in a
  `ThreadedIngest` handle over shared state
- producer and consumer tasks (Blood `scope`/`fork` with `std.tasks.PoolTasks`)
  hand frames through the bounded ring under one mutex: the producer waits when
  the ring is full (`producer_waits`), pulls at most the free ring slots,
  rejects an overfilling source (`source returned N frames for M free ring
  slots`) and flags a momentarily idle pull (`idle_polls`); the consumer pops
  a batch when it reaches `batch_size`, the ring is full, the producer is done,
  the source was momentarily idle or stop was requested (`consumer_waits`),
  submits to `LivePath` with the same retry/drain rule, and emits decisions in
  frame order
- `threaded_ingest_run` returns `ThreadedRun` (`decisions`, `path`,
  `counters: ThreadedCounters`); `threaded_ingest_request_stop` requests an
  early stop whose ringed frames still drain (`stopped_early`,
  `remaining_ring`); `threaded_ingest_release` releases an unused handle;
  `run_threaded_ingest` is the one-shot wrapper
- `threaded_format_line`, `render_threaded_text` and `render_threaded_json`
  match Python output; the serial renderer now shares
  `render_ingest_json_common` so both pipelines emit identical documents with
  only the threaded additions
- `threaded_ingest_metrics` appends the five `firebreak_ingest_*` threaded
  families (`producer_waits_total`, `consumer_waits_total`, `idle_polls_total`,
  `stopped_early` gauge, `remaining_ring` gauge) after the ten base ingest
  families, matching `THREADED_INGEST_METRIC_SPECS` order and help text
- `blood/main.blood` accepts `--pipeline threaded`, keeps the decision/live/
  `Ring:` output and adds the `Threaded:` line or the threaded JSON keys and
  export samples; `main` provides `std.tasks.PoolTasks`
- `IngestSource` gained `stall_at`/`greedy` test seams with
  `new_stalled_ingest_source` / `new_greedy_ingest_source`, mirroring the
  `_BurstySource` / `_GreedySource` doubles in `tests/test_threaded.py`

Parity verification:

- `tests/test_blood_port.py` runs both CLIs with `--pipeline threaded` on the
  shared ingest cases (text and `--json`): decisions, Python key order, ring
  and live counters match the Python reference; the scheduling-dependent
  `producer_waits`, `consumer_waits`, `idle_polls` and `ring_peak_occupancy`
  are compared as integers/`peak occupancy N`
- threaded `--prometheus` HELP/TYPE lines and metric keys match Python exactly
  (44 samples, dynamic values compared as digits), and dashboard/OTLP outputs
  include the five threaded families
- threaded JSON/text decisions match the serial Blood run (the threaded
  pipeline can drain `live_backpressure_retries` at a different point; each
  mode is checked against its Python reference)
- `blood/threaded_tests.blood` covers validation order, decision parity with
  `live_run`, live-path draining, greedy-source rejection, stalled-source idle
  flush, pre-run stop, the one-shot wrapper, renderers and metric order/labels;
  `blood check`, `blood test`, `blood lint` and `blood build firebreak.main`
  pass (365 tests)

Known scope differences for the threaded slice:

- the optional verdict sink is not modelled (matches the ported `IngestLoop`)
- early stop is requested through `threaded_ingest_request_stop` before
  `threaded_ingest_run` consumes the handle; there is no mid-run sink hook to
  call it, so the in-flight drain path is exercised by the producer/consumer
  loop but not by a slow-classifier test
- with the current `LivePath` submit/drain rule the backpressure retry branch is
  not reachable from a default run (same as Python without a rejecting path
  subclass); it is ported but only structurally exercised

## Phase 4t - `firebreak dpdk-replay` modelled DPDK data plane (done)

Ported `firebreak.dpdk` and the `firebreak dpdk-replay` CLI to
`blood/dpdkport.blood`, `blood/dpdkport_tests.blood` and the telemetry family
in `blood/telemetry.blood`, plus two supporting additions:

- `blood/pcap.blood`: `RawFrame` (index, timestamps, resolution, original
  length, payload bytes) and `parse_pcap_frames`, now also backing
  `parse_pcap_bytes`
- `blood/xdpaction.blood`: `VerdictShimPath` / `VerdictShimStats` (verdict map
  + publisher + action shim with `apply` / `apply_generation` and `stats`),
  used by the DPDK sink when `--verdict-map-slots N` is passed
- `MbufPool`: FIFO free list over a flat byte store, single and chained
  alloc/free, `link` cycle checks, `addr`/`index_of`, `write`/`read` and
  `write_chain`/`read_chain` with the Python error message bodies
- `DpdkRxRing` / `DpdkTxRing`: reusable-descriptor refill/mark_ready/consume
  and enqueue/dequeue with short-burst and full-event counters
- `DpdkPort`: `refill_rx` shortfall accounting, `rx_burst`, `tx_burst` chain
  and length validation
- `DpdkPeer`: offer capacity validation, delivery with jumbo segment chaining,
  TX polling with optional payload capture and RX metadata take
- `DpdkSource`: modelled RX bursts with per-frame in-flight mbuf ownership,
  duplicate frame-index detection and synthetic metadata fallback
- `DpdkVerdictSink` + `dpdk_replay_emit`: pass bursts to TX (drain + retry on
  full, then free), drop frees the chain, `tx_free_thresh` headroom drains,
  unmatched decisions, logged/marked counters and optional verdict shim path
- `DpdkLoop` + `dpdk_pump`: `IngestLoop` batching/backpressure retries over
  the DPDK source, RawFrame-to-Packet parsing before `live_submit`, drained
  decisions through the sink, ring counters and final TX drain
- `DpdkModelCounters` + `dpdk_model_counters`: 46 `dpdk_*` fields in the
  Python JSON key order; `format_dpdk_line` and the `Verdict shim:` line
- `firebreak_dpdk_*` `engine`-labelled metric family (45 samples, no build
  info, spec order matching `firebreak.telemetry.DPDK_METRIC_SPECS`)
- `firebreak dpdk-replay --rules RULES.yaml [--engine cpu] [--batch-size N]
  [--ring-capacity N] [--max-inflight N] [--quarantine-after N]
  [--verdict-map-slots N] [--mbuf-size N] [--mbuf-segments N] [--pool-size N]
  [--rx-desc-size N] [--tx-desc-size N] [--tx-free-thresh N] [--threads N]
  [--json] [--prometheus FILE] [--dashboard FILE] [--otlp-file FILE] PCAP`
  in `blood/main.blood` with `--flag=value` forms and `-r` alias

Parity verification:

- `blood/parity/make_dpdk_replay_fixtures.py` writes
  `blood/fixtures/dpdk-replay-jumbo.pcap` and 6 cases (default, small ring,
  verdict map, `--flag=value`, jumbo multi-segment, long replay) as text and
  `--json` from the Python oracle, plus the Prometheus fixture;
  `tests/test_blood_dpdk_replay.py` checks byte-identical (LF-normalized)
  stdout, Prometheus bytes, dashboard/OTLP parity modulo timestamps, error
  exit codes/messages and `--engine gpu` rejection
- `blood/dpdkport_tests.blood` covers pool/ring/port/peer/source/sink
  behaviour, error texts, verdict-shim counters and line formats
- `blood check`, `blood test`, `blood lint` and `blood build firebreak.main`
  pass

Known scope differences for the dpdk-replay slice:

- `dpdk-mq-replay` (multi-queue RSS burst model), `dpdk-burst`, `dpdk-adapter`
  and non-dry-run `dpdk-exec` stay Python-only; the hardened/sharded verdict
  map variants of `xdpaction` are not ported yet
- `--engine gpu` is not available in the Blood port and fails with exit 2;
  `--serve` and `--otlp-endpoint` stay Python-only
- usage/argparse preamble wording differs from Python while exit codes, empty
  stdout and `error: ...` message bodies match

## Phase 4r - `firebreak.xdp` AF_XDP model and `firebreak xdp-replay` (done)

Ported the AF_XDP UMEM/ring/socket/kernel-peer/source/verdict-sink
reference model and the `firebreak xdp-replay` CPU replay CLI to
`blood/xdp.blood` and `blood/xdp_tests.blood`, reusing `VerdictShimPath`
(`blood/xdpaction.blood`, plus a disabled-path placeholder) and the
raw-frame pcap reader (`RawFrame`, `parse_pcap_frames` in
`blood/pcap.blood`, with parse error wording aligned to the Python
reference):

- `XdpDescriptor`, power-of-two `XdpRing` (reserve/write/submit/peek/read/
  release, push/pop, address-ring helpers, `reserve_failures`), `XdpUmem`
  chunk pool (alloc/free/write/read with chunk validation) and `XdpSocket`
  (FILL/RX/TX/COMPLETION rings, `provide_fill`, `consume_rx`, `transmit`,
  `recycle_completions`, kernel-side ring helpers)
- `XdpPeer` (offer/deliver/poll_tx, RX metadata, TX capture and completion
  posting, bounded `max_frames`), `drain_tx`, `XdpSource` (receive, unique
  in-flight frame ids, synthetic metadata when RX metadata is missing,
  `take_in_flight`) and `XdpVerdictSink` (pass/drop enforcement, TX-full
  drain-and-retry, deliver-once TX full drops, unmatched decisions,
  log/mark flags and optional `VerdictShimPath` apply)
- `XdpLoop` mirroring `IngestLoop` over the modelled socket (bounded ring,
  backpressure drain-then-retry, live-path submit/drain, sink emission as
  decisions are produced) plus `pump_xdp`, `xdp_metrics`,
  `xdp_format_line`, `xdp_format_verdict_shim_line` and the text/`--json`
  renderers
- `firebreak xdp-replay` in `blood/main.blood`: `--rules`, `--engine cpu`,
  `--batch-size`, `--ring-capacity`, `--max-inflight`, `--quarantine-after`,
  `--verdict-map-slots`, `--chunk-size`, `--chunks`, `--rx-ring-size`,
  `--tx-ring-size`, `--threads`, `--json` with the Python argument forms
  (including `--flag=value` and `-r`), exit codes and error messages

Parity verification:

- `tests/test_blood_xdp.py` builds the Blood binary and compares it
  byte-for-byte against `python -m firebreak xdp-replay` on the shared
  fixtures for text and `--json` output, several flag combinations
  (including `--verdict-map-slots`), validation errors and the explicit
  Blood-only `--engine gpu` rejection
- `blood/xdp_tests.blood` covers ring/UMEM/socket validation and
  accounting, peer delivery/TX capture/polling, source metadata and
  in-flight ownership, verdict-sink enforcement, `VerdictShimPath`
  publish/overwrite stats, an end-to-end pcap replay through the loop and
  the text/`--json` renderers
- `blood check`, `blood test`, `blood lint` and `blood build firebreak.main`
  pass

Known scope differences for the xdp-replay slice:

- `--engine gpu` stays Python-only; the Blood CLI rejects it with a clear
  error instead of running the numpy/Numba GPU path
- the `--serve` / `--serve-seconds` / `--otlp-endpoint` / `--otlp-header`
  exporter modes stay Python-only; the `--prometheus` / `--dashboard` /
  `--otlp-file` telemetry exports are ported in Phase 4u below
- `XdpSocketIo` / `SimulatedXdpKernel` live-fd integration stays
  Python-only; the Blood model replays in memory

## Phase 4u - `xdp-replay` Prometheus/dashboard/OTLP telemetry exports (done)

Closed the xdp-replay telemetry follow-up from the `firebreak.xdp` / `xdp-replay`
slice:

- `xdp_model_metric_specs` / `xdp_model_metrics` in `blood/telemetry.blood`:
  the 44 `firebreak_xdp_*` series in `XDP_METRIC_SPECS` order (gauges for
  sizing, counters for the `_total` families) carrying the `engine` label,
  matching `firebreak.telemetry.xdp_model_metrics(...,
  include_build_info=False)`
- `firebreak xdp-replay` in `blood/main.blood` now accepts `--prometheus`,
  `--dashboard` and `--otlp-file` (plain and `--flag=value` forms), writing
  the same live-path + ingest + `xdp_*` sample set as the Python CLI
- `tests/test_blood_xdp.py` compares the Prometheus bytes and the
  timestamp-normalized dashboard/OTLP outputs between Python and Blood,
  covers `--flag=value` forms and unwritable export paths (exit 1 with the
  matching error fragment), and checks missing option values exit 2
- `blood/xdp_tests.blood` checks the 44 spec names/kinds/order and the
  `engine="cpu-live"` label on the emitted samples
- `blood check`, `blood test`, `blood lint` and `blood build firebreak.main`
  pass

## Phase 4v - DPDK multi-queue RSS model and `firebreak dpdk-mq-replay` (done)

Ported `firebreak.dpdkqueue` and the `firebreak dpdk-mq-replay` CLI, plus
`ShardedVerdictMap` / `ShardedActionShim` from `firebreak.xdpaction`:

- `blood/dpdkqueue_model.blood`: `DpdkRss` with the 40-byte default key,
  Toeplitz hash, IPv4 5-tuple hash input, default/validated RETA and
  `queue_for_frame` with steered/fallback counters
- `blood/dpdkqueue_rings.blood`: flattened per-queue `DpdkQueuePort` sharing
  one `MbufPool`, power-of-two desc validation, RX refill/burst/consume,
  TX burst/dequeue, per-queue short-burst/full-event/refill-shortfall and
  burst-packet counters, and TX chain/length validation
- `blood/dpdkqueue_peer.blood`: `DpdkQueuePeer` offer capacity checks,
  RSS steering into pending frames, RX ring refill/missed/nombuf accounting,
  multi-segment mbuf allocation, RX metadata hand-off and TX polling with
  capture/byte counters
- `blood/dpdkqueue_source.blood`: round-robin queue bursts, unique
  in-flight frame indexes, synthetic metadata, `take_in_flight` and
  source exhaustion over pending and ready descriptors
- `blood/dpdkqueue_sink.blood`: `DpdkQueueSink` queue affinity, bounded TX
  headroom drains with retry/full-drop free, fail-closed verdict shim path,
  unmatched decisions and log/mark enforcement
- `blood/dpdkqueue_loop.blood`: `DpdkQueueLoop` mirroring `IngestLoop`
  batching/backpressure retries over the queue source, decision emission
  through the sink, final TX drain and `pump_dpdk_queues`
- `blood/dpdkqueue_metrics.blood`, `blood/dpdkqueue_render.blood`,
  `blood/dpdkqueue_json.blood`: 53 `dpdk_mq_*` fields in Python key order,
  `queues` RX/TX per-queue documents, text lines, `DPDK-MQ:` summary and the
  optional `Sharded verdict map:` line
- `blood/xdpsharded.blood`: `ShardedVerdictMap` (per-RX-queue slot
  namespaces, overwrite/published counters, reset), `ShardedActionShim`
  (pass/drop/missing/stale/mismatched/invalid-action/missing-shard
  fail-closed paths) and `sharded_verdict_metrics`
- `blood/dpdkqueue_cli.blood`: `firebreak dpdk-mq-replay` with the Python
  argument forms (`--flag=value`, `-r`), defaults (`rx/tx queues = 2`,
  `rx/tx desc size = 64`), validation errors and exit codes

Parity verification:

- `blood/parity/make_dpdk_mq_fixtures.py` writes 7 text/`--json` golden
  cases (default, multi-queue, small ring, jumbo, long, `--flag=value` and
  TX pressure with verdict-map overwrites)
- `tests/test_blood_dpdk_mq_replay.py` checks byte-identical (LF-normalized)
  stdout against the goldens and live Python oracle for extra variants,
  error exit codes/messages, bad rule/pcap files, `--engine gpu` and
  unavailable telemetry exports
- `blood/dpdkqueue_tests.blood` covers RSS hashing/steering, queue port
  refill/bursts, multi-segment peer delivery, source ordering, sink
  pass/drop accounting, sharded map isolation/overwrites and sharded shim
  fail-closed counters
- `blood check`, `blood test`, `blood lint` and `blood build firebreak.main`
  pass

Known scope differences for the dpdk-mq-replay slice:

- `--prometheus`, `--dashboard` and `--otlp-file` exports, `--serve` /
  `--serve-seconds`, `--otlp-endpoint` / `--otlp-header` and `--engine gpu`
  stay follow-ups; the Blood CLI rejects `--engine gpu` and export flags
  with exit 2
- `dpdk-burst`, `dpdk-adapter`, `xdp-adapter` and live DPDK execution stay
  Python-only
- usage/argparse preamble wording differs from Python while exit codes,
  empty stdout and `error: ...` message bodies match

## Phase 4w - `firebreak scan` `--engine` / `--batch-size` / `--threads` options (done)

Closed the scan option-surface follow-up from Phase 3b:

- `run_scan` in `blood/main.blood` now parses `--engine cpu|gpu`,
  `--batch-size N` and `--threads N` with the same positive-integer and
  invalid-choice messages as the other Blood commands
- `--engine cpu` keeps the CPU signature scanner and its Python-identical
  text/`--json`/`--alerts`/telemetry output; `--batch-size`/`--threads`
  are validated and ignored on the CPU path like Python
- `--engine gpu` reports the standard Blood out-of-scope error
  (`GPU engine is not available in the Blood port; use --engine cpu`, exit
  2) instead of Python's numpy/Numba GPU path
- `tests/test_blood_scan_gpu_options.py` compares `python -m firebreak scan`
  and the Blood binary for the accepted flags, invalid values and the
  explicit GPU rejection; missing option values exit 2 with usage
- `blood check`, `blood test`, `blood lint` and `blood build firebreak.main`
  pass

## Phase 4x — `--serve` HTTP metrics endpoint for the ported stage CLIs (done)

Closed the `--serve` follow-up for the nine ported stage commands (`flows`,
`nat`, `scan`, `stream-scan`, `live-apply`, `ingest`, `xdp-apply`,
`dpdk-replay`, `xdp-replay`):

- `blood/serve.blood`: `parse_serve_endpoint` / `serve_url_host` matching
  `firebreak.cli._serve_endpoint` and `firebreak.telemetry._url_host`
  (`HOST:PORT`, `[::1]:PORT`, `PORT`, port 0 ephemeral, Python argparse
  error text for bad values, range and integer-overflow errors),
  `serve_parse_request` / `serve_request_path` (request-line parsing and
  query/absolute-form path extraction), the `MetricsHttpServer` route table
  (`/healthz`, `/metrics`, `/` alias `/dashboard`, 404, `405 Method Not
  Allowed` with `Allow: GET, HEAD`, `HEAD` without a body), `serve_http_bytes`
  framing (`HTTP/1.1`, `Content-Type`, `Content-Length`, `Connection: close`)
  and `serve_begin` / `serve_loop`: a single-threaded accept loop over
  `std.sys.Net` that binds the endpoint, prints
  `metrics scrape endpoint: http://HOST:PORT/metrics` to stderr, polls with a
  5 ms sleep and half-closes each response side before releasing the socket
- `blood/main.blood`: `--serve [HOST:]PORT` and `--serve-seconds N` (both
  `--flag value` and `--flag=value` forms) on `flows`, `nat`, `scan`,
  `stream-scan`, `live-apply`, `ingest`, `xdp-apply`, `dpdk-replay` and
  `xdp-replay`, sharing one metric sample snapshot between `--prometheus`,
  `--dashboard`, `--otlp-file` and the served `/metrics` / dashboard pages;
  `--serve-seconds` without `--serve` exits 2 with the Python message after
  positional validation, and bind failures exit 1 with the Python error
  prefix
- `tests/test_blood_serve.py` builds the Blood binary and compares it
  against `python -m firebreak` for endpoint/seconds validation, missing
  values, bind failure, the full route matrix (metrics, healthz, query
  string, HEAD, 404, 405, `/` and `/dashboard` with the UTC stamp
  normalized), the served `/metrics` body and dashboard HTML for all nine
  commands, and equality with the `--prometheus` export fixture
- `blood/serve_tests.blood` covers endpoint parsing and error strings, URL
  host rendering, request/path parsing, `--flag=value` and negative-number
  value handling, HTTP framing and every route
- `blood check`, `blood test`, `blood lint` and `blood build firebreak.main`
  pass

Known scope differences for the serve slice:

- the Blood server answers one request per connection (`Connection: close`
  on every response) sequentially and omits the `Server`/`Date` headers that
  Python's `BaseHTTPRequestHandler` adds; status codes, `Content-Type`,
  `Content-Length`, `Allow` and bodies match
- bind failures report Blood's error-kind text after the shared
  `cannot serve metrics on HOST:PORT:` prefix instead of Python's OSError
  text (exit code 1 and empty stdout match)
- `--otlp-endpoint` / `--otlp-header`, `--serve` on the not-yet-ported CLIs
  and `--serve` with the GPU engine stay Python-only

## Phase 4y - simulated bpf() kernel and program verdict path (done)

Ported the offline program-execution path from `firebreak.bpfsim`,
`firebreak.xdpprogram` and `firebreak.xdpload` to Blood:

- `blood/bpfsim.blood`: `SimBpfKernel` over the `bpfabi` payload codecs with
  a modelled userspace pointer address space for attr buffers
  (`sim_alloc_region` / `sim_read_memory` / `sim_write_memory` /
  `sim_read_cstr`), `sim_bpf_syscall` / `sim_bpf_close_fd`,
  `sim_bpf_map_values`, `sim_bpf_kernel_stats` and
  `render_sim_bpf_kernel_json`; map element update/lookup/delete, fd
  allocation, `fail_on` injection and JSON parity with
  `SimulatedBpfKernel.to_dict`
- `blood/xdpprogram.blood`: verdict map value and `xdp_md` codecs,
  `bpf_interpreter_run` (all ALU32/ALU64 ops, jumps, ldimm64 + pseudo map
  fds, stack/context memory with bounds checks, map-lookup helper with
  scripted `XpMapLookup` replies, step limit and error texts) and the
  `BpfInterpError` kinds matching `BpfProgramError` / `BpfMemoryError` /
  `BpfHelperError` / `ValueError`
- `blood/xdpload.blood`: `load_xdp_program` (template + patched
  `BPF_MAP_CREATE` -> `BPF_PROG_LOAD` -> `BPF_LINK_CREATE` with verifier
  hook and rollback on failure), `XdpProgramSession` (fds, call log,
  `xdp_session_publish` / `lookup` / `clear` / `evaluate` /
  `update_slot` / `lookup_slot` / `delete_slot`, `xdp_session_close`)
  and `ProgramVerdictPath` (`new_program_verdict_path`, `pvp_apply`,
  `pvp_stats`, `pvp_close`, fail-closed counters and reasons)
- `blood/parity/check_program_path_parity.py` generates
  `blood/program_path_parity_tests.blood` from the Python oracle: kernel
  JSON/call/failure logs, verdict program and raw instruction interpreter
  results and errors, session slot/evaluate/close transcripts, load
  rollback logs and the full `ProgramVerdictPath` decision sequence
- `blood/bpfsim_tests.blood` adds in-memory kernel tests;
  `blood check`, `blood test`, `blood lint` and
  `blood build firebreak.main -o exe` pass

Known scope differences for the program-path slice:

- the `bpf()` boundary is the simulated kernel only; real Linux
  `bpf()`/`close()` syscalls for `load_xdp_program` and real fd-backed
  map helpers stay Python-only
- the interpreter's map-lookup boundary is a scripted `XpMapLookup`
  reply table (no capturing callbacks); the kernel owns the modelled
  pointer address space, so buffer addresses differ from Python's
  `ctypes` addresses even though fds, call logs, slot contents and JSON
  match
- `ReloadableProgramVerdictPath` and `program_session_loader` remain
  follow-ups

## Phase 4z — AF_XDP poll()/sendto() wakeup I/O layer (done)

Ported the modeled `firebreak.xdpio.XdpSocketIo` layer on top of the
`blood/xdpring.blood` ring view:

- `blood/xdpio.blood`: `XdpWakeupRecord` and `XdpSocketIo` (`kick` /
  `kick_default`, `poll` / `poll_default`, `ring(name)`, ring pass-through
  ops for reserve/write/submit/peek/read/release/flags/needs_wakeup/
  `ring_stats`, `kick_if_needed`, `stats_json`), `XdpIoSession` (modeled open
  socket session from a `XdpSocketPlan` + `XdpMmapOffsets` + fd with
  `xdp_plan_mmap_regions` lengths) and scripted `XdpIoBoundary` (queued poll
  revents, injected poll/sendto errno and sendto rc, recorded calls)
- poll result JSON (`XdpPollResult.to_dict()` key order, `timeout_ms = -1`
  stored as `u64::MAX` in the shared ring struct and rendered back as `-1`)
  and ring stats JSON on top of the existing `xdpring` types, with the same
  validation errors as Python (POLLIN/POLLOUT-only events, timeout range,
  out-of-range revents, closed-session guards, unknown ring names, `kick()`
  empty reason/negative rc, syscall errno text)
- `blood/parity/make_xdp_io_fixtures.py` drives `firebreak.xdpio` over
  `firebreak.xdpexec.execute_xdp_socket` with a scripted fake syscall and
  writes `blood/fixtures/xdp-io.expected.txt`;
  `blood/xdpio_parity_tests.blood` replays the scenario and asserts the same
  transcript; `blood/xdpio_tests.blood` covers the same paths in memory;
  `tests/test_blood_xdpio.py` checks the oracle transcript, coverage
  fragments, the embedded parity transcript and `blood test`
- `blood check`, `blood test`, `blood lint` and `blood build firebreak.main`
  pass

Known scope differences for the xdpio slice:

- Blood has no libc `poll()`/`sendto()`/`mmap`, so `LinuxXdpIoSyscall` stays
  Python-only and ring views are zeroed owned buffers sized from the plan
  instead of kernel mappings
- `XdpPollResult.timeout_ms` stays `u64` in the shared `xdpring` struct
  (`-1` modelled as `u64::MAX` and rendered as `-1`)
- Python's `events < 0` / non-integer / `bool` validation paths are typed
  away in Blood; `events` is a `u64` bitmask and `timeout_ms` an `i64`
- syscall error text keeps the portable `<op> failed: errno <n> (<NAME>)`
  form and omits the host libc `strerror` suffix

## Phase 4aa - `firebreak dpdk-adapter` DPDK multi-queue pump adapter (done)

Closed the `dpdk-adapter` item from the Phase 4v follow-up list:

- `blood/dpdkadapter.blood` ports `firebreak.dpdkadapter`: `DpdkPumpAdapter`
  pumps a `DpdkQueueSource` through a `LivePath` in `--batch-size` rounds,
  stable-sorts staged `LiveReload`s by index, drains decisions and activates
  due reloads at the first batch whose highest received frame index reaches
  the reload index (bumping the path generation), retries `live_submit` under
  backpressure after draining, drains decisions to the `DpdkQueueVerdictSink`
  after every batch / reload / retry and at the end, reports stop reasons
  `exhausted` / `max_polls` / `stalled`, drains TX rings at the end, fails
  with `reload index N is out of range for K received frame(s)` when a reload
  is never reached, and rejects a second `run()` call
- `blood/dpdkadapter_render.blood` reproduces the Python text output
  (decision lines with `generation=N` when `--reload` is used, live metrics,
  `Adapter:` summary line, `format_dpdk_mq_line`, optional
  `Sharded verdict map:` line) and the `--json` document (`adapter` object in
  `stats()` key order, nested `queues`, `decisions`)
- `blood/telemetry.blood` gains `dpdk_adapter_metrics` (13
  `firebreak_dpdk_adapter_*` series, `exhausted`/`stalled` as 0/1 gauges) and
  `dpdk_queue_model_metrics` (54 `firebreak_dpdk_mq_*` series) generated from
  the Python specs; `--prometheus`, `--dashboard` and `--otlp-file` write
  `live_path_metrics` + adapter + mq samples in Python order
- `blood/dpdkadapter_cli.blood` adds `firebreak dpdk-adapter` with `--rules`,
  `--engine cpu`, `--batch-size`, `--max-polls`, `--max-inflight`,
  `--quarantine-after`, `--reload INDEX=FILE` (repeatable, sorted by index),
  `--verdict-map-slots`, `--mbuf-size`, `--mbuf-segments`, `--pool-size`,
  `--rx-queues`, `--tx-queues`, `--rx-desc-size`, `--tx-desc-size`,
  `--tx-free-thresh`, `--threads`, `--json` and the three export flags;
  `--engine gpu` reports the standard Blood out-of-scope error
- `blood/dpdkqueue_json.blood` / `blood/dpdkqueue_render.blood` factor the
  live-path JSON fields, the decision array and the queue tables into shared
  helpers reused by the mq-replay and adapter documents (mq-replay goldens
  stay byte-identical)
- `blood/parity/make_dpdk_adapter_fixtures.py` generates Python-oracle text
  and JSON goldens for default, multi-queue, reload (two staged reloads),
  max-polls, jumbo, long, `--flag=value` and TX-pressure runs;
  `tests/test_blood_dpdk_adapter.py` checks all 16 goldens, 8 extra variant
  runs, Prometheus byte parity, timestamp-normalized dashboard/OTLP parity,
  the GPU rejection and 28 error paths (exit code, empty stdout, message
  parity where argparse wording is shared)
- `blood/dpdkadapter_tests.blood` covers batch-boundary reload generations,
  max-polls stop, sharded verdict publishing with mbuf recycling, option
  validation, out-of-range reload and repeated-run failures
- `blood check`, `blood test` (475 tests), `blood lint` and
  `blood build firebreak.main` pass

## Phase 4ab - `firebreak dpdk-mq-replay` telemetry exports (done)

Closed the telemetry-export follow-up from Phase 4v:

- `blood/dpdkqueue_cli.blood` builds the stage metric snapshot for
  `--prometheus` / `--dashboard` / `--otlp-file` (`live_path_metrics` +
  `ingest_metrics(..., include_build_info = false)` +
  `dpdk_queue_model_metrics`, all with `engine="cpu-live"`) and writes the
  three exports in Python order before stdout
- `mq_optional_value` parses the export flag values so an empty `--flag ""`
  path is skipped like Python while missing or option-like values print
  usage and exit 2
- `tests/test_blood_dpdk_mq_replay.py` replaces the old "exports
  unavailable" check with Python differential tests for Prometheus byte
  parity, timestamp-normalized dashboard/OTLP parity, exports plus `--json`
  stdout parity, empty path skipping and export write-error exit codes
- `blood check`, `blood test` (475 tests), `blood lint` and
  `blood build firebreak.main` pass

Known scope differences for the mq-replay export slice:

- write failures report `cannot write metrics/dashboard/OTLP file FILE`
  without Python's OS error suffix (exit 1 and empty stdout match)
- `--serve` / `--serve-seconds`, `--otlp-endpoint` / `--otlp-header` and
  `--engine gpu` stay follow-ups

## Phase 4ac - OTLP/HTTP `--otlp-endpoint` exporter (done)

Closed the `--otlp-endpoint` / `--otlp-header` exporter item:

- `blood/otlp.blood` ports `firebreak.telemetry.validate_otlp_endpoint`,
  `firebreak.cli._header_spec` and `firebreak.telemetry.OtlpHttpExporter`:
  trimmed endpoint validation with the Python `ValueError` wording (`OTLP
  endpoint must not be empty`, `OTLP endpoint must use http:// or https://,
  got ...`, `OTLP endpoint must include a host, got ...`), `urlsplit`-style
  scheme/host/port/target splitting (default ports, query-only targets,
  fragments dropped, bracketed IPv6 hosts, `Invalid IPv6 URL`), ordered
  request headers (`Content-Type: application/json` first, duplicate names
  update in place, custom `Content-Type` dropped), the POST framing urllib
  sends, and a non-blocking HTTP/1.1 response reader with a per-read
  deadline, Content-Length, chunked (extensions and trailers) and
  close-delimited bodies, 2xx success and `OTLP endpoint URL returned HTTP
  STATUS: detail` / `OTLP export to URL failed: ...` error messages (body
  detail decoded lossily, trimmed and clipped to 200 characters)
- `blood/main.blood` adds `--otlp-endpoint URL` and repeatable
  `--otlp-header NAME=VALUE` (both `--flag value` and `--flag=value` forms)
  to `live-apply`: parse-time validation exits 2 with `argument
  --otlp-endpoint: ...` / `argument --otlp-header: ...` (or `expected one
  argument`), `--otlp-header` without `--otlp-endpoint` exits 2 before rules
  load, the endpoint export runs after `--otlp-file` and before
  `--serve`/stdout, logs `otlp export: N samples to URL (HTTP STATUS)` to
  stderr and fails with `cannot export OTLP metrics to URL: ...` (exit 1,
  empty stdout)
- `blood/otlp_tests.blood` covers endpoint validation and part splitting,
  header specs, request header ordering/dedupe, POST framing, response head
  parsing, chunked decoding (partial, extensions, trailers, malformed),
  Content-Length/chunked/close completion and 200-character error-detail
  truncation
- `tests/test_blood_otlp.py` runs `python -m firebreak live-apply` and the
  Blood binary against a local OTLP/HTTP collector stub: 36 checks over the
  posted path, headers, request line and normalized body, `--otlp-file`
  body equality, `--json`/Prometheus/dashboard parity, chunked and
  close-delimited responses, HTTP 4xx/5xx error text (empty, long and
  non-ASCII bodies), connection refused, 11 invalid endpoints, 7 invalid
  header specs, missing flag values, `--otlp-header` without
  `--otlp-endpoint`, missing positional and export ordering before the
  `--serve` line
- https endpoints validate like Python, but the Blood exporter reports
  `OTLP export to URL failed: https endpoints are not supported in the Blood
  port` (no TLS client in std); invalid or out-of-range ports fail the same
  way instead of raising an uncaught `ValueError`
- `blood check`, `blood test` (485 tests), `blood lint` and
  `blood build firebreak.main` pass

## Phase 4ad - `firebreak doctor` environment self-check (done)

Closed the `doctor` item from the not-ported list:

- `blood/doctor.blood` ports the `firebreak.setupcheck` report model:
  `DoctorCheck` / `DoctorGpuProbe` / `DoctorReport`, `doctor_report_ok`,
  `doctor_count_status`, `doctor_exit_code`, `module_check` (`_module_check`:
  version plus `(extra extra)` label, fail when required and warn otherwise,
  hint passthrough), `gpu_check` (`_gpu_check`: device plus
  ` (compute capability X)` when available, `; CPU results only` warning when
  optional, failure with setup hint when `--require-gpu`), and the
  `blood --version` parser and `major.minor.patch` comparison against 0.0.28
- `render_doctor_report` and `doctor_report_json` match Python's text layout
  (`[ok]`/`[warn]`/`[fail]` tags, padded names, indented `hint:` lines,
  `Environment ok|failed: N ok, N warning(s), N failure(s)`) and the `--json`
  document (`json.dumps(report.to_dict(), indent=2)` key order and layout,
  trailing newline, `[]` for no checks, empty-string hints kept in JSON but
  skipped in text like Python's truthiness check)
- Blood-host checks in the same order: `blood` (required, `blood --version` or
  `BLOOD_BIN`, >= 0.0.28), `firebreak` (required, `0.1.0 from source tree
  (blood package)` plus build hint), `host` (optional, OS + CPU arch from
  `std.os.host_arch_raw()`), `yaml` (required, bundled YAML package
  self-test), `regex` (required, bundled regex compile+match self-test),
  `gpu` (optional unless `--require-gpu`, existing `detect_gpu()` nvidia-smi
  probe)
- `blood/main.blood` adds `firebreak doctor [--json] [--require-gpu]` with
  exit 0 pass / 1 failure / 2 unknown flag plus usage, and the usage line
- `blood/parity/make_doctor_fixtures.py` builds six crafted reports and the
  `module_check` / `gpu_check` cases from the Python oracle and generates
  `blood/doctor_parity_tests.blood` (exact text, JSON and exit code bytes and
  check fields); `--check` keeps the fixture current
- `tests/test_blood_doctor.py` runs the built exe against the Python CLI: text
  layout and shared check statuses, JSON key order/summary/check schema,
  `--require-gpu` semantics, the missing-toolchain failure path (`BLOOD_BIN`
  pointing at a nonexistent binary), unknown-flag exit 2 with empty stdout and
  the parity generator `--check`
- `blood check`, `blood test` (515 tests), `blood lint` and
  `blood build firebreak.main` pass

Known scope differences for the doctor slice:

- the Blood checks describe the Blood host (toolchain, bundled yaml/regex
  packages) instead of Python modules; check names, order and schema match
  the Python report
- `firebreak` reports `(blood package)` instead of the source-tree path
  because the native binary cannot read its package root without a filesystem
  capability, and `host` reports the target OS + CPU arch (no OS release
  string)
- `doctor_report_json` keeps non-ASCII detail text as UTF-8 rather than
  Python `json.dumps`'s ASCII escapes

## Phase 4ab - AF_XDP ring packet pump (`firebreak.xdppump`) (done)

Ported the modeled AF_XDP ring packet pump that sits above the xdpring ring
view and the xdpio wakeup/readiness layer:

- `blood/xdppump.blood` ports `firebreak.xdppump.XdpRingPump`: `new` (session
  open check, UMEM address check, attach fill/rx/tx/completion rings, FIFO
  free chunk pool), `provide_fill` (min of count / fill ring free / free pool,
  reserve + write addrs + submit + kick), `consume_rx` (peek/validate one
  descriptor at a time, group `XDP_PKT_CONTD` chains, owner check, UMEM read,
  counter updates; malformed or incomplete batches release the peeked
  descriptors and fail), `alloc_chunk`, `write_chunk`, `transmit`,
  `transmit_chunks` (SG check, atomic reserve, contd options),
  `transmit_frame`, `release_chunk`, `release_chunks`, `recycle_completions`
  (validate owner tx + duplicates, release peeked, return to free pool),
  `poll` (`poll_ready` counter), `kick`, `chunk_offset`, `owner`,
  `free_chunks`, `owned_chunks`, `umem_length`, `kicks`, `polls`, and
  `stats_json` (same key order and compact JSON as `XdpRingPump.stats()`)
- `XdpRxFrame` / `XdpRxSegment` / `XdpTxChunk` plus frame helpers
  (`xdp_rx_frame_all_segments`, `xdp_rx_frame_segment_count`,
  `xdp_rx_frame_chunk_addrs`, `xdp_rx_frame_data_text`,
  `xdp_rx_frame_to_json`, `xdp_rx_segment_to_json`,
  `xdp_rx_frames_to_json`); failures reuse `XdpIoError` with the Python
  `ValueError` / `XdpExecError` text
- `blood/parity/make_xdp_pump_fixtures.py` drives `firebreak.xdppump` over
  `execute_xdp_socket` with a scripted simulated kernel (the script itself
  plays the kernel side over the mapped rings and UMEM) and writes
  `blood/fixtures/xdp-pump.expected.txt` (ctor, single-buffer, error-path and
  SG multi-buffer scenarios); `blood/xdppump_parity_tests.blood` replays the
  same scripted kernel over the modeled rings and asserts the identical
  transcript; `blood/xdppump_tests.blood` covers frame helpers, accessors and
  single-chunk TX without SG; `tests/test_blood_xdp_pump.py` checks the
  fixture, coverage fragments, the embedded parity transcript and
  `blood test`
- `blood check`, `blood test` (480 tests), `blood lint` and
  `blood build firebreak.main` pass

Known scope differences for the xdppump slice:

- Blood has no libc UMEM mapping, so the UMEM is an owned byte buffer sized
  `chunk_size * chunk_count`; tests and a simulated kernel write/read it via
  `XdpRingPump.kernel_write_umem` / `kernel_read_umem` (the Python pump reads
  and writes `ctypes` memory at `session.umem_addr + addr`), and the fixture
  normalizes `stats()["umem_addr"]` to the modeled `1048576`
- the pump owns its `XdpSocketIo` (Python takes a session plus an optional io
  that must wrap the same session) and uses `plan.umem_addr` as the UMEM base
  (Python uses the allocated `session.umem_addr`); the Python type/identity
  errors (non-integer counts, non-sequence chunk lists, `io` not wrapping the
  session) are typed away in Blood
- `release_chunk` / `release_chunks` return `bool` (`true`) instead of `None`
- `transmit_chunks` takes `Vec<XdpTxChunk>` where Python takes `(addr, length)`
  tuples

- The `firebreak xdp-adapter` CLI (`firebreak.xdpadapter` / `firebreak.xdpsim`)
  stays Python-only and is the next follow-up.

## Phase 4ae - `--serve` for `dpdk-mq-replay` and `dpdk-adapter` (done)

Closed the `--serve` / `--serve-seconds` follow-up for the two remaining
ported stage CLIs:

- `blood/dpdkqueue_cli.blood` (`dpdk-mq-replay`) and
  `blood/dpdkadapter_cli.blood` (`dpdk-adapter`) accept `--serve [HOST:]PORT`
  and `--serve-seconds N` in both `--flag value` and `--flag=value` forms via
  the shared `serve_flag_value` / `parse_serve_endpoint` / `serve_begin` /
  `serve_loop` helpers in `blood/serve.blood`, with the same parse-time
  `argument --serve: ...` and `argument --serve-seconds: expected a positive
  integer, got ...` errors (exit 2) as Python
- `--serve-seconds` without `--serve` prints `error: --serve-seconds requires
  --serve` and exits 2 before the rules file is read, matching
  `firebreak.cli._serve_seconds_requires_serve`
- `--serve` counts as an export trigger, so the sample snapshot is the same
  combined live-path + ingest/adapter + `dpdk_mq_*` metric set written to
  `--prometheus` / `--dashboard` / `--otlp-file`; the listener is bound and
  `metrics scrape endpoint: http://HOST:PORT/metrics` is printed to stderr
  before stdout output (bind failure exits 1 with empty stdout), then the
  output is written and the HTTP loop serves for `--serve-seconds` (or until
  interrupted) with the ported `/healthz`, `/metrics`, `/`, `/dashboard`,
  404/405/HEAD framing
- `tests/test_blood_serve.py` adds `dpdk-mq-replay` and `dpdk-adapter` to
  `SERVE_CASES`, so `test_serve_seconds_requires_serve` and
  `test_serve_metrics_match_python` compare the Blood binary against
  `python -m firebreak` for exit codes, stderr, stdout, `/metrics` bytes and
  timestamp-normalized `/dashboard` HTML
- `blood check`, `blood test` (520 tests), `blood lint` and
  `blood build firebreak.main` pass

Known scope differences for this slice: `--engine gpu` and the
not-yet-ported CLIs (`dpdk-burst`, `xdp-adapter`) remain Python-only.

## Phase 4y - `firebreak dpdk-burst` runtime burst path, pump and CLI (done)

Ported the DPDK burst data plane and its CLI:

- `blood/dpdkexec.blood`: simulated runtime burst state attached on
  `rte_eth_dev_start` and removed on stop, `offer_rx_frame`,
  `eth_rx_burst`, `eth_tx_burst`, `eth_tx_drain`, `pktmbuf_free`,
  `eth_rx_pending`, `eth_burst_metrics`, handle validation/stale-handle
  invalidation, `rte_eth_rx_burst` / `rte_eth_tx_burst` /
  `rte_pktmbuf_free` fault hooks and the `--mbuf-segments` constructor
  option
- `blood/dpdkburst.blood`: `DpdkBurstSource` (round-robin RX bursts,
  in-flight tracking, synthetic metadata), `DpdkBurstVerdictSink` (queue-
  affine TX burst, drain-and-retry, fail-closed frees, tx-full/tx-error
  drops), `dpdk_burst_metrics`, the burst `IngestLoop` pipeline and
  `pump_dpdk_burst` with the text/`--json` renderers
- `blood/dpdkburst_cli.blood` + `blood/main.blood`: `firebreak dpdk-burst`
  with the shared DPDK bring-up flags, `--rules`, `--engine`, burst
  options, `--prometheus` / `--dashboard` / `--otlp-file` exports,
  `--serve` / `--serve-seconds` and `--mbuf-segments`
- `blood/telemetry.blood`: `dpdk_burst_metric_specs` (50
  `firebreak_dpdk_burst_*` series) and `dpdk_burst_model_metrics`

Parity verification:

- `blood/parity/make_dpdk_burst_fixtures.py` writes 7 text/`--json`
  golden cases (default, `--flag=value`, multi-queue RSS, jumbo,
  small pool, TX/free faults, `--avail-ports`) plus Prometheus goldens
- `tests/test_blood_dpdk_burst.py` checks byte-identical (LF-normalized)
  stdout against the goldens and live Python oracle for variants,
  Prometheus/dashboard/OTLP files, `--engine gpu`, error exit
  codes/messages, and `tests/test_blood_serve.py` covers the served
  metrics endpoint
- `blood/dpdkburst_tests.blood` covers the runtime burst path, handle
  validation, stale handles, multi-queue RSS, source/sink pump,
  tx/free faults, jumbo segmentation and metrics
- `blood check`, `blood test`, `blood lint` and `blood build firebreak.main`
  pass

## Phase 4af: reloadable XDP verdict program path

Ported Python's `program_session_loader` and `ReloadableProgramVerdictPath`
(`firebreak.xdpload`) to `blood/xdpreload.blood`:

- `program_session_loader` captures the `load_xdp_program` parameters in a
  `ProgramSessionLoader` struct (Blood has no closures) and
  `program_session_loader_load` performs the load for a generation.
- `ReloadableProgramVerdictPath` (`new_reloadable_program_verdict_path`,
  `rpvp_apply`, `rpvp_close`, `rpvp_stats`, `rpvp_counters`,
  `rpvp_session_info`, `rpvp_lookup`, `rpvp_active_program_hex`,
  `rpvp_active_disassembly`, `render_rpvp_json`) switches to a freshly loaded
  program/map when a decision carries a new generation, closes the previous
  session, caches failed generations so the same generation is not retried,
  rejects loader returns whose generation/map_slots/ifindex disagree with the
  first session (closing the rejected session), keeps the old session active
  and drops frames fail-closed with `program-error` on reload failure, records
  old-session close failures without blocking the switch, aggregates close
  errors across sessions in `rpvp_close`, and renders the `to_dict()` session +
  generation history document.
- `blood/parity/make_xdp_reload_fixtures.py` drives the Python oracle and
  writes `blood/fixtures/xdp-reload.expected.txt`; the Blood transcript test in
  `blood/xdp_reload_parity_tests.blood` replays the same scenario (generation
  switch/stats/close/post-close fail-closed, load failure + no-retry cache,
  loader map_slots/ifindex mismatch, invalid generation via constructor and
  apply, initial load failure, close failure at switch, close aggregation) and
  matches byte-for-byte. `blood/xdp_reload_tests.blood` covers the rendered
  JSON document fields (program hex, disassembly, load map/program/buffers/
  calls, generations, `last_load_error`).
- `tests/test_blood_xdp_reload.py` verifies the fixture is current and the
  Blood parity test embeds it; `blood check`, `blood test` and `blood lint`
  pass.

Known scope differences for this slice: Blood has no closures, so a loader is
`ProgramSessionLoader` and the wrong-generation/not-a-session loader-return
checks are defensive only; `render_rpvp_json` buffer addresses and
pointer-bearing syscall payload bytes reflect the simulated address space (like
the `xdp-load` document); the `xdp-adapter` CLI and `firebreak.xdpsim`
simulated kernel remain Python-only follow-ups.

## Phase 4ag: GPU header parser and classifier kernel model + `gpu-parse`/`gpu-classify`

- `blood/gpu.blood` ports `firebreak.gpu`'s rule-table compiler, frame packer
  and both CUDA kernels as deterministic host-executed models:
  - `GpuRuleRow` / `GpuRuleTable` / `gpu_compile_rule_table`: the int64
    12-column meta row layout (`action`, `predicates` bits 1/2/4/8/16/32,
    `src_network`/`src_mask`, `dst_network`/`dst_mask`, `protocol`,
    `src_port_lo/hi`, `dst_port_lo/hi`, `tcp_flags`) and rule names in file
    order
  - `GpuPackedFrames` / `gpu_pack_frames`: row-major zero-padded frame matrix,
    `width = max(1, max frame len)` and per-frame lengths (empty input keeps
    `count = 0`, `width = 1`)
  - `gpu_parse_headers` / `gpu_parse_frames`: Ethernet/VLAN/stacked-VLAN,
    IPv4 IHL/options and total-length clamping, fragment handling, TCP/UDP
    ports and TCP flags, `-1` absent markers and `parsed`/`parsed_count`
  - `gpu_classify_packed` / `gpu_classify_frames`: unparsed default verdicts,
    first-match predicate evaluation, `action` indices, FNV-1a flow hashes
    (`flow_hash`), per-rule hits and `default_hits`
- `blood/gpu_cli.blood` + `blood/main.blood` add
  `firebreak gpu-parse [--threads N] [--json] PCAPFILE` and
  `firebreak gpu-classify --rules RULES.yaml [--threads N] [--json] PCAPFILE`
  with Python-identical text and `indent=2` JSON output (document key order,
  protocol/endpoint formatting, `flags=0xNN` suffixes, `GPU:`/`Packets:`/
  `Parsed:`/`Unparsed:` and `Default (...)`/`Rule ...` summaries, usage and
  error exit codes)
- the GPU identity comes from the existing `detect_gpu()` nvidia-smi probe
  (`GPU: <name>` / `"gpu": "<name>"`, `unknown`/`null` when absent); non-empty
  batches require a detected GPU and fail with Python's `GpuUnavailableError`
  message (exit 2), while empty pcaps skip the probe like the Python reference
- Known scope differences: the kernels execute as host-executed Blood models
  instead of launching Numba CUDA, so the CLI works without a CUDA toolchain
  once the GPU is detected; `--threads` is validated and accepted but does not
  change the model result (kernel results are thread-count independent);
  `--engine gpu` on other CLIs stay Python-only (`gpu-bench` is
  ported in Phase 4ak)
- Parity verification:
  - `blood/parity/make_gpu_fixtures.py` runs the Python reference CUDA kernels
    on the RTX 3090 over `sample-us.pcap` and a 24-frame synthetic flavor pcap
    (`blood/fixtures/gpu-flavors.pcap`, covering VLANs, IPv4 options, fragments,
    truncation, TSO total length 0, zero-length frames, port/flag boundaries,
    odd protocols) plus the two rule fixtures (`gpu-rules.yaml`,
    `gpu-rules-mark.yaml`), and writes `blood/gpu_parity_tests.blood` with the
    expected `blood/fixtures/gpu-kernels.expected.txt` transcript (table rows,
    packed matrix hex, header fields, verdicts, flow hashes and hits)
  - `blood/gpu_tests.blood` covers constants, empty batches, compiled rule rows
    and an unparsed zero-length frame default verdict
  - `tests/test_blood_gpu.py` compares Blood stdout byte-for-byte with
    `python -m firebreak` for text/`--json` on the shared and GPU fixtures,
    `--threads`, `-r`, empty pcaps and error exit codes/messages
- `blood check`, `blood test`, `blood lint` and
  `blood build firebreak.main` pass


## Phase 4ah - AF_XDP simulated kernel and pump adapter (`xdpsim`, `xdpadapter`) (done)

Ported the modeled AF_XDP kernel and the pump adapter on top of the
`xdpio.blood` / `xdppump.blood` view:

- `blood/xdpsim.blood`: `SimulatedXdpKernel` modeled on `XdpSocketIo` (the
  session now owns the UMEM byte buffer; `kick` auto-services the rings,
  `poll` derives readiness from RX/completion/FILL state, `close` records the
  munmap/close calls). Plan/frame/`segment_bytes` validation, pending frame
  queue, TX drain with `XDP_PKT_CONTD` chains and the incomplete-chain /
  missing-`XDP_USE_SG` errors, completion posting, RX segment splitting
  (empty frame -> one zero-length segment), `ready()` / `service()`, kick/poll
  accounting and the `stats_json` / `to_dict_json` / captured-TX hex JSON
- `blood/xdpadapter.blood`: fused `XdpPumpAdapter` (`receive` as the source
  side: recycle completions, provide FILL, poll with POLLERR/POLLHUP/POLLNVAL
  errors, consume RX with `next_index` timestamps and in-flight segment
  bookkeeping, idle-polls exhaustion; `emit` as the sink side: verdict shim
  apply with decision generation, single-segment transmit with recycle retry,
  multi-segment `transmit_chunks`, TX-full release, drop release, unmatched
  decisions, log/mark counters) and `run_xdp_adapter` (batch loop,
  `max_polls`, stable reload ordering, stage/activate at batch boundaries,
  submit rejection retry, final drain, out-of-range reload error) plus
  `source_stats_json` / `metrics_json`
- `blood/xdpio.blood` / `blood/xdppump.blood`: UMEM moved onto `XdpIoSession`
  and the simulated kernel hooks added to the modeled io; existing ring pump
  and io behavior is unchanged when no simulated kernel is attached

Parity verification:

- `blood/parity/make_xdp_adapter_fixtures.py` drives the Python
  `SimulatedXdpKernel`, `XdpPumpSource`, `XdpPumpSink` and `run_xdp_adapter`
  through validation errors, source/sink accounting, verdict shim, reloads
  and the verdict-shimmed run, writing
  `blood/fixtures/xdp-adapter.expected.txt`
- `blood/xdpadapter_parity_tests.blood` replays the scenarios through the
  Blood port and asserts the identical transcript;
  `blood/xdpadapter_tests.blood` adds `segment_bytes` RX splitting, segmented
  TX capture, TX-ring backpressure, manual `service()`/readiness, kernel TX
  chain errors, idle-polls/`max_polls` limits and verdict shim fail-closed
  decision coverage; `tests/test_blood_xdp_adapter.py` checks the fixture
  against the oracle, embedded transcript, payload/rules drift and runs
  `blood test`
- `blood check`, `blood test` (545 tests), `blood lint` and
  `blood build firebreak.main` pass

Known scope differences for this slice: the sink supports the ported verdict
shim path (`VerdictShimPath`); the reloadable verdict-program path
(`xdpreload.blood`, Phase 4af) is ported but not yet wired into the adapter
sink, and the `firebreak xdp-adapter` CLI (text/JSON, `--reload`,
`--segment-bytes`, `--verdict-map-slots`, `--verdict-program`, telemetry
exports, `--serve`) remains a follow-up. Python has separate ring objects for the kernel side while
Blood shares the io rings, so the fixture folds the Python kernel ring
`entries_produced`/`entries_consumed` counters into the pump ring stats (the
shared producer/consumer/occupied fields already agree). `VerdictShimPath.new`
slot validation wording stays the already-ported Blood message
(`slots must be at least 1, got N`).
## Phase 4ai: GPU literal signature scanner and `scan --engine gpu` (done)

Ported Python's `firebreak.gpusignatures` and the `scan --engine gpu` engine
choice to `blood/gpusignatures.blood` and `blood/main.blood`. Blood has no CUDA
bindings yet, so the CUDA `_signature_kernel` is a deterministic host model
gated by the existing `detect_gpu()` (`nvidia-smi`) probe:

- `compile_literal_signatures` builds the padded `LiteralSignatureTable`
  (`patterns` flat `count * width` matrix, `lengths`, `nocase` flags; content
  signatures with `nocase: true` store an ASCII-lowercased pattern row, hex
  rows are never folded) and rejects regex signatures with Python's exact
  message (`GPU signature scanning supports only literal 'content'/'hex'
  signatures; regex signatures are CPU-only: <names>`).
- The model kernel (`gs_match_offset`) skips unparsed packets, evaluates the
  same rule-format header predicates (src/dst CIDR, protocol, src/dst port
  ranges, TCP flags requiring protocol 6, missing ports/flags rejecting) and
  finds the earliest literal/hex offset (empty or longer-than-payload patterns
  never match; `nocase` folds input bytes to ASCII lowercase before comparing
  against the stored row).
- `GpuSignatureScanner` (`new_gpu_signature_scanner`,
  `gpu_scanner_scan_packets`, `gpu_scanner_summary`) mirrors Python's batch
  loop, counters (`packets`, `unparsed`, `packets_with_matches`,
  `total_matches`, `batches`), per-signature hits and summary rows. Empty
  pcaps and empty signature sets succeed without a device; the first non-empty
  batch needs the device probe and otherwise fails with Python's
  `GpuUnavailableError` message (exit 2). Positive `threads_per_block` /
  `batch_size` validation uses Python's `ValueError` messages.
- `gpu_scan_run` in `blood/main.blood` builds the same `ScanRun` (alerts,
  severity counts, JSON match rows) as `scan_run` with engine
  `gpu-signatures`; `ScanRun.engine` drives the `--json` engine field and the
  Prometheus/dashboard/OTLP metric label. `run_scan` accepts `--engine gpu`
  (previously the "GPU engine is not available" error), forwards `--batch-size`
  (default 256) and `--threads` (default 256), and probes `detect_gpu()` only
  when the scan has packets and signatures.

Parity and fixtures:

- `blood/parity/make_gpu_scan_fixtures.py` runs the Python oracle on the RTX
  3090 (`firebreak.gpusignatures.GpuSignatureScanner` cross-checked against the
  CPU `SignatureScanner` on every case, plus `python -m firebreak scan
  --engine gpu`) and writes `blood/fixtures/gpu-scan-signatures.yaml`,
  `blood/fixtures/gpu-scan-sample.pcap` (16 frames), the exact CLI goldens
  (`gpu-scan-sample.gpu-scan.expected.{txt,json,prom,html,otlp.json}`,
  `gpu-scan-sample.gpu-scan.alerts.expected.jsonl`,
  `fixtures/<pcap>.gpu-scan.expected.{txt,json}` for `scan-sample.pcap`,
  `sample-us.pcap`, `sample-ns-be.pcap` and `scan-empty.pcap`,
  `gpu-scan-regex.expected.err`) and the embedded oracle transcript
  `blood/gpu_scan_parity_tests.blood` (table layout, matches, summary counters,
  batch sweeps, regex rejection and unavailable messages).
- `blood/gpusignatures_tests.blood` covers the table layout, validation
  messages, device-gated batching, empty pcap/signature behavior and
  `gpu_scan_run` equality with the CPU `scan_run` text rendering.
- `tests/test_blood_gpu_scan.py` checks the recorded goldens against both the
  live Python GPU reference and the Blood binary (positive paths skip without
  a CUDA device), and compares the regex rejection error directly against
  Python; `tests/test_blood_scan_gpu_options.py` now asserts `--engine gpu`
  JSON parity instead of the out-of-scope error. `blood check`, `blood test`,
  `blood lint` and `blood build` pass.

Known scope differences for this slice: the kernel runs as a host model (no
CUDA execution or timing), and device availability is the `nvidia-smi` probe
used by `detect_gpu()` rather than Numba's `cuda.is_available()`; `stream-scan --engine gpu`
and the remaining `--engine gpu` commands stay Python-only follow-ups
(gpu-parse/gpu-classify are tracked by #260; `gpu-bench` is ported in
Phase 4ak).
## Phase 4aj - `firebreak xdp-adapter` CLI and `xdp_adapter_*` telemetry (done)

Ported the CPU `xdp-adapter` CLI over the already-ported simulated AF_XDP
kernel and fused pump adapter:

- `blood/xdpadapter_cli.blood`: `firebreak xdp-adapter` argument surface
  (`--rules`/`-r`, `--engine cpu`, `--batch-size`, `--max-polls`, `--idle-polls`,
  `--max-inflight`, `--quarantine-after`, `--reload INDEX=FILE`, `--verdict-map-slots`,
  `--chunk-size`, `--chunks`, `--rx-ring-size`, `--tx-ring-size`,
  `--segment-bytes`, `--threads`, `--json`, `--prometheus`, `--dashboard`,
  `--otlp-file`, `--serve [HOST:]PORT`, `--serve-seconds`), rule/reload rule
  loading, pcap replay through `sim_xdp_io_new` / `XdpRingPump` /
  `XdpPumpAdapter`, reload index validation, session close, text rendering
  (decisions with generation when reloads are present, live-path lines,
  `Adapter:`/`Pump:`/`Segments:`/`Simulated kernel:`/`Verdict shim:` lines)
  and pretty `--json` output in Python key order; pump ring stats report the
  Python userspace-only `entries_produced` (fill/tx) and `entries_consumed`
  (rx/completion) counters
- `blood/xdpadapter_telemetry.blood`: `xdp_adapter_metrics` with the 61
  `firebreak_xdp_adapter_*` specs/samples (`engine` label) matching
  `firebreak.telemetry.xdp_adapter_metrics(include_build_info=False)`; wired
  into `--prometheus`, `--dashboard`, `--otlp-file` and `--serve`
- `blood/main.blood`: `xdp-adapter` usage line and dispatch
- `--engine gpu` and `--verdict-program` return exit code 2 with explicit
  "not available in the Blood port yet" errors; the adapter verdict-program
  path remains a follow-up (the model path is ported in `xdpreload.blood`)

Parity verification:

- `tests/test_blood_xdp_adapter_cli.py`: 49 cases comparing stdout, stderr and
  exit codes against `python -m firebreak xdp-adapter` (text, `--json`
  normalized for `umem_addr`, reloads, verdict shim, segmented frames, long
  replay, error cases, `--prometheus`/`--dashboard`/`--otlp-file` exports with
  timestamp normalization)
- `tests/test_blood_serve.py`: `xdp-adapter` added to the `--serve` CLI matrix
  (endpoint line, `/metrics`, `/`, `/dashboard`, `/healthz`, 404/405/HEAD and
  `--serve-seconds` parity)
- `blood check`, `blood test`, `blood lint` and `blood build firebreak.main`
  pass

## Phase 4ak: `firebreak gpu-bench` batch-size sweep report (done)

- `blood/gpubench.blood` ports `firebreak.gpubench` and the `firebreak gpu-bench`
  CLI on top of the `gpu.blood` kernel model:
  - `GpuBenchSummary` / `GpuPassResult` / `GpuSweepResult` /
    `GpuBenchmarkResult` / `GpuBenchThroughput` / `GpuBenchUnavailable` models
    and `gpubench_parse_batch_sizes` (comma list, `repr`-style error messages),
    `gpubench_split_batches` (consecutive frame ranges, no frame byte copies)
  - `benchmark_gpu_classify`: parameter validation in the Python order, GPU
    identity requirement (`GpuBenchUnavailable` -> exit 2), pcap frame / CPU
    replay summary load, one simulated rule-table upload (`rules * 96` bytes),
    per-sweep warmup and timed passes; every pass is checked against
    `run_cpu_replay`'s `Classifier.summary()` (`CounterMismatch` aborts)
  - per pass: `pack` (padded frame matrix via new `gpu_pack_frame_range`),
    `h2d` (packed matrix/length upload), `kernel` (`gpu_classify_packed`),
    `d2h` (verdict arrays copied back), `host` residual clamped at 0 and
    `total` wall time, with the Python transfer byte accounting
    (`upload = count * width + count * 4`, `download = count * 35` per batch)
  - `gpubench_timing_stats` (pack/h2d/kernel/d2h/host/transfer/total),
    `gpubench_sweep_throughput`, `gpubench_sweep_transfer_fraction`,
    `gpubench_sweep_kernel_fraction`, `gpubench_best_batch_size` (first wins
    ties) and `gpubench_summary_matches`
  - `format_gpu_bench_text` and `gpu_bench_result_to_json`: Python-identical
    layout, `%.3f ms` / `%.0f packets/s` / `%.0f ns/packet` / `%.1f%%`
    formatting, two-space `indent=2` JSON key order, trailing newline
  - `firebreak gpu-bench --rules RULES.yaml [--batch-sizes N,N,...]
    [--threads N] [--repeat N] [--warmup N] [--json] PCAPFILE` (defaults
    256,1024,4096 / 256 / 3 / 1; `-r` alias; argparse-style errors exit 2;
    unreadable rules/pcap exit 1; invalid rules/pcap exit 2; missing GPU exits 2)
- Known scope differences: the kernels execute as the deterministic Blood host
  model instead of launching Numba CUDA, so stage timings are live host-model
  measurements (not GPU kernel timings) and `best_batch_size` / timing-derived
  fields are validated by invariants, not byte-compared; deterministic fields
  (packets, counters, batches per run, transfer bytes, rule upload bytes) match
  the Python CUDA reference exactly. The `environment` block records the Blood
  runtime (`firebreak_version`, `runtime`, `os`, `gpu`) like `firebreak bench`,
  and Python's `int()` permissiveness for batch sizes (`1_0`, >u64) is rejected
  like the other Blood integer flags.
- Parity verification:
  - `blood/parity/make_gpu_bench_fixtures.py` builds a fixed-timing synthetic
    result and writes `blood/gpubench_fixture_tests.blood` asserting exact
    `format_gpu_bench_text` and `gpu_bench_result_to_json` output from the
    Python oracle (two sweeps, two runs each)
  - `blood/gpubench_tests.blood` covers batch-size parsing errors, batch
    splitting, timing stats, throughput/fractions, best batch size, summary
    matching, zero-duration sweeps and `unknown`/`None` labels
  - `tests/test_blood_gpu_bench.py` compares text and `--json` output against
    `python -m firebreak gpu-bench` on the RTX 3090 (deterministic fields,
    line/format layout, timing invariants, transfer byte accounting),
    `firebreak.benchsuite` report loading, the empty-pcap case and all
    argument/file error exit codes
- `blood check`, `blood test` (569 tests), `blood lint` and
  `blood build firebreak.main` pass

## Next Blood slices

1. `stream-scan --engine gpu` and the GPU stream path (`scan --engine gpu` landed in Phase 4ai)
2. `ingest --engine gpu`
3. Executor models and the GPU batch path (`live-apply --engine gpu`, `bench`)
4. Remaining pump/executor/replay CLIs and the `xdp-adapter --verdict-program` adapter wiring
Until parity is reached the Python tests and benchmarks remain the source of truth for the README.
