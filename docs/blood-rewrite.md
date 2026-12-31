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
- `firebreak pcap --rules RULES.yaml PCAPFILE` text output (`main.blood`) matching `firebreak pcap` text mode

Parity verification:

- `fixtures/rules.yaml` + `fixtures/sample-us.pcap` (18 packets) and `fixtures/sample-ns-be.pcap` (big-endian nanosecond pcap) produce byte-identical text output (LF-normalized) from the Blood binary and `python -m firebreak pcap`
- The same check passes against `examples/rulepacks/dns-guard` and `examples/rulepacks/web-baseline`
- `tests/test_blood_port.py` automates the differential run and runs `blood check`/`test`/`lint`; it skips when Blood is not installed
- The Blood package has pure in-memory tests (`*_tests.blood`) covering rule parsing/validation, CIDR/port/protocol/flag semantics, first-match order, counters, pcap byte order/timestamps, malformed frames, unparsed packets, and the golden fixtures

Known scope differences for this slice (all deliberate):

- only the `pcap` subcommand and text output are ported; `--json`, `--reload` and the other CLI commands are follow-ups
- pcapng and non-Ethernet link types remain unsupported, as in Python
- rule-validation error wording and `--help` text differ from Python's argparse/loader messages, while exit codes (1 for I/O, 2 for usage/format errors) match
- YAML parsing uses Blood's YAML 1.2 package; PyYAML's YAML 1.1 booleans (`yes`/`no`/`on`/`off`) are not treated as booleans, so those quoted-as-bare strings are accepted where Python would reject them as non-strings

## Next Blood slices

1. `pcap --json` output and `--reload` reload/rollback semantics
2. Payload capture and signature scanner parity (`firebreak.signatures`, `firebreak.scanner`)
3. Flow table / conntrack, TCP state machine and NAT
4. Live-path/executor models and the GPU batch path (`gpu-parse`, `gpu-classify`, `bench`)

Until parity is reached the Python tests and benchmarks remain the source of truth for the README.
