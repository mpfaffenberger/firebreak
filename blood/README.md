# Firebreak in Blood

This directory is the Blood rewrite of Firebreak. The Python implementation at the
repo root remains the differential reference (oracle) until parity is reached.

Blood is early pre-alpha: <https://blood-lang.org> / <https://github.com/anomalyco/blood>.
The package is locked to the Blood `v0.0.28` toolchain and `yaml` package (`package.lock`).

## Layout

- `package.blood` - package `firebreak_blood`, entry `firebreak.cli.main`, `yaml` dependency.
- `src/firebreak/rules.blood` - rule model, YAML parsing and validation (`firebreak.rules`).
- `src/firebreak/packet.blood` - Ethernet/VLAN/IPv4/TCP/UDP header parser (`firebreak.packet`).
- `src/firebreak/pcap.blood` - classic pcap reader, LE/BE, micro/nanosecond (`firebreak.pcap`).
- `src/firebreak/classifier.blood` - first-match CPU classifier and counters (`firebreak.classifier`).
- `src/firebreak/cli.blood` - `firebreak pcap --rules/-r FILE [--json] PCAP` CLI (`firebreak.cli`).
- `src/firebreak/testgen.blood` and `src/firebreak/*_tests.blood` - tests and frame/pcap builders.
- `parity/check_parity.py` - differential check against the Python reference CLI.

## Commands (run from `blood/`)

```sh
blood check
blood test
blood lint
blood build firebreak.cli.main -o firebreak-blood.exe
```

Differential parity check (after building; run from the repo root):

```sh
python blood/parity/check_parity.py --blood blood/firebreak-blood.exe
```

See [docs/blood-port.md](../docs/blood-port.md) for the ported surface, parity
results and known gaps.
