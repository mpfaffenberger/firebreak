# Rule packs and examples (Phase 5)

Rule packs bundle a named set of firewall rules with the payload signatures
that go with them. Phase 5's first item adds the pack format, a validating
loader (`firebreak.rulepacks`), the `firebreak rulepack` CLI, and two example
packs under `examples/rulepacks/`.

## Pack layout

A rule pack is a directory with a `pack.yaml` manifest (or `pack.yml`) and the
files the manifest points at:

```
examples/rulepacks/web-baseline/
  pack.yaml
  rules.yaml
  signatures.yaml
```

## Manifest format

The manifest is a YAML mapping parsed with `yaml.safe_load`.

| Key | Required | Type | Meaning |
| --- | --- | --- | --- |
| `version` | no | integer | Pack format version. Must be `1` if present. |
| `name` | yes | string | Unique pack name: lowercase letters, digits, `.`, `_`, `-`, starting with a letter or digit. |
| `description` | no | string | Free-form description. Default empty string. |
| `rules` | one of two | string | Path relative to the pack directory of a rule-format YAML file. |
| `signatures` | one of two | string | Path relative to the pack directory of a signature YAML file. |

At least one of `rules` or `signatures` is required. Unknown keys are
rejected. Paths must be relative to the pack directory, must not contain `..`,
and must resolve inside the pack directory (symlinks included). The referenced
files are loaded and validated with the regular rule and signature loaders, so
[rule-format.md](rule-format.md) and [signatures.md](signatures.md) apply
unchanged; any error is reported as a `RulePackError` naming the manifest.

## Discovery and validation

- `load_rule_pack(dir)` loads and validates one pack directory. A missing
  directory raises `FileNotFoundError`; a missing manifest or any invalid
  content raises `RulePackError`.
- `pack_directories(root)` lists immediate subdirectories of `root` that
  contain a `pack.yaml`/`pack.yml` manifest (other entries are ignored).
- `discover_rule_packs(root)` loads every pack in a directory; duplicate pack
  names are an error.
- `find_rule_pack(root, name)` returns one pack by name and lists the available
  names when it is unknown.
- `validate_rule_packs(root)` loads every candidate and collects a
  `RulePackValidation` per directory instead of stopping at the first failure,
  including duplicate names.
- `rule_pack_to_dict(pack)` returns the JSON-serializable summary used by the
  CLI: name, version, description, path, referenced file names, rule and
  signature counts, default action, and the rule and signature summaries.

## CLI

```
firebreak rulepack list [--packs DIR] [--json]
firebreak rulepack show NAME [--packs DIR] [--json]
firebreak rulepack validate [--packs DIR] [--json]
```

`--packs` defaults to `examples/rulepacks` relative to the working directory.
`list` prints one line per pack; `show` prints the manifest details with the
rule and signature names; `validate` validates every candidate pack and
reports all errors. With `--json`, `list` emits `{"packs_dir", "count",
"packs": [...]}`, `show` emits a single pack summary, and `validate` emits
`{"packs_dir", "valid", "validated", "packs": [...]}`.

Exit codes: `0` success, `1` unreadable or missing packs directory, `2`
invalid pack, unknown pack name, or usage error. Error messages go to stderr;
a failing validation prints one `error:` line per invalid pack and returns
`2` without JSON output.

Example output:

```
Rule packs: examples/rulepacks (2 found)
  dns-guard v1: 3 rules, 2 signatures - Allow DNS queries and answers, log DNS over TCP, and flag DNS abuse patterns.
  web-baseline v1: 3 rules, 3 signatures - Allow HTTP/HTTPS web traffic, log ICMP, and flag common web exploits.
```

## Example packs

- `web-baseline` - accepts TCP/80 and TCP/443, logs ICMP, and flags cleartext
  HTTP requests, `UNION SELECT` in HTTP payloads, and `../` traversal
  sequences.
- `dns-guard` - accepts UDP/53 queries and answers, logs DNS over TCP, and
  flags 40+ character DNS labels and DNS CHAOS `version.bind` queries.

The example packs are loaded and replayed by `tests/test_rulepacks.py`.

## Scope and next steps

- Packs are pure data plus a manifest; there is no pack registry, dependency
  resolution, or remote fetch.
- GPU paths consume the loaded `RuleSet` exactly like a standalone rules file
  (`firebreak pcap`/`scan` take the file paths shown by `rulepack show`).
