"""Rule packs: named bundles of rules and signatures (Phase 5).

A rule pack is a directory containing a ``pack.yaml`` manifest plus the rules
and/or signature files it references.  See docs/rule-packs.md for the manifest
format, validation rules and CLI behavior.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

import yaml

from .rules import RuleError, RuleSet, load_rules_file
from .signatures import SignatureError, SignatureSet, load_signatures_file

MANIFEST_NAME = "pack.yaml"
MANIFEST_NAMES = ("pack.yaml", "pack.yml")
TOP_LEVEL_KEYS = {"version", "name", "description", "rules", "signatures"}

_PACK_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]*$")


class RulePackError(ValueError):
    """Raised when a rule pack manifest or one of its files is invalid."""


@dataclass(frozen=True)
class RulePack:
    """A validated rule pack loaded from a pack directory."""

    name: str
    version: int
    description: str
    path: Path
    rules_file: str | None = None
    signatures_file: str | None = None
    ruleset: RuleSet | None = None
    signatures: SignatureSet | None = None

    @property
    def rule_count(self) -> int:
        return len(self.ruleset.rules) if self.ruleset is not None else 0

    @property
    def signature_count(self) -> int:
        return len(self.signatures.signatures) if self.signatures is not None else 0

    @property
    def default_action(self) -> str | None:
        return self.ruleset.default_action if self.ruleset is not None else None


@dataclass(frozen=True)
class RulePackValidation:
    """Result of validating one candidate pack directory."""

    path: Path
    name: str | None
    pack: RulePack | None
    error: str | None

    @property
    def valid(self) -> bool:
        return self.error is None


def _manifest_path(pack_dir: Path) -> Path:
    if not pack_dir.exists():
        raise FileNotFoundError(f"rule pack directory not found: {pack_dir}")
    if not pack_dir.is_dir():
        raise RulePackError(f"{pack_dir}: rule pack path is not a directory")
    for name in MANIFEST_NAMES:
        candidate = pack_dir / name
        if candidate.is_file():
            return candidate
    raise RulePackError(f"{pack_dir}: missing pack.yaml manifest")


def _parse_manifest_text(
    text: str, source: str
) -> tuple[str, int, str, str | None, str | None]:
    try:
        document = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise RulePackError(f"{source}: invalid YAML: {exc}") from exc
    if not isinstance(document, Mapping):
        raise RulePackError(f"{source}: top level must be a mapping")
    unknown = sorted(set(document) - TOP_LEVEL_KEYS)
    if unknown:
        raise RulePackError(
            f"{source}: unknown top-level key(s): {', '.join(unknown)}"
        )

    version = document.get("version", 1)
    if isinstance(version, bool) or not isinstance(version, int) or version != 1:
        raise RulePackError(
            f"{source}: unsupported rule pack version {version!r} (expected 1)"
        )

    if "name" not in document:
        raise RulePackError(f"{source}: missing required top-level key 'name'")
    name = document["name"]
    if not isinstance(name, str) or not name.strip():
        raise RulePackError(
            f"{source}: name must be a non-empty string, got {name!r}"
        )
    name = name.strip()
    if not _PACK_NAME_RE.match(name):
        raise RulePackError(
            f"{source}: name {name!r} must contain only lowercase letters, "
            "digits, '.', '_' or '-'"
        )

    description = document.get("description", "")
    if not isinstance(description, str):
        raise RulePackError(
            f"{source}: description must be a string, got {description!r}"
        )

    rules = document.get("rules")
    signatures = document.get("signatures")
    for field, value in (("rules", rules), ("signatures", signatures)):
        if value is not None and (
            not isinstance(value, str) or not value.strip()
        ):
            raise RulePackError(
                f"{source}: {field} must be a non-empty relative path string, "
                f"got {value!r}"
            )
    if rules is None and signatures is None:
        raise RulePackError(
            f"{source}: at least one of 'rules' or 'signatures' is required"
        )
    return name, version, description.strip(), rules, signatures


def _resolve_pack_file(
    root: Path, value: str, field: str, source: str
) -> tuple[Path, str]:
    relative = Path(value.strip())
    if relative.is_absolute() or relative.anchor or relative.drive:
        raise RulePackError(
            f"{source}: {field} path {value!r} must be relative to the pack directory"
        )
    if any(part == ".." for part in relative.parts):
        raise RulePackError(
            f"{source}: {field} path {value!r} must not contain '..'"
        )
    resolved = (root / relative).resolve()
    if resolved == root or not resolved.is_relative_to(root):
        raise RulePackError(
            f"{source}: {field} path {value!r} escapes the pack directory"
        )
    return resolved, relative.as_posix()


def load_rule_pack(pack_dir: str | os.PathLike[str]) -> RulePack:
    """Load and validate one rule pack directory."""
    directory = Path(pack_dir)
    manifest = _manifest_path(directory)
    try:
        text = manifest.read_text(encoding="utf-8")
    except OSError as exc:
        raise RulePackError(f"{manifest}: cannot read manifest: {exc}") from exc
    source = str(manifest)
    name, version, description, rules_value, signatures_value = _parse_manifest_text(
        text, source
    )
    root = directory.resolve()

    rules_file: str | None = None
    ruleset: RuleSet | None = None
    if rules_value is not None:
        rules_abs, rules_file = _resolve_pack_file(root, rules_value, "rules", source)
        try:
            ruleset = load_rules_file(rules_abs)
        except RuleError as exc:
            raise RulePackError(f"{source}: invalid rules file: {exc}") from exc
        except OSError as exc:
            raise RulePackError(
                f"{source}: cannot read rules file {rules_file!r}: {exc}"
            ) from exc

    signatures_file: str | None = None
    signatures: SignatureSet | None = None
    if signatures_value is not None:
        signatures_abs, signatures_file = _resolve_pack_file(
            root, signatures_value, "signatures", source
        )
        try:
            signatures = load_signatures_file(signatures_abs)
        except SignatureError as exc:
            raise RulePackError(
                f"{source}: invalid signatures file: {exc}"
            ) from exc
        except OSError as exc:
            raise RulePackError(
                f"{source}: cannot read signatures file {signatures_file!r}: {exc}"
            ) from exc

    return RulePack(
        name=name,
        version=version,
        description=description,
        path=directory,
        rules_file=rules_file,
        signatures_file=signatures_file,
        ruleset=ruleset,
        signatures=signatures,
    )


def pack_directories(packs_dir: str | os.PathLike[str]) -> tuple[Path, ...]:
    """Return pack subdirectories of ``packs_dir`` that contain a manifest."""
    root = Path(packs_dir)
    if not root.exists():
        raise FileNotFoundError(f"rule packs directory not found: {root}")
    if not root.is_dir():
        raise RulePackError(f"{root}: rule packs path is not a directory")
    directories = [
        entry
        for entry in sorted(root.iterdir(), key=lambda item: item.name)
        if entry.is_dir()
        and any((entry / name).is_file() for name in MANIFEST_NAMES)
    ]
    return tuple(directories)


def discover_rule_packs(packs_dir: str | os.PathLike[str]) -> tuple[RulePack, ...]:
    """Load every rule pack in ``packs_dir``; duplicate names are an error."""
    packs: list[RulePack] = []
    seen: dict[str, Path] = {}
    for directory in pack_directories(packs_dir):
        pack = load_rule_pack(directory)
        if pack.name in seen:
            raise RulePackError(
                f"{directory}: duplicate rule pack name {pack.name!r} "
                f"(already defined by {seen[pack.name]})"
            )
        seen[pack.name] = directory
        packs.append(pack)
    return tuple(packs)


def find_rule_pack(packs_dir: str | os.PathLike[str], name: str) -> RulePack:
    """Return the rule pack named ``name`` from ``packs_dir``."""
    packs = discover_rule_packs(packs_dir)
    for pack in packs:
        if pack.name == name:
            return pack
    available = ", ".join(pack.name for pack in packs) or "none"
    raise RulePackError(
        f"unknown rule pack {name!r} in {Path(packs_dir)} (available: {available})"
    )


def validate_rule_packs(
    packs_dir: str | os.PathLike[str],
) -> tuple[RulePackValidation, ...]:
    """Validate every candidate pack directory, collecting all errors."""
    results: list[RulePackValidation] = []
    seen: dict[str, Path] = {}
    for directory in pack_directories(packs_dir):
        try:
            pack = load_rule_pack(directory)
        except (RulePackError, OSError) as exc:
            results.append(RulePackValidation(directory, None, None, str(exc)))
            continue
        if pack.name in seen:
            error = (
                f"{directory}: duplicate rule pack name {pack.name!r} "
                f"(already defined by {seen[pack.name]})"
            )
            results.append(RulePackValidation(directory, pack.name, None, error))
            continue
        seen[pack.name] = directory
        results.append(RulePackValidation(directory, pack.name, pack, None))
    return tuple(results)


def rule_pack_to_dict(pack: RulePack) -> dict[str, Any]:
    """Return a JSON-serializable summary of a rule pack."""
    rules = pack.ruleset.rules if pack.ruleset is not None else ()
    signatures = (
        pack.signatures.signatures if pack.signatures is not None else ()
    )
    return {
        "name": pack.name,
        "version": pack.version,
        "description": pack.description,
        "path": str(pack.path),
        "rules_file": pack.rules_file,
        "signatures_file": pack.signatures_file,
        "rule_count": pack.rule_count,
        "signature_count": pack.signature_count,
        "default_action": pack.default_action,
        "rules": [
            {"name": rule.name, "action": rule.action} for rule in rules
        ],
        "signatures": [
            {
                "name": signature.name,
                "kind": signature.kind,
                "severity": signature.severity,
            }
            for signature in signatures
        ],
    }
