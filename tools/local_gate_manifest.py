#!/usr/bin/env python3
"""Validate and audit the W1TN3SS local-gate manifest without running gates.

Mapped means that an exact, pinned argv and explicit success predicate are
declared. It never means that the invocation ran or passed. Missing tools,
inputs, secrets, providers, and control families remain typed blockers; they
are never converted to skips or success.
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import sys
import tomllib
from pathlib import Path
from typing import Any


CATEGORIES = {
    "coverage",
    "format",
    "fuzz",
    "integration",
    "lint",
    "mutation",
    "provenance",
    "race",
    "release",
    "reproducibility",
    "sbom",
    "security",
    "signing",
    "static",
    "unit",
}
LOCAL_STATES = {"mapped", "blocked"}
REQUIREMENTS = {"always", "release"}
AVAILABILITY_POLICIES = {"block"}
BLOCKER_KINDS = {
    "configuration",
    "execution_policy",
    "input",
    "provider",
    "secret_provider",
    "target",
    "tool_pin",
    "toolchain_pin",
}
STDOUT_PREDICATES = {"any", "empty"}
STDOUT_OBSERVATION_KEYS = {"unique_line_count", "contains_exact", "forbidden_prefixes"}
ID_PATTERN = re.compile(r"^[a-z][a-z0-9-]*\.[a-z][a-z0-9-]*$")
EXACT_VERSION_PATTERN = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(?:[.-][0-9A-Za-z-]+)*$")
PLACEHOLDER_PATTERN = re.compile(r"(?:\$\{[^}]+\}|\$[A-Za-z_][A-Za-z0-9_]*|\{\{[^}]+\}\}|<[^>]+>)")
CANONICAL_REPOSITORY = "46b-ETYKiAL/W1TN3SS"
CANONICAL_SOURCE_URI = f"github.com/{CANONICAL_REPOSITORY}"


class ManifestError(ValueError):
    """Raised when a manifest violates the closed local-gate contract."""


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise ManifestError(message)


def load_manifest(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ManifestError(f"cannot read manifest {path}: {exc}") from exc
    _require(isinstance(value, dict), "manifest root must be an object")
    return value


def _validate_blockers(gate_id: str, blockers: Any) -> None:
    _require(isinstance(blockers, list) and blockers, f"{gate_id}: blocked gate needs typed blocked_on entries")
    subjects: set[tuple[str, str]] = set()
    for index, blocker in enumerate(blockers):
        label = f"{gate_id}.blocked_on[{index}]"
        _require(isinstance(blocker, dict), f"{label} must be an object")
        kind = blocker.get("kind")
        subject = blocker.get("subject")
        _require(kind in BLOCKER_KINDS, f"{label}.kind is invalid")
        _require(isinstance(subject, str) and subject, f"{label}.subject must be a non-empty string")
        _require((kind, subject) not in subjects, f"{gate_id}: duplicate typed blocker {kind}:{subject}")
        subjects.add((kind, subject))


def _validate_success(gate_id: str, success: Any) -> None:
    _require(isinstance(success, dict), f"{gate_id}: mapped gate needs a success predicate")
    exit_codes = success.get("exit_codes")
    _require(isinstance(exit_codes, list) and exit_codes, f"{gate_id}: success.exit_codes must be non-empty")
    _require(
        all(isinstance(code, int) and not isinstance(code, bool) for code in exit_codes),
        f"{gate_id}: success.exit_codes must be integers",
    )
    _require(exit_codes == [0], f"{gate_id}: schema 2 success.exit_codes must be exactly [0]")
    stdout = success.get("stdout", "any")
    if isinstance(stdout, str):
        _require(stdout in STDOUT_PREDICATES, f"{gate_id}: invalid success.stdout predicate")
        return

    _require(isinstance(stdout, dict) and stdout, f"{gate_id}: invalid success.stdout predicate")
    unknown = sorted(set(stdout) - STDOUT_OBSERVATION_KEYS)
    _require(not unknown, f"{gate_id}: unknown success.stdout observations: {', '.join(unknown)}")
    unique_line_count = stdout.get("unique_line_count")
    if unique_line_count is not None:
        _require(
            isinstance(unique_line_count, int) and not isinstance(unique_line_count, bool) and unique_line_count >= 0,
            f"{gate_id}: success.stdout.unique_line_count must be a non-negative integer",
        )
    for key in ("contains_exact", "forbidden_prefixes"):
        values = stdout.get(key, [])
        _require(isinstance(values, list), f"{gate_id}: success.stdout.{key} must be an array")
        _require(
            all(isinstance(value, str) and value for value in values),
            f"{gate_id}: success.stdout.{key} entries must be non-empty strings",
        )
        _require(len(values) == len(set(values)), f"{gate_id}: success.stdout.{key} contains duplicates")
    _require(
        unique_line_count is not None or stdout.get("contains_exact") or stdout.get("forbidden_prefixes"),
        f"{gate_id}: success.stdout observations must be non-empty",
    )


def validate_toolchain_file(manifest: dict[str, Any], manifest_path: Path) -> None:
    """Bind the repository toolchain file to the manifest's default Cargo pin."""

    validate_manifest(manifest)
    toolchain_path = manifest_path.resolve().parents[1] / "rust-toolchain.toml"
    try:
        value = tomllib.loads(toolchain_path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise ManifestError(f"cannot read toolchain pin {toolchain_path}: {exc}") from exc
    toolchain = value.get("toolchain")
    _require(isinstance(toolchain, dict), "rust-toolchain.toml needs a [toolchain] table")
    expected = manifest["tool_pins"]["cargo"]
    _require(toolchain.get("channel") == expected, f"rust-toolchain.toml channel must be {expected}")
    components = toolchain.get("components")
    _require(isinstance(components, list), "rust-toolchain.toml components must be an array")
    _require(set(components) == {"clippy", "rustfmt"}, "rust-toolchain.toml must pin exactly clippy and rustfmt")


def validate_manifest(manifest: dict[str, Any]) -> dict[str, dict[str, Any]]:
    _require(manifest.get("schema_version") == 2, "schema_version must be 2")

    repository = manifest.get("repository")
    _require(isinstance(repository, dict), "repository must be an object")
    _require(repository.get("slug") == CANONICAL_REPOSITORY, f"repository.slug must be {CANONICAL_REPOSITORY}")
    _require(repository.get("local_authority") == "route-arbiter", "local_authority must be route-arbiter")
    _require(repository.get("hosted_workflows_are_authoritative") is False, "hosted workflows must not be authoritative")

    pins = manifest.get("tool_pins")
    _require(isinstance(pins, dict) and pins, "tool_pins must be a non-empty object")
    for tool, version in pins.items():
        _require(isinstance(tool, str) and tool, "tool pin names must be non-empty strings")
        _require(
            isinstance(version, str) and EXACT_VERSION_PATTERN.fullmatch(version) is not None,
            f"tool pin {tool!r} must be one exact version",
        )

    gates = manifest.get("gates")
    _require(isinstance(gates, list) and gates, "gates must be a non-empty array")
    by_id: dict[str, dict[str, Any]] = {}
    observed_categories: set[str] = set()
    mapped_commands: dict[tuple[str, ...], str] = {}

    for index, gate in enumerate(gates):
        label = f"gates[{index}]"
        _require(isinstance(gate, dict), f"{label} must be an object")
        gate_id = gate.get("id")
        _require(isinstance(gate_id, str) and ID_PATTERN.fullmatch(gate_id) is not None, f"{label}.id is invalid")
        _require(gate_id not in by_id, f"duplicate gate id: {gate_id}")

        category = gate.get("category")
        _require(category in CATEGORIES, f"{gate_id}: unknown category {category!r}")
        observes = gate.get("observes", [])
        _require(isinstance(observes, list), f"{gate_id}: observes must be a category array")
        _require(all(item in CATEGORIES for item in observes), f"{gate_id}: observes contains an unknown category")
        _require(category not in observes, f"{gate_id}: observes repeats its primary category")
        _require(len(observes) == len(set(observes)), f"{gate_id}: observes contains duplicates")
        _require(gate.get("requirement") in REQUIREMENTS, f"{gate_id}: invalid requirement")
        _require(gate.get("local_state") in LOCAL_STATES, f"{gate_id}: invalid local_state")
        _require(gate.get("availability_policy") in AVAILABILITY_POLICIES, f"{gate_id}: availability must fail closed")

        hosted = gate.get("hosted_equivalent")
        _require(
            isinstance(hosted, list) and all(isinstance(item, str) for item in hosted),
            f"{gate_id}: hosted_equivalent must be a string array",
        )

        argv = gate.get("argv")
        provider = gate.get("provider")
        if gate["local_state"] == "mapped":
            _require(isinstance(argv, list) and argv, f"{gate_id}: mapped argv must be a non-empty token array")
            _require(all(isinstance(token, str) and token for token in argv), f"{gate_id}: argv tokens must be non-empty strings")
            _require(
                all(PLACEHOLDER_PATTERN.search(token) is None for token in argv),
                f"{gate_id}: mapped argv contains an unresolved placeholder",
            )
            tool = gate.get("tool")
            _require(isinstance(tool, str) and tool in pins, f"{gate_id}: mapped tool must have an exact central pin")
            _require(gate.get("version") == pins[tool], f"{gate_id}: version must match tool_pins[{tool!r}]")
            if tool.startswith("cargo-msrv-"):
                _require(
                    argv[:2] == ["cargo", f"+{pins[tool]}"],
                    f"{gate_id}: MSRV gate must select the centrally pinned Cargo toolchain",
                )
            probes = gate.get("availability_probes", [tool])
            _require(isinstance(probes, list) and probes, f"{gate_id}: availability_probes must be a non-empty array")
            _require(all(isinstance(probe, str) and probe for probe in probes), f"{gate_id}: availability probes must be non-empty strings")
            unpinned_probes = sorted(set(probes) - pins.keys())
            _require(not unpinned_probes, f"{gate_id}: availability probes lack exact pins: {', '.join(unpinned_probes)}")
            _validate_success(gate_id, gate.get("success"))
            _require("blocked_on" not in gate, f"{gate_id}: mapped gate cannot declare blockers")
            _require("block_reason" not in gate, f"{gate_id}: mapped gate cannot declare a block reason")
            _require("provider" not in gate, f"{gate_id}: mapped gate cannot declare an unresolved provider")
            argv_key = tuple(argv)
            _require(argv_key not in mapped_commands, f"{gate_id}: duplicates mapped execution from {mapped_commands.get(argv_key)}")
            mapped_commands[argv_key] = gate_id
        else:
            _require(isinstance(provider, str) and provider, f"{gate_id}: blocked gate needs a provider subject")
            _require(argv is None, f"{gate_id}: blocked gate must not pretend unresolved argv is executable")
            _require("tool" not in gate and "version" not in gate, f"{gate_id}: blocked tools belong in typed blocked_on entries")
            _require(
                isinstance(gate.get("block_reason"), str) and gate["block_reason"],
                f"{gate_id}: blocked gate needs block_reason",
            )
            _validate_blockers(gate_id, gate.get("blocked_on"))

        if gate_id == "provenance.verify-slsa":
            _require(gate.get("source_uri") == CANONICAL_SOURCE_URI, f"{gate_id}: source_uri must be {CANONICAL_SOURCE_URI}")

        observed_categories.add(category)
        observed_categories.update(observes)
        by_id[gate_id] = gate

    missing_categories = sorted(CATEGORIES - observed_categories)
    _require(not missing_categories, f"manifest does not map categories: {', '.join(missing_categories)}")

    profiles = manifest.get("profiles")
    _require(isinstance(profiles, dict) and profiles, "profiles must be a non-empty object")
    for profile_name, gate_ids in profiles.items():
        _require(isinstance(profile_name, str) and profile_name, "profile names must be non-empty strings")
        _require(isinstance(gate_ids, list) and gate_ids, f"profile {profile_name!r} must be a non-empty array")
        _require(all(isinstance(gate_id, str) for gate_id in gate_ids), f"profile {profile_name!r} gate ids must be strings")
        _require(len(gate_ids) == len(set(gate_ids)), f"profile {profile_name!r} has duplicate gate ids")
        unknown = sorted(set(gate_ids) - by_id.keys())
        _require(not unknown, f"profile {profile_name!r} references unknown gates: {', '.join(unknown)}")

    release_ids = profiles.get("release")
    _require(isinstance(release_ids, list), "release profile is required")
    release_categories: set[str] = set()
    for gate_id in release_ids:
        release_categories.add(by_id[gate_id]["category"])
        release_categories.update(by_id[gate_id].get("observes", []))
    missing_release = sorted(CATEGORIES - release_categories)
    _require(not missing_release, f"release profile omits categories: {', '.join(missing_release)}")
    return by_id


def profile_report(manifest: dict[str, Any], by_id: dict[str, dict[str, Any]], profile: str, probe: bool) -> tuple[dict[str, Any], int]:
    gate_ids = manifest["profiles"].get(profile)
    if gate_ids is None:
        raise ManifestError(f"unknown profile: {profile}")

    results: list[dict[str, str]] = []
    blocking = 0
    for gate_id in gate_ids:
        gate = by_id[gate_id]
        outcome = "mapped-not-run"
        reason = "exact pinned invocation and success predicate declared; execution evidence is still required"
        if gate["local_state"] == "blocked":
            outcome = "blocked"
            reason = gate["block_reason"]
            blocking += 1
        elif probe:
            executables = gate.get("availability_probes", [gate["tool"]])
            unavailable = [executable for executable in executables if shutil.which(executable) is None]
            if unavailable:
                outcome = "unavailable"
                reason = f"required executable(s) not found on PATH: {', '.join(unavailable)}"
                blocking += 1
            else:
                outcome = "available-not-run"
                reason = f"required executable(s) found: {', '.join(executables)}"
        results.append({"id": gate_id, "outcome": outcome, "reason": reason})

    report = {
        "profile": profile,
        "probe": probe,
        "executed": False,
        "blocking_count": blocking,
        "results": results,
    }
    return report, 2 if blocking else 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true", help="validate structure only")
    mode.add_argument("--check-toolchain", action="store_true", help="validate the repository toolchain pin")
    mode.add_argument("--profile", metavar="NAME", help="report declared blockers without probing tools")
    mode.add_argument("--probe", metavar="NAME", help="report blockers and required executable availability")
    parser.add_argument("manifest", nargs="?", type=Path, default=Path("ci/local-gates.json"))
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        manifest = load_manifest(args.manifest)
        by_id = validate_manifest(manifest)
        if args.check:
            print(json.dumps({"valid": True, "gate_count": len(by_id), "executed": False}, sort_keys=True))
            return 0
        if args.check_toolchain:
            validate_toolchain_file(manifest, args.manifest)
            print(json.dumps({"valid": True, "toolchain": manifest["tool_pins"]["cargo"], "executed": False}, sort_keys=True))
            return 0
        profile = args.profile if args.profile is not None else args.probe
        report, return_code = profile_report(manifest, by_id, profile, probe=args.probe is not None)
        print(json.dumps(report, indent=2, sort_keys=True))
        return return_code
    except ManifestError as exc:
        print(json.dumps({"valid": False, "error": str(exc), "executed": False}, sort_keys=True), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
