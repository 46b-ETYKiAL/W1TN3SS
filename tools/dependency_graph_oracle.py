#!/usr/bin/env python3
"""Verify runner-invariant, exact dependency identities for platform graphs."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
from typing import Any, Iterable, Mapping, Sequence


ROOT = Path(__file__).resolve().parents[1]
PACKAGE = "itasha-report-core"
EXPECTED_CARGO_RELEASE = "1.98.0"
EXPECTED_CARGO_COMMIT = "797e8a9bca276c1c9f9f738d2a20f484fa4eea9d"
CARGO_COLOR_ARGS = ("--color", "never")
TREE_PACKAGE_RE = re.compile(
    r"^(?P<name>[A-Za-z0-9_-]+) v(?P<version>\S+)"
    r"(?: \([^()\r\n]*\))*$"
)


class OracleError(RuntimeError):
    """The graph could not be proven to match its reviewed baseline."""


@dataclass(frozen=True)
class Baseline:
    count: int
    sha256: str
    required: tuple[tuple[str, str, bool], ...]
    forbidden_name_prefixes: tuple[str, ...]


# Hash input is the sorted, LF-terminated set of source-aware identities emitted
# by canonical_identity(). A count plus this digest detects every package-set
# change without committing host-specific cargo-tree rendering.
BASELINES = {
    "aarch64-apple-darwin": Baseline(
        count=209,
        sha256="497f6965aa1e82921eaa76103a1768dd8c663ebf7cbc4f79bb79708be81c7da4",
        required=(("objc2-app-kit", "0.3.2", False),),
        forbidden_name_prefixes=("jni",),
    ),
    "aarch64-linux-android": Baseline(
        count=213,
        sha256="81ab050eb81cdd20ad2e060fd47ce7f1ee108e8a0ea62a64f81894f4ce047b6e",
        required=(
            ("jni", "0.22.4", False),
            ("jni-macros", "0.22.4", True),
            ("simd_cesu8", "1.2.0", False),
            ("simdutf8", "0.1.5", False),
        ),
        forbidden_name_prefixes=("objc2-app-kit",),
    ),
}


def _as_list(value: object, field: str) -> list[Any]:
    if not isinstance(value, list):
        raise OracleError(f"cargo metadata field {field!r} must be a list")
    return value


def _text(record: Mapping[str, object], field: str) -> str:
    value = record.get(field)
    if not isinstance(value, str) or not value:
        raise OracleError(f"cargo metadata field {field!r} must be non-empty text")
    if any(marker in value for marker in ("\n", "\r", "\t", "(*)")):
        raise OracleError(f"cargo metadata field {field!r} contains a display artifact")
    return value


def package_index(
    metadata: Mapping[str, object],
) -> dict[tuple[str, str], Mapping[str, object]]:
    """Index package records by name/version, rejecting source ambiguity."""
    result: dict[tuple[str, str], Mapping[str, object]] = {}
    ids: set[str] = set()
    for raw_package in _as_list(metadata.get("packages"), "packages"):
        if not isinstance(raw_package, Mapping):
            raise OracleError("cargo metadata packages must contain objects")
        package_id = _text(raw_package, "id")
        name = _text(raw_package, "name")
        version = _text(raw_package, "version")
        if package_id in ids:
            raise OracleError(f"duplicate cargo metadata package id: {package_id}")
        ids.add(package_id)
        key = (name, version)
        if key in result:
            raise OracleError(
                "cargo-tree identity is ambiguous across sources: "
                f"{name} v{version}"
            )
        result[key] = raw_package
    if not result:
        raise OracleError("cargo metadata returned no packages")
    return result


def resolved_package_ids(metadata: Mapping[str, object]) -> set[str]:
    """Read the filtered resolve graph; ``packages`` itself is not the filter."""
    resolve = metadata.get("resolve")
    if not isinstance(resolve, Mapping):
        raise OracleError("cargo metadata resolve must be an object")
    result: set[str] = set()
    for raw_node in _as_list(resolve.get("nodes"), "resolve.nodes"):
        if not isinstance(raw_node, Mapping):
            raise OracleError("cargo metadata resolve.nodes must contain objects")
        node_id = _text(raw_node, "id")
        if node_id in result:
            raise OracleError(f"duplicate cargo metadata resolve node: {node_id}")
        result.add(node_id)
    if not result:
        raise OracleError("cargo metadata resolve graph is empty")
    return result


def parse_tree_package_keys(tree_output: str) -> set[tuple[str, str]]:
    """Collapse cargo-tree display repeats such as trailing ``(*)`` markers."""
    result: set[tuple[str, str]] = set()
    for line_number, raw_line in enumerate(tree_output.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        match = TREE_PACKAGE_RE.fullmatch(line)
        if match is None:
            raise OracleError(
                f"unparseable cargo-tree package row at line {line_number}: {line!r}"
            )
        result.add((match.group("name"), match.group("version")))
    if not result:
        raise OracleError("cargo tree returned no package rows")
    return result


def canonical_identity(
    package: Mapping[str, object], workspace_members: set[str]
) -> str:
    package_id = _text(package, "id")
    name = _text(package, "name")
    version = _text(package, "version")
    source = package.get("source")
    if source is None:
        if package_id not in workspace_members:
            raise OracleError(
                f"external path package cannot be made runner-invariant: {name} v{version}"
            )
        source_identity = "workspace"
    elif isinstance(source, str) and source:
        if any(marker in source for marker in ("\n", "\r", "\t", "(*)")):
            raise OracleError(f"package source contains a display artifact: {source!r}")
        source_identity = source
    else:
        raise OracleError(f"invalid package source for {name} v{version}")
    return json.dumps(
        [source_identity, name, version], ensure_ascii=True, separators=(",", ":")
    )


def is_proc_macro(package: Mapping[str, object]) -> bool:
    for raw_target in _as_list(package.get("targets"), "targets"):
        if not isinstance(raw_target, Mapping):
            raise OracleError("cargo metadata targets must contain objects")
        kinds = _as_list(raw_target.get("kind"), "targets[].kind")
        if "proc-macro" in kinds:
            return True
    return False


def canonical_target_graph(
    all_metadata: Mapping[str, object],
    target_metadata: Mapping[str, object],
    tree_output: str,
) -> tuple[frozenset[str], dict[tuple[str, str], Mapping[str, object]]]:
    """Return package-scoped identities valid for the explicit target.

    ``cargo tree -p`` supplies the package-scoped graph but evaluates proc-macro
    and build dependencies for the current host. ``cargo metadata
    --filter-platform`` supplies an explicit-target package universe but covers
    every workspace member. Intersecting the two package-id sets preserves the
    requested package graph while removing actual-host-only rows on every host.
    """
    all_packages = package_index(all_metadata)
    # Cargo documents packages[] as an inventory, not the filtered graph. Only
    # resolve.nodes carries --filter-platform's selection authority.
    target_node_ids = resolved_package_ids(target_metadata)
    tree_keys = parse_tree_package_keys(tree_output)
    unknown = sorted(tree_keys - set(all_packages))
    if unknown:
        formatted = ", ".join(f"{name} v{version}" for name, version in unknown)
        raise OracleError(
            f"cargo tree referenced packages missing from metadata: {formatted}"
        )

    target_keys = {
        key
        for key, package in all_packages.items()
        if _text(package, "id") in target_node_ids
    }
    unknown_target_ids = sorted(
        target_node_ids - {_text(package, "id") for package in all_packages.values()}
    )
    if unknown_target_ids:
        raise OracleError(
            "filtered resolve graph referenced package ids missing from metadata: "
            + ", ".join(unknown_target_ids)
        )
    selected_keys = tree_keys & target_keys
    if not selected_keys:
        raise OracleError("target filtering removed the complete package graph")
    workspace_members_raw = _as_list(
        all_metadata.get("workspace_members"), "workspace_members"
    )
    if not all(isinstance(member, str) and member for member in workspace_members_raw):
        raise OracleError("cargo metadata workspace_members must contain package ids")
    workspace_members = set(workspace_members_raw)
    identities = {
        canonical_identity(all_packages[key], workspace_members)
        for key in selected_keys
    }
    if len(identities) != len(selected_keys):
        raise OracleError("canonical package identities collided")
    return frozenset(identities), {key: all_packages[key] for key in selected_keys}


def graph_sha256(identities: Iterable[str]) -> str:
    payload = "".join(f"{identity}\n" for identity in sorted(identities))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def verify_baseline(
    target: str,
    baseline: Baseline,
    identities: frozenset[str],
    selected_packages: Mapping[tuple[str, str], Mapping[str, object]],
) -> None:
    failures: list[str] = []
    observed_digest = graph_sha256(identities)
    if len(identities) != baseline.count:
        failures.append(f"expected {baseline.count} identities, got {len(identities)}")
    if observed_digest != baseline.sha256:
        failures.append(
            f"expected sha256 {baseline.sha256}, got {observed_digest}"
        )
    for name, version, proc_macro in baseline.required:
        package = selected_packages.get((name, version))
        if package is None:
            failures.append(f"missing required package {name} v{version}")
        elif is_proc_macro(package) != proc_macro:
            failures.append(
                f"required package {name} v{version} proc-macro={is_proc_macro(package)!s}"
            )
    for name, version in selected_packages:
        for prefix in baseline.forbidden_name_prefixes:
            if name.startswith(prefix):
                failures.append(f"forbidden package present: {name} v{version}")
    if failures:
        details = "\n".join(f"  - {failure}" for failure in failures)
        observed = "\n".join(f"    {identity}" for identity in sorted(identities))
        raise OracleError(
            f"{target} canonical dependency graph drifted:\n{details}\n"
            f"  observed identities:\n{observed}"
        )


def run_checked(command: Sequence[str]) -> str:
    completed = subprocess.run(
        command,
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    if completed.returncode != 0:
        output = "\n".join(
            part.strip()
            for part in (completed.stdout, completed.stderr)
            if part.strip()
        )
        raise OracleError(
            f"command failed ({completed.returncode}): {' '.join(command)}\n{output}"
        )
    return completed.stdout


def assert_cargo_identity(cargo: str) -> None:
    output = run_checked([cargo, "--version", "--verbose"])
    fields = {
        key.strip(): value.strip()
        for line in output.splitlines()
        if ":" in line
        for key, value in (line.split(":", 1),)
    }
    if fields.get("release") != EXPECTED_CARGO_RELEASE:
        raise OracleError(
            f"expected Cargo release {EXPECTED_CARGO_RELEASE}, got {fields.get('release')!r}"
        )
    if fields.get("commit-hash") != EXPECTED_CARGO_COMMIT:
        raise OracleError(
            f"expected Cargo commit {EXPECTED_CARGO_COMMIT}, got {fields.get('commit-hash')!r}"
        )


def metadata_command(cargo: str, target: str | None, offline: bool) -> list[str]:
    command = [
        cargo,
        "metadata",
        *CARGO_COLOR_ARGS,
        "--locked",
        "--format-version",
        "1",
        "--no-default-features",
    ]
    if target is not None:
        command.extend(("--filter-platform", target))
    if offline:
        command.append("--offline")
    return command


def load_metadata(
    cargo: str, target: str | None, offline: bool
) -> Mapping[str, object]:
    try:
        document = json.loads(run_checked(metadata_command(cargo, target, offline)))
    except json.JSONDecodeError as error:
        raise OracleError(f"cargo metadata returned invalid JSON: {error}") from error
    if not isinstance(document, Mapping):
        raise OracleError("cargo metadata root must be an object")
    return document


def tree_command(cargo: str, target: str, offline: bool) -> list[str]:
    command = [
        cargo,
        "tree",
        "-p",
        PACKAGE,
        "--target",
        target,
        "--locked",
        "--prefix",
        "none",
        "--format",
        "{p}",
        "--no-default-features",
        *CARGO_COLOR_ARGS,
    ]
    if offline:
        command.append("--offline")
    return command


def load_tree(cargo: str, target: str, offline: bool) -> str:
    return run_checked(tree_command(cargo, target, offline))


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cargo", default="cargo", help="exact Cargo executable")
    parser.add_argument("--target", choices=tuple(BASELINES), required=True)
    parser.add_argument("--offline", action="store_true")
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        assert_cargo_identity(args.cargo)
        all_metadata = load_metadata(args.cargo, None, args.offline)
        target_metadata = load_metadata(args.cargo, args.target, args.offline)
        identities, selected_packages = canonical_target_graph(
            all_metadata,
            target_metadata,
            load_tree(args.cargo, args.target, args.offline),
        )
        digest = graph_sha256(identities)
        print(
            f"target={args.target} canonical_identities={len(identities)} "
            f"sha256={digest}"
        )
        verify_baseline(
            args.target,
            BASELINES[args.target],
            identities,
            selected_packages,
        )
        # Detect ordinary PATH/tool replacement over the duration of the gate.
        assert_cargo_identity(args.cargo)
    except OracleError as error:
        print(f"dependency-graph oracle failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
