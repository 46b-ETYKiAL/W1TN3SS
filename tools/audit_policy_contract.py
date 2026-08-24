from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
from typing import Any


POLICY_RELATIVE = Path(".cargo/audit.toml")
EXCEPTION_PREFIX = "# audit-exception: "
EXPECTED_DATABASE_URL = "https://github.com/RustSec/advisory-db.git"
EXPECTED_INFORMATIONAL_WARNINGS = ("unmaintained", "unsound", "notice")
DATABASE_MAX_AGE_DAYS = 90
EFFECTIVE_INVOCATION = ("cargo-audit", "audit", "--deny", "warnings", "--json")
REQUIRED_EXCEPTION_FIELDS = (
    "id",
    "owner",
    "scope",
    "rationale",
    "evidence",
    "review_by_utc",
    "expires_utc",
    "removal_trigger",
    "package_name",
    "package_version",
    "package_checksum",
    "present_profile",
    "direct_dependents",
    "absent_profiles",
)
REQUIRED_STRING_FIELDS = REQUIRED_EXCEPTION_FIELDS[:-2]
HEX_40 = re.compile(r"^[0-9a-f]{40}$")
HEX_64 = re.compile(r"^[0-9a-f]{64}$")
PACKAGE_LINE = re.compile(r"^(?P<name>[A-Za-z0-9_.-]+) v(?P<version>\S+)")


class AuditPolicyContractError(ValueError):
    """The effective cargo-audit result is not bound to the committed policy."""


@dataclass(frozen=True)
class AuditPolicy:
    relative_path: str
    sha256: str
    ignored_advisories: tuple[str, ...]
    exceptions: tuple[dict[str, Any], ...]
    config: dict[str, Any]


def _utc_timestamp(value: str, field: str, advisory_id: str) -> datetime:
    if not value.endswith("Z"):
        raise AuditPolicyContractError(
            f"{advisory_id} {field} must use an explicit UTC Z suffix"
        )
    try:
        parsed = datetime.fromisoformat(value.removesuffix("Z") + "+00:00")
    except ValueError as error:
        raise AuditPolicyContractError(
            f"{advisory_id} {field} is not an ISO-8601 UTC timestamp"
        ) from error
    if parsed.tzinfo != timezone.utc:
        raise AuditPolicyContractError(f"{advisory_id} {field} is not UTC")
    return parsed


def _validate_committed_config(parsed: dict[str, Any]) -> None:
    advisories = parsed.get("advisories")
    if not isinstance(advisories, dict):
        raise AuditPolicyContractError("[advisories] is required")
    if advisories.get("severity_threshold") != "none":
        raise AuditPolicyContractError("advisory severity must be unrestricted")
    if tuple(advisories.get("informational_warnings", ())) != (
        EXPECTED_INFORMATIONAL_WARNINGS
    ):
        raise AuditPolicyContractError(
            "all informational warning categories must be enabled"
        )

    expected_sections = {
        "database": {
            "url": EXPECTED_DATABASE_URL,
            "fetch": True,
            "stale": False,
        },
        "output": {
            "deny": ["warnings"],
            "format": "json",
            "quiet": False,
            "show_tree": True,
        },
        "target": {"arch": [], "os": []},
        "yanked": {"enabled": True, "update_index": True},
    }
    for section, expected in expected_sections.items():
        if parsed.get(section) != expected:
            raise AuditPolicyContractError(
                f"[{section}] must exactly match the non-reduced audit contract"
            )
    if set(advisories) != {
        "ignore",
        "informational_warnings",
        "severity_threshold",
    }:
        raise AuditPolicyContractError("[advisories] contains unbound settings")


def load_policy(
    repository_root: Path, *, now: datetime | None = None
) -> AuditPolicy:
    root = repository_root.resolve()
    policy_path = (root / POLICY_RELATIVE).resolve()
    try:
        policy_path.relative_to(root)
    except ValueError as error:
        raise AuditPolicyContractError("audit policy escapes the repository") from error
    if not policy_path.is_file():
        raise AuditPolicyContractError(
            f"required committed policy is missing: {POLICY_RELATIVE.as_posix()}"
        )

    policy_bytes = policy_path.read_bytes()
    policy_text = policy_bytes.decode("utf-8")
    parsed_policy = tomllib.loads(policy_text)
    _validate_committed_config(parsed_policy)
    workspace_manifest = tomllib.loads(
        (root / "Cargo.toml").read_text(encoding="utf-8")
    )
    repository_url = workspace_manifest["workspace"]["package"]["repository"]
    expected_owner = "repository:" + repository_url.removeprefix(
        "https://github.com/"
    ).rstrip("/")
    ignored = parsed_policy["advisories"].get("ignore", [])
    if not isinstance(ignored, list) or not all(
        isinstance(advisory_id, str) and advisory_id for advisory_id in ignored
    ):
        raise AuditPolicyContractError("advisories.ignore must be a list of IDs")
    if len(ignored) != len(set(ignored)):
        raise AuditPolicyContractError("advisories.ignore contains duplicate IDs")

    exceptions: list[dict[str, Any]] = []
    for line in policy_text.splitlines():
        if not line.startswith(EXCEPTION_PREFIX):
            continue
        try:
            record = json.loads(line.removeprefix(EXCEPTION_PREFIX))
        except json.JSONDecodeError as error:
            raise AuditPolicyContractError(
                "audit-exception metadata is not valid JSON"
            ) from error
        if not isinstance(record, dict):
            raise AuditPolicyContractError("audit-exception metadata must be an object")
        missing = [field for field in REQUIRED_EXCEPTION_FIELDS if field not in record]
        if missing:
            raise AuditPolicyContractError(
                f"{record.get('id', '<missing-id>')} is missing {', '.join(missing)}"
            )
        if not all(
            isinstance(record[field], str) and record[field]
            for field in REQUIRED_STRING_FIELDS
        ):
            raise AuditPolicyContractError(
                "audit-exception identity and custody fields must be non-empty strings"
            )
        if not HEX_64.fullmatch(record["package_checksum"]):
            raise AuditPolicyContractError(
                f"{record['id']} package_checksum must be a SHA-256"
            )
        for field in ("direct_dependents", "absent_profiles"):
            value = record[field]
            if not isinstance(value, list) or not all(
                isinstance(item, str) and item for item in value
            ):
                raise AuditPolicyContractError(
                    f"{record['id']} {field} must be a list of strings"
                )
            if len(value) != len(set(value)):
                raise AuditPolicyContractError(
                    f"{record['id']} {field} contains duplicates"
                )
        lock_parents = record.get("lock_parents")
        if lock_parents is not None and (
            not isinstance(lock_parents, list)
            or not all(isinstance(item, str) and item for item in lock_parents)
        ):
            raise AuditPolicyContractError(
                f"{record['id']} lock_parents must be a list of strings"
            )
        if record["owner"] != expected_owner:
            raise AuditPolicyContractError(
                f"{record['id']} owner must match the canonical workspace repository"
            )
        exceptions.append(record)

    exception_ids = [record["id"] for record in exceptions]
    if len(exception_ids) != len(set(exception_ids)):
        raise AuditPolicyContractError("audit-exception metadata contains duplicate IDs")
    if set(exception_ids) != set(ignored):
        raise AuditPolicyContractError(
            "audit-exception metadata IDs must exactly equal advisories.ignore"
        )
    package_names = [record["package_name"] for record in exceptions]
    if len(package_names) != len(set(package_names)):
        raise AuditPolicyContractError("audit exceptions must identify unique packages")

    observed_at = now or datetime.now(timezone.utc)
    if observed_at.tzinfo is None:
        raise AuditPolicyContractError("policy validation time must be timezone-aware")
    observed_at = observed_at.astimezone(timezone.utc)
    for record in exceptions:
        advisory_id = record["id"]
        review_by = _utc_timestamp(record["review_by_utc"], "review_by_utc", advisory_id)
        expires = _utc_timestamp(record["expires_utc"], "expires_utc", advisory_id)
        if review_by > expires:
            raise AuditPolicyContractError(
                f"{advisory_id} review_by_utc is after expires_utc"
            )
        if observed_at >= review_by:
            raise AuditPolicyContractError(
                f"{advisory_id} requires review by {record['review_by_utc']}"
            )

    return AuditPolicy(
        relative_path=POLICY_RELATIVE.as_posix(),
        sha256=hashlib.sha256(policy_bytes).hexdigest(),
        ignored_advisories=tuple(sorted(ignored)),
        exceptions=tuple(sorted(exceptions, key=lambda record: record["id"])),
        config=parsed_policy,
    )


def resolve_repository_root(cwd: Path) -> Path:
    resolved_cwd = cwd.resolve()
    result = subprocess.run(
        ["git", "rev-parse", "--show-toplevel"],
        cwd=resolved_cwd,
        check=False,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        raise AuditPolicyContractError("audit must run inside the repository")
    root = Path(result.stdout.strip()).resolve()
    if resolved_cwd != root:
        raise AuditPolicyContractError(
            "audit must run from the repository root so .cargo/audit.toml is resolved"
        )
    return root


def resolve_configuration(repository_root: Path, cargo_home: Path) -> dict[str, Any]:
    root = repository_root.resolve()
    project = (root / POLICY_RELATIVE).resolve()
    home = (cargo_home.resolve() / "audit.toml").resolve()
    if not project.is_file():
        raise AuditPolicyContractError("project .cargo/audit.toml is missing")
    if home != project and home.exists():
        raise AuditPolicyContractError(
            "home cargo audit.toml is forbidden for authoritative gate execution"
        )
    return {
        "precedence": ["project", "home", "defaults", "fixed-cli-overrides"],
        "considered": {
            "project:.cargo/audit.toml": "present",
            "home:audit.toml": "absent",
        },
        "selected": POLICY_RELATIVE.as_posix(),
    }


def verify_invocation(invocation: list[str] | tuple[str, ...]) -> None:
    if tuple(invocation) != EFFECTIVE_INVOCATION:
        raise AuditPolicyContractError(
            "cargo-audit invocation drifted from the fixed full-policy command"
        )


def verify_control_environment(environment: dict[str, str]) -> None:
    forbidden_exact = {
        "CARGO_NET_OFFLINE",
        "CARGO_REGISTRIES_CRATES_IO_INDEX",
        "CARGO_REGISTRIES_CRATES_IO_PROTOCOL",
    }
    forbidden = sorted(
        name
        for name in environment
        if name.upper() in forbidden_exact
        or name.upper().startswith(("CARGO_AUDIT_", "RUSTSEC_"))
        or name.upper().startswith(("GIT_CONFIG_", "GIT_DIR", "GIT_WORK_TREE"))
    )
    if forbidden:
        raise AuditPolicyContractError(
            "unbound cargo-audit, crates.io, or Git environment override is present"
        )


def verify_stable_identity(label: str, before: object, after: object) -> None:
    if before != after:
        raise AuditPolicyContractError(f"{label} changed during gate execution")


def _parse_observed_time(value: object, field: str) -> datetime:
    if not isinstance(value, str) or not value:
        raise AuditPolicyContractError(f"database {field} is missing")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as error:
        raise AuditPolicyContractError(f"database {field} is invalid") from error
    if parsed.tzinfo is None:
        raise AuditPolicyContractError(f"database {field} lacks a timezone")
    return parsed.astimezone(timezone.utc)


def verify_database_identity(
    identity: object, *, now: datetime | None = None
) -> None:
    if not isinstance(identity, dict):
        raise AuditPolicyContractError("database identity is missing")
    if identity.get("path_kind") != "cargo-home-default":
        raise AuditPolicyContractError("alternate advisory database path is forbidden")
    if identity.get("origin_url") != EXPECTED_DATABASE_URL:
        raise AuditPolicyContractError("advisory database URL is not canonical")
    commit = identity.get("commit")
    remote_head = identity.get("remote_head", commit)
    if not isinstance(commit, str) or not HEX_40.fullmatch(commit):
        raise AuditPolicyContractError("advisory database commit is missing or untyped")
    if remote_head != commit:
        raise AuditPolicyContractError("advisory database HEAD is not fetched origin/HEAD")
    if identity.get("clean") is not True:
        raise AuditPolicyContractError("advisory database is not clean")
    advisory_count = identity.get("advisory_count")
    if not isinstance(advisory_count, int) or isinstance(advisory_count, bool):
        raise AuditPolicyContractError("advisory database count is missing or untyped")
    if advisory_count <= 0:
        raise AuditPolicyContractError("advisory database is empty")
    commit_time = _parse_observed_time(identity.get("commit_time_utc"), "commit time")
    observed_at = now or datetime.now(timezone.utc)
    if observed_at.tzinfo is None:
        raise AuditPolicyContractError("database validation time must be timezone-aware")
    observed_at = observed_at.astimezone(timezone.utc)
    if commit_time > observed_at + timedelta(minutes=5):
        raise AuditPolicyContractError("advisory database commit is future-dated")
    if observed_at - commit_time > timedelta(days=DATABASE_MAX_AGE_DAYS):
        raise AuditPolicyContractError("advisory database is stale")


def _verify_source_identity(source: object, result: dict[str, Any]) -> None:
    if not isinstance(source, dict):
        raise AuditPolicyContractError("typed audit source identity is missing")
    database = source.get("database")
    verify_database_identity(database)
    lockfile = source.get("lockfile")
    if not isinstance(lockfile, dict):
        raise AuditPolicyContractError("lockfile identity is missing")
    if lockfile.get("path") != "Cargo.lock":
        raise AuditPolicyContractError("lockfile path is not repository-relative Cargo.lock")
    if not isinstance(lockfile.get("sha256"), str) or not HEX_64.fullmatch(
        lockfile["sha256"]
    ):
        raise AuditPolicyContractError("Cargo.lock SHA-256 is missing or untyped")
    if not isinstance(lockfile.get("git_blob"), str) or not HEX_40.fullmatch(
        lockfile["git_blob"]
    ):
        raise AuditPolicyContractError("Cargo.lock Git blob is missing or untyped")
    dependency_count = lockfile.get("dependency_count")
    if not isinstance(dependency_count, int) or isinstance(dependency_count, bool):
        raise AuditPolicyContractError("Cargo.lock dependency count is missing or untyped")
    scanner = source.get("scanner")
    if not isinstance(scanner, dict):
        raise AuditPolicyContractError("scanner identity is missing")
    if scanner.get("version") != "cargo-audit-audit 0.22.2":
        raise AuditPolicyContractError("cargo-audit version is not exactly 0.22.2")
    if not isinstance(scanner.get("sha256"), str) or not HEX_64.fullmatch(
        scanner["sha256"]
    ):
        raise AuditPolicyContractError("cargo-audit executable digest is missing")

    audit_database = result.get("database")
    audit_lockfile = result.get("lockfile")
    if (
        not isinstance(audit_database, dict)
        or not isinstance(audit_database.get("advisory-count"), int)
        or isinstance(audit_database.get("advisory-count"), bool)
    ):
        raise AuditPolicyContractError("cargo-audit JSON lacks typed database provenance")
    if (
        not isinstance(audit_lockfile, dict)
        or not isinstance(audit_lockfile.get("dependency-count"), int)
        or isinstance(audit_lockfile.get("dependency-count"), bool)
    ):
        raise AuditPolicyContractError("cargo-audit JSON lacks typed lock provenance")
    if audit_database["advisory-count"] != database["advisory_count"]:
        raise AuditPolicyContractError("advisory database count drifted during validation")
    if audit_lockfile["dependency-count"] != dependency_count:
        raise AuditPolicyContractError("Cargo.lock dependency count drifted during validation")


def _verify_settings(
    settings: object,
    ignores: tuple[str, ...],
    *,
    expected_severity: str | None,
) -> None:
    if not isinstance(settings, dict):
        raise AuditPolicyContractError("cargo-audit JSON is missing settings")
    if settings.get("severity") != expected_severity:
        raise AuditPolicyContractError("effective severity threshold reduced coverage")
    if settings.get("target_arch") != [] or settings.get("target_os") != []:
        raise AuditPolicyContractError("effective target filter reduced coverage")
    if tuple(settings.get("informational_warnings", ())) != (
        EXPECTED_INFORMATIONAL_WARNINGS
    ):
        raise AuditPolicyContractError("effective informational warnings drifted")
    observed_ignores = settings.get("ignore")
    if not isinstance(observed_ignores, list) or not all(
        isinstance(advisory_id, str) for advisory_id in observed_ignores
    ):
        raise AuditPolicyContractError("cargo-audit JSON has invalid settings.ignore")
    if tuple(sorted(observed_ignores)) != ignores:
        raise AuditPolicyContractError(
            "cargo-audit resolved ignore identity does not match .cargo/audit.toml"
        )


def verify_audit_result(
    policy: AuditPolicy,
    result: dict[str, Any],
    source_identity: dict[str, Any],
) -> dict[str, Any]:
    _verify_settings(
        result.get("settings"),
        policy.ignored_advisories,
        expected_severity="none",
    )
    vulnerabilities = result.get("vulnerabilities")
    warnings = result.get("warnings")
    if (
        not isinstance(vulnerabilities, dict)
        or vulnerabilities.get("found") is not False
        or vulnerabilities.get("count") != 0
        or vulnerabilities.get("list") != []
    ):
        raise AuditPolicyContractError("effective audit result is not vulnerability-clean")
    if warnings != {}:
        raise AuditPolicyContractError("effective audit result contains warnings")
    _verify_source_identity(source_identity, result)

    return {
        "schema_version": 2,
        "gate": "effective-repository-policy",
        "resolved_policy": policy.relative_path,
        "policy_sha256": policy.sha256,
        "ignored_advisories": list(policy.ignored_advisories),
        "exception_review_by_utc": {
            record["id"]: record["review_by_utc"] for record in policy.exceptions
        },
        "exception_expires_utc": {
            record["id"]: record["expires_utc"] for record in policy.exceptions
        },
        "database": source_identity["database"],
        "lockfile": source_identity["lockfile"],
        "scanner": source_identity["scanner"],
        "effective_settings": {
            "severity": "none",
            "target_arch": [],
            "target_os": [],
            "informational_warnings": list(EXPECTED_INFORMATIONAL_WARNINGS),
            "database_fetch": True,
            "database_stale": False,
            "yanked_enabled": True,
            "yanked_update_index": True,
        },
        "effective_result": "green-under-committed-exceptions",
        "zero_advisory_or_zero_risk_claim": False,
    }


def load_lock_packages(lock_path: Path) -> dict[str, dict[str, Any]]:
    parsed = tomllib.loads(lock_path.read_text(encoding="utf-8"))
    records = parsed.get("package")
    if not isinstance(records, list):
        raise AuditPolicyContractError("Cargo.lock package rows are missing")
    packages: dict[str, dict[str, Any]] = {}
    for raw in records:
        if not isinstance(raw, dict):
            raise AuditPolicyContractError("Cargo.lock contains a malformed package row")
        name = raw.get("name")
        version = raw.get("version")
        if not isinstance(name, str) or not isinstance(version, str):
            raise AuditPolicyContractError("Cargo.lock package identity is malformed")
        record = {
            "name": name,
            "version": version,
            "checksum": raw.get("checksum"),
            "dependencies": list(raw.get("dependencies", [])),
        }
        key = name if name not in packages else f"{name}@{version}"
        packages[key] = record
    return packages


def _policy_free_findings(result: dict[str, Any]) -> dict[str, dict[str, str]]:
    _verify_settings(result.get("settings"), (), expected_severity=None)
    findings: list[object] = []
    vulnerabilities = result.get("vulnerabilities")
    if not isinstance(vulnerabilities, dict) or not isinstance(
        vulnerabilities.get("list"), list
    ):
        raise AuditPolicyContractError("policy-free vulnerabilities are malformed")
    findings.extend(vulnerabilities["list"])
    warnings = result.get("warnings")
    if not isinstance(warnings, dict):
        raise AuditPolicyContractError("policy-free warnings are malformed")
    for values in warnings.values():
        if not isinstance(values, list):
            raise AuditPolicyContractError("policy-free warning rows are malformed")
        findings.extend(values)

    observed: dict[str, dict[str, str]] = {}
    for item in findings:
        if not isinstance(item, dict):
            raise AuditPolicyContractError("policy-free finding row is malformed")
        advisory = item.get("advisory")
        package = item.get("package")
        if not isinstance(advisory, dict) or not isinstance(package, dict):
            raise AuditPolicyContractError("policy-free finding identity is malformed")
        advisory_id = advisory.get("id")
        name = package.get("name")
        version = package.get("version")
        checksum = package.get("checksum")
        if not all(isinstance(value, str) and value for value in (
            advisory_id,
            name,
            version,
            checksum,
        )):
            raise AuditPolicyContractError(
                "policy-free finding lacks package version/checksum identity"
            )
        if advisory_id in observed:
            raise AuditPolicyContractError("policy-free finding ID is duplicated")
        observed[advisory_id] = {
            "name": name,
            "version": version,
            "checksum": checksum,
        }
    return observed


def _lock_parents(
    package_name: str, lock_packages: dict[str, dict[str, Any]]
) -> list[str]:
    parents: list[str] = []
    for package in lock_packages.values():
        dependencies = package.get("dependencies", [])
        if not isinstance(dependencies, list):
            raise AuditPolicyContractError("Cargo.lock dependencies are malformed")
        names = {
            dependency.split()[0]
            for dependency in dependencies
            if isinstance(dependency, str) and dependency
        }
        if package_name in names:
            parents.append(f"{package['name']} v{package['version']}")
    return sorted(parents)


def verify_exception_evidence(
    policy: AuditPolicy,
    policy_free_result: dict[str, Any],
    lock_packages: dict[str, dict[str, Any]],
    graphs: dict[str, dict[str, list[str]]],
) -> dict[str, Any]:
    findings = _policy_free_findings(policy_free_result)
    if tuple(sorted(findings)) != policy.ignored_advisories:
        raise AuditPolicyContractError(
            "policy-free finding set does not exactly equal the bounded exceptions"
        )

    package_evidence: dict[str, Any] = {}
    for record in policy.exceptions:
        advisory_id = record["id"]
        name = record["package_name"]
        expected_package = {
            "name": name,
            "version": record["package_version"],
            "checksum": record["package_checksum"],
        }
        if findings[advisory_id] != expected_package:
            raise AuditPolicyContractError(
                f"{advisory_id} policy-free package identity drifted"
            )
        locked = lock_packages.get(name)
        if not isinstance(locked, dict):
            raise AuditPolicyContractError(f"{advisory_id} package left Cargo.lock")
        if locked.get("version") != record["package_version"]:
            raise AuditPolicyContractError(f"{advisory_id} locked version drifted")
        if locked.get("checksum") != record["package_checksum"]:
            raise AuditPolicyContractError(f"{advisory_id} locked checksum drifted")

        present_profile = record["present_profile"]
        direct_dependents = sorted(record["direct_dependents"])
        if present_profile != "lock-only":
            observed = graphs.get(present_profile, {}).get(name)
            if not isinstance(observed, list) or sorted(observed) != direct_dependents:
                raise AuditPolicyContractError(
                    f"{advisory_id} direct-dependent graph drifted"
                )
        elif direct_dependents:
            raise AuditPolicyContractError("lock-only exception has active dependents")

        for profile in record["absent_profiles"]:
            observed = graphs.get(profile, {}).get(name)
            if observed != []:
                raise AuditPolicyContractError(
                    f"{advisory_id} unexpectedly entered {profile}"
                )
        expected_lock_parents = record.get("lock_parents")
        if expected_lock_parents is not None and _lock_parents(
            name, lock_packages
        ) != sorted(expected_lock_parents):
            raise AuditPolicyContractError(f"{advisory_id} lock parent drifted")

        package_evidence[name] = {
            "version": record["package_version"],
            "checksum": record["package_checksum"],
            "present_profile": present_profile,
            "direct_dependents": direct_dependents,
            "absent_profiles": record["absent_profiles"],
            "lock_parents": expected_lock_parents or [],
        }
    return {
        "finding_ids": list(policy.ignored_advisories),
        "packages": package_evidence,
        "removal_triggers_executable": True,
    }


def _run(
    command: list[str], *, cwd: Path, expected_codes: tuple[int, ...] = (0,)
) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(
        command,
        cwd=cwd,
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if result.returncode not in expected_codes:
        detail = result.stderr.strip().splitlines()
        suffix = f": {detail[-1]}" if detail else ""
        raise AuditPolicyContractError(
            f"command failed with exit {result.returncode}{suffix}"
        )
    return result


def _resolve_executable(name: str) -> Path:
    candidate = Path(name)
    if candidate.parent != Path(".") or candidate.is_absolute():
        resolved = candidate.resolve()
        if not resolved.is_file():
            raise AuditPolicyContractError(f"required executable is missing: {name}")
        return resolved
    found = shutil.which(name)
    if not found:
        raise AuditPolicyContractError(f"required executable is missing: {name}")
    return Path(found).resolve()


def _cargo_home() -> tuple[Path, str]:
    configured = os.environ.get("CARGO_HOME")
    if configured:
        return Path(configured).expanduser().resolve(), "CARGO_HOME"
    home = os.environ.get("HOME") or os.environ.get("USERPROFILE")
    if not home:
        home = str(Path.home())
    return (Path(home).expanduser().resolve() / ".cargo"), "platform-home-default"


def _git(root: Path, *arguments: str) -> str:
    result = _run(
        ["git", "-c", f"safe.directory={root}", "-C", str(root), *arguments],
        cwd=root,
    )
    return result.stdout.strip()


def _collect_database_identity(
    database_path: Path, advisory_count: int
) -> dict[str, Any]:
    if not database_path.is_dir():
        raise AuditPolicyContractError("default advisory database was not created")
    commit = _git(database_path, "rev-parse", "HEAD")
    try:
        remote_head = _git(database_path, "rev-parse", "refs/remotes/origin/HEAD")
    except AuditPolicyContractError:
        remote_head = ""
    commit_time = _git(database_path, "show", "-s", "--format=%cI", "HEAD")
    clean = _git(database_path, "status", "--porcelain", "--untracked-files=all") == ""
    return {
        "path_kind": "cargo-home-default",
        "origin_url": _git(database_path, "remote", "get-url", "origin"),
        "commit": commit,
        "remote_head": remote_head,
        "commit_time_utc": _parse_observed_time(
            commit_time, "commit time"
        ).isoformat().replace("+00:00", "Z"),
        "clean": clean,
        "advisory_count": advisory_count,
        "max_age_days": DATABASE_MAX_AGE_DAYS,
    }


def _collect_source_identity(
    root: Path,
    scanner: Path,
    scanner_version: str,
    database_path: Path,
    effective_result: dict[str, Any],
) -> dict[str, Any]:
    lock_path = root / "Cargo.lock"
    lock_bytes = lock_path.read_bytes()
    lock_packages = load_lock_packages(lock_path)
    git_blob = _run(["git", "hash-object", "Cargo.lock"], cwd=root).stdout.strip()
    tracked = _run(
        ["git", "ls-files", "-s", "--", "Cargo.lock"], cwd=root
    ).stdout.strip().split()
    if len(tracked) < 2 or tracked[1] != git_blob:
        raise AuditPolicyContractError("Cargo.lock is not the exact committed blob")
    audit_database = effective_result.get("database")
    if not isinstance(audit_database, dict) or not isinstance(
        audit_database.get("advisory-count"), int
    ):
        raise AuditPolicyContractError("effective audit omitted advisory count")
    return {
        "database": _collect_database_identity(
            database_path, audit_database["advisory-count"]
        ),
        "lockfile": {
            "path": "Cargo.lock",
            "sha256": hashlib.sha256(lock_bytes).hexdigest(),
            "git_blob": git_blob,
            "dependency_count": len(lock_packages),
        },
        "scanner": {
            "version": scanner_version,
            "sha256": hashlib.sha256(scanner.read_bytes()).hexdigest(),
        },
    }


def _committed_blob(root: Path, relative_path: str) -> str:
    working_blob = _run(
        ["git", "hash-object", f"--path={relative_path}", relative_path], cwd=root
    ).stdout.strip()
    tracked = _run(
        ["git", "ls-files", "-s", "--", relative_path], cwd=root
    ).stdout.strip().split()
    if len(tracked) < 2 or tracked[1] != working_blob:
        raise AuditPolicyContractError(f"{relative_path} is not the exact committed blob")
    return working_blob


def _parse_package_rows(output: str) -> list[str]:
    rows: list[str] = []
    for line in output.splitlines():
        match = PACKAGE_LINE.match(line.strip())
        if match:
            rows.append(f"{match.group('name')} v{match.group('version')}")
    return rows


def _collect_graphs(root: Path, cargo: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    common = ["--locked", "--offline", "--prefix", "none", "--format", "{p}"]

    def cargo_tree(arguments: list[str]) -> list[str]:
        result = _run([str(cargo), "tree", *arguments, *common], cwd=root)
        return _parse_package_rows(result.stdout)

    graphs: dict[str, dict[str, list[str]]] = {
        "aggregate-tor": {},
        "aggregate-default": {},
        "core-default": {},
        "workspace-all-features-target-all": {},
    }
    for package in ("rsa", "paste"):
        inverse = cargo_tree(
            [
                "-i",
                package,
                "-p",
                "itasha-report-aggregate",
                "--features",
                "tor",
                "--depth",
                "1",
            ]
        )
        if not inverse or inverse[0].split()[0] != package:
            raise AuditPolicyContractError(f"{package} aggregate-tor graph is missing")
        graphs["aggregate-tor"][package] = inverse[1:]

    aggregate_default = cargo_tree(
        ["-p", "itasha-report-aggregate", "--no-default-features"]
    )
    core_default = cargo_tree(["-p", "itasha-report-core"])
    for package in ("rsa", "paste"):
        graphs["aggregate-default"][package] = (
            [] if not any(row.split()[0] == package for row in aggregate_default) else ["present"]
        )
        graphs["core-default"][package] = (
            [] if not any(row.split()[0] == package for row in core_default) else ["present"]
        )

    bincode = cargo_tree(
        ["-i", "bincode", "--target", "all", "--workspace", "--all-features"]
    )
    graphs["workspace-all-features-target-all"]["bincode"] = (
        [] if not bincode else bincode
    )
    version = _run([str(cargo), "--version", "--verbose"], cwd=root).stdout
    tool = {
        "version": version.splitlines()[0],
        "sha256": hashlib.sha256(cargo.read_bytes()).hexdigest(),
        "profiles": sorted(graphs),
        "locked": True,
        "offline": True,
    }
    return graphs, tool


def execute_contract(root: Path, *, cargo_audit: str, cargo: str) -> dict[str, Any]:
    policy = load_policy(root)
    policy_blob = _committed_blob(root, POLICY_RELATIVE.as_posix())
    cargo_home, cargo_home_source = _cargo_home()
    configuration = resolve_configuration(root, cargo_home)
    verify_control_environment(dict(os.environ))
    configuration["cargo_home_source"] = cargo_home_source
    configuration["control_environment"] = "no cargo-audit/rustsec overrides"

    scanner = _resolve_executable(cargo_audit)
    cargo_executable = _resolve_executable(cargo)
    version_result = _run([str(scanner), "audit", "--version"], cwd=root)
    scanner_version = version_result.stdout.strip()
    display_invocation = ["cargo-audit", "audit", "--deny", "warnings", "--json"]
    verify_invocation(display_invocation)
    effective = _run(
        [str(scanner), "audit", "--deny", "warnings", "--json"], cwd=root
    )
    try:
        effective_result = json.loads(effective.stdout)
    except json.JSONDecodeError as error:
        raise AuditPolicyContractError("effective cargo-audit output is not JSON") from error

    database_path = cargo_home / "advisory-db"
    source = _collect_source_identity(
        root, scanner, scanner_version, database_path, effective_result
    )
    effective_evidence = verify_audit_result(policy, effective_result, source)

    with tempfile.TemporaryDirectory(prefix="witness-policy-free-") as directory:
        policy_free = _run(
            [
                str(scanner),
                "audit",
                "--db",
                str(database_path),
                "--no-fetch",
                "--stale",
                "--file",
                str(root / "Cargo.lock"),
                "--deny",
                "warnings",
                "--json",
            ],
            cwd=Path(directory),
            expected_codes=(1,),
        )
    try:
        policy_free_result = json.loads(policy_free.stdout)
    except json.JSONDecodeError as error:
        raise AuditPolicyContractError("policy-free cargo-audit output is not JSON") from error

    lock_packages = load_lock_packages(root / "Cargo.lock")
    graphs, cargo_identity = _collect_graphs(root, cargo_executable)
    exception_evidence = verify_exception_evidence(
        policy, policy_free_result, lock_packages, graphs
    )
    final_policy = load_policy(root)
    verify_stable_identity("audit policy", policy.sha256, final_policy.sha256)
    verify_stable_identity(
        "audit policy Git blob",
        policy_blob,
        _committed_blob(root, POLICY_RELATIVE.as_posix()),
    )
    verify_stable_identity(
        "advisory database",
        source["database"],
        _collect_database_identity(
            database_path, source["database"]["advisory_count"]
        ),
    )
    final_lock = _collect_source_identity(
        root, scanner, scanner_version, database_path, effective_result
    )["lockfile"]
    verify_stable_identity("Cargo.lock", source["lockfile"], final_lock)
    effective_evidence["configuration_resolution"] = configuration
    effective_evidence["policy_git_blob"] = policy_blob
    effective_evidence["invocation"] = display_invocation
    effective_evidence["policy_free"] = exception_evidence
    effective_evidence["graph_tool"] = cargo_identity
    effective_evidence["database"]["same_source_policy_free"] = True
    effective_evidence["lockfile"]["same_lock_policy_free"] = True
    return effective_evidence


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Execute and bind the effective and policy-free cargo-audit scans "
            "plus locked dependency-graph evidence."
        )
    )
    parser.add_argument("--execute", action="store_true", required=True)
    parser.add_argument("--cargo-audit", default="cargo-audit")
    parser.add_argument("--cargo", default="cargo")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        root = resolve_repository_root(Path.cwd())
        evidence = execute_contract(
            root, cargo_audit=args.cargo_audit, cargo=args.cargo
        )
    except (AuditPolicyContractError, OSError, tomllib.TOMLDecodeError) as error:
        print(f"audit-policy-contract: {error}", file=sys.stderr)
        return 1
    print(json.dumps(evidence, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
