from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
import tomllib
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


POLICY_RELATIVE = Path(".cargo/audit.toml")
EXCEPTION_PREFIX = "# audit-exception: "
EXPECTED_DATABASE_URL = "https://github.com/RustSec/advisory-db.git"
EXPECTED_CRATES_IO_LOCK_SOURCE = (
    "registry+https://github.com/rust-lang/crates.io-index"
)
EXPECTED_CRATES_IO_SPARSE_URL = "https://index.crates.io/"
EXPECTED_CRATES_IO_CONFIG = {
    "dl": "https://static.crates.io/crates",
    "api": "https://crates.io",
}
EXPECTED_INFORMATIONAL_WARNINGS = ("unmaintained", "unsound", "notice")
DATABASE_MAX_AGE_DAYS = 90
SPARSE_RESPONSE_MAX_AGE = timedelta(hours=24)
SPARSE_RESPONSE_MAX_BYTES = 8 * 1024 * 1024
SPARSE_FETCH_ATTEMPTS = 4
SPARSE_FETCH_WORKERS = 8
EXPECTED_TOOLCHAIN_RELEASE = "1.98.0"
EXPECTED_CARGO_COMMIT = "797e8a9bca276c1c9f9f738d2a20f484fa4eea9d"
EXPECTED_RUSTC_COMMIT = "88d9e12ae178fab0fb5cc050a94da85685d449ea"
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
PACKAGE_LINE = re.compile(
    r"^(?P<name>[A-Za-z0-9_.-]+) v(?P<version>\S+)"
    r"(?P<suffix>(?: \([^()\r\n]*\))*)$"
)


class AuditPolicyContractError(ValueError):
    """The effective cargo-audit result is not bound to the committed policy."""


@dataclass(frozen=True)
class AuditPolicy:
    relative_path: str
    sha256: str
    ignored_advisories: tuple[str, ...]
    exceptions: tuple[dict[str, Any], ...]
    config: dict[str, Any]


@dataclass(frozen=True)
class SparseIndexDocument:
    """One complete, freshly observed crates.io sparse-index response."""

    url: str
    body: bytes
    etag: str | None
    last_modified: str | None
    response_date_utc: str
    age_seconds: int
    content_length: int


@dataclass(frozen=True)
class ParsedPackageRows:
    """A total parse of one exact cargo-tree invocation."""

    rows: tuple[str, ...]
    discovered_row_count: int
    parsed_row_count: int
    semantic_identities: tuple[str, ...]
    semantic_sha256: str


def _freeze_evaluation_time(value: datetime) -> datetime:
    if not isinstance(value, datetime) or value.tzinfo is None:
        raise AuditPolicyContractError(
            "trusted evaluation time must be a timezone-aware datetime"
        )
    return value.astimezone(timezone.utc)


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


def load_policy(repository_root: Path, *, now: datetime) -> AuditPolicy:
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

    observed_at = _freeze_evaluation_time(now)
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


def verify_database_identity(identity: object, *, now: datetime) -> None:
    if not isinstance(identity, dict):
        raise AuditPolicyContractError("database identity is missing")
    if identity.get("path_kind") != "cargo-home-default":
        raise AuditPolicyContractError("alternate advisory database path is forbidden")
    if identity.get("origin_url") != EXPECTED_DATABASE_URL:
        raise AuditPolicyContractError("advisory database URL is not canonical")
    commit = identity.get("commit")
    remote_head = identity.get("remote_head")
    if not isinstance(commit, str) or not HEX_40.fullmatch(commit):
        raise AuditPolicyContractError("advisory database commit is missing or untyped")
    if not isinstance(remote_head, str) or not HEX_40.fullmatch(remote_head):
        raise AuditPolicyContractError(
            "advisory database remote_head is missing or untyped"
        )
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
    observed_at = _freeze_evaluation_time(now)
    if commit_time > observed_at + timedelta(minutes=5):
        raise AuditPolicyContractError("advisory database commit is future-dated")
    if observed_at - commit_time > timedelta(days=DATABASE_MAX_AGE_DAYS):
        raise AuditPolicyContractError("advisory database is stale")


def _verify_source_identity(
    source: object, result: dict[str, Any], *, now: datetime
) -> None:
    if not isinstance(source, dict):
        raise AuditPolicyContractError("typed audit source identity is missing")
    database = source.get("database")
    verify_database_identity(database, now=now)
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
    *,
    now: datetime,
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
    observed_at = _freeze_evaluation_time(now)
    _verify_source_identity(source_identity, result, now=observed_at)

    return {
        "schema_version": 2,
        "evaluation_time_utc": observed_at.isoformat().replace("+00:00", "Z"),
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
        },
        "configured_yanked_settings": {
            "enabled": True,
            "update_index": True,
            "completion_inferred_from_scanner_json": False,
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


def _crates_io_index_path(package_name: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9_-]+", package_name):
        raise AuditPolicyContractError(
            f"Cargo.lock crates.io package name is not index-safe: {package_name!r}"
        )
    name = package_name.lower()
    if len(name) == 1:
        return f"1/{name}"
    if len(name) == 2:
        return f"2/{name}"
    if len(name) == 3:
        return f"3/{name[0]}/{name}"
    return f"{name[:2]}/{name[2:4]}/{name}"


def _crates_io_lock_rows(lock_path: Path) -> list[dict[str, str]]:
    parsed = tomllib.loads(lock_path.read_text(encoding="utf-8"))
    raw_packages = parsed.get("package")
    if not isinstance(raw_packages, list):
        raise AuditPolicyContractError("Cargo.lock package rows are missing")
    rows: list[dict[str, str]] = []
    for package in raw_packages:
        if not isinstance(package, dict):
            raise AuditPolicyContractError("Cargo.lock contains a malformed package row")
        source = package.get("source")
        if source != EXPECTED_CRATES_IO_LOCK_SOURCE:
            continue
        name = package.get("name")
        version = package.get("version")
        checksum = package.get("checksum")
        if not all(isinstance(value, str) and value for value in (name, version)):
            raise AuditPolicyContractError("crates.io lock identity is malformed")
        if not isinstance(checksum, str) or not HEX_64.fullmatch(checksum):
            raise AuditPolicyContractError(
                f"crates.io lock checksum is missing for {name} {version}"
            )
        rows.append(
            {
                "name": name,
                "version": version,
                "checksum": checksum,
                "source": source,
                "index_path": _crates_io_index_path(name),
            }
        )
    if not rows:
        raise AuditPolicyContractError("Cargo.lock contains no crates.io packages")
    rows.sort(key=lambda row: (row["name"].lower(), row["version"], row["checksum"]))
    identities = [(row["name"], row["version"], row["checksum"]) for row in rows]
    if len(identities) != len(set(identities)):
        raise AuditPolicyContractError("Cargo.lock repeats a crates.io package identity")
    lower_names: dict[str, str] = {}
    for row in rows:
        previous = lower_names.setdefault(row["name"].lower(), row["name"])
        if previous != row["name"]:
            raise AuditPolicyContractError(
                "Cargo.lock contains case-colliding crates.io package names"
            )
    return rows


def _parse_http_date(value: str, field: str) -> datetime:
    try:
        parsed = parsedate_to_datetime(value)
    except (TypeError, ValueError) as error:
        raise AuditPolicyContractError(f"sparse-index {field} is invalid") from error
    if parsed.tzinfo is None:
        raise AuditPolicyContractError(f"sparse-index {field} lacks a timezone")
    return parsed.astimezone(timezone.utc)


def _verify_sparse_document(
    document: SparseIndexDocument, *, expected_url: str, now: datetime
) -> None:
    if document.url != expected_url:
        raise AuditPolicyContractError("crates.io sparse-index response redirected")
    if document.content_length != len(document.body):
        raise AuditPolicyContractError("crates.io sparse-index response is partial")
    if document.content_length <= 0 or document.content_length > SPARSE_RESPONSE_MAX_BYTES:
        raise AuditPolicyContractError("crates.io sparse-index response size is invalid")
    if not document.etag and not document.last_modified:
        raise AuditPolicyContractError(
            "crates.io sparse-index response lacks a cache validator"
        )
    if not isinstance(document.age_seconds, int) or isinstance(
        document.age_seconds, bool
    ) or document.age_seconds < 0:
        raise AuditPolicyContractError("crates.io sparse-index Age is invalid")
    response_date = _parse_http_date(document.response_date_utc, "Date")
    observed_at = now.astimezone(timezone.utc)
    if response_date > observed_at + timedelta(minutes=5):
        raise AuditPolicyContractError("crates.io sparse-index response is future-dated")
    if observed_at - response_date > SPARSE_RESPONSE_MAX_AGE:
        raise AuditPolicyContractError("crates.io sparse-index response is stale")
    if timedelta(seconds=document.age_seconds) > SPARSE_RESPONSE_MAX_AGE:
        raise AuditPolicyContractError("crates.io sparse-index cache age is stale")


def _fetch_sparse_document(url: str, now: datetime) -> SparseIndexDocument:
    request = Request(
        url,
        headers={
            "Accept": "application/json, application/octet-stream",
            "Cache-Control": "no-cache",
            "Pragma": "no-cache",
            "User-Agent": "witness-audit-policy-contract/1",
        },
        method="GET",
    )
    document: SparseIndexDocument | None = None
    terminal_error: BaseException | None = None
    for attempt in range(SPARSE_FETCH_ATTEMPTS):
        try:
            with urlopen(request, timeout=30) as response:
                if getattr(response, "status", None) != 200:
                    raise AuditPolicyContractError(
                        "crates.io sparse-index request did not return HTTP 200"
                    )
                final_url = response.geturl()
                raw_length = response.headers.get("Content-Length")
                if raw_length is None or not raw_length.isdecimal():
                    raise AuditPolicyContractError(
                        "crates.io sparse-index Content-Length is missing or invalid"
                    )
                content_length = int(raw_length)
                if content_length <= 0 or content_length > SPARSE_RESPONSE_MAX_BYTES:
                    raise AuditPolicyContractError(
                        "crates.io sparse-index response size is invalid"
                    )
                body = response.read(content_length + 1)
                age = response.headers.get("Age", "0")
                if not age.isdecimal():
                    raise AuditPolicyContractError(
                        "crates.io sparse-index Age is invalid"
                    )
                date = response.headers.get("Date")
                if not isinstance(date, str) or not date:
                    raise AuditPolicyContractError(
                        "crates.io sparse-index Date is missing"
                    )
                document = SparseIndexDocument(
                    url=final_url,
                    body=body,
                    etag=response.headers.get("ETag"),
                    last_modified=response.headers.get("Last-Modified"),
                    response_date_utc=date,
                    age_seconds=int(age),
                    content_length=content_length,
                )
            break
        except HTTPError as error:
            terminal_error = error
            if error.code not in {429, 500, 502, 503, 504}:
                break
        except (URLError, TimeoutError, OSError) as error:
            terminal_error = error
        if attempt + 1 < SPARSE_FETCH_ATTEMPTS:
            time.sleep(0.25 * (2**attempt))
    if document is None:
        raise AuditPolicyContractError(
            "crates.io sparse-index lookup was unavailable after bounded retries"
        ) from terminal_error
    _verify_sparse_document(document, expected_url=url, now=now)
    return document


def _document_evidence(document: SparseIndexDocument) -> dict[str, Any]:
    return {
        "url": document.url,
        "etag": document.etag,
        "last_modified": document.last_modified,
        "response_date_utc": _parse_http_date(
            document.response_date_utc, "Date"
        ).isoformat().replace("+00:00", "Z"),
        "age_seconds": document.age_seconds,
        "content_length": document.content_length,
        "sha256": hashlib.sha256(document.body).hexdigest(),
    }


def collect_yanked_completion(
    lock_path: Path,
    *,
    fetcher: Any = None,
    now: datetime,
) -> dict[str, Any]:
    """Prove a fresh crates.io yanked lookup for every crates.io lock row."""

    observed_at = _freeze_evaluation_time(now)
    active_fetcher = fetcher or _fetch_sparse_document

    config_url = EXPECTED_CRATES_IO_SPARSE_URL + "config.json"
    config_document = active_fetcher(config_url, observed_at)
    _verify_sparse_document(config_document, expected_url=config_url, now=observed_at)
    try:
        config = json.loads(config_document.body)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise AuditPolicyContractError(
            "crates.io sparse-index config is corrupt"
        ) from error
    if config != EXPECTED_CRATES_IO_CONFIG:
        raise AuditPolicyContractError("crates.io sparse-index config identity drifted")

    rows = _crates_io_lock_rows(lock_path)
    names = sorted({row["name"] for row in rows}, key=str.lower)
    documents: dict[str, SparseIndexDocument] = {}
    with ThreadPoolExecutor(
        max_workers=min(SPARSE_FETCH_WORKERS, len(names))
    ) as executor:
        pending = {
            executor.submit(
                active_fetcher,
                EXPECTED_CRATES_IO_SPARSE_URL + _crates_io_index_path(name),
                observed_at,
            ): name
            for name in names
        }
        for future in as_completed(pending):
            name = pending[future]
            try:
                documents[name] = future.result()
            except AuditPolicyContractError:
                raise
            except Exception as error:
                raise AuditPolicyContractError(
                    f"crates.io sparse-index lookup failed for {name}"
                ) from error

    parsed_entries: dict[str, dict[str, dict[str, Any]]] = {}
    response_evidence: list[dict[str, Any]] = []
    for name in names:
        url = EXPECTED_CRATES_IO_SPARSE_URL + _crates_io_index_path(name)
        document = documents[name]
        _verify_sparse_document(document, expected_url=url, now=observed_at)
        versions: dict[str, dict[str, Any]] = {}
        try:
            lines = document.body.decode("utf-8").splitlines()
        except UnicodeDecodeError as error:
            raise AuditPolicyContractError(
                f"crates.io sparse-index entry is corrupt for {name}"
            ) from error
        if not lines:
            raise AuditPolicyContractError(
                f"crates.io sparse-index entry is empty for {name}"
            )
        for line in lines:
            try:
                entry = json.loads(line)
            except json.JSONDecodeError as error:
                raise AuditPolicyContractError(
                    f"crates.io sparse-index entry is corrupt for {name}"
                ) from error
            if not isinstance(entry, dict):
                raise AuditPolicyContractError(
                    f"crates.io sparse-index row is malformed for {name}"
                )
            entry_name = entry.get("name")
            version = entry.get("vers")
            checksum = entry.get("cksum")
            yanked = entry.get("yanked")
            if (
                entry_name != name
                or not isinstance(version, str)
                or not version
                or not isinstance(checksum, str)
                or not HEX_64.fullmatch(checksum)
                or not isinstance(yanked, bool)
            ):
                raise AuditPolicyContractError(
                    f"crates.io sparse-index row is malformed for {name}"
                )
            if version in versions:
                raise AuditPolicyContractError(
                    f"crates.io sparse-index repeats {name} {version}"
                )
            versions[version] = {"checksum": checksum, "yanked": yanked}
        parsed_entries[name] = versions
        response_evidence.append(
            {"name": name, "index_path": _crates_io_index_path(name), **_document_evidence(document)}
        )

    package_evidence: list[dict[str, Any]] = []
    for row in rows:
        selected = parsed_entries[row["name"]].get(row["version"])
        if not isinstance(selected, dict):
            raise AuditPolicyContractError(
                f"crates.io sparse-index is missing {row['name']} {row['version']}"
            )
        if selected.get("checksum") != row["checksum"]:
            raise AuditPolicyContractError(
                f"crates.io sparse-index checksum drifted for {row['name']} {row['version']}"
            )
        if selected.get("yanked") is not False:
            raise AuditPolicyContractError(
                f"locked crates.io package is yanked: {row['name']} {row['version']}"
            )
        package_evidence.append({**row, "yanked": False})

    completion_material = {
        "source": EXPECTED_CRATES_IO_SPARSE_URL,
        "packages": package_evidence,
        "responses": response_evidence,
    }
    completion_sha256 = hashlib.sha256(
        json.dumps(
            completion_material, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
    ).hexdigest()
    return {
        "schema_version": 1,
        "status": "complete-no-yanked-lock-rows",
        "observed_at_utc": observed_at.isoformat().replace("+00:00", "Z"),
        "source": {
            "sparse_index_url": EXPECTED_CRATES_IO_SPARSE_URL,
            "config": _document_evidence(config_document),
            "config_identity": EXPECTED_CRATES_IO_CONFIG,
            "freshness_max_age_seconds": int(
                SPARSE_RESPONSE_MAX_AGE.total_seconds()
            ),
            "package_file_count": len(response_evidence),
            "package_files": response_evidence,
        },
        "locked_crates_io_package_count": len(package_evidence),
        "completed_lookup_count": len(package_evidence),
        "packages": package_evidence,
        "completion_sha256": completion_sha256,
    }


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


def _load_toolchain_contract(root: Path) -> dict[str, Any]:
    relative_path = "rust-toolchain.toml"
    parsed = tomllib.loads((root / relative_path).read_text(encoding="utf-8"))
    expected = {
        "channel": EXPECTED_TOOLCHAIN_RELEASE,
        "components": ["clippy", "rustfmt"],
        "profile": "minimal",
    }
    if parsed != {"toolchain": expected}:
        raise AuditPolicyContractError("rust-toolchain.toml drifted from the exact gate")
    return {
        "path": relative_path,
        "git_blob": _committed_blob(root, relative_path),
        **expected,
    }


def _parse_verbose_tool_output(
    label: str, output: str, *, expected_commit: str
) -> dict[str, str]:
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    if not lines or not lines[0].startswith(f"{label} {EXPECTED_TOOLCHAIN_RELEASE} "):
        raise AuditPolicyContractError(
            f"{label} version is not exactly {EXPECTED_TOOLCHAIN_RELEASE}"
        )
    fields: dict[str, str] = {}
    for line in lines[1:]:
        if ": " not in line:
            continue
        key, value = line.split(": ", 1)
        if key in fields:
            raise AuditPolicyContractError(f"{label} version output repeats {key}")
        fields[key] = value
    if fields.get("release") != EXPECTED_TOOLCHAIN_RELEASE:
        raise AuditPolicyContractError(
            f"{label} release is not exactly {EXPECTED_TOOLCHAIN_RELEASE}"
        )
    if fields.get("commit-hash") != expected_commit:
        raise AuditPolicyContractError(f"{label} commit identity drifted")
    host = fields.get("host")
    if not isinstance(host, str) or not host:
        raise AuditPolicyContractError(f"{label} host identity is missing")
    return {
        "version": lines[0],
        "release": fields["release"],
        "commit_hash": fields["commit-hash"],
        "host": host,
    }


def _snapshot_rust_tool(
    label: str, executable: Path, root: Path, *, expected_commit: str
) -> dict[str, str]:
    digest_before = hashlib.sha256(executable.read_bytes()).hexdigest()
    result = _run([str(executable), "--version", "--verbose"], cwd=root)
    digest_after = hashlib.sha256(executable.read_bytes()).hexdigest()
    verify_stable_identity(f"{label} executable during identity check", digest_before, digest_after)
    return {
        "path_kind": "resolved-executable",
        "sha256": digest_before,
        **_parse_verbose_tool_output(label, result.stdout, expected_commit=expected_commit),
    }


def _snapshot_scanner(scanner: Path, root: Path) -> dict[str, str]:
    digest_before = hashlib.sha256(scanner.read_bytes()).hexdigest()
    version = _run([str(scanner), "audit", "--version"], cwd=root).stdout.strip()
    digest_after = hashlib.sha256(scanner.read_bytes()).hexdigest()
    verify_stable_identity(
        "cargo-audit executable during identity check", digest_before, digest_after
    )
    if version != "cargo-audit-audit 0.22.2":
        raise AuditPolicyContractError("cargo-audit version is not exactly 0.22.2")
    return {
        "path_kind": "resolved-executable",
        "version": version,
        "sha256": digest_before,
    }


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
    scanner_identity: dict[str, str],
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
        "scanner": scanner_identity,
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


def _semantic_identity_sha256(identities: list[str] | tuple[str, ...]) -> str:
    material = "".join(f"{identity}\n" for identity in sorted(set(identities)))
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def _parse_package_rows(output: str) -> ParsedPackageRows:
    meaningful = [line.strip() for line in output.splitlines() if line.strip()]
    if not meaningful:
        raise AuditPolicyContractError("cargo-tree output is empty")
    rows: list[str] = []
    for line_number, line in enumerate(meaningful, start=1):
        match = PACKAGE_LINE.fullmatch(line)
        if match is None:
            raise AuditPolicyContractError(
                f"cargo-tree row {line_number} is not a complete package identity: {line!r}"
            )
        rows.append(f"{match.group('name')} v{match.group('version')}")
    identities = tuple(sorted(set(rows)))
    return ParsedPackageRows(
        rows=tuple(rows),
        discovered_row_count=len(meaningful),
        parsed_row_count=len(rows),
        semantic_identities=identities,
        semantic_sha256=_semantic_identity_sha256(identities),
    )


def _collect_graphs(
    root: Path, cargo: Path
) -> tuple[dict[str, dict[str, list[str]]], dict[str, dict[str, Any]]]:
    common = [
        "--target",
        "all",
        "--locked",
        "--offline",
        "--prefix",
        "none",
        "--format",
        "{p}",
    ]

    observations: dict[str, dict[str, Any]] = {}

    def cargo_tree(
        evidence_id: str,
        arguments: list[str],
        *,
        package_scope: str,
        feature_scope: str,
    ) -> ParsedPackageRows:
        command = [str(cargo), "tree", *arguments, *common]
        result = _run(command, cwd=root)
        parsed = _parse_package_rows(result.stdout)
        observations[evidence_id] = {
            "argv": command[1:],
            "package_scope": package_scope,
            "feature_scope": feature_scope,
            "target_scope": "all",
            "locked": True,
            "offline": True,
            "prefix": "none",
            "format": "{p}",
            "discovered_row_count": parsed.discovered_row_count,
            "parsed_row_count": parsed.parsed_row_count,
            "discovered_semantic_identity_count": len(
                parsed.semantic_identities
            ),
            "discovered_semantic_sha256": parsed.semantic_sha256,
        }
        return parsed

    def bind_selection(evidence_id: str, rows: list[str] | tuple[str, ...]) -> None:
        identities = sorted(set(rows))
        observations[evidence_id]["selected_semantic_identities"] = identities
        observations[evidence_id]["selected_semantic_identity_count"] = len(
            identities
        )
        observations[evidence_id]["selected_semantic_sha256"] = (
            _semantic_identity_sha256(identities)
        )

    graphs: dict[str, dict[str, list[str]]] = {
        "aggregate-tor-target-all": {},
        "aggregate-default-target-all": {},
        "core-default-target-all": {},
        "workspace-all-features-target-all": {},
    }
    for package in ("rsa", "paste"):
        inverse = cargo_tree(
            f"aggregate-tor-target-all:{package}-inverse",
            [
                "-i",
                package,
                "-p",
                "itasha-report-aggregate",
                "--features",
                "tor",
                "--depth",
                "1",
            ],
            package_scope="itasha-report-aggregate",
            feature_scope="features=tor",
        )
        if inverse.rows[0].split()[0] != package:
            raise AuditPolicyContractError(
                f"{package} aggregate-tor-target-all graph is missing"
            )
        selected = list(inverse.rows[1:])
        if not selected:
            raise AuditPolicyContractError(
                f"{package} aggregate-tor-target-all direct dependents are empty"
            )
        graphs["aggregate-tor-target-all"][package] = selected
        bind_selection(f"aggregate-tor-target-all:{package}-inverse", selected)

    aggregate_default = cargo_tree(
        "aggregate-default-target-all:full",
        ["-p", "itasha-report-aggregate", "--no-default-features"],
        package_scope="itasha-report-aggregate",
        feature_scope="no-default-features",
    )
    bind_selection(
        "aggregate-default-target-all:full", aggregate_default.semantic_identities
    )
    core_default = cargo_tree(
        "core-default-target-all:full",
        ["-p", "itasha-report-core", "--no-default-features"],
        package_scope="itasha-report-core",
        feature_scope="no-default-features",
    )
    bind_selection("core-default-target-all:full", core_default.semantic_identities)
    for package in ("rsa", "paste"):
        graphs["aggregate-default-target-all"][package] = (
            [row for row in aggregate_default.semantic_identities if row.split()[0] == package]
        )
        graphs["core-default-target-all"][package] = (
            [row for row in core_default.semantic_identities if row.split()[0] == package]
        )

    workspace_all = cargo_tree(
        "workspace-all-features-target-all:full",
        ["--workspace", "--all-features"],
        package_scope="workspace",
        feature_scope="all-features",
    )
    bind_selection(
        "workspace-all-features-target-all:full",
        workspace_all.semantic_identities,
    )
    graphs["workspace-all-features-target-all"]["bincode"] = (
        [
            row
            for row in workspace_all.semantic_identities
            if row.split()[0] == "bincode"
        ]
    )
    return graphs, observations


def execute_contract(
    root: Path,
    *,
    cargo_audit: str,
    cargo: str,
    rustc: str,
    evaluation_time: datetime,
) -> dict[str, Any]:
    observed_at = _freeze_evaluation_time(evaluation_time)
    policy = load_policy(root, now=observed_at)
    policy_blob = _committed_blob(root, POLICY_RELATIVE.as_posix())
    cargo_home, cargo_home_source = _cargo_home()
    configuration = resolve_configuration(root, cargo_home)
    verify_control_environment(dict(os.environ))
    configuration["cargo_home_source"] = cargo_home_source
    configuration["control_environment"] = "no cargo-audit/rustsec overrides"

    scanner = _resolve_executable(cargo_audit)
    cargo_executable = _resolve_executable(cargo)
    rustc_executable = _resolve_executable(rustc)
    toolchain = _load_toolchain_contract(root)
    scanner_identity = _snapshot_scanner(scanner, root)
    cargo_identity = _snapshot_rust_tool(
        "cargo", cargo_executable, root, expected_commit=EXPECTED_CARGO_COMMIT
    )
    rustc_identity = _snapshot_rust_tool(
        "rustc", rustc_executable, root, expected_commit=EXPECTED_RUSTC_COMMIT
    )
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
        root, scanner_identity, database_path, effective_result
    )
    effective_evidence = verify_audit_result(
        policy, effective_result, source, now=observed_at
    )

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
    yanked_completion = collect_yanked_completion(
        root / "Cargo.lock", now=observed_at
    )
    graphs, graph_observations = _collect_graphs(root, cargo_executable)
    exception_evidence = verify_exception_evidence(
        policy, policy_free_result, lock_packages, graphs
    )
    final_policy = load_policy(root, now=observed_at)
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
        root, scanner_identity, database_path, effective_result
    )["lockfile"]
    verify_stable_identity("Cargo.lock", source["lockfile"], final_lock)
    verify_stable_identity(
        "cargo-audit executable",
        scanner_identity,
        _snapshot_scanner(scanner, root),
    )
    verify_stable_identity(
        "Cargo executable",
        cargo_identity,
        _snapshot_rust_tool(
            "cargo", cargo_executable, root, expected_commit=EXPECTED_CARGO_COMMIT
        ),
    )
    verify_stable_identity(
        "rustc executable",
        rustc_identity,
        _snapshot_rust_tool(
            "rustc", rustc_executable, root, expected_commit=EXPECTED_RUSTC_COMMIT
        ),
    )
    effective_evidence["configuration_resolution"] = configuration
    effective_evidence["policy_git_blob"] = policy_blob
    effective_evidence["invocation"] = display_invocation
    effective_evidence["policy_free"] = exception_evidence
    effective_evidence["yanked"] = yanked_completion
    effective_evidence["toolchain"] = {
        **toolchain,
        "cargo": cargo_identity,
        "rustc": rustc_identity,
    }
    effective_evidence["graph_tool"] = {
        **cargo_identity,
        "profiles": sorted(graphs),
        "target": "all",
        "locked": True,
        "offline": True,
        "observations": graph_observations,
    }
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
    parser.add_argument("--rustc", default="rustc")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        root = resolve_repository_root(Path.cwd())
        evidence = execute_contract(
            root,
            cargo_audit=args.cargo_audit,
            cargo=args.cargo,
            rustc=args.rustc,
            evaluation_time=datetime.now(timezone.utc),
        )
    except (AuditPolicyContractError, OSError, tomllib.TOMLDecodeError) as error:
        print(f"audit-policy-contract: {error}", file=sys.stderr)
        return 1
    print(json.dumps(evidence, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
