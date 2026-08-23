from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tomllib
from typing import Any


POLICY_RELATIVE = Path(".cargo/audit.toml")
EXCEPTION_PREFIX = "# audit-exception: "
REQUIRED_EXCEPTION_FIELDS = (
    "id",
    "owner",
    "scope",
    "rationale",
    "evidence",
    "review_by_utc",
    "expires_utc",
    "removal_trigger",
)


class AuditPolicyContractError(ValueError):
    """The effective cargo-audit result is not bound to the committed policy."""


@dataclass(frozen=True)
class AuditPolicy:
    relative_path: str
    sha256: str
    ignored_advisories: tuple[str, ...]
    exceptions: tuple[dict[str, str], ...]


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
    workspace_manifest = tomllib.loads(
        (root / "Cargo.toml").read_text(encoding="utf-8")
    )
    repository_url = workspace_manifest["workspace"]["package"]["repository"]
    expected_owner = "repository:" + repository_url.removeprefix(
        "https://github.com/"
    ).rstrip("/")
    ignored = parsed_policy.get("advisories", {}).get("ignore", [])
    if not isinstance(ignored, list) or not all(
        isinstance(advisory_id, str) and advisory_id for advisory_id in ignored
    ):
        raise AuditPolicyContractError("advisories.ignore must be a list of IDs")
    if len(ignored) != len(set(ignored)):
        raise AuditPolicyContractError("advisories.ignore contains duplicate IDs")

    exceptions: list[dict[str, str]] = []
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
        missing = [field for field in REQUIRED_EXCEPTION_FIELDS if not record.get(field)]
        if missing:
            raise AuditPolicyContractError(
                f"{record.get('id', '<missing-id>')} is missing {', '.join(missing)}"
            )
        if not all(isinstance(record[field], str) for field in REQUIRED_EXCEPTION_FIELDS):
            raise AuditPolicyContractError("audit-exception fields must be strings")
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

    ordered_records = tuple(
        sorted(exceptions, key=lambda record: record["id"])
    )
    return AuditPolicy(
        relative_path=POLICY_RELATIVE.as_posix(),
        sha256=hashlib.sha256(policy_bytes).hexdigest(),
        ignored_advisories=tuple(sorted(ignored)),
        exceptions=ordered_records,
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


def verify_audit_result(policy: AuditPolicy, result: dict[str, Any]) -> dict[str, Any]:
    settings = result.get("settings")
    if not isinstance(settings, dict):
        raise AuditPolicyContractError("cargo-audit JSON is missing settings")
    observed_ignores = settings.get("ignore")
    if not isinstance(observed_ignores, list) or not all(
        isinstance(advisory_id, str) for advisory_id in observed_ignores
    ):
        raise AuditPolicyContractError("cargo-audit JSON has invalid settings.ignore")
    if tuple(sorted(observed_ignores)) != policy.ignored_advisories:
        raise AuditPolicyContractError(
            "cargo-audit resolved ignore identity does not match .cargo/audit.toml"
        )

    vulnerabilities = result.get("vulnerabilities")
    warnings = result.get("warnings")
    if not isinstance(vulnerabilities, dict) or vulnerabilities.get("found") is not False:
        raise AuditPolicyContractError("effective audit result is not vulnerability-clean")
    if warnings != {}:
        raise AuditPolicyContractError("effective audit result contains warnings")

    database = result.get("database")
    lockfile = result.get("lockfile")
    if not isinstance(database, dict) or not isinstance(lockfile, dict):
        raise AuditPolicyContractError("cargo-audit JSON is missing source identity")

    return {
        "schema_version": 1,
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
        "database": {
            "advisory_count": database.get("advisory-count"),
            "last_commit": database.get("last-commit"),
            "last_updated": database.get("last-updated"),
        },
        "lockfile_dependency_count": lockfile.get("dependency-count"),
        "effective_result": "green-under-committed-exceptions",
        "zero_advisory_or_zero_risk_claim": False,
    }


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Bind cargo-audit JSON to the repository-owned exception policy."
    )
    parser.add_argument(
        "--audit-json",
        type=Path,
        required=True,
        help="JSON emitted by cargo audit --deny warnings --json",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        root = resolve_repository_root(Path.cwd())
        policy = load_policy(root)
        audit_result = json.loads(args.audit_json.read_text(encoding="utf-8"))
        evidence = verify_audit_result(policy, audit_result)
    except (AuditPolicyContractError, OSError, json.JSONDecodeError) as error:
        print(f"audit-policy-contract: {error}", file=sys.stderr)
        return 1
    print(json.dumps(evidence, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
