from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import tempfile
import unittest

from tools.audit_policy_contract import (
    AuditPolicyContractError,
    EXPECTED_DATABASE_URL,
    EXPECTED_INFORMATIONAL_WARNINGS,
    load_lock_packages,
    load_policy,
    resolve_configuration,
    resolve_repository_root,
    verify_audit_result,
    verify_control_environment,
    verify_database_identity,
    verify_exception_evidence,
    verify_invocation,
    verify_stable_identity,
)


ROOT = Path(__file__).resolve().parents[2]
EXPECTED_IGNORES = (
    "RUSTSEC-2023-0071",
    "RUSTSEC-2024-0436",
    "RUSTSEC-2025-0141",
)
EXPECTED_PACKAGES = {
    "RUSTSEC-2023-0071": (
        "rsa",
        "0.9.10",
        "b8573f03f5883dcaebdfcf4725caa1ecb9c15b2ef50c43a07b816e06799bb12d",
    ),
    "RUSTSEC-2024-0436": (
        "paste",
        "1.0.15",
        "57c0d7b74b563b49d38dae00a0c37d4d6de9b432382b2892f0574ddcae73fd0a",
    ),
    "RUSTSEC-2025-0141": (
        "bincode",
        "2.0.1",
        "36eaf5d7b090263e8150820482d5d93cd964a81e4019913c972f4edcc6edb740",
    ),
}


def passing_audit_result(ignores: list[str]) -> dict[str, object]:
    return {
        "database": {
            "advisory-count": 1225,
            "last-commit": None,
            "last-updated": None,
        },
        "lockfile": {"dependency-count": 607},
        "settings": {
            "target_arch": [],
            "target_os": [],
            "severity": "none",
            "ignore": ignores,
            "informational_warnings": list(EXPECTED_INFORMATIONAL_WARNINGS),
        },
        "vulnerabilities": {"found": False, "count": 0, "list": []},
        "warnings": {},
    }


def passing_source_identity() -> dict[str, object]:
    return {
        "database": {
            "path_kind": "cargo-home-default",
            "origin_url": EXPECTED_DATABASE_URL,
            "commit": "b" * 40,
            "commit_time_utc": "2026-08-21T06:28:40Z",
            "clean": True,
            "advisory_count": 1225,
        },
        "lockfile": {
            "path": "Cargo.lock",
            "sha256": "a" * 64,
            "git_blob": "c" * 40,
            "dependency_count": 607,
        },
        "scanner": {
            "version": "cargo-audit-audit 0.22.2",
            "sha256": "d" * 64,
        },
    }


def policy_free_result() -> dict[str, object]:
    findings: list[dict[str, object]] = []
    warnings: list[dict[str, object]] = []
    for advisory_id, (name, version, checksum) in EXPECTED_PACKAGES.items():
        item = {
            "advisory": {"id": advisory_id},
            "package": {
                "name": name,
                "version": version,
                "checksum": checksum,
            },
        }
        if advisory_id == "RUSTSEC-2023-0071":
            findings.append(item)
        else:
            warnings.append(item)
    result = passing_audit_result([])
    result["settings"]["severity"] = None  # type: ignore[index]
    result["vulnerabilities"] = {
        "found": True,
        "count": 1,
        "list": findings,
    }
    result["warnings"] = {"unmaintained": warnings}
    return result


def passing_graphs() -> dict[str, dict[str, list[str]]]:
    return {
        "aggregate-tor": {
            "rsa": [
                "ssh-key-fork-arti v0.6.7",
                "tor-key-forge v0.43.0",
                "tor-llcrypto v0.43.0",
            ],
            "paste": [
                "slotmap-careful v0.7.0",
                "tor-basic-utils v0.43.0",
                "tor-cell v0.43.0",
                "tor-config v0.43.0",
                "tor-dirmgr v0.43.0",
                "tor-error v0.43.0",
                "tor-hscrypto v0.43.0",
                "tor-key-forge v0.43.0",
                "tor-memquota v0.43.0",
                "tor-memquota-cost v0.43.0",
                "tor-netdoc v0.43.0",
                "tor-persist v0.43.0",
                "tor-protover v0.43.0",
                "tor-rtcompat v0.43.0",
            ],
        },
        "aggregate-default": {"rsa": [], "paste": []},
        "core-default": {"rsa": [], "paste": []},
        "workspace-all-features-target-all": {"bincode": []},
    }


class AuditPolicyContractTests(unittest.TestCase):
    def test_wrong_cwd_cannot_bypass_repository_policy(self) -> None:
        with self.assertRaisesRegex(
            AuditPolicyContractError, "must run from the repository root"
        ):
            resolve_repository_root(ROOT / "crates" / "itasha-report-core")

    def test_project_policy_wins_and_home_policy_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            cargo_home = Path(directory)
            self.assertEqual(
                resolve_configuration(ROOT, cargo_home)["selected"],
                ".cargo/audit.toml",
            )
            (cargo_home / "audit.toml").write_text(
                '[advisories]\nseverity_threshold = "critical"\n',
                encoding="utf-8",
            )
            with self.assertRaisesRegex(AuditPolicyContractError, "home.*audit.toml"):
                resolve_configuration(ROOT, cargo_home)

    def test_committed_policy_rejects_every_scan_reduction(self) -> None:
        original = (ROOT / ".cargo" / "audit.toml").read_text(encoding="utf-8")
        hostile_replacements = {
            "severity": (
                'severity_threshold = "none"',
                'severity_threshold = "critical"',
            ),
            "target": ('arch = []', 'arch = ["x86_64"]'),
            "warnings": (
                'informational_warnings = ["unmaintained", "unsound", "notice"]',
                'informational_warnings = ["notice"]',
            ),
            "alternate-database": (EXPECTED_DATABASE_URL, "https://invalid.test/db"),
            "no-fetch": ("fetch = true", "fetch = false"),
            "allow-stale": ("stale = false", "stale = true"),
            "no-yanked": ("enabled = true", "enabled = false"),
        }
        for name, (old, new) in hostile_replacements.items():
            with self.subTest(name=name), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                (root / ".cargo").mkdir()
                (root / "Cargo.toml").write_text(
                    (ROOT / "Cargo.toml").read_text(encoding="utf-8"),
                    encoding="utf-8",
                )
                self.assertIn(old, original)
                (root / ".cargo" / "audit.toml").write_text(
                    original.replace(old, new, 1), encoding="utf-8"
                )
                with self.assertRaises(AuditPolicyContractError):
                    load_policy(root)

    def test_runtime_settings_reject_all_hostile_reductions(self) -> None:
        policy = load_policy(ROOT)
        source = passing_source_identity()
        mutations = {
            "severity": ("settings", "severity", "critical"),
            "target-arch": ("settings", "target_arch", ["made-up-arch"]),
            "target-os": ("settings", "target_os", ["made-up-os"]),
            "warnings": ("settings", "informational_warnings", []),
            "database": ("database", "advisory-count", None),
            "lockfile": ("lockfile", "dependency-count", None),
        }
        for name, (section, key, value) in mutations.items():
            with self.subTest(name=name):
                hostile = passing_audit_result(list(EXPECTED_IGNORES))
                hostile[section][key] = value  # type: ignore[index]
                with self.assertRaises(AuditPolicyContractError):
                    verify_audit_result(policy, hostile, source)

    def test_invocation_is_fixed_and_cannot_override_policy(self) -> None:
        exact = ["cargo-audit", "audit", "--deny", "warnings", "--json"]
        verify_invocation(exact)
        for extra in (
            ["--ignore", "RUSTSEC-9999-9999"],
            ["--target-os", "made-up-os"],
            ["--target-arch", "made-up-arch"],
            ["--db", "alternate-db"],
            ["--no-fetch"],
            ["--stale"],
            ["--no-yanked"],
        ):
            with self.subTest(extra=extra):
                with self.assertRaises(AuditPolicyContractError):
                    verify_invocation([*exact, *extra])

    def test_environment_cannot_override_audit_or_registry_inputs(self) -> None:
        verify_control_environment({"CARGO_HOME": "/isolated/cargo-home"})
        for name in (
            "CARGO_AUDIT_DB",
            "RUSTSEC_ADVISORY_DB",
            "CARGO_NET_OFFLINE",
            "CARGO_REGISTRIES_CRATES_IO_INDEX",
            "CARGO_REGISTRIES_CRATES_IO_PROTOCOL",
            "GIT_CONFIG_COUNT",
            "GIT_CONFIG_GLOBAL",
            "GIT_DIR",
            "GIT_WORK_TREE",
        ):
            with self.subTest(name=name):
                with self.assertRaises(AuditPolicyContractError):
                    verify_control_environment({name: "hostile"})

    def test_scan_inputs_cannot_change_between_execution_and_attestation(self) -> None:
        verify_stable_identity("policy", "same", "same")
        for label in ("audit policy", "Cargo.lock", "advisory database"):
            with self.subTest(label=label):
                with self.assertRaisesRegex(
                    AuditPolicyContractError, "changed during gate execution"
                ):
                    verify_stable_identity(label, {"before": 1}, {"after": 2})

    def test_database_identity_is_typed_fresh_clean_and_canonical(self) -> None:
        identity = passing_source_identity()["database"]
        now = datetime(2026, 8, 23, tzinfo=timezone.utc)
        verify_database_identity(identity, now=now)
        hostile = {
            "alternate": {**identity, "path_kind": "cli-override"},
            "url": {**identity, "origin_url": "https://invalid.test/db"},
            "dirty": {**identity, "clean": False},
            "missing-commit": {**identity, "commit": None},
            "stale": {
                **identity,
                "commit_time_utc": (now - timedelta(days=91)).isoformat(),
            },
        }
        for name, candidate in hostile.items():
            with self.subTest(name=name):
                with self.assertRaises(AuditPolicyContractError):
                    verify_database_identity(candidate, now=now)

    def test_effective_result_binds_exact_policy_and_source_identities(self) -> None:
        policy = load_policy(ROOT)
        source = passing_source_identity()
        evidence = verify_audit_result(
            policy, passing_audit_result(list(EXPECTED_IGNORES)), source
        )
        self.assertEqual(evidence["resolved_policy"], ".cargo/audit.toml")
        self.assertEqual(evidence["ignored_advisories"], list(EXPECTED_IGNORES))
        self.assertEqual(evidence["database"]["commit"], "b" * 40)
        self.assertEqual(evidence["lockfile"]["sha256"], "a" * 64)
        self.assertEqual(
            evidence["effective_result"], "green-under-committed-exceptions"
        )
        self.assertIs(evidence["zero_advisory_or_zero_risk_claim"], False)
        self.assertNotIn(str(ROOT), json.dumps(evidence))

    def test_policy_free_findings_and_all_graph_profiles_are_exact(self) -> None:
        policy = load_policy(ROOT)
        lock_packages = load_lock_packages(ROOT / "Cargo.lock")
        evidence = verify_exception_evidence(
            policy,
            policy_free_result(),
            lock_packages,
            passing_graphs(),
        )
        self.assertEqual(evidence["finding_ids"], list(EXPECTED_IGNORES))
        self.assertEqual(
            len(evidence["packages"]["paste"]["direct_dependents"]), 14
        )

        hostile_cases: dict[str, tuple[dict[str, object], dict, dict]] = {}
        removed = policy_free_result()
        removed["warnings"]["unmaintained"].pop()  # type: ignore[index]
        hostile_cases["stale-ignore"] = (removed, lock_packages, passing_graphs())
        extra = policy_free_result()
        extra["warnings"]["unmaintained"].append(  # type: ignore[index]
            {
                "advisory": {"id": "RUSTSEC-9999-9999"},
                "package": {"name": "new", "version": "1.0.0", "checksum": "e" * 64},
            }
        )
        hostile_cases["new-finding"] = (extra, lock_packages, passing_graphs())
        wrong_version = deepcopy(lock_packages)
        wrong_version["paste"]["version"] = "9.9.9"
        hostile_cases["version"] = (
            policy_free_result(), wrong_version, passing_graphs()
        )
        wrong_checksum = deepcopy(lock_packages)
        wrong_checksum["rsa"]["checksum"] = "f" * 64
        hostile_cases["checksum"] = (
            policy_free_result(), wrong_checksum, passing_graphs()
        )
        new_dependent = passing_graphs()
        new_dependent["aggregate-tor"]["paste"].append("new-parent v1.0.0")
        hostile_cases["new-direct-dependent"] = (
            policy_free_result(), lock_packages, new_dependent
        )
        wrong_profile = passing_graphs()
        wrong_profile["aggregate-default"]["paste"] = ["paste v1.0.15"]
        hostile_cases["profile"] = (
            policy_free_result(), lock_packages, wrong_profile
        )

        for name, (audit_result, packages, graphs) in hostile_cases.items():
            with self.subTest(name=name):
                with self.assertRaises(AuditPolicyContractError):
                    verify_exception_evidence(
                        policy, audit_result, packages, graphs
                    )

    def test_exception_custody_fails_closed_at_review_by(self) -> None:
        with self.assertRaisesRegex(AuditPolicyContractError, "requires review by"):
            load_policy(ROOT, now=datetime(2026, 9, 20, tzinfo=timezone.utc))


if __name__ == "__main__":
    unittest.main()
