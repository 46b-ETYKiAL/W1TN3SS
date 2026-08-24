from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from tools.audit_policy_contract import (
    AuditPolicyContractError,
    EXPECTED_CARGO_COMMIT,
    EXPECTED_CRATES_IO_CONFIG,
    EXPECTED_CRATES_IO_LOCK_SOURCE,
    EXPECTED_CRATES_IO_SPARSE_URL,
    EXPECTED_DATABASE_URL,
    EXPECTED_INFORMATIONAL_WARNINGS,
    EXPECTED_RUSTC_COMMIT,
    SparseIndexDocument,
    _collect_graphs,
    _parse_package_rows,
    collect_yanked_completion,
    execute_contract,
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
EVALUATION_NOW = datetime(2026, 8, 23, 12, 0, tzinfo=timezone.utc)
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
            "remote_head": "b" * 40,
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
            "path_kind": "resolved-executable",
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
        "aggregate-tor-target-all": {
            "rsa": [
                "ssh-key-fork-arti v0.6.7",
                "tor-key-forge v0.43.0",
                "tor-llcrypto v0.43.0",
            ],
            "paste": [
                "pwd-grp v1.0.2",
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
        "aggregate-default-target-all": {"rsa": [], "paste": []},
        "core-default-target-all": {"rsa": [], "paste": []},
        "workspace-all-features-target-all": {"bincode": []},
    }


SPARSE_NOW = EVALUATION_NOW
SPARSE_DATE = "Sun, 23 Aug 2026 12:00:00 GMT"
SPARSE_CHECKSUM = "a" * 64


def sparse_document(
    url: str,
    body: bytes,
    *,
    date: str = SPARSE_DATE,
    content_length: int | None = None,
) -> SparseIndexDocument:
    return SparseIndexDocument(
        url=url,
        body=body,
        etag='"fixture-etag"',
        last_modified=None,
        response_date_utc=date,
        age_seconds=0,
        content_length=len(body) if content_length is None else content_length,
    )


def sparse_index_body(*, version: str = "1.2.3", yanked: bool = False) -> bytes:
    return (
        json.dumps(
            {
                "name": "demo",
                "vers": version,
                "deps": [],
                "cksum": SPARSE_CHECKSUM,
                "features": {},
                "yanked": yanked,
            },
            separators=(",", ":"),
        )
        + "\n"
    ).encode("utf-8")


def write_sparse_lock(path: Path) -> None:
    path.write_text(
        "\n".join(
            [
                "version = 4",
                "",
                "[[package]]",
                'name = "demo"',
                'version = "1.2.3"',
                f'source = "{EXPECTED_CRATES_IO_LOCK_SOURCE}"',
                f'checksum = "{SPARSE_CHECKSUM}"',
                "",
            ]
        ),
        encoding="utf-8",
    )


def sparse_fetcher(
    index_document: SparseIndexDocument,
    *,
    config_document: SparseIndexDocument | None = None,
    unavailable: bool = False,
):
    config_url = EXPECTED_CRATES_IO_SPARSE_URL + "config.json"
    entry_url = EXPECTED_CRATES_IO_SPARSE_URL + "de/mo/demo"
    config_body = json.dumps(EXPECTED_CRATES_IO_CONFIG).encode("utf-8")
    documents = {
        config_url: config_document or sparse_document(config_url, config_body),
        entry_url: index_document,
    }

    def fetch(url: str, now: datetime) -> SparseIndexDocument:
        self_now = now  # keep the injected completion time load-bearing in fixtures
        if self_now != SPARSE_NOW:
            raise AssertionError("fixture received an unexpected completion time")
        if unavailable and url == entry_url:
            raise AuditPolicyContractError("fixture lookup unavailable")
        return documents[url]

    return fetch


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
                    load_policy(root, now=EVALUATION_NOW)

    def test_runtime_settings_reject_all_hostile_reductions(self) -> None:
        policy = load_policy(ROOT, now=EVALUATION_NOW)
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
                    verify_audit_result(
                        policy, hostile, source, now=EVALUATION_NOW
                    )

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

    def test_cargo_tree_parser_is_total_nonempty_and_semantic(self) -> None:
        parsed = _parse_package_rows(
            "root v1.0.0 (/host/path)\n"
            "dependency v2.0.0\n"
            "dependency v2.0.0 (*)\n"
        )
        self.assertEqual(parsed.discovered_row_count, 3)
        self.assertEqual(parsed.parsed_row_count, 3)
        self.assertEqual(
            parsed.semantic_identities,
            ("dependency v2.0.0", "root v1.0.0"),
        )
        self.assertRegex(parsed.semantic_sha256, r"^[0-9a-f]{64}$")

        for hostile in ("", "\n", "root v1.0.0\nunparsed diagnostic row\n"):
            with self.subTest(hostile=hostile), self.assertRaises(
                AuditPolicyContractError
            ):
                _parse_package_rows(hostile)

    def test_graph_collection_uses_full_nonempty_absence_profiles(self) -> None:
        def fake_run(command, *, cwd, expected_codes=(0,)):
            del cwd, expected_codes
            if "-i" in command:
                package_name = command[command.index("-i") + 1]
                output = (
                    f"{package_name} v1.0.0\n"
                    f"{package_name}-parent v2.0.0\n"
                )
            elif "itasha-report-aggregate" in command:
                output = "itasha-report-aggregate v0.1.0\nsafe v1.0.0\n"
            elif "itasha-report-core" in command:
                output = "itasha-report-core v0.2.0\nsafe v1.0.0\n"
            else:
                self.assertIn("--workspace", command)
                self.assertIn("--all-features", command)
                self.assertNotIn("-i", command)
                output = "itasha-report-core v0.2.0\nsafe v1.0.0\n"
            return subprocess.CompletedProcess(command, 0, output, "")

        with patch("tools.audit_policy_contract._run", side_effect=fake_run):
            graphs, observations = _collect_graphs(ROOT, Path("cargo"))

        self.assertEqual(
            graphs["workspace-all-features-target-all"]["bincode"], []
        )
        self.assertEqual(len(observations), 5)
        for evidence in observations.values():
            self.assertEqual(evidence["target_scope"], "all")
            self.assertGreater(evidence["discovered_row_count"], 0)
            self.assertEqual(
                evidence["discovered_row_count"], evidence["parsed_row_count"]
            )
            self.assertGreater(evidence["selected_semantic_identity_count"], 0)
            self.assertRegex(
                evidence["selected_semantic_sha256"], r"^[0-9a-f]{64}$"
            )

        def empty_workspace(command, *, cwd, expected_codes=(0,)):
            result = fake_run(command, cwd=cwd, expected_codes=expected_codes)
            if "--workspace" in command:
                return subprocess.CompletedProcess(command, 0, "", "")
            return result

        with (
            patch("tools.audit_policy_contract._run", side_effect=empty_workspace),
            self.assertRaisesRegex(AuditPolicyContractError, "output is empty"),
        ):
            _collect_graphs(ROOT, Path("cargo"))

    def test_executor_rejects_scanner_and_cargo_replacement_during_run(self) -> None:
        cargo_output = "\n".join(
            [
                "cargo 1.98.0 (797e8a9bc 2026-08-05)",
                "release: 1.98.0",
                f"commit-hash: {EXPECTED_CARGO_COMMIT}",
                "host: x86_64-unknown-linux-gnu",
            ]
        )
        rustc_output = "\n".join(
            [
                "rustc 1.98.0 (88d9e12ae 2026-08-18)",
                "release: 1.98.0",
                f"commit-hash: {EXPECTED_RUSTC_COMMIT}",
                "host: x86_64-unknown-linux-gnu",
            ]
        )

        def run_scenario(replaced: str) -> None:
            with tempfile.TemporaryDirectory() as directory:
                temporary = Path(directory)
                scanner = temporary / "cargo-audit-fixture"
                cargo = temporary / "cargo-fixture"
                rustc = temporary / "rustc-fixture"
                for executable in (scanner, cargo, rustc):
                    executable.write_bytes(b"initial-executable")
                source_calls = 0

                def fake_run(command, *, cwd, expected_codes=(0,)):
                    del cwd, expected_codes
                    executable_name = Path(command[0]).name
                    if executable_name == scanner.name and command[1:] == [
                        "audit",
                        "--version",
                    ]:
                        output = "cargo-audit-audit 0.22.2\n"
                    elif executable_name == cargo.name and command[1:] == [
                        "--version",
                        "--verbose",
                    ]:
                        output = cargo_output
                    elif executable_name == rustc.name and command[1:] == [
                        "--version",
                        "--verbose",
                    ]:
                        output = rustc_output
                    elif executable_name == scanner.name and "--db" in command:
                        output = json.dumps(policy_free_result())
                    elif executable_name == scanner.name:
                        output = json.dumps(passing_audit_result(list(EXPECTED_IGNORES)))
                    else:
                        raise AssertionError(f"unexpected fixture command: {command}")
                    return subprocess.CompletedProcess(command, 0, output, "")

                def fake_source(root, scanner_identity, database_path, result):
                    nonlocal source_calls
                    del root, database_path, result
                    source_calls += 1
                    if replaced == "scanner" and source_calls == 1:
                        scanner.write_bytes(b"replaced-scanner")
                    source = passing_source_identity()
                    source["scanner"] = scanner_identity
                    return source

                def fake_graphs(root, cargo_path):
                    del root, cargo_path
                    if replaced == "cargo":
                        cargo.write_bytes(b"replaced-cargo")
                    return passing_graphs(), {"fixture": {"target_scope": "all"}}

                with (
                    patch("tools.audit_policy_contract._run", side_effect=fake_run),
                    patch(
                        "tools.audit_policy_contract._collect_source_identity",
                        side_effect=fake_source,
                    ),
                    patch(
                        "tools.audit_policy_contract._collect_database_identity",
                        return_value=passing_source_identity()["database"],
                    ),
                    patch(
                        "tools.audit_policy_contract._collect_graphs",
                        side_effect=fake_graphs,
                    ),
                    patch(
                        "tools.audit_policy_contract.collect_yanked_completion",
                        return_value={"status": "fixture-complete"},
                    ),
                    patch(
                        "tools.audit_policy_contract._cargo_home",
                        return_value=(temporary, "fixture"),
                    ),
                    patch(
                        "tools.audit_policy_contract._committed_blob",
                        return_value="e" * 40,
                    ),
                    patch("tools.audit_policy_contract.verify_control_environment"),
                    self.assertRaisesRegex(
                        AuditPolicyContractError, "changed during gate execution"
                    ),
                ):
                    execute_contract(
                        ROOT,
                        cargo_audit=str(scanner),
                        cargo=str(cargo),
                        rustc=str(rustc),
                        evaluation_time=EVALUATION_NOW,
                    )

        for replaced in ("scanner", "cargo"):
            with self.subTest(replaced=replaced):
                run_scenario(replaced)

    def test_database_identity_is_typed_fresh_clean_and_canonical(self) -> None:
        identity = passing_source_identity()["database"]
        now = datetime(2026, 8, 23, tzinfo=timezone.utc)
        verify_database_identity(identity, now=now)
        hostile = {
            "alternate": {**identity, "path_kind": "cli-override"},
            "url": {**identity, "origin_url": "https://invalid.test/db"},
            "dirty": {**identity, "clean": False},
            "missing-commit": {**identity, "commit": None},
            "missing-remote-head": {
                key: value for key, value in identity.items() if key != "remote_head"
            },
            "null-remote-head": {**identity, "remote_head": None},
            "boolean-remote-head": {**identity, "remote_head": True},
            "malformed-remote-head": {**identity, "remote_head": "not-a-commit"},
            "mismatched-remote-head": {**identity, "remote_head": "c" * 40},
            "stale": {
                **identity,
                "commit_time_utc": (now - timedelta(days=91)).isoformat(),
            },
        }
        for name, candidate in hostile.items():
            with self.subTest(name=name):
                with self.assertRaises(AuditPolicyContractError):
                    verify_database_identity(candidate, now=now)

        commit_time = datetime.fromisoformat(
            identity["commit_time_utc"].replace("Z", "+00:00")  # type: ignore[union-attr]
        )
        verify_database_identity(identity, now=commit_time - timedelta(minutes=5))
        verify_database_identity(identity, now=commit_time + timedelta(days=90))
        for hostile_time in (
            commit_time - timedelta(minutes=5, seconds=1),
            commit_time + timedelta(days=90, seconds=1),
        ):
            with self.subTest(hostile_time=hostile_time), self.assertRaises(
                AuditPolicyContractError
            ):
                verify_database_identity(identity, now=hostile_time)

    def test_effective_result_binds_exact_policy_and_source_identities(self) -> None:
        policy = load_policy(ROOT, now=EVALUATION_NOW)
        source = passing_source_identity()
        evidence = verify_audit_result(
            policy,
            passing_audit_result(list(EXPECTED_IGNORES)),
            source,
            now=EVALUATION_NOW,
        )
        self.assertEqual(evidence["resolved_policy"], ".cargo/audit.toml")
        self.assertEqual(evidence["ignored_advisories"], list(EXPECTED_IGNORES))
        self.assertEqual(evidence["database"]["commit"], "b" * 40)
        self.assertEqual(evidence["lockfile"]["sha256"], "a" * 64)
        self.assertEqual(
            evidence["evaluation_time_utc"], "2026-08-23T12:00:00Z"
        )
        self.assertEqual(
            evidence["effective_result"], "green-under-committed-exceptions"
        )
        self.assertIs(evidence["zero_advisory_or_zero_risk_claim"], False)
        self.assertNotIn(str(ROOT), json.dumps(evidence))

    def test_policy_free_findings_and_all_graph_profiles_are_exact(self) -> None:
        policy = load_policy(ROOT, now=EVALUATION_NOW)
        lock_packages = load_lock_packages(ROOT / "Cargo.lock")
        evidence = verify_exception_evidence(
            policy,
            policy_free_result(),
            lock_packages,
            passing_graphs(),
        )
        self.assertEqual(evidence["finding_ids"], list(EXPECTED_IGNORES))
        self.assertEqual(
            len(evidence["packages"]["paste"]["direct_dependents"]), 15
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
        new_dependent["aggregate-tor-target-all"]["paste"].append(
            "new-parent v1.0.0"
        )
        hostile_cases["new-direct-dependent"] = (
            policy_free_result(), lock_packages, new_dependent
        )
        wrong_profile = passing_graphs()
        wrong_profile["aggregate-default-target-all"]["paste"] = ["paste v1.0.15"]
        hostile_cases["profile"] = (
            policy_free_result(), lock_packages, wrong_profile
        )
        windows_host_only = passing_graphs()
        windows_host_only["aggregate-tor"] = windows_host_only.pop(
            "aggregate-tor-target-all"
        )
        hostile_cases["ambient-windows-host-graph"] = (
            policy_free_result(), lock_packages, windows_host_only
        )
        linux_host_only = passing_graphs()
        linux_host_only["aggregate-tor-linux"] = linux_host_only.pop(
            "aggregate-tor-target-all"
        )
        hostile_cases["explicit-linux-is-not-all-target-union"] = (
            policy_free_result(), lock_packages, linux_host_only
        )
        missing_linux_parent = passing_graphs()
        missing_linux_parent["aggregate-tor-target-all"]["paste"].remove(
            "pwd-grp v1.0.2"
        )
        hostile_cases["all-target-missing-pwd-grp"] = (
            policy_free_result(), lock_packages, missing_linux_parent
        )
        wrong_lock_parent = deepcopy(lock_packages)
        for package in wrong_lock_parent.values():
            if package["name"] == "typed-index-collections":
                package["dependencies"] = []
        hostile_cases["bincode-lock-parent"] = (
            policy_free_result(), wrong_lock_parent, passing_graphs()
        )

        for name, (audit_result, packages, graphs) in hostile_cases.items():
            with self.subTest(name=name):
                with self.assertRaises(AuditPolicyContractError):
                    verify_exception_evidence(
                        policy, audit_result, packages, graphs
                    )

    def test_yanked_completion_covers_every_exact_crates_io_lock_row(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            lock_path = Path(directory) / "Cargo.lock"
            write_sparse_lock(lock_path)
            entry_url = EXPECTED_CRATES_IO_SPARSE_URL + "de/mo/demo"
            evidence = collect_yanked_completion(
                lock_path,
                fetcher=sparse_fetcher(
                    sparse_document(entry_url, sparse_index_body())
                ),
                now=SPARSE_NOW,
            )
        self.assertEqual(evidence["status"], "complete-no-yanked-lock-rows")
        self.assertEqual(evidence["locked_crates_io_package_count"], 1)
        self.assertEqual(evidence["completed_lookup_count"], 1)
        self.assertEqual(
            evidence["packages"],
            [
                {
                    "name": "demo",
                    "version": "1.2.3",
                    "checksum": SPARSE_CHECKSUM,
                    "source": EXPECTED_CRATES_IO_LOCK_SOURCE,
                    "index_path": "de/mo/demo",
                    "yanked": False,
                }
            ],
        )

    def test_yanked_completion_rejects_every_unproven_or_yanked_shape(self) -> None:
        entry_url = EXPECTED_CRATES_IO_SPARSE_URL + "de/mo/demo"
        config_url = EXPECTED_CRATES_IO_SPARSE_URL + "config.json"
        fresh = sparse_document(entry_url, sparse_index_body())
        stale = sparse_document(
            entry_url,
            sparse_index_body(),
            date="Fri, 21 Aug 2026 11:59:59 GMT",
        )
        corrupt = sparse_document(entry_url, b"{not-json}\n")
        missing = sparse_document(entry_url, sparse_index_body(version="9.9.9"))
        partial = sparse_document(
            entry_url,
            sparse_index_body(),
            content_length=len(sparse_index_body()) + 1,
        )
        yanked = sparse_document(entry_url, sparse_index_body(yanked=True))
        wrong_checksum_body = sparse_index_body().replace(
            SPARSE_CHECKSUM.encode("ascii"), b"b" * 64
        )
        wrong_checksum = sparse_document(entry_url, wrong_checksum_body)
        missing_yanked_body = sparse_index_body().replace(b',"yanked":false', b"")
        missing_yanked = sparse_document(entry_url, missing_yanked_body)
        corrupt_config = sparse_document(config_url, b"{not-json}")
        hostile_fetchers = {
            "unavailable-package-lookup": sparse_fetcher(fresh, unavailable=True),
            "stale-index-response": sparse_fetcher(stale),
            "corrupt-index-entry": sparse_fetcher(corrupt),
            "missing-locked-version": sparse_fetcher(missing),
            "partial-download": sparse_fetcher(partial),
            "actually-yanked-locked-version": sparse_fetcher(yanked),
            "missing-yanked-state": sparse_fetcher(missing_yanked),
            "checksum-mismatch": sparse_fetcher(wrong_checksum),
            "corrupt-index-config": sparse_fetcher(
                fresh, config_document=corrupt_config
            ),
        }
        with tempfile.TemporaryDirectory() as directory:
            lock_path = Path(directory) / "Cargo.lock"
            write_sparse_lock(lock_path)
            for name, fetcher in hostile_fetchers.items():
                with self.subTest(name=name), self.assertRaises(
                    AuditPolicyContractError
                ):
                    collect_yanked_completion(
                        lock_path, fetcher=fetcher, now=SPARSE_NOW
                    )

    def test_exception_custody_fails_closed_at_review_by(self) -> None:
        load_policy(
            ROOT,
            now=datetime(2026, 9, 19, 23, 59, 59, 999999, tzinfo=timezone.utc),
        )
        with self.assertRaisesRegex(AuditPolicyContractError, "requires review by"):
            load_policy(ROOT, now=datetime(2026, 9, 20, tzinfo=timezone.utc))
        with self.assertRaisesRegex(
            AuditPolicyContractError, "trusted evaluation time"
        ):
            load_policy(ROOT, now=datetime(2026, 8, 23))


if __name__ == "__main__":
    unittest.main()
