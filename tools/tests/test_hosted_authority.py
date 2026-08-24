from __future__ import annotations

import json
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github" / "workflows" / "release-sign.yml"
RELEASE_README = ROOT / "release" / "README.md"
CORE_README = ROOT / "crates" / "itasha-report-core" / "README.md"
DEPENDENCY_STATUS = ROOT / "docs" / "dependency-remediation-2026-08-22.md"
CI_WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"
AUDIT_POLICY = ROOT / ".cargo" / "audit.toml"
GIT_ATTRIBUTES = ROOT / ".gitattributes"

EXPECTED_AUDIT_EXCEPTIONS = {
    "RUSTSEC-2023-0071",
    "RUSTSEC-2024-0436",
    "RUSTSEC-2025-0141",
}


def audit_exception_records() -> list[dict[str, str]]:
    prefix = "# audit-exception: "
    return [
        json.loads(line.removeprefix(prefix))
        for line in AUDIT_POLICY.read_text(encoding="utf-8").splitlines()
        if line.startswith(prefix)
    ]


class HostedAuthorityBoundaryTests(unittest.TestCase):
    def test_hosted_workflow_has_no_offline_key_or_publication_authority(self) -> None:
        workflow = WORKFLOW.read_text(encoding="utf-8")
        for forbidden in (
            "MINISIGN_SECRET_KEY",
            "MINISIGN_PASSWORD",
            "contents: write",
            "gh release",
            "GH_TOKEN",
            "signed-release",
        ):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, workflow)

        for forbidden_label in (
            "route-authorized",
            "w1tn3ss-release.intoto.jsonl",
            "release artifact",
        ):
            with self.subTest(forbidden_label=forbidden_label):
                self.assertNotIn(forbidden_label, workflow.lower())

    def test_keyless_signing_has_only_the_required_oidc_write_permission(self) -> None:
        workflow = WORKFLOW.read_text(encoding="utf-8")
        build = workflow.split("\n  build-corroboration:\n", 1)[1].split(
            "\n  provenance:\n", 1
        )[0]
        self.assertIn("permissions:\n      contents: read\n      id-token: write", build)
        self.assertNotIn("contents: write", build)
        self.assertIn("cosign sign-blob", build)

    def test_hosted_outputs_and_language_are_corroboration_only(self) -> None:
        workflow = WORKFLOW.read_text(encoding="utf-8")
        for required in (
            "prepare-corroboration",
            "verify-corroboration",
            "source-corroboration-only",
            "corroborative evidence, not a release",
            "does not carry an offline author signature",
            "retention-days: 5",
        ):
            with self.subTest(required=required):
                self.assertIn(required, workflow)
        for forbidden in (
            "publish:",
            "publish only",
            "offline anchor",
        ):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, workflow.lower())

    def test_documentation_keeps_publication_fail_closed_on_route_tasks(self) -> None:
        documentation = RELEASE_README.read_text(encoding="utf-8")
        for required in (
            "Task 17.20",
            "Task 17.23",
            "Task 17.21",
            "Task 17.17",
            "verify-release-bundle",
            "does not authorize publication",
            "bounded to five days",
        ):
            with self.subTest(required=required):
                self.assertIn(required, documentation)

    def test_public_core_readme_describes_only_current_hosted_corroboration(self) -> None:
        documentation = CORE_README.read_text(encoding="utf-8")
        normalized = " ".join(documentation.split())
        for required in (
            "source corroboration",
            "not a release",
            "does not carry an offline author signature",
            "cannot publish",
            "verify-release-bundle",
            "Task 17.20",
            "Task 17.23",
            "Task 17.21",
            "Task 17.17",
            "green only under the exact three committed exceptions",
            "not a zero-advisory or zero-risk state",
        ):
            with self.subTest(required=required):
                self.assertIn(required, normalized)
        for stale_claim in (
            "Releases use the exact package-specific tag form",
            "exact manifest with both Sigstore and Minisign",
        ):
            with self.subTest(stale_claim=stale_claim):
                self.assertNotIn(stale_claim, normalized)

    def test_dependency_status_matches_effective_repository_policy(self) -> None:
        documentation = DEPENDENCY_STATUS.read_text(encoding="utf-8")
        normalized = " ".join(documentation.split())
        self.assertIn(
            "Effective repository-root dependency gate: **GREEN UNDER THREE "
            "COMMITTED EXCEPTIONS**",
            normalized,
        )
        self.assertIn("cargo audit --deny warnings", normalized)
        self.assertIn("policy-free diagnostic", normalized.lower())
        self.assertIn("not a zero-advisory or zero-risk state", normalized.lower())
        self.assertNotIn("Current dependency gate: **RED**", normalized)
        for advisory_id in EXPECTED_AUDIT_EXCEPTIONS:
            with self.subTest(advisory_id=advisory_id):
                self.assertIn(advisory_id, normalized)

    def test_audit_workflow_binds_root_and_records_resolved_policy(self) -> None:
        workflow = WORKFLOW.read_text(encoding="utf-8")
        executor = (ROOT / "tools" / "audit_policy_contract.py").read_text(
            encoding="utf-8"
        )
        self.assertIn("working-directory: ${{ github.workspace }}", workflow)
        self.assertIn("tools/audit_policy_contract.py", workflow)
        self.assertIn("PYTHONDONTWRITEBYTECODE: \"1\"", workflow)
        self.assertNotIn("--audit-json", workflow)
        self.assertIn("--execute", workflow)
        for required in (
            'EXPECTED_TOOLCHAIN_RELEASE = "1.98.0"',
            "797e8a9bca276c1c9f9f738d2a20f484fa4eea9d",
            "88d9e12ae178fab0fb5cc050a94da85685d449ea",
            'EXPECTED_CRATES_IO_SPARSE_URL = "https://index.crates.io/"',
            '"--target",\n        "all"',
            "_snapshot_scanner(scanner, root)",
            "complete-no-yanked-lock-rows",
            "evaluation_time=datetime.now(timezone.utc)",
            "selected_semantic_sha256",
            '"workspace-all-features-target-all:full"',
        ):
            with self.subTest(required=required):
                self.assertIn(required, executor)
        self.assertNotIn('identity.get("remote_head", commit)', executor)
        self.assertNotIn("now or datetime.now", executor)

    def test_audit_exceptions_have_machine_checked_custody(self) -> None:
        records = audit_exception_records()
        self.assertEqual(
            {record["id"] for record in records}, EXPECTED_AUDIT_EXCEPTIONS
        )
        for record in records:
            with self.subTest(advisory_id=record["id"]):
                for field in (
                    "owner",
                    "scope",
                    "rationale",
                    "evidence",
                    "review_by_utc",
                    "expires_utc",
                    "removal_trigger",
                ):
                    self.assertTrue(record.get(field), f"missing {field}")

    def test_audit_policy_digest_bytes_are_cross_platform_stable(self) -> None:
        attributes = GIT_ATTRIBUTES.read_text(encoding="utf-8")
        self.assertIn(".cargo/audit.toml text eol=lf", attributes)

    def test_ci_names_python_suite_for_its_corroboration_target(self) -> None:
        workflow = CI_WORKFLOW.read_text(encoding="utf-8")
        self.assertIn("source-corroboration contract tests", workflow)
        self.assertIn("PYTHONDONTWRITEBYTECODE: \"1\"", workflow)
        self.assertNotIn("package-release contract tests", workflow)

    def test_python_bytecode_is_ignored_as_defense_in_depth(self) -> None:
        ignored = (ROOT / ".gitignore").read_text(encoding="utf-8")
        self.assertIn("__pycache__/", ignored)
        self.assertIn("*.py[cod]", ignored)


if __name__ == "__main__":
    unittest.main()
