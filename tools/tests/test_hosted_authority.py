from __future__ import annotations

from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github" / "workflows" / "release-sign.yml"
RELEASE_README = ROOT / "release" / "README.md"
CORE_README = ROOT / "crates" / "itasha-report-core" / "README.md"
DEPENDENCY_STATUS = ROOT / "docs" / "dependency-remediation-2026-08-22.md"
CI_WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"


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
        ):
            with self.subTest(required=required):
                self.assertIn(required, normalized)
        for stale_claim in (
            "Releases use the exact package-specific tag form",
            "exact manifest with both Sigstore and Minisign",
        ):
            with self.subTest(stale_claim=stale_claim):
                self.assertNotIn(stale_claim, normalized)

    def test_dependency_status_marks_old_green_observation_as_superseded(self) -> None:
        documentation = DEPENDENCY_STATUS.read_text(encoding="utf-8")
        self.assertIn("Current dependency gate: **RED**", documentation)
        self.assertIn("historical observation", documentation.lower())
        self.assertIn("cargo audit --deny warnings", documentation)
        self.assertNotIn("The release audit is now **GREEN**", documentation)

    def test_ci_names_python_suite_for_its_corroboration_target(self) -> None:
        workflow = CI_WORKFLOW.read_text(encoding="utf-8")
        self.assertIn("source-corroboration contract tests", workflow)
        self.assertNotIn("package-release contract tests", workflow)


if __name__ == "__main__":
    unittest.main()
