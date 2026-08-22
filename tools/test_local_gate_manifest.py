from __future__ import annotations

import copy
import importlib.util
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
MODULE_PATH = ROOT / "tools" / "local_gate_manifest.py"
SPEC = importlib.util.spec_from_file_location("local_gate_manifest", MODULE_PATH)
assert SPEC is not None and SPEC.loader is not None
local_gate_manifest = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(local_gate_manifest)


class LocalGateManifestTests(unittest.TestCase):
    def setUp(self) -> None:
        self.manifest = local_gate_manifest.load_manifest(ROOT / "ci" / "local-gates.json")

    def gate(self, gate_id: str) -> dict[str, object]:
        return next(gate for gate in self.manifest["gates"] if gate["id"] == gate_id)

    def test_canonical_manifest_is_valid_and_covers_every_control_family(self) -> None:
        by_id = local_gate_manifest.validate_manifest(self.manifest)
        categories = {gate["category"] for gate in by_id.values()}
        categories.update(item for gate in by_id.values() for item in gate.get("observes", []))
        self.assertEqual(local_gate_manifest.CATEGORIES, categories)

    def test_repository_and_slsa_source_use_canonical_identity(self) -> None:
        self.assertEqual("46b-ETYKiAL/W1TN3SS", self.manifest["repository"]["slug"])
        self.assertEqual("github.com/46b-ETYKiAL/W1TN3SS", self.gate("provenance.verify-slsa")["source_uri"])

        invalid = copy.deepcopy(self.manifest)
        invalid["repository"]["slug"] = "46b-ETYKiAL/Itasha.Corp_S4F3-W1TN3SS"
        with self.assertRaisesRegex(local_gate_manifest.ManifestError, "repository.slug"):
            local_gate_manifest.validate_manifest(invalid)

        invalid = copy.deepcopy(self.manifest)
        next(gate for gate in invalid["gates"] if gate["id"] == "provenance.verify-slsa")["source_uri"] = "github.com/old/redirect"
        with self.assertRaisesRegex(local_gate_manifest.ManifestError, "source_uri"):
            local_gate_manifest.validate_manifest(invalid)

    def test_string_command_is_rejected_in_favour_of_argv_tokens(self) -> None:
        invalid = copy.deepcopy(self.manifest)
        invalid["gates"][0]["argv"] = "python tools/local_gate_manifest.py"
        with self.assertRaisesRegex(local_gate_manifest.ManifestError, "token array"):
            local_gate_manifest.validate_manifest(invalid)

    def test_unresolved_mapped_placeholder_is_rejected(self) -> None:
        invalid = copy.deepcopy(self.manifest)
        invalid["gates"][0]["argv"].append("${SUBJECT}")
        with self.assertRaisesRegex(local_gate_manifest.ManifestError, "unresolved placeholder"):
            local_gate_manifest.validate_manifest(invalid)

    def test_pseudo_or_ranged_tool_pin_is_rejected(self) -> None:
        for pseudo in ("tool-pin-required", "repository-rust-toolchain", ">=3.11", "latest", "1.latest"):
            with self.subTest(pseudo=pseudo):
                invalid = copy.deepcopy(self.manifest)
                invalid["tool_pins"]["python"] = pseudo
                with self.assertRaisesRegex(local_gate_manifest.ManifestError, "exact version"):
                    local_gate_manifest.validate_manifest(invalid)

    def test_mapped_gate_requires_exact_central_pin_and_success_predicate(self) -> None:
        invalid = copy.deepcopy(self.manifest)
        invalid["tool_pins"].pop("python")
        with self.assertRaisesRegex(local_gate_manifest.ManifestError, "exact central pin"):
            local_gate_manifest.validate_manifest(invalid)

        invalid = copy.deepcopy(self.manifest)
        invalid["gates"][0].pop("success")
        with self.assertRaisesRegex(local_gate_manifest.ManifestError, "success predicate"):
            local_gate_manifest.validate_manifest(invalid)

    def test_nonzero_success_exit_code_is_rejected(self) -> None:
        for exit_codes in ([1], [0, 1]):
            with self.subTest(exit_codes=exit_codes):
                invalid = copy.deepcopy(self.manifest)
                invalid["gates"][0]["success"]["exit_codes"] = exit_codes
                with self.assertRaisesRegex(local_gate_manifest.ManifestError, "must be exactly \\[0\\]"):
                    local_gate_manifest.validate_manifest(invalid)

    def test_output_observations_are_closed_and_non_vacuous(self) -> None:
        gate = self.gate("static.target-graph-android-aarch64")
        self.assertEqual(250, gate["success"]["stdout"]["unique_line_count"])
        self.assertIn("jni v0.22.4", gate["success"]["stdout"]["contains_exact"])
        self.assertEqual(["objc2-app-kit v"], gate["success"]["stdout"]["forbidden_prefixes"])

        for stdout in ({}, {"unknown": ["value"]}, {"unique_line_count": -1}, {"contains_exact": [""]}):
            with self.subTest(stdout=stdout):
                invalid = copy.deepcopy(self.manifest)
                next(
                    gate for gate in invalid["gates"] if gate["id"] == "static.target-graph-android-aarch64"
                )["success"]["stdout"] = stdout
                with self.assertRaises(local_gate_manifest.ManifestError):
                    local_gate_manifest.validate_manifest(invalid)

    def test_repository_toolchain_file_matches_the_default_cargo_pin(self) -> None:
        local_gate_manifest.validate_toolchain_file(self.manifest, ROOT / "ci" / "local-gates.json")

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "ci").mkdir()
            manifest_path = root / "ci" / "local-gates.json"
            manifest_path.write_text("{}", encoding="utf-8")
            (root / "rust-toolchain.toml").write_text(
                '[toolchain]\nchannel = "stable"\ncomponents = ["clippy", "rustfmt"]\n',
                encoding="utf-8",
            )
            with self.assertRaisesRegex(local_gate_manifest.ManifestError, "channel must be 1.95.0"):
                local_gate_manifest.validate_toolchain_file(self.manifest, manifest_path)

    def test_dependency_remediation_gates_are_exact_and_release_native_checks_block(self) -> None:
        expected_msrv = {
            "static.msrv-core": "+1.86.0",
            "static.msrv-aggregate-default": "+1.86.0",
            "static.msrv-tor": "+1.90.0",
            "static.msrv-aggregate-tor": "+1.90.0",
        }
        for gate_id, selector in expected_msrv.items():
            with self.subTest(gate_id=gate_id):
                gate = self.gate(gate_id)
                self.assertEqual(["cargo", selector], gate["argv"][:2])
                self.assertIn("--locked", gate["argv"])
                self.assertIn("--offline", gate["argv"])

        self.assertEqual("0.10.0", self.manifest["tool_pins"]["cargo-vet"])
        self.assertEqual("0.10.0", self.gate("security.cargo-vet")["version"])
        self.assertEqual("blocked", self.gate("static.macos-aarch64-check")["local_state"])
        self.assertEqual("blocked", self.gate("static.android-aarch64-native-check")["local_state"])

    def test_msrv_gate_cannot_select_a_different_toolchain(self) -> None:
        invalid = copy.deepcopy(self.manifest)
        gate = next(gate for gate in invalid["gates"] if gate["id"] == "static.msrv-tor")
        gate["argv"][1] = "+1.89.0"
        with self.assertRaisesRegex(local_gate_manifest.ManifestError, "centrally pinned Cargo toolchain"):
            local_gate_manifest.validate_manifest(invalid)

    def test_blocked_gate_requires_typed_blockers_and_no_argv(self) -> None:
        invalid = copy.deepcopy(self.manifest)
        gate = next(gate for gate in invalid["gates"] if gate["id"] == "coverage.local-coverage")
        gate.pop("blocked_on")
        with self.assertRaisesRegex(local_gate_manifest.ManifestError, "typed blocked_on"):
            local_gate_manifest.validate_manifest(invalid)

        invalid = copy.deepcopy(self.manifest)
        gate = next(gate for gate in invalid["gates"] if gate["id"] == "coverage.local-coverage")
        gate["argv"] = ["cargo", "llvm-cov", "${UNRESOLVED}"]
        with self.assertRaisesRegex(local_gate_manifest.ManifestError, "must not pretend unresolved argv"):
            local_gate_manifest.validate_manifest(invalid)

    def test_workspace_tests_execute_once_and_observe_unit_and_integration(self) -> None:
        cargo_test_gates = [
            gate
            for gate in self.manifest["gates"]
            if gate.get("local_state") == "mapped" and gate.get("argv", [])[:2] == ["cargo", "test"]
        ]
        self.assertEqual(1, len(cargo_test_gates))
        self.assertEqual("unit", cargo_test_gates[0]["category"])
        self.assertEqual(["integration"], cargo_test_gates[0]["observes"])
        self.assertNotIn("--lib", cargo_test_gates[0]["argv"])
        self.assertNotIn("--tests", cargo_test_gates[0]["argv"])

    def test_duplicate_mapped_execution_is_rejected(self) -> None:
        invalid = copy.deepcopy(self.manifest)
        test_gate = next(gate for gate in invalid["gates"] if gate["id"] == "unit.workspace-tests")
        lint_gate = next(gate for gate in invalid["gates"] if gate["id"] == "lint.clippy")
        lint_gate["argv"] = list(test_gate["argv"])
        with self.assertRaisesRegex(local_gate_manifest.ManifestError, "duplicates mapped execution"):
            local_gate_manifest.validate_manifest(invalid)

    def test_exact_tag_and_clean_tree_are_distinct_truthful_predicates(self) -> None:
        exact_tag = self.gate("release.exact-tag")
        clean_tree = self.gate("release.clean-source-tree")
        self.assertEqual(["git", "describe", "--exact-match", "--tags", "HEAD"], exact_tag["argv"])
        self.assertEqual(["git", "status", "--porcelain=v1", "--untracked-files=all"], clean_tree["argv"])
        self.assertEqual("empty", clean_tree["success"]["stdout"])

    def test_absent_advanced_control_families_are_explicitly_blocked(self) -> None:
        required_blocked = {"coverage", "fuzz", "race", "mutation", "reproducibility", "signing"}
        states_by_category: dict[str, set[str]] = {}
        for gate in self.manifest["gates"]:
            states_by_category.setdefault(gate["category"], set()).add(gate["local_state"])
        for category in required_blocked:
            with self.subTest(category=category):
                self.assertIn("blocked", states_by_category.get(category, set()))

    def test_gitleaks_uses_current_git_subcommand(self) -> None:
        argv = self.gate("security.gitleaks")["argv"]
        self.assertEqual("git", argv[1])
        self.assertNotIn("detect", argv)
        self.assertNotIn("--source", argv)

    def test_osv_scanner_uses_v2_scan_subcommand(self) -> None:
        argv = self.gate("security.osv-sbom")["argv"]
        self.assertEqual(["osv-scanner", "scan"], argv[:2])
        self.assertIn("--sbom", argv)

    def test_missing_release_category_is_rejected(self) -> None:
        invalid = copy.deepcopy(self.manifest)
        invalid["profiles"]["release"] = [
            gate_id
            for gate_id in invalid["profiles"]["release"]
            if not gate_id.startswith("signing.")
        ]
        with self.assertRaisesRegex(local_gate_manifest.ManifestError, "release profile omits categories: signing"):
            local_gate_manifest.validate_manifest(invalid)

    def test_gate_tool_version_must_match_the_central_pin(self) -> None:
        invalid = copy.deepcopy(self.manifest)
        gate = next(gate for gate in invalid["gates"] if gate["id"] == "security.gitleaks")
        gate["version"] = "8.29.1"
        with self.assertRaisesRegex(local_gate_manifest.ManifestError, "version must match tool_pins"):
            local_gate_manifest.validate_manifest(invalid)

    def test_blocked_controls_keep_release_status_red_without_executing(self) -> None:
        by_id = local_gate_manifest.validate_manifest(self.manifest)
        report, return_code = local_gate_manifest.profile_report(self.manifest, by_id, "release", probe=False)
        self.assertEqual(2, return_code)
        self.assertFalse(report["executed"])
        self.assertGreaterEqual(report["blocking_count"], 10)
        outcomes = {item["id"]: item["outcome"] for item in report["results"]}
        self.assertEqual("blocked", outcomes["coverage.local-coverage"])
        self.assertEqual("blocked", outcomes["provenance.verify-slsa"])
        self.assertEqual("blocked", outcomes["signing.minisign"])


if __name__ == "__main__":
    unittest.main()
