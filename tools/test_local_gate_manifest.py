from __future__ import annotations

import copy
import importlib.util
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

    def test_canonical_manifest_is_valid_and_covers_every_category(self) -> None:
        by_id = local_gate_manifest.validate_manifest(self.manifest)
        categories = {gate["category"] for gate in by_id.values()}
        self.assertEqual(local_gate_manifest.CATEGORIES, categories)

    def test_string_command_is_rejected_in_favour_of_argv_tokens(self) -> None:
        invalid = copy.deepcopy(self.manifest)
        invalid["gates"][0]["argv"] = "python tools/local_gate_manifest.py"
        with self.assertRaisesRegex(local_gate_manifest.ManifestError, "token array"):
            local_gate_manifest.validate_manifest(invalid)

    def test_missing_release_category_is_rejected(self) -> None:
        invalid = copy.deepcopy(self.manifest)
        invalid["profiles"]["release"] = [
            gate_id
            for gate_id in invalid["profiles"]["release"]
            if not gate_id.startswith("provenance.")
        ]
        with self.assertRaisesRegex(local_gate_manifest.ManifestError, "release profile omits categories: provenance"):
            local_gate_manifest.validate_manifest(invalid)

    def test_gate_tool_version_must_match_the_central_pin(self) -> None:
        invalid = copy.deepcopy(self.manifest)
        gate = next(gate for gate in invalid["gates"] if gate["id"] == "security.gitleaks")
        gate["version"] = "latest"
        with self.assertRaisesRegex(local_gate_manifest.ManifestError, "version must match tool_pins"):
            local_gate_manifest.validate_manifest(invalid)

    def test_blocked_provider_fails_release_status_without_executing(self) -> None:
        by_id = local_gate_manifest.validate_manifest(self.manifest)
        report, return_code = local_gate_manifest.profile_report(self.manifest, by_id, "release", probe=False)
        self.assertEqual(2, return_code)
        self.assertFalse(report["executed"])
        self.assertGreaterEqual(report["blocking_count"], 1)
        outcomes = {item["id"]: item["outcome"] for item in report["results"]}
        self.assertEqual("blocked", outcomes["provenance.generate-slsa-v1"])


if __name__ == "__main__":
    unittest.main()
