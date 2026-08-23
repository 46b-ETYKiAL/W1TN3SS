from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import unittest

from tools.audit_policy_contract import (
    AuditPolicyContractError,
    load_policy,
    resolve_repository_root,
    verify_audit_result,
)


ROOT = Path(__file__).resolve().parents[2]
EXPECTED_IGNORES = (
    "RUSTSEC-2023-0071",
    "RUSTSEC-2024-0436",
    "RUSTSEC-2025-0141",
)


def passing_audit_result(ignores: list[str]) -> dict[str, object]:
    return {
        "database": {
            "advisory-count": 1225,
            "last-commit": None,
            "last-updated": None,
        },
        "lockfile": {"dependency-count": 607},
        "settings": {"ignore": ignores},
        "vulnerabilities": {"found": False, "count": 0, "list": []},
        "warnings": {},
    }


class AuditPolicyContractTests(unittest.TestCase):
    def test_wrong_cwd_cannot_bypass_repository_policy(self) -> None:
        with self.assertRaisesRegex(
            AuditPolicyContractError, "must run from the repository root"
        ):
            resolve_repository_root(ROOT / "crates" / "itasha-report-core")

    def test_policy_free_diagnostic_is_not_effective_gate_evidence(self) -> None:
        policy = load_policy(ROOT)
        with self.assertRaisesRegex(
            AuditPolicyContractError, "resolved ignore identity"
        ):
            verify_audit_result(policy, passing_audit_result([]))

    def test_effective_result_binds_exact_ignore_identity_and_policy_digest(self) -> None:
        policy = load_policy(ROOT)
        self.assertEqual(policy.ignored_advisories, EXPECTED_IGNORES)
        evidence = verify_audit_result(
            policy, passing_audit_result(list(EXPECTED_IGNORES))
        )
        self.assertEqual(evidence["resolved_policy"], ".cargo/audit.toml")
        self.assertEqual(evidence["ignored_advisories"], list(EXPECTED_IGNORES))
        self.assertEqual(len(evidence["policy_sha256"]), 64)
        self.assertEqual(
            evidence["effective_result"], "green-under-committed-exceptions"
        )
        self.assertIs(evidence["zero_advisory_or_zero_risk_claim"], False)
        self.assertNotIn(str(ROOT), str(evidence))

        for wrong_identity in (
            list(EXPECTED_IGNORES[:-1]),
            [*EXPECTED_IGNORES, "RUSTSEC-9999-9999"],
        ):
            with self.subTest(wrong_identity=wrong_identity):
                with self.assertRaisesRegex(
                    AuditPolicyContractError, "resolved ignore identity"
                ):
                    verify_audit_result(policy, passing_audit_result(wrong_identity))

    def test_exception_custody_fails_closed_at_review_by(self) -> None:
        with self.assertRaisesRegex(AuditPolicyContractError, "requires review by"):
            load_policy(
                ROOT,
                now=datetime(2026, 9, 20, tzinfo=timezone.utc),
            )


if __name__ == "__main__":
    unittest.main()
