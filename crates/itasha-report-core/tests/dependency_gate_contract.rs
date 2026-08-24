//! Structural non-vacuity checks for the dependency-remediation gates.
//!
//! These assertions keep the hosted mirror aligned with the exact toolchains
//! and evidence that the app-owned local-gate profile consumes. They also make
//! sure release artifacts are exact multi-crate source archives users can
//! consume through pinned Git tags rather than unrelated workspace executables
//! or dependent `.crate` files whose sibling crates do not exist on crates.io.

use std::fs;
use std::path::{Path, PathBuf};

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("report-core lives under <workspace>/crates")
        .to_path_buf()
}

fn read_workspace_file(path: &str) -> String {
    let full_path = workspace_root().join(path);
    fs::read_to_string(&full_path)
        .unwrap_or_else(|error| panic!("read {}: {error}", full_path.display()))
}

#[test]
fn dependency_and_release_gate_contract_is_non_vacuous() {
    let ci = read_workspace_file(".github/workflows/ci.yml");
    for required in [
        "rustc +1.86.0 --version --verbose",
        "release: 1.86.0",
        "commit-hash: 05f9846f893b09a1be1fc8560e33fc3c815cfecb",
        "cargo +1.86.0 check -p itasha-report-core --locked",
        "cargo +1.86.0 check -p itasha-report-aggregate --no-default-features --locked",
        "rustc +1.90.0 --version --verbose",
        "release: 1.90.0",
        "commit-hash: 1159e78c4747b02ef996e55082b704c09b970588",
        "cargo +1.90.0 check -p itasha-report-transport-tor --locked",
        "cargo +1.90.0 check -p itasha-report-aggregate --features tor --locked",
        "test \"$macos_rows\" -eq 275",
        "test \"$android_rows\" -eq 279",
        "gitleaks git . --redact --verbose --exit-code 1",
    ] {
        assert!(ci.contains(required), "CI gate is missing: {required}");
    }
    assert!(
        !ci.contains("gitleaks detect"),
        "the deprecated gitleaks detect command must not return"
    );

    let release = read_workspace_file(".github/workflows/release-sign.yml");
    for required in [
        "tags: [\"itasha-*-v*\"]",
        "python tools/release_contract.py prepare-corroboration",
        "exact multi-crate source archive",
        "--bundle \"$artifact.sigstore.json\"",
        "id-token: write",
        "--certificate-identity \"https://github.com/${GITHUB_REPOSITORY}/.github/workflows/release-sign.yml@${GITHUB_REF}\"",
        "python tools/release_contract.py verify-corroboration",
        "working-directory: ${{ github.workspace }}",
        "python3 tools/audit_policy_contract.py --execute",
        "PYTHONDONTWRITEBYTECODE: \"1\"",
        "source-corroboration-only",
        "corroborative evidence, not a release",
    ] {
        assert!(
            release.contains(required),
            "release package contract is missing: {required}"
        );
    }
    for forbidden in [
        "tags: [\"v*\"]",
        "cargo auditable build --release --workspace --locked",
        "certificate-identity-regexp",
        "skipping the offline minisign anchor",
        "MINISIGN_SECRET_KEY",
        "MINISIGN_PASSWORD",
        "contents: write",
        "gh release",
        "GH_TOKEN",
        "signed-release",
        "publish:",
        "route-authorized",
        "w1tn3ss-release.intoto.jsonl",
    ] {
        assert!(
            !release.contains(forbidden),
            "obsolete or fail-open release behavior remains: {forbidden}"
        );
    }

    let audit_contract = read_workspace_file("tools/audit_policy_contract.py");
    for required in [
        "EXPECTED_TOOLCHAIN_RELEASE = \"1.98.0\"",
        "797e8a9bca276c1c9f9f738d2a20f484fa4eea9d",
        "88d9e12ae178fab0fb5cc050a94da85685d449ea",
        "EXPECTED_CRATES_IO_SPARSE_URL = \"https://index.crates.io/\"",
        "collect_yanked_completion",
        "complete-no-yanked-lock-rows",
        "aggregate-tor-target-all",
    ] {
        assert!(
            audit_contract.contains(required),
            "audit policy contract is missing: {required}"
        );
    }
    assert!(
        !audit_contract.contains("identity.get(\"remote_head\", commit)"),
        "missing remote-head evidence must not default to the local commit"
    );
    let audit_policy = read_workspace_file(".cargo/audit.toml");
    assert!(
        audit_policy.contains("pwd-grp v1.0.2"),
        "the all-target paste custody row must include the Linux parent"
    );

    let release_contract = read_workspace_file("tools/release_contract.py");
    for required in [
        "itasha-report-core",
        "itasha-crash-capture",
        "itasha-report-transport-tor",
        "itasha-report-aggregate",
        "release-manifest.json",
        "SHA256SUMS",
        "git status --porcelain",
        "git archive",
        "git-source-corroboration-archive",
        "source_path_manifest_sha256",
        "verify-release-bundle",
    ] {
        assert!(
            release_contract.contains(required),
            "release-contract tool is missing: {required}"
        );
    }

    let evidence = read_workspace_file("docs/dependency-remediation-2026-08-22.md");
    for required in ["275 unique package rows", "279 unique package rows"] {
        assert!(
            evidence.contains(required),
            "evidence is missing: {required}"
        );
    }
    for stale in [
        "245 unique package rows",
        "250 unique package rows",
        "6 full audits, 3 delta audits, 588",
    ] {
        assert!(
            !evidence.contains(stale),
            "superseded evidence must not remain authoritative: {stale}"
        );
    }

    for (path, canonical, redirected) in [
        (
            "Cargo.toml",
            "https://github.com/46b-ETYKiAL/W1TN3SS",
            "https://github.com/46b-ETYKiAL/Itasha.Corp_S4F3-W1TN3SS",
        ),
        (
            "README.md",
            "https://github.com/46b-ETYKiAL/W1TN3SS",
            "https://github.com/46b-ETYKiAL/Itasha.Corp_S4F3-W1TN3SS",
        ),
        (
            ".github/ISSUE_TEMPLATE/config.yml",
            "https://github.com/46b-ETYKiAL/W1TN3SS",
            "https://github.com/46b-ETYKiAL/Itasha.Corp_S4F3-W1TN3SS",
        ),
        (
            "docs/integration-guide.md",
            "https://github.com/46b-ETYKiAL/W1TN3SS",
            "https://github.com/46b-ETYKiAL/Itasha.Corp_S4F3-W1TN3SS",
        ),
        (
            "crates/itasha-report-core/src/intake.rs",
            "46b-ETYKiAL/W1TN3SS",
            "46b-ETYKiAL/Itasha.Corp_S4F3-W1TN3SS",
        ),
    ] {
        let contents = read_workspace_file(path);
        assert!(
            contents.contains(canonical),
            "{path} is not bound to the canonical repository"
        );
        assert!(
            !contents.contains(redirected),
            "{path} still binds the redirected repository identity"
        );
    }
}
