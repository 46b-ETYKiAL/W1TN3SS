//! Structural non-vacuity checks for the dependency-remediation gates.
//!
//! These assertions keep the hosted mirror aligned with the exact toolchains
//! and evidence that the app-owned local-gate profile consumes. They also make
//! sure release artifacts are built with, rather than merely adjacent to,
//! cargo-auditable.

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
    assert!(
        release
            .matches("cargo install cargo-auditable --locked --version 0.7.5")
            .count()
            >= 2,
        "both the supply-chain and isolated release jobs need the pinned tool"
    );
    assert!(
        release
            .matches("cargo auditable build --release --workspace --locked")
            .count()
            >= 2,
        "both jobs must build from the locked graph with cargo-auditable"
    );
    let release_build = release
        .split_once("  build-and-sign:")
        .map(|(_, tail)| tail)
        .expect("release workflow has build-and-sign job");
    assert!(
        !release_build.contains("run: cargo build --release --workspace"),
        "the signed artifacts must not be rebuilt by plain cargo"
    );
    assert!(
        release_build.contains(".dep-v0"),
        "release staging must fail closed when auditable metadata is absent"
    );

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
