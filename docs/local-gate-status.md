# Local gate status

The last reviewed local-gate lineage reached `8915ec34...` on runtime base
`origin/main` `847f50906d323026bb6faded931e945509b0fa17`. This follow-up repairs the
remaining composition mismatch against dependency candidate
`e5c25ca74e3fc97a34168e2274b5ef599539a9cf`: exact Cargo/MSRV/platform gates,
cargo-vet 0.10.0, non-vacuous resolver-output predicates, and a committed
default toolchain pin. It changes only local gate metadata, its validator/tests,
documentation, and `rust-toolchain.toml`; the resulting exact tip/tree must
receive a fresh independent review after composition onto the approved
dependency base.

This is evidence for the local-gate visibility batch. It is not release
approval. The release profile remains **RED**.

## Passing evidence

| Check | Exact invocation | Result |
|---|---|---|
| Manifest structure | `python tools/local_gate_manifest.py --check ci/local-gates.json` | PASS under exact Python 3.12.13: schema 2, 32 typed gates; unresolved controls remain blocked |
| Toolchain binding | `python tools/local_gate_manifest.py --check-toolchain ci/local-gates.json` | PASS: repository default 1.95.0 with exactly clippy/rustfmt |
| Manifest tests | `python -m unittest tools/test_local_gate_manifest.py -v` | PASS: 21 adversarial tests |
| Rust format | `cargo fmt --all -- --check` | PASS |
| Rust lint | `cargo clippy --all-targets --all-features --locked --offline -- -D warnings` | PASS on dependency candidate; future-incompat warning remains release-blocking below |
| Workspace regression | `cargo test --workspace --all-features --locked` | PASS: 305 passed, 2 intentionally ignored, 0 failed |
| Default MSRV | exact Rust 1.86.0 core/default aggregate checks | PASS on dependency candidate |
| Tor MSRV | exact Rust 1.90.0 transport/aggregate-Tor checks | PASS on dependency candidate |
| Platform resolver observations | locked macOS/Android graph commands | PASS: 245/250 exact unique rows and required/forbidden package predicates |

The Rust/MSRV/platform rows are author evidence for dependency candidate
`e5c25ca...`, not evidence that this still-old-base local-gate branch contains
those dependency bytes. Composition and fresh review are mandatory. The
manifest structure, toolchain binding, and 21-test suite were replayed with the
manifest's exact Python 3.12.13 runtime.

The newly committed `rust-toolchain.toml` closes the default-pin inventory gap;
it does not by itself execute any Cargo gate or turn mapped commands into pass.

## Blocking evidence

The dependency candidate fixes the reviewed browser/event-listener advisories
and yanked `spin` lock entry without suppression. A newer exact database exposes
RUSTSEC-2026-0173 instead: locked `proc-macro-error2` 2.0.1 is unmaintained and
future-incompatible through `itasha-report-core -> age -> i18n-embed-fl`.
Release remains RED until a maintained upstream migration or separately
reviewed replacement removes it from the exact lock; no audit ignore is allowed.

The manifest release status now explicitly blocks on these missing local
contracts instead of treating absent families or unresolved command templates
as mapped:

1. no app-owned macOS aarch64 native compile observation;
2. no exact NDK-backed Android aarch64 native compile observation;
3. no exact non-replaying local coverage contract;
4. no fuzz targets/corpus, race harness, or mutation configuration and pins;
5. no hermetic reproducible double-build comparison;
6. no Route Arbiter/app-native SLSA v1 generation and verification inputs;
7. no pinned local minisign/cosign tools, subjects, secret/OIDC providers, and
   verification identity. The hosted workflow currently treats a missing
   minisign key as success.

`python tools/local_gate_manifest.py --profile release ci/local-gates.json`
reports 11 typed blockers and exits non-zero without executing any gate.

Mapped invocations now use exact central tool pins and placeholder-free argv.
The single workspace test invocation observes both unit and integration
outcomes. Gitleaks uses the current `git` subcommand, OSV-Scanner uses the v2
`scan` form, and the SLSA verification contract binds the canonical source URI
`github.com/46b-ETYKiAL/W1TN3SS`.

The recorded PATH probe reported gitleaks, cargo-vet, Syft, Grype, and
OSV-Scanner unavailable rather than skipped. Cosign and slsa-verifier were not
PATH-probed: their controls remain typed `blocked` because exact tool pins,
providers, and inputs are absent. No secrets, vet, SBOM/SCA, provenance, or
signing gate has a passing result for this batch.

## Landing boundary

This batch changes only local gate metadata, its validator/tests,
`rust-toolchain.toml`, and documentation. Dependency remediation remains a
separate commit and review, and must land first; then this branch is recomposed
onto that exact base and replayed. No W1TN3SS runtime, consent, aggregation,
encryption, crash capture, or Tor transmission code is changed here.
