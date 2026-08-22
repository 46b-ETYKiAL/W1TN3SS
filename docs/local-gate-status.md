# Local gate status

Status captured 2026-08-22 against `origin/main` at
`847f50906d323026bb6faded931e945509b0fa17`.

This is evidence for the local-gate visibility batch. It is not release
approval. The release profile remains **RED**.

## Passing evidence

| Check | Exact invocation | Result |
|---|---|---|
| Manifest structure | `python tools/local_gate_manifest.py --check ci/local-gates.json` | PASS: schema 1, 20 mapped gates |
| Manifest tests | `python -m unittest tools/test_local_gate_manifest.py -v` | PASS: 5 tests |
| Rust format | `cargo fmt --all -- --check` | PASS |
| Rust lint | `cargo clippy --all-targets --all-features -- -D warnings` | PASS |
| Workspace regression | `cargo test --all --locked` | PASS: 304 passed, 2 intentionally ignored, 0 failed |

The Rust commands were diagnostic evidence from the explicitly selected local
Rust 1.95.0 installation. The repository itself still lacks an exact committed
toolchain pin, so these results are not reproducible release authority.

## Blocking evidence

`cargo audit --deny warnings`, using cargo-audit 0.22.2 and a refreshed RustSec
database containing 1,225 advisories, failed:

| Finding | Locked crate | Dependency path | Required follow-up |
|---|---|---|---|
| RUSTSEC-2026-0257, browser argument injection | `webbrowser` 1.1.0 | direct runtime dependency of `itasha-report-core` | upgrade to a reviewed version at or above 1.2.2 |
| RUSTSEC-2026-0221, unsound cross-thread tag handling | `event-listener` 5.4.1 | `tor-dirmgr` -> `arti-client` -> `itasha-report-transport-tor` | trace the first compatible fixed transitive floor and re-run Tor tests |
| Yanked dependency warning | `spin` 0.9.8 | `lazy_static`, including `age` and Arti dependency paths | trace a non-yanked compatible resolution and review all inverse paths |

The manifest release status also blocks on three missing local contracts:

1. no exact committed Rust toolchain pin;
2. no Route Arbiter/app-native SLSA v1 provenance generator for this satellite;
3. no pinned local minisign secret-provider contract, while the hosted workflow
   currently treats a missing minisign key as success.

Required security executables absent from this host were reported as
unavailable, not skipped: gitleaks, cargo-vet, Syft, Grype, OSV-Scanner,
cosign, and slsa-verifier. No secrets, vet, SBOM/SCA, provenance, or signing gate
has a passing result for this batch.

## Landing boundary

This batch changes only local gate metadata, its validator/tests, and
documentation. Dependency remediation belongs in a separate commit and review.
No W1TN3SS runtime, consent, aggregation, encryption, crash capture, or Tor
transmission code is changed here.
