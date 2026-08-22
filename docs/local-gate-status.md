# Local gate status

The independent no-ship review was bound to local-gate tip
`a7aadc501fcf40481a5af73b4322c73463ac06c0`, tree
`55f34a450ae7e453592d2916a7a3816c710425f0`. The Rust runtime source inherited
from `origin/main` is commit `847f50906d323026bb6faded931e945509b0fa17`,
tree `4b19712be4c50b5ab77b66f4e35105546f25d8cb`. This remediation changes only
the gate validator, its tests, and gate documentation; its new exact tip/tree
must receive a fresh independent review before landing.

This is evidence for the local-gate visibility batch. It is not release
approval. The release profile remains **RED**.

## Passing evidence

| Check | Exact invocation | Result |
|---|---|---|
| Manifest structure | `python tools/local_gate_manifest.py --check ci/local-gates.json` | PASS: schema 2, 24 typed gates; unresolved controls remain blocked |
| Manifest tests | `python -m unittest tools/test_local_gate_manifest.py -v` | PASS: 17 adversarial tests |
| Rust format | `cargo fmt --all -- --check` | PASS |
| Rust lint | `cargo clippy --all-targets --all-features -- -D warnings` | PASS |
| Workspace regression | `cargo test --workspace --all-features --locked` | PASS: 305 passed, 2 intentionally ignored, 0 failed |

The Rust rows are the independent review evidence for the exact local-gate
tip/tree identified above. During this remediation, the manifest structure and
17-test suite were replayed with the locally available Python 3.12.10 runtime.
The manifest's exact Python 3.12.13 pin remains execution authority for a
release profile; this compatibility replay does not substitute for that pin.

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

The manifest release status now explicitly blocks on these missing local
contracts instead of treating absent families or unresolved command templates
as mapped:

1. no exact committed Rust toolchain pin;
2. no exact non-replaying local coverage contract;
3. no fuzz targets/corpus, race harness, or mutation configuration and pins;
4. no hermetic reproducible double-build comparison;
5. no Route Arbiter/app-native SLSA v1 generation and verification inputs;
6. no pinned local minisign/cosign tools, subjects, secret/OIDC providers, and
   verification identity. The hosted workflow currently treats a missing
   minisign key as success.

`python tools/local_gate_manifest.py --profile release ci/local-gates.json`
reports 10 typed blockers and exits non-zero without executing any gate.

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

This batch changes only local gate metadata, its validator/tests, and
documentation. Dependency remediation belongs in a separate commit and review.
No W1TN3SS runtime, consent, aggregation, encryption, crash capture, or Tor
transmission code is changed here.
