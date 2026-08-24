# Dependency remediation status — 2026-08-22

Baseline: `origin/main` at `847f50906d323026bb6faded931e945509b0fa17`.

This isolated batch updates dependency declarations, the resolved lockfile,
truthful MSRV metadata, CI gates, and cargo-vet audit evidence. It does not
change consent, reporting, crash capture, aggregation, encryption, or Tor
transmission code.

Effective repository-root dependency gate: **GREEN UNDER THREE COMMITTED
EXCEPTIONS**. `tools/audit_policy_contract.py --execute` resolves the full
`.cargo/audit.toml` contract and exits successfully only because its committed
policy accepts exactly
`RUSTSEC-2023-0071`, `RUSTSEC-2024-0436`, and `RUSTSEC-2025-0141`. Gate
evidence records the resolved repository-relative policy, its SHA-256, the
exact ignore identity, effective scan settings, scanner/database/lock digests,
the Cargo and rustc 1.98.0 release/commit/executable identities at both ends of
execution, and locked target-all feature-profile graphs. This is not a
zero-advisory or zero-risk state and is not release, corroboration, or
publication approval.

A policy-free diagnostic over the same 607-package lock and exact RustSec
database identity is red: one inherited medium advisory plus two unmaintained
warnings. The executor requires that exact finding set, then checks package
versions/checksums and the declared aggregate-Tor/default/core target-all
unions. The `paste` row is bound to all fifteen cross-platform direct
dependents, including Linux-only `pwd-grp 1.0.2`; an ambient host graph cannot
substitute for that union. The lock-only `bincode` row is bound to
`typed-index-collections 3.5.0`. A stale ignore, new finding, changed parent,
target/profile drift, or tool replacement now fails immediately as well as at
the UTC review-by date. The ignore set did not change.

`cargo-audit` 0.22.2 does not expose a positive yanked-lookup completion marker
in its JSON, so an empty warning object is not accepted as proof. The same
executor performs a bounded live check against Cargo's canonical crates.io
sparse index (`https://index.crates.io/`): it requires a fresh, complete,
validator-bearing HTTP response for the canonical config and every referenced
crate file, then matches every crates.io `Cargo.lock` name/version/checksum to
an explicit `yanked = false` index row. Unavailable, stale, corrupt, partial,
missing, checksum-drifted, or actually-yanked observations all fail closed.
This follows Cargo's documented registry-index format and sparse-cache
validation contract:
<https://doc.rust-lang.org/cargo/reference/registry-index.html>.
The effective scanner command remains `cargo audit --deny warnings`; the
positive sparse-index completion is an additional observation in that same
executor, not a replacement scanner or exception-policy authority.

## Remediated findings

| Finding | Before | After | Evidence |
|---|---:|---:|---|
| RUSTSEC-2026-0257, Unix browser argument injection | `webbrowser` 1.1.0 | 1.2.2 | RustSec's first patched version; `webbrowser::open` is used directly by `itasha-report-core` |
| RUSTSEC-2026-0221, unsound cross-thread tag handling | `event-listener` 5.4.1 | 5.4.2 | RustSec's first patched version; inverse path is `tor-dirmgr` -> `arti-client` -> `itasha-report-transport-tor` |
| Yanked release with `Once` extraction unsoundness | `spin` 0.9.8 | 0.9.9 | Same compatible release line; 0.9.9 fixes the `Once::force_into_inner`, `try_into_inner`, and `into_inner_unchecked` double-drop defect |

The workspace exact-pin policy is retained for the direct `webbrowser`
dependency. `event-listener` and `spin` are transitive lockfile resolutions
within the existing dependency constraints.

## Yanked `spin` blocker resolution

The `spin` warning was removed without being ignored, allowed, or downgraded,
and no new audit exception was added. This remains a spin-specific remediation,
not a claim that the complete dependency graph has zero advisories or zero
risk.

The activating production path is:

```text
arti-client 0.43.0 -> tor-keymgr / tor-key-forge 0.43.0
  -> ssh-key-fork-arti 0.6.7 / rsa 0.9.10
  -> num-bigint-dig 0.8.6
  -> lazy_static 1.5.0 with spin_no_std
  -> spin 0.9.9
```

`lazy_static` 1.5.0 declares `spin` at `0.9.8`, a Cargo caret requirement that
accepts `>=0.9.8, <0.10.0`. `spin` 0.9.9 was published on 2026-07-13 in that
same compatible line and is not yanked. Its feature surface and Rust 1.38
minimum remain unchanged. The locked crates.io checksum is
`3763264f6b73151db08c50ff20d7d8a0b8796e021cdea7ceedad07b80155fa0e`,
matching the downloaded crate archive; its published VCS revision is
`d882207a7befa5dd74981306e9c2cc2c3ef21cd7`.

The upstream changelog identifies the 0.9.9 change as the fix for unsound value
extraction from `Once`. Inspection of the published source confirms the
relevant path now wraps `self` in `ManuallyDrop` and reads the initialized value
without running `Once`'s destructor a second time.

No Arti upgrade, dependency substitution, fork, vendored patch, feature
removal, or audit exception is needed. The newest inspected Arti line (0.45.0)
still uses RSA 0.9 and `ssh-key-fork-arti` 0.6.7 and raises its Rust minimum to
1.91; taking that larger protocol/runtime delta would not improve this fix.
RSA 0.10 is still a release candidate, and `num-bigint-dig` 0.9.1 is outside
RSA 0.9's dependency range. The bounded same-line lockfile update is therefore
the least-risk complete remediation.

No application source or dependency feature selection changed for this
remediation. The embedded Tor version, enabled Arti features, endpoint
handling, envelope bytes, consent gates, and privacy behavior are unchanged.

## Effective MSRV

The old workspace claim of Rust 1.78 was not true for the selected default
graph. `webbrowser` 1.2.2 itself declares Rust 1.85, but its selected ICU 2.2
and `idna_adapter` 1.2.2 dependencies raise the effective floor to Rust 1.86.
An exact Rust 1.85.0 check failed closed on eight packages that declare 1.86:
`icu_collections`, `icu_locale_core`, `icu_normalizer`,
`icu_normalizer_data`, `icu_properties`, `icu_properties_data`,
`icu_provider`, and `idna_adapter`.

The workspace, core, and default aggregate declarations now say Rust 1.86.
Both selected default graphs pass with an exact Rust 1.86.0 toolchain:

```text
cargo check -p itasha-report-core --locked --offline
cargo check -p itasha-report-aggregate --no-default-features --locked --offline
```

The existing package-specific higher floors remain explicit: crash capture is
Rust 1.88 and the optional Tor transport/aggregate `tor` graph is Rust 1.90.
Arti itself declares 1.89, but locked `typed-index-collections` 3.5.0 on the
production path declares 1.90. CI repeats the two default-graph checks on
exactly Rust 1.86.0 and both Tor-graph checks on exactly Rust 1.90.0.

The exact Rust 1.90.0 checks were also executed locally against the locked
graph. `itasha-report-transport-tor` passed in 3m51s and
`itasha-report-aggregate --features tor` passed in 1m01s. No dependency or
feature changed during either check.

## cargo-vet audit closure

The release workflow now installs exactly cargo-vet 0.10.0 with `--locked`.
The local gate used the checksum-verified upstream Windows release asset
(SHA-256
`a543c793a50fc3ecd69b84ea4a83a6f142a01190cf276607e09e34bd8f0f9a2e`).
The release workflow also pins cargo-auditable 0.7.5, the current signed
upstream release, instead of resolving an unbounded tool version.

The live PR run also exposed GitHub's Node 20 deprecation warning on the
previous `actions/checkout` and `actions/cache` pins. Both workflows now use
the exact signed Node 24 commits for checkout 7.0.1 and cache 6.1.0. The tag
path likewise uses exact signed Node 24 commits for upload-artifact 7.0.1 and
download-artifact 8.0.1. The SLSA reusable workflow uses its exact `v2.1.0`
semantic release tag because the upstream verifier requires that tag-shaped
builder identity; its own signed provenance records the resolved builder
commit. Hosted Actions remain supporting
evidence for this public repository; they do not replace the app-owned local
release profile.

Published source was reviewed and recorded as `safe-to-deploy` for all nine
packages introduced or changed by this lockfile update:

- full audits: `dispatch2` 0.3.1, `jni` 0.22.4, `jni-macros` 0.22.4,
  `objc2-app-kit` 0.3.2, `simd_cesu8` 1.2.0, and `simdutf8` 0.1.5;
- delta audits: `event-listener` 5.4.1 -> 5.4.2, `spin` 0.9.8 -> 0.9.9,
  and `webbrowser` 1.1.0 -> 1.2.2.

No exemption was added. cargo-vet's minimizer removed the now-obsolete
`jni` 0.21.1 exemption; the three older delta roots remain because they are
the reviewed starting points for the corresponding delta audits. The exact
locked gate reports: `Vetting Succeeded (6 fully audited, 3 partially audited,
588 exempted)`. The 588 inherited bootstrap exemptions remain separate
supply-chain backlog and are not misrepresented as source audits from this
batch.

The follow-on age 0.12 migration adds no exemption. Exact Mozilla audit
evidence for `fluent` 0.17.0, `fluent-bundle` 0.16.0, and `fluent-syntax`
0.12.0 is pinned in `supply-chain/imports.lock`. Local delta audits cover
`age`, `age-core`, `bech32`, `i18n-embed`, `i18n-embed-fl`, `nom`, and `syn`;
local full audits cover both maintained proc-macro-error3 crates and the seven
new cryptographic/support crates. The exact cumulative locked gate now reports
`Vetting Succeeded (57 fully audited, 15 partially audited, 531 exempted)`.
The imported evidence therefore removes 57 inherited exemptions while keeping
every remaining exemption visible as debt. `.gitattributes` forces LF for the
cargo-vet ledger so this same command is portable to ordinary Windows
checkouts.

## Platform evidence

Locked target resolution was exercised locally for the changed platform
surfaces:

- macOS aarch64: 209 canonical package identities, exact set SHA-256
  `497f6965aa1e82921eaa76103a1768dd8c663ebf7cbc4f79bb79708be81c7da4`,
  exactly `objc2-app-kit` 0.3.2, and no Android `jni`
  package;
- Android aarch64: 213 canonical package identities, exact set SHA-256
  `81ab050eb81cdd20ad2e060fd47ce7f1ee108e8a0ea62a64f81894f4ce047b6e`,
  exactly `jni`/`jni-macros` 0.22.4, `simd_cesu8`
  1.2.0, and `simdutf8` 0.1.5, with no AppKit package.

The platform oracle does not count rendered `cargo tree` lines. Those lines
repeat packages with a `(*)` display marker and include dependencies selected
for the machine running Cargo, so a Windows baseline is not portable to a
Linux runner. `tools/dependency_graph_oracle.py` instead intersects the
package-scoped tree with `resolve.nodes` from Cargo metadata filtered for the
explicit target (the metadata `packages` inventory is not treated as filtered
authority), maps the result to source-aware package identities, collapses
repeated edges, and checks both the exact count and an exact set digest. The
oracle binds Cargo 1.98.0 and its exact commit, package root, target, locked
resolution, format version, and no-default-features scope. Host-only packages
are therefore removed by construction while any target-set change still fails
the gate.

Every machine-parsed Cargo graph producer also carries the explicit CLI pair
`--color never`. This overrides ambient presentation settings such as
`CARGO_TERM_COLOR=always` before bytes cross into either the JSON or total
package-row parser; the parser remains fail-closed for any unexpected ANSI or
other display artifact. For target `TARGET`, the exact offline producer receipt
is `cargo metadata --color never --locked --format-version 1
--no-default-features --offline`, the same command with `--filter-platform
TARGET`, and `cargo tree -p itasha-report-core --target TARGET --locked
--prefix none --format {p} --no-default-features --color never --offline`.

The CI workflow repeats those non-vacuous graph assertions and adds a real
`aarch64-apple-darwin` `cargo check` on a macOS runner. That hosted macOS check
was not executed on this Windows author machine. Android is intentionally
resolver-validated only in this batch: no pinned NDK lane is present, so this
evidence does not claim an Android native compile or runtime pass.

The separate audit-exception graph proof is also fail-closed. Every Cargo-tree
invocation must produce nonempty output that parses in full; the executor
records discovered, parsed, and selected semantic identities and digests under
the explicit target-all scope. Negative package-absence evidence comes from a
complete positive graph, never an empty inverse query. One frozen,
timezone-aware evaluation instant is injected through policy expiry, database
freshness, sparse-index freshness, and final revalidation so clock drift cannot
change the decision within one gate.

## Upstream release-blocker closure

RUSTSEC-2026-0173 and Cargo's future-incompatibility warning were caused by the
exact path `itasha-report-core -> age 0.11.3 -> i18n-embed-fl 0.9.4 ->
proc-macro-error2 2.0.1`. The maintained upstream line now closes that root
cause without a suppression or local fork: `age` 0.12.0 resolves
`i18n-embed-fl` 0.10.1, which uses `proc-macro-error3` 3.1.0 and `syn` 3.0.3.
The abandoned `proc-macro-error2` and `proc-macro-error-attr2` packages are
absent from the locked graph, and the RUSTSEC-2026-0173 ignore has been removed.

This is a reviewed dependency migration rather than an advisory-only update.
It adds the upstream age 0.12 tag/tagpq implementation and its AES-GCM, HPKE,
and ML-KEM primitives to the compiled dependency graph even though W1TN3SS
continues to use X25519 with `default-features = false`. The product's exact
X25519 encrypt/decrypt contracts and the full all-feature workspace suite pass.
Every changed package is therefore covered by pinned Mozilla cargo-vet import
evidence or a source-reviewed local full/delta audit; no new exemption is used.

The independent cryptographic source review recorded two scope boundaries.
POLYVAL's optional `zeroize` feature does not fully clear every accelerated
backend, and age's tagpq path does not enable `ml-kem/zeroize`. W1TN3SS does
not construct tag/tagpq identities or recipients: its production contract is
still X25519, and these optional zeroization paths are not enabled or claimed.
The audit records therefore certify deployment safety without claiming formal
cryptographic validation or comprehensive post-drop clearing for unused PQ
types. Any future tag/tagpq enablement must first add a separately reviewed
secret-lifecycle contract and memory-remanence tests.

### App-owned local-gate composition contract

Hosted CI mirrors these checks; it is not the shipping authority. When this
independent dependency batch is composed with the app-owned
`ci/local-gates.json` branch, the local profile must carry the following exact
tool/argument/observation contract (without shell placeholders or a
skip-as-pass fallback):

```json
{
  "profile": "dependency-remediation",
  "hosted_workflows_are_authoritative": false,
  "gates": [
    {
      "id": "static.msrv-core",
      "tool": "cargo",
      "version": "1.86.0",
      "argv": ["cargo", "+1.86.0", "check", "-p", "itasha-report-core", "--locked", "--offline"],
      "success_exit_codes": [0]
    },
    {
      "id": "static.msrv-aggregate-default",
      "tool": "cargo",
      "version": "1.86.0",
      "argv": ["cargo", "+1.86.0", "check", "-p", "itasha-report-aggregate", "--no-default-features", "--locked", "--offline"],
      "success_exit_codes": [0]
    },
    {
      "id": "static.target-graph-macos-aarch64",
      "tool": "python",
      "argv": ["python", "tools/dependency_graph_oracle.py", "--target", "aarch64-apple-darwin", "--offline"],
      "observations": {"canonical_identities": 209, "set_sha256": "497f6965aa1e82921eaa76103a1768dd8c663ebf7cbc4f79bb79708be81c7da4", "required_exact": ["objc2-app-kit v0.3.2"], "forbidden_name_prefix": ["jni"], "cargo_release": "1.98.0", "cargo_commit": "797e8a9bca276c1c9f9f738d2a20f484fa4eea9d", "producer_argv": [["cargo", "metadata", "--color", "never", "--locked", "--format-version", "1", "--no-default-features", "--offline"], ["cargo", "metadata", "--color", "never", "--locked", "--format-version", "1", "--no-default-features", "--filter-platform", "aarch64-apple-darwin", "--offline"], ["cargo", "tree", "-p", "itasha-report-core", "--target", "aarch64-apple-darwin", "--locked", "--prefix", "none", "--format", "{p}", "--no-default-features", "--color", "never", "--offline"]]},
      "success_exit_codes": [0]
    },
    {
      "id": "static.target-graph-android-aarch64",
      "tool": "python",
      "argv": ["python", "tools/dependency_graph_oracle.py", "--target", "aarch64-linux-android", "--offline"],
      "observations": {"canonical_identities": 213, "set_sha256": "81ab050eb81cdd20ad2e060fd47ce7f1ee108e8a0ea62a64f81894f4ce047b6e", "required_exact": ["jni v0.22.4", "jni-macros v0.22.4 (proc-macro)", "simd_cesu8 v1.2.0", "simdutf8 v0.1.5"], "forbidden_name_prefix": ["objc2-app-kit"], "cargo_release": "1.98.0", "cargo_commit": "797e8a9bca276c1c9f9f738d2a20f484fa4eea9d", "producer_argv": [["cargo", "metadata", "--color", "never", "--locked", "--format-version", "1", "--no-default-features", "--offline"], ["cargo", "metadata", "--color", "never", "--locked", "--format-version", "1", "--no-default-features", "--filter-platform", "aarch64-linux-android", "--offline"], ["cargo", "tree", "-p", "itasha-report-core", "--target", "aarch64-linux-android", "--locked", "--prefix", "none", "--format", "{p}", "--no-default-features", "--color", "never", "--offline"]]},
      "success_exit_codes": [0]
    },
    {
      "id": "static.macos-aarch64-check",
      "tool": "cargo",
      "version": "1.98.0",
      "argv": ["cargo", "check", "-p", "itasha-report-core", "--target", "aarch64-apple-darwin", "--locked"],
      "requires": ["macos host", "aarch64-apple-darwin rust target"],
      "availability_policy": "block",
      "success_exit_codes": [0]
    },
    {
      "id": "static.android-aarch64-native-check",
      "local_state": "blocked",
      "blocked_on": ["exact Android NDK/toolchain pin", "native target compile contract"],
      "availability_policy": "block"
    },
    {
      "id": "static.msrv-tor",
      "tool": "cargo",
      "version": "1.90.0",
      "argv": ["cargo", "+1.90.0", "check", "-p", "itasha-report-transport-tor", "--locked", "--offline"],
      "success_exit_codes": [0]
    },
    {
      "id": "static.msrv-aggregate-tor",
      "tool": "cargo",
      "version": "1.90.0",
      "argv": ["cargo", "+1.90.0", "check", "-p", "itasha-report-aggregate", "--features", "tor", "--locked", "--offline"],
      "success_exit_codes": [0]
    },
    {
      "id": "security.cargo-vet",
      "tool": "cargo-vet",
      "version": "0.10.0",
      "argv": ["cargo", "vet", "--locked"],
      "success_exit_codes": [0]
    }
  ]
}
```

The macOS check is typed unavailable on the current Windows host and the
Android native check is typed blocked, so neither can be collapsed into a
green resolver result. A local release profile remains RED until its required
host/toolchain evidence is attached.

## Verification contract

Landing requires all of the following evidence:

1. `cargo fmt --all -- --check`;
2. `cargo clippy --all-targets --all-features --locked --offline -- -D warnings`;
3. `cargo test --all --locked --offline` plus the all-feature and aggregate
   Tor-on/Tor-off variants;
4. the repository audit executor against a freshly fetched RustSec database
   and live canonical crates.io sparse index — must pass with a completed
   per-lock-row yanked proof, no `spin` warning, no RUSTSEC-2026-0173 warning,
   and no new ignore;
5. exact Rust 1.86.0 checks for core/default aggregate and exact Rust 1.90.0
   checks for the Tor transport/aggregate Tor graph;
6. `cargo vet --locked` with cargo-vet 0.10.0 and no unvetted changed package;
7. exact macOS/Android target-graph assertions plus the hosted macOS compile
   check; and
8. adversarial review of the `webbrowser` platform dependency delta, local
   audit records, MSRV proof, and the Arti/event-listener/spin paths.

This author batch requires a fresh actor-not-author review before landing. The
hosted macOS check must also pass; the local graph proof is not a substitute.

Captured results for this branch:

- format: PASS;
- clippy: PASS;
- full locked workspace tests: PASS (305 passed, 2 intentionally ignored,
  0 failed); all-feature workspace tests also PASS (306 passed, the same 2
  intentional ignores, 0 failed);
- aggregate feature split: PASS (38 no-default-feature tests and 39 Tor-feature
  tests); the no-default graph contains no `spin`, while the Tor-enabled graph
  contains exactly `spin` 0.9.9 through `lazy_static/spin_no_std`;
- exact Rust 1.86.0 MSRV checks: PASS for core and default aggregate; exact
  Rust 1.85.0 fails on the selected Rust-1.86 ICU/idna packages as expected;
- target graphs: PASS (209 canonical macOS identities and 213 canonical
  Android identities, exact set digests, required platform packages, and no
  cross-platform leakage); hosted macOS compile is pending CI and Android
  native compile/runtime is outside this bounded batch;
- locked metadata and dependency-tree resolution: PASS; the all-feature
  workspace graph contains one `spin` package row, at 0.9.9;
- the follow-on upstream migration resolves `age` 0.12.0,
  `i18n-embed-fl` 0.10.1, `proc-macro-error3` 3.1.0, and `syn` 3.0.3; the
  abandoned proc-macro packages are absent;
- the migrated graph was rechecked with exact rustc 1.86.0
  (`05f9846f893b09a1be1fc8560e33fc3c815cfecb`) for core and aggregate-default,
  and exact rustc 1.90.0
  (`1159e78c4747b02ef996e55082b704c09b970588`) for Tor transport and
  Tor-enabled aggregate; all four locked offline checks pass;
- cargo-audit 0.22.2 with the 1,225-advisory RustSec database scanned the
  607-package locked graph and passed with `--deny warnings` under exactly the
  three committed exceptions named at the top of this document; the former
  RUSTSEC-2026-0173 ignore is absent. A policy-free scan remains a red
  diagnostic and must not be reported as the effective repository-root gate.
  The executor separately requires positive, fresh crates.io sparse-index
  completion for every crates.io lock row; cargo-audit's empty warning object
  alone is never treated as yanked-check success;
- full locked all-feature workspace tests pass on the migrated graph. The
  exact cargo-vet 0.10.0 locked gate passes with 57 fully audited, 15 partially
  audited, and 531 inherited exemptions. The cryptographic subset also passed
  an independent source review; final actor review of the composed batch is
  still required.
- exact current Rust 1.98.0 (`rustc` commit
  `88d9e12ae178fab0fb5cc050a94da85685d449ea`) passes format, locked
  all-target/all-feature clippy, all-feature workspace tests, and both target
  graph resolutions. `rust-toolchain.toml`, CI, and release jobs use that exact
  compiler rather than the moving `stable` channel; the declared 1.86/1.90
  MSRV lanes remain separate and unchanged.
- the hosted MSRV mirror now selects `cargo +1.86.0` and `cargo +1.90.0`
  explicitly and asserts each compiler's release plus commit hash before
  checking. The repository's 1.98 toolchain file therefore cannot turn an MSRV
  job into a false green.
- the source-package path now recognizes that this repository ships a
  multi-crate SDK,
  not a workspace-wide binary distribution. A strict package-specific tag is
  bound to one Cargo manifest version, commit, and tree. The actual consumption
  contract is Cargo's exact-tag Git dependency, which traverses the repository
  to find the selected crate and retains its sibling path dependencies. A
  dependent `cargo package` rehearsal proved this distinction: it failed when
  Cargo correctly attempted to resolve the unpublished core crate through
  crates.io. The hosted check therefore creates a deterministic, complete Git
  source archive rather than bypassing Cargo verification with `--no-verify` or
  publishing an unusable dependent `.crate`. The archive path inventory and
  corroboration manifest receive keyless Sigstore/SLSA hosted-builder evidence,
  round-trip through short-lived artifact storage, and are verified again as CI
  evidence. They carry no offline author signature and cannot publish. The
  separate local release-bundle verifier remains fail closed for future
  Minisign-signed bytes, but verification does not authorize publication.
  Route Tasks 17.20, 17.23, 17.21, and 17.17 remain required before any GitHub
  Release, crate publication, or other public distribution operation.
- package metadata, integration instructions, issue/security links, and the
  issue-form example use the canonical `46b-ETYKiAL/W1TN3SS` repository
  identity rather than its historical redirect.
