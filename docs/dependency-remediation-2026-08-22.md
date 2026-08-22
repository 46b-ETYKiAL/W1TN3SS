# Dependency remediation status — 2026-08-22

Baseline: `origin/main` at `847f50906d323026bb6faded931e945509b0fa17`.

This isolated batch updates dependency declarations, the resolved lockfile,
truthful MSRV metadata, CI gates, and cargo-vet audit evidence. It does not
change consent, reporting, crash capture, aggregation, encryption, or Tor
transmission code.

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

The release audit is now **GREEN**. The `spin` warning was not ignored, allowed,
or downgraded, and no new audit exception was added.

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

## Platform evidence

Locked target resolution was exercised locally for the changed platform
surfaces:

- macOS aarch64: 245 unique package rows, exactly `objc2-app-kit` 0.3.2 and
  no Android `jni` row;
- Android aarch64: 250 unique package rows, exactly `jni`/`jni-macros` 0.22.4,
  `simd_cesu8` 1.2.0, and `simdutf8` 0.1.5, with no AppKit row.

The CI workflow repeats those non-vacuous graph assertions and adds a real
`aarch64-apple-darwin` `cargo check` on a macOS runner. That hosted macOS check
was not executed on this Windows author machine. Android is intentionally
resolver-validated only in this batch: no pinned NDK lane is present, so this
evidence does not claim an Android native compile or runtime pass.

## Newly exposed upstream release blocker

The current all-feature locked clippy run is source-clean, but Cargo 1.98 emits
a future-incompatibility report for `proc-macro-error2` 2.0.1. The exact path is
`itasha-report-core -> age 0.11.3 -> i18n-embed-fl 0.9.4 ->
proc-macro-error2 2.0.1`. RustSec classifies every version of that macro crate
as unmaintained in RUSTSEC-2026-0173, and Rust now warns that its private
`proc_macro` re-export will become a hard compiler error.

This is pre-existing build-time dependency debt; it is not introduced by the
browser/event-listener/spin remediation and no affected macro code is linked
into the shipped library. It is nevertheless a real release-maintenance
blocker and must not be hidden by the earlier cached audit statement. The
current official `age` 0.12 line still uses `i18n-embed-fl` 0.10, which still
depends on the same unmaintained crate, so an unreviewed major upgrade would
not close it. Release authority remains RED until a separately reviewed
upstream migration or bounded maintained replacement removes the dependency;
no audit ignore or local fork is introduced by this batch.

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
      "argv": ["cargo", "check", "-p", "itasha-report-core", "--locked", "--offline"],
      "success_exit_codes": [0]
    },
    {
      "id": "static.msrv-aggregate-default",
      "tool": "cargo",
      "version": "1.86.0",
      "argv": ["cargo", "check", "-p", "itasha-report-aggregate", "--no-default-features", "--locked", "--offline"],
      "success_exit_codes": [0]
    },
    {
      "id": "static.target-graph-macos-aarch64",
      "tool": "cargo",
      "version": "1.95.0",
      "argv": ["cargo", "tree", "-p", "itasha-report-core", "--target", "aarch64-apple-darwin", "--locked", "--offline", "--prefix", "none", "--format", "{p}"],
      "observations": {"unique_rows": 245, "required_exact": ["objc2-app-kit v0.3.2"], "forbidden_prefix": ["jni v"]},
      "success_exit_codes": [0]
    },
    {
      "id": "static.target-graph-android-aarch64",
      "tool": "cargo",
      "version": "1.95.0",
      "argv": ["cargo", "tree", "-p", "itasha-report-core", "--target", "aarch64-linux-android", "--locked", "--offline", "--prefix", "none", "--format", "{p}"],
      "observations": {"unique_rows": 250, "required_exact": ["jni v0.22.4", "jni-macros v0.22.4 (proc-macro)", "simd_cesu8 v1.2.0", "simdutf8 v0.1.5"], "forbidden_prefix": ["objc2-app-kit v"]},
      "success_exit_codes": [0]
    },
    {
      "id": "static.macos-aarch64-check",
      "tool": "cargo",
      "version": "1.95.0",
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
      "argv": ["cargo", "check", "-p", "itasha-report-transport-tor", "--locked", "--offline"],
      "success_exit_codes": [0]
    },
    {
      "id": "static.msrv-aggregate-tor",
      "tool": "cargo",
      "version": "1.90.0",
      "argv": ["cargo", "check", "-p", "itasha-report-aggregate", "--features", "tor", "--locked", "--offline"],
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
4. `cargo audit --deny warnings` against a freshly fetched database — must pass
   with no `spin` warning, no RUSTSEC-2026-0173 warning, and no new ignore;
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
- full locked workspace tests: PASS (304 passed, 2 intentionally ignored,
  0 failed); all-feature workspace tests also PASS (305 passed, the same 2
  intentional ignores, 0 failed);
- aggregate feature split: PASS (38 no-default-feature tests and 39 Tor-feature
  tests); the no-default graph contains no `spin`, while the Tor-enabled graph
  contains exactly `spin` 0.9.9 through `lazy_static/spin_no_std`;
- exact Rust 1.86.0 MSRV checks: PASS for core and default aggregate; exact
  Rust 1.85.0 fails on the selected Rust-1.86 ICU/idna packages as expected;
- cargo-vet 0.10.0 `--locked`: PASS (6 full audits, 3 delta audits, 588
  inherited exemptions); no new exemption, obsolete `jni` 0.21.1 exemption
  removed;
- target graphs: PASS (245 unique macOS rows, 250 unique Android rows, exact
  platform packages and no cross-platform leakage); hosted macOS compile is
  pending CI and Android native compile/runtime is outside this bounded batch;
- locked metadata and dependency-tree resolution: PASS; the all-feature
  workspace graph contains one `spin` package row, at 0.9.9;
- cargo-audit 0.22.2 with the earlier cached 1,225-advisory database and 601
  locked dependencies reported PASS with `--deny warnings --no-fetch`, and no
  ignore was added. That result is no longer credited as release authority:
  the official current RustSec database contains RUSTSEC-2026-0173 for locked
  `proc-macro-error2` 2.0.1. A fresh audit must remain RED until that dependency
  is removed rather than suppressed.
