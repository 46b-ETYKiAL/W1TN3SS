# Dependency remediation status — 2026-08-22

Baseline: `origin/main` at `847f50906d323026bb6faded931e945509b0fa17`.

This isolated batch updates dependency declarations and the resolved lockfile
only. It does not change consent, reporting, crash capture, aggregation,
encryption, or Tor transmission code.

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

No application source or manifest changed for this remediation. The embedded
Tor version, enabled Arti features, endpoint handling, envelope bytes, consent
gates, and privacy behavior are unchanged.

## Verification contract

Landing requires all of the following evidence:

1. `cargo fmt --all -- --check`;
2. `cargo clippy --all-targets --all-features --locked --offline -- -D warnings`;
3. `cargo test --all --locked --offline` plus the all-feature and aggregate
   Tor-on/Tor-off variants;
4. `cargo audit --deny warnings` — must pass with no `spin` warning and no new
   ignore;
5. adversarial review of the `webbrowser` platform dependency delta and the
   Arti/event-listener/spin runtime and feature paths.

This batch must not be represented as release-ready unless all five items pass.

Captured results for this branch:

- format: PASS;
- clippy: PASS;
- full locked workspace tests: PASS (304 passed, 2 intentionally ignored,
  0 failed); all-feature workspace tests also PASS (305 passed, the same 2
  intentional ignores, 0 failed);
- aggregate feature split: PASS (38 no-default-feature tests and 39 Tor-feature
  tests); the no-default graph contains no `spin`, while the Tor-enabled graph
  contains exactly `spin` 0.9.9 through `lazy_static/spin_no_std`;
- locked metadata and dependency-tree resolution: PASS; the all-feature
  workspace graph contains one `spin` package row, at 0.9.9;
- cargo-audit 0.22.2 with 1,225 freshly fetched RustSec advisories and 601
  locked dependencies: PASS with `--deny warnings`; no new ignore was added.
