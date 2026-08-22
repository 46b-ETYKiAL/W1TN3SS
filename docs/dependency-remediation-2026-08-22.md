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

The workspace exact-pin policy is retained for the direct `webbrowser`
dependency. `event-listener` is a transitive lockfile resolution within the
existing Arti dependency constraints.

## Remaining release blocker

The release audit remains **RED** because `spin` 0.9.8 is yanked.

The activating production path is:

```text
tor-key-forge / ssh-key-fork-arti / rsa 0.9
  -> num-bigint-dig 0.8.6
  -> lazy_static 1.5.0 with spin_no_std
  -> spin 0.9.8
```

`lazy_static` 1.5.0 requires `spin ^0.9.8`; the current non-yanked spin line is
outside that semver range. `num-bigint-dig` 0.9.1 removes the lazy-static/spin
path, but RSA 0.9 and `ssh-key-fork-arti` 0.6.7 require num-bigint-dig 0.8.
The newest inspected Arti line (0.45.0) still uses RSA 0.9 and
`ssh-key-fork-arti` 0.6.7, so an Arti protocol upgrade would not remove this
warning and would also raise the Tor crate's minimum Rust version to 1.91.

Removing `spin` therefore requires an upstream ssh-key/RSA transition or a
reviewed fork/patch of that dependency chain. Neither is a bounded lockfile
remediation, and neither is authorized by this batch. The warning is not
ignored or downgraded.

## Verification contract

Landing requires all of the following evidence:

1. `cargo fmt --all -- --check`;
2. `cargo clippy --all-targets --all-features -- -D warnings`;
3. `cargo test --all --locked`;
4. `cargo audit --deny warnings` — expected to remain RED only on the documented
   `spin` warning until the upstream blocker is resolved;
5. adversarial review of the `webbrowser` platform dependency delta and the
   Arti/event-listener runtime path.

This batch must not be represented as release-ready while item 4 is red.

Captured results for this branch:

- format: PASS;
- clippy: PASS;
- full locked workspace tests: PASS (304 passed, 2 intentionally ignored,
  0 failed);
- cargo-audit 0.22.2 with 1,225 refreshed RustSec advisories: RED only on
  yanked `spin` 0.9.8; the webbrowser and event-listener findings are cleared.
