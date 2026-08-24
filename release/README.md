# Release authority boundary

W1TN3SS is consumed as an exact-tag Cargo Git dependency. The deterministic
source subject therefore contains the complete multi-crate workspace rather
than a dependent `.crate` whose sibling crates are absent from crates.io.

The public GitHub workflow produces only short-lived, explicitly named source
corroboration. Its keyless Cosign and SLSA records identify the hosted workflow;
they are not an offline company-author signature, a Route authorization receipt,
or a release. No hosted job receives a Minisign private key or publication
permission. GitHub artifact retention is bounded to five days; expiry does not
upgrade the evidence into release authority.

## Local release-bundle verification

`tools/release_contract.py verify-release-bundle` preserves a fail-closed
consumer for future locally signed bytes. It requires the exact archive,
manifest, checksum file, both nonempty Minisign signature files, an exact local
Minisign public-key path, and an exact local Minisign executable path. It checks
the complete allowlist and subject hashes before requiring successful signature
verification for the archive and manifest. Missing, extra, empty, tampered, or
unverifiable members block.

That command verifies bytes; it does not authorize publication. The app-owned
Route policy must separately bind the trusted public-key and tool identities.
Do not add a placeholder key or a signing path to this hosted repository.

## Publication remains blocked

No W1TN3SS tag artifact may be described or published as a release until Plan
851 provides all of these canonical controls:

- Task 17.20: app-owned offline signing, key recovery/lifecycle, and exact
  artifact/provenance identity;
- Task 17.23: a fresh repository/tag/commit/tree-bound Route authorization
  receipt, actor-not-author review, expiry, nonce, and replay-safe consumption;
- Task 17.21: allowlisted draft/upload/re-download verification and immutable
  publication through the protected broker; and
- Task 17.17: independently reconciled GitHub tag rules, protected environment,
  repository permissions, and other administrative policy.

Until those tasks land and their real-runtime acceptance closes, source
corroboration may be retained briefly as CI evidence only. It must never be
uploaded to a GitHub Release, package registry, or other public distribution
surface by this workflow.
