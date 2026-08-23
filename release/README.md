# Release trust root

W1TN3SS is consumed as an exact-tag Cargo Git dependency. Each GitHub release
therefore carries the complete source tree for that tag, not a dependent
`.crate` that would require unpublished sibling crates from crates.io. The
release manifest binds that archive to the canonical repository, tag, package,
version, commit, tree, file count, and canonical path-inventory digest.

Tag releases are intentionally blocked until the company provisions the real
offline Minisign identity.

The approved ceremony must:

1. generate the password-protected private key outside the repository;
2. store `MINISIGN_SECRET_KEY` and `MINISIGN_PASSWORD` in the protected release
   environment;
3. independently review and commit only the matching public key as
   `release/minisign.pub`;
4. pin the same public-key fingerprint in Route Arbiter's app-owned release
   policy; and
5. run a nonzero sign, clean-download, and verify ceremony over synthetic bytes
   before authorizing a production tag.

Do not add a placeholder public key. A missing file is a typed release blocker,
not a reason to skip the offline signature.
