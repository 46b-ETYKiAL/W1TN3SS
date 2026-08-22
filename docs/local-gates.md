# Local gate contract

`ci/local-gates.json` is the machine-readable contract between this repository
and Route Arbiter. Hosted workflows can corroborate the results for this public
repository, but they are not the local shipping authority.

Validate the contract without running any build or security command:

```text
python tools/local_gate_manifest.py --check ci/local-gates.json
```

Inspect declared release blockers:

```text
python tools/local_gate_manifest.py --profile release ci/local-gates.json
```

Probe whether the local executables needed by a profile are present:

```text
python tools/local_gate_manifest.py --probe change ci/local-gates.json
```

The validator intentionally does not execute gates. A `mapped-not-run` result
is inventory evidence only, never a pass. A declared blocker or an unavailable
required executable returns a non-zero status. Route Arbiter must execute the
manifest's argument arrays directly (without a shell), enforce each typed
`success` predicate, retain the exact argv and tool versions, and attach the
resulting evidence before shipping.

Schema 2 distinguishes executable gates from unresolved contracts:

- every mapped gate has an exact central tool pin, placeholder-free argv, and
  explicit exit/output success semantics; schema 2 accepts only exit code `0`
  as process success;
- `rust-toolchain.toml` pins the default Cargo/Rust toolchain to 1.95.0 with
  exactly the required formatter/linter components; explicit `+1.86.0` and
  `+1.90.0` selectors bind the core/default and Tor MSRV observations;
- macOS and Android resolver commands carry closed stdout observations: exact
  unique-row counts, required package rows, and forbidden cross-platform
  prefixes. A command exit alone cannot make those gates pass;
- one workspace-test execution observes both the `unit` and `integration`
  families instead of replaying the same Rust tests under three gate names;
- unresolved tools, inputs, secrets, targets, and providers have typed
  `blocked_on` entries and no pretend-executable argv;
- the release profile explicitly inventories coverage, fuzz, race, mutation,
  reproducibility, and signing. Missing families are RED, never omitted-green;
- exact-tag and clean-tree checks are separate predicates. A release requires
  both an exact tag and empty porcelain status, including untracked files.

Native platform truth remains separate from resolver truth. The app-owned
release profile blocks until a real macOS aarch64 compile observation and an
exact NDK-backed Android aarch64 compile observation are attached; hosted
workflows are corroboration only.

The manifest is limited to build, test, security, SBOM, provenance, and release
metadata. It does not authorize changes to the SDK's reporting, aggregation,
transport, consent, or other privacy runtime code.
