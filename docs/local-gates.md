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
manifest's argument arrays directly (without a shell), retain the exact argv and
tool versions, and attach the resulting evidence before shipping.

The manifest is limited to build, test, security, SBOM, provenance, and release
metadata. It does not authorize changes to the SDK's reporting, aggregation,
transport, consent, or other privacy runtime code.
