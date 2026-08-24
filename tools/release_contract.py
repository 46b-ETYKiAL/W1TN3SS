#!/usr/bin/env python3
"""Build public corroboration and verify future W1TN3SS release bundles.

The SDK is a multi-crate library workspace. Its release subjects are Cargo
source archives, not arbitrary executables found under target/release.  GitHub
Actions may create only clearly labelled corroboration.  Offline author
signatures and publication authorization remain app-owned Route concerns.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
from typing import Any, NoReturn, Sequence


CORROBORATION_SCHEMA = "https://w1tn3ss.dev/schemas/source-corroboration/v1"
RELEASE_SCHEMA = "https://w1tn3ss.dev/schemas/release-manifest/v1"
CANONICAL_REPOSITORY = "46b-ETYKiAL/W1TN3SS"
CORROBORATION_MANIFEST_NAME = "source-corroboration.json"
CORROBORATION_CHECKSUMS_NAME = "CORROBORATION-SHA256SUMS"
RELEASE_MANIFEST_NAME = "release-manifest.json"
RELEASE_CHECKSUMS_NAME = "SHA256SUMS"
CORROBORATION_AUTHORITY = "github-hosted-corroboration-only"
PACKAGE_PATHS = {
    "itasha-report-core": "crates/itasha-report-core/Cargo.toml",
    "itasha-crash-capture": "crates/itasha-crash-capture/Cargo.toml",
    "itasha-report-transport-tor": "crates/itasha-report-transport-tor/Cargo.toml",
    "itasha-report-aggregate": "crates/itasha-report-aggregate/Cargo.toml",
}
TAG_PATTERN = re.compile(
    r"^(?P<package>itasha-report-core|itasha-crash-capture|"
    r"itasha-report-transport-tor|itasha-report-aggregate)-v"
    r"(?P<version>(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\."
    r"(?:0|[1-9][0-9]*)(?:-[0-9A-Za-z]+(?:[.-][0-9A-Za-z]+)*)?)$"
)
OID_RE = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class ContractError(RuntimeError):
    """A source-assurance contract invariant failed."""


def fail(message: str) -> NoReturn:
    raise ContractError(message)


def parse_tag(tag: str) -> tuple[str, str]:
    match = TAG_PATTERN.fullmatch(tag)
    if match is None:
        fail(
            "tag must be '<allowed-package>-v<canonical-semver>'; "
            f"received {tag!r}"
        )
    return match.group("package"), match.group("version")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def run_checked(
    command: Sequence[str], *, cwd: Path, label: str
) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(
        list(command),
        cwd=cwd,
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="strict",
    )
    if result.returncode != 0:
        detail = result.stderr.strip() or result.stdout.strip() or "no diagnostics"
        fail(f"{label} failed with exit {result.returncode}: {detail}")
    return result


def git(repo: Path, *arguments: str) -> str:
    return run_checked(["git", *arguments], cwd=repo, label=f"git {' '.join(arguments)}").stdout.strip()


def load_json_no_duplicates(path: Path) -> Any:
    def object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                fail(f"duplicate JSON key {key!r} in {path.name}")
            result[key] = value
        return result

    try:
        with path.open("r", encoding="utf-8", newline="") as stream:
            return json.load(stream, object_pairs_hook=object_pairs)
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        fail(f"cannot read canonical JSON from {path.name}: {error}")


def write_json_atomic(path: Path, value: dict[str, Any]) -> None:
    temporary = path.with_name(f".{path.name}.tmp")
    encoded = json.dumps(value, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
    temporary.write_text(encoded, encoding="utf-8", newline="\n")
    os.replace(temporary, path)


def require_oid(name: str, value: str) -> None:
    if OID_RE.fullmatch(value) is None:
        fail(f"{name} must be one complete lowercase Git object ID")


def workspace_package(repo: Path, cargo: str, package: str) -> tuple[str, Path]:
    metadata = run_checked(
        [cargo, "metadata", "--format-version", "1", "--no-deps", "--locked"],
        cwd=repo,
        label="cargo metadata",
    )
    try:
        document = json.loads(metadata.stdout)
    except json.JSONDecodeError as error:
        fail(f"cargo metadata returned invalid JSON: {error}")
    packages = document.get("packages", [])
    if not isinstance(packages, list):
        fail("cargo metadata packages must be a list")
    selected: dict[str, Any] | None = None
    for expected_package, relative_manifest in PACKAGE_PATHS.items():
        matches = [
            item
            for item in packages
            if isinstance(item, dict) and item.get("name") == expected_package
        ]
        if len(matches) != 1:
            fail(
                "cargo metadata must contain exactly one reviewed workspace "
                f"package named {expected_package!r}"
            )
        item = matches[0]
        manifest = Path(str(item.get("manifest_path", ""))).resolve()
        expected_manifest = (repo / relative_manifest).resolve()
        if manifest != expected_manifest:
            fail(
                f"{expected_package} manifest is outside its reviewed path: {manifest}"
            )
        if expected_package == package:
            selected = item
    if selected is None:
        fail(f"selected package {package!r} is not in the reviewed workspace")
    item = selected
    manifest = Path(str(item.get("manifest_path", ""))).resolve()
    return str(item.get("version", "")), manifest


def source_identity(repo: Path, tag: str, repository: str) -> tuple[str, str, str, str]:
    if repository != CANONICAL_REPOSITORY:
        fail(
            f"source repository must be {CANONICAL_REPOSITORY!r}; received {repository!r}"
        )
    package, version = parse_tag(tag)

    # git status --porcelain is a source-integrity check, not an informational log.
    status = git(repo, "status", "--porcelain=v1", "--untracked-files=all")
    if status:
        fail("source worktree must be completely clean, including untracked files")

    commit = git(repo, "rev-parse", "HEAD^{commit}")
    tag_commit = git(repo, "rev-parse", f"refs/tags/{tag}^{{commit}}")
    tree = git(repo, "rev-parse", "HEAD^{tree}")
    require_oid("commit", commit)
    require_oid("tree", tree)
    if tag_commit != commit:
        fail(f"tag {tag!r} resolves to {tag_commit}, not checked-out commit {commit}")
    return package, version, commit, tree


def corroboration_archive_name(package: str, version: str) -> str:
    return f"w1tn3ss-sdk-{package}-v{version}.source-corroboration.tar"


def release_archive_name(package: str, version: str) -> str:
    return f"w1tn3ss-sdk-{package}-v{version}.tar"


def expected_corroboration_names(package: str, version: str) -> tuple[str, set[str]]:
    artifact = corroboration_archive_name(package, version)
    signed = (artifact, CORROBORATION_MANIFEST_NAME)
    names = {
        artifact,
        CORROBORATION_MANIFEST_NAME,
        CORROBORATION_CHECKSUMS_NAME,
    }
    for name in signed:
        names.add(f"{name}.sigstore.json")
    return artifact, names


def expected_release_bundle_names(package: str, version: str) -> tuple[str, set[str]]:
    artifact = release_archive_name(package, version)
    signed = (artifact, RELEASE_MANIFEST_NAME)
    names = {artifact, RELEASE_MANIFEST_NAME, RELEASE_CHECKSUMS_NAME}
    for name in signed:
        names.add(f"{name}.minisig")
    return artifact, names


def inspect_source_archive(
    path: Path, package: str, version: str, expected_commit: str
) -> tuple[int, str]:
    """Validate a portable archive and return its canonical file inventory."""
    prefix = f"w1tn3ss-sdk-{package}-v{version}/"
    root = prefix.removesuffix("/")
    files: list[str] = []
    try:
        with tarfile.open(path, mode="r:") as archive:
            if archive.pax_headers.get("comment") != expected_commit:
                fail("source archive is not embedded-bound to the expected Git commit")
            for member in archive.getmembers():
                name = member.name
                if name == root:
                    if not member.isdir():
                        fail("source archive root must be a directory")
                    continue
                if (
                    not name.startswith(prefix)
                    or name.startswith(("/", "\\"))
                    or "\\" in name
                    or any(ord(character) < 32 for character in name)
                ):
                    fail(f"source archive contains a noncanonical path: {name!r}")
                relative = name[len(prefix) :]
                parts = Path(relative).parts
                if relative and (Path(relative).is_absolute() or ".." in parts):
                    fail(f"source archive path escapes its root: {name!r}")
                if member.isdir():
                    continue
                if not member.isreg():
                    fail(f"source archive contains a non-regular member: {name!r}")
                if not relative or relative in files:
                    fail(f"source archive contains a duplicate or empty file path: {name!r}")
                files.append(relative)
    except (OSError, tarfile.TarError) as error:
        fail(f"cannot inspect source archive: {error}")

    required = {"Cargo.toml", *PACKAGE_PATHS.values()}
    missing = sorted(required - set(files))
    if missing:
        fail(f"source archive is not workspace-complete: missing={missing}")
    if not files:
        fail("source archive contains no regular files")
    inventory = "".join(f"{name}\n" for name in sorted(files)).encode("utf-8")
    return len(files), hashlib.sha256(inventory).hexdigest()


def prepare_corroboration(
    *, repo: Path, output: Path, tag: str, repository: str, cargo: str
) -> dict[str, str]:
    repo = repo.resolve()
    requested_output = output if output.is_absolute() else repo / output
    output = Path(os.path.abspath(requested_output))
    expected_output = repo / "corroboration"
    if output != expected_output:
        fail(
            "hosted corroboration output must be the exact repository-root "
            "corroboration directory"
        )
    if output.exists() and (
        output.is_symlink() or output.resolve() != expected_output
    ):
        fail("corroboration output must not be a symlink or filesystem redirection")
    package, version, commit, tree = source_identity(repo, tag, repository)
    metadata_version, _ = workspace_package(repo, cargo, package)
    if metadata_version != version:
        fail(
            f"tag version {version!r} does not match {package} manifest version "
            f"{metadata_version!r}"
        )

    artifact_name, _ = expected_corroboration_names(package, version)
    if output.exists():
        if output.is_symlink() or not output.is_dir():
            fail("existing corroboration output is not a real directory")
        shutil.rmtree(output)
    output.mkdir(mode=0o700)
    artifact_path = output / artifact_name
    run_checked(
        [
            "git",
            "archive",
            "--format=tar",
            f"--prefix=w1tn3ss-sdk-{package}-v{version}/",
            f"--output={artifact_path}",
            commit,
        ],
        cwd=repo,
        label="git archive",
    )
    if not artifact_path.is_file() or artifact_path.is_symlink():
        fail(f"git archive did not create the exact source archive {artifact_name}")
    if artifact_path.stat().st_size <= 0:
        fail("git archive created an empty source archive")
    source_file_count, source_path_manifest_sha256 = inspect_source_archive(
        artifact_path, package, version, commit
    )
    artifact_sha256 = sha256_file(artifact_path)

    manifest = {
        "artifact": {
            "bytes": artifact_path.stat().st_size,
            "name": artifact_name,
            "sha256": artifact_sha256,
            "type": "git-source-corroboration-archive",
        },
        "authority": CORROBORATION_AUTHORITY,
        "commit": commit,
        "package": package,
        "publication_authorized": False,
        "repository": repository,
        "schema": CORROBORATION_SCHEMA,
        "source_file_count": source_file_count,
        "source_path_manifest_sha256": source_path_manifest_sha256,
        "tag": tag,
        "tree": tree,
        "version": version,
    }
    manifest_path = output / CORROBORATION_MANIFEST_NAME
    write_json_atomic(manifest_path, manifest)
    manifest_sha256 = sha256_file(manifest_path)
    checksum_lines = (
        f"{artifact_sha256}  {artifact_name}\n"
        f"{manifest_sha256}  {CORROBORATION_MANIFEST_NAME}\n"
    )
    (output / CORROBORATION_CHECKSUMS_NAME).write_text(
        checksum_lines, encoding="ascii", newline="\n"
    )
    subjects = base64.b64encode(checksum_lines.encode("ascii")).decode("ascii")
    return {
        "artifact": artifact_name,
        "commit": commit,
        "package": package,
        "subjects": subjects,
        "tag": tag,
        "tree": tree,
        "version": version,
    }


def _verify_subject_bundle(
    *,
    bundle: Path,
    tag: str,
    repository: str,
    commit: str,
    tree: str,
    artifact_name: str,
    expected_names: set[str],
    manifest_name: str,
    checksums_name: str,
    schema: str,
    artifact_type: str,
    extra_manifest: dict[str, Any] | None = None,
) -> dict[str, Any]:
    require_oid("expected commit", commit)
    require_oid("expected tree", tree)
    if repository != CANONICAL_REPOSITORY:
        fail(
            f"bundle repository must be {CANONICAL_REPOSITORY!r}; "
            f"received {repository!r}"
        )
    package, version = parse_tag(tag)
    if not bundle.is_dir() or bundle.is_symlink():
        fail("bundle path must be a real directory")
    actual_names = {entry.name for entry in bundle.iterdir()}
    if actual_names != expected_names:
        missing = sorted(expected_names - actual_names)
        extra = sorted(actual_names - expected_names)
        fail(f"bundle allowlist mismatch: missing={missing}, extra={extra}")
    for name in sorted(expected_names):
        path = bundle / name
        if path.is_symlink() or not path.is_file() or path.stat().st_size <= 0:
            fail(f"bundle member must be a nonempty regular file: {name}")

    manifest_path = bundle / manifest_name
    manifest = load_json_no_duplicates(manifest_path)
    if not isinstance(manifest, dict):
        fail("release manifest root must be an object")
    expected_keys = {
        "artifact",
        "commit",
        "package",
        "repository",
        "schema",
        "source_file_count",
        "source_path_manifest_sha256",
        "tag",
        "tree",
        "version",
    }
    if extra_manifest:
        expected_keys.update(extra_manifest)
    if set(manifest) != expected_keys:
        fail("bundle manifest key set is not exact")
    for key, expected in {
        "commit": commit,
        "package": package,
        "repository": repository,
        "schema": schema,
        "tag": tag,
        "tree": tree,
        "version": version,
    }.items():
        if manifest.get(key) != expected:
            fail(f"bundle manifest {key!r} does not match the expected subject")
    for key, expected in (extra_manifest or {}).items():
        if manifest.get(key) != expected:
            fail(f"bundle manifest {key!r} does not match the required authority state")
    artifact_path = bundle / artifact_name
    source_file_count, source_path_manifest_sha256 = inspect_source_archive(
        artifact_path, package, version, commit
    )
    if manifest.get("source_file_count") != source_file_count:
        fail("source archive file count does not match its manifest")
    if manifest.get("source_path_manifest_sha256") != source_path_manifest_sha256:
        fail("source archive path inventory does not match its manifest")
    artifact_sha256 = sha256_file(artifact_path)
    artifact = manifest.get("artifact")
    expected_artifact = {
        "bytes": artifact_path.stat().st_size,
        "name": artifact_name,
        "sha256": artifact_sha256,
        "type": artifact_type,
    }
    if artifact != expected_artifact:
        fail("bundle manifest artifact identity does not match the exact archive")
    manifest_sha256 = sha256_file(manifest_path)
    expected_checksums = (
        f"{artifact_sha256}  {artifact_name}\n"
        f"{manifest_sha256}  {manifest_name}\n"
    )
    try:
        checksums = (bundle / checksums_name).read_text(encoding="ascii")
    except (OSError, UnicodeError) as error:
        fail(f"cannot read {checksums_name}: {error}")
    if checksums != expected_checksums:
        fail(f"{checksums_name} is not the exact canonical two-subject checksum file")
    return manifest


def verify_corroboration(
    *,
    bundle: Path,
    tag: str,
    repository: str,
    commit: str,
    tree: str,
) -> dict[str, Any]:
    package, version = parse_tag(tag)
    artifact_name, expected_names = expected_corroboration_names(package, version)
    return _verify_subject_bundle(
        bundle=bundle,
        tag=tag,
        repository=repository,
        commit=commit,
        tree=tree,
        artifact_name=artifact_name,
        expected_names=expected_names,
        manifest_name=CORROBORATION_MANIFEST_NAME,
        checksums_name=CORROBORATION_CHECKSUMS_NAME,
        schema=CORROBORATION_SCHEMA,
        artifact_type="git-source-corroboration-archive",
        extra_manifest={
            "authority": CORROBORATION_AUTHORITY,
            "publication_authorized": False,
        },
    )


def verify_release_bundle(
    *,
    bundle: Path,
    tag: str,
    repository: str,
    commit: str,
    tree: str,
    minisign_public_key: Path,
    minisign_binary: Path,
) -> dict[str, Any]:
    """Verify exact locally signed bytes; never authorize their publication."""
    package, version = parse_tag(tag)
    artifact_name, expected_names = expected_release_bundle_names(package, version)
    if minisign_public_key.is_symlink() or minisign_binary.is_symlink():
        fail("Minisign key and binary must not be filesystem redirects")
    public_key = minisign_public_key.resolve()
    binary = minisign_binary.resolve()
    for label, path in (("Minisign public key", public_key), ("Minisign binary", binary)):
        if path.is_symlink() or not path.is_file() or path.stat().st_size <= 0:
            fail(f"{label} must be an exact nonempty regular file")
    if public_key.stat().st_size > 16 * 1024:
        fail("Minisign public key exceeds the bounded 16 KiB contract")

    manifest = _verify_subject_bundle(
        bundle=bundle,
        tag=tag,
        repository=repository,
        commit=commit,
        tree=tree,
        artifact_name=artifact_name,
        expected_names=expected_names,
        manifest_name=RELEASE_MANIFEST_NAME,
        checksums_name=RELEASE_CHECKSUMS_NAME,
        schema=RELEASE_SCHEMA,
        artifact_type="git-source-archive",
    )
    for name in (artifact_name, RELEASE_MANIFEST_NAME):
        run_checked(
            [
                str(binary),
                "-V",
                "-p",
                str(public_key),
                "-m",
                str(bundle / name),
                "-x",
                str(bundle / f"{name}.minisig"),
            ],
            cwd=bundle,
            label=f"Minisign verification for {name}",
        )
    return manifest


def write_github_outputs(path: Path, values: dict[str, str]) -> None:
    with path.open("a", encoding="utf-8", newline="\n") as stream:
        for key in sorted(values):
            value = values[key]
            if "\n" in value or "\r" in value:
                fail(f"GitHub output {key!r} contains a newline")
            stream.write(f"{key}={value}\n")


def parser() -> argparse.ArgumentParser:
    argument_parser = argparse.ArgumentParser(description=__doc__)
    commands = argument_parser.add_subparsers(dest="command", required=True)
    prepare_parser = commands.add_parser("prepare-corroboration")
    prepare_parser.add_argument("--repo", type=Path, default=Path.cwd())
    prepare_parser.add_argument(
        "--output", type=Path, default=Path("corroboration")
    )
    prepare_parser.add_argument("--tag", default=os.environ.get("GITHUB_REF_NAME"))
    prepare_parser.add_argument(
        "--repository", default=os.environ.get("GITHUB_REPOSITORY", CANONICAL_REPOSITORY)
    )
    prepare_parser.add_argument("--cargo", default="cargo")
    prepare_parser.add_argument("--github-output", type=Path)

    def add_verification_subject(command: argparse.ArgumentParser) -> None:
        command.add_argument("--bundle", type=Path, required=True)
        command.add_argument("--tag", default=os.environ.get("GITHUB_REF_NAME"))
        command.add_argument(
            "--repository",
            default=os.environ.get("GITHUB_REPOSITORY", CANONICAL_REPOSITORY),
        )
        command.add_argument("--commit", default=os.environ.get("GITHUB_SHA"))
        command.add_argument("--tree", required=True)

    corroboration_parser = commands.add_parser("verify-corroboration")
    add_verification_subject(corroboration_parser)

    release_parser = commands.add_parser("verify-release-bundle")
    add_verification_subject(release_parser)
    release_parser.add_argument("--minisign-public-key", type=Path, required=True)
    release_parser.add_argument("--minisign-binary", type=Path, required=True)
    return argument_parser


def main(arguments: Sequence[str] | None = None) -> int:
    args = parser().parse_args(arguments)
    try:
        if not args.tag:
            fail("source tag is required")
        if args.command == "prepare-corroboration":
            repo = args.repo.resolve()
            output = args.output if args.output.is_absolute() else repo / args.output
            result = prepare_corroboration(
                repo=repo,
                output=output,
                tag=args.tag,
                repository=args.repository,
                cargo=args.cargo,
            )
            if args.github_output is not None:
                write_github_outputs(args.github_output, result)
            print(json.dumps(result, sort_keys=True))
            return 0
        if not args.commit:
            fail("expected source commit is required")
        if args.command == "verify-corroboration":
            manifest = verify_corroboration(
                bundle=args.bundle.resolve(),
                tag=args.tag,
                repository=args.repository,
                commit=args.commit,
                tree=args.tree,
            )
        else:
            manifest = verify_release_bundle(
                bundle=args.bundle.resolve(),
                tag=args.tag,
                repository=args.repository,
                commit=args.commit,
                tree=args.tree,
                minisign_public_key=args.minisign_public_key,
                minisign_binary=args.minisign_binary,
            )
        print(json.dumps(manifest, sort_keys=True))
        return 0
    except ContractError as error:
        print(f"release-contract: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
