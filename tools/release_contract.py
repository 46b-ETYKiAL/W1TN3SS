#!/usr/bin/env python3
"""Build and verify the exact W1TN3SS SDK package release subject.

The SDK is a multi-crate library workspace. Its release subjects are Cargo
package archives, not arbitrary executables found under target/release.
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


SCHEMA = "https://w1tn3ss.dev/schemas/release-manifest/v1"
CANONICAL_REPOSITORY = "46b-ETYKiAL/W1TN3SS"
MANIFEST_NAME = "release-manifest.json"
CHECKSUMS_NAME = "SHA256SUMS"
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
    """A release contract invariant failed."""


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


def release_identity(repo: Path, tag: str, repository: str) -> tuple[str, str, str, str]:
    if repository != CANONICAL_REPOSITORY:
        fail(
            f"release repository must be {CANONICAL_REPOSITORY!r}; received {repository!r}"
        )
    package, version = parse_tag(tag)

    # git status --porcelain is an authority check, not an informational log.
    status = git(repo, "status", "--porcelain=v1", "--untracked-files=all")
    if status:
        fail("release worktree must be completely clean, including untracked files")

    commit = git(repo, "rev-parse", "HEAD^{commit}")
    tag_commit = git(repo, "rev-parse", f"refs/tags/{tag}^{{commit}}")
    tree = git(repo, "rev-parse", "HEAD^{tree}")
    require_oid("commit", commit)
    require_oid("tree", tree)
    if tag_commit != commit:
        fail(f"tag {tag!r} resolves to {tag_commit}, not checked-out commit {commit}")
    return package, version, commit, tree


def expected_bundle_names(package: str, version: str) -> tuple[str, set[str]]:
    artifact = f"w1tn3ss-sdk-{package}-v{version}.tar"
    signed = (artifact, MANIFEST_NAME)
    names = {artifact, MANIFEST_NAME, CHECKSUMS_NAME}
    for name in signed:
        names.add(f"{name}.sigstore.json")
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


def prepare(
    *, repo: Path, dist: Path, tag: str, repository: str, cargo: str
) -> dict[str, str]:
    repo = repo.resolve()
    requested_dist = dist if dist.is_absolute() else repo / dist
    dist = Path(os.path.abspath(requested_dist))
    expected_dist = repo / "dist"
    if dist != expected_dist:
        fail("release output must be the exact repository-root dist directory")
    if dist.exists() and (dist.is_symlink() or dist.resolve() != expected_dist):
        fail("release output must not be a symlink or filesystem redirection")
    package, version, commit, tree = release_identity(repo, tag, repository)
    metadata_version, _ = workspace_package(repo, cargo, package)
    if metadata_version != version:
        fail(
            f"tag version {version!r} does not match {package} manifest version "
            f"{metadata_version!r}"
        )

    artifact_name, _ = expected_bundle_names(package, version)
    if dist.exists():
        if dist.is_symlink() or not dist.is_dir():
            fail("existing dist is not a real directory")
        shutil.rmtree(dist)
    dist.mkdir(mode=0o700)
    artifact_path = dist / artifact_name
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
            "type": "git-source-archive",
        },
        "commit": commit,
        "package": package,
        "repository": repository,
        "schema": SCHEMA,
        "source_file_count": source_file_count,
        "source_path_manifest_sha256": source_path_manifest_sha256,
        "tag": tag,
        "tree": tree,
        "version": version,
    }
    manifest_path = dist / MANIFEST_NAME
    write_json_atomic(manifest_path, manifest)
    manifest_sha256 = sha256_file(manifest_path)
    checksum_lines = (
        f"{artifact_sha256}  {artifact_name}\n"
        f"{manifest_sha256}  {MANIFEST_NAME}\n"
    )
    (dist / CHECKSUMS_NAME).write_text(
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


def verify_bundle(
    *,
    dist: Path,
    tag: str,
    repository: str,
    commit: str,
    tree: str,
) -> dict[str, Any]:
    require_oid("expected commit", commit)
    require_oid("expected tree", tree)
    package, version = parse_tag(tag)
    artifact_name, expected_names = expected_bundle_names(package, version)
    if not dist.is_dir() or dist.is_symlink():
        fail("release bundle path must be a real directory")
    actual_names = {entry.name for entry in dist.iterdir()}
    if actual_names != expected_names:
        missing = sorted(expected_names - actual_names)
        extra = sorted(actual_names - expected_names)
        fail(f"release bundle allowlist mismatch: missing={missing}, extra={extra}")
    for name in sorted(expected_names):
        path = dist / name
        if path.is_symlink() or not path.is_file() or path.stat().st_size <= 0:
            fail(f"release bundle member must be a nonempty regular file: {name}")

    manifest_path = dist / MANIFEST_NAME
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
    if set(manifest) != expected_keys:
        fail("release manifest key set is not exact")
    for key, expected in {
        "commit": commit,
        "package": package,
        "repository": repository,
        "schema": SCHEMA,
        "tag": tag,
        "tree": tree,
        "version": version,
    }.items():
        if manifest.get(key) != expected:
            fail(f"release manifest {key!r} does not match the expected subject")
    artifact_path = dist / artifact_name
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
        "type": "git-source-archive",
    }
    if artifact != expected_artifact:
        fail("release manifest artifact identity does not match the exact archive")
    manifest_sha256 = sha256_file(manifest_path)
    expected_checksums = (
        f"{artifact_sha256}  {artifact_name}\n"
        f"{manifest_sha256}  {MANIFEST_NAME}\n"
    )
    try:
        checksums = (dist / CHECKSUMS_NAME).read_text(encoding="ascii")
    except (OSError, UnicodeError) as error:
        fail(f"cannot read {CHECKSUMS_NAME}: {error}")
    if checksums != expected_checksums:
        fail("SHA256SUMS is not the exact canonical two-subject checksum file")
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
    prepare_parser = commands.add_parser("prepare")
    prepare_parser.add_argument("--repo", type=Path, default=Path.cwd())
    prepare_parser.add_argument("--dist", type=Path, default=Path("dist"))
    prepare_parser.add_argument("--tag", default=os.environ.get("GITHUB_REF_NAME"))
    prepare_parser.add_argument(
        "--repository", default=os.environ.get("GITHUB_REPOSITORY", CANONICAL_REPOSITORY)
    )
    prepare_parser.add_argument("--cargo", default="cargo")
    prepare_parser.add_argument("--github-output", type=Path)

    verify_parser = commands.add_parser("verify")
    verify_parser.add_argument("--dist", type=Path, default=Path("dist"))
    verify_parser.add_argument("--tag", default=os.environ.get("GITHUB_REF_NAME"))
    verify_parser.add_argument(
        "--repository", default=os.environ.get("GITHUB_REPOSITORY", CANONICAL_REPOSITORY)
    )
    verify_parser.add_argument("--commit", default=os.environ.get("GITHUB_SHA"))
    verify_parser.add_argument("--tree", required=True)
    return argument_parser


def main(arguments: Sequence[str] | None = None) -> int:
    args = parser().parse_args(arguments)
    try:
        if not args.tag:
            fail("release tag is required")
        if args.command == "prepare":
            repo = args.repo.resolve()
            dist = args.dist if args.dist.is_absolute() else repo / args.dist
            result = prepare(
                repo=repo,
                dist=dist,
                tag=args.tag,
                repository=args.repository,
                cargo=args.cargo,
            )
            if args.github_output is not None:
                write_github_outputs(args.github_output, result)
            print(json.dumps(result, sort_keys=True))
            return 0
        if not args.commit:
            fail("expected release commit is required")
        manifest = verify_bundle(
            dist=args.dist.resolve(),
            tag=args.tag,
            repository=args.repository,
            commit=args.commit,
            tree=args.tree,
        )
        print(json.dumps(manifest, sort_keys=True))
        return 0
    except ContractError as error:
        print(f"release-contract: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
