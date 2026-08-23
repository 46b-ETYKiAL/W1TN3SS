from __future__ import annotations

import io
import json
from pathlib import Path
import sys
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock


TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))

import release_contract as contract  # noqa: E402


COMMIT = "1" * 40
TREE = "2" * 40
TAG = "itasha-report-core-v0.2.0"


class ReleaseContractTests(unittest.TestCase):
    def make_bundle(self, root: Path) -> Path:
        dist = root / "dist"
        dist.mkdir()
        package, version = contract.parse_tag(TAG)
        artifact_name, names = contract.expected_bundle_names(package, version)
        artifact = dist / artifact_name
        prefix = f"w1tn3ss-sdk-{package}-v{version}/"
        source_paths = ["Cargo.toml", *contract.PACKAGE_PATHS.values()]
        with tarfile.open(
            artifact, mode="w:", pax_headers={"comment": COMMIT}
        ) as archive:
            for source_path in source_paths:
                contents = f"fixture for {source_path}\n".encode("utf-8")
                member = tarfile.TarInfo(f"{prefix}{source_path}")
                member.mtime = 0
                member.size = len(contents)
                archive.addfile(member, io.BytesIO(contents))
        source_file_count, source_path_manifest_sha256 = contract.inspect_source_archive(
            artifact, package, version, COMMIT
        )
        manifest = {
            "artifact": {
                "bytes": artifact.stat().st_size,
                "name": artifact_name,
                "sha256": contract.sha256_file(artifact),
                "type": "git-source-archive",
            },
            "commit": COMMIT,
            "package": package,
            "repository": contract.CANONICAL_REPOSITORY,
            "schema": contract.SCHEMA,
            "source_file_count": source_file_count,
            "source_path_manifest_sha256": source_path_manifest_sha256,
            "tag": TAG,
            "tree": TREE,
            "version": version,
        }
        contract.write_json_atomic(dist / contract.MANIFEST_NAME, manifest)
        checksums = (
            f"{contract.sha256_file(artifact)}  {artifact_name}\n"
            f"{contract.sha256_file(dist / contract.MANIFEST_NAME)}  {contract.MANIFEST_NAME}\n"
        )
        (dist / contract.CHECKSUMS_NAME).write_text(checksums, encoding="ascii", newline="\n")
        for name in names - {artifact_name, contract.MANIFEST_NAME, contract.CHECKSUMS_NAME}:
            (dist / name).write_bytes(b"nonempty signature")
        return dist

    def verify(self, dist: Path) -> dict[str, object]:
        return contract.verify_bundle(
            dist=dist,
            tag=TAG,
            repository=contract.CANONICAL_REPOSITORY,
            commit=COMMIT,
            tree=TREE,
        )

    def test_allowed_tag_maps_to_exact_package(self) -> None:
        for package in contract.PACKAGE_PATHS:
            self.assertEqual(
                contract.parse_tag(f"{package}-v1.2.3"), (package, "1.2.3")
            )

    def test_ambiguous_or_noncanonical_tags_are_rejected(self) -> None:
        for tag in [
            "v0.2.0",
            "unknown-v0.2.0",
            "itasha-report-core-v01.2.3",
            "itasha-report-core-v1.2.3+rebuilt",
            "itasha-report-core-v1.2",
        ]:
            with self.subTest(tag=tag), self.assertRaises(contract.ContractError):
                contract.parse_tag(tag)

    def test_prepare_refuses_to_replace_any_repository_directory_but_dist(self) -> None:
        for protected_name in [".git", "crates", "release"]:
            with self.subTest(protected_name=protected_name), tempfile.TemporaryDirectory() as temporary:
                repo = Path(temporary)
                protected = repo / protected_name
                protected.mkdir()
                sentinel = protected / "must-survive"
                sentinel.write_bytes(b"preserve me")
                with self.assertRaises(contract.ContractError):
                    contract.prepare(
                        repo=repo,
                        dist=protected,
                        tag=TAG,
                        repository=contract.CANONICAL_REPOSITORY,
                        cargo="cargo",
                    )
                self.assertEqual(sentinel.read_bytes(), b"preserve me")

    def test_workspace_metadata_requires_every_reviewed_sibling_crate(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            repo = Path(temporary)
            packages = [
                {
                    "name": package,
                    "version": "0.2.0" if package == "itasha-report-core" else "0.1.0",
                    "manifest_path": str((repo / manifest).resolve()),
                }
                for package, manifest in contract.PACKAGE_PATHS.items()
            ]
            complete = SimpleNamespace(stdout=json.dumps({"packages": packages}))
            with mock.patch.object(contract, "run_checked", return_value=complete):
                version, manifest = contract.workspace_package(
                    repo, "cargo", "itasha-report-core"
                )
            self.assertEqual(version, "0.2.0")
            self.assertEqual(
                manifest,
                (repo / contract.PACKAGE_PATHS["itasha-report-core"]).resolve(),
            )

            incomplete = SimpleNamespace(
                stdout=json.dumps({"packages": packages[:-1]})
            )
            with mock.patch.object(contract, "run_checked", return_value=incomplete):
                with self.assertRaises(contract.ContractError):
                    contract.workspace_package(repo, "cargo", "itasha-report-core")

    def test_exact_nonzero_bundle_is_accepted(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            manifest = self.verify(self.make_bundle(Path(temporary)))
            self.assertEqual(manifest["commit"], COMMIT)

    def test_extra_missing_empty_and_tampered_members_are_rejected(self) -> None:
        mutations = ("extra", "missing", "empty", "tampered")
        for mutation in mutations:
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as temporary:
                dist = self.make_bundle(Path(temporary))
                if mutation == "extra":
                    (dist / "unreviewed.bin").write_bytes(b"x")
                elif mutation == "missing":
                    (dist / "w1tn3ss-sdk-itasha-report-core-v0.2.0.tar.minisig").unlink()
                elif mutation == "empty":
                    (dist / "w1tn3ss-sdk-itasha-report-core-v0.2.0.tar.sigstore.json").write_bytes(b"")
                else:
                    (dist / "w1tn3ss-sdk-itasha-report-core-v0.2.0.tar").write_bytes(b"substituted")
                with self.assertRaises(contract.ContractError):
                    self.verify(dist)

    def test_unsafe_or_incomplete_source_archive_is_rejected(self) -> None:
        package, version = contract.parse_tag(TAG)
        for member_name, member_type in [
            ("../escape", tarfile.REGTYPE),
            (f"w1tn3ss-sdk-{package}-v{version}/link", tarfile.SYMTYPE),
        ]:
            with self.subTest(member_name=member_name), tempfile.TemporaryDirectory() as temporary:
                artifact = Path(temporary) / "source.tar"
                with tarfile.open(
                    artifact, mode="w:", pax_headers={"comment": COMMIT}
                ) as archive:
                    member = tarfile.TarInfo(member_name)
                    member.type = member_type
                    member.linkname = "Cargo.toml" if member_type == tarfile.SYMTYPE else ""
                    archive.addfile(member, io.BytesIO(b"") if member_type == tarfile.REGTYPE else None)
                with self.assertRaises(contract.ContractError):
                    contract.inspect_source_archive(artifact, package, version, COMMIT)

    def test_source_archive_embedded_commit_must_match(self) -> None:
        package, version = contract.parse_tag(TAG)
        with tempfile.TemporaryDirectory() as temporary:
            artifact = Path(temporary) / "source.tar"
            prefix = f"w1tn3ss-sdk-{package}-v{version}/"
            with tarfile.open(
                artifact, mode="w:", pax_headers={"comment": "9" * 40}
            ) as archive:
                for source_path in ["Cargo.toml", *contract.PACKAGE_PATHS.values()]:
                    contents = b"fixture\n"
                    member = tarfile.TarInfo(f"{prefix}{source_path}")
                    member.size = len(contents)
                    archive.addfile(member, io.BytesIO(contents))
            with self.assertRaises(contract.ContractError):
                contract.inspect_source_archive(artifact, package, version, COMMIT)

    def test_manifest_duplicate_key_and_subject_mismatch_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            dist = self.make_bundle(Path(temporary))
            path = dist / contract.MANIFEST_NAME
            document = path.read_text(encoding="utf-8")
            path.write_text(document.replace('"commit":', '"commit": "3",\n  "commit":', 1), encoding="utf-8")
            with self.assertRaises(contract.ContractError):
                self.verify(dist)

        with tempfile.TemporaryDirectory() as temporary:
            dist = self.make_bundle(Path(temporary))
            manifest = json.loads((dist / contract.MANIFEST_NAME).read_text(encoding="utf-8"))
            manifest["tree"] = "4" * 40
            contract.write_json_atomic(dist / contract.MANIFEST_NAME, manifest)
            with self.assertRaises(contract.ContractError):
                self.verify(dist)


if __name__ == "__main__":
    unittest.main()
