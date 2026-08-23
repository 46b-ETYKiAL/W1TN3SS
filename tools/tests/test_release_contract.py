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
    def write_archive(self, artifact: Path, package: str, version: str) -> None:
        artifact.parent.mkdir(exist_ok=True)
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

    def make_bundle(self, root: Path) -> Path:
        bundle = root / "corroboration"
        bundle.mkdir()
        package, version = contract.parse_tag(TAG)
        artifact_name, names = contract.expected_corroboration_names(package, version)
        artifact = bundle / artifact_name
        self.write_archive(artifact, package, version)
        source_file_count, source_path_manifest_sha256 = contract.inspect_source_archive(
            artifact, package, version, COMMIT
        )
        manifest = {
            "artifact": {
                "bytes": artifact.stat().st_size,
                "name": artifact_name,
                "sha256": contract.sha256_file(artifact),
                "type": "git-source-corroboration-archive",
            },
            "authority": contract.CORROBORATION_AUTHORITY,
            "commit": COMMIT,
            "package": package,
            "publication_authorized": False,
            "repository": contract.CANONICAL_REPOSITORY,
            "schema": contract.CORROBORATION_SCHEMA,
            "source_file_count": source_file_count,
            "source_path_manifest_sha256": source_path_manifest_sha256,
            "tag": TAG,
            "tree": TREE,
            "version": version,
        }
        contract.write_json_atomic(bundle / contract.CORROBORATION_MANIFEST_NAME, manifest)
        checksums = (
            f"{contract.sha256_file(artifact)}  {artifact_name}\n"
            f"{contract.sha256_file(bundle / contract.CORROBORATION_MANIFEST_NAME)}  "
            f"{contract.CORROBORATION_MANIFEST_NAME}\n"
        )
        (bundle / contract.CORROBORATION_CHECKSUMS_NAME).write_text(
            checksums, encoding="ascii", newline="\n"
        )
        for name in names - {
            artifact_name,
            contract.CORROBORATION_MANIFEST_NAME,
            contract.CORROBORATION_CHECKSUMS_NAME,
        }:
            (bundle / name).write_bytes(b"nonempty keyless corroboration")
        return bundle

    def verify(self, dist: Path) -> dict[str, object]:
        return contract.verify_corroboration(
            bundle=dist,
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

    def test_prepare_refuses_to_replace_any_repository_directory_but_corroboration(self) -> None:
        for protected_name in [".git", "crates", "release"]:
            with self.subTest(protected_name=protected_name), tempfile.TemporaryDirectory() as temporary:
                repo = Path(temporary)
                protected = repo / protected_name
                protected.mkdir()
                sentinel = protected / "must-survive"
                sentinel.write_bytes(b"preserve me")
                with self.assertRaises(contract.ContractError):
                    contract.prepare_corroboration(
                        repo=repo,
                        output=protected,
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
                    (
                        dist
                        / "w1tn3ss-sdk-itasha-report-core-v0.2.0.source-corroboration.tar.sigstore.json"
                    ).unlink()
                elif mutation == "empty":
                    (dist / contract.CORROBORATION_MANIFEST_NAME).write_bytes(b"")
                else:
                    (
                        dist
                        / "w1tn3ss-sdk-itasha-report-core-v0.2.0.source-corroboration.tar"
                    ).write_bytes(b"substituted")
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
            path = dist / contract.CORROBORATION_MANIFEST_NAME
            document = path.read_text(encoding="utf-8")
            path.write_text(document.replace('"commit":', '"commit": "3",\n  "commit":', 1), encoding="utf-8")
            with self.assertRaises(contract.ContractError):
                self.verify(dist)

        with tempfile.TemporaryDirectory() as temporary:
            dist = self.make_bundle(Path(temporary))
            manifest = json.loads(
                (dist / contract.CORROBORATION_MANIFEST_NAME).read_text(encoding="utf-8")
            )
            manifest["tree"] = "4" * 40
            contract.write_json_atomic(
                dist / contract.CORROBORATION_MANIFEST_NAME, manifest
            )
            with self.assertRaises(contract.ContractError):
                self.verify(dist)

    def test_corroboration_authority_state_is_exact_and_false(self) -> None:
        for field, value in (
            ("authority", "release-authority"),
            ("publication_authorized", True),
        ):
            with self.subTest(field=field), tempfile.TemporaryDirectory() as temporary:
                bundle = self.make_bundle(Path(temporary))
                path = bundle / contract.CORROBORATION_MANIFEST_NAME
                manifest = json.loads(path.read_text(encoding="utf-8"))
                manifest[field] = value
                contract.write_json_atomic(path, manifest)
                with self.assertRaises(contract.ContractError):
                    self.verify(bundle)

    def test_future_local_release_verifier_is_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            bundle = root / "release-bundle"
            bundle.mkdir()
            package, version = contract.parse_tag(TAG)
            artifact_name, names = contract.expected_release_bundle_names(
                package, version
            )
            artifact = bundle / artifact_name
            self.write_archive(artifact, package, version)
            count, inventory = contract.inspect_source_archive(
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
                "schema": contract.RELEASE_SCHEMA,
                "source_file_count": count,
                "source_path_manifest_sha256": inventory,
                "tag": TAG,
                "tree": TREE,
                "version": version,
            }
            manifest_path = bundle / contract.RELEASE_MANIFEST_NAME
            contract.write_json_atomic(manifest_path, manifest)
            checksums = (
                f"{contract.sha256_file(artifact)}  {artifact_name}\n"
                f"{contract.sha256_file(manifest_path)}  {contract.RELEASE_MANIFEST_NAME}\n"
            )
            (bundle / contract.RELEASE_CHECKSUMS_NAME).write_text(
                checksums, encoding="ascii", newline="\n"
            )
            for name in names - {
                artifact_name,
                contract.RELEASE_MANIFEST_NAME,
                contract.RELEASE_CHECKSUMS_NAME,
            }:
                (bundle / name).write_bytes(b"nonempty offline signature")
            public_key = root / "minisign.pub"
            public_key.write_text("untrusted comment: fixture\nRWTfixture\n", encoding="ascii")
            binary = root / "minisign"
            binary.write_bytes(b"fixture executable")

            with mock.patch.object(
                contract,
                "run_checked",
                return_value=SimpleNamespace(stdout="", stderr="", returncode=0),
            ) as verifier:
                verified = contract.verify_release_bundle(
                    bundle=bundle,
                    tag=TAG,
                    repository=contract.CANONICAL_REPOSITORY,
                    commit=COMMIT,
                    tree=TREE,
                    minisign_public_key=public_key,
                    minisign_binary=binary,
                )
            self.assertEqual(verified["commit"], COMMIT)
            self.assertEqual(verifier.call_count, 2)

            public_key.unlink()
            with self.assertRaises(contract.ContractError):
                contract.verify_release_bundle(
                    bundle=bundle,
                    tag=TAG,
                    repository=contract.CANONICAL_REPOSITORY,
                    commit=COMMIT,
                    tree=TREE,
                    minisign_public_key=public_key,
                    minisign_binary=binary,
                )

            public_key.write_text(
                "untrusted comment: fixture\nRWTfixture\n", encoding="ascii"
            )
            with mock.patch.object(
                contract,
                "run_checked",
                side_effect=contract.ContractError("signature denied"),
            ), self.assertRaises(contract.ContractError):
                contract.verify_release_bundle(
                    bundle=bundle,
                    tag=TAG,
                    repository=contract.CANONICAL_REPOSITORY,
                    commit=COMMIT,
                    tree=TREE,
                    minisign_public_key=public_key,
                    minisign_binary=binary,
                )


if __name__ == "__main__":
    unittest.main()
