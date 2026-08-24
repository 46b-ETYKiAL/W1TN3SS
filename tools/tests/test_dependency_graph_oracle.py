from __future__ import annotations

from pathlib import Path
import sys
import unittest


ROOT = Path(__file__).resolve().parents[2]
TOOLS = ROOT / "tools"
sys.path.insert(0, str(TOOLS))

import dependency_graph_oracle as oracle  # noqa: E402


def package(
    package_id: str,
    name: str,
    version: str,
    *,
    source: str | None = "registry+https://github.com/rust-lang/crates.io-index",
    proc_macro: bool = False,
) -> dict[str, object]:
    return {
        "id": package_id,
        "name": name,
        "version": version,
        "source": source,
        "targets": [{"kind": ["proc-macro" if proc_macro else "lib"]}],
    }


def metadata(
    packages: list[dict[str, object]],
    workspace_members: list[str] | None = None,
    resolved_ids: list[str] | None = None,
) -> dict[str, object]:
    return {
        "packages": packages,
        "workspace_members": workspace_members or [],
        "resolve": {
            "nodes": [
                {"id": package_id}
                for package_id in (
                    resolved_ids
                    if resolved_ids is not None
                    else [str(item["id"]) for item in packages]
                )
            ]
        },
    }


class DependencyGraphOracleTests(unittest.TestCase):
    def setUp(self) -> None:
        self.root = package("root-id", "root", "1.0.0", source=None)
        self.target = package("target-id", "target-dep", "2.0.0")

    def graph(
        self,
        all_packages: list[dict[str, object]],
        target_packages: list[dict[str, object]],
        rows: str,
        *,
        target_resolved_ids: list[str] | None = None,
    ) -> tuple[frozenset[str], dict[tuple[str, str], object]]:
        return oracle.canonical_target_graph(
            metadata(all_packages, ["root-id"]),
            metadata(
                target_packages,
                ["root-id"],
                resolved_ids=target_resolved_ids,
            ),
            rows,
        )

    def test_repeated_edges_that_cargo_tree_marks_star_count_once(self) -> None:
        identities, selected = self.graph(
            [self.root, self.target],
            [self.root, self.target],
            "root v1.0.0 (/host/path)\n"
            "target-dep v2.0.0\n"
            "target-dep v2.0.0 (*)\n",
        )
        self.assertEqual(len(identities), 2)
        self.assertEqual(
            set(selected), {("root", "1.0.0"), ("target-dep", "2.0.0")}
        )
        self.assertNotIn("(*)", "".join(identities))

    def test_actual_host_only_rows_are_removed_by_explicit_target_metadata(self) -> None:
        host_only = package("host-id", "windows-sys", "0.61.2")
        identities, selected = self.graph(
            [self.root, self.target, host_only],
            [self.root, self.target, host_only],
            "root v1.0.0 (/host/path)\n"
            "target-dep v2.0.0\n"
            "windows-sys v0.61.2\n",
            target_resolved_ids=["root-id", "target-id"],
        )
        self.assertEqual(len(identities), 2)
        self.assertNotIn(("windows-sys", "0.61.2"), selected)

    def test_unparseable_tree_rendering_fails_closed(self) -> None:
        for hostile in ("root (*) v1.0.0\n", "root v1.0.0 unparsed diagnostic\n"):
            with self.subTest(hostile=hostile), self.assertRaises(
                oracle.OracleError
            ):
                self.graph(
                    [self.root],
                    [self.root],
                    hostile,
                )

    def test_same_name_and_version_from_two_sources_is_rejected(self) -> None:
        duplicate = package(
            "duplicate-id",
            "target-dep",
            "2.0.0",
            source="git+https://example.invalid/repository#commit",
        )
        with self.assertRaises(oracle.OracleError):
            self.graph(
                [self.root, self.target, duplicate],
                [self.root, self.target],
                "root v1.0.0\ntarget-dep v2.0.0\n",
            )

    def test_external_path_dependency_is_rejected_as_host_specific(self) -> None:
        external = package("external-id", "external", "1.0.0", source=None)
        with self.assertRaises(oracle.OracleError):
            self.graph(
                [self.root, external],
                [self.root, external],
                "root v1.0.0\nexternal v1.0.0 (/host/private/path)\n",
            )

    def test_exact_digest_and_required_proc_macro_are_enforced(self) -> None:
        proc_macro = package("macro-id", "target-macro", "3.0.0", proc_macro=True)
        identities, selected = self.graph(
            [self.root, proc_macro],
            [self.root, proc_macro],
            "root v1.0.0\ntarget-macro v3.0.0 (proc-macro)\n",
        )
        baseline = oracle.Baseline(
            count=2,
            sha256=oracle.graph_sha256(identities),
            required=(("target-macro", "3.0.0", True),),
            forbidden_name_prefixes=("forbidden",),
        )
        oracle.verify_baseline("fixture-target", baseline, identities, selected)
        with self.assertRaises(oracle.OracleError):
            oracle.verify_baseline(
                "fixture-target",
                oracle.Baseline(
                    count=2,
                    sha256="0" * 64,
                    required=baseline.required,
                    forbidden_name_prefixes=baseline.forbidden_name_prefixes,
                ),
                identities,
                selected,
            )

    def test_workflow_delegates_both_platforms_to_canonical_oracle(self) -> None:
        workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(
            encoding="utf-8"
        )
        graph_job = workflow.split("\n  platform-dependency-graphs:\n", 1)[1].split(
            "\n  macos-check:\n", 1
        )[0]
        for target in oracle.BASELINES:
            with self.subTest(target=target):
                self.assertIn(
                    f"tools/dependency_graph_oracle.py --target {target}", graph_job
                )
        self.assertNotIn("cargo tree", graph_job)
        self.assertNotIn("sort -u", graph_job)
        self.assertNotIn("wc -l", graph_job)


if __name__ == "__main__":
    unittest.main()
