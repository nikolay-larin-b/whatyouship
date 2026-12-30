# Copyright (c) 2026 Nikolay Larin
# SPDX-License-Identifier: MIT

"""Tests for release artifact comparison."""

import json
import unittest
from dataclasses import replace
from pathlib import Path

from whatyouship.compare import ComparisonResult, SemanticDifference, compare_artifacts
from whatyouship.model import (
    AppBundleMetadata,
    ArtifactFile,
    ArtifactSignature,
    ArtifactSymbolicLink,
    BinaryDependency,
    BinaryEntitlement,
    BinaryMetadata,
    InstallationScope,
    ReleaseArtifact,
    SignatureMetadata,
    SymbolVersionRequirement,
)


def _version_differences(
    old_file: str | None,
    new_file: str | None,
    old_product: str | None = None,
    new_product: str | None = None,
) -> list[SemanticDifference]:
    """Compare version metadata for one binary at a shared path.

    :param old_file: Earlier file version.
    :param new_file: Later file version.
    :param old_product: Earlier product version.
    :param new_product: Later product version.
    :returns: Semantic differences for version fields.
    """
    path = Path("app.exe")
    old = ReleaseArtifact(Path("old"), [ArtifactFile(
        path, 1, "a", BinaryMetadata(
            "PE", "x86_64", "executable", old_file, old_product,
        ),
    )])
    new = ReleaseArtifact(Path("new"), [ArtifactFile(
        path, 1, "b", BinaryMetadata(
            "PE", "x86_64", "executable", new_file, new_product,
        ),
    )])
    return compare_artifacts(old, new).semantic_differences


class CompareTests(unittest.TestCase):
    """Verify file classification by relative path and content digest."""

    def test_elf_symbol_requirement_changes(self) -> None:
        """Compare unique declarations per file, including the library and weak flag."""
        path = Path("program")
        binary = BinaryMetadata("ELF", "x86_64", "executable")
        original = SymbolVersionRequirement('lib,"é".so', "GLIBC_PRIVATE")
        weak = replace(original, weak=True)
        moved = replace(original, library="another.so")
        other = replace(original, version="CXXABI_TM_1")
        record = {"library": original.library, "version": original.version, "weak": False}
        for before, after, removed, added in (
            ((), (original, original), [], [record]),
            ((original,), (), [record], []),
            ((original,), (weak,), [record], [dict(record, weak=True)]),
            ((weak,), (original,), [dict(record, weak=True)], [record]),
            ((original,), (moved,), [record], [dict(record, library=moved.library)]),
            ((original,), (other,), [record], [dict(record, version=other.version)]),
            ((other,), (weak, other, original, moved), [],
             [dict(record, library=moved.library), record, dict(record, weak=True)]),
        ):
            with self.subTest(before=before, after=after):
                old = ReleaseArtifact(Path("old"), [ArtifactFile(
                    path, 1, "a", replace(binary, symbol_version_requirements=before),
                )])
                new = ReleaseArtifact(Path("new"), [ArtifactFile(
                    path, 1, "b", replace(binary, symbol_version_requirements=after),
                )])
                difference, = compare_artifacts(old, new).semantic_differences
                self.assertEqual(difference.relative_path, path)
                self.assertEqual(difference.field, "Symbol version requirement changes")
                self.assertEqual(json.loads(difference.old_value), removed)
                self.assertEqual(json.loads(difference.new_value), added)
                self.assertFalse(difference.potentially_dangerous)
                self.assertIsNone(difference.severity)
                self.assertIsNone(difference.warning_message)

    def test_elf_numeric_maxima(self) -> None:
        """Compare mandatory maxima across libraries in stable namespace order."""
        def artifact(versions: tuple[str, ...]) -> ReleaseArtifact:
            """Build one ELF with distinct providers for the declared versions.

            :param versions: Required identifiers in declaration order.
            :returns: Artifact containing the ELF and a higher weak version.
            """
            requirements = tuple(
                SymbolVersionRequirement(f"lib{index}.so", name)
                for index, name in enumerate(versions)
            ) + (SymbolVersionRequirement("weak.so", "GLIBC_99", True),)
            binary = BinaryMetadata("ELF", "x86_64", "library",
                                    symbol_version_requirements=requirements)
            return ReleaseArtifact(Path("release"), [ArtifactFile(
                Path("sample.so"), 1, "digest", binary,
            )])

        old = artifact(("GCC_3.0", "OPENSSL_3.1", "GLIBC_2.9", "GLIBC_2.2.5",
                        "GLIBCXX_3.4.15", "CXXABI_1.3", "GLIBC_PRIVATE"))
        new = artifact(("GCC_4.0", "OPENSSL_3.0", "GLIBC_2.17", "GLIBC_2.3",
                        "GLIBCXX_3.4.9", "CXXABI_1.3.0", "CXXABI_TM_1"))
        differences = compare_artifacts(old, new).semantic_differences
        self.assertEqual(differences[0].field, "Symbol version requirement changes")
        self.assertEqual(differences[1:], [
            SemanticDifference(Path("sample.so"), f"Maximum symbol version ({name})", before, after)
            for name, before, after in (
                ("GLIBC", "2.9", "2.17"), ("GLIBCXX", "3.4.15", "3.4.9"),
                ("CXXABI", "1.3", "1.3.0"), ("GCC", "3.0", "4.0"),
                ("OPENSSL", "3.1", "3.0"),
            )
        ])

    def test_elf_changes_without_comparable_maxima(self) -> None:
        """Keep unmatched namespaces, equal maxima and opaque names in the raw delta."""
        old, new = ReleaseArtifact(Path("old")), ReleaseArtifact(Path("new"))
        for index, (before, after) in enumerate((
            (("GLIBC_2.17",), ("GLIBC_2.17", "GLIBC_2.9")),
            (("GLIBC_02.017",), ("GLIBC_2.17",)),
            (("GLIBC_2.9",), ("GLIBC_PRIVATE",)),
            (("GLIBC_ABI_DT_RELR",), ("GLIBC_2.17",)),
            (("CUSTOM_1", "CXXABI_TM_1"), ("CUSTOM_2", "CXXABI_TM_2")),
            (("GCC_3",), ()), ((), ("GCC_4",)),
        )):
            for artifact, names in ((old, before), (new, after)):
                binary = BinaryMetadata(
                    "ELF", "x86_64", "library",
                    symbol_version_requirements=tuple(
                        SymbolVersionRequirement("lib.so", name) for name in names
                    ),
                )
                artifact.files.append(ArtifactFile(Path(str(index)), 1, str(index), binary))
        differences = compare_artifacts(old, new).semantic_differences
        self.assertEqual([item.field for item in differences],
                         ["Symbol version requirement changes"] * len(old.files))

    def test_elf_loader_metadata_changes(self) -> None:
        """Compare every ELF loader field, architecture, and binary kind in stable order."""
        old_binary = BinaryMetadata(
            "ELF", "x86_64", "executable",
            dependencies=(BinaryDependency("libold.so.1"),),
            runtime_search_paths=("$ORIGIN/old",),
            runtime_run_paths=("$ORIGIN/old-run",),
            interpreter="/lib/old-loader.so", library_name="libold.so.1",
        )
        new_binary = BinaryMetadata(
            "ELF", "arm64", "library",
            dependencies=(BinaryDependency("libnew.so.2"),),
            runtime_search_paths=("$ORIGIN/new",),
            runtime_run_paths=("$ORIGIN/new-run",),
            interpreter="/lib/new-loader.so", library_name="libnew.so.2",
        )
        path = Path("program")
        old = ReleaseArtifact(Path("old"), [ArtifactFile(path, 1, "a", old_binary)])
        new = ReleaseArtifact(Path("new"), [ArtifactFile(path, 1, "b", new_binary)])
        result = compare_artifacts(old, new)
        self.assertEqual(result.changed, [path])
        self.assertEqual(
            [(item.field, item.old_value, item.new_value) for item in result.semantic_differences],
            [
                ("Type", "executable", "library"),
                ("Architecture", "x86_64", "arm64"),
                ("Dynamic dependencies", '["libold.so.1"]', '["libnew.so.2"]'),
                ("RPATH", '["$ORIGIN/old"]', '["$ORIGIN/new"]'),
                ("RUNPATH", '["$ORIGIN/old-run"]', '["$ORIGIN/new-run"]'),
                ("Interpreter", "/lib/old-loader.so", "/lib/new-loader.so"),
                ("Library name", "libold.so.1", "libnew.so.2"),
            ],
        )
        self.assertTrue(all(item.severity is None and not item.potentially_dangerous
                            for item in result.semantic_differences))

    def test_elf_path_comparison_preserves_order_duplicates_and_empty_elements(self) -> None:
        """Distinguish path sequences that would collide when joined into display text."""
        for attribute, field_name in (
            ("runtime_search_paths", "RPATH"), ("runtime_run_paths", "RUNPATH"),
        ):
            for old_paths, new_paths in (
                ((), ("",)),
                (("",), ()),
                (("a", "b"), ("b", "a")),
                (("a",), ("a", "a")),
                (("a, b",), ("a", "b")),
                ((), ("none",)),
                (("a", ""), ("a",)),
            ):
                with self.subTest(attribute=attribute, old=old_paths, new=new_paths):
                    binary = BinaryMetadata("ELF", "x86_64", "executable")
                    old = ReleaseArtifact(Path("old"), [ArtifactFile(
                        Path("program"), 1, "a", replace(binary, **{attribute: old_paths}),
                    )])
                    new = ReleaseArtifact(Path("new"), [ArtifactFile(
                        Path("program"), 1, "b", replace(binary, **{attribute: new_paths}),
                    )])
                    differences = compare_artifacts(old, new).semantic_differences
                    self.assertEqual([item.field for item in differences], [field_name])
                    self.assertNotEqual(differences[0].old_value, differences[0].new_value)

    def test_elf_dependency_comparison_preserves_declaration_sequence(self) -> None:
        """Keep dependency additions, removals, ordering, duplicates, and literal names visible."""
        for old_names, new_names in (
            ((), ("lib.so",)), (("lib.so",), ()),
            (("liba.so", "libb.so"), ("libb.so", "liba.so")),
            (("lib.so",), ("lib.so", "lib.so")),
            (("liba.so, libb.so",), ("liba.so", "libb.so")),
            ((), ("none",)),
        ):
            with self.subTest(old=old_names, new=new_names):
                binary = BinaryMetadata("ELF", "x86_64", "library")
                old = ReleaseArtifact(Path("old"), [ArtifactFile(
                    Path("lib.so"), 1, "a",
                    replace(binary, dependencies=tuple(BinaryDependency(name) for name in old_names)),
                )])
                new = ReleaseArtifact(Path("new"), [ArtifactFile(
                    Path("lib.so"), 1, "b",
                    replace(binary, dependencies=tuple(BinaryDependency(name) for name in new_names)),
                )])
                differences = compare_artifacts(old, new).semantic_differences
                self.assertEqual([item.field for item in differences], ["Dynamic dependencies"])
                self.assertNotEqual(differences[0].old_value, differences[0].new_value)

    def test_elf_optional_loader_values_and_other_kind_transitions(self) -> None:
        """Report added or removed loader declarations and transitions involving other ELF kinds."""
        for attribute, field_name, values in (
            ("interpreter", "Interpreter", (None, "/lib/loader.so")),
            ("library_name", "Library name", (None, "libsample.so.1")),
            ("kind", "Type", ("executable", "other")),
        ):
            for earlier, later in (values, tuple(reversed(values))):
                with self.subTest(attribute=attribute, earlier=earlier, later=later):
                    binary = BinaryMetadata("ELF", "x86_64", "executable")
                    old = ReleaseArtifact(Path("old"), [ArtifactFile(
                        Path("program"), 1, "a", replace(binary, **{attribute: earlier}),
                    )])
                    new = ReleaseArtifact(Path("new"), [ArtifactFile(
                        Path("program"), 1, "b", replace(binary, **{attribute: later}),
                    )])
                    differences = compare_artifacts(old, new).semantic_differences
                    self.assertEqual([item.field for item in differences], [field_name])
                    self.assertEqual(differences[0].old_value, earlier if earlier is not None else "unavailable")
                    self.assertEqual(differences[0].new_value, later if later is not None else "unavailable")

    def test_classifies_all_paths_in_sorted_order(self) -> None:
        """Classify added, removed, changed, and unchanged paths."""
        old = ReleaseArtifact(Path("old"), [
            ArtifactFile(Path("z-removed"), 1, "a"),
            ArtifactFile(Path("b-removed"), 1, "a"),
            ArtifactFile(Path("z-changed"), 1, "a"),
            ArtifactFile(Path("b-changed"), 1, "a"),
            ArtifactFile(Path("same"), 1, "a"),
        ])
        new = ReleaseArtifact(Path("new"), [
            ArtifactFile(Path("z-added"), 1, "a"),
            ArtifactFile(Path("b-added"), 1, "a"),
            ArtifactFile(Path("z-changed"), 1, "b"),
            ArtifactFile(Path("b-changed"), 1, "b"),
            ArtifactFile(Path("same"), 2, "a", binary=BinaryMetadata("PE", "x86_64", "library")),
        ])

        result = compare_artifacts(old, new)

        self.assertEqual(result.added, [Path("b-added"), Path("z-added")])
        self.assertEqual(result.removed, [Path("b-removed"), Path("z-removed")])
        self.assertEqual(result.changed, [Path("b-changed"), Path("z-changed")])
        self.assertEqual(result.unchanged, [Path("same")])
        self.assertEqual(result.semantic_differences, [])

    def test_reports_artifact_signature_and_notarization_changes(self) -> None:
        """Compare DMG container identity and stapled ticket state."""
        old = ReleaseArtifact(
            Path("old.dmg"),
            signature=ArtifactSignature(
                "valid",
                "CN=Old Publisher",
                team_id="OLDTEAM123",
                notarization_ticket=True,
            ),
        )
        new = ReleaseArtifact(
            Path("new.dmg"),
            signature=ArtifactSignature(
                "invalid",
                "CN=New Publisher",
                team_id="NEWTEAM456",
                notarization_ticket=False,
            ),
        )

        differences = compare_artifacts(old, new).semantic_differences

        self.assertEqual(
            [(item.field, item.old_value, item.new_value) for item in differences],
            [
                ("Artifact signature", "valid", "invalid"),
                ("Artifact signer", "CN=Old Publisher", "CN=New Publisher"),
                ("Artifact Team ID", "OLDTEAM123", "NEWTEAM456"),
                ("Stapled notarization ticket", "True", "False"),
            ],
        )
        self.assertEqual(
            [item.field for item in differences if item.potentially_dangerous],
            ["Artifact signature"],
        )

    def test_reports_pe_metadata_changes_separately_from_hashes(self) -> None:
        """Report binary field changes and highlight a signature regression."""
        path = Path("bin/app.exe")
        old_binary = BinaryMetadata(
            "PE", "x86", "executable", "1.0", "2.0",
            SignatureMetadata(True, True, "CN=Old Publisher"),
        )
        new_binary = BinaryMetadata(
            "PE", "x86_64", "library", "1.1", "2.1", SignatureMetadata(False),
        )
        old = ReleaseArtifact(Path("old"), [ArtifactFile(path, 1, "a", old_binary)])
        new = ReleaseArtifact(Path("new"), [ArtifactFile(path, 1, "b", new_binary)])

        result = compare_artifacts(old, new)

        self.assertEqual(result.changed, [path])
        self.assertEqual(
            [(difference.field, difference.old_value, difference.new_value) for difference in result.semantic_differences],
            [
                ("Type", "executable", "library"),
                ("Architecture", "x86", "x86_64"),
                ("File version", "1.0", "1.1"),
                ("Product version", "2.0", "2.1"),
                ("Signature", "signed (valid)", "unsigned"),
                ("Signer", "CN=Old Publisher", "unavailable"),
            ],
        )
        self.assertEqual(
            [difference.field for difference in result.semantic_differences if difference.potentially_dangerous],
            ["Signature"],
        )

    def test_reports_signer_and_validity_changes_without_regression(self) -> None:
        """Track signer and validity changes without marking them as unsigned."""
        path = Path("app.exe")
        old = ReleaseArtifact(Path("old"), [ArtifactFile(
            path, 1, "a", BinaryMetadata(
                "PE", "x86_64", "executable", signature=SignatureMetadata(True, True, "CN=Old"),
            ),
        )])
        new = ReleaseArtifact(Path("new"), [ArtifactFile(
            path, 1, "a", BinaryMetadata(
                "PE", "x86_64", "executable", signature=SignatureMetadata(True, False, "CN=New"),
            ),
        )])

        result = compare_artifacts(old, new)

        self.assertEqual(result.unchanged, [path])
        self.assertEqual(
            [(difference.field, difference.old_value, difference.new_value) for difference in result.semantic_differences],
            [("Signature", "signed (valid)", "signed (invalid)"), ("Signer", "CN=Old", "CN=New")],
        )
        self.assertFalse(any(difference.potentially_dangerous for difference in result.semantic_differences))

    def test_reports_binary_signature_type_changes(self) -> None:
        """Distinguish ad hoc and certificate-backed binary signatures."""
        path = Path("application")
        old = ReleaseArtifact(Path("old"), [ArtifactFile(
            path,
            1,
            "a",
            BinaryMetadata(
                "Mach-O",
                "arm64",
                "executable",
                signature=SignatureMetadata(
                    True,
                    signature_type="ad-hoc",
                ),
            ),
        )])
        new = ReleaseArtifact(Path("new"), [ArtifactFile(
            path,
            1,
            "b",
            BinaryMetadata(
                "Mach-O",
                "arm64",
                "executable",
                signature=SignatureMetadata(
                    True,
                    signature_type="certificate",
                ),
            ),
        )])

        differences = compare_artifacts(old, new).semantic_differences

        self.assertEqual(
            [
                (difference.field, difference.old_value, difference.new_value)
                for difference in differences
            ],
            [("Signature type", "ad-hoc", "certificate")],
        )

    def test_reports_macho_minimum_os_version_changes(self) -> None:
        """Warn when a Mach-O deployment target drops OS compatibility."""
        path = Path("Sample.app/Contents/MacOS/sample")
        old = ReleaseArtifact(Path("old"), [ArtifactFile(
            path,
            1,
            "a",
            BinaryMetadata(
                "Mach-O",
                "arm64",
                "executable",
                minimum_os_version="12.0",
            ),
        )])
        new = ReleaseArtifact(Path("new"), [ArtifactFile(
            path,
            1,
            "b",
            BinaryMetadata(
                "Mach-O",
                "arm64",
                "executable",
                minimum_os_version="13.0",
            ),
        )])

        differences = compare_artifacts(old, new).semantic_differences

        self.assertEqual(
            differences,
            [SemanticDifference(
                path,
                "Minimum OS version",
                "12.0",
                "13.0",
                severity="warning",
                warning_message="minimum OS version increased",
            )],
        )

    def test_uncertain_minimum_os_changes_do_not_warn(self) -> None:
        """Avoid compatibility claims for lower, missing, or ambiguous versions."""
        path = Path("application")
        for old_version, new_version in (
            ("13.0", "12.0"),
            ("13-beta", "14.0"),
            (None, "14.0"),
            ("13.0", None),
        ):
            with self.subTest(old=old_version, new=new_version):
                old = ReleaseArtifact(Path("old"), [ArtifactFile(
                    path,
                    1,
                    "a",
                    BinaryMetadata(
                        "Mach-O",
                        "arm64",
                        "executable",
                        minimum_os_version=old_version,
                    ),
                )])
                new = ReleaseArtifact(Path("new"), [ArtifactFile(
                    path,
                    1,
                    "b",
                    BinaryMetadata(
                        "Mach-O",
                        "arm64",
                        "executable",
                        minimum_os_version=new_version,
                    ),
                )])

                difference = compare_artifacts(old, new).semantic_differences[0]

                self.assertIsNone(difference.severity)
                self.assertIsNone(difference.warning_message)

    def test_equivalent_minimum_os_versions_do_not_warn(self) -> None:
        """Treat missing trailing components as zero for compatibility."""
        path = Path("application")
        old = ReleaseArtifact(Path("old"), [ArtifactFile(
            path,
            1,
            "a",
            BinaryMetadata(
                "Mach-O", "arm64", "executable", minimum_os_version="13"
            ),
        )])
        new = ReleaseArtifact(Path("new"), [ArtifactFile(
            path,
            1,
            "b",
            BinaryMetadata(
                "Mach-O", "arm64", "executable", minimum_os_version="13.0"
            ),
        )])

        difference = compare_artifacts(old, new).semantic_differences[0]

        self.assertIsNone(difference.severity)
        self.assertIsNone(difference.warning_message)

    def test_reports_macho_dependency_and_search_path_changes(self) -> None:
        """Compare imported libraries and runtime search paths."""
        path = Path("Sample.app/Contents/MacOS/sample")
        old_binary = BinaryMetadata(
            "Mach-O",
            "arm64",
            "executable",
            dependencies=(BinaryDependency("@rpath/libOld.dylib"),),
            runtime_search_paths=("@loader_path/../Frameworks",),
        )
        new_binary = BinaryMetadata(
            "Mach-O",
            "arm64",
            "executable",
            dependencies=(
                BinaryDependency("@rpath/libNew.dylib"),
                BinaryDependency("@rpath/libOptional.dylib", required=False),
            ),
            runtime_search_paths=("@executable_path/../Frameworks",),
        )
        old = ReleaseArtifact(
            Path("old"), [ArtifactFile(path, 1, "a", old_binary)]
        )
        new = ReleaseArtifact(
            Path("new"), [ArtifactFile(path, 1, "b", new_binary)]
        )

        differences = compare_artifacts(old, new).semantic_differences

        self.assertEqual(
            [(difference.field, difference.old_value, difference.new_value)
             for difference in differences],
            [
                (
                    "Dynamic dependencies",
                    "@rpath/libOld.dylib",
                    "@rpath/libNew.dylib, @rpath/libOptional.dylib (weak)",
                ),
                (
                    "Runtime search paths",
                    "@loader_path/../Frameworks",
                    "@executable_path/../Frameworks",
                ),
            ],
        )

    def test_reports_hardened_runtime_and_entitlement_changes(self) -> None:
        """Compare release-signing policy metadata across Mach-O binaries."""
        path = Path("Sample.app/Contents/MacOS/sample")
        old_binary = BinaryMetadata(
            "Mach-O",
            "arm64",
            "executable",
            signature=SignatureMetadata(True, hardened_runtime=True),
        )
        new_binary = BinaryMetadata(
            "Mach-O",
            "arm64",
            "executable",
            signature=SignatureMetadata(
                True,
                hardened_runtime=False,
                entitlements=(BinaryEntitlement(
                    "com.apple.security.get-task-allow",
                    "true",
                ),),
            ),
        )
        old = ReleaseArtifact(
            Path("old"), [ArtifactFile(path, 1, "a", old_binary)]
        )
        new = ReleaseArtifact(
            Path("new"), [ArtifactFile(path, 1, "b", new_binary)]
        )

        differences = compare_artifacts(old, new).semantic_differences

        self.assertEqual(
            [(difference.field, difference.old_value, difference.new_value)
             for difference in differences],
            [
                ("Hardened Runtime", "enabled", "disabled"),
                (
                    "Entitlements",
                    "none",
                    "com.apple.security.get-task-allow=true",
                ),
            ],
        )

    def test_hash_only_change_has_no_semantic_difference(self) -> None:
        """Keep a digest change separate when binary metadata is identical."""
        path = Path("app.exe")
        binary = BinaryMetadata("PE", "x86_64", "executable", signature=SignatureMetadata(True, True))
        old = ReleaseArtifact(Path("old"), [ArtifactFile(path, 1, "a", binary)])
        new = ReleaseArtifact(Path("new"), [ArtifactFile(path, 1, "b", binary)])

        result = compare_artifacts(old, new)

        self.assertEqual(result.changed, [path])
        self.assertEqual(result.semantic_differences, [])

    def test_compares_binary_metadata_without_pe_specific_filter(self) -> None:
        """Compare recognized binaries of the same format by generic metadata."""
        path = Path("app.bin")
        old = ReleaseArtifact(Path("old"), [ArtifactFile(
            path, 1, "a", BinaryMetadata("synthetic", "x86", "executable"),
        )])
        new = ReleaseArtifact(Path("new"), [ArtifactFile(
            path, 1, "b", BinaryMetadata("synthetic", "arm64", "library"),
        )])

        differences = compare_artifacts(old, new).semantic_differences

        self.assertEqual(
            [(difference.field, difference.old_value, difference.new_value) for difference in differences],
            [("Type", "executable", "library"), ("Architecture", "x86", "arm64")],
        )

    def test_version_increase_is_an_ordinary_change(self) -> None:
        """Keep increasing file and product versions free of warnings."""
        differences = _version_differences("1.2.9", "1.2.10", "2.0", "2.1")

        self.assertEqual([difference.field for difference in differences], ["File version", "Product version"])
        self.assertTrue(all(difference.severity is None for difference in differences))
        self.assertTrue(all(difference.warning_message is None for difference in differences))

    def test_version_decrease_warns_for_each_field(self) -> None:
        """Mark numeric file and product version downgrades as warnings."""
        differences = _version_differences("1.2.10", "1.2.9", "3.0", "2.9")

        self.assertEqual([difference.field for difference in differences], ["File version", "Product version"])
        self.assertTrue(all(difference.severity == "warning" for difference in differences))
        self.assertTrue(all(difference.warning_message == "version downgrade" for difference in differences))

    def test_equal_versions_have_no_warning(self) -> None:
        """Treat identical and numerically equivalent versions as equal in order."""
        self.assertEqual(_version_differences("1.2.0", "1.2.0"), [])

        differences = _version_differences("1.2", "1.2.0")

        self.assertEqual(len(differences), 1)
        self.assertEqual((differences[0].old_value, differences[0].new_value), ("1.2", "1.2.0"))
        self.assertIsNone(differences[0].severity)

    def test_different_component_counts_compare_with_zero_padding(self) -> None:
        """Compare versions with missing trailing components as zero."""
        downgrade = _version_differences("1.2.1", "1.2")
        increase = _version_differences("1.2", "1.2.1")

        self.assertEqual(downgrade[0].warning_message, "version downgrade")
        self.assertIsNone(increase[0].severity)

    def test_comma_separated_windows_versions_compare_numerically(self) -> None:
        """Parse Windows versions with commas and optional spaces."""
        differences = _version_differences("1, 2, 10, 0", "1,2,9,9")

        self.assertEqual(differences[0].severity, "warning")
        self.assertEqual(differences[0].warning_message, "version downgrade")

    def test_trailing_separator_is_accepted(self) -> None:
        """Normalize a trailing dot without losing numeric ordering."""
        differences = _version_differences("4.7.", "4.6")

        self.assertEqual(differences[0].severity, "warning")
        self.assertEqual(differences[0].warning_message, "version downgrade")

    def test_disappearing_version_metadata_warns(self) -> None:
        """Warn when either version field disappears from a newer binary."""
        differences = _version_differences("1.2", None, "3.4", None)

        self.assertEqual([difference.field for difference in differences], ["File version", "Product version"])
        self.assertTrue(all(difference.severity == "warning" for difference in differences))
        self.assertTrue(all(difference.warning_message == "version metadata removed" for difference in differences))

    def test_appearing_version_metadata_has_no_warning(self) -> None:
        """Show newly available version fields as ordinary semantic changes."""
        differences = _version_differences(None, "1.2", None, "3.4")

        self.assertEqual([difference.field for difference in differences], ["File version", "Product version"])
        self.assertTrue(all(difference.severity is None for difference in differences))
        self.assertTrue(all(difference.old_value == "unavailable" for difference in differences))

    def test_unparseable_versions_do_not_imply_downgrade(self) -> None:
        """Avoid downgrade claims when either version is ambiguous."""
        for old_version, new_version in (
            ("1.2-beta", "1.1"),
            ("1.2", "1..1"),
            ("1.2.3 build 4", "1.1"),
        ):
            with self.subTest(old=old_version, new=new_version):
                differences = _version_differences(old_version, new_version)
                self.assertEqual(len(differences), 1)
                self.assertIsNone(differences[0].severity)
                self.assertIsNone(differences[0].warning_message)

    def test_empty_artifacts_have_no_changes(self) -> None:
        """Return empty classifications for two empty releases."""
        self.assertEqual(
            compare_artifacts(ReleaseArtifact(Path("old")), ReleaseArtifact(Path("new"))),
            ComparisonResult(),
        )

    def test_reports_installation_scope_change_between_artifacts(self) -> None:
        """Compare scope independently of shared files or binary metadata."""
        old = ReleaseArtifact(
            Path("old.msi"), installation_scope=InstallationScope("per-user")
        )
        new = ReleaseArtifact(
            Path("new.msi"), installation_scope=InstallationScope("per-machine")
        )

        differences = compare_artifacts(old, new).semantic_differences

        self.assertEqual(
            differences,
            [SemanticDifference(Path("."), "Installation scope", "per-user", "per-machine")],
        )
        self.assertEqual(
            compare_artifacts(old, ReleaseArtifact(Path("directory"))).semantic_differences,
            [],
        )

    def test_reports_application_bundle_metadata_changes(self) -> None:
        """Compare shared bundles and warn about version regressions."""
        path = Path("Sample.app")
        old = ReleaseArtifact(Path("old.dmg"), bundles=[AppBundleMetadata(
            path,
            identifier="com.example.old",
            name="Old Name",
            short_version="2.1",
            bundle_version="210",
            executable="old-app",
            minimum_system_version="13.0",
            package_type="APPL",
        )])
        new = ReleaseArtifact(Path("new.dmg"), bundles=[AppBundleMetadata(
            path,
            identifier="com.example.new",
            name="New Name",
            short_version="2.0",
            bundle_version=None,
            executable="new-app",
            minimum_system_version="14.0",
            package_type="BNDL",
        )])

        differences = compare_artifacts(old, new).semantic_differences

        self.assertEqual(
            [difference.field for difference in differences],
            [
                "Bundle identifier",
                "Bundle name",
                "Bundle version",
                "Bundle build version",
                "Bundle executable",
                "Minimum system version",
                "Bundle package type",
            ],
        )
        self.assertEqual(differences[2].warning_message, "version downgrade")
        self.assertEqual(
            differences[3].warning_message,
            "version metadata removed",
        )
        self.assertEqual(
            differences[5].warning_message,
            "minimum OS version increased",
        )
        self.assertTrue(all(
            difference.relative_path == path for difference in differences
        ))

    def test_reports_application_bundle_signature_regression(self) -> None:
        """Treat loss of a valid bundle signature as potentially dangerous."""
        path = Path("Sample.app")
        old = ReleaseArtifact(Path("old.dmg"), bundles=[AppBundleMetadata(
            path,
            signature=ArtifactSignature(
                "valid",
                "Developer ID Application: Old (OLDTEAM123)",
                team_id="OLDTEAM123",
            ),
        )])
        new = ReleaseArtifact(Path("new.dmg"), bundles=[AppBundleMetadata(
            path,
            signature=ArtifactSignature(
                "invalid",
                "Developer ID Application: New (NEWTEAM456)",
                team_id="NEWTEAM456",
            ),
        )])

        differences = compare_artifacts(old, new).semantic_differences

        self.assertEqual(
            [difference.field for difference in differences],
            ["Bundle signature", "Bundle signer", "Bundle Team ID"],
        )
        self.assertTrue(differences[0].potentially_dangerous)
        self.assertFalse(differences[1].potentially_dangerous)
        self.assertFalse(differences[2].potentially_dangerous)

    def test_reports_symbolic_link_additions_removals_and_target_changes(
        self,
    ) -> None:
        """Compare link targets and whether they leave the artifact tree."""
        old = ReleaseArtifact(Path("old.dmg"), symbolic_links=[
            ArtifactSymbolicLink(Path("removed"), "Versions/A"),
            ArtifactSymbolicLink(Path("changed"), "Versions/A"),
        ])
        new = ReleaseArtifact(Path("new.dmg"), symbolic_links=[
            ArtifactSymbolicLink(Path("added"), "/Applications", True),
            ArtifactSymbolicLink(Path("changed"), "../../../outside", True),
        ])

        differences = compare_artifacts(old, new).semantic_differences

        self.assertEqual(
            [
                (
                    difference.relative_path,
                    difference.field,
                    difference.old_value,
                    difference.new_value,
                )
                for difference in differences
            ],
            [
                (
                    Path("added"),
                    "Symbolic link",
                    "unavailable",
                    "/Applications (external)",
                ),
                (
                    Path("changed"),
                    "Symbolic link",
                    "Versions/A",
                    "../../../outside (external)",
                ),
                (
                    Path("removed"),
                    "Symbolic link",
                    "Versions/A",
                    "unavailable",
                ),
            ],
        )

    def test_does_not_compare_bundles_at_different_paths(self) -> None:
        """Leave bundle additions and removals to ordinary file comparison."""
        old = ReleaseArtifact(
            Path("old"),
            bundles=[AppBundleMetadata(Path("Old.app"), identifier="com.example.old")],
        )
        new = ReleaseArtifact(
            Path("new"),
            bundles=[AppBundleMetadata(Path("New.app"), identifier="com.example.new")],
        )

        self.assertEqual(compare_artifacts(old, new).semantic_differences, [])


if __name__ == "__main__":
    unittest.main()
