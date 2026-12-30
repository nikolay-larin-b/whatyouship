# Copyright (c) 2026 Nikolay Larin
# SPDX-License-Identifier: MIT

"""Tests for the lint engine and build artifact rule."""

import unittest
from pathlib import Path

from whatyouship.config import ElfSymbolVersionsSettings, LintConfiguration
from whatyouship.lint import LintEngine, compare_findings
from whatyouship.model import (
    ArtifactFile,
    ArtifactSignature,
    BinaryMetadata,
    BinaryEntitlement,
    Finding,
    InstallationScope,
    InstallationScopeConflict,
    ReleaseArtifact,
    SignatureMetadata,
    SymbolVersionRequirement,
)
from whatyouship.rules.build_artifacts import BuildArtifactRule
from whatyouship.rules.debug_entitlement import DebugEntitlementRule
from whatyouship.rules.inconsistent_installation_scope import InconsistentInstallationScopeRule
from whatyouship.rules.invalid_artifact_signature import InvalidArtifactSignatureRule
from whatyouship.rules.invalid_binary_signature import InvalidBinarySignatureRule
from whatyouship.rules.missing_license_agreement import MissingLicenseAgreementRule
from whatyouship.rules.runtime_search_paths import (
    AbsoluteRuntimeSearchPathRule,
    DeveloperRuntimeSearchPathRule,
)
from whatyouship.rules.untrusted_artifact_signature import UntrustedArtifactSignatureRule
from whatyouship.rules.untrusted_binary_signature import UntrustedBinarySignatureRule
from whatyouship.rules.unsigned_artifact import UnsignedArtifactRule
from whatyouship.rules.unsigned_binary import UnsignedBinaryRule


class _FixedRule:
    """Return one predetermined finding for engine tests."""

    def __init__(self, finding: Finding) -> None:
        """Store the finding returned by this rule.

        :param finding: Finding to return when the rule runs.
        """
        self.finding = finding

    def check(self, artifact: ReleaseArtifact) -> list[Finding]:
        """Return the stored finding.

        :param artifact: Artifact supplied by the engine.
        :returns: A list containing the stored finding.
        """
        return [self.finding]


class LintTests(unittest.TestCase):
    """Verify rule application and build artifact detection."""

    def test_symbol_policy_baseline_identity(self) -> None:
        """Distinguish provider and weak flag changes independently of severity and limit."""
        def findings(library: str, weak: bool, policy: ElfSymbolVersionsSettings) -> list[Finding]:
            """Run a policy against one ELF requirement.

            :param library: Declared provider.
            :param weak: Weak requirement flag.
            :param policy: Restrictions for this run.
            :returns: Active findings.
            """
            binary = BinaryMetadata("ELF", "x86_64", "library", symbol_version_requirements=(
                SymbolVersionRequirement(library, "CUSTOM_2.9", weak),
            ))
            artifact = ReleaseArtifact(Path("release"), [ArtifactFile(Path("lib"), 1, "a", binary)])
            config = LintConfiguration(elf_symbol_versions=policy)
            return LintEngine(config.rules()).run(artifact)

        ban = ElfSymbolVersionsSettings(forbidden=frozenset({"CUSTOM_2.9"}))
        limit = ElfSymbolVersionsSettings(maximum={"CUSTOM": "2.7"})
        stricter = ElfSymbolVersionsSettings(maximum={"CUSTOM": "2.6"}, severity="error")
        previous = findings("a.so", False, ban)
        for current in (findings("b.so", False, ban), findings("a.so", True, ban),
                        findings("a.so", False, limit)):
            comparison = compare_findings(previous, current)
            self.assertEqual(comparison.resolved, previous)
            self.assertEqual(comparison.new, current)
            self.assertEqual(len(current), 1)
        comparison = compare_findings(findings("a.so", False, limit),
                                      findings("a.so", False, stricter))
        self.assertEqual(len(comparison.existing), 1)
        self.assertEqual(comparison.new, [])

    def test_elf_symbol_policy_ignores_other_formats(self) -> None:
        """Restrict the policy to available ELF metadata."""
        config = LintConfiguration(elf_symbol_versions=ElfSymbolVersionsSettings(
            forbidden_namespaces=frozenset({"GLIBC"}),
        ))
        files = [ArtifactFile(Path("plain"), 1, "a")]
        for name in ("PE", "Mach-O", "ELF"):
            binary = BinaryMetadata(name, "x86_64", "library", symbol_version_requirements=(
                SymbolVersionRequirement("libc.so.6", "GLIBC_2.9"),
            ))
            files.append(ArtifactFile(Path(name), 1, "b", binary))
        findings = LintEngine(config.rules()).run(ReleaseArtifact(Path("release"), files))
        self.assertEqual([f.relative_path for f in findings if f.rule_id == "elf-symbol-versions"],
                         [Path("ELF")])

    def test_engine_collects_findings_from_all_rules(self) -> None:
        """Collect findings from each rule in the supplied order."""
        first = Finding("first", "warning", Path("a"), "first", "First finding.")
        second = Finding("second", "warning", Path("b"), "second", "Second finding.")
        artifact = ReleaseArtifact(source_path=Path("release"))

        findings = LintEngine([_FixedRule(first), _FixedRule(second)]).run(artifact)

        self.assertEqual(findings, [first, second])

    def test_missing_license_agreement_is_an_error_only_when_known_absent(self) -> None:
        """Do not apply format-specific agreement policy to unknown formats."""
        rule = MissingLicenseAgreementRule()

        missing = rule.check(
            ReleaseArtifact(Path("release.dmg"), license_agreement_present=False)
        )

        self.assertEqual(len(missing), 1)
        self.assertEqual(missing[0].rule_id, "missing-license-agreement")
        self.assertEqual(missing[0].severity, "error")
        self.assertEqual(missing[0].relative_path, Path("."))
        self.assertEqual(
            rule.check(ReleaseArtifact(Path("licensed.dmg"), license_agreement_present=True)),
            [],
        )
        self.assertEqual(rule.check(ReleaseArtifact(Path("release.zip"))), [])

    def test_identical_finding_is_existing(self) -> None:
        """Classify the same semantic finding as existing."""
        previous = Finding(
            "rule-a", "warning", Path("shared.obj"), "shared", "Same finding."
        )
        current = Finding(
            "rule-a", "warning", Path("shared.obj"), "shared", "Same finding."
        )

        comparison = compare_findings([previous], [current])

        self.assertEqual(comparison.existing, [current])
        self.assertEqual(comparison.new, [])
        self.assertEqual(comparison.resolved, [])

    def test_different_identity_on_same_rule_and_path_is_new_and_resolved(self) -> None:
        """Distinguish semantic conflicts reported at the same artifact path."""
        previous = Finding(
            "rule-a", "warning", Path("."), "component:Old", "Old conflict."
        )
        current = Finding(
            "rule-a", "warning", Path("."), "component:New", "New conflict."
        )

        comparison = compare_findings([previous], [current])

        self.assertEqual(comparison.existing, [])
        self.assertEqual(comparison.new, [current])
        self.assertEqual(comparison.resolved, [previous])

    def test_message_change_with_same_identity_is_existing(self) -> None:
        """Ignore cosmetic message changes during baseline matching."""
        previous = Finding(
            "rule-a", "warning", Path("app.exe"), "unsigned", "Earlier wording."
        )
        current = Finding(
            "rule-a", "warning", Path("app.exe"), "unsigned", "Improved wording."
        )

        comparison = compare_findings([previous], [current])

        self.assertEqual(comparison.existing, [current])
        self.assertEqual(comparison.new, [])
        self.assertEqual(comparison.resolved, [])

    def test_severity_change_with_same_identity_is_existing(self) -> None:
        """Ignore severity changes during baseline matching."""
        previous = Finding(
            "rule-a", "warning", Path("app.exe"), "unsigned", "Unsigned binary."
        )
        current = Finding(
            "rule-a", "error", Path("app.exe"), "unsigned", "Unsigned binary."
        )

        comparison = compare_findings([previous], [current])

        self.assertEqual(comparison.existing, [current])
        self.assertEqual(comparison.new, [])
        self.assertEqual(comparison.resolved, [])

    def test_compares_empty_findings(self) -> None:
        """Return empty groups when neither artifact has findings."""
        comparison = compare_findings([], [])

        self.assertEqual(comparison.existing, [])
        self.assertEqual(comparison.new, [])
        self.assertEqual(comparison.resolved, [])

    def test_baseline_distinguishes_multiple_installation_scope_conflicts(self) -> None:
        """Match scope conflicts by component and conflict type at path ``.``."""
        old_scope = InstallationScope(
            "ambiguous",
            (
                InstallationScopeConflict(
                    "component:App:fixed-per-machine:registry-entry:MachineKey",
                    "Component 'App' writes to HKLM.",
                ),
                InstallationScopeConflict(
                    "component:Data:fixed-per-user:directory:AppDataFolder",
                    "Component 'Data' uses AppDataFolder.",
                ),
            ),
        )
        new_scope = InstallationScope(
            "ambiguous",
            (
                InstallationScopeConflict(
                    "component:App:fixed-per-machine:registry-entry:MachineKey",
                    "Component 'App' uses a fixed machine registry entry.",
                ),
                InstallationScopeConflict(
                    "component:Tools:mixed-destinations",
                    "Component 'Tools' mixes per-user and per-machine destinations.",
                ),
            ),
        )
        rule = InconsistentInstallationScopeRule()
        previous = rule.check(
            ReleaseArtifact(Path("old.msi"), installation_scope=old_scope)
        )
        current = rule.check(
            ReleaseArtifact(Path("new.msi"), installation_scope=new_scope)
        )

        comparison = compare_findings(previous, current)

        self.assertEqual(comparison.existing, [current[0]])
        self.assertEqual(comparison.new, [current[1]])
        self.assertEqual(comparison.resolved, [previous[1]])

    def test_build_artifact_rule_flags_only_listed_extensions(self) -> None:
        """Flag suspicious extensions while leaving .lib and .pdb alone."""
        matching_files = [
            "one.ilk",
            "two.obj",
            "three.iobj",
            "four.ipdb",
            "five.tlog",
            "six.lastbuildstate",
            "seven.ILK",
            "linker.EXP",
            "header.PCH",
            "intellisense.ipch",
            "compiler.idb",
            "precompiled.h.gch",
        ]
        matching_paths = [Path(name) for name in matching_files]
        header_cache = Path("common.h.GCH")
        file_paths = [
            *matching_paths,
            header_cache / "debug",
            header_cache / "release",
            Path("library.lib"),
            Path("symbols.pdb"),
        ]
        artifact = ReleaseArtifact(
            source_path=Path("release"),
            files=[ArtifactFile(path, 1, "0" * 64) for path in file_paths],
        )

        findings = LintEngine([BuildArtifactRule()]).run(artifact)

        self.assertEqual(
            [finding.relative_path for finding in findings],
            [*matching_paths, header_cache],
        )
        self.assertTrue(all(finding.rule_id == "build-artifact-extension" for finding in findings))
        self.assertTrue(all(finding.severity == "warning" for finding in findings))
        self.assertEqual(findings[0].identity, "extension:.ilk")
        self.assertTrue(all("Suspicious build artifact extension" in finding.message for finding in findings))

    def test_build_artifact_rule_reports_debug_symbol_bundle_once(self) -> None:
        """Report a containing dSYM directory instead of every nested file."""
        bundle = Path("App.app/Contents/Resources/plugin.dSYM")
        artifact = ReleaseArtifact(
            Path("release.dmg"),
            [
                ArtifactFile(bundle / "Contents/Info.plist", 1, "a"),
                ArtifactFile(bundle / "Contents/Resources/DWARF/plugin", 1, "b"),
            ],
        )

        findings = BuildArtifactRule().check(artifact)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].relative_path, bundle)
        self.assertEqual(findings[0].identity, "extension:.dsym")

    def test_debug_entitlement_rule_reports_only_enabled_values(self) -> None:
        """Reject debugger attachment in release Mach-O signatures."""
        files = [
            ArtifactFile(
                Path(name),
                1,
                name,
                BinaryMetadata(
                    "Mach-O",
                    "arm64",
                    "executable",
                    signature=SignatureMetadata(
                        True,
                        entitlements=(BinaryEntitlement(key, value),),
                    ),
                ),
            )
            for name, key, value in (
                ("debuggable", "com.apple.security.get-task-allow", "true"),
                ("release", "com.apple.security.get-task-allow", "false"),
                ("sandboxed", "com.apple.security.app-sandbox", "true"),
            )
        ]

        findings = DebugEntitlementRule().check(
            ReleaseArtifact(Path("release.dmg"), files)
        )

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "debug-entitlement")
        self.assertEqual(findings[0].severity, "error")
        self.assertEqual(findings[0].relative_path, Path("debuggable"))
        self.assertEqual(
            findings[0].identity,
            "entitlement:com.apple.security.get-task-allow",
        )

    def test_runtime_search_path_rules_separate_developer_and_absolute_paths(
        self,
    ) -> None:
        """Report high-confidence developer paths without duplicate warnings."""
        binary = BinaryMetadata(
            "Mach-O",
            "arm64",
            "library",
            runtime_search_paths=(
                "/Users/yibiaoli/working/jason_libs/rdkit",
                "/private/var/folders/ab/build",
                "/Library/Frameworks",
                "@loader_path/../Frameworks",
            ),
        )
        artifact = ReleaseArtifact(
            Path("release.dmg"),
            [ArtifactFile(Path("Sample.app/Contents/MacOS/sample"), 1, "0", binary)],
        )

        developer = DeveloperRuntimeSearchPathRule().check(artifact)
        absolute = AbsoluteRuntimeSearchPathRule().check(artifact)

        self.assertEqual(
            [(finding.severity, finding.identity) for finding in developer],
            [
                (
                    "error",
                    "runtime-search-path:/Users/yibiaoli/working/jason_libs/rdkit",
                ),
                (
                    "error",
                    "runtime-search-path:/private/var/folders/ab/build",
                ),
            ],
        )
        self.assertEqual(
            [(finding.severity, finding.identity) for finding in absolute],
            [("warning", "runtime-search-path:/Library/Frameworks")],
        )

    def test_runtime_search_path_rules_ignore_non_absolute_paths(self) -> None:
        """Accept relocatable loader-relative runtime search paths."""
        binary = BinaryMetadata(
            "Mach-O",
            "arm64",
            "executable",
            runtime_search_paths=(
                "@executable_path/../Frameworks",
                "@loader_path",
                "relative/lib",
            ),
        )
        artifact = ReleaseArtifact(
            Path("release.dmg"),
            [ArtifactFile(Path("application"), 1, "0", binary)],
        )

        self.assertEqual(DeveloperRuntimeSearchPathRule().check(artifact), [])
        self.assertEqual(AbsoluteRuntimeSearchPathRule().check(artifact), [])

    def test_unsigned_binary_rule_uses_binary_type(self) -> None:
        """Flag unsigned executables and libraries regardless of filename."""
        files = [
            ArtifactFile(Path(name), 1, "0" * 64, binary=binary)
            for name, binary in [
                ("app.dat", BinaryMetadata("PE", "x86_64", "executable", signature=SignatureMetadata(False))),
                ("library.bin", BinaryMetadata("PE", "x86_64", "library", signature=SignatureMetadata(False))),
                ("fake.exe", None),
                ("signed.dll", BinaryMetadata("PE", "x86_64", "library", signature=SignatureMetadata(True, True))),
                ("unknown.exe", BinaryMetadata("PE", "x86_64", "executable", signature=SignatureMetadata(True, None))),
                ("unreadable.exe", BinaryMetadata("PE", "x86_64", "executable", signature=SignatureMetadata(None))),
                ("other.bin", BinaryMetadata("synthetic", "x86_64", "executable", signature=SignatureMetadata(False))),
            ]
        ]
        artifact = ReleaseArtifact(Path("release"), files)

        findings = UnsignedBinaryRule().check(artifact)

        self.assertEqual([finding.relative_path for finding in findings], [Path("app.dat"), Path("library.bin"), Path("other.bin")])
        self.assertTrue(all(finding.rule_id == "unsigned-binary" for finding in findings))
        self.assertTrue(all(finding.severity == "warning" for finding in findings))
        self.assertTrue(all(finding.identity == "unsigned" for finding in findings))
        self.assertEqual(
            [finding.message for finding in findings],
            ["Unsigned executable.", "Unsigned library.", "Unsigned executable."],
        )

    def test_binary_signature_verification_rules_are_distinct(self) -> None:
        """Distinguish invalid signatures from valid untrusted identities."""
        files = [
            ArtifactFile(
                Path("invalid"),
                1,
                "0" * 64,
                BinaryMetadata(
                    "Mach-O",
                    "arm64",
                    "executable",
                    signature=SignatureMetadata(True, False, trusted=None),
                ),
            ),
            ArtifactFile(
                Path("untrusted"),
                1,
                "0" * 64,
                BinaryMetadata(
                    "Mach-O",
                    "arm64",
                    "library",
                    signature=SignatureMetadata(True, True, trusted=False),
                ),
            ),
            ArtifactFile(
                Path("trusted"),
                1,
                "0" * 64,
                BinaryMetadata(
                    "Mach-O",
                    "arm64",
                    "executable",
                    signature=SignatureMetadata(True, True, trusted=True),
                ),
            ),
        ]
        artifact = ReleaseArtifact(Path("release.dmg"), files)

        invalid = InvalidBinarySignatureRule().check(artifact)
        untrusted = UntrustedBinarySignatureRule().check(artifact)

        self.assertEqual([finding.relative_path for finding in invalid], [Path("invalid")])
        self.assertEqual(
            [finding.relative_path for finding in untrusted],
            [Path("untrusted")],
        )

    def test_artifact_signature_rules_are_independent_of_binary_signatures(self) -> None:
        """Apply package and contained binary signature checks separately."""
        binary = BinaryMetadata(
            "PE", "x86_64", "executable", signature=SignatureMetadata(False)
        )
        files = [ArtifactFile(Path("app.exe"), 1, "0" * 64, binary=binary)]
        rules = [
            UnsignedArtifactRule(),
            UntrustedArtifactSignatureRule(),
            InvalidArtifactSignatureRule(),
            UnsignedBinaryRule(),
        ]

        unsigned = LintEngine(rules).run(
            ReleaseArtifact(Path("release.msi"), files, ArtifactSignature("unsigned"))
        )
        invalid = LintEngine(rules).run(
            ReleaseArtifact(Path("release.msi"), files, ArtifactSignature("invalid"))
        )
        untrusted = LintEngine(rules).run(
            ReleaseArtifact(Path("release.msi"), files, ArtifactSignature("untrusted"))
        )
        unsupported = LintEngine(rules).run(ReleaseArtifact(Path("release"), files))

        self.assertEqual(
            [finding.rule_id for finding in unsigned],
            ["unsigned-artifact", "unsigned-binary"],
        )
        self.assertEqual(unsigned[0].relative_path, Path("."))
        self.assertEqual(
            [finding.rule_id for finding in invalid],
            ["invalid-artifact-signature", "unsigned-binary"],
        )
        self.assertEqual(invalid[0].severity, "error")
        self.assertEqual(
            [finding.rule_id for finding in untrusted],
            ["untrusted-artifact-signature", "unsigned-binary"],
        )
        self.assertEqual(
            untrusted[0].message,
            "Release artifact is signed, but the signer is not trusted.",
        )
        self.assertEqual(
            [finding.rule_id for finding in unsupported], ["unsigned-binary"]
        )

    def test_artifact_signature_baseline_transitions(self) -> None:
        """Treat artifact signature status changes as semantic finding changes."""
        engine = LintEngine(LintConfiguration().rules())
        unsigned = ReleaseArtifact(
            Path("unsigned.msi"), signature=ArtifactSignature("unsigned")
        )
        untrusted = ReleaseArtifact(
            Path("untrusted.msi"), signature=ArtifactSignature("untrusted")
        )
        valid = ReleaseArtifact(
            Path("valid.msi"), signature=ArtifactSignature("valid")
        )

        became_untrusted = compare_findings(
            engine.run(unsigned), engine.run(untrusted)
        )
        became_valid = compare_findings(engine.run(untrusted), engine.run(valid))

        self.assertEqual(
            [finding.rule_id for finding in became_untrusted.new],
            ["untrusted-artifact-signature"],
        )
        self.assertEqual(
            [finding.rule_id for finding in became_untrusted.resolved],
            ["unsigned-artifact"],
        )
        self.assertEqual(became_valid.new, [])
        self.assertEqual(
            [finding.rule_id for finding in became_valid.resolved],
            ["untrusted-artifact-signature"],
        )

    def test_installation_scope_rule_reports_each_contradiction(self) -> None:
        """Report specific scope conflicts with warning severity by default."""
        artifact = ReleaseArtifact(
            Path("release.msi"),
            installation_scope=InstallationScope(
                "ambiguous",
                (
                    InstallationScopeConflict(
                        "component:App:fixed-per-machine:registry-entry:MachineKey",
                        "Component 'App' writes to HKLM.",
                    ),
                    InstallationScopeConflict(
                        "component:Data:fixed-per-user:directory:AppDataFolder",
                        "Component 'Data' uses AppDataFolder.",
                    ),
                ),
            ),
        )

        findings = InconsistentInstallationScopeRule().check(artifact)

        self.assertEqual(len(findings), 2)
        self.assertTrue(all(finding.rule_id == "inconsistent-installation-scope" for finding in findings))
        self.assertTrue(all(finding.severity == "warning" for finding in findings))
        self.assertEqual(
            [finding.message for finding in findings],
            [conflict.message for conflict in artifact.installation_scope.conflicts],
        )
        self.assertEqual(
            InconsistentInstallationScopeRule().check(ReleaseArtifact(Path("directory"))),
            [],
        )


if __name__ == "__main__":
    unittest.main()
