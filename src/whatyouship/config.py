# Copyright (c) 2026 Nikolay Larin
# SPDX-License-Identifier: MIT

"""Load and validate lint rule settings from an explicit TOML file."""

import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import cast

from whatyouship.lint import LintRule
from whatyouship.model import Severity
from whatyouship.rules import RULE_IDS
from whatyouship.suppressions import IgnoreSettings
from whatyouship.rules.build_artifacts import DEFAULT_EXTENSIONS, BuildArtifactRule
from whatyouship.rules.debug_entitlement import DebugEntitlementRule
from whatyouship.rules.elf_symbol_versions import ElfSymbolVersionsRule
from whatyouship.rules.incompatible_binary_architecture import (
    IncompatibleBinaryArchitectureRule,
)
from whatyouship.rules.inconsistent_installation_scope import InconsistentInstallationScopeRule
from whatyouship.rules.invalid_app_bundle import InvalidAppBundleRule
from whatyouship.rules.invalid_app_bundle_signature import InvalidAppBundleSignatureRule
from whatyouship.rules.invalid_artifact_signature import InvalidArtifactSignatureRule
from whatyouship.rules.invalid_binary_signature import InvalidBinarySignatureRule
from whatyouship.rules.missing_license_agreement import MissingLicenseAgreementRule
from whatyouship.rules.runtime_search_paths import (
    AbsoluteRuntimeSearchPathRule,
    DeveloperRuntimeSearchPathRule,
)
from whatyouship.rules.untrusted_artifact_signature import UntrustedArtifactSignatureRule
from whatyouship.rules.untrusted_app_bundle_signature import UntrustedAppBundleSignatureRule
from whatyouship.rules.untrusted_binary_signature import UntrustedBinarySignatureRule
from whatyouship.rules.unsigned_artifact import UnsignedArtifactRule
from whatyouship.rules.unsigned_app_bundle import UnsignedAppBundleRule
from whatyouship.rules.unsigned_binary import UnsignedBinaryRule
from whatyouship.symbol_versions import NumericVersion, parse_numeric_version


@dataclass(frozen=True)
class ElfSymbolVersionsSettings:
    """Configure ELF symbol version restrictions without built-in ABI limits.

    :param enabled: Whether to enforce configured restrictions.
    :param severity: Severity assigned to violations.
    :param maximum: Mapping or tuple of namespace and inclusive decimal limit
        pairs. Stored as a sorted tuple of string pairs.
    :param forbidden: Exact version identifiers to prohibit.
    :param forbidden_namespaces: Namespace prefixes without the separator.
    :raises ValueError: If a restriction or common setting is invalid.
    """

    enabled: bool = True
    severity: Severity = "warning"
    maximum: dict[str, str] | tuple[tuple[str, str], ...] = ()
    forbidden: frozenset[str] = frozenset()
    forbidden_namespaces: frozenset[str] = frozenset()
    _limits: tuple[tuple[str, NumericVersion], ...] = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        """Validate and freeze the policy supplied through Python or TOML.

        :raises ValueError: If any setting is invalid.
        """
        if not isinstance(self.enabled, bool) or self.severity not in ("warning", "error"):
            raise ValueError("Invalid enabled or severity for rule 'elf-symbol-versions'")
        for key in ("forbidden", "forbidden_namespaces"):
            values = getattr(self, key)
            if not isinstance(values, (list, tuple, set, frozenset)) or any(
                not isinstance(value, str) or not value.strip() for value in values
            ):
                raise ValueError(f"Rule 'elf-symbol-versions' {key} must list non-empty strings")
            object.__setattr__(self, key, frozenset(values))
        pairs = self.maximum
        if isinstance(pairs, Mapping):
            pairs = tuple(pairs.items())
        if not isinstance(pairs, tuple):
            raise ValueError("Rule 'elf-symbol-versions' maximum must be a table")
        limits = {}
        for pair in pairs:
            if not isinstance(pair, tuple) or len(pair) != 2:
                raise ValueError("Expected a namespace and limit for 'elf-symbol-versions'")
            name, value = pair
            limit = parse_numeric_version(value) if isinstance(value, str) else None
            if not isinstance(name, str) or not name.strip() or limit is None:
                raise ValueError(
                    f"Invalid 'elf-symbol-versions' maximum for {name!r}: "
                    "expected a non-empty namespace and a dotted decimal string"
                )
            if name in limits:
                raise ValueError(f"Duplicate 'elf-symbol-versions' maximum for {name!r}")
            limits[name] = limit
        object.__setattr__(self, "maximum", tuple(sorted(pairs)))
        object.__setattr__(self, "_limits", tuple(limits.items()))


@dataclass(frozen=True)
class BuildArtifactSettings:
    """Configure the build artifact extension rule.

    :param enabled: Whether to run the rule.
    :param severity: Severity assigned to its findings.
    :param extensions: File extensions reported by the rule.
    """

    enabled: bool = True
    severity: Severity = "warning"
    extensions: frozenset[str] = DEFAULT_EXTENSIONS


@dataclass(frozen=True)
class UnsignedBinarySettings:
    """Configure the unsigned binary rule.

    :param enabled: Whether to run the rule.
    :param severity: Severity assigned to its findings.
    """

    enabled: bool = True
    severity: Severity = "warning"


@dataclass(frozen=True)
class AppBundleSettings:
    """Configure the invalid application bundle rule.

    :param enabled: Whether to run the rule.
    :param severity: Severity assigned to its findings.
    """

    enabled: bool = True
    severity: Severity = "error"


@dataclass(frozen=True)
class DebugEntitlementSettings:
    """Configure the debug entitlement rule.

    :param enabled: Whether to run the rule.
    :param severity: Severity assigned to its findings.
    """

    enabled: bool = True
    severity: Severity = "error"


@dataclass(frozen=True)
class RuntimeSearchPathSettings:
    """Configure a runtime search path rule.

    :param enabled: Whether to run the rule.
    :param severity: Severity assigned to its findings.
    """

    enabled: bool = True
    severity: Severity = "warning"


@dataclass(frozen=True)
class ArtifactSignatureRuleSettings:
    """Configure an artifact or application signature rule.

    :param enabled: Whether to run the rule.
    :param severity: Severity assigned to its findings.
    """

    enabled: bool = True
    severity: Severity = "warning"


@dataclass(frozen=True)
class InstallationScopeSettings:
    """Configure the installation scope consistency rule.

    :param enabled: Whether to run the rule.
    :param severity: Severity assigned to its findings.
    """

    enabled: bool = True
    severity: Severity = "warning"


@dataclass(frozen=True)
class LicenseAgreementSettings:
    """Configure the missing license agreement rule.

    :param enabled: Whether to run the rule.
    :param severity: Severity assigned to its findings.
    """

    enabled: bool = True
    severity: Severity = "error"


@dataclass(frozen=True)
class LintConfiguration:
    """Collect settings for the available lint rules.

    :param build_artifacts: Build artifact extension rule settings.
    :param app_bundle: Invalid application bundle rule settings.
    :param unsigned_app_bundle: Unsigned application bundle settings.
    :param untrusted_app_bundle_signature: Untrusted bundle signature settings.
    :param invalid_app_bundle_signature: Invalid bundle signature settings.
    :param incompatible_binary_architecture: Incompatible dependency architecture
        settings.
    :param debug_entitlement: Debug entitlement rule settings.
    :param developer_runtime_search_path: Developer search path rule settings.
    :param absolute_runtime_search_path: Absolute search path rule settings.
    :param unsigned_binary: Unsigned binary rule settings.
    :param untrusted_binary_signature: Untrusted binary signature settings.
    :param invalid_binary_signature: Invalid binary signature rule settings.
    :param unsigned_artifact: Unsigned release artifact rule settings.
    :param untrusted_artifact_signature: Untrusted artifact signature settings.
    :param invalid_artifact_signature: Invalid artifact signature rule settings.
    :param installation_scope: Installation scope rule settings.
    :param license_agreement: Missing license agreement rule settings.
    :param ignore: Ordered, targeted exceptions applied after lint rules run.
    :param elf_symbol_versions: ELF symbol version restrictions.
    """

    build_artifacts: BuildArtifactSettings = field(default_factory=BuildArtifactSettings)
    app_bundle: AppBundleSettings = field(default_factory=AppBundleSettings)
    unsigned_app_bundle: ArtifactSignatureRuleSettings = field(
        default_factory=ArtifactSignatureRuleSettings
    )
    untrusted_app_bundle_signature: ArtifactSignatureRuleSettings = field(
        default_factory=ArtifactSignatureRuleSettings
    )
    invalid_app_bundle_signature: ArtifactSignatureRuleSettings = field(
        default_factory=lambda: ArtifactSignatureRuleSettings(severity="error")
    )
    incompatible_binary_architecture: ArtifactSignatureRuleSettings = field(
        default_factory=lambda: ArtifactSignatureRuleSettings(severity="error")
    )
    debug_entitlement: DebugEntitlementSettings = field(
        default_factory=DebugEntitlementSettings
    )
    developer_runtime_search_path: RuntimeSearchPathSettings = field(
        default_factory=lambda: RuntimeSearchPathSettings(severity="error")
    )
    absolute_runtime_search_path: RuntimeSearchPathSettings = field(
        default_factory=RuntimeSearchPathSettings
    )
    unsigned_binary: UnsignedBinarySettings = field(default_factory=UnsignedBinarySettings)
    untrusted_binary_signature: ArtifactSignatureRuleSettings = field(
        default_factory=ArtifactSignatureRuleSettings
    )
    invalid_binary_signature: ArtifactSignatureRuleSettings = field(
        default_factory=lambda: ArtifactSignatureRuleSettings(severity="error")
    )
    unsigned_artifact: ArtifactSignatureRuleSettings = field(
        default_factory=ArtifactSignatureRuleSettings
    )
    untrusted_artifact_signature: ArtifactSignatureRuleSettings = field(
        default_factory=ArtifactSignatureRuleSettings
    )
    invalid_artifact_signature: ArtifactSignatureRuleSettings = field(
        default_factory=lambda: ArtifactSignatureRuleSettings(severity="error")
    )
    installation_scope: InstallationScopeSettings = field(
        default_factory=InstallationScopeSettings
    )
    license_agreement: LicenseAgreementSettings = field(
        default_factory=LicenseAgreementSettings
    )
    ignore: tuple[IgnoreSettings, ...] = ()
    elf_symbol_versions: ElfSymbolVersionsSettings = field(default_factory=ElfSymbolVersionsSettings)

    def rules(self) -> list[LintRule]:
        """Create the enabled lint rules in their usual order.

        :returns: Configured rules for a lint engine.
        """
        rules: list[LintRule] = []
        if self.build_artifacts.enabled:
            rules.append(
                BuildArtifactRule(
                    extensions=self.build_artifacts.extensions,
                    severity=self.build_artifacts.severity,
                )
            )
        if self.app_bundle.enabled:
            rules.append(
                InvalidAppBundleRule(severity=self.app_bundle.severity)
            )
        if self.unsigned_app_bundle.enabled:
            rules.append(UnsignedAppBundleRule(
                severity=self.unsigned_app_bundle.severity
            ))
        if self.untrusted_app_bundle_signature.enabled:
            rules.append(UntrustedAppBundleSignatureRule(
                severity=self.untrusted_app_bundle_signature.severity
            ))
        if self.invalid_app_bundle_signature.enabled:
            rules.append(InvalidAppBundleSignatureRule(
                severity=self.invalid_app_bundle_signature.severity
            ))
        if self.incompatible_binary_architecture.enabled:
            rules.append(IncompatibleBinaryArchitectureRule(
                severity=self.incompatible_binary_architecture.severity
            ))
        if self.debug_entitlement.enabled:
            rules.append(DebugEntitlementRule(
                severity=self.debug_entitlement.severity
            ))
        if self.developer_runtime_search_path.enabled:
            rules.append(DeveloperRuntimeSearchPathRule(
                severity=self.developer_runtime_search_path.severity
            ))
        if self.absolute_runtime_search_path.enabled:
            rules.append(AbsoluteRuntimeSearchPathRule(
                severity=self.absolute_runtime_search_path.severity
            ))
        if self.unsigned_binary.enabled:
            rules.append(UnsignedBinaryRule(severity=self.unsigned_binary.severity))
        if self.untrusted_binary_signature.enabled:
            rules.append(UntrustedBinarySignatureRule(
                severity=self.untrusted_binary_signature.severity
            ))
        if self.invalid_binary_signature.enabled:
            rules.append(InvalidBinarySignatureRule(
                severity=self.invalid_binary_signature.severity
            ))
        if self.unsigned_artifact.enabled:
            rules.append(UnsignedArtifactRule(severity=self.unsigned_artifact.severity))
        if self.untrusted_artifact_signature.enabled:
            rules.append(
                UntrustedArtifactSignatureRule(
                    severity=self.untrusted_artifact_signature.severity
                )
            )
        if self.invalid_artifact_signature.enabled:
            rules.append(
                InvalidArtifactSignatureRule(
                    severity=self.invalid_artifact_signature.severity
                )
            )
        if self.installation_scope.enabled:
            rules.append(
                InconsistentInstallationScopeRule(
                    severity=self.installation_scope.severity
                )
            )
        if self.license_agreement.enabled:
            rules.append(
                MissingLicenseAgreementRule(
                    severity=self.license_agreement.severity
                )
            )
        versions = self.elf_symbol_versions
        if versions.enabled and (
            versions.maximum or versions.forbidden or versions.forbidden_namespaces
        ):
            rules.append(ElfSymbolVersionsRule(
                versions._limits, versions.forbidden,
                versions.forbidden_namespaces, versions.severity,
            ))
        return rules


def _validate_keys(values: dict[str, object], allowed: set[str], location: str) -> None:
    """Reject unsupported keys in a configuration table.

    :param values: Table contents to validate.
    :param allowed: Supported keys in the table.
    :param location: Table name for an error message.
    :raises ValueError: If the table contains an unsupported key.
    """
    unknown = set(values) - allowed
    if unknown:
        raise ValueError(f"Unknown setting in {location}: {', '.join(sorted(unknown))}")


def _rule_settings(
    rule_id: str, values: object, allowed: set[str], default_severity: Severity = "warning"
) -> tuple[bool, Severity, dict[str, object]]:
    """Validate common rule settings and return the rule table.

    :param rule_id: ID of the rule being configured.
    :param values: Parsed TOML table for the rule.
    :param allowed: Supported keys for the rule.
    :param default_severity: Severity used when no value is configured.
    :returns: Enabled state, severity, and validated table.
    :raises ValueError: If the table or a setting is invalid.
    """
    if not isinstance(values, dict):
        raise ValueError(f"Rule '{rule_id}' must be a TOML table")
    _validate_keys(values, allowed, f"rule '{rule_id}'")
    enabled = values.get("enabled", True)
    if not isinstance(enabled, bool):
        raise ValueError(f"Rule '{rule_id}' enabled must be a boolean")
    severity = values.get("severity", default_severity)
    if severity not in ("warning", "error"):
        raise ValueError(f"Invalid severity for rule '{rule_id}': {severity!r}")
    return enabled, cast(Severity, severity), values


def _extensions(values: object) -> frozenset[str]:
    """Validate and normalize configured file extensions.

    :param values: Parsed extension list.
    :returns: Lowercase file extensions.
    :raises ValueError: If the setting is not a list of extensions.
    """
    if not isinstance(values, list) or any(
        not isinstance(value, str)
        or len(value) < 2
        or not value.startswith(".")
        or "." in value[1:]
        or any(character.isspace() or character in "/\\" for character in value)
        for value in values
    ):
        raise ValueError(
            "Rule 'build-artifact-extension' extensions must be a list of file extensions"
        )
    return frozenset(value.lower() for value in values)


def _ignore_settings(values: object) -> tuple[IgnoreSettings, ...]:
    """Validate explicit exception tables from a TOML configuration.

    :param values: Parsed root ``ignore`` array.
    :returns: Validated exceptions in configuration order.
    :raises ValueError: If the array, a table, or its settings are invalid.
    """
    if not isinstance(values, list):
        raise ValueError("Configuration 'ignore' must be an array of TOML tables")
    settings = []
    for index, value in enumerate(values):
        location = f"ignore[{index}]"
        if not isinstance(value, dict):
            raise ValueError(f"{location} must be a TOML table")
        _validate_keys(value, {"rule", "path", "reason"}, location)
        if "rule" not in value or "path" not in value:
            raise ValueError(f"{location} requires 'rule' and 'path'")
        settings.append(IgnoreSettings(value["rule"], value["path"], value.get("reason")))
    return tuple(settings)


def load_config(path: Path) -> LintConfiguration:
    """Read and validate a TOML lint configuration file.

    :param path: Explicit configuration file path.
    :returns: Settings for the available lint rules.
    :raises FileNotFoundError: If the configuration file does not exist.
    :raises ValueError: If the TOML or its settings are invalid.
    """
    try:
        with path.open("rb") as stream:
            data = tomllib.load(stream)
    except FileNotFoundError as error:
        raise FileNotFoundError(f"Configuration file does not exist: {path}") from error
    except (tomllib.TOMLDecodeError, UnicodeError) as error:
        raise ValueError(f"Invalid TOML in configuration file '{path}': {error}") from error

    _validate_keys(data, {"rules", "ignore"}, "configuration")
    ignores = _ignore_settings(data.get("ignore", []))
    rules = data.get("rules", {})
    if not isinstance(rules, dict):
        raise ValueError("Configuration 'rules' must be a TOML table")
    unknown_rules = set(rules) - RULE_IDS
    if unknown_rules:
        raise ValueError(f"Unknown rule ID: {', '.join(sorted(unknown_rules))}")

    build_enabled, build_severity, build_values = _rule_settings(
        "build-artifact-extension",
        rules.get("build-artifact-extension", {}),
        {"enabled", "severity", "extensions"},
    )
    bundle_enabled, bundle_severity, _ = _rule_settings(
        "invalid-app-bundle",
        rules.get("invalid-app-bundle", {}),
        {"enabled", "severity"},
        "error",
    )
    unsigned_bundle_enabled, unsigned_bundle_severity, _ = _rule_settings(
        "unsigned-app-bundle",
        rules.get("unsigned-app-bundle", {}),
        {"enabled", "severity"},
    )
    untrusted_bundle_enabled, untrusted_bundle_severity, _ = _rule_settings(
        "untrusted-app-bundle-signature",
        rules.get("untrusted-app-bundle-signature", {}),
        {"enabled", "severity"},
    )
    invalid_bundle_enabled, invalid_bundle_severity, _ = _rule_settings(
        "invalid-app-bundle-signature",
        rules.get("invalid-app-bundle-signature", {}),
        {"enabled", "severity"},
        "error",
    )
    debug_enabled, debug_severity, _ = _rule_settings(
        "debug-entitlement",
        rules.get("debug-entitlement", {}),
        {"enabled", "severity"},
        "error",
    )
    architecture_enabled, architecture_severity, _ = _rule_settings(
        "incompatible-binary-architecture",
        rules.get("incompatible-binary-architecture", {}),
        {"enabled", "severity"},
        "error",
    )
    developer_path_enabled, developer_path_severity, _ = _rule_settings(
        "developer-runtime-search-path",
        rules.get("developer-runtime-search-path", {}),
        {"enabled", "severity"},
        "error",
    )
    absolute_path_enabled, absolute_path_severity, _ = _rule_settings(
        "absolute-runtime-search-path",
        rules.get("absolute-runtime-search-path", {}),
        {"enabled", "severity"},
    )
    unsigned_enabled, unsigned_severity, _ = _rule_settings(
        "unsigned-binary",
        rules.get("unsigned-binary", {}),
        {"enabled", "severity"},
    )
    untrusted_binary_enabled, untrusted_binary_severity, _ = _rule_settings(
        "untrusted-binary-signature",
        rules.get("untrusted-binary-signature", {}),
        {"enabled", "severity"},
    )
    invalid_binary_enabled, invalid_binary_severity, _ = _rule_settings(
        "invalid-binary-signature",
        rules.get("invalid-binary-signature", {}),
        {"enabled", "severity"},
        "error",
    )
    artifact_enabled, artifact_severity, _ = _rule_settings(
        "unsigned-artifact", rules.get("unsigned-artifact", {}),
        {"enabled", "severity"},
    )
    untrusted_enabled, untrusted_severity, _ = _rule_settings(
        "untrusted-artifact-signature",
        rules.get("untrusted-artifact-signature", {}),
        {"enabled", "severity"},
    )
    invalid_enabled, invalid_severity, _ = _rule_settings(
        "invalid-artifact-signature", rules.get("invalid-artifact-signature", {}),
        {"enabled", "severity"}, "error",
    )
    scope_enabled, scope_severity, _ = _rule_settings(
        "inconsistent-installation-scope",
        rules.get("inconsistent-installation-scope", {}),
        {"enabled", "severity"},
    )
    license_enabled, license_severity, _ = _rule_settings(
        "missing-license-agreement",
        rules.get("missing-license-agreement", {}),
        {"enabled", "severity"},
        "error",
    )
    extensions = (
        _extensions(build_values["extensions"])
        if "extensions" in build_values
        else DEFAULT_EXTENSIONS
    )
    enabled, severity, versions = _rule_settings(
        "elf-symbol-versions", rules.get("elf-symbol-versions", {}),
        {"enabled", "severity", "maximum", "forbidden", "forbidden_namespaces"},
    )
    return LintConfiguration(
        ignore=ignores,
        elf_symbol_versions=ElfSymbolVersionsSettings(
            enabled=enabled,
            severity=severity,
            maximum=versions.get("maximum", {}),
            forbidden=versions.get("forbidden", []),
            forbidden_namespaces=versions.get("forbidden_namespaces", []),
        ),
        build_artifacts=BuildArtifactSettings(build_enabled, build_severity, extensions),
        app_bundle=AppBundleSettings(bundle_enabled, bundle_severity),
        unsigned_app_bundle=ArtifactSignatureRuleSettings(
            unsigned_bundle_enabled, unsigned_bundle_severity
        ),
        untrusted_app_bundle_signature=ArtifactSignatureRuleSettings(
            untrusted_bundle_enabled, untrusted_bundle_severity
        ),
        invalid_app_bundle_signature=ArtifactSignatureRuleSettings(
            invalid_bundle_enabled, invalid_bundle_severity
        ),
        incompatible_binary_architecture=ArtifactSignatureRuleSettings(
            architecture_enabled, architecture_severity
        ),
        debug_entitlement=DebugEntitlementSettings(
            debug_enabled, debug_severity
        ),
        developer_runtime_search_path=RuntimeSearchPathSettings(
            developer_path_enabled, developer_path_severity
        ),
        absolute_runtime_search_path=RuntimeSearchPathSettings(
            absolute_path_enabled, absolute_path_severity
        ),
        unsigned_binary=UnsignedBinarySettings(unsigned_enabled, unsigned_severity),
        untrusted_binary_signature=ArtifactSignatureRuleSettings(
            untrusted_binary_enabled, untrusted_binary_severity
        ),
        invalid_binary_signature=ArtifactSignatureRuleSettings(
            invalid_binary_enabled, invalid_binary_severity
        ),
        unsigned_artifact=ArtifactSignatureRuleSettings(
            artifact_enabled, artifact_severity
        ),
        untrusted_artifact_signature=ArtifactSignatureRuleSettings(
            untrusted_enabled, untrusted_severity
        ),
        invalid_artifact_signature=ArtifactSignatureRuleSettings(
            invalid_enabled, invalid_severity
        ),
        installation_scope=InstallationScopeSettings(scope_enabled, scope_severity),
        license_agreement=LicenseAgreementSettings(
            license_enabled, license_severity
        ),
    )
