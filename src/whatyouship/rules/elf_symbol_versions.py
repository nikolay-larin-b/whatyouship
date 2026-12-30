# Copyright (c) 2026 Nikolay Larin
# SPDX-License-Identifier: MIT

"""Enforce configured restrictions on ELF symbol version requirements."""

import json
from dataclasses import dataclass

from whatyouship.model import Finding, ReleaseArtifact, Severity, SymbolVersionRequirement
from whatyouship.symbol_versions import NumericVersion, symbol_version


@dataclass(frozen=True)
class ElfSymbolVersionsRule:
    """Check individual ELF declarations against the project's ABI policy.

    :param maximum: Inclusive numeric limits by namespace.
    :param forbidden: Exact identifiers prohibited even for weak requirements.
    :param forbidden_namespaces: Namespaces prohibited regardless of suffix.
    :param severity: Severity of each reported violation.
    """

    maximum: tuple[tuple[str, NumericVersion], ...]
    forbidden: frozenset[str]
    forbidden_namespaces: frozenset[str]
    severity: Severity

    def _violation(self, item: SymbolVersionRequirement) -> tuple[str, str] | None:
        """Select the most specific applicable restriction.

        :param item: One declared requirement.
        :returns: Violation kind and explanation, or None when allowed.
        """
        if item.version in self.forbidden:
            return "forbidden", "is explicitly forbidden"
        if any(item.version.startswith(name + "_") for name in self.forbidden_namespaces):
            return "forbidden_namespace", "belongs to a forbidden namespace"
        if not item.weak:
            for name, limit in self.maximum:
                version = symbol_version(item.version, name)
                if version is not None and version > limit:
                    return "maximum", f"exceeds the configured maximum {name}_{limit}"
        return None

    def check(self, artifact: ReleaseArtifact) -> list[Finding]:
        """Report each violating requirement once per ELF file.

        :param artifact: Inspected release.
        :returns: Findings in first declaration order.
        """
        findings = []
        for file in artifact.files:
            if file.binary is None or file.binary.format != "ELF":
                continue
            for item in dict.fromkeys(file.binary.symbol_version_requirements):
                violation = self._violation(item)
                if violation is None:
                    continue
                kind, explanation = violation
                marker = " (weak)" if item.weak else ""
                findings.append(Finding(
                    rule_id="elf-symbol-versions",
                    severity=self.severity,
                    relative_path=file.relative_path,
                    identity=json.dumps([kind, item.library, item.version, item.weak]),
                    message=(
                        f"ELF symbol version {item.version} from {item.library}{marker} "
                        f"{explanation}."
                    ),
                ))
        return findings
