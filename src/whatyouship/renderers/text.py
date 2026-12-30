# Copyright (c) 2026 Nikolay Larin
# SPDX-License-Identifier: MIT

"""Render human-readable release reports."""

from pathlib import Path

from whatyouship.model import Finding, ReleaseArtifact
from whatyouship.report import CompareReport, InspectReport, LintReport, Report


def _finding_line(finding: Finding) -> str:
    """Format one lint finding.

    :param finding: Finding to display.
    :returns: Existing pipe-separated finding line.
    """
    return (
        f"{finding.rule_id} | {finding.severity} | "
        f"{finding.relative_path.as_posix()} | {finding.message}"
    )


def _binary_diagnostic_lines(
    heading: str,
    artifact: ReleaseArtifact,
) -> list[str]:
    """Format a non-empty binary analysis diagnostic section.

    :param heading: Section heading.
    :param artifact: Artifact whose diagnostics should be displayed.
    :returns: Section lines, or an empty list when there are no diagnostics.
    """
    if not artifact.binary_diagnostics:
        return []
    return [
        "",
        heading,
        *(
            f"  {diagnostic.relative_path.as_posix()} | "
            f"{diagnostic.format} | {diagnostic.reason}"
            for diagnostic in artifact.binary_diagnostics
        ),
    ]


def _render_compare(report: CompareReport) -> str:
    """Render comparison counts and visible differences.

    :param report: Structured comparison result.
    :returns: Human-readable comparison text.
    """
    comparison = report.comparison
    lines = [
        f"Old: {report.old_artifact.source_path}",
        f"New: {report.new_artifact.source_path}",
    ]
    for label, artifact in (
        ("Old", report.old_artifact),
        ("New", report.new_artifact),
    ):
        if artifact.signature.verification_issue is not None:
            lines.append(
                f"{label} artifact signature verification issue: "
                f"{artifact.signature.verification_issue}"
            )
        lines.extend(_binary_diagnostic_lines(
            f"{label} binary analysis diagnostics:", artifact
        ))
    if (
        report.old_artifact.binary_diagnostics
        or report.new_artifact.binary_diagnostics
    ):
        lines.append("")
    lines.extend((
        f"Added: {len(comparison.added)}",
        f"Removed: {len(comparison.removed)}",
        f"Changed: {len(comparison.changed)}",
        f"Unchanged: {len(comparison.unchanged)}",
        f"Semantic differences: {len(comparison.semantic_differences)}",
    ))
    for label, paths in (
        ("Added", comparison.added),
        ("Removed", comparison.removed),
        ("Changed", comparison.changed),
    ):
        if paths:
            lines.extend(["", f"{label} files:"])
            lines.extend(f"  {path.as_posix()}" for path in paths)
    if comparison.semantic_differences:
        lines.extend(["", "Semantic differences:"])
        for difference in comparison.semantic_differences:
            warning = (
                " [POTENTIALLY DANGEROUS: signed -> unsigned]"
                if difference.potentially_dangerous else ""
            )
            if difference.warning_message is not None:
                warning += f" [WARNING: {difference.warning_message}]"
            location = (
                "" if difference.relative_path == Path(".")
                else f"{difference.relative_path.as_posix()} | "
            )
            lines.append(
                f"  {location}{difference.field}: "
                f"{difference.old_value} -> {difference.new_value}{warning}"
            )
    return "\n".join(lines) + "\n"


def _render_inspect(report: InspectReport) -> str:
    """Render artifact metadata and its files.

    :param report: Structured inspection result.
    :returns: Human-readable inspection text.
    """
    artifact = report.artifact
    lines = [
        f"Source: {artifact.source_path}",
        f"Files: {len(artifact.files)}",
        f"Total size: {sum(file.size_bytes for file in artifact.files)} bytes",
        "Artifact signature:",
        f"  Status: {artifact.signature.status}",
    ]
    if artifact.signature.signer is not None:
        lines.append(f"  Signer: {artifact.signature.signer}")
    if artifact.signature.timestamp is not None:
        lines.append(f"  Timestamp: {artifact.signature.timestamp.isoformat()}")
    if artifact.signature.team_id is not None:
        lines.append(f"  Team ID: {artifact.signature.team_id}")
    if artifact.signature.notarization_ticket is not None:
        state = "present" if artifact.signature.notarization_ticket else "absent"
        lines.append(f"  Stapled notarization ticket: {state}")
    if artifact.signature.verification_issue is not None:
        lines.append(
            f"  Verification issue: {artifact.signature.verification_issue}"
        )
    if artifact.installation_scope is not None:
        lines.append(f"Installation scope: {artifact.installation_scope.kind}")
    if artifact.license_agreement_present is not None:
        state = "present" if artifact.license_agreement_present else "absent"
        lines.append(f"Embedded license agreement: {state}")
    if artifact.bundles:
        lines.extend(["", "Application bundles:"])
        for bundle in artifact.bundles:
            lines.append(f"  {bundle.relative_path.as_posix()}")
            fields = (
                ("Identifier", bundle.identifier),
                ("Name", bundle.name),
                ("Version", bundle.short_version),
                ("Build version", bundle.bundle_version),
                ("Executable", bundle.executable),
                (
                    "Executable path",
                    bundle.executable_path.as_posix()
                    if bundle.executable_path is not None else None,
                ),
                ("Minimum system version", bundle.minimum_system_version),
                ("Package type", bundle.package_type),
            )
            lines.extend(
                f"    {label}: {value}"
                for label, value in fields
                if value is not None
            )
            lines.append(f"    Signature status: {bundle.signature.status}")
            if bundle.signature.signer is not None:
                lines.append(f"    Signature signer: {bundle.signature.signer}")
            if bundle.signature.timestamp is not None:
                lines.append(
                    "    Signature timestamp: "
                    f"{bundle.signature.timestamp.isoformat()}"
                )
            if bundle.signature.team_id is not None:
                lines.append(f"    Signature Team ID: {bundle.signature.team_id}")
            if bundle.signature.verification_issue is not None:
                lines.append(
                    "    Signature verification issue: "
                    f"{bundle.signature.verification_issue}"
                )
            lines.extend(f"    Issue: {issue.message}" for issue in bundle.issues)
    if artifact.symbolic_links:
        lines.extend(["", "Symbolic links:"])
        for link in artifact.symbolic_links:
            scope = " | external" if link.external else ""
            lines.append(
                f"  {link.relative_path.as_posix()} -> {link.target}{scope}"
            )
    lines.extend(_binary_diagnostic_lines(
        "Binary analysis diagnostics:", artifact
    ))
    lines.extend(["", "Relative path | Size (bytes) | SHA-256"])
    for file in artifact.files:
        lines.append(
            f"{file.relative_path.as_posix()} | {file.size_bytes} | "
            f"{file.sha256}"
        )
        if file.posix_mode is not None:
            lines.append(f"  POSIX mode: {file.posix_mode:04o}")
        if file.binary is not None:
            details = [file.binary.kind, f"Architecture: {file.binary.architecture}"]
            if file.binary.file_version is not None:
                details.append(f"File version: {file.binary.file_version}")
            if file.binary.product_version is not None:
                details.append(f"Product version: {file.binary.product_version}")
            if file.binary.minimum_os_version is not None:
                details.append(
                    f"Minimum OS version: {file.binary.minimum_os_version}"
                )
            lines.append("  Binary: " + " | ".join(details))
            for dependency in file.binary.dependencies:
                requirement = "required" if dependency.required else "weak"
                lines.append(
                    f"  Dependency: {dependency.path} | {requirement}"
                )
            for item in file.binary.symbol_version_requirements:
                marker = " | weak" if item.weak else ""
                lines.append(f"  Symbol version: {item.library} | {item.version}{marker}")
            lines.extend(
                f"  {'RPATH' if file.binary.format == 'ELF' else 'Runtime search path'}: {path}"
                for path in file.binary.runtime_search_paths
            )
            lines.extend(f"  RUNPATH: {path}" for path in file.binary.runtime_run_paths)
            if file.binary.interpreter is not None:
                lines.append(f"  Interpreter: {file.binary.interpreter}")
            if file.binary.library_name is not None:
                lines.append(f"  Library name: {file.binary.library_name}")
            if file.binary.signature is not None:
                signature = file.binary.signature
                if signature.present is None:
                    details = ["unknown"]
                    if signature.signature_type is not None:
                        details.append(f"Type: {signature.signature_type}")
                    lines.append("  Signature: " + " | ".join(details))
                elif not signature.present:
                    details = ["absent"]
                    if signature.signature_type is not None:
                        details.append(f"Type: {signature.signature_type}")
                    lines.append("  Signature: " + " | ".join(details))
                else:
                    validity = (
                        "unknown" if signature.valid is None else
                        "valid" if signature.valid else "invalid"
                    )
                    details = [validity]
                    if signature.signature_type is not None:
                        details.append(f"Type: {signature.signature_type}")
                    if signature.signer is not None:
                        details.append(f"Signer: {signature.signer}")
                    if signature.trusted is not None:
                        details.append(
                            f"Trust: {'trusted' if signature.trusted else 'untrusted'}"
                        )
                    if signature.timestamp is not None:
                        details.append(
                            f"Timestamp: {'present' if signature.timestamp else 'absent'}"
                        )
                    if signature.team_id is not None:
                        details.append(f"Team ID: {signature.team_id}")
                    lines.append("  Signature: " + " | ".join(details))
                if signature.hardened_runtime is not None:
                    state = "enabled" if signature.hardened_runtime else "disabled"
                    lines.append(f"  Hardened Runtime: {state}")
                lines.extend(
                    f"  Entitlement: {entitlement.key} = {entitlement.value}"
                    for entitlement in signature.entitlements
                )
    return "\n".join(lines) + "\n"


def _render_lint(report: LintReport) -> str:
    """Render findings using the existing console layout.

    :param report: Structured lint result.
    :returns: Human-readable lint text.
    """
    notices = []
    if report.suppressed_findings:
        notices.append(f"Suppressed findings: {len(report.suppressed_findings)}")
    if report.baseline_suppressed_findings:
        notices.append(
            f"Baseline suppressed findings: {len(report.baseline_suppressed_findings)}"
        )
    if report.artifact.signature.verification_issue is not None:
        notices.append(
            "Artifact signature verification issue: "
            f"{report.artifact.signature.verification_issue}"
        )
    if (
        report.baseline_artifact is not None
        and report.baseline_artifact.signature.verification_issue is not None
    ):
        notices.append(
            "Baseline artifact signature verification issue: "
            f"{report.baseline_artifact.signature.verification_issue}"
        )
    if report.artifact.binary_diagnostics:
        if notices:
            notices.append("")
        notices.extend(_binary_diagnostic_lines(
            "Binary analysis diagnostics:", report.artifact
        )[1:])
    if (
        report.baseline_artifact is not None
        and report.baseline_artifact.binary_diagnostics
    ):
        if notices:
            notices.append("")
        notices.extend(_binary_diagnostic_lines(
            "Baseline binary analysis diagnostics:",
            report.baseline_artifact,
        )[1:])
    prefix = "\n".join(notices) + "\n\n" if notices else ""
    comparison = report.baseline_comparison
    if comparison is None:
        findings = (
            "\n".join(_finding_line(finding) for finding in report.findings) + "\n"
            if report.findings else "No findings.\n"
        )
        return prefix + findings
    lines = [
        f"New: {len(comparison.new)}",
        f"Existing: {len(comparison.existing)}",
        f"Resolved: {len(comparison.resolved)}",
    ]
    if comparison.new:
        lines.extend(["", "New findings:"])
        lines.extend(_finding_line(finding) for finding in comparison.new)
    else:
        lines.append("No new findings.")
    if comparison.resolved:
        lines.extend(["", "Resolved findings:"])
        lines.extend(_finding_line(finding) for finding in comparison.resolved)
    return prefix + "\n".join(lines) + "\n"


def render_text(report: Report) -> str:
    """Render an inspect, lint, or compare report as console text.

    :param report: Structured report to render.
    :returns: Text matching the console output format.
    """
    if isinstance(report, InspectReport):
        return _render_inspect(report)
    if isinstance(report, LintReport):
        return _render_lint(report)
    return _render_compare(report)
