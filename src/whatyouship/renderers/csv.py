# Copyright (c) 2026 Nikolay Larin
# SPDX-License-Identifier: MIT

"""Render file and finding rows as CSV."""

import csv
import io
import json
from typing import Any

from whatyouship.model import Finding
from whatyouship.renderers.json import symbol_version_requirements_data
from whatyouship.report import CompareReport, InspectReport, LintReport, Report


INSPECT_COLUMNS = (
    "relative_path", "size_bytes", "sha256", "binary_format",
    "architecture", "binary_kind", "file_version", "product_version",
    "minimum_os_version", "dependencies", "runtime_search_paths",
    "signature_present", "signature_valid", "signature_trusted", "signature_signer",
    "signature_timestamp", "signature_team_id",
    "signature_type", "hardened_runtime", "entitlements",
    "runtime_run_paths", "interpreter", "library_name",
    "posix_mode", "symbol_version_requirements",
)
LINT_COLUMNS = ("category", "rule_id", "severity", "relative_path", "message")


def _boolean(value: bool | None) -> str:
    """Encode an optional boolean for a CSV cell.

    :param value: Boolean value or unavailable state.
    :returns: Lowercase boolean text or an empty cell.
    """
    return "" if value is None else str(value).lower()


def _write_finding(writer: Any, category: str, finding: Finding) -> None:
    """Write one finding in a stable CSV column order.

    :param writer: Standard library CSV writer.
    :param category: Current, baseline classification, or suppression category.
    :param finding: Finding to write.
    """
    writer.writerow((
        category, finding.rule_id, finding.severity,
        finding.relative_path.as_posix(), finding.message,
    ))


def render_csv(report: Report) -> str:
    """Render one row per artifact file or lint finding.

    :param report: Structured inspect or lint result.
    :returns: CSV text with a stable header.
    :raises ValueError: If comparison output is requested as CSV.
    """
    if isinstance(report, CompareReport):
        raise ValueError("CSV output is not supported for compare")
    stream = io.StringIO(newline="")
    writer = csv.writer(stream)
    if isinstance(report, InspectReport):
        writer.writerow(INSPECT_COLUMNS)
        for file in report.artifact.files:
            binary = file.binary
            signature = binary.signature if binary is not None else None
            writer.writerow((
                file.relative_path.as_posix(), file.size_bytes, file.sha256,
                binary.format if binary is not None else "",
                binary.architecture if binary is not None else "",
                binary.kind if binary is not None else "",
                binary.file_version if binary is not None else "",
                binary.product_version if binary is not None else "",
                binary.minimum_os_version if binary is not None else "",
                json.dumps([
                    {"path": dependency.path, "required": dependency.required}
                    for dependency in binary.dependencies
                ]) if binary is not None else "",
                json.dumps(list(binary.runtime_search_paths))
                if binary is not None else "",
                _boolean(signature.present) if signature is not None else "",
                _boolean(signature.valid) if signature is not None else "",
                _boolean(signature.trusted) if signature is not None else "",
                signature.signer if signature is not None else "",
                _boolean(signature.timestamp) if signature is not None else "",
                signature.team_id if signature is not None else "",
                signature.signature_type if signature is not None else "",
                _boolean(signature.hardened_runtime)
                if signature is not None else "",
                json.dumps([
                    {
                        "key": entitlement.key,
                        "value": json.loads(entitlement.value),
                    }
                    for entitlement in signature.entitlements
                ]) if signature is not None else "",
                json.dumps(list(binary.runtime_run_paths)) if binary is not None else "",
                binary.interpreter if binary is not None else "",
                binary.library_name if binary is not None else "",
                f"{file.posix_mode:04o}" if file.posix_mode is not None else "",
                json.dumps(symbol_version_requirements_data(binary)) if binary is not None else "",
            ))
    else:
        writer.writerow(LINT_COLUMNS)
        comparison = report.baseline_comparison
        if comparison is None:
            for finding in report.findings:
                _write_finding(writer, "current", finding)
        else:
            for category in ("new", "existing", "resolved"):
                for finding in getattr(comparison, category):
                    _write_finding(writer, category, finding)
        for suppressed in report.suppressed_findings:
            _write_finding(writer, "suppressed", suppressed.finding)
        for suppressed in report.baseline_suppressed_findings:
            _write_finding(writer, "baseline-suppressed", suppressed.finding)
    return stream.getvalue()
