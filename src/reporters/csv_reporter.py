"""CSV report rendering (one row per finding)."""

from __future__ import annotations

import csv
import io

from ..core.models import ScanResult

_COLUMNS = [
    "rule_id",
    "severity",
    "category",
    "title",
    "file_path",
    "line",
    "cwe",
    "evidence",
    "fingerprint",
]


def render(result: ScanResult) -> str:
    """Serialize findings as CSV with a stable column order."""
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(_COLUMNS)
    for finding in result.sorted_findings():
        writer.writerow(
            [
                finding.rule_id,
                finding.severity.label,
                finding.category,
                finding.title,
                finding.file_path,
                finding.line,
                ";".join(finding.cwe),
                finding.evidence,
                finding.fingerprint,
            ]
        )
    return buffer.getvalue()
