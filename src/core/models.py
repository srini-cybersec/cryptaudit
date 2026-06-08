"""Core data models for CryptAudit.

This module defines the severity taxonomy, the immutable :class:`Finding`
record produced by every analyzer, and the aggregate :class:`ScanResult`
returned by the scanning engine. Everything downstream (scoring, reporting,
CLI exit codes) is expressed in terms of these types.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Severity(Enum):
    """Ordered severity levels shared by every analyzer.

    The numeric ``weight`` drives risk scoring while ``rank`` provides a stable
    ordering for sorting and ``--min-severity`` filtering.
    """

    CRITICAL = ("CRITICAL", 4, 40)
    HIGH = ("HIGH", 3, 20)
    MEDIUM = ("MEDIUM", 2, 8)
    LOW = ("LOW", 1, 3)
    INFO = ("INFO", 0, 0)

    def __init__(self, label: str, rank: int, weight: int) -> None:
        self.label = label
        self.rank = rank
        self.weight = weight

    @classmethod
    def from_string(cls, value: str) -> Severity:
        """Resolve a case-insensitive label to a :class:`Severity`.

        Raises:
            ValueError: if ``value`` is not a known severity label.
        """
        normalized = value.strip().upper()
        for member in cls:
            if member.label == normalized:
                return member
        raise ValueError(f"unknown severity: {value!r}")

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank < other.rank


# SARIF only models error / warning / note, so map our taxonomy onto it.
SARIF_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}


@dataclass(frozen=True)
class Finding:
    """A single cryptographic weakness located in a scanned artifact.

    Findings are immutable and hashable by their :attr:`fingerprint`, which lets
    the engine deduplicate identical issues discovered through more than one
    code path (for example a PEM block that is both a certificate and a key).
    """

    rule_id: str
    title: str
    severity: Severity
    category: str
    description: str
    remediation: str
    file_path: str
    line: int = 0
    evidence: str = ""
    cwe: tuple[str, ...] = field(default_factory=tuple)
    references: tuple[str, ...] = field(default_factory=tuple)
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def fingerprint(self) -> str:
        """Stable identifier for deduplication and SARIF partial fingerprints."""
        basis = f"{self.rule_id}|{self.file_path}|{self.line}|{self.evidence}"
        return hashlib.sha256(basis.encode("utf-8", "replace")).hexdigest()[:16]

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a plain dict suitable for JSON/CSV reporters."""
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity.label,
            "category": self.category,
            "description": self.description,
            "remediation": self.remediation,
            "file_path": self.file_path,
            "line": self.line,
            "evidence": self.evidence,
            "cwe": list(self.cwe),
            "references": list(self.references),
            "fingerprint": self.fingerprint,
            "metadata": dict(self.metadata),
        }


@dataclass
class ScanResult:
    """Aggregate outcome of a scan over one or more files."""

    findings: list[Finding] = field(default_factory=list)
    files_scanned: int = 0
    files_skipped: int = 0
    errors: list[str] = field(default_factory=list)
    risk_score: int = 0
    verdict: str = "CLEAN"
    target: str = ""

    def counts_by_severity(self) -> dict[str, int]:
        """Return a complete CRITICAL..INFO histogram (zeros included)."""
        counts = {sev.label: 0 for sev in Severity}
        for finding in self.findings:
            counts[finding.severity.label] += 1
        return counts

    def sorted_findings(self) -> list[Finding]:
        """Findings ordered by descending severity then file/line."""
        return sorted(
            self.findings,
            key=lambda f: (-f.severity.rank, f.file_path, f.line, f.rule_id),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "risk_score": self.risk_score,
            "verdict": self.verdict,
            "files_scanned": self.files_scanned,
            "files_skipped": self.files_skipped,
            "counts_by_severity": self.counts_by_severity(),
            "findings": [f.to_dict() for f in self.sorted_findings()],
            "errors": list(self.errors),
        }
