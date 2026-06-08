"""Risk scoring and verdict assignment.

The scorer converts a list of :class:`~src.core.models.Finding` objects into a
single 0-100 risk score plus a five-level verdict. Each severity contributes
its configured weight, but every severity *bucket* is capped so that a project
with hundreds of LOW issues can never out-score a single CRITICAL one. This
mirrors how a human reviewer triages: presence of a class of issue matters more
than the raw count.
"""

from __future__ import annotations

from .models import Finding, Severity

# Maximum points any single severity bucket may contribute to the 0-100 score.
SEVERITY_CAPS: dict[Severity, int] = {
    Severity.CRITICAL: 60,
    Severity.HIGH: 30,
    Severity.MEDIUM: 18,
    Severity.LOW: 8,
    Severity.INFO: 0,
}

# Lower bound (inclusive) of the score band for each verdict.
VERDICT_THRESHOLDS: list[tuple[int, str]] = [
    (80, "CRITICAL"),
    (50, "HIGH_RISK"),
    (20, "MODERATE"),
    (1, "LOW_RISK"),
    (0, "CLEAN"),
]


def compute_score(findings: list[Finding]) -> int:
    """Return a capped 0-100 risk score for *findings*.

    The score is the sum of per-severity contributions, where each severity
    bucket adds ``weight * count`` points but is clamped to its cap in
    :data:`SEVERITY_CAPS`. A single CRITICAL therefore yields 40 points while a
    flood of CRITICALs saturates at 60.
    """
    per_bucket: dict[Severity, int] = dict.fromkeys(Severity, 0)
    for finding in findings:
        per_bucket[finding.severity] += finding.severity.weight

    total = 0
    for severity, raw in per_bucket.items():
        total += min(raw, SEVERITY_CAPS[severity])
    return min(total, 100)


def verdict_for_score(score: int) -> str:
    """Map a 0-100 score onto a verdict label."""
    for threshold, label in VERDICT_THRESHOLDS:
        if score >= threshold:
            return label
    return "CLEAN"
