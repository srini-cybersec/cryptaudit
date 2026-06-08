"""Tests for risk scoring and verdict mapping."""

from src.core.models import Finding, Severity
from src.core.scoring import SEVERITY_CAPS, compute_score, verdict_for_score


def _f(sev, i):
    return Finding("R", "t", sev, "c", "d", "r", "a.py", line=i, evidence=str(i))


def test_empty_findings_score_zero_clean():
    assert compute_score([]) == 0
    assert verdict_for_score(0) == "CLEAN"


def test_single_critical_scores_weight():
    score = compute_score([_f(Severity.CRITICAL, 1)])
    assert score == Severity.CRITICAL.weight


def test_critical_bucket_is_capped():
    findings = [_f(Severity.CRITICAL, i) for i in range(20)]
    assert compute_score(findings) == SEVERITY_CAPS[Severity.CRITICAL]


def test_score_never_exceeds_100():
    findings = [_f(sev, i) for sev in Severity for i in range(50)]
    assert compute_score(findings) == 100


def test_verdict_bands():
    assert verdict_for_score(85) == "CRITICAL"
    assert verdict_for_score(60) == "HIGH_RISK"
    assert verdict_for_score(25) == "MODERATE"
    assert verdict_for_score(5) == "LOW_RISK"
    assert verdict_for_score(0) == "CLEAN"


def test_info_findings_do_not_raise_score():
    assert compute_score([_f(Severity.INFO, i) for i in range(5)]) == 0
