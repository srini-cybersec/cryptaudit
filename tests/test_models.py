"""Tests for core models and severity taxonomy."""

import pytest

from src.core.models import SARIF_LEVEL, Finding, ScanResult, Severity


def make_finding(rule_id="CA-SRC-001", sev=Severity.HIGH, line=1, evidence="x"):
    return Finding(
        rule_id=rule_id,
        title="t",
        severity=sev,
        category="source-code",
        description="d",
        remediation="r",
        file_path="a.py",
        line=line,
        evidence=evidence,
        cwe=("CWE-327",),
    )


def test_severity_from_string_case_insensitive():
    assert Severity.from_string("high") is Severity.HIGH
    assert Severity.from_string(" CRITICAL ") is Severity.CRITICAL


def test_severity_from_string_invalid():
    with pytest.raises(ValueError):
        Severity.from_string("bogus")


def test_severity_ordering():
    assert Severity.LOW < Severity.HIGH
    assert sorted([Severity.HIGH, Severity.INFO, Severity.CRITICAL])[0] is Severity.INFO


def test_severity_lt_notimplemented_for_other_types():
    assert Severity.LOW.__lt__(3) is NotImplemented


def test_every_severity_has_sarif_level():
    for sev in Severity:
        assert SARIF_LEVEL[sev] in {"error", "warning", "note"}


def test_finding_fingerprint_stable_and_distinct():
    f1 = make_finding(line=1)
    f2 = make_finding(line=1)
    f3 = make_finding(line=2)
    assert f1.fingerprint == f2.fingerprint
    assert f1.fingerprint != f3.fingerprint
    assert len(f1.fingerprint) == 16


def test_finding_to_dict_round_trips_fields():
    d = make_finding().to_dict()
    assert d["rule_id"] == "CA-SRC-001"
    assert d["severity"] == "HIGH"
    assert d["cwe"] == ["CWE-327"]
    assert "fingerprint" in d


def test_scan_result_counts_and_sorting():
    result = ScanResult(
        findings=[
            make_finding(sev=Severity.LOW, line=5),
            make_finding(sev=Severity.CRITICAL, line=1),
            make_finding(sev=Severity.MEDIUM, line=3),
        ]
    )
    counts = result.counts_by_severity()
    assert counts["LOW"] == 1 and counts["CRITICAL"] == 1
    assert counts["INFO"] == 0
    ordered = result.sorted_findings()
    assert ordered[0].severity is Severity.CRITICAL
    assert ordered[-1].severity is Severity.LOW


def test_scan_result_to_dict_includes_summary():
    result = ScanResult(findings=[make_finding()], files_scanned=2, target="t")
    d = result.to_dict()
    assert d["files_scanned"] == 2
    assert d["target"] == "t"
    assert len(d["findings"]) == 1
