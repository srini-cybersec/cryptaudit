"""Tests for report renderers."""

import json

import pytest

from src.core.models import Finding, ScanResult, Severity
from src.reporters import console as console_reporter
from src.reporters import render_to_string


def _result():
    findings = [
        Finding(
            "CA-SRC-001",
            "MD5 usage",
            Severity.MEDIUM,
            "source-code",
            "desc",
            "fix it",
            "a.py",
            line=3,
            evidence="hashlib.md5",
            cwe=("CWE-327",),
        ),
        Finding(
            "CA-X509-003",
            "Weak RSA key",
            Severity.HIGH,
            "x509-certificate",
            "desc",
            "rotate",
            "cert.pem",
            line=0,
            evidence="RSA-1024",
            cwe=("CWE-326",),
        ),
    ]
    return ScanResult(
        findings=findings,
        files_scanned=2,
        risk_score=23,
        verdict="MODERATE",
        target="proj",
    )


def test_json_report_is_valid_and_complete():
    data = json.loads(render_to_string(_result(), "json"))
    assert data["tool"] == "cryptaudit"
    assert data["risk_score"] == 23
    assert len(data["findings"]) == 2


def test_csv_report_has_header_and_rows():
    csv_out = render_to_string(_result(), "csv")
    lines = csv_out.strip().splitlines()
    assert lines[0].startswith("rule_id,severity")
    assert len(lines) == 3  # header + 2 findings


def test_sarif_report_structure():
    data = json.loads(render_to_string(_result(), "sarif"))
    assert data["version"] == "2.1.0"
    run = data["runs"][0]
    assert run["tool"]["driver"]["name"] == "CryptAudit"
    assert len(run["results"]) == 2
    assert run["results"][0]["partialFingerprints"]
    assert run["tool"]["driver"]["rules"]  # rule catalog present


def test_html_report_contains_key_content():
    html = render_to_string(_result(), "html")
    assert "CryptAudit" in html
    assert "MODERATE" in html
    assert "Weak RSA key" in html
    assert "<table" in html


def test_unknown_format_raises():
    with pytest.raises(ValueError):
        render_to_string(_result(), "xml")


def test_console_renderer_runs(capsys):
    from rich.console import Console

    console_reporter.render(_result(), Console())
    out = capsys.readouterr().out
    assert "CryptAudit" in out


def test_console_renderer_no_findings(capsys):
    from rich.console import Console

    console_reporter.render(ScanResult(target="x"), Console())
    assert "No findings" in capsys.readouterr().out
