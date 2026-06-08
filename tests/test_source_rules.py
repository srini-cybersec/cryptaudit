"""Tests for the source-code crypto-misuse rule engine."""

from conftest import read_fixture
from src.core import source_rules
from src.core.models import Severity


def _ids(findings):
    return {f.rule_id for f in findings}


def test_vulnerable_fixture_triggers_all_source_rules():
    findings = source_rules.analyze("vuln.py", read_fixture("vulnerable_crypto.py"))
    ids = _ids(findings)
    expected = {f"CA-SRC-{i:03d}" for i in range(1, 21)}
    assert expected <= ids


def test_clean_fixture_has_no_findings():
    findings = source_rules.analyze("clean.py", read_fixture("clean_crypto.py"))
    assert findings == []


def test_hardcoded_secret_is_redacted():
    findings = source_rules.analyze("vuln.py", read_fixture("vulnerable_crypto.py"))
    secret = next(f for f in findings if f.rule_id == "CA-SRC-011")
    assert "REDACTED" in secret.evidence
    assert "SuperSecret" not in secret.evidence


def test_inline_suppression_skips_line():
    code = "token = random.randint(0, 9)  # cryptaudit:ignore\n"
    assert source_rules.analyze("a.py", code) == []
    code2 = "token = random.randint(0, 9)  # nosec\n"
    assert source_rules.analyze("a.py", code2) == []


def test_exclude_predicate_filters_rules():
    code = "h = hashlib.md5(x)\n"
    enabled = source_rules.analyze(
        "a.py", code, enabled=lambda rid: rid != "CA-SRC-001"
    )
    assert enabled == []


def test_weak_iterations_condition():
    assert _ids(source_rules.analyze("a.py", "iterations = 1000\n")) == {"CA-SRC-012"}
    assert source_rules.analyze("a.py", "iterations = 200000\n") == []


def test_small_rsa_condition():
    assert "CA-SRC-013" in _ids(
        source_rules.analyze("a.py", "k = RSA.generate(1024)\n")
    )
    assert source_rules.analyze("a.py", "k = RSA.generate(4096)\n") == []


def test_placeholder_secret_is_ignored():
    assert source_rules.analyze("a.py", 'password = "changeme"\n') == []
    assert source_rules.analyze("a.py", 'api_key = "${API_KEY}"\n') == []


def test_real_secret_detected():
    findings = source_rules.analyze("a.py", 'api_key = "AKIA_live_8f2b1c9d4e"\n')
    assert _ids(findings) == {"CA-SRC-011"}


def test_modern_tls_not_flagged():
    assert source_rules.analyze("a.py", "ctx = ssl.PROTOCOL_TLSv1_2\n") == []
    assert "CA-SRC-015" in _ids(
        source_rules.analyze("a.py", "ctx = ssl.PROTOCOL_TLSv1\n")
    )


def test_every_rule_has_metadata():
    for rule in source_rules.RULES:
        assert rule.rule_id.startswith("CA-SRC-")
        assert rule.title and rule.description and rule.remediation
        assert isinstance(rule.severity, Severity)
        assert rule.cwe  # at least one CWE mapping


def test_rule_ids_unique():
    ids = [r.rule_id for r in source_rules.RULES]
    assert len(ids) == len(set(ids))
