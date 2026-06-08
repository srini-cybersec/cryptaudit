"""Tests for private-key exposure analysis."""

from conftest import read_fixture
from src.core import keys


def _ids(findings):
    return {f.rule_id for f in findings}


def test_contains_private_key():
    assert keys.contains_private_key(read_fixture("rsa_private_unencrypted.pem"))
    assert not keys.contains_private_key("no keys here")


def test_unencrypted_weak_rsa_key():
    findings = keys.analyze("k.pem", read_fixture("rsa_private_unencrypted.pem"))
    ids = _ids(findings)
    assert "CA-KEY-001" in ids  # unencrypted exposure
    assert "CA-KEY-002" in ids  # weak 1024-bit
    weak = next(f for f in findings if f.rule_id == "CA-KEY-002")
    assert "1024" in weak.evidence


def test_encrypted_key_is_medium_only():
    findings = keys.analyze("k.pem", read_fixture("rsa_private_encrypted.pem"))
    ids = _ids(findings)
    assert ids == {"CA-KEY-003"}


def test_pkcs8_unencrypted_key_flagged():
    findings = keys.analyze("k.pem", read_fixture("pkcs8_unencrypted.pem"))
    assert "CA-KEY-001" in _ids(findings)


def test_openssh_unencrypted_flagged():
    findings = keys.analyze("k.pem", read_fixture("openssh_unencrypted.pem"))
    assert "CA-KEY-001" in _ids(findings)


def test_openssh_encrypted_is_medium():
    findings = keys.analyze("k.pem", read_fixture("openssh_encrypted.pem"))
    assert _ids(findings) == {"CA-KEY-003"}


def test_openssh_encryption_helper_directly():
    plain = b"openssh-key-v1\x00" + (4).to_bytes(4, "big") + b"none"
    enc = b"openssh-key-v1\x00" + (10).to_bytes(4, "big") + b"aes256-ctr"
    assert keys._openssh_is_encrypted(plain) is False
    assert keys._openssh_is_encrypted(enc) is True
    assert keys._openssh_is_encrypted(b"not-openssh") is False


def test_no_findings_for_plain_text():
    assert keys.analyze("k.pem", "just some text") == []
