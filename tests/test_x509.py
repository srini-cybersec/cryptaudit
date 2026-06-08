"""Tests for X.509 certificate analysis."""

import datetime as dt

from conftest import read_fixture
from src.core import x509


def _ids(findings):
    return {f.rule_id for f in findings}


def test_looks_like_certificate():
    assert x509.looks_like_certificate(read_fixture("weak_cert.pem"))
    assert not x509.looks_like_certificate("nothing here")


def test_iter_pem_certificates_extracts_der():
    ders = x509.iter_pem_certificates(read_fixture("weak_cert.pem"))
    assert len(ders) == 1 and ders[0][0] == 0x30  # SEQUENCE


def test_iter_pem_certificates_empty_when_absent():
    assert x509.iter_pem_certificates("plain text") == []


def test_parse_weak_certificate_fields():
    der = x509.iter_pem_certificates(read_fixture("weak_cert.pem"))[0]
    parsed = x509.parse_certificate(der)
    assert parsed.sig_hash == "SHA1"
    assert parsed.pubkey_algorithm == "RSA"
    assert parsed.pubkey_bits == 1024
    assert parsed.self_signed is True
    assert x509.OID_SUBJECT_ALT_NAME not in parsed.extension_oids


def test_parse_strong_certificate_has_san():
    der = x509.iter_pem_certificates(read_fixture("strong_cert.pem"))[0]
    parsed = x509.parse_certificate(der)
    assert parsed.sig_hash == "SHA256"
    assert parsed.pubkey_bits == 2048
    assert x509.OID_SUBJECT_ALT_NAME in parsed.extension_oids


def test_weak_certificate_findings(now):
    findings = x509.analyze("weak_cert.pem", read_fixture("weak_cert.pem"), now)
    ids = _ids(findings)
    assert "CA-X509-002" in ids  # SHA-1
    assert "CA-X509-003" in ids  # weak RSA
    assert "CA-X509-007" in ids  # self-signed
    assert "CA-X509-008" in ids  # missing SAN
    assert "CA-X509-009" in ids  # validity too long


def test_strong_certificate_minimal_findings(now):
    findings = x509.analyze("strong_cert.pem", read_fixture("strong_cert.pem"), now)
    ids = _ids(findings)
    assert "CA-X509-002" not in ids
    assert "CA-X509-003" not in ids
    assert "CA-X509-008" not in ids
    assert ids <= {"CA-X509-007"}


def test_expired_certificate_detected():
    future = dt.datetime(2035, 1, 1, tzinfo=dt.UTC)
    findings = x509.analyze("weak_cert.pem", read_fixture("weak_cert.pem"), future)
    assert "CA-X509-005" in _ids(findings)


def test_not_yet_valid_certificate_detected():
    past = dt.datetime(2000, 1, 1, tzinfo=dt.UTC)
    findings = x509.analyze("weak_cert.pem", read_fixture("weak_cert.pem"), past)
    assert "CA-X509-006" in _ids(findings)


def test_unparseable_certificate_emits_info(now):
    # Valid base64 that decodes to non-certificate bytes.
    bogus = (
        "-----BEGIN CERTIFICATE-----\n"
        "AAAAAAAAAAAAAAAAAAAA\n"
        "-----END CERTIFICATE-----\n"
    )
    findings = x509.analyze("bogus.pem", bogus, now)
    assert "CA-X509-000" in _ids(findings)
