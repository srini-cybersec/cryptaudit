"""X.509 certificate analysis built on the in-house DER parser.

This module decodes a certificate's TBSCertificate just far enough to evaluate
the security properties that matter in practice: the signature algorithm
strength, the public-key algorithm and size, the validity window, whether the
certificate is self-signed, and whether it carries a SubjectAltName. Findings
are emitted as standard :class:`~src.core.models.Finding` objects.
"""

from __future__ import annotations

import base64
import datetime as _dt
import re
from dataclasses import dataclass, field

from . import asn1
from .models import Finding, Severity

CATEGORY = "x509-certificate"

# Signature-algorithm OID -> (display name, hash family).
SIG_ALGORITHMS: dict[str, tuple[str, str]] = {
    "1.2.840.113549.1.1.2": ("md2WithRSAEncryption", "MD2"),
    "1.2.840.113549.1.1.3": ("md4WithRSAEncryption", "MD4"),
    "1.2.840.113549.1.1.4": ("md5WithRSAEncryption", "MD5"),
    "1.2.840.113549.1.1.5": ("sha1WithRSAEncryption", "SHA1"),
    "1.2.840.113549.1.1.11": ("sha256WithRSAEncryption", "SHA256"),
    "1.2.840.113549.1.1.12": ("sha384WithRSAEncryption", "SHA384"),
    "1.2.840.113549.1.1.13": ("sha512WithRSAEncryption", "SHA512"),
    "1.2.840.113549.1.1.14": ("sha224WithRSAEncryption", "SHA224"),
    "1.2.840.10040.4.3": ("dsa-with-sha1", "SHA1"),
    "1.2.840.10045.4.1": ("ecdsa-with-SHA1", "SHA1"),
    "1.2.840.10045.4.3.1": ("ecdsa-with-SHA224", "SHA224"),
    "1.2.840.10045.4.3.2": ("ecdsa-with-SHA256", "SHA256"),
    "1.2.840.10045.4.3.3": ("ecdsa-with-SHA384", "SHA384"),
    "1.2.840.10045.4.3.4": ("ecdsa-with-SHA512", "SHA512"),
}

PUBKEY_ALGORITHMS: dict[str, str] = {
    "1.2.840.113549.1.1.1": "RSA",
    "1.2.840.10045.2.1": "EC",
    "1.2.840.10040.4.1": "DSA",
}

EC_CURVES: dict[str, tuple[str, int]] = {
    "1.2.840.10045.3.1.1": ("prime192v1", 192),
    "1.3.132.0.33": ("secp224r1", 224),
    "1.2.840.10045.3.1.7": ("prime256v1", 256),
    "1.3.132.0.10": ("secp256k1", 256),
    "1.3.132.0.34": ("secp384r1", 384),
    "1.3.132.0.35": ("secp521r1", 521),
}

OID_SUBJECT_ALT_NAME = "2.5.29.17"

WEAK_HASHES = {"MD2", "MD4", "MD5"}
MAX_TLS_VALIDITY_DAYS = 398  # CA/Browser Forum baseline for publicly trusted certs

_PEM_BLOCK = re.compile(
    r"-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----",
    re.DOTALL,
)


@dataclass
class ParsedCertificate:
    """Structured view of the certificate fields CryptAudit inspects."""

    sig_algorithm: str = "unknown"
    sig_hash: str = "unknown"
    pubkey_algorithm: str = "unknown"
    pubkey_bits: int = 0
    curve: str = ""
    not_before: _dt.datetime | None = None
    not_after: _dt.datetime | None = None
    self_signed: bool = False
    extension_oids: list[str] = field(default_factory=list)


def looks_like_certificate(text: str) -> bool:
    """Cheap check for a PEM certificate block."""
    return "-----BEGIN CERTIFICATE-----" in text


def iter_pem_certificates(text: str) -> list[bytes]:
    """Extract and base64-decode every PEM CERTIFICATE block in *text*."""
    blocks: list[bytes] = []
    for match in _PEM_BLOCK.finditer(text):
        body = re.sub(r"\s+", "", match.group(1))
        try:
            blocks.append(base64.b64decode(body, validate=True))
        except (ValueError, base64.binascii.Error):  # type: ignore[attr-defined]
            continue
    return blocks


def parse_certificate(der: bytes) -> ParsedCertificate:
    """Decode the security-relevant fields of a DER certificate.

    Raises:
        asn1.Asn1Error: if the structure is not a parseable certificate.
    """
    root = asn1.parse_der(der)
    if not root.children or len(root.children) < 2:
        raise asn1.Asn1Error("certificate is not a SEQUENCE of 3 elements")

    tbs = root.children[0]
    outer_sig = root.children[1]
    parsed = ParsedCertificate()

    # Signature algorithm from the outer AlgorithmIdentifier.
    if outer_sig.children:
        oid = asn1.decode_oid(outer_sig.children[0].content)
        name, hash_family = SIG_ALGORITHMS.get(oid, (oid, "unknown"))
        parsed.sig_algorithm = name
        parsed.sig_hash = hash_family

    idx = 0
    children = tbs.children
    if children and children[0].is_context and children[0].tag_number == 0:
        idx = 1  # skip the optional EXPLICIT version
    # serialNumber, signature, issuer, validity, subject, spki follow in order.
    idx += 1  # serialNumber
    idx += 1  # inner signature AlgorithmIdentifier
    issuer = children[idx]
    idx += 1
    validity = children[idx]
    idx += 1
    subject = children[idx]
    idx += 1
    spki = children[idx]

    parsed.self_signed = issuer.content == subject.content

    if len(validity.children) >= 2:
        parsed.not_before = asn1.decode_time(validity.children[0])
        parsed.not_after = asn1.decode_time(validity.children[1])

    _parse_public_key(spki, parsed)
    _collect_extensions(children, parsed)
    return parsed


def _parse_public_key(spki: asn1.Node, parsed: ParsedCertificate) -> None:
    if len(spki.children) < 2:
        return
    alg_id = spki.children[0]
    oid = asn1.decode_oid(alg_id.children[0].content)
    parsed.pubkey_algorithm = PUBKEY_ALGORITHMS.get(oid, oid)

    if parsed.pubkey_algorithm == "RSA":
        payload = asn1.bit_string_payload(spki.children[1].content)
        rsa_key = asn1.parse_der(payload)
        if rsa_key.children:
            modulus = asn1.decode_integer(rsa_key.children[0].content)
            parsed.pubkey_bits = modulus.bit_length()
    elif parsed.pubkey_algorithm == "EC":
        if len(alg_id.children) >= 2:
            curve_oid = asn1.decode_oid(alg_id.children[1].content)
            name, bits = EC_CURVES.get(curve_oid, (curve_oid, 0))
            parsed.curve = name
            parsed.pubkey_bits = bits


def _collect_extensions(children: list[asn1.Node], parsed: ParsedCertificate) -> None:
    for node in children:
        if node.is_context and node.tag_number == 3 and node.children:
            ext_seq = node.children[0]
            for ext in ext_seq.children:
                if ext.children:
                    parsed.extension_oids.append(
                        asn1.decode_oid(ext.children[0].content)
                    )


def _finding(
    rule_id: str,
    title: str,
    severity: Severity,
    description: str,
    remediation: str,
    path: str,
    cwe: tuple[str, ...],
    evidence: str = "",
) -> Finding:
    return Finding(
        rule_id=rule_id,
        title=title,
        severity=severity,
        category=CATEGORY,
        description=description,
        remediation=remediation,
        file_path=path,
        evidence=evidence,
        cwe=cwe,
        references=(
            "https://www.rfc-editor.org/rfc/rfc5280",
            "https://cabforum.org/baseline-requirements/",
        ),
    )


def evaluate_certificate(
    parsed: ParsedCertificate, path: str, now: _dt.datetime
) -> list[Finding]:
    """Apply CryptAudit's certificate rules to a parsed certificate."""
    findings: list[Finding] = []

    if parsed.sig_hash in WEAK_HASHES:
        findings.append(
            _finding(
                "CA-X509-001",
                f"Certificate signed with broken hash ({parsed.sig_hash})",
                Severity.CRITICAL,
                f"The certificate signature uses {parsed.sig_algorithm}. "
                f"{parsed.sig_hash} is cryptographically broken and permits "
                "practical collision-based forgery of trusted certificates.",
                "Re-issue the certificate using a SHA-256 (or stronger) "
                "signature algorithm.",
                path,
                ("CWE-327",),
                evidence=parsed.sig_algorithm,
            )
        )
    elif parsed.sig_hash == "SHA1":
        findings.append(
            _finding(
                "CA-X509-002",
                "Certificate signed with SHA-1",
                Severity.HIGH,
                "SHA-1 signatures are deprecated and rejected by modern browsers "
                "and TLS libraries due to demonstrated collision attacks "
                "(SHAttered).",
                "Re-issue the certificate with a SHA-256 or SHA-384 signature.",
                path,
                ("CWE-328",),
                evidence=parsed.sig_algorithm,
            )
        )

    if parsed.pubkey_algorithm == "RSA":
        if parsed.pubkey_bits and parsed.pubkey_bits < 1024:
            findings.append(_rsa_finding(parsed, path, Severity.CRITICAL))
        elif parsed.pubkey_bits and parsed.pubkey_bits < 2048:
            findings.append(_rsa_finding(parsed, path, Severity.HIGH))
    elif parsed.pubkey_algorithm == "EC" and 0 < parsed.pubkey_bits < 224:
        findings.append(
            _finding(
                "CA-X509-004",
                f"Weak elliptic-curve key ({parsed.curve})",
                Severity.HIGH,
                f"The certificate uses curve {parsed.curve} (~{parsed.pubkey_bits} "
                "bits), below the 224-bit minimum recommended by NIST SP 800-57.",
                "Use a P-256 curve or stronger (prime256v1, secp384r1).",
                path,
                ("CWE-326",),
                evidence=parsed.curve,
            )
        )

    findings.extend(_validity_findings(parsed, path, now))

    if parsed.self_signed:
        findings.append(
            _finding(
                "CA-X509-007",
                "Self-signed certificate",
                Severity.LOW,
                "The certificate's issuer equals its subject. Self-signed "
                "certificates are not validated by a trusted CA and enable "
                "trust-on-first-use weaknesses if used in production.",
                "Use a certificate issued by a trusted CA for production "
                "services; reserve self-signed certs for local development.",
                path,
                ("CWE-295",),
            )
        )

    if OID_SUBJECT_ALT_NAME not in parsed.extension_oids:
        findings.append(
            _finding(
                "CA-X509-008",
                "Certificate missing SubjectAltName",
                Severity.LOW,
                "The certificate has no SubjectAltName extension. Modern clients "
                "ignore the legacy CommonName, so such certificates fail "
                "hostname verification.",
                "Re-issue the certificate including a SubjectAltName (SAN) "
                "covering every served hostname.",
                path,
                ("CWE-295",),
            )
        )

    return findings


def _rsa_finding(parsed: ParsedCertificate, path: str, severity: Severity) -> Finding:
    return _finding(
        "CA-X509-003",
        f"Weak RSA public key ({parsed.pubkey_bits}-bit)",
        severity,
        f"The certificate carries a {parsed.pubkey_bits}-bit RSA key. Keys "
        "below 2048 bits are considered factorable or near-factorable and are "
        "rejected by current CA baseline requirements.",
        "Re-issue the certificate with a 2048-bit RSA key or larger (3072-bit "
        "recommended for long-lived certificates).",
        path,
        ("CWE-326",),
        evidence=f"RSA-{parsed.pubkey_bits}",
    )


def _validity_findings(
    parsed: ParsedCertificate, path: str, now: _dt.datetime
) -> list[Finding]:
    findings: list[Finding] = []
    if parsed.not_after is not None and parsed.not_after < now:
        findings.append(
            _finding(
                "CA-X509-005",
                "Certificate has expired",
                Severity.HIGH,
                f"The certificate expired on {parsed.not_after.date()}. Expired "
                "certificates break TLS clients and may mask a lapsed rotation "
                "process.",
                "Renew and redeploy the certificate; automate renewal (e.g. "
                "ACME) to prevent recurrence.",
                path,
                ("CWE-324",),
                evidence=parsed.not_after.isoformat(),
            )
        )
    if parsed.not_before is not None and parsed.not_before > now:
        findings.append(
            _finding(
                "CA-X509-006",
                "Certificate is not yet valid",
                Severity.MEDIUM,
                f"The certificate's notBefore is {parsed.not_before.date()}, in "
                "the future. Clients will reject it until that date.",
                "Check the issuing system clock and re-issue with a correct "
                "validity window.",
                path,
                ("CWE-324",),
                evidence=parsed.not_before.isoformat(),
            )
        )
    if parsed.not_before is not None and parsed.not_after is not None:
        span = (parsed.not_after - parsed.not_before).days
        if span > MAX_TLS_VALIDITY_DAYS:
            findings.append(
                _finding(
                    "CA-X509-009",
                    f"Certificate validity exceeds {MAX_TLS_VALIDITY_DAYS} days",
                    Severity.LOW,
                    f"The certificate is valid for {span} days. Long-lived "
                    "certificates increase exposure if the private key is "
                    "compromised and exceed CA/Browser Forum limits.",
                    "Issue certificates with a validity of 398 days or less and "
                    "rotate them automatically.",
                    path,
                    ("CWE-324",),
                    evidence=f"{span} days",
                )
            )
    return findings


def analyze(path: str, text: str, now: _dt.datetime) -> list[Finding]:
    """Analyze every PEM certificate found in *text*."""
    findings: list[Finding] = []
    for der in iter_pem_certificates(text):
        try:
            parsed = parse_certificate(der)
        except asn1.Asn1Error as exc:
            findings.append(
                _finding(
                    "CA-X509-000",
                    "Unparseable certificate",
                    Severity.INFO,
                    f"A PEM CERTIFICATE block could not be decoded: {exc}",
                    "Verify the certificate is valid DER/PEM.",
                    path,
                    (),
                )
            )
            continue
        findings.extend(evaluate_certificate(parsed, path, now))
    return findings
