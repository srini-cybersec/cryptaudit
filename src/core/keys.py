"""Private-key exposure and strength analysis.

CryptAudit treats any private key embedded in a scanned artifact as a finding:
key material does not belong in source trees, container images, or config repos.
This module locates PEM private-key blocks (PKCS#1, PKCS#8, SEC1/EC, DSA, and
OpenSSH), determines whether they are passphrase-encrypted, and -- for RSA --
decodes the modulus to flag undersized keys.
"""

from __future__ import annotations

import base64
import re

from . import asn1
from .models import Finding, Severity

CATEGORY = "private-key"

_KEY_BLOCK = re.compile(
    r"-----BEGIN ((?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY)-----"
    r"(.*?)-----END \1-----",
    re.DOTALL,
)

_REFERENCES = (
    "https://cwe.mitre.org/data/definitions/312.html",
    "https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_password",
)


def contains_private_key(text: str) -> bool:
    """Cheap pre-check used by the engine to route files to this analyzer."""
    return "PRIVATE KEY-----" in text


def _is_encrypted(kind: str, header: str, der: bytes | None) -> bool:
    """Best-effort determination of whether a PEM key block is encrypted."""
    if "ENCRYPTED" in kind:
        return True
    if "Proc-Type:" in header and "ENCRYPTED" in header:
        return True  # PKCS#1 legacy DEK-Info encryption
    if kind == "OPENSSH PRIVATE KEY" and der is not None:
        return _openssh_is_encrypted(der)
    return False


def _openssh_is_encrypted(der: bytes) -> bool:
    """Inspect an OpenSSH v1 private key blob for its cipher name."""
    magic = b"openssh-key-v1\x00"
    if not der.startswith(magic):
        return False
    offset = len(magic)
    if offset + 4 > len(der):
        return False
    name_len = int.from_bytes(der[offset : offset + 4], "big")
    offset += 4
    cipher = der[offset : offset + name_len]
    return cipher != b"none"


def _rsa_bits(kind: str, der: bytes | None) -> int:
    """Return the RSA modulus size for a PKCS#1 key, or 0 if not applicable."""
    if der is None or kind != "RSA PRIVATE KEY":
        return 0
    try:
        root = asn1.parse_der(der)
        # RSAPrivateKey ::= SEQUENCE { version, modulus, publicExponent, ... }
        if len(root.children) >= 2:
            modulus = asn1.decode_integer(root.children[1].content)
            return modulus.bit_length()
    except asn1.Asn1Error:
        return 0
    return 0


def analyze(path: str, text: str) -> list[Finding]:
    """Locate and evaluate every PEM private-key block in *text*."""
    findings: list[Finding] = []
    for match in _KEY_BLOCK.finditer(text):
        kind = match.group(1)
        body = match.group(2)
        line = text.count("\n", 0, match.start()) + 1
        header = body[:200]

        der: bytes | None = None
        b64 = re.sub(r"-----.*?-----", "", body)
        b64 = re.sub(r"^.*:.*$", "", b64, flags=re.MULTILINE)  # strip PEM headers
        b64 = re.sub(r"\s+", "", b64)
        try:
            der = base64.b64decode(b64, validate=True)
        except (ValueError, base64.binascii.Error):  # type: ignore[attr-defined]
            der = None

        encrypted = _is_encrypted(kind, header, der)
        findings.append(_exposure_finding(path, line, kind, encrypted))

        bits = _rsa_bits(kind, der)
        if bits and bits < 2048:
            findings.append(_weak_rsa_finding(path, line, bits))
    return findings


def _exposure_finding(path: str, line: int, kind: str, encrypted: bool) -> Finding:
    if encrypted:
        return Finding(
            rule_id="CA-KEY-003",
            title="Encrypted private key embedded in repository",
            severity=Severity.MEDIUM,
            category=CATEGORY,
            description=(
                f"An encrypted {kind} block is stored in this file. Even with a "
                "passphrase, committing key material risks offline brute force "
                "if the passphrase is weak or later leaked."
            ),
            remediation=(
                "Remove the key from version control, rotate it, and store it in "
                "a secrets manager or HSM."
            ),
            file_path=path,
            line=line,
            evidence=f"BEGIN {kind}",
            cwe=("CWE-312",),
            references=_REFERENCES,
        )
    return Finding(
        rule_id="CA-KEY-001",
        title="Unencrypted private key exposed",
        severity=Severity.HIGH,
        category=CATEGORY,
        description=(
            f"An unencrypted {kind} block is stored in plaintext in this file. "
            "Anyone with read access obtains the full private key and can "
            "impersonate the service or decrypt captured traffic."
        ),
        remediation=(
            "Remove the key from the repository, rotate it immediately, and load "
            "key material from a secrets manager or HSM at runtime."
        ),
        file_path=path,
        line=line,
        evidence=f"BEGIN {kind}",
        cwe=("CWE-321", "CWE-312"),
        references=_REFERENCES,
    )


def _weak_rsa_finding(path: str, line: int, bits: int) -> Finding:
    severity = Severity.CRITICAL if bits < 1024 else Severity.HIGH
    return Finding(
        rule_id="CA-KEY-002",
        title=f"Weak RSA private key ({bits}-bit)",
        severity=severity,
        category=CATEGORY,
        description=(
            f"The embedded RSA private key is only {bits} bits. Keys below 2048 "
            "bits are considered factorable and unfit for any security use."
        ),
        remediation=(
            "Generate a new 2048-bit (or 3072-bit) RSA key, or migrate to an "
            "Ed25519 / P-256 key, and retire the weak key."
        ),
        file_path=path,
        line=line,
        evidence=f"RSA-{bits}",
        cwe=("CWE-326",),
        references=_REFERENCES,
    )
