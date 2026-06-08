"""Source-code cryptographic misuse rules and the line scanner.

This analyzer performs lightweight, language-agnostic pattern matching over text
files to surface the cryptographic anti-patterns that static reviewers look for:
broken hashes and ciphers, ECB mode, static IVs/salts, insecure RNGs, hardcoded
key material, weak KDF parameters, disabled TLS verification, obsolete protocol
versions, and JWT algorithm confusion.

Each :class:`Rule` is a compiled regular expression plus metadata (severity, CWE,
remediation). Rules may attach a ``condition`` callable for cases that need a
numeric judgement -- for example flagging a PBKDF2 iteration count only when it
falls below the recommended threshold. Inline suppression is supported via a
``cryptaudit:ignore`` or ``nosec`` comment on the offending line.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field

from .models import Finding, Severity

CATEGORY = "source-code"

SUPPRESS_RE = re.compile(r"(?i)(cryptaudit:\s*ignore|nosec)")

# Values that look like secrets syntactically but are obviously placeholders.
_PLACEHOLDERS = {
    "changeme",
    "password",
    "yourpassword",
    "example",
    "xxxxxx",
    "redacted",
    "placeholder",
    "test",
    "secret",
    "your-secret",
    "your_secret_here",
}


@dataclass(frozen=True)
class Rule:
    """A single source-code detection rule."""

    rule_id: str
    title: str
    severity: Severity
    pattern: re.Pattern[str]
    description: str
    remediation: str
    cwe: tuple[str, ...] = field(default_factory=tuple)
    references: tuple[str, ...] = field(default_factory=tuple)
    redact: bool = False
    condition: Callable[[re.Match[str]], bool] | None = None


def _first_int(match: re.Match[str]) -> int | None:
    """Return the first capture group that parses as an int, if any."""
    for group in match.groups():
        if group and group.isdigit():
            return int(group)
    return None


def _weak_iterations(match: re.Match[str]) -> bool:
    value = _first_int(match)
    return value is not None and value < 100_000


def _small_rsa(match: re.Match[str]) -> bool:
    value = _first_int(match)
    return value is not None and 256 <= value < 2048


def _real_secret(match: re.Match[str]) -> bool:
    value = (match.groupdict().get("val") or "").strip()
    if not value or len(value) < 6:
        return False
    if value.lower() in _PLACEHOLDERS:
        return False
    # Skip template/interpolated/env-sourced values -- those are not literals.
    if any(token in value for token in ("${", "{{", "%s", "os.getenv", "process.env")):
        return False
    return not value.startswith(("$", "<", "{"))


def _re(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.IGNORECASE | re.VERBOSE)


_OWASP_CRYPTO = "https://owasp.org/Top10/A02_2021-Cryptographic_Failures/"

RULES: list[Rule] = [
    Rule(
        "CA-SRC-001",
        "Use of broken hash function MD5",
        Severity.MEDIUM,
        _re(r"""hashlib\.md5 | MD5\.new | createHash\(\s*["']md5
                | MessageDigest\.getInstance\(\s*["']MD5 | EVP_md5 | md5\.New\(
                | ["']MD5["']"""),
        "MD5 is collision-broken and unsuitable for signatures, integrity "
        "checks, or password hashing.",
        "Use SHA-256 or SHA-3 for integrity; use bcrypt/scrypt/Argon2 for "
        "passwords.",
        ("CWE-327", "CWE-328"),
        (_OWASP_CRYPTO,),
    ),
    Rule(
        "CA-SRC-002",
        "Use of weak hash function SHA-1",
        Severity.MEDIUM,
        _re(r"""hashlib\.sha1 | SHA1\.new | createHash\(\s*["']sha1
                | MessageDigest\.getInstance\(\s*["']SHA-?1 | EVP_sha1
                | sha1\.New\( | ["']SHA-?1["']"""),
        "SHA-1 is vulnerable to practical collision attacks and is deprecated "
        "for all security-relevant use.",
        "Migrate to SHA-256 or SHA-3.",
        ("CWE-328",),
        (_OWASP_CRYPTO,),
    ),
    Rule(
        "CA-SRC-003",
        "Use of obsolete hash function MD2/MD4",
        Severity.HIGH,
        _re(r"""hashlib\.new\(\s*["']md[24] | MD[24]\.new
                | ["']MD2["'] | ["']MD4["'] | EVP_md[24]"""),
        "MD2 and MD4 are severely broken legacy digests with trivial attacks.",
        "Replace with SHA-256 or stronger.",
        ("CWE-327",),
        (_OWASP_CRYPTO,),
    ),
    Rule(
        "CA-SRC-004",
        "Use of insecure cipher DES/3DES",
        Severity.HIGH,
        _re(r"""DES\.new | DESede | TripleDES | \b3DES\b | MODE_DES
                | Cipher\.getInstance\(\s*["']DES | EVP_des"""),
        "DES has a 56-bit key and 3DES is deprecated (Sweet32). Both are "
        "unsuitable for protecting data.",
        "Use AES-256-GCM or ChaCha20-Poly1305.",
        ("CWE-327",),
        (_OWASP_CRYPTO,),
    ),
    Rule(
        "CA-SRC-005",
        "Use of broken stream cipher RC4",
        Severity.HIGH,
        _re(r"""\bARC4\b | \bRC4\b | MODE_RC4 | EVP_rc4 | ARCFOUR"""),
        "RC4 has exploitable biases in its keystream and is prohibited by " "RFC 7465.",
        "Use AES-GCM or ChaCha20-Poly1305.",
        ("CWE-327",),
        (_OWASP_CRYPTO,),
    ),
    Rule(
        "CA-SRC-006",
        "Use of weak cipher Blowfish",
        Severity.MEDIUM,
        _re(r"""\bBlowfish\b"""),
        "Blowfish uses a 64-bit block and is susceptible to birthday-bound "
        "attacks on large plaintexts.",
        "Use AES-256-GCM or ChaCha20-Poly1305.",
        ("CWE-327",),
        (_OWASP_CRYPTO,),
    ),
    Rule(
        "CA-SRC-007",
        "Use of ECB block cipher mode",
        Severity.HIGH,
        _re(r"""MODE_ECB | AES/ECB | DES/ECB | /ECB/ | ["']ECB["']
                | CryptoJS\.mode\.ECB"""),
        "ECB mode encrypts identical plaintext blocks to identical ciphertext, "
        "leaking structure and enabling block manipulation.",
        "Use an authenticated mode such as GCM, or CBC with a random IV and a "
        "separate MAC.",
        ("CWE-327",),
        (_OWASP_CRYPTO,),
    ),
    Rule(
        "CA-SRC-008",
        "Hardcoded or static initialization vector",
        Severity.MEDIUM,
        _re(r"""\b(?:iv|nonce|initialization_vector)\s*=\s*
                (?:b?["'][^"']*["'] | bytes\(\s*\d+\s*\) | new\ byte\[\d+\]
                   | \[\s*0\s*\]\s*\*\s*\d+)"""),
        "A fixed IV/nonce reused across encryptions destroys the security of "
        "CBC, CTR, and GCM modes.",
        "Generate a fresh random IV per message with a CSPRNG (os.urandom / "
        "secrets) and transmit it alongside the ciphertext.",
        ("CWE-329", "CWE-330"),
        (_OWASP_CRYPTO,),
    ),
    Rule(
        "CA-SRC-009",
        "Hardcoded cryptographic salt",
        Severity.MEDIUM,
        _re(r"""\bsalt\s*=\s*b?["'][^"']{2,}["']"""),
        "A constant salt allows precomputed (rainbow-table) attacks and makes "
        "identical passwords hash identically.",
        "Generate a unique random salt per password using a CSPRNG and store it "
        "with the hash.",
        ("CWE-760",),
        (_OWASP_CRYPTO,),
    ),
    Rule(
        "CA-SRC-010",
        "Insecure random number generator in security context",
        Severity.MEDIUM,
        _re(r"""random\.(?:random|randint|randrange|choice)\(
                | Math\.random\( | \bmt_rand\( | \brand\(\)"""),
        "Statistical PRNGs (Mersenne Twister, rand()) are predictable and must "
        "not generate tokens, keys, IVs, or passwords.",
        "Use a cryptographically secure RNG: secrets / os.urandom (Python), "
        "crypto.randomBytes (Node), crypto/rand (Go).",
        ("CWE-330", "CWE-338"),
        (_OWASP_CRYPTO,),
    ),
    Rule(
        "CA-SRC-011",
        "Hardcoded credential or key material",
        Severity.HIGH,
        _re(r"""\b(?P<key>password|passwd|secret|api[_-]?key|secret[_-]?key
                       | private[_-]?key|aes[_-]?key|encryption[_-]?key
                       | access[_-]?token|auth[_-]?token)\b
                \s*[=:]\s*
                (?P<q>["'])(?P<val>[^"']{6,})(?P=q)"""),
        "Secrets embedded in source are exposed to everyone with repository "
        "access and frequently leak through history and forks.",
        "Load secrets from environment variables or a secrets manager; rotate "
        "any value that has been committed.",
        ("CWE-798", "CWE-321"),
        ("https://cwe.mitre.org/data/definitions/798.html",),
        redact=True,
        condition=_real_secret,
    ),
    Rule(
        "CA-SRC-012",
        "Weak key-derivation iteration count",
        Severity.HIGH,
        _re(r"""(?:iterations?|iteration_count|rounds|work_factor)
                \s*[=:]\s*(\d{1,9})"""),
        "A low PBKDF2/KDF iteration count makes offline password cracking cheap.",
        "Use at least 100,000 PBKDF2-HMAC-SHA256 iterations, or prefer "
        "Argon2id / scrypt / bcrypt.",
        ("CWE-916",),
        (_OWASP_CRYPTO,),
        condition=_weak_iterations,
    ),
    Rule(
        "CA-SRC-013",
        "Undersized RSA key generation",
        Severity.HIGH,
        _re(r"""(?:RSA\.generate\( | key_size\s*=\s* | GenerateKey\([^,]+,\s*
                 | genrsa\s+)(\d{3,5})"""),
        "Generating RSA keys smaller than 2048 bits produces keys that are "
        "factorable or near-factorable.",
        "Generate 2048-bit (or 3072-bit) RSA keys, or use Ed25519 / P-256.",
        ("CWE-326",),
        (_OWASP_CRYPTO,),
        condition=_small_rsa,
    ),
    Rule(
        "CA-SRC-014",
        "Disabled TLS certificate verification",
        Severity.HIGH,
        _re(r"""verify\s*=\s*False | InsecureSkipVerify\s*[:=]\s*true
                | CERT_NONE | check_hostname\s*=\s*False
                | rejectUnauthorized\s*:\s*false | SSL_VERIFY_NONE"""),
        "Disabling certificate or hostname verification defeats TLS and exposes "
        "the connection to man-in-the-middle attacks.",
        "Always validate certificates against a trusted CA bundle and verify "
        "the hostname.",
        ("CWE-295",),
        (_OWASP_CRYPTO,),
    ),
    Rule(
        "CA-SRC-015",
        "Obsolete TLS/SSL protocol version",
        Severity.HIGH,
        _re(r"""SSLv2 | SSLv3 | PROTOCOL_SSLv\d | PROTOCOL_TLSv1(?:_1)?\b
                | TLSv1\.0 | TLSv1\.1 | VersionTLS10 | VersionTLS11"""),
        "SSLv2/SSLv3/TLS1.0/TLS1.1 contain known weaknesses (POODLE, BEAST) and "
        "are disabled in modern clients.",
        "Require TLS 1.2 as a minimum and prefer TLS 1.3.",
        ("CWE-326", "CWE-327"),
        (_OWASP_CRYPTO,),
    ),
    Rule(
        "CA-SRC-016",
        "JWT signature verification disabled or 'none' algorithm",
        Severity.HIGH,
        _re(r"""alg["']?\s*[:=]\s*["']?none
                | algorithms?\s*=\s*\[?\s*["']none
                | verify_signature\s*[:=]\s*False
                | jwt\.decode\([^)]*verify\s*=\s*False"""),
        "Accepting the 'none' algorithm or skipping signature verification lets "
        "an attacker forge arbitrary JWT claims.",
        "Pin the expected signing algorithm and always verify the signature "
        "with the correct key.",
        ("CWE-347",),
        (_OWASP_CRYPTO,),
    ),
    Rule(
        "CA-SRC-017",
        "RSA encryption with PKCS#1 v1.5 padding",
        Severity.MEDIUM,
        _re(r"""PKCS1_v1_5 | PKCS1v15 | RSA/ECB/PKCS1Padding
                | RSA_PKCS1_PADDING"""),
        "PKCS#1 v1.5 encryption padding is vulnerable to Bleichenbacher padding "
        "oracle attacks.",
        "Use RSA-OAEP for encryption and RSA-PSS for signatures.",
        ("CWE-780",),
        (_OWASP_CRYPTO,),
    ),
    Rule(
        "CA-SRC-018",
        "Use of Java NullCipher",
        Severity.HIGH,
        _re(r"""\bNullCipher\b"""),
        "NullCipher performs no encryption; data is passed through in " "plaintext.",
        "Replace with a real authenticated cipher such as AES-GCM.",
        ("CWE-327",),
        (_OWASP_CRYPTO,),
    ),
    Rule(
        "CA-SRC-019",
        "Weak cipher suite configuration",
        Severity.MEDIUM,
        _re(r"""(?:ciphers?|cipher_?suites?|ssl_ciphers)\s*[=:][^\n]*?
                \b(?:RC4|NULL|EXPORT|aNULL|eNULL|DES-CBC3|MD5)\b"""),
        "The TLS cipher configuration permits export-grade, NULL, anonymous, or "
        "broken cipher suites.",
        "Restrict to modern AEAD suites (e.g. ECDHE-*-AES*-GCM, CHACHA20) and "
        "drop RC4/DES/NULL/EXPORT.",
        ("CWE-327",),
        (_OWASP_CRYPTO,),
    ),
    Rule(
        "CA-SRC-020",
        "Use of deprecated ssl.wrap_socket",
        Severity.LOW,
        _re(r"""ssl\.wrap_socket\("""),
        "ssl.wrap_socket is deprecated, does not verify certificates by "
        "default, and lacks SNI/hostname checking.",
        "Use ssl.SSLContext with create_default_context() and wrap_socket on "
        "the context.",
        ("CWE-295",),
        (_OWASP_CRYPTO,),
    ),
]

RULES_BY_ID: dict[str, Rule] = {rule.rule_id: rule for rule in RULES}


def _redact_evidence(match: re.Match[str], redact: bool) -> str:
    text = match.group(0)
    if redact:
        secret = match.groupdict().get("val")
        if secret:
            text = text.replace(secret, "***REDACTED***")
    text = text.strip()
    return text if len(text) <= 160 else text[:157] + "..."


def analyze(
    path: str,
    text: str,
    enabled: Callable[[str], bool] | None = None,
) -> list[Finding]:
    """Scan *text* line by line against every enabled rule.

    Args:
        path: file path recorded on each finding.
        text: full file contents.
        enabled: optional predicate; rules whose id returns ``False`` are
            skipped (used to honor ``--exclude-rule`` / config exclusions).
    """
    findings: list[Finding] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        if SUPPRESS_RE.search(line):
            continue
        for rule in RULES:
            if enabled is not None and not enabled(rule.rule_id):
                continue
            match = rule.pattern.search(line)
            if not match:
                continue
            if rule.condition is not None and not rule.condition(match):
                continue
            findings.append(
                Finding(
                    rule_id=rule.rule_id,
                    title=rule.title,
                    severity=rule.severity,
                    category=CATEGORY,
                    description=rule.description,
                    remediation=rule.remediation,
                    file_path=path,
                    line=lineno,
                    evidence=_redact_evidence(match, rule.redact),
                    cwe=rule.cwe,
                    references=rule.references,
                )
            )
    return findings
