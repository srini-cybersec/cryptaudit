# CryptAudit Architecture

CryptAudit is a **fully offline, pure-Python** static analyzer. It never makes a
network call, never executes the code it scans, and ships no third-party
cryptography parsers — it implements its own DER reader. This keeps it auditable
and safe to run inside CI and air-gapped environments.

## Pipeline

```mermaid
flowchart TD
    A[CLI: cryptaudit scan TARGETS] --> B[config.build_config]
    B --> C[Engine.scan]
    C --> D[utils.files.iter_files / read_text]
    D --> E{Per-file dispatch}
    E -->|every text file| F[source_rules.analyze]
    E -->|PEM CERTIFICATE| G[x509.analyze]
    E -->|PEM PRIVATE KEY| H[keys.analyze]
    G --> I[asn1.parse_der]
    H --> I
    F --> J[Findings]
    G --> J
    H --> J
    J --> K[postprocess: filter + dedup]
    K --> L[scoring.compute_score / verdict]
    L --> M[reporters: console / json / csv / sarif / html]
```

## Component responsibilities

| Module | Responsibility |
| ------ | -------------- |
| `src/core/asn1.py` | Defensive ASN.1/DER reader (TLV, OID, INTEGER, time, BIT STRING) |
| `src/core/x509.py` | Decode TBSCertificate fields; 9 certificate rules |
| `src/core/keys.py` | Locate PEM private keys; encryption + RSA-size checks |
| `src/core/source_rules.py` | 20 regex rules for crypto misuse in source/config |
| `src/core/engine.py` | File discovery, analyzer dispatch, dedup, scoring |
| `src/core/scoring.py` | Capped 0-100 risk score and 5-level verdict |
| `src/core/models.py` | `Severity`, `Finding`, `ScanResult` |
| `src/reporters/*` | console (Rich), JSON, CSV, SARIF 2.1.0, HTML (Jinja2) |
| `src/config.py` | Defaults < file < env < CLI precedence |
| `src/main.py` | Click CLI: `scan`, `rules`, `version` |

## Risk scoring

Each severity contributes `weight × count` points, but every severity bucket is
**capped** (CRITICAL ≤ 60, HIGH ≤ 30, MEDIUM ≤ 18, LOW ≤ 8). This ensures a
single CRITICAL outweighs a flood of LOWs, and the total is clamped to 100.

```
score = min(100, Σ over severities min(weight·count, cap))
verdict = CRITICAL(≥80) | HIGH_RISK(≥50) | MODERATE(≥20) | LOW_RISK(≥1) | CLEAN(0)
```

## Why a hand-rolled DER parser?

Depending on `cryptography`/`pyasn1` would pull a compiled OpenSSL backend into
the supply chain of a *security* tool and complicate air-gapped deployment.
The ~190-line parser in `asn1.py` decodes exactly the subset of X.690 needed to
read a certificate, with explicit bounds checks and a recursion-depth limit so
malformed or adversarial inputs raise `Asn1Error` instead of crashing.
