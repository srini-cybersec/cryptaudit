# 🔐 CryptAudit

> **Pure-Python cryptographic misconfiguration & weak-crypto scanner.**
> Static, offline, and CI-native — audits source code, X.509 certificates, and
> private keys for the crypto mistakes that break confidentiality and integrity.

[![CI](https://github.com/srini-cybersec/cryptaudit/actions/workflows/ci.yml/badge.svg)](https://github.com/srini-cybersec/cryptaudit/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Coverage](https://img.shields.io/badge/coverage-95%25-brightgreen.svg)](#testing)
[![SARIF 2.1.0](https://img.shields.io/badge/output-SARIF%202.1.0-orange.svg)](https://sarifweb.azurewebsites.net/)

---

## The problem

Cryptographic failures are **#2 on the OWASP Top 10 (A02:2021)**. They rarely
show up as a single dramatic bug — instead they hide in plain sight: an `MD5`
left in a hashing helper, `verify=False` slipped into an HTTP client, a 1024-bit
RSA certificate that nobody re-issued, a hardcoded AES key, or an `id_rsa` that
ended up committed to the repo. Generic SAST tools bury these among thousands of
unrelated findings, and most crypto-aware tools require a heavyweight native
toolchain.

**CryptAudit focuses exclusively on cryptography**, runs with a tiny pure-Python
dependency set, makes **zero network calls**, and emits **SARIF 2.1.0** so the
results land directly in GitHub Code Scanning.

## What it checks — 33 rules across three analyzers

| Analyzer | Rules | Examples |
| -------- | :---: | -------- |
| **Source code** (`CA-SRC-*`) | 20 | MD5/SHA-1/MD4, DES/3DES/RC4/Blowfish, ECB mode, static IV/salt, insecure RNG, hardcoded keys, weak PBKDF2 iterations, undersized RSA generation, disabled TLS verification, obsolete TLS versions, JWT `none`, PKCS#1 v1.5, `NullCipher`, weak cipher suites |
| **X.509 certificates** (`CA-X509-*`) | 10 | MD5/SHA-1 signatures, RSA < 2048, weak EC curves, expired / not-yet-valid, validity > 398 days, self-signed, missing SAN |
| **Private keys** (`CA-KEY-*`) | 3 | unencrypted PKCS#1/PKCS#8/EC/OpenSSH keys, weak RSA key size, committed encrypted keys |

Every finding carries a **CWE mapping**, redacted evidence, a remediation, and a
severity feeding a capped **0–100 risk score** with a five-level verdict.

## Architecture

```
              ┌──────────────────────────────────────────────┐
  TARGETS ──► │  Engine: discover files → dispatch analyzers  │
              └──────────────────────────────────────────────┘
                   │              │                 │
          source_rules.py     x509.py            keys.py
            (20 regex rules)  (DER parser)     (PEM key parser)
                   │              │                 │
                   └────────► Findings ◄────────────┘
                                  │
                  filter + dedup → score → verdict
                                  │
        console · JSON · CSV · SARIF 2.1.0 · HTML reports
```

See [`docs/architecture.md`](docs/architecture.md) for the full diagram and the
rationale behind the hand-rolled ASN.1/DER parser.

## Installation

```bash
# From source (recommended while iterating)
git clone https://github.com/srini-cybersec/cryptaudit.git
cd cryptaudit
pip install -r requirements.txt
pip install -e .

# Or run straight from the module without installing
python -m src.main scan ./src
```

### Docker

```bash
docker build -t cryptaudit:latest .
# Scan the current project (mounted read-only) and fail CI on HIGH findings
docker run --rm -v "$PWD":/scan:ro cryptaudit:latest scan /scan --fail-on HIGH
```

## Usage

```bash
# Scan a directory or a single file (Rich console output)
cryptaudit scan ./myapp

# Machine-readable formats
cryptaudit scan ./myapp -f json   -o report.json
cryptaudit scan ./myapp -f sarif  -o cryptaudit.sarif
cryptaudit scan ./myapp -f html   -o report.html
cryptaudit scan ./myapp -f csv    -o findings.csv

# CI gate: exit code 2 if any HIGH or CRITICAL finding exists
cryptaudit scan ./myapp --fail-on HIGH

# Focus and tuning
cryptaudit scan ./myapp --min-severity MEDIUM
cryptaudit scan ./myapp --exclude-rule CA-SRC-020 --exclude-rule CA-SRC-006

# Inspect the rule catalog
cryptaudit rules
cryptaudit rules -f json
```

### Example console output

```
╭───────────────── 🔐 CryptAudit ─────────────────╮
│ Target:         ./myapp                          │
│ Files scanned:  42                               │
│ Risk score:     51/100                           │
│ Verdict:        HIGH_RISK                         │
╰──────────────────────────────────────────────────╯
CRITICAL: 0  HIGH: 14  MEDIUM: 10  LOW: 1  INFO: 0

  HIGH    CA-SRC-014  Disabled TLS certificate verification   app/client.py:56
  HIGH    CA-X509-003 Weak RSA public key (1024-bit)          certs/legacy.pem
  HIGH    CA-KEY-001  Unencrypted private key exposed         deploy/id_rsa
  MEDIUM  CA-SRC-001  Use of broken hash function MD5          app/hashing.py:12
```

Programmatic use is shown in [`examples/demo.py`](examples/demo.py).

## Configuration

Settings resolve with the precedence **defaults < `.cryptaudit.yml` < environment
< CLI flags**:

```yaml
# .cryptaudit.yml
min_severity: LOW
fail_on: HIGH
exclude_rules:
  - CA-SRC-020
```

```bash
export CRYPTAUDIT_MIN_SEVERITY=MEDIUM
export CRYPTAUDIT_FAIL_ON=HIGH
export CRYPTAUDIT_EXCLUDE_RULES="CA-SRC-006,CA-X509-007"
```

Inline suppression is supported with a `cryptaudit:ignore` or `nosec` comment on
the offending line.

## GitHub Code Scanning

```yaml
# .github/workflows/crypto.yml
- run: cryptaudit scan . --format sarif --output cryptaudit.sarif || true
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: cryptaudit.sarif
```

Findings then appear in the repository's **Security → Code scanning** tab with
CWE tags and a `security-severity` score.

## Security considerations

- **Fully passive & offline.** CryptAudit never connects to the network, never
  imports or executes scanned code, and downloads no remote rule packs. It is
  safe to run against untrusted repositories and in air-gapped CI.
- **Defensive parsing.** The DER reader enforces explicit bounds checks and a
  recursion-depth limit; malformed certificates raise `Asn1Error` rather than
  crashing or hanging.
- **No secret leakage.** Detected credentials and key material are redacted in
  all report formats — only the rule, location, and a `***REDACTED***` marker
  are emitted.
- **Hardened container.** The image runs as non-root UID 10001 with a read-only
  filesystem and all Linux capabilities dropped.
- **Scope.** CryptAudit is a *static* detector of insecure patterns; it does not
  prove exploitability or replace cryptographic design review or `openssl`
  verification of a live endpoint.

## Testing

```bash
pytest tests/ -v --cov=src --cov-report=term-missing
```

**96 tests, 95% line coverage.** The quality gate (run in CI and via
`scripts/setup.sh`) enforces Black, Ruff, Mypy, Bandit, and the coverage
threshold.

```bash
black --check src/ tests/ conftest.py
ruff check src/ tests/ conftest.py
mypy src/ --ignore-missing-imports --no-strict-optional
bandit -r src/ -ll
```

## Project layout

```
cryptaudit/
├── src/
│   ├── main.py              # Click CLI (scan / rules / version)
│   ├── config.py            # layered configuration
│   ├── core/
│   │   ├── asn1.py          # defensive ASN.1/DER parser
│   │   ├── x509.py          # certificate analyzer (10 rules)
│   │   ├── keys.py          # private-key analyzer (3 rules)
│   │   ├── source_rules.py  # source-code rule engine (20 rules)
│   │   ├── engine.py        # orchestration + dedup
│   │   ├── scoring.py       # risk score & verdict
│   │   └── models.py        # Severity / Finding / ScanResult
│   └── reporters/           # console, JSON, CSV, SARIF, HTML
├── tests/                   # 96 tests + openssl-generated fixtures
├── examples/demo.py
├── docs/architecture.md
├── Dockerfile · docker-compose.yml · .github/workflows/ci.yml
```

## Contributing

1. Fork and branch from `main`.
2. Run `scripts/setup.sh` to set up the environment and the quality gate.
3. Add a rule: append a `Rule` to `src/core/source_rules.py` (or a check in
   `x509.py` / `keys.py`), include a CWE mapping and remediation, and add a test.
4. Ensure Black, Ruff, Mypy, Bandit, and `pytest --cov-fail-under=85` all pass.
5. Open a PR — the CI workflow re-runs the full gate and a self-scan.

## License

MIT — see [LICENSE](LICENSE).

---

*CryptAudit is a defensive security tool intended for auditing code and
infrastructure you own or are authorized to assess.*
