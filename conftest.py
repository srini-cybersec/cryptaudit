"""Shared pytest fixtures, path helpers, and on-demand key-material generation.

Certificate fixtures are public artifacts and are committed to the repository.
Private-key fixtures, however, are *generated locally at test time* and are
deliberately git-ignored: a security tool's repository should never carry real
private-key material (it would trip secret scanning and contradict the very
checks CryptAudit performs). The session-scoped autouse fixture below recreates
them with the system ``openssl`` / ``ssh-keygen`` before any test runs.
"""

from __future__ import annotations

import datetime as _dt
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "tests" / "fixtures"

# A fixed clock just after the test certificates' notBefore so validity checks
# are deterministic across machines and CI runs.
FIXED_NOW = _dt.datetime(2026, 7, 1, tzinfo=_dt.UTC)


def _run(*args: str) -> bytes:
    return subprocess.run(  # noqa: S603 - fixed, trusted tool invocation
        args, check=True, capture_output=True
    ).stdout


def _generate_key_fixtures() -> None:
    """Create git-ignored private-key fixtures if they are missing."""
    FIXTURES.mkdir(parents=True, exist_ok=True)
    openssl = shutil.which("openssl")
    ssh_keygen = shutil.which("ssh-keygen")

    if openssl:
        unenc = FIXTURES / "rsa_private_unencrypted.pem"
        if not unenc.exists():
            unenc.write_bytes(_run(openssl, "genrsa", "-traditional", "1024"))
        enc = FIXTURES / "rsa_private_encrypted.pem"
        if not enc.exists():
            enc.write_bytes(
                _run(
                    openssl,
                    "genrsa",
                    "-traditional",
                    "-aes256",
                    "-passout",
                    "pass:testpass",
                    "2048",
                )
            )
        pkcs8 = FIXTURES / "pkcs8_unencrypted.pem"
        if not pkcs8.exists():
            raw = _run(openssl, "genrsa", "2048")
            with tempfile.NamedTemporaryFile("wb", suffix=".pem", delete=False) as tmp:
                tmp.write(raw)
                tmp_path = tmp.name
            pkcs8.write_bytes(
                _run(openssl, "pkcs8", "-topk8", "-nocrypt", "-in", tmp_path)
            )
            Path(tmp_path).unlink(missing_ok=True)

    if ssh_keygen:
        for name, passphrase in [
            ("openssh_unencrypted.pem", ""),
            ("openssh_encrypted.pem", "testpass"),
        ]:
            target = FIXTURES / name
            if target.exists():
                continue
            with tempfile.TemporaryDirectory() as tmpdir:
                key_path = Path(tmpdir) / "key"
                _run(
                    ssh_keygen,
                    "-t",
                    "ed25519",
                    "-N",
                    passphrase,
                    "-f",
                    str(key_path),
                    "-q",
                )
                target.write_bytes(key_path.read_bytes())


@pytest.fixture(scope="session", autouse=True)
def _key_fixtures() -> None:
    _generate_key_fixtures()


@pytest.fixture
def fixtures_dir() -> Path:
    return FIXTURES


@pytest.fixture
def now() -> _dt.datetime:
    return FIXED_NOW


def read_fixture(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")
