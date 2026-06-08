"""Tests for the scan orchestration engine."""

import datetime as dt

from conftest import FIXED_NOW, read_fixture
from src.config import build_config
from src.core.engine import Engine
from src.core.models import Severity


def _ids(result):
    return {f.rule_id for f in result.findings}


def test_scan_directory_aggregates_all_analyzers(tmp_path):
    (tmp_path / "vuln.py").write_text(read_fixture("vulnerable_crypto.py"))
    (tmp_path / "weak_cert.pem").write_text(read_fixture("weak_cert.pem"))
    (tmp_path / "id_rsa.pem").write_text(read_fixture("rsa_private_unencrypted.pem"))

    engine = Engine(build_config(), now=FIXED_NOW)
    result = engine.scan([str(tmp_path)])

    ids = _ids(result)
    assert any(i.startswith("CA-SRC-") for i in ids)
    assert any(i.startswith("CA-X509-") for i in ids)
    assert any(i.startswith("CA-KEY-") for i in ids)
    assert result.files_scanned == 3
    assert result.risk_score > 0
    assert result.verdict != "CLEAN"


def test_min_severity_filtering(tmp_path):
    (tmp_path / "vuln.py").write_text(read_fixture("vulnerable_crypto.py"))
    engine = Engine(build_config(min_severity="HIGH"), now=FIXED_NOW)
    result = engine.scan([str(tmp_path)])
    assert all(f.severity.rank >= Severity.HIGH.rank for f in result.findings)


def test_exclude_rule(tmp_path):
    (tmp_path / "vuln.py").write_text("h = hashlib.md5(x)\n")
    engine = Engine(build_config(exclude_rules=("CA-SRC-001",)), now=FIXED_NOW)
    assert "CA-SRC-001" not in _ids(engine.scan([str(tmp_path)]))


def test_clean_directory_is_clean(tmp_path):
    (tmp_path / "clean.py").write_text(read_fixture("clean_crypto.py"))
    engine = Engine(build_config(), now=FIXED_NOW)
    result = engine.scan([str(tmp_path)])
    assert result.findings == []
    assert result.verdict == "CLEAN"


def test_binary_file_skipped(tmp_path):
    (tmp_path / "blob.py").write_bytes(b"\x00\x01\x02binary\x00")
    engine = Engine(build_config(), now=FIXED_NOW)
    result = engine.scan([str(tmp_path)])
    assert result.files_skipped == 1
    assert result.files_scanned == 0


def test_scan_text_helper():
    engine = Engine(build_config(), now=FIXED_NOW)
    findings = engine.scan_text("a.py", "h = hashlib.md5(x)\n")
    assert findings[0].rule_id == "CA-SRC-001"


def test_dedup_identical_findings():
    engine = Engine(build_config(), now=FIXED_NOW)
    # Same finding produced twice collapses to one.
    f = engine.scan_text("a.py", "h = hashlib.md5(x)\n")
    deduped = engine._postprocess(f + f)
    assert len(deduped) == 1


def test_now_defaults_to_utc_now():
    engine = Engine(build_config())
    assert engine.now.tzinfo == dt.UTC
