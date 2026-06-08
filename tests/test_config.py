"""Tests for configuration loading and precedence."""

import pytest

from src.config import build_config, load_env_config, load_file_config
from src.core.models import Severity


def test_defaults():
    config = build_config()
    assert config.min_severity is Severity.INFO
    assert config.fail_on is None
    assert config.exclude_rules == frozenset()


def test_file_config(tmp_path):
    cfg = tmp_path / ".cryptaudit.yml"
    cfg.write_text("min_severity: MEDIUM\nfail_on: HIGH\nexclude_rules: [CA-SRC-001]\n")
    config = build_config(str(cfg))
    assert config.min_severity is Severity.MEDIUM
    assert config.fail_on is Severity.HIGH
    assert "CA-SRC-001" in config.exclude_rules


def test_env_overrides_file(tmp_path, monkeypatch):
    cfg = tmp_path / ".cryptaudit.yml"
    cfg.write_text("min_severity: LOW\n")
    monkeypatch.setenv("CRYPTAUDIT_MIN_SEVERITY", "HIGH")
    monkeypatch.setenv("CRYPTAUDIT_EXCLUDE_RULES", "CA-KEY-001, CA-KEY-002")
    config = build_config(str(cfg))
    assert config.min_severity is Severity.HIGH
    assert {"CA-KEY-001", "CA-KEY-002"} <= config.exclude_rules


def test_cli_overrides_everything(tmp_path, monkeypatch):
    monkeypatch.setenv("CRYPTAUDIT_MIN_SEVERITY", "HIGH")
    config = build_config(min_severity="CRITICAL", exclude_rules=("CA-SRC-099",))
    assert config.min_severity is Severity.CRITICAL
    assert "CA-SRC-099" in config.exclude_rules


def test_load_env_config_reads_fail_on(monkeypatch):
    monkeypatch.setenv("CRYPTAUDIT_FAIL_ON", "CRITICAL")
    assert load_env_config()["fail_on"] == "CRITICAL"


def test_load_file_config_missing_returns_empty():
    assert load_file_config("/nonexistent/.cryptaudit.yml") == {}


def test_invalid_yaml_mapping_rejected(tmp_path):
    cfg = tmp_path / ".cryptaudit.yml"
    cfg.write_text("- just\n- a\n- list\n")
    with pytest.raises(ValueError):
        load_file_config(str(cfg))


def test_rule_enabled_and_min_severity_helpers():
    config = build_config(min_severity="HIGH", exclude_rules=("CA-SRC-001",))
    assert config.rule_enabled("CA-SRC-002")
    assert not config.rule_enabled("CA-SRC-001")
    assert config.passes_min_severity(Severity.CRITICAL)
    assert not config.passes_min_severity(Severity.LOW)
