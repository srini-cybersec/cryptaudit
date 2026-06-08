"""Integration tests for the Click CLI."""

import json

from click.testing import CliRunner

from conftest import read_fixture
from src.main import cli


def _write_project(tmp_path):
    (tmp_path / "vuln.py").write_text(read_fixture("vulnerable_crypto.py"))
    (tmp_path / "weak_cert.pem").write_text(read_fixture("weak_cert.pem"))
    return tmp_path


def test_scan_console_default(tmp_path):
    _write_project(tmp_path)
    result = CliRunner().invoke(cli, ["scan", str(tmp_path)])
    assert result.exit_code == 0
    assert "CryptAudit" in result.output


def test_scan_json_format(tmp_path):
    _write_project(tmp_path)
    result = CliRunner().invoke(cli, ["scan", str(tmp_path), "-f", "json"])
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert data["tool"] == "cryptaudit"
    assert data["findings"]


def test_scan_fail_on_sets_exit_code(tmp_path):
    _write_project(tmp_path)
    result = CliRunner().invoke(
        cli, ["scan", str(tmp_path), "--fail-on", "HIGH", "-f", "json"]
    )
    assert result.exit_code == 2


def test_scan_fail_on_clean_exits_zero(tmp_path):
    (tmp_path / "clean.py").write_text(read_fixture("clean_crypto.py"))
    result = CliRunner().invoke(
        cli, ["scan", str(tmp_path), "--fail-on", "LOW", "-f", "json"]
    )
    assert result.exit_code == 0


def test_scan_output_to_file(tmp_path):
    _write_project(tmp_path)
    out = tmp_path / "report.sarif"
    result = CliRunner().invoke(
        cli, ["scan", str(tmp_path), "-f", "sarif", "-o", str(out)]
    )
    assert result.exit_code == 0
    assert json.loads(out.read_text())["version"] == "2.1.0"


def test_scan_exclude_rule(tmp_path):
    (tmp_path / "vuln.py").write_text("h = hashlib.md5(x)\n")
    result = CliRunner().invoke(
        cli,
        ["scan", str(tmp_path), "--exclude-rule", "CA-SRC-001", "-f", "json"],
    )
    data = json.loads(result.output)
    assert all(f["rule_id"] != "CA-SRC-001" for f in data["findings"])


def test_scan_min_severity(tmp_path):
    _write_project(tmp_path)
    result = CliRunner().invoke(
        cli, ["scan", str(tmp_path), "--min-severity", "HIGH", "-f", "json"]
    )
    data = json.loads(result.output)
    assert all(f["severity"] in {"HIGH", "CRITICAL"} for f in data["findings"])


def test_rules_table(tmp_path):
    result = CliRunner().invoke(cli, ["rules"])
    assert result.exit_code == 0
    assert "CA-SRC-001" in result.output


def test_rules_json():
    result = CliRunner().invoke(cli, ["rules", "-f", "json"])
    data = json.loads(result.output)
    assert any(r["id"] == "CA-SRC-001" for r in data)


def test_version_flag():
    result = CliRunner().invoke(cli, ["--version"])
    assert result.exit_code == 0
    assert "cryptaudit" in result.output


def test_scan_console_output_to_file(tmp_path):
    _write_project(tmp_path)
    out = tmp_path / "report.txt"
    result = CliRunner().invoke(
        cli, ["scan", str(tmp_path), "-f", "console", "-o", str(out)]
    )
    assert result.exit_code == 0
    assert "CryptAudit" in out.read_text()
