"""Configuration loading for CryptAudit.

Configuration is resolved with a clear precedence: built-in defaults are
overridden by a ``.cryptaudit.yml`` file, then by ``CRYPTAUDIT_*`` environment
variables, then by explicit CLI flags. The CLI builds the final
:class:`ScanConfig` and hands it to the engine.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

import yaml

from .core.models import Severity

DEFAULT_CONFIG_FILENAME = ".cryptaudit.yml"
ENV_PREFIX = "CRYPTAUDIT_"


@dataclass(frozen=True)
class ScanConfig:
    """Resolved settings that govern a single scan."""

    min_severity: Severity = Severity.INFO
    exclude_rules: frozenset[str] = frozenset()
    fail_on: Severity | None = None
    extensions: frozenset[str] | None = None

    def rule_enabled(self, rule_id: str) -> bool:
        return rule_id not in self.exclude_rules

    def passes_min_severity(self, severity: Severity) -> bool:
        return severity.rank >= self.min_severity.rank


def _coerce_severity(value: Any) -> Severity:
    if isinstance(value, Severity):
        return value
    return Severity.from_string(str(value))


def load_file_config(path: str | None) -> dict[str, Any]:
    """Load a ``.cryptaudit.yml`` mapping, searching upward if *path* is None."""
    config_path: Path | None = None
    if path:
        config_path = Path(path)
    else:
        for parent in [Path.cwd(), *Path.cwd().parents]:
            candidate = parent / DEFAULT_CONFIG_FILENAME
            if candidate.is_file():
                config_path = candidate
                break
    if config_path is None or not config_path.is_file():
        return {}
    with config_path.open("r", encoding="utf-8") as handle:
        data = yaml.safe_load(handle) or {}
    if not isinstance(data, dict):
        raise ValueError(f"{config_path} must contain a YAML mapping")
    return data


def load_env_config() -> dict[str, Any]:
    """Read ``CRYPTAUDIT_*`` environment variables into a config mapping."""
    data: dict[str, Any] = {}
    if value := os.environ.get(f"{ENV_PREFIX}MIN_SEVERITY"):
        data["min_severity"] = value
    if value := os.environ.get(f"{ENV_PREFIX}FAIL_ON"):
        data["fail_on"] = value
    if value := os.environ.get(f"{ENV_PREFIX}EXCLUDE_RULES"):
        data["exclude_rules"] = [r.strip() for r in value.split(",") if r.strip()]
    return data


def build_config(
    file_path: str | None = None,
    *,
    min_severity: str | None = None,
    fail_on: str | None = None,
    exclude_rules: tuple[str, ...] = (),
) -> ScanConfig:
    """Merge defaults, file config, environment, and CLI flags into a config."""
    merged: dict[str, Any] = {}
    merged.update(load_file_config(file_path))
    merged.update(load_env_config())

    config = ScanConfig()
    if "min_severity" in merged:
        config = replace(config, min_severity=_coerce_severity(merged["min_severity"]))
    if merged.get("fail_on"):
        config = replace(config, fail_on=_coerce_severity(merged["fail_on"]))
    if "exclude_rules" in merged:
        config = replace(config, exclude_rules=frozenset(merged["exclude_rules"]))

    # CLI overrides take final precedence.
    if min_severity is not None:
        config = replace(config, min_severity=_coerce_severity(min_severity))
    if fail_on is not None:
        config = replace(config, fail_on=_coerce_severity(fail_on))
    if exclude_rules:
        config = replace(
            config, exclude_rules=config.exclude_rules | frozenset(exclude_rules)
        )
    return config
