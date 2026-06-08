"""Scan orchestration: file discovery, analyzer dispatch, scoring.

The engine ties the three analyzers together. For every readable text file it
runs the source-code rule engine, and additionally routes PEM certificate and
private-key material to the dedicated X.509 and key analyzers. Findings are then
filtered by configuration, deduplicated, scored, and returned as a single
:class:`~src.core.models.ScanResult`.
"""

from __future__ import annotations

import datetime as _dt

from ..config import ScanConfig
from ..utils import files
from . import keys, source_rules, x509
from .models import Finding, ScanResult
from .scoring import compute_score, verdict_for_score


class Engine:
    """Stateless scanner driven by a :class:`ScanConfig`."""

    def __init__(self, config: ScanConfig, now: _dt.datetime | None = None) -> None:
        self.config = config
        # A fixed clock keeps certificate validity checks deterministic in tests.
        self.now = now or _dt.datetime.now(tz=_dt.UTC)

    def scan_text(self, path: str, text: str) -> list[Finding]:
        """Run every applicable analyzer against a single in-memory document."""
        findings = source_rules.analyze(path, text, enabled=self.config.rule_enabled)
        if x509.looks_like_certificate(text):
            findings.extend(x509.analyze(path, text, self.now))
        if keys.contains_private_key(text):
            findings.extend(keys.analyze(path, text))
        return findings

    def scan(self, targets: list[str]) -> ScanResult:
        """Scan one or more files/directories and aggregate the results."""
        result = ScanResult(target=", ".join(targets))
        extensions = (
            frozenset(self.config.extensions)
            if self.config.extensions is not None
            else None
        )
        raw: list[Finding] = []

        for target in targets:
            for path in files.iter_files(target, extensions=extensions):
                text = files.read_text(path)
                if text is None:
                    result.files_skipped += 1
                    continue
                result.files_scanned += 1
                try:
                    raw.extend(self.scan_text(str(path), text))
                except Exception as exc:  # pragma: no cover - defensive guard
                    result.errors.append(f"{path}: {exc}")

        result.findings = self._postprocess(raw)
        result.risk_score = compute_score(result.findings)
        result.verdict = verdict_for_score(result.risk_score)
        return result

    def _postprocess(self, findings: list[Finding]) -> list[Finding]:
        """Apply rule/severity filtering and deduplicate by fingerprint."""
        seen: set[str] = set()
        kept: list[Finding] = []
        for finding in findings:
            if not self.config.rule_enabled(finding.rule_id):
                continue
            if not self.config.passes_min_severity(finding.severity):
                continue
            if finding.fingerprint in seen:
                continue
            seen.add(finding.fingerprint)
            kept.append(finding)
        return kept
