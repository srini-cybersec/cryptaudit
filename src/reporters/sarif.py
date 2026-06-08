"""SARIF 2.1.0 report rendering for GitHub Code Scanning."""

from __future__ import annotations

import json

from ..core import source_rules
from ..core.models import SARIF_LEVEL, ScanResult, Severity

SCHEMA = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/"
    "Schemata/sarif-schema-2.1.0.json"
)
TOOL_VERSION = "1.0.0"


def _rule_descriptors() -> list[dict[str, object]]:
    """Build the SARIF rule catalog from the known source/X.509 rules."""
    descriptors: list[dict[str, object]] = []
    for rule in source_rules.RULES:
        descriptors.append(
            {
                "id": rule.rule_id,
                "name": rule.title.replace(" ", ""),
                "shortDescription": {"text": rule.title},
                "fullDescription": {"text": rule.description},
                "helpUri": rule.references[0] if rule.references else None,
                "properties": {
                    "tags": list(rule.cwe),
                    "security-severity": _security_severity(rule.severity),
                },
            }
        )
    return descriptors


def _security_severity(severity: Severity) -> str:
    mapping = {
        Severity.CRITICAL: "9.5",
        Severity.HIGH: "8.0",
        Severity.MEDIUM: "5.5",
        Severity.LOW: "3.0",
        Severity.INFO: "0.0",
    }
    return mapping[severity]


def render(result: ScanResult) -> str:
    """Serialize a scan result as a SARIF 2.1.0 log."""
    results = []
    for finding in result.sorted_findings():
        results.append(
            {
                "ruleId": finding.rule_id,
                "level": SARIF_LEVEL[finding.severity],
                "message": {"text": f"{finding.title}. {finding.remediation}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": finding.file_path},
                            "region": {"startLine": max(finding.line, 1)},
                        }
                    }
                ],
                "partialFingerprints": {"cryptauditFingerprint": finding.fingerprint},
                "properties": {
                    "security-severity": _security_severity(finding.severity),
                    "cwe": list(finding.cwe),
                },
            }
        )

    log = {
        "$schema": SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "CryptAudit",
                        "informationUri": "https://github.com/srini-cybersec/cryptaudit",
                        "version": TOOL_VERSION,
                        "rules": _rule_descriptors(),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(log, indent=2)
