"""Programmatic usage example for CryptAudit.

Run with::

    python examples/demo.py

It scans the bundled vulnerable fixture using the public API and prints a short
summary plus the JSON report, demonstrating how to embed CryptAudit in your own
tooling rather than shelling out to the CLI.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.config import build_config
from src.core.engine import Engine
from src.reporters import render_to_string

FIXTURE = Path(__file__).resolve().parent.parent / "tests" / "fixtures"


def main() -> None:
    config = build_config(min_severity="LOW")
    engine = Engine(config)
    result = engine.scan([str(FIXTURE / "vulnerable_crypto.py")])

    print(f"Risk score : {result.risk_score}/100")
    print(f"Verdict    : {result.verdict}")
    print(f"Findings   : {len(result.findings)}")
    print("-" * 60)
    for finding in result.sorted_findings()[:8]:
        print(
            f"[{finding.severity.label:8}] {finding.rule_id} "
            f"{finding.title} ({finding.file_path}:{finding.line})"
        )

    print("\nJSON report (truncated):")
    print(render_to_string(result, "json")[:400], "...")


if __name__ == "__main__":
    main()
