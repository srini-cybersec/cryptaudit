"""JSON report rendering."""

from __future__ import annotations

import json

from ..core.models import ScanResult


def render(result: ScanResult) -> str:
    """Serialize a scan result as pretty-printed JSON."""
    payload = {"tool": "cryptaudit", "schema_version": "1.0", **result.to_dict()}
    return json.dumps(payload, indent=2, sort_keys=False)
