"""Report renderers for CryptAudit.

Each non-console renderer exposes ``render(result) -> str``; the console renderer
prints directly. :func:`render_to_string` dispatches the string-producing formats.
"""

from __future__ import annotations

from ..core.models import ScanResult
from . import csv_reporter, html, json_reporter, sarif

STRING_FORMATS = ("json", "csv", "sarif", "html")


def render_to_string(result: ScanResult, fmt: str) -> str:
    """Render *result* in a string format ('json', 'csv', 'sarif', 'html')."""
    if fmt == "json":
        return json_reporter.render(result)
    if fmt == "csv":
        return csv_reporter.render(result)
    if fmt == "sarif":
        return sarif.render(result)
    if fmt == "html":
        return html.render(result)
    raise ValueError(f"unknown format: {fmt}")
