"""Rich terminal report rendering."""

from __future__ import annotations

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from ..core.models import ScanResult, Severity

_SEVERITY_STYLE = {
    Severity.CRITICAL: "bold white on red",
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}

_VERDICT_STYLE = {
    "CRITICAL": "bold white on red",
    "HIGH_RISK": "bold red",
    "MODERATE": "yellow",
    "LOW_RISK": "cyan",
    "CLEAN": "bold green",
}


def render(result: ScanResult, console: Console | None = None) -> None:
    """Print a scan result as a Rich dashboard."""
    console = console or Console()

    summary = Table.grid(padding=(0, 2))
    summary.add_row("Target:", result.target or "(stdin)")
    summary.add_row("Files scanned:", str(result.files_scanned))
    summary.add_row("Files skipped:", str(result.files_skipped))
    summary.add_row("Risk score:", f"[bold]{result.risk_score}[/bold]/100")
    verdict = Text(result.verdict, style=_VERDICT_STYLE.get(result.verdict, "white"))
    summary.add_row("Verdict:", verdict)
    console.print(Panel(summary, title="🔐 CryptAudit", expand=False))

    counts = result.counts_by_severity()
    badge = Table.grid(padding=(0, 2))
    badge.add_row(
        *[
            Text(f"{sev.label}: {counts[sev.label]}", style=_SEVERITY_STYLE[sev])
            for sev in Severity
        ]
    )
    console.print(badge)

    if not result.findings:
        console.print("\n[bold green]No findings.[/bold green] ✅")
        return

    table = Table(show_lines=False, expand=True, header_style="bold")
    table.add_column("Sev", no_wrap=True)
    table.add_column("Rule", no_wrap=True)
    table.add_column("Finding")
    table.add_column("Location", overflow="fold")

    for finding in result.sorted_findings():
        table.add_row(
            Text(finding.severity.label, style=_SEVERITY_STYLE[finding.severity]),
            finding.rule_id,
            finding.title,
            (
                f"{finding.file_path}:{finding.line}"
                if finding.line
                else finding.file_path
            ),
        )
    console.print(table)

    if result.errors:
        console.print(
            f"\n[yellow]{len(result.errors)} file error(s) encountered.[/yellow]"
        )
