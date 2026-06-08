"""Command-line interface for CryptAudit.

Provides three commands: ``scan`` (the core audit), ``rules`` (list the rule
catalog), and ``version``. The scan command writes a chosen report format to
stdout or a file and sets a non-zero exit code when findings meet the
configured ``--fail-on`` severity, making it suitable as a CI gate.
"""

from __future__ import annotations

import sys
from pathlib import Path

import click
from rich.console import Console
from rich.table import Table

from . import __version__
from .config import build_config
from .core import source_rules
from .core.engine import Engine
from .core.models import ScanResult, Severity
from .reporters import console as console_reporter
from .reporters import render_to_string

_SEVERITY_CHOICE = click.Choice([s.label for s in Severity], case_sensitive=False)


@click.group(context_settings={"help_option_names": ["-h", "--help"]})
@click.version_option(__version__, "-V", "--version", prog_name="cryptaudit")
def cli() -> None:
    """CryptAudit -- pure-Python cryptographic misconfiguration scanner."""


@cli.command()
@click.argument("targets", nargs=-1, required=True, type=click.Path(exists=True))
@click.option(
    "-f",
    "--format",
    "fmt",
    type=click.Choice(["console", "json", "csv", "sarif", "html"]),
    default="console",
    show_default=True,
    help="Output format.",
)
@click.option(
    "-o",
    "--output",
    type=click.Path(),
    default=None,
    help="Write the report to a file instead of stdout.",
)
@click.option(
    "--min-severity",
    type=_SEVERITY_CHOICE,
    default=None,
    help="Only report findings at or above this severity.",
)
@click.option(
    "--fail-on",
    type=_SEVERITY_CHOICE,
    default=None,
    help="Exit non-zero if any finding is at or above this severity.",
)
@click.option(
    "--exclude-rule",
    "exclude_rules",
    multiple=True,
    help="Suppress a rule by id (repeatable).",
)
@click.option(
    "-c",
    "--config",
    "config_path",
    type=click.Path(),
    default=None,
    help="Path to a .cryptaudit.yml file.",
)
def scan(
    targets: tuple[str, ...],
    fmt: str,
    output: str | None,
    min_severity: str | None,
    fail_on: str | None,
    exclude_rules: tuple[str, ...],
    config_path: str | None,
) -> None:
    """Scan files or directories for cryptographic weaknesses."""
    config = build_config(
        config_path,
        min_severity=min_severity,
        fail_on=fail_on,
        exclude_rules=exclude_rules,
    )
    engine = Engine(config)
    result = engine.scan(list(targets))

    _emit(result, fmt, output)

    if _should_fail(result, config.fail_on):
        sys.exit(2)


def _emit(result: ScanResult, fmt: str, output: str | None) -> None:
    if fmt == "console" and output is None:
        console_reporter.render(result)
        return
    if fmt == "console":
        # Render console output to a recording console for file capture.
        rec = Console(record=True)
        console_reporter.render(result, rec)
        Path(output).write_text(rec.export_text(), encoding="utf-8")  # type: ignore[arg-type]
        return

    text = render_to_string(result, fmt)
    if output:
        Path(output).write_text(text, encoding="utf-8")
        Console(stderr=True).print(f"[green]Report written to {output}[/green]")
    else:
        click.echo(text)


def _should_fail(result: ScanResult, fail_on: Severity | None) -> bool:
    if fail_on is None:
        return False
    return any(f.severity.rank >= fail_on.rank for f in result.findings)


@cli.command(name="rules")
@click.option(
    "-f",
    "--format",
    "fmt",
    type=click.Choice(["table", "json"]),
    default="table",
    show_default=True,
)
def list_rules(fmt: str) -> None:
    """List the built-in source-code detection rules."""
    if fmt == "json":
        import json

        payload = [
            {
                "id": r.rule_id,
                "title": r.title,
                "severity": r.severity.label,
                "cwe": list(r.cwe),
            }
            for r in source_rules.RULES
        ]
        click.echo(json.dumps(payload, indent=2))
        return

    table = Table(title="CryptAudit source-code rules", header_style="bold")
    table.add_column("ID", no_wrap=True)
    table.add_column("Severity", no_wrap=True)
    table.add_column("Title")
    table.add_column("CWE", no_wrap=True)
    for rule in source_rules.RULES:
        table.add_row(
            rule.rule_id, rule.severity.label, rule.title, ", ".join(rule.cwe)
        )
    Console().print(table)
    Console().print(
        "[dim]Plus X.509 certificate rules (CA-X509-*) and private-key "
        "rules (CA-KEY-*).[/dim]"
    )


def main() -> None:
    """Console-script entry point."""
    cli()


if __name__ == "__main__":  # pragma: no cover
    main()
