#!/usr/bin/env python3
"""CryptoLedger \u2014 Cryptographic inventory & compliance audit CLI."""
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.table import Table

from scanner import Finding, risk_score, scan_path

app = typer.Typer(help="\U0001f510 CryptoLedger \u2014 Find every crypto sin in your codebase")
console = Console(stderr=True)
VERSION = "0.5.0"

SEVERITY_STYLE = {
    "CRITICAL": "red bold", "HIGH": "yellow", "MEDIUM": "cyan", "LOW": "dim",
}


def _build_json(findings: list, score: int) -> str:
    return json.dumps({
        "version": VERSION,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "risk_score": score,
        "total_findings": len(findings),
        "findings": [{"file": f.file, "line": f.line, "code": f.code,
                       "rule_id": f.rule_id, "severity": f.severity,
                       "message": f.message, "cwe": f.cwe,
                       "frameworks": f.frameworks} for f in findings],
    }, indent=2)


def _build_sarif(findings: list) -> str:
    rules = {f.rule_id: {"id": f.rule_id, "shortDescription": {"text": f.message}} for f in findings}
    sarif = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "CryptoLedger", "version": VERSION,
                                       "rules": list(rules.values())}},
                   "results": [{"ruleId": f.rule_id,
                                "level": "error" if f.severity == "CRITICAL" else "warning",
                                "message": {"text": f"{f.message} ({f.cwe})"},
                                "locations": [{"physicalLocation": {
                                    "artifactLocation": {"uri": f.file},
                                    "region": {"startLine": f.line}}}],
                                } for f in findings]}],
    }
    return json.dumps(sarif, indent=2)


def _print_table(findings: list, score: int) -> None:
    if not findings:
        console.print("\u2705 No cryptographic issues found!", style="green bold")
        return
    tbl = Table(title=f"\U0001f510 CryptoLedger Report \u2014 Risk Score: {score}/100")
    for col in ["File", "Line", "Rule", "Sev", "Message", "CWE"]:
        tbl.add_column(col)
    for f in findings:
        tbl.add_row(f.file, str(f.line), f.rule_id, f.severity, f.message, f.cwe,
                     style=SEVERITY_STYLE.get(f.severity, ""))
    console.print(tbl)
    crits = sum(1 for f in findings if f.severity == "CRITICAL")
    console.print(f"\n\U0001f4ca {len(findings)} findings | Risk: {score}/100"
                  + (f" | \U0001f6a8 {crits} CRITICAL" if crits else ""))


@app.command()
def scan(
    target: str = typer.Argument(".", help="File or directory to scan"),
    fmt: str = typer.Option("table", "--format", "-f", help="table|json|sarif"),
    threshold: Optional[int] = typer.Option(None, "--threshold", "-t",
                                            help="Exit 1 if risk score >= N"),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="Write to file"),
):
    """Scan codebase for cryptographic algorithm usage & misuse."""
    path = Path(target)
    if not path.exists():
        console.print(f"\u274c Path not found: {target}", style="red")
        raise typer.Exit(1)
    findings = scan_path(path)
    score = risk_score(findings)
    if fmt == "json":
        text = _build_json(findings, score)
    elif fmt == "sarif":
        text = _build_sarif(findings)
    else:
        _print_table(findings, score)
        text = None
    if text:
        if output:
            Path(output).write_text(text)
            console.print(f"\U0001f4be Report written to {output}")
        else:
            sys.stdout.write(text + "\n")
    if threshold is not None and score >= threshold:
        console.print(f"\n\U0001f480 Risk {score} \u2265 threshold {threshold} \u2014 GATE FAILED",
                      style="red bold")
        raise typer.Exit(1)


@app.command()
def version():
    """Print version."""
    sys.stdout.write(f"CryptoLedger v{VERSION}\n")


if __name__ == "__main__":
    app()
