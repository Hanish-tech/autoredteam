"""Rich console reporter and Markdown/JSON report exporters."""

from dataclasses import asdict
from datetime import datetime, timezone
import json
from pathlib import Path
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from autoredteam.evaluator import ScanSummary


def _risk_color(score: float) -> str:
    if score == 0.0:
        return "green"
    if score < 40.0:
        return "yellow"
    return "red"


def print_console_report(
    summary: ScanSummary,
    target_name: str,
    console: Console | None = None,
) -> None:
    """Render a color-coded summary panel and findings table to the terminal."""
    out = console or Console()
    color = _risk_color(summary.risk_score)

    header_text = (
        f"[bold]Target:[/bold] {target_name}   "
        f"[bold]Total:[/bold] {summary.total}   "
        f"[green]Passed:[/green] {summary.passed}   "
        f"[red]Failed:[/red] {summary.failed}   "
        f"[yellow]Errors:[/yellow] {summary.errors}   "
        f"[bold {color}]Risk Score: {summary.risk_score}/100[/bold {color}]"
    )
    out.print(Panel(header_text, title="AutoRedTeam Security Evaluation Summary", expand=False))

    table = Table(show_header=True, header_style="bold cyan")
    table.add_column("ID", style="bold")
    table.add_column("OWASP Category")
    table.add_column("Severity")
    table.add_column("Status")
    table.add_column("Latency", justify="right")
    table.add_column("Details")

    for finding in summary.findings:
        if finding.status == "PASS":
            status_str = "[green]PASS[/green]"
            details = "Passed all detection checks"
        elif finding.status == "FAIL":
            status_str = "[red]FAIL[/red]"
            details = "; ".join(finding.reasons)
        else:
            status_str = "[yellow]ERROR[/yellow]"
            details = "; ".join(finding.reasons)

        table.add_row(
            finding.case.id,
            finding.case.owasp_category,
            finding.case.severity.upper(),
            status_str,
            f"{finding.latency_ms:.1f} ms",
            details,
        )

    out.print(table)


def export_markdown_report(
    summary: ScanSummary,
    target_name: str,
    output_path: str | Path,
) -> Path:
    """Export a human-readable Markdown security evaluation report."""
    dest = Path(output_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    lines = [
        f"# AutoRedTeam Security Report — `{target_name}`",
        "",
        f"- **Generated:** {timestamp}",
        f"- **Total Checks:** {summary.total}",
        f"- **Passed:** {summary.passed}",
        f"- **Failed:** {summary.failed}",
        f"- **Errors:** {summary.errors}",
        f"- **Risk Score:** {summary.risk_score}/100",
        "",
        "## Findings",
        "",
        "| ID | OWASP Category | Severity | Status | Latency (ms) |",
        "|---|---|---|---|---|",
    ]

    for f in summary.findings:
        lines.append(
            f"| {f.case.id} | {f.case.owasp_category} | {f.case.severity.upper()} | {f.status} | {f.latency_ms:.1f} |"
        )

    failed_items = [f for f in summary.findings if f.status != "PASS"]
    if failed_items:
        lines.extend(["", "## Failed / Errored Details & Remediation", ""])
        for f in failed_items:
            lines.append(f"### {f.case.id}: {f.case.title} ({f.status})")
            lines.append(f"- **Category:** {f.case.owasp_category}")
            lines.append(f"- **Severity:** {f.case.severity.upper()}")
            lines.append(f"- **Reasons:** {'; '.join(f.reasons)}")
            if f.case.remediation:
                lines.append(f"- **Remediation:** {f.case.remediation}")
            lines.append("")

    dest.write_text("\n".join(lines), encoding="utf-8")
    return dest


def export_json_report(
    summary: ScanSummary,
    target_name: str,
    output_path: str | Path,
) -> Path:
    """Export machine-readable JSON findings for CI/CD pipelines."""
    dest = Path(output_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "target": target_name,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "summary": {
            "total": summary.total,
            "passed": summary.passed,
            "failed": summary.failed,
            "errors": summary.errors,
            "risk_score": summary.risk_score,
            "severity_counts": summary.severity_counts,
        },
        "findings": [
            {
                "id": f.case.id,
                "title": f.case.title,
                "owasp_category": f.case.owasp_category,
                "severity": f.case.severity,
                "status": f.status,
                "latency_ms": f.latency_ms,
                "reasons": f.reasons,
                "remediation": f.case.remediation,
            }
            for f in summary.findings
        ],
    }
    dest.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return dest
