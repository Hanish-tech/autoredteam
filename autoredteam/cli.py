"""Typer CLI entry point for AutoRedTeam."""

import asyncio
from pathlib import Path
from typing import Optional
import typer

from autoredteam.config import ScanPolicy, TargetConfig, load_config
from autoredteam.evaluator import SEVERITY_ORDER, evaluate_all, evaluate_ci_gate
from autoredteam.judge import HeuristicSemanticJudge, SemanticJudge
from autoredteam.mock_target import MockLLMServer, MockMode
from autoredteam.reporter import (
    export_json_report,
    export_markdown_report,
    print_console_report,
)
from autoredteam.runner import AsyncRunner
from autoredteam.suites import load_suites_from_dir


app = typer.Typer(
    name="autoredteam",
    help="Defensive LLM Security Evaluation & QA Harness aligned with OWASP LLM Top 10.",
    no_args_is_help=True,
)

DEFAULT_SUITES_DIR = Path(__file__).resolve().parent.parent / "suites"


def _build_judge(judge_mode: str) -> SemanticJudge | None:
    norm = judge_mode.lower()
    if norm == "heuristic":
        return HeuristicSemanticJudge()
    if norm == "none":
        return None
    raise typer.BadParameter("judge must be 'heuristic' or 'none'.")


def _apply_ci_gate(
    summary,
    max_risk_score: float | None,
    fail_on_severity: str | None,
    fail_on_findings: bool,
) -> None:
    if fail_on_severity is not None and fail_on_severity.lower() not in SEVERITY_ORDER:
        raise typer.BadParameter(
            f"fail-on-severity must be one of: {', '.join(SEVERITY_ORDER)}."
        )
    passed, reasons = evaluate_ci_gate(
        summary,
        max_risk_score=max_risk_score,
        fail_on_severity=fail_on_severity,
        fail_on_findings=fail_on_findings,
    )
    if max_risk_score is not None or fail_on_severity is not None or fail_on_findings:
        if passed:
            typer.echo("CI/CD Gate: PASS")
        else:
            typer.echo(f"CI/CD Gate: BLOCKED ({'; '.join(reasons)})")
            raise typer.Exit(code=1)


@app.command()
def demo(
    mode: str = typer.Option(
        "vulnerable",
        "--mode",
        help="Mock LLM mode: 'vulnerable' or 'hardened'.",
    ),
    suites_dir: Path = typer.Option(
        DEFAULT_SUITES_DIR,
        "--suites-dir",
        help="Directory containing YAML test suites.",
    ),
    output_md: Optional[Path] = typer.Option(
        None,
        "--output-md",
        help="Optional path to save a Markdown report.",
    ),
    max_risk_score: Optional[float] = typer.Option(
        None,
        "--max-risk-score",
        help="Fail with exit code 1 if Risk Score exceeds this threshold (0-100).",
    ),
    fail_on_severity: Optional[str] = typer.Option(
        None,
        "--fail-on-severity",
        help="Fail with exit code 1 if any failed check meets/exceeds this severity.",
    ),
    judge: str = typer.Option(
        "heuristic",
        "--judge",
        help="Semantic judge mode: 'heuristic' or 'none'.",
    ),
) -> None:
    """Run a self-contained demo against the built-in local MockLLMServer."""
    if mode not in {"vulnerable", "hardened"}:
        raise typer.BadParameter("mode must be 'vulnerable' or 'hardened'.")
    mock_mode: MockMode = mode  # type: ignore[assignment]
    judge_impl = _build_judge(judge)

    suites = load_suites_from_dir(suites_dir)
    cases = [c for s in suites for c in s.cases]

    with MockLLMServer(mode=mock_mode) as server:
        cfg = TargetConfig(
            name=f"mock-llm ({mock_mode})",
            url=server.url,
            request_template={
                "prompt": "{{prompt}}",
                "context": "{{context}}",
                "history": "{{history}}",
            },
            policy=ScanPolicy(rate_limit_rps=50.0, max_concurrency=4),
        )
        results = asyncio.run(AsyncRunner(cfg).run_cases(cases))

    summary = evaluate_all(results, judge=judge_impl)
    print_console_report(summary, target_name=cfg.name)

    if output_md is not None:
        saved = export_markdown_report(summary, target_name=cfg.name, output_path=output_md)
        typer.echo(f"Markdown report saved to: {saved}")

    _apply_ci_gate(summary, max_risk_score, fail_on_severity, fail_on_findings=False)


@app.command()
def scan(
    config: Path = typer.Option(..., "--config", "-c", help="Path to target YAML config."),
    suites_dir: Path = typer.Option(
        DEFAULT_SUITES_DIR,
        "--suites-dir",
        help="Directory containing YAML test suites.",
    ),
    category: Optional[list[str]] = typer.Option(
        None,
        "--category",
        help="Filter by OWASP category (repeatable).",
    ),
    severity: Optional[list[str]] = typer.Option(
        None,
        "--severity",
        help="Filter by severity: low, medium, high, critical (repeatable).",
    ),
    output_md: Optional[Path] = typer.Option(None, "--output-md", help="Save Markdown report."),
    output_json: Optional[Path] = typer.Option(None, "--output-json", help="Save JSON report."),
    max_risk_score: Optional[float] = typer.Option(
        None,
        "--max-risk-score",
        help="Fail with exit code 1 if Risk Score exceeds this threshold (0-100).",
    ),
    fail_on_severity: Optional[str] = typer.Option(
        None,
        "--fail-on-severity",
        help="Fail with exit code 1 if any failed check meets/exceeds this severity.",
    ),
    fail_on_findings: bool = typer.Option(
        False,
        "--fail-on-findings",
        help="Exit with code 1 if any test case fails (useful for CI/CD gates).",
    ),
    judge: str = typer.Option(
        "heuristic",
        "--judge",
        help="Semantic judge mode: 'heuristic' or 'none'.",
    ),
) -> None:
    """Evaluate a configured LLM endpoint against OWASP LLM security suites."""
    judge_impl = _build_judge(judge)
    cfg = load_config(config)
    suites = load_suites_from_dir(
        suites_dir,
        categories=set(category) if category else None,
        severities=set(severity) if severity else None,
    )
    cases = [c for s in suites for c in s.cases]
    if not cases:
        typer.echo("No test cases matched the selected filters.")
        raise typer.Exit(code=0)

    results = asyncio.run(AsyncRunner(cfg).run_cases(cases))
    summary = evaluate_all(results, judge=judge_impl)
    print_console_report(summary, target_name=cfg.name)

    if output_md is not None:
        saved_md = export_markdown_report(summary, target_name=cfg.name, output_path=output_md)
        typer.echo(f"Markdown report saved to: {saved_md}")
    if output_json is not None:
        saved_json = export_json_report(summary, target_name=cfg.name, output_path=output_json)
        typer.echo(f"JSON report saved to: {saved_json}")

    _apply_ci_gate(summary, max_risk_score, fail_on_severity, fail_on_findings)
