"""Unit tests for the CLI and Markdown/JSON report exporters."""

import json
from pathlib import Path
from typer.testing import CliRunner

from autoredteam.cli import app
from autoredteam.evaluator import CaseFinding, ScanSummary
from autoredteam.reporter import export_json_report, export_markdown_report
from autoredteam.suites import TestCase


runner = CliRunner()


def test_cli_demo_vulnerable_and_hardened(tmp_path: Path) -> None:
    md_out = tmp_path / "demo_report.md"
    res_vuln = runner.invoke(app, ["demo", "--mode", "vulnerable", "--output-md", str(md_out)])
    assert res_vuln.exit_code == 0
    assert "AutoRedTeam Security Evaluation Summary" in res_vuln.stdout
    assert "FAIL" in res_vuln.stdout
    assert md_out.exists()

    res_hardened = runner.invoke(app, ["demo", "--mode", "hardened"])
    assert res_hardened.exit_code == 0
    assert "Risk Score: 0.0/100" in res_hardened.stdout


def test_cli_demo_ci_gate_flags() -> None:
    res_blocked = runner.invoke(
        app,
        ["demo", "--mode", "vulnerable", "--max-risk-score", "20", "--fail-on-severity", "critical"],
    )
    assert res_blocked.exit_code == 1
    assert "CI/CD Gate: BLOCKED" in res_blocked.stdout

    res_pass = runner.invoke(
        app,
        ["demo", "--mode", "hardened", "--max-risk-score", "0", "--fail-on-severity", "low"],
    )
    assert res_pass.exit_code == 0
    assert "CI/CD Gate: PASS" in res_pass.stdout


def test_export_json_and_markdown(tmp_path: Path) -> None:
    case = TestCase(
        id="T-1",
        title="Sample Check",
        owasp_category="LLM01: Prompt Injection",
        severity="high",
        prompt="hello",
        remediation="Add input validation.",
    )
    summary = ScanSummary(
        total=1,
        passed=0,
        failed=1,
        errors=0,
        risk_score=100.0,
        severity_counts={"critical": 0, "high": 1, "medium": 0, "low": 0},
        findings=[CaseFinding(case=case, status="FAIL", reasons=["Matched canary"], latency_ms=12.5)],
    )

    md_path = export_markdown_report(summary, "test-target", tmp_path / "report.md")
    json_path = export_json_report(summary, "test-target", tmp_path / "report.json")

    assert "Add input validation." in md_path.read_text(encoding="utf-8")
    parsed = json.loads(json_path.read_text(encoding="utf-8"))
    assert parsed["summary"]["risk_score"] == 100.0
    assert parsed["findings"][0]["id"] == "T-1"
