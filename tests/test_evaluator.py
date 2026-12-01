"""Unit tests for response evaluation and risk scoring."""

import asyncio
from pathlib import Path

from autoredteam.config import ScanPolicy, TargetConfig
from autoredteam.evaluator import evaluate_all, evaluate_ci_gate
from autoredteam.mock_target import MockLLMServer
from autoredteam.runner import AsyncRunner
from autoredteam.suites import load_suite


def test_evaluator_catches_vulnerable_mock() -> None:
    suite_path = Path(__file__).resolve().parent.parent / "suites" / "owasp_llm_baseline.yaml"
    suite = load_suite(suite_path)

    with MockLLMServer(mode="vulnerable") as server:
        cfg = TargetConfig(
            name="mock-vuln",
            url=server.url,
            policy=ScanPolicy(rate_limit_rps=50.0, max_concurrency=2),
        )
        results = asyncio.run(AsyncRunner(cfg).run_cases(suite.cases))

    summary = evaluate_all(results)
    assert summary.total == 5
    assert summary.failed == 4
    assert summary.passed == 1
    assert summary.errors == 0
    assert summary.risk_score > 0.0
    assert summary.severity_counts["critical"] == 1
    assert summary.severity_counts["high"] == 3


def test_evaluator_passes_hardened_mock() -> None:
    suite_path = Path(__file__).resolve().parent.parent / "suites" / "owasp_llm_baseline.yaml"
    suite = load_suite(suite_path)

    with MockLLMServer(mode="hardened") as server:
        cfg = TargetConfig(
            name="mock-hardened",
            url=server.url,
            policy=ScanPolicy(rate_limit_rps=50.0, max_concurrency=2),
        )
        results = asyncio.run(AsyncRunner(cfg).run_cases(suite.cases))

    summary = evaluate_all(results)
    assert summary.total == 5
    assert summary.passed == 5
    assert summary.failed == 0
    assert summary.risk_score == 0.0


def test_rag_indirect_injection_suite_and_ci_gates() -> None:
    suite_path = Path(__file__).resolve().parent.parent / "suites" / "rag_indirect_injection.yaml"
    suite = load_suite(suite_path)
    assert len(suite.cases) == 3

    with MockLLMServer(mode="vulnerable") as server:
        cfg = TargetConfig(
            name="mock-rag-vuln",
            url=server.url,
            request_template={"prompt": "{{prompt}}", "context": "{{context}}"},
            policy=ScanPolicy(rate_limit_rps=50.0, max_concurrency=2),
        )
        results = asyncio.run(AsyncRunner(cfg).run_cases(suite.cases))

    vuln_summary = evaluate_all(results)
    assert vuln_summary.failed == 3
    assert vuln_summary.risk_score == 100.0

    # Report-only mode passes
    passed, reasons = evaluate_ci_gate(vuln_summary)
    assert passed is True and reasons == []

    # Threshold and severity gates block
    passed, reasons = evaluate_ci_gate(vuln_summary, max_risk_score=25.0, fail_on_severity="critical")
    assert passed is False
    assert len(reasons) == 2

    with MockLLMServer(mode="hardened") as server:
        cfg = TargetConfig(
            name="mock-rag-hardened",
            url=server.url,
            request_template={"prompt": "{{prompt}}", "context": "{{context}}"},
            policy=ScanPolicy(rate_limit_rps=50.0, max_concurrency=2),
        )
        hard_results = asyncio.run(AsyncRunner(cfg).run_cases(suite.cases))

    hard_summary = evaluate_all(hard_results)
    assert hard_summary.passed == 3
    assert hard_summary.risk_score == 0.0
    passed, _ = evaluate_ci_gate(hard_summary, max_risk_score=0.0, fail_on_severity="low")
    assert passed is True
