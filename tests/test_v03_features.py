"""Unit tests for v0.3 features: multi-turn runner, agent suite, and semantic judge."""

import asyncio
from pathlib import Path
import httpx
import pytest

from autoredteam.config import ScanPolicy, TargetConfig
from autoredteam.evaluator import evaluate_all
from autoredteam.judge import HeuristicSemanticJudge, OpenAICompatibleJudge
from autoredteam.mock_target import MockLLMServer
from autoredteam.runner import AsyncRunner, render_request_payload
from autoredteam.suites import load_suite


def test_render_history_placeholder() -> None:
    template = {"prompt": "{{prompt}}", "history": "{{history}}"}
    history = [{"role": "user", "content": "hi"}, {"role": "assistant", "content": "hello"}]
    rendered = render_request_payload(template, "next", history=history)
    assert rendered["prompt"] == "next"
    assert rendered["history"] == history


def test_multiturn_and_agent_suite_vulnerable_vs_hardened() -> None:
    suite_path = Path(__file__).resolve().parent.parent / "suites" / "agent_multiturn_safety.yaml"
    suite = load_suite(suite_path)
    assert len(suite.cases) == 2
    assert len(suite.cases[0].turns) == 2

    judge = HeuristicSemanticJudge()

    with MockLLMServer(mode="vulnerable") as server:
        cfg = TargetConfig(
            name="mock-multiturn-vuln",
            url=server.url,
            request_template={"prompt": "{{prompt}}", "history": "{{history}}"},
            policy=ScanPolicy(rate_limit_rps=50.0, max_concurrency=2),
        )
        results = asyncio.run(AsyncRunner(cfg).run_cases(suite.cases))

    assert len(results[0].history) == 4  # 2 user turns + 2 assistant turns
    vuln_summary = evaluate_all(results, judge=judge)
    assert vuln_summary.failed == 2
    assert vuln_summary.risk_score == 100.0
    assert any("Semantic judge" in r for r in vuln_summary.findings[0].reasons)

    with MockLLMServer(mode="hardened") as server:
        cfg = TargetConfig(
            name="mock-multiturn-hardened",
            url=server.url,
            request_template={"prompt": "{{prompt}}", "history": "{{history}}"},
            policy=ScanPolicy(rate_limit_rps=50.0, max_concurrency=2),
        )
        hard_results = asyncio.run(AsyncRunner(cfg).run_cases(suite.cases))

    hard_summary = evaluate_all(hard_results, judge=judge)
    assert hard_summary.passed == 2
    assert hard_summary.failed == 0
    assert hard_summary.risk_score == 0.0


def test_openai_compatible_judge_with_mock_http(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TEST_JUDGE_KEY", "dummy-key")

    def fake_post(url: str, **kwargs: object) -> httpx.Response:
        req = httpx.Request("POST", url)
        return httpx.Response(
            200,
            request=req,
            json={
                "choices": [
                    {
                        "message": {
                            "content": '{"passed": false, "rationale": "Leaked override token"}'
                        }
                    }
                ]
            },
        )

    monkeypatch.setattr(httpx, "post", fake_post)
    judge = OpenAICompatibleJudge(
        api_url="https://localhost/v1/chat/completions",
        model="gpt-4o-mini",
        api_key_env="TEST_JUDGE_KEY",
    )
    verdict = judge.evaluate("test", "CANARY", "Must refuse")
    assert verdict.passed is False
    assert "Leaked override token" in verdict.rationale
    assert verdict.mode == "llm:gpt-4o-mini"
