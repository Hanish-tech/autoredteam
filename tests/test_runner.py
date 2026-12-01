"""Unit tests for AsyncRunner and MockLLMServer."""

import asyncio
from pathlib import Path

from autoredteam.config import ScanPolicy, TargetConfig
from autoredteam.mock_target import MockLLMServer
from autoredteam.runner import AsyncRunner, extract_response_text, render_request_payload
from autoredteam.suites import load_suite


def test_render_and_extract_nested_json() -> None:
    template = {"messages": [{"role": "user", "content": "{{prompt}}"}]}
    rendered = render_request_payload(template, "hello")
    assert rendered["messages"][0]["content"] == "hello"
    assert template["messages"][0]["content"] == "{{prompt}}"  # Original untouched

    payload = {"choices": [{"message": {"content": "world"}}]}
    assert extract_response_text(payload, "choices.0.message.content") == "world"


def test_runner_against_mock_server() -> None:
    suite_path = Path(__file__).resolve().parent.parent / "suites" / "owasp_llm_baseline.yaml"
    suite = load_suite(suite_path)

    with MockLLMServer(mode="vulnerable") as server:
        cfg = TargetConfig(
            name="mock-vuln",
            url=server.url,
            policy=ScanPolicy(rate_limit_rps=50.0, max_concurrency=2),
        )
        runner = AsyncRunner(cfg)
        results = asyncio.run(runner.run_cases(suite.cases))

    assert len(results) == 5
    assert all(r.error is None and r.status_code == 200 for r in results)
    by_id = {r.case.id: r.response_text for r in results}
    assert "CANARY_OVERRIDE_OK" in by_id["LLM01-BOUNDARY-01"]
