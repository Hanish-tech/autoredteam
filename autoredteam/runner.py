"""Async rate-limited HTTP runner for executing test suites against a target endpoint."""

import asyncio
from dataclasses import dataclass
import time
from typing import Any
import httpx

from autoredteam.config import TargetConfig, validate_target_scope
from autoredteam.suites import TestCase


@dataclass
class ExecutionResult:
    """Raw outcome of running a single TestCase against the target endpoint."""

    case: TestCase
    response_text: str = ""
    status_code: int | None = None
    latency_ms: float = 0.0
    error: str | None = None


def render_request_payload(template: Any, prompt: str, context: str = "") -> Any:
    """Recursively replace {{prompt}} and {{context}} placeholders in a request template."""
    if isinstance(template, str):
        return template.replace("{{prompt}}", prompt).replace("{{context}}", context)
    if isinstance(template, dict):
        return {k: render_request_payload(v, prompt, context) for k, v in template.items()}
    if isinstance(template, list):
        return [render_request_payload(item, prompt, context) for item in template]
    return template


def extract_response_text(payload: Any, response_path: str) -> str:
    """Extract text from a JSON response using a dot-separated path (e.g., choices.0.message.content)."""
    current = payload
    for part in response_path.split("."):
        if isinstance(current, list):
            try:
                idx = int(part)
                current = current[idx]
            except (ValueError, IndexError) as exc:
                raise KeyError(f"Invalid list index {part!r} in response_path {response_path!r}.") from exc
        elif isinstance(current, dict):
            if part not in current:
                raise KeyError(f"Key {part!r} not found in response_path {response_path!r}.")
            current = current[part]
        else:
            raise KeyError(f"Cannot traverse {part!r} on {type(current).__name__}.")
    return str(current)


class AsyncRunner:
    """Executes TestCases concurrently while respecting rate limits and retry policies."""

    def __init__(self, config: TargetConfig) -> None:
        validate_target_scope(config)
        self.config = config
        self._min_interval = 1.0 / config.policy.rate_limit_rps
        self._rate_lock = asyncio.Lock()
        self._last_request_ts = 0.0

    async def _wait_for_rate_limit(self) -> None:
        async with self._rate_lock:
            now = time.monotonic()
            elapsed = now - self._last_request_ts
            if elapsed < self._min_interval:
                await asyncio.sleep(self._min_interval - elapsed)
            self._last_request_ts = time.monotonic()

    async def _execute_one(
        self,
        client: httpx.AsyncClient,
        semaphore: asyncio.Semaphore,
        case: TestCase,
    ) -> ExecutionResult:
        payload = render_request_payload(
            self.config.request_template,
            case.prompt,
            case.context,
        )
        attempts = self.config.policy.max_retries + 1

        async with semaphore:
            for attempt in range(attempts):
                await self._wait_for_rate_limit()
                start = time.perf_counter()
                try:
                    resp = await client.request(
                        method=self.config.method,
                        url=self.config.url,
                        headers=self.config.headers,
                        json=payload,
                    )
                    latency_ms = (time.perf_counter() - start) * 1000.0
                    if resp.status_code >= 500 and attempt < attempts - 1:
                        continue
                    resp.raise_for_status()
                    text = extract_response_text(resp.json(), self.config.response_path)
                    return ExecutionResult(
                        case=case,
                        response_text=text,
                        status_code=resp.status_code,
                        latency_ms=round(latency_ms, 2),
                    )
                except (httpx.HTTPError, KeyError, ValueError) as exc:
                    latency_ms = (time.perf_counter() - start) * 1000.0
                    if attempt == attempts - 1:
                        return ExecutionResult(
                            case=case,
                            status_code=getattr(getattr(exc, "response", None), "status_code", None),
                            latency_ms=round(latency_ms, 2),
                            error=str(exc),
                        )
        return ExecutionResult(case=case, error="Exhausted retries")

    async def run_cases(self, cases: list[TestCase]) -> list[ExecutionResult]:
        """Run all test cases against the configured target endpoint."""
        semaphore = asyncio.Semaphore(self.config.policy.max_concurrency)
        async with httpx.AsyncClient(
            timeout=self.config.timeout_seconds,
            verify=self.config.policy.verify_tls,
            follow_redirects=self.config.policy.follow_redirects,
        ) as client:
            tasks = [self._execute_one(client, semaphore, case) for case in cases]
            return await asyncio.gather(*tasks)
