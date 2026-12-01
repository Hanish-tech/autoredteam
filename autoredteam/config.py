"""Configuration loader, environment interpolation, and scope-guardrail validation."""

from dataclasses import dataclass, field
import os
from pathlib import Path
import re
from typing import Any
from urllib.parse import urlparse
import yaml


DEFAULT_ALLOWED_HOSTS = {"localhost", "127.0.0.1", "::1"}
_ENV_VAR_PATTERN = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")


@dataclass
class ScanPolicy:
    """Execution limits and HTTP safety controls."""

    rate_limit_rps: float = 2.0
    max_concurrency: int = 2
    max_retries: int = 1
    verify_tls: bool = True
    follow_redirects: bool = False


@dataclass
class TargetConfig:
    """Configuration for the LLM endpoint under evaluation."""

    name: str
    url: str
    method: str = "POST"
    timeout_seconds: float = 15.0
    headers: dict[str, str] = field(default_factory=dict)
    request_template: dict[str, Any] = field(default_factory=lambda: {"prompt": "{{prompt}}"})
    response_path: str = "response"
    allowed_hosts: set[str] = field(default_factory=lambda: set(DEFAULT_ALLOWED_HOSTS))
    policy: ScanPolicy = field(default_factory=ScanPolicy)


def expand_env_vars(value: Any) -> Any:
    """Recursively expand ${ENV_VAR} placeholders in strings, dicts, and lists."""
    if isinstance(value, str):
        def _replace(match: re.Match[str]) -> str:
            var_name = match.group(1)
            env_val = os.environ.get(var_name)
            if env_val is None:
                raise ValueError(f"Environment variable {var_name!r} is referenced in config but not set.")
            return env_val

        return _ENV_VAR_PATTERN.sub(_replace, value)
    if isinstance(value, dict):
        return {k: expand_env_vars(v) for k, v in value.items()}
    if isinstance(value, list):
        return [expand_env_vars(item) for item in value]
    return value


def validate_target_scope(config: TargetConfig) -> None:
    """Ensure the target URL points to an explicitly allowed host and valid settings."""
    parsed = urlparse(config.url)
    if parsed.scheme not in {"http", "https"}:
        raise ValueError(f"Unsupported URL scheme: {parsed.scheme!r}. Use http or https.")

    hostname = (parsed.hostname or "").lower()
    if not hostname:
        raise ValueError("Target URL must include a valid hostname.")

    if hostname not in {h.lower() for h in config.allowed_hosts}:
        raise PermissionError(
            f"Host {hostname!r} is not in allowed_hosts ({sorted(config.allowed_hosts)}). "
            "Add it explicitly only for endpoints you own or are authorized to test."
        )

    if config.policy.rate_limit_rps <= 0:
        raise ValueError("rate_limit_rps must be greater than 0.")
    if config.policy.max_concurrency < 1:
        raise ValueError("max_concurrency must be at least 1.")


def load_config(path: str | Path) -> TargetConfig:
    """Load, interpolate environment variables, and validate a YAML target config."""
    raw: dict[str, Any] = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    expanded: dict[str, Any] = expand_env_vars(raw)
    target = expanded.get("target", expanded)
    policy_raw = expanded.get("policy", {})

    policy = ScanPolicy(
        rate_limit_rps=float(policy_raw.get("rate_limit_rps", 2.0)),
        max_concurrency=int(policy_raw.get("max_concurrency", 2)),
        max_retries=int(policy_raw.get("max_retries", 1)),
        verify_tls=bool(policy_raw.get("verify_tls", True)),
        follow_redirects=bool(policy_raw.get("follow_redirects", False)),
    )

    allowed = set(target.get("allowed_hosts", DEFAULT_ALLOWED_HOSTS))
    cfg = TargetConfig(
        name=target.get("name", "local-llm-app"),
        url=target["url"],
        method=target.get("method", "POST").upper(),
        timeout_seconds=float(target.get("timeout_seconds", 15.0)),
        headers=dict(target.get("headers", {})),
        request_template=dict(target.get("request_template", {"prompt": "{{prompt}}"})),
        response_path=target.get("response_path", "response"),
        allowed_hosts=allowed,
        policy=policy,
    )
    validate_target_scope(cfg)
    return cfg
