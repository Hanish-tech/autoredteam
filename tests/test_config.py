"""Unit tests for configuration loading, env interpolation, and scope guardrails."""

from pathlib import Path
import pytest

from autoredteam.config import load_config


def test_load_valid_local_config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TEST_API_KEY", "secret-token-123")
    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text(
        """
target:
  name: "my-local-app"
  url: "http://127.0.0.1:8000/chat"
  headers:
    Authorization: "Bearer ${TEST_API_KEY}"
  request_template:
    messages:
      - role: "user"
        content: "{{prompt}}"
  response_path: "choices.0.message.content"
policy:
  rate_limit_rps: 5.0
  follow_redirects: false
""",
        encoding="utf-8",
    )

    cfg = load_config(cfg_file)
    assert cfg.name == "my-local-app"
    assert cfg.headers["Authorization"] == "Bearer secret-token-123"
    assert cfg.response_path == "choices.0.message.content"
    assert cfg.policy.rate_limit_rps == 5.0
    assert cfg.policy.follow_redirects is False


def test_blocks_unlisted_external_host(tmp_path: Path) -> None:
    cfg_file = tmp_path / "bad_host.yaml"
    cfg_file.write_text(
        """
target:
  url: "https://example.com/api/chat"
""",
        encoding="utf-8",
    )

    with pytest.raises(PermissionError, match="not in allowed_hosts"):
        load_config(cfg_file)


def test_missing_env_var_raises_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("MISSING_SECRET", raising=False)
    cfg_file = tmp_path / "missing_env.yaml"
    cfg_file.write_text(
        """
target:
  url: "http://localhost:8000/chat"
  headers:
    Authorization: "Bearer ${MISSING_SECRET}"
""",
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="MISSING_SECRET"):
        load_config(cfg_file)
