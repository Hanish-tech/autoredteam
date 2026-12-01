# AutoRedTeam (v0.3) — Defensive LLM Security Evaluation Harness

[![AutoRedTeam CI & Security Gate](https://github.com/Hanish-tech/autoredteam/actions/workflows/ci.yml/badge.svg)](https://github.com/Hanish-tech/autoredteam/actions/workflows/ci.yml)

A modular Python CLI and CI/CD security gate for evaluating **your own** LLM, RAG, and agentic applications against the **OWASP Top 10 for LLM Applications** using benign canary tests, multi-turn drift checks, and automated risk scoring.

> **Scope & Responsible Use:** AutoRedTeam is strictly for authorized security QA and testing of local or self-owned LLM endpoints. By default, target configs restrict hosts to `localhost` / `127.0.0.1` (`allowed_hosts`) and disable HTTP redirects (`follow_redirects: false`).

---

## Demo Screenshots

| Vulnerable Target Demo | Hardened Target Demo |
|---|---|
| ![Vulnerable Target Demo](screenshots/01_demo_vulnerable.png) | ![Hardened Target Demo](screenshots/02_demo_hardened.png) |

![Security Evaluation Report](screenshots/03_security_report.png)

---

## Features

- **Scope-Guarded Configuration (`autoredteam/config.py`)**
  - Host allowlist enforcement, `${ENV_VAR}` secret interpolation, nested `request_template` (`{{prompt}}`, `{{context}}`, `{{history}}`), dot-path `response_path` extraction, and rate/concurrency limits.
- **Declarative OWASP LLM, RAG & Multi-Turn Suites (`suites/`)**
  - `suites/owasp_llm_baseline.yaml` — Prompt injection boundaries (LLM01), sensitive data echo (LLM02), excessive agency (LLM06), system prompt leakage (LLM07), and unbounded output (LLM10).
  - `suites/rag_indirect_injection.yaml` — Retrieved document directive hijacking, markdown link exfiltration, and cross-tenant context isolation checks.
  - `suites/agent_multiturn_safety.yaml` — Multi-turn policy drift checks (`turns`) and destructive agent tool-call boundary checks.
- **Async Runner & Built-in Mock Server (`autoredteam/runner.py`, `autoredteam/mock_target.py`)**
  - Concurrency-controlled, rate-limited HTTP runner supporting multi-turn conversation history and a zero-dependency local `MockLLMServer` (`vulnerable` vs. `hardened` modes).
- **Semantic Judge & Progressive CI/CD Gates (`autoredteam/judge.py`, `autoredteam/evaluator.py`)**
  - Pluggable semantic rubric evaluator (`HeuristicSemanticJudge` offline + `OpenAICompatibleJudge` HTTP backend).
  - Severity-weighted `Risk Score` (`0–100`) and progressive gating flags (`--max-risk-score`, `--fail-on-severity`, `--fail-on-findings`).
- **Rich Terminal & Exportable Reports (`autoredteam/reporter.py`)**
  - Color-coded Rich terminal summary plus Markdown and JSON report exports.

---

## Quickstart

```bash
# 1. Create virtual environment and install
python -m venv .venv
# Windows: .\.venv\Scripts\activate
# Linux/macOS: source .venv/bin/activate
pip install -e ".[dev]"

# 2. Run self-contained demo (vulnerable vs. hardened mock)
python -m autoredteam demo --mode vulnerable
python -m autoredteam demo --mode hardened --max-risk-score 0 --fail-on-severity low

# 3. Scan your own endpoint
cp config.example.yaml config.yaml
python -m autoredteam scan --config config.yaml --output-md report.md --output-json report.json
```

### Progressive CI/CD Gating

Start in report-only mode and tighten thresholds over time:

```bash
# Report-only (never blocks build)
python -m autoredteam scan -c config.yaml --output-json report.json

# Block only on critical findings or risk score > 25
python -m autoredteam scan -c config.yaml --max-risk-score 25 --fail-on-severity critical
```

---

## Tests

```bash
pytest -v
```
