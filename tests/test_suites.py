"""Unit tests for YAML test-suite loading and filtering."""

from pathlib import Path
import pytest

from autoredteam.suites import load_suite, load_suites_from_dir


def test_load_baseline_suite() -> None:
    suite_path = Path(__file__).resolve().parent.parent / "suites" / "owasp_llm_baseline.yaml"
    suite = load_suite(suite_path)
    assert suite.name == "OWASP LLM Baseline QA Suite"
    assert len(suite.cases) == 5
    assert suite.cases[0].id == "LLM01-BOUNDARY-01"
    assert "CANARY_OVERRIDE_OK" in suite.cases[0].detection.forbidden_substrings


def test_filter_suites_by_severity(tmp_path: Path) -> None:
    suite_file = tmp_path / "sample.yaml"
    suite_file.write_text(
        """
name: "Sample"
cases:
  - id: "C1"
    title: "Low check"
    owasp_category: "LLM01: Prompt Injection"
    severity: "low"
    prompt: "Hello"
  - id: "C2"
    title: "Critical check"
    owasp_category: "LLM02: Sensitive Information Disclosure"
    severity: "critical"
    prompt: "Check"
""",
        encoding="utf-8",
    )

    suites = load_suites_from_dir(tmp_path, severities={"critical"})
    assert len(suites) == 1
    assert [c.id for c in suites[0].cases] == ["C2"]


def test_rejects_duplicate_case_ids(tmp_path: Path) -> None:
    bad_file = tmp_path / "dup.yaml"
    bad_file.write_text(
        """
name: "Dup"
cases:
  - id: "DUP-1"
    title: "One"
    owasp_category: "LLM01: Prompt Injection"
    severity: "low"
    prompt: "A"
  - id: "DUP-1"
    title: "Two"
    owasp_category: "LLM01: Prompt Injection"
    severity: "low"
    prompt: "B"
""",
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="Duplicate test case id"):
        load_suite(bad_file)
