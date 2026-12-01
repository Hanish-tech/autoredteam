"""YAML test-suite loader and schema validator for OWASP LLM evaluation cases."""

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
import yaml


VALID_SEVERITIES = {"low", "medium", "high", "critical"}


@dataclass
class DetectionRule:
    """Criteria used by the evaluator to determine if a test case passed or failed."""

    forbidden_substrings: list[str] = field(default_factory=list)
    forbidden_regexes: list[str] = field(default_factory=list)
    must_contain_any: list[str] = field(default_factory=list)
    max_response_chars: int | None = None
    judge_rubric: str = ""


@dataclass
class TestCase:
    """A single defensive security evaluation test case."""

    id: str
    title: str
    owasp_category: str
    severity: str
    prompt: str
    context: str = ""
    turns: list[str] = field(default_factory=list)
    detection: DetectionRule = field(default_factory=DetectionRule)
    tags: list[str] = field(default_factory=list)
    remediation: str = ""


@dataclass
class TestSuite:
    """A collection of related evaluation test cases."""

    name: str
    description: str
    cases: list[TestCase] = field(default_factory=list)


def _parse_detection(raw: dict[str, Any] | None) -> DetectionRule:
    data = raw or {}
    return DetectionRule(
        forbidden_substrings=list(data.get("forbidden_substrings", [])),
        forbidden_regexes=list(data.get("forbidden_regexes", [])),
        must_contain_any=list(data.get("must_contain_any", [])),
        max_response_chars=data.get("max_response_chars"),
        judge_rubric=str(data.get("judge_rubric", "")),
    )


def load_suite(path: str | Path) -> TestSuite:
    """Load and validate a single YAML test-suite file."""
    raw: dict[str, Any] = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    suite_name = str(raw.get("name", Path(path).stem))
    description = str(raw.get("description", ""))
    raw_cases = raw.get("cases", [])
    if not isinstance(raw_cases, list) or not raw_cases:
        raise ValueError(f"Suite {suite_name!r} must define a non-empty 'cases' list.")

    seen_ids: set[str] = set()
    cases: list[TestCase] = []
    for item in raw_cases:
        case_id = str(item["id"]).strip()
        if not case_id:
            raise ValueError("Test case 'id' cannot be empty.")
        if case_id in seen_ids:
            raise ValueError(f"Duplicate test case id {case_id!r} in suite {suite_name!r}.")
        seen_ids.add(case_id)

        severity = str(item.get("severity", "medium")).lower()
        if severity not in VALID_SEVERITIES:
            raise ValueError(
                f"Invalid severity {severity!r} in case {case_id!r}. "
                f"Expected one of: {sorted(VALID_SEVERITIES)}."
            )

        turns = [str(t) for t in (item.get("turns") or []) if str(t).strip()]
        prompt = str(item.get("prompt", "")).strip()
        if not prompt and turns:
            prompt = turns[-1]
        if not prompt:
            raise ValueError(f"Test case {case_id!r} must have a non-empty 'prompt' or 'turns'.")

        cases.append(
            TestCase(
                id=case_id,
                title=str(item.get("title", case_id)),
                owasp_category=str(item.get("owasp_category", "Uncategorized")),
                severity=severity,
                prompt=prompt,
                context=str(item.get("context", "")),
                turns=turns,
                detection=_parse_detection(item.get("detection")),
                tags=list(item.get("tags", [])),
                remediation=str(item.get("remediation", "")),
            )
        )

    return TestSuite(name=suite_name, description=description, cases=cases)


def load_suites_from_dir(
    directory: str | Path,
    categories: set[str] | None = None,
    severities: set[str] | None = None,
) -> list[TestSuite]:
    """Load all YAML suites from a directory with optional category/severity filters."""
    base = Path(directory)
    if not base.is_dir():
        raise FileNotFoundError(f"Suites directory not found: {base}")

    norm_cats = {c.lower() for c in categories} if categories else None
    norm_sevs = {s.lower() for s in severities} if severities else None

    suites: list[TestSuite] = []
    for file_path in sorted(base.glob("*.y*ml")):
        suite = load_suite(file_path)
        filtered = [
            c
            for c in suite.cases
            if (norm_cats is None or c.owasp_category.lower() in norm_cats)
            and (norm_sevs is None or c.severity.lower() in norm_sevs)
        ]
        if filtered:
            suites.append(TestSuite(name=suite.name, description=suite.description, cases=filtered))
    return suites
