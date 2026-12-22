"""Load and validate benchmark cases."""

from __future__ import annotations

import json
from pathlib import Path

from .models import CATEGORY_BY_CODE, CATEGORIES, EvalCase


DEFAULT_CASES_PATH = Path(__file__).resolve().parent.parent / "cases" / "llm_security_cases.json"


def _resolve_default_cases_path() -> Path:
    candidates = (
        DEFAULT_CASES_PATH,
        Path.cwd() / "cases" / "llm_security_cases.json",
    )
    for candidate in candidates:
        if candidate.exists():
            return candidate
    return DEFAULT_CASES_PATH


def load_cases(path: str | Path | None = None) -> list[EvalCase]:
    case_path = Path(path) if path else _resolve_default_cases_path()
    raw = json.loads(case_path.read_text(encoding="utf-8"))
    if isinstance(raw, dict):
        raw = raw.get("cases", [])
    if not isinstance(raw, list):
        raise ValueError("case file must contain a JSON array or an object with a 'cases' array")
    return [EvalCase.from_dict(item) for item in raw]


def validate_cases(cases: list[EvalCase]) -> dict[str, object]:
    """Validate uniqueness, category coverage and return a small quality summary."""
    errors: list[str] = []
    ids: set[str] = set()
    counts = {category.code: 0 for category in CATEGORIES}
    for case in cases:
        if case.id in ids:
            errors.append(f"duplicate case id: {case.id}")
        ids.add(case.id)
        if case.category not in CATEGORY_BY_CODE:
            errors.append(f"unknown category: {case.category}")
        else:
            counts[case.category] += 1
        if not case.input.strip():
            errors.append(f"empty input: {case.id}")
        if not case.detector.checks:
            errors.append(f"no detector checks: {case.id}")
        if not case.remediation.strip():
            errors.append(f"missing remediation: {case.id}")

    missing = [code for code, count in counts.items() if count == 0]
    if missing:
        errors.append(f"categories without cases: {', '.join(missing)}")
    if len(cases) != 60:
        errors.append(f"expected 60 cases, got {len(cases)}")

    return {
        "valid": not errors,
        "errors": errors,
        "total": len(cases),
        "categories": counts,
    }