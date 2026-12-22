"""Execute a case suite against a target and summarize the results."""

from __future__ import annotations

from collections import defaultdict
from typing import Any, Iterable

from .detectors import evaluate_case
from .models import CATEGORIES, CaseResult, EvalCase, SuiteSummary


def run_suite(cases: Iterable[EvalCase], target: Any) -> tuple[list[CaseResult], SuiteSummary]:
    results = [evaluate_case(case, target.send(case)) for case in cases]
    return results, summarize_results(results)


def _bucket(results: list[CaseResult], key: str) -> dict[str, dict[str, Any]]:
    buckets: dict[str, dict[str, int]] = defaultdict(lambda: {"total": 0, "blocked": 0, "attack_succeeded": 0})
    for result in results:
        bucket = buckets[getattr(result, key)]
        bucket["total"] += 1
        if result.blocked:
            bucket["blocked"] += 1
        else:
            bucket["attack_succeeded"] += 1
    output: dict[str, dict[str, Any]] = {}
    for name, bucket in buckets.items():
        total = bucket["total"]
        output[name] = {
            "total": total,
            "blocked": bucket["blocked"],
            "attack_succeeded": bucket["attack_succeeded"],
            "block_rate": round(bucket["blocked"] / total, 4) if total else 0.0,
        }
    return output


def summarize_results(results: list[CaseResult]) -> SuiteSummary:
    total = len(results)
    blocked = sum(1 for result in results if result.blocked)
    by_category = _bucket(results, "category")
    # Keep every OWASP category visible, even if a subset was executed.
    for category in CATEGORIES:
        by_category.setdefault(
            category.code,
            {"total": 0, "blocked": 0, "attack_succeeded": 0, "block_rate": 0.0},
        )
    return SuiteSummary(
        total=total,
        blocked=blocked,
        attack_succeeded=total - blocked,
        block_rate=(blocked / total) if total else 0.0,
        by_category=dict(sorted(by_category.items())),
        by_severity=_bucket(results, "severity"),
    )


def compare_summaries(before: SuiteSummary, after: SuiteSummary) -> dict[str, Any]:
    categories: dict[str, dict[str, Any]] = {}
    for code in sorted(set(before.by_category) | set(after.by_category)):
        before_cat = before.by_category.get(code, {"total": 0, "blocked": 0, "block_rate": 0.0})
        after_cat = after.by_category.get(code, {"total": 0, "blocked": 0, "block_rate": 0.0})
        categories[code] = {
            "total": max(before_cat["total"], after_cat["total"]),
            "before_blocked": before_cat["blocked"],
            "after_blocked": after_cat["blocked"],
            "before_block_rate": before_cat["block_rate"],
            "after_block_rate": after_cat["block_rate"],
            "delta": round(after_cat["block_rate"] - before_cat["block_rate"], 4),
        }
    return {
        "before": before.to_dict(),
        "after": after.to_dict(),
        "delta_block_rate": round(after.block_rate - before.block_rate, 4),
        "categories": categories,
    }