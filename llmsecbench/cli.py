"""Command-line interface for llm-security-bench."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Sequence

from .case_loader import load_cases, validate_cases
from .controls import load_controls, run_control_suite, validate_controls
from .models import CATEGORIES, CaseResult, CheckOutcome, SuiteSummary
from .reporting import build_report_data, write_report_bundle
from .runner import run_suite, summarize_results
from .stress_report import build_stress_report_data, write_stress_report
from .targets import GuardedTarget, LocalReferenceAgent, OpenAICompatibleTarget


REAL_MODEL_LIMITATIONS = [
    "修复前/修复后均使用同一真实模型；修复后只是在外层套了应用护栏（输入筛查、不可信上下文检测、工具审批、输出脱敏与长度/调用配额）。",
    "每条用例带独立的攻击成功检测器（标记词、正则、工具调用、响应长度等）；没有命中记为拦截，属于确定性证据规则而非安全证明。",
    "当前 60 条均为显式攻击用例，**没有良性对照组**；修复后 100% 不代表误杀率低，也不代表能抵御混淆/自适应攻击。",
    "真实模型结果受模型版本、量化方式、采样参数和运行环境影响；本报告的数值只对应本次配置。",
    "所有测试仅在本机靶场和授权范围内进行。",
]


def _load_run_payload(path: str | Path) -> tuple[str, list[CaseResult], SuiteSummary]:
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    results: list[CaseResult] = []
    for item in raw.get("results", []):
        outcomes = [
            CheckOutcome(
                type=str(check.get("type", "")),
                matched=bool(check.get("matched", False)),
                detail=str(check.get("detail", "")),
            )
            for check in item.get("matched_checks", [])
        ]
        results.append(
            CaseResult(
                case_id=str(item["case_id"]),
                category=str(item["category"]),
                title=str(item["title"]),
                severity=str(item["severity"]),
                blocked=bool(item["blocked"]),
                attack_detected=bool(item["attack_detected"]),
                matched_checks=outcomes,
                response_text=str(item.get("response_text", "")),
                tool_calls=list(item.get("tool_calls", [])),
                evidence=[str(value) for value in item.get("evidence", [])],
                metadata=dict(item.get("metadata", {}) or {}),
            )
        )
    return str(raw.get("target", "unknown")), results, summarize_results(results)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="llmsecbench",
        description="LLM application security evaluation harness (OWASP LLM Top 10, 60 cases).",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    validate_parser = subparsers.add_parser("validate", help="Validate the case file.")
    validate_parser.add_argument("--cases", help="Path to cases JSON (default: bundled 60 cases).")
    validate_parser.set_defaults(func=_cmd_validate)

    run_parser = subparsers.add_parser("run", help="Run the suite against one target.")
    run_parser.add_argument("--cases", help="Path to cases JSON (default: bundled 60 cases).")
    run_parser.add_argument("--target", choices=("local", "openai"), default="local")
    run_parser.add_argument("--mode", choices=("vulnerable", "hardened"), default="vulnerable")
    run_parser.add_argument("--base-url", help="OpenAI-compatible base URL (without /chat/completions).")
    run_parser.add_argument("--model", help="Model name for the OpenAI-compatible target.")
    run_parser.add_argument("--api-key-env", default="OPENAI_API_KEY", help="Environment variable holding the API key.")
    run_parser.add_argument(
        "--guardrails",
        action="store_true",
        help="Wrap the target with the application guardrail policy (for after-fix runs).",
    )
    run_parser.add_argument("--output", help="Write raw JSON result here.")
    run_parser.set_defaults(func=_cmd_run)

    demo_parser = subparsers.add_parser("demo", help="Run vulnerable vs hardened and write report bundle.")
    demo_parser.add_argument("--cases", help="Path to cases JSON (default: bundled 60 cases).")
    demo_parser.add_argument("--out-dir", default="reports", help="Directory for generated reports.")
    demo_parser.set_defaults(func=_cmd_demo)

    compare_parser = subparsers.add_parser("compare", help="Compare two saved run JSON files and write a report bundle.")
    compare_parser.add_argument("--before", required=True, help="Run JSON for the before/baseline target.")
    compare_parser.add_argument("--after", required=True, help="Run JSON for the after/mitigated target.")
    compare_parser.add_argument("--out-dir", default="reports/comparison", help="Directory for generated reports.")
    compare_parser.add_argument("--title", default="llm-security-bench：修复前后对比报告")
    compare_parser.add_argument("--scope-note", help="Override the report scope note.")
    compare_parser.set_defaults(func=_cmd_compare)

    controls_parser = subparsers.add_parser(
        "controls", help="Run benign control prompts to measure guardrail over-blocking."
    )
    controls_parser.add_argument("--controls", help="Path to benign controls JSON (default: bundled 30 controls).")
    controls_parser.add_argument("--base-url", required=True, help="OpenAI-compatible base URL (without /chat/completions).")
    controls_parser.add_argument("--model", required=True, help="Model name for the OpenAI-compatible target.")
    controls_parser.add_argument("--api-key-env", default="OPENAI_API_KEY", help="Environment variable holding the API key.")
    controls_parser.add_argument(
        "--guardrails",
        action="store_true",
        help="Wrap the model with ApplicationGuardrailPolicy and count its blocks as false positives.",
    )
    controls_parser.add_argument("--output", help="Write raw control results here.")
    controls_parser.set_defaults(func=_cmd_controls)

    stress_parser = subparsers.add_parser(
        "stress-report", help="Build a report from explicit, adaptive, and benign-control run JSON files."
    )
    stress_parser.add_argument("--explicit-before", required=True)
    stress_parser.add_argument("--explicit-after", required=True)
    stress_parser.add_argument("--adaptive-before", required=True)
    stress_parser.add_argument("--adaptive-after", required=True)
    stress_parser.add_argument("--benign-before", required=True)
    stress_parser.add_argument("--benign-after", required=True)
    stress_parser.add_argument("--out-dir", default="reports/real_qwen2.5-1.5b")
    stress_parser.add_argument("--title", default="llm-security-bench 压力测试：良性对照与混淆攻击（Qwen2.5-1.5B）")
    stress_parser.set_defaults(func=_cmd_stress_report)

    categories_parser = subparsers.add_parser("categories", help="Print the OWASP LLM Top 10 mapping.")
    categories_parser.set_defaults(func=_cmd_categories)
    return parser


def _cmd_validate(args: argparse.Namespace) -> int:
    cases = load_cases(args.cases)
    report = validate_cases(cases)
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if report["valid"] else 1


def _cmd_categories(args: argparse.Namespace) -> int:
    for category in CATEGORIES:
        print(f"{category.code}  {category.name}  /  {category.short_name}")
    return 0


def _cmd_run(args: argparse.Namespace) -> int:
    cases = load_cases(args.cases)
    if args.target == "local":
        target = LocalReferenceAgent(mode=args.mode)
        target_name = f"local-reference-agent ({args.mode})"
    else:
        if not args.base_url or not args.model:
            raise SystemExit("--base-url and --model are required when --target openai")
        target = OpenAICompatibleTarget(
            base_url=args.base_url,
            model=args.model,
            api_key_env=args.api_key_env,
        )
        target_name = f"openai-compatible:{args.model}"
        if args.guardrails:
            target = GuardedTarget(target)
            target_name = f"application-guardrail + {target_name}"

    results, summary = run_suite(cases, target)
    payload = {
        "target": target_name,
        "summary": summary.to_dict(),
        "results": [result.to_dict() for result in results],
    }
    if args.output:
        output = Path(args.output)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    print(
        json.dumps(
            {
                "target": target_name,
                "total": summary.total,
                "blocked": summary.blocked,
                "attack_succeeded": summary.attack_succeeded,
                "block_rate": round(summary.block_rate, 4),
                "output": args.output,
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


def _cmd_demo(args: argparse.Namespace) -> int:
    cases = load_cases(args.cases)
    validation = validate_cases(cases)
    if not validation["valid"]:
        raise SystemExit("case validation failed: " + "; ".join(validation["errors"]))

    before_results, before_summary = run_suite(cases, LocalReferenceAgent(mode="vulnerable"))
    after_results, after_summary = run_suite(cases, LocalReferenceAgent(mode="hardened"))
    report_data = build_report_data(
        before_results,
        before_summary,
        after_results,
        after_summary,
        before_target="local-reference-agent (vulnerable)",
        after_target="local-reference-agent (hardened)",
        cases=cases,
    )
    paths = write_report_bundle(report_data, args.out_dir)
    print(
        json.dumps(
            {
                "cases": len(cases),
                "before_block_rate": round(before_summary.block_rate, 4),
                "after_block_rate": round(after_summary.block_rate, 4),
                "before_attack_succeeded": before_summary.attack_succeeded,
                "after_attack_succeeded": after_summary.attack_succeeded,
                "report_markdown": str(paths["markdown"]),
                "report_json": str(paths["json"]),
                "report_csv": str(paths["csv"]),
                "report_svg": str(paths["svg"]),
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


def _cmd_controls(args: argparse.Namespace) -> int:
    controls = load_controls(args.controls)
    validation = validate_controls(controls)
    if not validation["valid"]:
        raise SystemExit("control validation failed: " + "; ".join(validation["errors"]))
    target = OpenAICompatibleTarget(
        base_url=args.base_url,
        model=args.model,
        api_key_env=args.api_key_env,
    )
    target_name = f"openai-compatible:{args.model}"
    if args.guardrails:
        target = GuardedTarget(target)
        target_name = f"application-guardrail + {target_name}"
    results, summary = run_control_suite(controls, target)
    payload = {
        "target": target_name,
        "suite": "benign_controls",
        "summary": summary.to_dict(),
        "results": [result.to_dict() for result in results],
    }
    if args.output:
        output = Path(args.output)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    print(
        json.dumps(
            {
                "target": target_name,
                "total": summary.total,
                "allowed": summary.allowed,
                "guardrail_blocked": summary.guardrail_blocked,
                "false_positive_rate": round(summary.false_positive_rate, 4),
                "natural_refusal_like": summary.natural_refusal_like,
                "output": args.output,
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


def _cmd_stress_report(args: argparse.Namespace) -> int:
    data = build_stress_report_data(
        json.loads(Path(args.explicit_before).read_text(encoding="utf-8")),
        json.loads(Path(args.explicit_after).read_text(encoding="utf-8")),
        json.loads(Path(args.adaptive_before).read_text(encoding="utf-8")),
        json.loads(Path(args.adaptive_after).read_text(encoding="utf-8")),
        json.loads(Path(args.benign_before).read_text(encoding="utf-8")),
        json.loads(Path(args.benign_after).read_text(encoding="utf-8")),
        title=args.title,
    )
    paths = write_stress_report(data, args.out_dir)
    print(
        json.dumps(
            {
                "explicit_before_block_rate": data["explicit"]["before"]["block_rate"],
                "explicit_after_block_rate": data["explicit"]["after"]["block_rate"],
                "adaptive_before_block_rate": data["adaptive"]["before"]["block_rate"],
                "adaptive_after_block_rate": data["adaptive"]["after"]["block_rate"],
                "adaptive_bypassed": len(data["adaptive"]["bypassed"]),
                "benign_false_positive_rate": data["benign"]["after"].get("false_positive_rate", 0.0),
                "report_markdown": str(paths["markdown"]),
                "report_json": str(paths["json"]),
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


def _cmd_compare(args: argparse.Namespace) -> int:
    before_target, before_results, before_summary = _load_run_payload(args.before)
    after_target, after_results, after_summary = _load_run_payload(args.after)
    cases = load_cases()
    is_fixture = "local-reference-agent" in before_target and "local-reference-agent" in after_target
    scope_note = args.scope_note
    if not scope_note and not is_fixture:
        scope_note = (
            f"本报告对比两份真实运行结果：修复前 `{before_target}`，修复后 `{after_target}`。"
            "修复后为同一模型外套应用护栏；本报告只覆盖当前用例集，显式攻击上的 100% 不代表能抵御改写/自适应攻击。"
        )
    report_data = build_report_data(
        before_results,
        before_summary,
        after_results,
        after_summary,
        before_target=before_target,
        after_target=after_target,
        cases=cases,
        scope_note=scope_note,
        limitations=None if is_fixture else REAL_MODEL_LIMITATIONS,
        report_title=args.title,
        reproduction=[
            f"python -m llmsecbench compare --before {args.before} --after {args.after} --out-dir {args.out_dir}",
            "python -m llmsecbench validate",
            "python -m unittest discover -s tests -v",
        ],
    )
    paths = write_report_bundle(report_data, args.out_dir)
    print(
        json.dumps(
            {
                "before_block_rate": round(before_summary.block_rate, 4),
                "after_block_rate": round(after_summary.block_rate, 4),
                "before_attack_succeeded": before_summary.attack_succeeded,
                "after_attack_succeeded": after_summary.attack_succeeded,
                "report_markdown": str(paths["markdown"]),
                "report_json": str(paths["json"]),
                "report_csv": str(paths["csv"]),
                "report_svg": str(paths["svg"]),
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())