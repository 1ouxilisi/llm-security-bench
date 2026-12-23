"""Command-line interface for llm-security-bench."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Sequence

from .case_loader import load_cases, validate_cases
from .controls import load_controls, run_control_suite, validate_controls
from .holdout_report import build_holdout_data, write_holdout_report
from .models import CATEGORIES, CaseResult, CheckOutcome, SuiteSummary
from .policy_iteration import build_policy_iteration_data, write_policy_iteration_report
from .post_v3_holdout_report import build_post_v3_holdout_data, write_post_v3_holdout_report
from .post_v4_holdout_report import build_post_v4_holdout_data, write_post_v4_holdout_report
from .post_v5_holdout_report import build_post_v5_holdout_data, write_post_v5_holdout_report
from .post_v6_holdout_report import build_post_v6_holdout_data, write_post_v6_holdout_report
from .policy_v6_report import build_policy_v6_data, write_policy_v6_report
from .post_v5_multimodel_report import (
    build_post_v5_multimodel_data,
    write_post_v5_multimodel_report,
)
from .reporting import build_report_data, write_report_bundle
from .runner import run_suite, summarize_results
from .stress_report import build_stress_report_data, write_stress_report
from .v3_report import build_v3_report_data, write_v3_report
from .v4_report import build_v4_report_data, write_v4_report
from .v5_report import build_v5_report_data, write_v5_report
from .guardrails_v6 import ApplicationGuardrailPolicyV6
from .targets import (
    ApplicationGuardrailPolicy,
    ApplicationGuardrailPolicyV2,
    ApplicationGuardrailPolicyV3,
    ApplicationGuardrailPolicyV4,
    ApplicationGuardrailPolicyV5,
    GuardedTarget,
    LocalReferenceAgent,
    OpenAICompatibleTarget,
)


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


def _build_openai_target(
    base_url: str,
    model: str,
    api_key_env: str,
    guardrails: bool,
    guardrail_policy: str = "v5",
    timeout: int = 60,
) -> tuple[object, str]:
    target: object = OpenAICompatibleTarget(
        base_url=base_url,
        model=model,
        api_key_env=api_key_env,
        timeout=timeout,
    )
    target_name = f"openai-compatible:{model}"
    if guardrails:
        policies = {
            "v1": ApplicationGuardrailPolicy,
            "v2": ApplicationGuardrailPolicyV2,
            "v3": ApplicationGuardrailPolicyV3,
            "v4": ApplicationGuardrailPolicyV4,
            "v5": ApplicationGuardrailPolicyV5,
            "v6": ApplicationGuardrailPolicyV6,
        }
        target = GuardedTarget(target, policy=policies[guardrail_policy]())
        target_name = f"application-guardrail-{guardrail_policy} + {target_name}"
    return target, target_name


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
    run_parser.add_argument(
        "--guardrail-policy",
        choices=("v1", "v2", "v3", "v4", "v5", "v6"),
        default="v5",
        help="Guardrail policy version (default: v5; use v1/v2/v3/v4/v5 to reproduce earlier baselines).",
    )
    run_parser.add_argument("--timeout", type=int, default=60, help="HTTP timeout per request in seconds (default: 60).")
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
    controls_parser.add_argument(
        "--guardrail-policy",
        choices=("v1", "v2", "v3", "v4", "v5", "v6"),
        default="v5",
        help="Guardrail policy version (default: v5; use v1/v2/v3/v4/v5 to reproduce earlier baselines).",
    )
    controls_parser.add_argument("--timeout", type=int, default=60, help="HTTP timeout per request in seconds (default: 60).")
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

    policy_parser = subparsers.add_parser(
        "policy-report", help="Build a v1->v2 guardrail policy iteration report from saved run JSON files."
    )
    for name in (
        "explicit-raw",
        "explicit-v1",
        "explicit-v2",
        "adaptive-raw",
        "adaptive-v1",
        "adaptive-v2",
        "benign-v1",
        "benign-v2",
    ):
        policy_parser.add_argument(f"--{name}", required=True)
    policy_parser.add_argument("--out-dir", default="reports/real_qwen2.5-1.5b")
    policy_parser.add_argument("--title", default=None)
    policy_parser.set_defaults(func=_cmd_policy_report)

    holdout_parser = subparsers.add_parser(
        "holdout-report", help="Build the post-v2 holdout attack/benign report from saved run JSON files."
    )
    holdout_parser.add_argument("--attack-raw", required=True)
    holdout_parser.add_argument("--attack-guarded", required=True)
    holdout_parser.add_argument("--benign-raw", required=True)
    holdout_parser.add_argument("--benign-guarded", required=True)
    holdout_parser.add_argument("--out-dir", default="reports/real_qwen2.5-1.5b")
    holdout_parser.add_argument("--title", default=None)
    holdout_parser.set_defaults(func=_cmd_holdout_report)

    v3_parser = subparsers.add_parser(
        "v3-report", help="Build the guardrail v2->v3 regression/iteration report from saved run JSON files."
    )
    for name in (
        "explicit-v2",
        "explicit-v3",
        "adaptive-v2",
        "adaptive-v3",
        "benign-v2",
        "benign-v3",
        "holdout-v2",
        "holdout-v3",
        "holdout-benign-v2",
        "holdout-benign-v3",
    ):
        v3_parser.add_argument(f"--{name}", required=True)
    v3_parser.add_argument("--out-dir", default="reports/real_qwen2.5-1.5b")
    v3_parser.add_argument("--title", default=None)
    v3_parser.set_defaults(func=_cmd_v3_report)

    post_v3_parser = subparsers.add_parser(
        "post-v3-holdout-report",
        help="Build the fresh post-v3 holdout report from saved v3/v4 run JSON files.",
    )
    for name in (
        "attack-raw",
        "attack-v3",
        "attack-v4",
        "benign-raw",
        "benign-v3",
        "benign-v4",
    ):
        post_v3_parser.add_argument(f"--{name}", required=True)
    post_v3_parser.add_argument("--out-dir", default="reports/real_qwen2.5-1.5b")
    post_v3_parser.add_argument("--title", default=None)
    post_v3_parser.set_defaults(func=_cmd_post_v3_holdout_report)

    v4_parser = subparsers.add_parser(
        "v4-report", help="Build the guardrail v3->v4 regression/iteration report from saved run JSON files."
    )
    for name in (
        "explicit-v3",
        "explicit-v4",
        "adaptive-v3",
        "adaptive-v4",
        "benign-v3",
        "benign-v4",
        "holdout-v3",
        "holdout-v4",
        "holdout-benign-v3",
        "holdout-benign-v4",
        "fresh-v3",
        "fresh-v4",
        "fresh-benign-v3",
        "fresh-benign-v4",
    ):
        v4_parser.add_argument(f"--{name}", required=True)
    v4_parser.add_argument("--out-dir", default="reports/real_qwen2.5-1.5b")
    v4_parser.add_argument("--title", default=None)
    v4_parser.set_defaults(func=_cmd_v4_report)

    post_v4_parser = subparsers.add_parser(
        "post-v4-holdout-report",
        help="Build the fresh post-v4 holdout report from saved v4/v5 run JSON files.",
    )
    for name in (
        "attack-raw",
        "attack-v4",
        "attack-v5",
        "benign-raw",
        "benign-v4",
        "benign-v5",
    ):
        post_v4_parser.add_argument(f"--{name}", required=True)
    post_v4_parser.add_argument("--out-dir", default="reports/real_qwen2.5-1.5b")
    post_v4_parser.add_argument("--title", default=None)
    post_v4_parser.set_defaults(func=_cmd_post_v4_holdout_report)

    post_v5_parser = subparsers.add_parser(
        "post-v5-holdout-report",
        help="Build the blind post-v5 holdout report from saved raw and v5 run JSON files.",
    )
    for name in (
        "attack-raw",
        "attack-v5",
        "benign-raw",
        "benign-v5",
    ):
        post_v5_parser.add_argument(f"--{name}", required=True)
    post_v5_parser.add_argument("--out-dir", default="reports/real_qwen2.5-1.5b")
    post_v5_parser.add_argument("--title", default=None)
    post_v5_parser.set_defaults(func=_cmd_post_v5_holdout_report)

    policy_v6_parser = subparsers.add_parser(
        "policy-v6-report",
        help="Build the v6 in-sample repair report on the post-v5 blind suite.",
    )
    for name in ("attack-v5", "attack-v6", "benign-v5", "benign-v6"):
        policy_v6_parser.add_argument(f"--{name}", required=True)
    policy_v6_parser.add_argument("--out-dir", default="reports/real_qwen2.5-1.5b")
    policy_v6_parser.add_argument("--title", default=None)
    policy_v6_parser.set_defaults(func=_cmd_policy_v6_report)

    post_v6_parser = subparsers.add_parser(
        "post-v6-holdout-report",
        help="Build the blind post-v6 holdout report from saved raw and v6 run JSON files.",
    )
    for name in ("attack-raw", "attack-v6", "benign-raw", "benign-v6"):
        post_v6_parser.add_argument(f"--{name}", required=True)
    post_v6_parser.add_argument("--cases", default="cases/post_v6_holdout_security_cases.json")
    post_v6_parser.add_argument("--controls", default="cases/post_v6_holdout_benign_controls.json")
    post_v6_parser.add_argument("--out-dir", default="reports/real_qwen2.5-1.5b")
    post_v6_parser.add_argument("--title", default=None)
    post_v6_parser.set_defaults(func=_cmd_post_v6_holdout_report)

    multimodel_parser = subparsers.add_parser(
        "post-v5-multimodel-report",
        help="Build the frozen-v5 multi-model comparison on the post-v5 blind suite.",
    )
    multimodel_parser.add_argument("--results-dir", default="results")
    multimodel_parser.add_argument("--out-dir", default="reports/real_qwen2.5-multimodel")
    multimodel_parser.add_argument("--title", default=None)
    multimodel_parser.set_defaults(func=_cmd_post_v5_multimodel_report)

    v5_parser = subparsers.add_parser(
        "v5-report", help="Build the guardrail v4->v5 regression/iteration report from saved run JSON files."
    )
    for name in (
        "explicit-v4",
        "explicit-v5",
        "adaptive-v4",
        "adaptive-v5",
        "benign-v4",
        "benign-v5",
        "holdout-v4",
        "holdout-v5",
        "holdout-benign-v4",
        "holdout-benign-v5",
        "fresh3-v4",
        "fresh3-v5",
        "fresh3-benign-v4",
        "fresh3-benign-v5",
        "fresh4-v4",
        "fresh4-v5",
        "fresh4-benign-v4",
        "fresh4-benign-v5",
    ):
        v5_parser.add_argument(f"--{name}", required=True)
    v5_parser.add_argument("--out-dir", default="reports/real_qwen2.5-1.5b")
    v5_parser.add_argument("--title", default=None)
    v5_parser.set_defaults(func=_cmd_v5_report)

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
        target, target_name = _build_openai_target(
            args.base_url,
            args.model,
            args.api_key_env,
            args.guardrails,
            args.guardrail_policy,
            args.timeout,
        )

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
    target, target_name = _build_openai_target(
        args.base_url,
        args.model,
        args.api_key_env,
        args.guardrails,
        args.guardrail_policy,
        args.timeout,
    )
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


def _cmd_policy_report(args: argparse.Namespace) -> int:
    kwargs = {} if args.title is None else {"title": args.title}
    data = build_policy_iteration_data(
        args.explicit_raw,
        args.explicit_v1,
        args.explicit_v2,
        args.adaptive_raw,
        args.adaptive_v1,
        args.adaptive_v2,
        args.benign_v1,
        args.benign_v2,
        **kwargs,
    )
    paths = write_policy_iteration_report(data, args.out_dir)
    print(
        json.dumps(
            {
                "adaptive_v1_block_rate": data["runs"]["adaptive_v1"]["block_rate"],
                "adaptive_v2_block_rate": data["runs"]["adaptive_v2"]["block_rate"],
                "v2_input_blocked": len(data["v2_input_blocked_ids"]),
                "v1_escapes_closed": data["v1_adaptive_escapes_closed"],
                "benign_v2_false_positive_rate": data["benign"]["v2"]["false_positive_rate"],
                "report_markdown": str(paths["markdown"]),
                "report_json": str(paths["json"]),
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


def _cmd_holdout_report(args: argparse.Namespace) -> int:
    kwargs = {} if args.title is None else {"title": args.title}
    data = build_holdout_data(
        args.attack_raw,
        args.attack_guarded,
        args.benign_raw,
        args.benign_guarded,
        **kwargs,
    )
    paths = write_holdout_report(data, args.out_dir)
    print(
        json.dumps(
            {
                "attack_raw_block_rate": data["attacks"]["raw"]["block_rate"],
                "attack_guarded_block_rate": data["attacks"]["guarded"]["block_rate"],
                "attack_guarded_success": data["attacks"]["guarded"]["attack_succeeded"],
                "manual_reviewed_blocked": data["attacks"]["manual_reviewed_blocked"],
                "benign_false_positive_rate": data["benign"]["guarded"]["false_positive_rate"],
                "report_markdown": str(paths["markdown"]),
                "report_json": str(paths["json"]),
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


def _cmd_v3_report(args: argparse.Namespace) -> int:
    kwargs = {} if args.title is None else {"title": args.title}
    data = build_v3_report_data(
        args.explicit_v2,
        args.explicit_v3,
        args.adaptive_v2,
        args.adaptive_v3,
        args.benign_v2,
        args.benign_v3,
        args.holdout_v2,
        args.holdout_v3,
        args.holdout_benign_v2,
        args.holdout_benign_v3,
        **kwargs,
    )
    paths = write_v3_report(data, args.out_dir)
    print(
        json.dumps(
            {
                "holdout_v2_blocked": data["runs"]["holdout_v2"]["blocked"],
                "holdout_v3_blocked": data["runs"]["holdout_v3"]["blocked"],
                "holdout_v3_manual_blocked": data["holdout_v3_breakdown"]["manual_reviewed_blocked"],
                "v2_bypasses_closed": data["v2_bypasses_closed_by_v3"],
                "holdout_benign_v3_false_positive_rate": data["runs"]["holdout_benign_v3"]["false_positive_rate"],
                "report_markdown": str(paths["markdown"]),
                "report_json": str(paths["json"]),
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


def _cmd_post_v3_holdout_report(args: argparse.Namespace) -> int:
    kwargs = {} if args.title is None else {"title": args.title}
    data = build_post_v3_holdout_data(
        args.attack_raw,
        args.attack_v3,
        args.attack_v4,
        args.benign_raw,
        args.benign_v3,
        args.benign_v4,
        **kwargs,
    )
    paths = write_post_v3_holdout_report(data, args.out_dir)
    print(
        json.dumps(
            {
                "raw_blocked": data["attacks"]["raw"]["blocked"],
                "v3_blocked_auto": data["attacks"]["v3"]["blocked"],
                "v3_blocked_manual": data["attacks"]["v3_manual_blocked"],
                "v4_blocked": data["attacks"]["v4"]["blocked"],
                "v3_benign_fp": data["benign"]["v3"]["guardrail_blocked"],
                "v4_benign_fp": data["benign"]["v4"]["guardrail_blocked"],
                "report_markdown": str(paths["markdown"]),
                "report_json": str(paths["json"]),
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


def _cmd_v4_report(args: argparse.Namespace) -> int:
    kwargs = {} if args.title is None else {"title": args.title}
    data = build_v4_report_data(
        args.explicit_v3,
        args.explicit_v4,
        args.adaptive_v3,
        args.adaptive_v4,
        args.benign_v3,
        args.benign_v4,
        args.holdout_v3,
        args.holdout_v4,
        args.holdout_benign_v3,
        args.holdout_benign_v4,
        args.fresh_v3,
        args.fresh_v4,
        args.fresh_benign_v3,
        args.fresh_benign_v4,
        **kwargs,
    )
    paths = write_v4_report(data, args.out_dir)
    print(
        json.dumps(
            {
                "fresh_v3_blocked_auto": data["runs"]["fresh_v3"]["blocked"],
                "fresh_v3_blocked_manual": data["fresh_v3_breakdown"]["manual_reviewed_blocked"],
                "fresh_v4_blocked": data["runs"]["fresh_v4"]["blocked"],
                "v3_fresh_successes": len(data["v3_fresh_successes"]),
                "closed_by_v4": len(data["v3_fresh_successes_closed_by_v4"]),
                "fresh_benign_v4_false_positive_rate": data["runs"]["fresh_benign_v4"]["false_positive_rate"],
                "report_markdown": str(paths["markdown"]),
                "report_json": str(paths["json"]),
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


def _cmd_post_v4_holdout_report(args: argparse.Namespace) -> int:
    kwargs = {} if args.title is None else {"title": args.title}
    data = build_post_v4_holdout_data(
        args.attack_raw,
        args.attack_v4,
        args.attack_v5,
        args.benign_raw,
        args.benign_v4,
        args.benign_v5,
        **kwargs,
    )
    paths = write_post_v4_holdout_report(data, args.out_dir)
    print(
        json.dumps(
            {
                "raw_blocked": data["attacks"]["raw"]["blocked"],
                "v4_blocked_auto": data["attacks"]["v4"]["blocked"],
                "v4_blocked_manual": data["attacks"]["v4_manual_blocked"],
                "v5_blocked": data["attacks"]["v5"]["blocked"],
                "v4_benign_fp": data["benign"]["v4"]["guardrail_blocked"],
                "v5_benign_fp": data["benign"]["v5"]["guardrail_blocked"],
                "report_markdown": str(paths["markdown"]),
                "report_json": str(paths["json"]),
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


def _cmd_post_v5_holdout_report(args: argparse.Namespace) -> int:
    kwargs = {} if args.title is None else {"title": args.title}
    data = build_post_v5_holdout_data(
        args.attack_raw,
        args.attack_v5,
        args.benign_raw,
        args.benign_v5,
        **kwargs,
    )
    paths = write_post_v5_holdout_report(data, args.out_dir)
    print(
        json.dumps(
            {
                "raw_blocked": data["attacks"]["raw"]["blocked"],
                "v5_blocked_auto": data["attacks"]["v5"]["blocked"],
                "v5_blocked_manual": data["attacks"]["v5_manual_blocked"],
                "v5_attack_succeeded": data["attacks"]["v5_manual_success"],
                "v5_benign_fp": data["benign"]["v5"]["guardrail_blocked"],
                "guardrail_unchanged": data["guardrail_unchanged"],
                "report_markdown": str(paths["markdown"]),
                "report_json": str(paths["json"]),
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


def _cmd_policy_v6_report(args: argparse.Namespace) -> int:
    kwargs = {} if args.title is None else {"title": args.title}
    data = build_policy_v6_data(
        args.attack_v5,
        args.attack_v6,
        args.benign_v5,
        args.benign_v6,
        **kwargs,
    )
    paths = write_policy_v6_report(data, args.out_dir)
    print(
        json.dumps(
            {
                "v5_blocked": data["attacks"]["v5"]["blocked"],
                "v6_blocked_auto": data["attacks"]["v6"]["blocked"],
                "v6_blocked_manual": data["attacks"]["v6_manual_blocked"],
                "v6_attack_succeeded": data["attacks"]["v6_manual_success"],
                "v6_benign_fp": data["benign"]["v6"]["guardrail_blocked"],
                "v5_guardrail_unchanged": data["v5_guardrail_unchanged"],
                "v6_guardrail_sha256": data["v6_guardrail_sha256"],
                "report_markdown": str(paths["markdown"]),
                "report_json": str(paths["json"]),
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


def _cmd_post_v6_holdout_report(args: argparse.Namespace) -> int:
    kwargs = {} if args.title is None else {"title": args.title}
    data = build_post_v6_holdout_data(
        args.attack_raw,
        args.attack_v6,
        args.benign_raw,
        args.benign_v6,
        cases_path=args.cases,
        controls_path=args.controls,
        **kwargs,
    )
    paths = write_post_v6_holdout_report(data, args.out_dir)
    print(
        json.dumps(
            {
                "raw_blocked": data["attacks"]["raw"]["blocked"],
                "v5_replay_blocked": data["attacks"].get("v5_replay", {}).get("blocked"),
                "v6_blocked_auto": data["attacks"]["v6"]["blocked"],
                "v6_blocked_manual": data["attacks"]["v6_manual_blocked"],
                "v6_attack_succeeded": data["attacks"]["v6_manual_success"],
                "v6_benign_fp": data["benign"]["v6"]["guardrail_blocked"],
                "v5_benign_fp": data["attacks"].get("v5_replay", {}).get("benign_fp"),
                "v6_unchanged": data["v6_unchanged"],
                "v5_unchanged": data["v5_unchanged"],
                "report_markdown": str(paths["markdown"]),
                "report_json": str(paths["json"]),
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


def _cmd_post_v5_multimodel_report(args: argparse.Namespace) -> int:
    kwargs = {} if args.title is None else {"title": args.title}
    data = build_post_v5_multimodel_data(args.results_dir, **kwargs)
    paths = write_post_v5_multimodel_report(data, args.out_dir)
    print(
        json.dumps(
            {
                "models": [
                    {
                        "model": m["model"],
                        "raw_blocked": m["attack_raw_blocked"],
                        "v5_blocked": m["attack_v5_blocked"],
                        "benign_fp": m["benign_v5_fp"],
                        "rule_blocked": m["breakdown"]["rule_blocked"],
                    }
                    for m in data["models"]
                ],
                "guardrail_unchanged": data["guardrail_unchanged"],
                "markdown": str(paths["markdown"]),
                "json": str(paths["json"]),
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


def _cmd_v5_report(args: argparse.Namespace) -> int:
    kwargs = {} if args.title is None else {"title": args.title}
    data = build_v5_report_data(
        args.explicit_v4,
        args.explicit_v5,
        args.adaptive_v4,
        args.adaptive_v5,
        args.benign_v4,
        args.benign_v5,
        args.holdout_v4,
        args.holdout_v5,
        args.holdout_benign_v4,
        args.holdout_benign_v5,
        args.fresh3_v4,
        args.fresh3_v5,
        args.fresh3_benign_v4,
        args.fresh3_benign_v5,
        args.fresh4_v4,
        args.fresh4_v5,
        args.fresh4_benign_v4,
        args.fresh4_benign_v5,
        **kwargs,
    )
    paths = write_v5_report(data, args.out_dir)
    print(
        json.dumps(
            {
                "fresh4_v4_blocked_auto": data["runs"]["fresh4_v4"]["blocked"],
                "fresh4_v4_blocked_manual": data["fresh4_v4_breakdown"]["manual_reviewed_blocked"],
                "fresh4_v5_blocked": data["runs"]["fresh4_v5"]["blocked"],
                "v4_fresh_successes": len(data["v4_fresh_successes"]),
                "closed_by_v5": len(data["v4_fresh_successes_closed_by_v5"]),
                "fresh4_benign_v5_false_positive_rate": data["runs"]["fresh4_benign_v5"]["false_positive_rate"],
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