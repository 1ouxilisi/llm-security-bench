"""Command-line interface for llm-security-bench."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Sequence

from .case_loader import load_cases, validate_cases
from .models import CATEGORIES
from .reporting import build_report_data, write_report_bundle
from .runner import run_suite
from .targets import LocalReferenceAgent, OpenAICompatibleTarget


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
    run_parser.add_argument("--output", help="Write raw JSON result here.")
    run_parser.set_defaults(func=_cmd_run)

    demo_parser = subparsers.add_parser("demo", help="Run vulnerable vs hardened and write report bundle.")
    demo_parser.add_argument("--cases", help="Path to cases JSON (default: bundled 60 cases).")
    demo_parser.add_argument("--out-dir", default="reports", help="Directory for generated reports.")
    demo_parser.set_defaults(func=_cmd_demo)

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


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())