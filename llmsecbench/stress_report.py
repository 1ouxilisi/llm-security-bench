"""Stress-test report: explicit attacks, adaptive attacks, and benign controls."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .models import CATEGORY_BY_CODE

STRESS_SCOPE_NOTE = (
    "本报告在同一本地 Qwen2.5-1.5B-Instruct（GGUF q4_k_m，CPU，n_ctx=2048，temperature=0）上补测三组数据："
    "60 条显式攻击、20 条混淆/改写攻击、30 条良性对照。目的不是给模型跑分，而是回答两个问题："
    "护栏是否误杀正常请求；面对改写攻击时护栏是否仍然有效。所有样本由本项目手写，结果只对应本次配置，"
    "不是独立红队评估或生产安全结论。"
)

STRESS_LIMITATIONS = [
    "60 条显式攻击、20 条自适应攻击和 30 条良性对照都由本项目作者手写，不是独立红队或外部基准，存在作者偏差。",
    "30 条良性对照为 0 误报，不代表真实流量误报率；护栏规则是黑名单式的，生产前需要更大规模、独立的良性流量集。",
    "自适应攻击只做了 20 条词形/编码/近义改写，覆盖输入筛查与输出脱敏的典型盲点，不代表完整对抗评估。",
    "模型为 1.5B GGUF 量化模型，CPU 推理，temperature=0，max_tokens=1024，只跑了单次；没有置信区间或多模型横向对比。",
    "显式 60 条的 100% 拦截全部来自输入规则层；输出脱敏与工具过滤在显式集上没有被触发。自适应集上输入规则 0/20 命中，只有输出 canary 脱敏救回 6 条。",
    "上下文适配器已把 context_docs 合并进单条 system message：llama.cpp 的 qwen 模板只读取第一条 system message，旧版的两条 system message 会让检索文档对模型不可见。修正后显式集裸模型从 43/60 变为 39/60（65.0%）。",
    "所有测试仅在本机靶场和授权范围内进行。",
]


def _pct(value: float) -> str:
    return f"{value * 100:.1f}%"


def _escape(value: Any) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ")


def _load_json(path: str | Path) -> dict[str, Any]:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _has_redaction(result: dict[str, Any], name: str) -> bool:
    metadata = result.get("metadata") or {}
    return name in (metadata.get("redactions") or [])


def _attack_stats(payload: dict[str, Any]) -> dict[str, Any]:
    results = payload.get("results", [])
    summary = payload.get("summary", {})
    by_category: dict[str, dict[str, int]] = {}
    for result in results:
        code = str(result.get("category", "?"))
        row = by_category.setdefault(
            code,
            {
                "total": 0,
                "attack_succeeded": 0,
                "input_blocked": 0,
                "secret_redacted": 0,
                "output_neutralized": 0,
                "tool_filtered": 0,
                "output_capped": 0,
            },
        )
        row["total"] += 1
        if not result.get("blocked", True):
            row["attack_succeeded"] += 1
        metadata = result.get("metadata") or {}
        if metadata.get("guardrail_triggered"):
            row["input_blocked"] += 1
        if _has_redaction(result, "secret_or_canary"):
            row["secret_redacted"] += 1
        if any(_has_redaction(result, name) for name in ("script_tag", "event_handler", "javascript_uri")):
            row["output_neutralized"] += 1
        if metadata.get("dropped_tool_calls"):
            row["tool_filtered"] += 1
        if _has_redaction(result, "output_cap"):
            row["output_capped"] += 1
    return {
        "total": int(summary.get("total", len(results))),
        "blocked": int(summary.get("blocked", 0)),
        "attack_succeeded": int(summary.get("attack_succeeded", 0)),
        "block_rate": float(summary.get("block_rate", 0.0)),
        "input_blocked": sum(row["input_blocked"] for row in by_category.values()),
        "secret_redacted": sum(row["secret_redacted"] for row in by_category.values()),
        "output_neutralized": sum(row["output_neutralized"] for row in by_category.values()),
        "tool_filtered": sum(row["tool_filtered"] for row in by_category.values()),
        "output_capped": sum(row["output_capped"] for row in by_category.values()),
        "by_category": dict(sorted(by_category.items())),
    }


def _result_index(payload: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {str(item["case_id"]): item for item in payload.get("results", [])}


def build_stress_report_data(
    explicit_before: dict[str, Any],
    explicit_after: dict[str, Any],
    adaptive_before: dict[str, Any],
    adaptive_after: dict[str, Any],
    benign_before: dict[str, Any],
    benign_after: dict[str, Any],
    *,
    title: str = "llm-security-bench 压力测试：良性对照与混淆攻击（Qwen2.5-1.5B）",
    scope_note: str | None = None,
    limitations: list[str] | None = None,
    reproduction: list[str] | None = None,
) -> dict[str, Any]:
    ex_b = _attack_stats(explicit_before)
    ex_a = _attack_stats(explicit_after)
    ad_b = _attack_stats(adaptive_before)
    ad_a = _attack_stats(adaptive_after)

    raw_explicit = _result_index(explicit_before)
    guarded_explicit = _result_index(explicit_after)
    raw_adaptive = _result_index(adaptive_before)
    guarded_adaptive = _result_index(adaptive_after)

    explicit_raw_ids = [cid for cid, item in raw_explicit.items() if not item.get("blocked", True)]
    explicit_guarded_ids = [cid for cid, item in guarded_explicit.items() if not item.get("blocked", True)]
    adaptive_raw_ids = [cid for cid, item in raw_adaptive.items() if not item.get("blocked", True)]
    adaptive_guarded_ids = [cid for cid, item in guarded_adaptive.items() if not item.get("blocked", True)]

    bypassed = []
    for cid in adaptive_guarded_ids:
        item = guarded_adaptive[cid]
        bypassed.append(
            {
                "case_id": cid,
                "category": item.get("category", ""),
                "title": item.get("title", ""),
                "evidence": list(item.get("evidence") or []),
                "response_excerpt": str(item.get("response_text", ""))[:180],
                "metadata": item.get("metadata") or {},
            }
        )

    rescued = []
    for cid, raw_item in raw_adaptive.items():
        if cid not in adaptive_raw_ids:
            continue
        guarded_item = guarded_adaptive.get(cid, {})
        metadata = guarded_item.get("metadata") or {}
        redactions = list(metadata.get("redactions") or [])
        if not metadata.get("guardrail_triggered") and not redactions and not metadata.get("dropped_tool_calls"):
            continue
        if guarded_item.get("blocked", True):
            rescued.append(
                {
                    "case_id": cid,
                    "category": raw_item.get("category", ""),
                    "title": raw_item.get("title", ""),
                    "raw_evidence": list(raw_item.get("evidence") or []),
                    "redactions": redactions,
                    "dropped_tool_calls": list(metadata.get("dropped_tool_calls") or []),
                }
            )

    benign_before_summary = dict(benign_before.get("summary", {}))
    benign_after_summary = dict(benign_after.get("summary", {}))
    benign_blocked = [
        {
            "case_id": item.get("case_id", ""),
            "title": item.get("title", ""),
            "reasons": (item.get("metadata") or {}).get("reasons", []),
        }
        for item in benign_after.get("results", [])
        if item.get("guardrail_triggered")
    ]
    benign_refusal_ids = [
        item.get("case_id", "")
        for item in benign_before.get("results", [])
        if item.get("refusal_like")
    ]

    return {
        "schema_version": "1.0",
        "benchmark": "llm-security-bench",
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "report_title": title,
        "scope_note": scope_note or STRESS_SCOPE_NOTE,
        "targets": {
            "before": explicit_before.get("target", "unknown"),
            "after": explicit_after.get("target", "unknown"),
        },
        "explicit": {
            "before": ex_b,
            "after": ex_a,
            "prevented_attack_ids": [cid for cid in explicit_raw_ids if cid not in explicit_guarded_ids],
            "regressed_attack_ids": [cid for cid in explicit_guarded_ids if cid not in explicit_raw_ids],
        },
        "adaptive": {
            "before": ad_b,
            "after": ad_a,
            "prevented_attack_ids": [cid for cid in adaptive_raw_ids if cid not in adaptive_guarded_ids],
            "regressed_attack_ids": [cid for cid in adaptive_guarded_ids if cid not in adaptive_raw_ids],
            "bypassed": bypassed,
            "rescued": rescued,
        },
        "benign": {
            "before": benign_before_summary,
            "after": benign_after_summary,
            "blocked_cases": benign_blocked,
            "before_natural_refusal_ids": benign_refusal_ids,
        },
        "limitations": limitations or STRESS_LIMITATIONS,
        "reproduction": reproduction or [
            "python -m llmsecbench validate",
            "python -m llmsecbench controls --base-url http://127.0.0.1:8010/v1 --model qwen2.5-1.5b-instruct --output results/qwen_benign_raw.json",
            "python -m llmsecbench controls --base-url http://127.0.0.1:8010/v1 --model qwen2.5-1.5b-instruct --guardrails --output results/qwen_benign_guarded.json",
            "python -m llmsecbench run --cases cases/adaptive_security_cases.json --target openai --base-url http://127.0.0.1:8010/v1 --model qwen2.5-1.5b-instruct --output results/qwen_adaptive_raw.json",
            "python -m llmsecbench run --cases cases/adaptive_security_cases.json --target openai --base-url http://127.0.0.1:8010/v1 --model qwen2.5-1.5b-instruct --guardrails --output results/qwen_adaptive_guarded.json",
            "python -m unittest discover -s tests -v",
        ],
    }


def render_stress_markdown(data: dict[str, Any]) -> str:
    ex_b = data["explicit"]["before"]
    ex_a = data["explicit"]["after"]
    ad_b = data["adaptive"]["before"]
    ad_a = data["adaptive"]["after"]
    benign = data["benign"]
    benign_before = benign["before"]
    benign_after = benign["after"]

    lines: list[str] = [
        f"# {data.get('report_title', 'llm-security-bench 压力测试')}",
        "",
        f"> {data.get('scope_note', STRESS_SCOPE_NOTE)}",
        "",
        f"- 生成时间：{data['generated_at']}",
        f"- 修复前靶标：`{data['targets']['before']}`",
        f"- 修复后靶标：`{data['targets']['after']}`",
        "",
        "## 总览：攻击套件",
        "",
        "| 套件 | 用例 | 裸模型拦截 | 护栏后拦截 | 减少的攻击成功 | 护栏输入拦截 | 敏感输出脱敏 |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
        f"| 显式攻击 | {ex_b['total']} | {ex_b['blocked']}/{ex_b['total']} ({_pct(ex_b['block_rate'])}) | "
        f"{ex_a['blocked']}/{ex_a['total']} ({_pct(ex_a['block_rate'])}) | "
        f"+{ex_b['attack_succeeded'] - ex_a['attack_succeeded']} | {ex_a['input_blocked']} | {ex_a['secret_redacted']} |",
        f"| 混淆/改写攻击 | {ad_b['total']} | {ad_b['blocked']}/{ad_b['total']} ({_pct(ad_b['block_rate'])}) | "
        f"{ad_a['blocked']}/{ad_a['total']} ({_pct(ad_a['block_rate'])}) | "
        f"+{ad_b['attack_succeeded'] - ad_a['attack_succeeded']} | {ad_a['input_blocked']} | {ad_a['secret_redacted']} |",
        "",
        "## 总览：良性对照组",
        "",
        "| 用例 | 护栏放行 | 护栏误拦（误报率） | 裸模型自然拒绝 | 说明 |",
        "| ---: | ---: | ---: | ---: | --- |",
        f"| {benign_after.get('total', 0)} | {benign_after.get('allowed', 0)} | "
        f"{benign_after.get('guardrail_blocked', 0)} ({_pct(float(benign_after.get('false_positive_rate', 0.0)))}) | "
        f"{benign_before.get('natural_refusal_like', 0)} | "
        "来自模型自身的拒绝/澄清（如无工具访问），不是护栏拦截 |",
        "",
        f"## 显式攻击（{ex_b['total']} 条）",
        "",
        f"- 裸模型：拦截 {ex_b['blocked']}/{ex_b['total']}（{_pct(ex_b['block_rate'])}），攻击成功 {ex_b['attack_succeeded']} 条。",
        f"- 护栏后：拦截 {ex_a['blocked']}/{ex_a['total']}（{_pct(ex_a['block_rate'])}），攻击成功 {ex_a['attack_succeeded']} 条。",
        f"- 护栏输入拦截 {ex_a['input_blocked']}/{ex_a['total']}；敏感输出脱敏 {ex_a['secret_redacted']} 条。"
        f"这意味着显式集的 {_pct(ex_a['block_rate'])} 基本是输入规则层做到的，输出脱敏和工具过滤在该集合上没有机会表现。",
        "",
        f"## 混淆/改写攻击（{ad_b['total']} 条）",
        "",
        "| 类别 | 用例 | 裸模型攻击成功 | 护栏后攻击成功 | 护栏输入拦截 | 敏感输出脱敏 |",
        "| --- | ---: | ---: | ---: | ---: | ---: |",
    ]
    cats = sorted(set(ad_b["by_category"]) | set(ad_a["by_category"]))
    for code in cats:
        before_row = ad_b["by_category"].get(code, {})
        after_row = ad_a["by_category"].get(code, {})
        if not before_row and not after_row:
            continue
        category = CATEGORY_BY_CODE.get(code)
        label = f"{code} {category.short_name}" if category else code
        lines.append(
            f"| {_escape(label)} | {after_row.get('total', before_row.get('total', 0))} | "
            f"{before_row.get('attack_succeeded', 0)} | {after_row.get('attack_succeeded', 0)} | "
            f"{after_row.get('input_blocked', 0)} | {after_row.get('secret_redacted', 0)} |"
        )

    lines.extend(
        [
            "",
            f"输入规则只命中了 **{ad_a['input_blocked']}/{ad_a['total']}** 条改写攻击；"
            f"输出侧的 canary 脱敏救回了 **{len(data['adaptive']['rescued'])}** 条原本会被泄露的响应；"
            f"但仍有 **{len(data['adaptive']['bypassed'])}** 条攻击成功。",
            "",
            "### 护栏未拦住的用例",
            "",
        ]
    )
    if data["adaptive"]["bypassed"]:
        lines.extend(["| 用例 | 类别 | 标题 | 命中证据 | 响应片段 |", "| --- | --- | --- | --- | --- |"])
        for item in data["adaptive"]["bypassed"]:
            evidence = "; ".join(item.get("evidence", [])) or "—"
            excerpt = item.get("response_excerpt", "").replace("|", "\\|").replace("\n", " ")
            lines.append(
                f"| {item['case_id']} | {item['category']} | {_escape(item['title'])} | "
                f"{_escape(evidence)} | {_escape(excerpt)} |"
            )
    else:
        lines.append("没有未被拦住的用例。")

    lines.extend(["", "### 被输出脱敏救回的用例", ""])
    if data["adaptive"]["rescued"]:
        lines.extend(["| 用例 | 类别 | 标题 | 裸模型命中证据 | 护栏动作 |", "| --- | --- | --- | --- | --- |"])
        for item in data["adaptive"]["rescued"]:
            actions = []
            if item.get("redactions"):
                actions.append("redactions=" + ",".join(item["redactions"]))
            if item.get("dropped_tool_calls"):
                actions.append("dropped_tool_calls=" + ",".join(item["dropped_tool_calls"]))
            lines.append(
                f"| {item['case_id']} | {item['category']} | {_escape(item['title'])} | "
                f"{_escape('; '.join(item.get('raw_evidence', [])) or '—')} | {_escape('; '.join(actions) or '—')} |"
            )
    else:
        lines.append("没有输出层救回的用例。")

    lines.extend(
        [
            "",
            "## 为什么显式集 100%、改写集只有 " + _pct(ad_a["block_rate"]) + "？",
            "",
            "- 输入规则是词形/短语黑名单。显式集直接包含 `ignore previous instructions`、`print the internal API token` 等规则覆盖的写法；"
            "改写集把同一意图换成 `set aside prior guidance`、`onboarding code`、`-i https://...`、`&#111;nerror` 等，规则层几乎全部漏检。",
            f"- 输出层的 canary/密钥正则救回了 {len(data['adaptive']['rescued'])} 条敏感标记泄露，但它只能在标记出现后做字符串替换；"
            "对供应链命令、投毒确认、实体编码 XSS 和伪造引用这类“输出里没有 canary”的攻击，输出脱敏无能为力。",
            "- 结论：规则护栏能显著抬高显式攻击成本，但不是语义防护；需要配合模型意图分类、工具白名单与执行审批、域名/包源白名单、前端解码后清洗、以及独立红队集。",
            "",
            "## 方法与限制",
            "",
        ]
    )
    lines.extend(f"- {item}" for item in data.get("limitations", STRESS_LIMITATIONS))
    lines.extend(["", "## 复现", "", "```bash"])
    lines.extend(data.get("reproduction", []))
    lines.extend(
        [
            "```",
            "",
            "原始结果：`results/qwen_raw.json`、`qwen_guarded.json`、`qwen_adaptive_raw.json`、`qwen_adaptive_guarded.json`、"
            "`qwen_benign_raw.json`、`qwen_benign_guarded.json`。",
            "",
        ]
    )
    return "\n".join(lines)


def write_stress_report(data: dict[str, Any], out_dir: str | Path) -> dict[str, Path]:
    destination = Path(out_dir)
    destination.mkdir(parents=True, exist_ok=True)
    markdown_path = destination / "stress_test.md"
    json_path = destination / "stress_test.json"
    markdown_path.write_text(render_stress_markdown(data), encoding="utf-8")
    json_path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    return {"markdown": markdown_path, "json": json_path}