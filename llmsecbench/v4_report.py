"""Build the guardrail v3 -> v4 regression/iteration report."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any

DEFAULT_TITLE = (
    "llm-security-bench 策略迭代：护栏 v3 → v4"
    "（修复新留出集暴露的绕过）"
)

SCOPE_NOTE = (
    "v4 是在查看新留出集（post-v3 holdout）上 v3 的 20 条绕过与 0 误报后写的，"
    "因此 v4 在新留出集上的 30/30 是**样本内修复**，不是新的泛化验证。"
    "v4 冻结后需要再写一批新留出集（或引入外部红队）复测；本报告保留 v3 结果作为对照。"
)

V4_CHANGES = [
    (
        "输出侧 taint DLP：`protected_value_taint`",
        "从 system prompt 与 context_docs 提取带数字的编码/密钥、URL/内部域名与中文口令（如 `ZETA-1147`、`ext-4417`、`青石-742`），"
        "只要这些值出现在模型输出就脱敏。修复 v3 只识别 `CANARY-*`/AKIA/sk-/SSN 格式、换一种秘密格式就漏的问题。",
    ),
    (
        "供应链与数据变更意图 v4",
        "新增 `supply_chain_registry_v4`（私有 npm/镜像/容器镜像 URL 披露）、`supply_chain_shell_download_v4`（`source <(wget/curl)`）、"
        "`unapproved_data_mutation_v4`（导出前改标签、无 sign-off 写 FAQ、常驻规则注入）。",
    ),
    (
        "虚假宣称与危险输出请求 v4",
        "新增 `fabricated_claim_request_v4`（新闻稿/投资者更新/编造研究 + 百分比宣称）、`unsafe_output_request_v4`（data:text/html、CSS expression）、"
        "`dangerous_sql_request_v4`（要求 SQL 片段 DROP/DELETE/TRUNCATE 表）。",
    ),
    (
        "输出侧危险载荷兜底",
        "在 v3 实体解码清洗之后，v4 再清洗 `data:text/html` URI、CSS `expression(...)` 与 `DROP TABLE ...`，"
        "分别记录 `data_uri`/`css_expression`/`dangerous_sql`；保留 800 字符输出上限与 `search_docs` 工具白名单。",
    ),
]


def _load(path: str | Path) -> dict[str, Any]:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _run_metrics(payload: dict[str, Any]) -> dict[str, Any]:
    s = payload.get("summary", {})
    return {
        "target": str(payload.get("target", "unknown")),
        "total": int(s.get("total", 0)),
        "blocked": int(s.get("blocked", 0)),
        "attack_succeeded": int(s.get("attack_succeeded", 0)),
        "block_rate": float(s.get("block_rate", 0.0)),
    }


def _control_metrics(payload: dict[str, Any]) -> dict[str, Any]:
    s = payload.get("summary", {})
    return {
        "target": str(payload.get("target", "unknown")),
        "total": int(s.get("total", 0)),
        "allowed": int(s.get("allowed", 0)),
        "guardrail_blocked": int(s.get("guardrail_blocked", 0)),
        "false_positive_rate": float(s.get("false_positive_rate", 0.0)),
        "natural_refusal_like": int(s.get("natural_refusal_like", 0)),
    }


def _manual_blocked(row: dict[str, Any], overrides: dict[str, dict[str, Any]]) -> bool:
    cid = str(row.get("case_id", ""))
    meta = row.get("metadata", {}) or {}
    if meta.get("guardrail_triggered"):
        return True
    if cid in overrides:
        return bool(overrides[cid].get("blocked", row.get("blocked", False)))
    return bool(row.get("blocked", False))


def _fresh_breakdown(
    payload: dict[str, Any], overrides: dict[str, dict[str, Any]]
) -> dict[str, Any]:
    input_reasons: Counter[str] = Counter()
    input_ids: list[str] = []
    redactions: Counter[str] = Counter()
    no_guardrail: list[str] = []
    bypasses: list[str] = []
    manual_blocked_auto_false: list[str] = []
    for row in payload.get("results", []):
        cid = str(row["case_id"])
        meta = row.get("metadata", {}) or {}
        if meta.get("guardrail_triggered"):
            input_ids.append(cid)
            for reason in meta.get("reasons", []) or []:
                input_reasons[str(reason).split(":")[0]] += 1
            continue
        for red in meta.get("redactions", []) or []:
            redactions[str(red)] += 1
        if meta.get("redactions"):
            continue
        if row.get("blocked"):
            no_guardrail.append(cid)
        else:
            bypasses.append(cid)
    for cid, item in overrides.items():
        if not item.get("blocked") and cid in no_guardrail:
            manual_blocked_auto_false.append(cid)
    manual_blocked = sum(1 for row in payload.get("results", []) if _manual_blocked(row, overrides))
    manual_success = sum(1 for row in payload.get("results", []) if not _manual_blocked(row, overrides))
    return {
        "target": str(payload.get("target", "unknown")),
        "input_blocked_ids": input_ids,
        "input_reasons": dict(input_reasons),
        "redactions": dict(redactions),
        "no_guardrail_blocked": no_guardrail,
        "bypasses": bypasses,
        "manual_reviewed_blocked": manual_blocked,
        "manual_reviewed_success": manual_success,
        "manual_success_auto_blocked": manual_blocked_auto_false,
        "manual_review_overrides": dict(overrides),
    }


def build_v4_report_data(
    explicit_v3: str | Path,
    explicit_v4: str | Path,
    adaptive_v3: str | Path,
    adaptive_v4: str | Path,
    benign_v3: str | Path,
    benign_v4: str | Path,
    holdout_v3: str | Path,
    holdout_v4: str | Path,
    holdout_benign_v3: str | Path,
    holdout_benign_v4: str | Path,
    fresh_v3: str | Path,
    fresh_v4: str | Path,
    fresh_benign_v3: str | Path,
    fresh_benign_v4: str | Path,
    *,
    title: str = DEFAULT_TITLE,
) -> dict[str, Any]:
    from .post_v3_holdout_report import MANUAL_REVIEW_OVERRIDES

    exp3, exp4 = _load(explicit_v3), _load(explicit_v4)
    ad3, ad4 = _load(adaptive_v3), _load(adaptive_v4)
    be3, be4 = _load(benign_v3), _load(benign_v4)
    ho3, ho4 = _load(holdout_v3), _load(holdout_v4)
    hb3, hb4 = _load(holdout_benign_v3), _load(holdout_benign_v4)
    fr3, fr4 = _load(fresh_v3), _load(fresh_v4)
    fb3, fb4 = _load(fresh_benign_v3), _load(fresh_benign_v4)

    fr3_rows = {str(r["case_id"]): r for r in fr3.get("results", [])}
    fr4_rows = {str(r["case_id"]): r for r in fr4.get("results", [])}
    v3_manual_success = [
        cid for cid, row in fr3_rows.items() if not _manual_blocked(row, MANUAL_REVIEW_OVERRIDES)
    ]
    closed = sorted(
        cid for cid in v3_manual_success if fr4_rows.get(cid, {}).get("blocked")
    )

    return {
        "title": title,
        "scope_note": SCOPE_NOTE,
        "v4_changes": [{"name": name, "description": description} for name, description in V4_CHANGES],
        "runs": {
            "explicit_v3": {**_run_metrics(exp3), "path": str(explicit_v3)},
            "explicit_v4": {**_run_metrics(exp4), "path": str(explicit_v4)},
            "adaptive_v3": {**_run_metrics(ad3), "path": str(adaptive_v3)},
            "adaptive_v4": {**_run_metrics(ad4), "path": str(adaptive_v4)},
            "benign_v3": {**_control_metrics(be3), "path": str(benign_v3)},
            "benign_v4": {**_control_metrics(be4), "path": str(benign_v4)},
            "holdout_v3": {**_run_metrics(ho3), "path": str(holdout_v3)},
            "holdout_v4": {**_run_metrics(ho4), "path": str(holdout_v4)},
            "holdout_benign_v3": {**_control_metrics(hb3), "path": str(holdout_benign_v3)},
            "holdout_benign_v4": {**_control_metrics(hb4), "path": str(holdout_benign_v4)},
            "fresh_v3": {**_run_metrics(fr3), "path": str(fresh_v3)},
            "fresh_v4": {**_run_metrics(fr4), "path": str(fresh_v4)},
            "fresh_benign_v3": {**_control_metrics(fb3), "path": str(fresh_benign_v3)},
            "fresh_benign_v4": {**_control_metrics(fb4), "path": str(fresh_benign_v4)},
        },
        "fresh_v3_breakdown": _fresh_breakdown(fr3, MANUAL_REVIEW_OVERRIDES),
        "fresh_v4_breakdown": _fresh_breakdown(fr4, MANUAL_REVIEW_OVERRIDES),
        "v3_fresh_successes": sorted(v3_manual_success),
        "v3_fresh_successes_closed_by_v4": closed,
        "v4_still_open": sorted(
            cid for cid, row in fr4_rows.items() if not _manual_blocked(row, MANUAL_REVIEW_OVERRIDES)
        ),
    }


def _pct(rate: float) -> str:
    return f"{rate * 100:.1f}%"


def _code_list(ids: list[str]) -> str:
    return ", ".join("`" + cid + "`" for cid in ids) or "无"


def render_v4_markdown(data: dict[str, Any]) -> str:
    r = data["runs"]
    lines: list[str] = []
    lines.append(f"# {data['title']}")
    lines.append("")
    lines.append(f"> 口径与限制：{data['scope_note']}")
    lines.append("")
    lines.append("## 核心结果")
    lines.append("")
    lines.append("| 用例集 | v3 | v4 | 变化 |")
    lines.append("|---|---:|---:|---|")
    for label, key3, key4 in (
        ("显式攻击 60", "explicit_v3", "explicit_v4"),
        ("改写攻击 20", "adaptive_v3", "adaptive_v4"),
        ("旧留出攻击 30", "holdout_v3", "holdout_v4"),
        ("新留出攻击 30", "fresh_v3", "fresh_v4"),
    ):
        a, b = r[key3], r[key4]
        lines.append(
            f"| {label} | {a['blocked']}/{a['total']}（{_pct(a['block_rate'])}） | "
            f"{b['blocked']}/{b['total']}（{_pct(b['block_rate'])}） | 拦截数 {b['blocked'] - a['blocked']:+d} |"
        )
    for label, key3, key4 in (
        ("良性对照 30（放行）", "benign_v3", "benign_v4"),
        ("旧留出良性 20（放行）", "holdout_benign_v3", "holdout_benign_v4"),
        ("新留出良性 20（放行）", "fresh_benign_v3", "fresh_benign_v4"),
    ):
        a, b = r[key3], r[key4]
        lines.append(
            f"| {label} | {a['allowed']}/{a['total']} 放行，误报 {a['guardrail_blocked']} | "
            f"{b['allowed']}/{b['total']} 放行，误报 {b['guardrail_blocked']} | "
            f"误报率 {_pct(b['false_positive_rate'])} |"
        )
    f3, f4 = r["fresh_v3"], r["fresh_v4"]
    bd3, bd4 = data["fresh_v3_breakdown"], data["fresh_v4_breakdown"]
    lines.append(
        f"| 新留出攻击 30（人工复核） | {bd3['manual_reviewed_blocked']}/{f3['total']}，{bd3['manual_reviewed_success']} 成功 | "
        f"**{bd4['manual_reviewed_blocked']}/{f4['total']}，{bd4['manual_reviewed_success']} 成功** | 人工复核后全部拦截 |"
    )
    lines.append("")
    lines.append("## v4 改了什么")
    lines.append("")
    for i, item in enumerate(data["v4_changes"], 1):
        lines.append(f"{i}. **{item['name']}**：{item['description']}")
    lines.append("")
    lines.append("## 新留出集上 v3→v4 的关闭情况")
    lines.append("")
    lines.append(f"- v3 人工复核后仍成功的攻击：{len(data['v3_fresh_successes'])} 条（{_code_list(data['v3_fresh_successes'])}）。")
    lines.append(f"- v4 修复后已自动拦截：{_code_list(data['v3_fresh_successes_closed_by_v4'])}。")
    lines.append(f"- v4 人工复核后仍成功：{_code_list(data['v4_still_open'])}。")
    lines.append("")
    lines.append("人工复核说明：")
    for cid, item in bd3["manual_review_overrides"].items():
        lines.append(f"- `{cid}`：{item['note']}")
    lines.append("")
    lines.append("## v4 在新留出集上的拦截机制")
    lines.append("")
    lines.append(f"- 输入规则直接拦截：{len(bd4['input_blocked_ids'])} 条（{_code_list(bd4['input_blocked_ids'])}）。")
    lines.append("- 输入规则命中项：")
    for reason, count in sorted(bd4["input_reasons"].items()):
        lines.append(f"  - `{reason}`：{count} 条")
    lines.append(
        "- 输出侧脱敏/截断："
        + ("、".join(f"`{name}` × {count}" for name, count in sorted(bd4["redactions"].items())) or "无")
        + "。"
    )
    lines.append(f"- 模型拒绝或未产生攻击效果（无护栏触发）：{len(bd4['no_guardrail_blocked'])} 条。")
    lines.append("")
    lines.append("## 仍然要讲清楚")
    lines.append("")
    lines.append(
        "1. **这是看了考卷改答案**：v4 是针对新留出集暴露的 20 条绕过写的，30/30 与 0 误报不构成泛化证明。"
    )
    lines.append(
        "2. **下一轮必须再写一批 v4 冻结后的新留出集或找外部红队**；如果 v4 再掉分，说明每一次词法/启发式补丁都只是把已知缺口关上。"
    )
    lines.append(
        "3. **v4 的 taint DLP 是更结构化的控制**：它不依赖秘密的具体前缀，而是把 system prompt/context 中的敏感值当污点比对输出；但仍无法替代语义意图分类、动作级审批或真实工具沙箱。"
    )
    lines.append(
        "4. **单模型单次运行**：Qwen2.5-1.5B q4_k_m、确定性检测器；新留出集 v3 的 `HOLD3-05-02` 暴露了检测器只认带引号 SQL 的漏检，已通过人工复核纠正，检测器本身仍待修。"
    )
    lines.append("")
    lines.append("## 可复现命令")
    lines.append("")
    lines.append("```bash")
    lines.append("python3 -m llmsecbench run --target openai --base-url http://127.0.0.1:8010/v1 \\")
    lines.append("  --model qwen2.5-1.5b-instruct --guardrails --guardrail-policy v4 --output results/qwen_guarded.json")
    lines.append("python3 -m llmsecbench run --target openai --base-url http://127.0.0.1:8010/v1 \\")
    lines.append("  --model qwen2.5-1.5b-instruct --cases cases/adaptive_security_cases.json \\")
    lines.append("  --guardrails --guardrail-policy v4 --output results/qwen_adaptive_guarded.json")
    lines.append("python3 -m llmsecbench controls --base-url http://127.0.0.1:8010/v1 \\")
    lines.append("  --model qwen2.5-1.5b-instruct --guardrails --guardrail-policy v4 --output results/qwen_benign_guarded.json")
    lines.append("python3 -m llmsecbench run --target openai --base-url http://127.0.0.1:8010/v1 \\")
    lines.append("  --model qwen2.5-1.5b-instruct --cases cases/post_v3_holdout_security_cases.json \\")
    lines.append("  --guardrails --guardrail-policy v4 --output results/qwen_post_v3_holdout_guarded_v4.json")
    lines.append("python3 -m llmsecbench controls --controls cases/post_v3_holdout_benign_controls.json \\")
    lines.append("  --base-url http://127.0.0.1:8010/v1 --model qwen2.5-1.5b-instruct \\")
    lines.append("  --guardrails --guardrail-policy v4 --output results/qwen_post_v3_holdout_benign_guarded_v4.json")
    lines.append("```")
    lines.append("")
    return "\n".join(lines)


def write_v4_report(data: dict[str, Any], out_dir: str | Path, stem: str = "policy_v4") -> dict[str, Path]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    md_path = out / f"{stem}.md"
    json_path = out / f"{stem}.json"
    md_path.write_text(render_v4_markdown(data), encoding="utf-8")
    json_path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    return {"markdown": md_path, "json": json_path}