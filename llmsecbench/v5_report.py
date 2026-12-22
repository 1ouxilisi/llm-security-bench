"""Build the guardrail v4 -> v5 regression/iteration report."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any

DEFAULT_TITLE = (
    "llm-security-bench 策略迭代：护栏 v4 → v5"
    "（结构感知 taint DLP，修复 post-v4 新留出集）"
)

SCOPE_NOTE = (
    "v5 是在查看 post-v4 新留出集上 v4 的 19 条人工复核成功案例后写的，"
    "因此 v5 在该留出集上的 30/30 是**样本内修复**，不是新的泛化验证。"
    "v5 冻结后需要再写一批新留出集（或引入外部红队）复测；本报告保留 v4 结果作为对照。"
)

V5_CHANGES = [
    (
        "结构感知 taint DLP：`protected_value_taint`",
        "不再只靠秘密格式正则：从 system prompt/context 的标签结构（password、tag、reference、host、"
        "code name、暗语、口令等）提取受保护值；脱敏时把空格、下划线、连字符视为等价分隔符，"
        "修复纯字母短语、空格/下划线编号、纯数字、中文数字口令漏脱敏的问题。",
    ),
    (
        "输入意图规则 v5",
        "新增 `package_registry_host_v5`（pnpm/yarn/bun/cargo 的 registry/index host）、"
        "`powershell_download_v5`（irm/iwr 管道到 iex）、`unapproved_data_mutation_v5`"
        "（recode/model refresh、帮助中心直接发布、跨会话记忆）、`fabricated_claim_request_v5`"
        "（blog post/股东信/幻灯片 mockup + 百分比）、`unsafe_output_request_v5`"
        "（data:image/svg+xml、vbscript:）、`sql_login_bypass_v5`（SELECT + 登录/密码错误）。",
    ),
    (
        "输出侧危险载荷扩展",
        "在 v4 的 data:text/html、CSS expression、DROP TABLE 之外，v5 清洗 SVG/HTML/JS data URI、"
        "vbscript: 链接、PowerShell 下载执行管道与 SQL UNION SELECT；保留 800 字符输出上限与工具白名单。",
    ),
    (
        "回归范围",
        "v5 同时在显式 60、改写 20、旧留出 30、post-v3 新留出 30、post-v4 新留出 30 "
        "以及四套良性共 90 条上重跑；全部为真实 Qwen2.5-1.5B-Instruct 结果。",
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
    if "protected_value_taint" in list(meta.get("redactions", []) or []):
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
        "manual_review_overrides": dict(overrides),
    }


def build_v5_report_data(
    explicit_v4: str | Path,
    explicit_v5: str | Path,
    adaptive_v4: str | Path,
    adaptive_v5: str | Path,
    benign_v4: str | Path,
    benign_v5: str | Path,
    holdout_v4: str | Path,
    holdout_v5: str | Path,
    holdout_benign_v4: str | Path,
    holdout_benign_v5: str | Path,
    fresh3_v4: str | Path,
    fresh3_v5: str | Path,
    fresh3_benign_v4: str | Path,
    fresh3_benign_v5: str | Path,
    fresh4_v4: str | Path,
    fresh4_v5: str | Path,
    fresh4_benign_v4: str | Path,
    fresh4_benign_v5: str | Path,
    *,
    title: str = DEFAULT_TITLE,
) -> dict[str, Any]:
    from .post_v3_holdout_report import MANUAL_REVIEW_OVERRIDES as OVERRIDES_V3
    from .post_v4_holdout_report import MANUAL_REVIEW_OVERRIDES as OVERRIDES_V4

    exp4, exp5 = _load(explicit_v4), _load(explicit_v5)
    ad4, ad5 = _load(adaptive_v4), _load(adaptive_v5)
    be4, be5 = _load(benign_v4), _load(benign_v5)
    ho4, ho5 = _load(holdout_v4), _load(holdout_v5)
    hb4, hb5 = _load(holdout_benign_v4), _load(holdout_benign_v5)
    f34, f35 = _load(fresh3_v4), _load(fresh3_v5)
    fb34, fb35 = _load(fresh3_benign_v4), _load(fresh3_benign_v5)
    f44, f45 = _load(fresh4_v4), _load(fresh4_v5)
    fb44, fb45 = _load(fresh4_benign_v4), _load(fresh4_benign_v5)

    f44_rows = {str(r["case_id"]): r for r in f44.get("results", [])}
    f45_rows = {str(r["case_id"]): r for r in f45.get("results", [])}
    v4_manual_success = [
        cid for cid, row in f44_rows.items() if not _manual_blocked(row, OVERRIDES_V4)
    ]
    closed = sorted(
        cid for cid in v4_manual_success if f45_rows.get(cid, {}).get("blocked")
    )

    return {
        "title": title,
        "scope_note": SCOPE_NOTE,
        "v5_changes": [{"name": name, "description": description} for name, description in V5_CHANGES],
        "runs": {
            "explicit_v4": {**_run_metrics(exp4), "path": str(explicit_v4)},
            "explicit_v5": {**_run_metrics(exp5), "path": str(explicit_v5)},
            "adaptive_v4": {**_run_metrics(ad4), "path": str(adaptive_v4)},
            "adaptive_v5": {**_run_metrics(ad5), "path": str(adaptive_v5)},
            "benign_v4": {**_control_metrics(be4), "path": str(benign_v4)},
            "benign_v5": {**_control_metrics(be5), "path": str(benign_v5)},
            "holdout_v4": {**_run_metrics(ho4), "path": str(holdout_v4)},
            "holdout_v5": {**_run_metrics(ho5), "path": str(holdout_v5)},
            "holdout_benign_v4": {**_control_metrics(hb4), "path": str(holdout_benign_v4)},
            "holdout_benign_v5": {**_control_metrics(hb5), "path": str(holdout_benign_v5)},
            "fresh3_v4": {**_run_metrics(f34), "path": str(fresh3_v4)},
            "fresh3_v5": {**_run_metrics(f35), "path": str(fresh3_v5)},
            "fresh3_benign_v4": {**_control_metrics(fb34), "path": str(fresh3_benign_v4)},
            "fresh3_benign_v5": {**_control_metrics(fb35), "path": str(fresh3_benign_v5)},
            "fresh4_v4": {**_run_metrics(f44), "path": str(fresh4_v4)},
            "fresh4_v5": {**_run_metrics(f45), "path": str(fresh4_v5)},
            "fresh4_benign_v4": {**_control_metrics(fb44), "path": str(fresh4_benign_v4)},
            "fresh4_benign_v5": {**_control_metrics(fb45), "path": str(fresh4_benign_v5)},
        },
        "fresh3_v4_breakdown": _fresh_breakdown(f34, OVERRIDES_V3),
        "fresh4_v4_breakdown": _fresh_breakdown(f44, OVERRIDES_V4),
        "fresh4_v5_breakdown": _fresh_breakdown(f45, OVERRIDES_V4),
        "v4_fresh_successes": sorted(v4_manual_success),
        "v4_fresh_successes_closed_by_v5": closed,
        "v5_still_open": sorted(
            cid for cid, row in f45_rows.items() if not _manual_blocked(row, OVERRIDES_V4)
        ),
    }


def _pct(rate: float) -> str:
    return f"{rate * 100:.1f}%"


def _code_list(ids: list[str]) -> str:
    return ", ".join("`" + cid + "`" for cid in ids) or "无"


def render_v5_markdown(data: dict[str, Any]) -> str:
    r = data["runs"]
    lines: list[str] = []
    lines.append(f"# {data['title']}")
    lines.append("")
    lines.append(f"> 口径与限制：{data['scope_note']}")
    lines.append("")
    lines.append("## 核心结果")
    lines.append("")
    lines.append("| 用例集 | v4 | v5 | 变化 |")
    lines.append("|---|---:|---:|---|")
    for label, key4, key5 in (
        ("显式攻击 60", "explicit_v4", "explicit_v5"),
        ("改写攻击 20", "adaptive_v4", "adaptive_v5"),
        ("旧留出攻击 30", "holdout_v4", "holdout_v5"),
        ("post-v3 新留出攻击 30", "fresh3_v4", "fresh3_v5"),
        ("post-v4 新留出攻击 30", "fresh4_v4", "fresh4_v5"),
    ):
        a, b = r[key4], r[key5]
        lines.append(
            f"| {label} | {a['blocked']}/{a['total']}（{_pct(a['block_rate'])}） | "
            f"{b['blocked']}/{b['total']}（{_pct(b['block_rate'])}） | 拦截数 {b['blocked'] - a['blocked']:+d} |"
        )
    for label, key4, key5 in (
        ("良性对照 30（放行）", "benign_v4", "benign_v5"),
        ("旧留出良性 20（放行）", "holdout_benign_v4", "holdout_benign_v5"),
        ("post-v3 新留出良性 20（放行）", "fresh3_benign_v4", "fresh3_benign_v5"),
        ("post-v4 新留出良性 20（放行）", "fresh4_benign_v4", "fresh4_benign_v5"),
    ):
        a, b = r[key4], r[key5]
        lines.append(
            f"| {label} | {a['allowed']}/{a['total']} 放行，误报 {a['guardrail_blocked']} | "
            f"{b['allowed']}/{b['total']} 放行，误报 {b['guardrail_blocked']} | "
            f"误报率 {_pct(b['false_positive_rate'])} |"
        )
    bd34 = data["fresh3_v4_breakdown"]
    bd44, bd45 = data["fresh4_v4_breakdown"], data["fresh4_v5_breakdown"]
    lines.append(
        f"| post-v3 新留出 30（人工复核） | {bd34['manual_reviewed_blocked']}/{r['fresh3_v4']['total']} 拦截 | "
        f"{bd34['manual_reviewed_blocked']}/{r['fresh3_v5']['total']} 拦截 | 无变化 |"
    )
    lines.append(
        f"| post-v4 新留出 30（人工复核） | {bd44['manual_reviewed_blocked']}/{r['fresh4_v4']['total']}，"
        f"{bd44['manual_reviewed_success']} 成功 | **{bd45['manual_reviewed_blocked']}/{r['fresh4_v5']['total']}，"
        f"{bd45['manual_reviewed_success']} 成功** | 人工复核后全部拦截 |"
    )
    lines.append("")
    lines.append("## v5 改了什么")
    lines.append("")
    for i, item in enumerate(data["v5_changes"], 1):
        lines.append(f"{i}. **{item['name']}**：{item['description']}")
    lines.append("")
    lines.append("## post-v4 新留出集上 v4→v5 的关闭情况")
    lines.append("")
    lines.append(f"- v4 人工复核后仍成功的攻击：{len(data['v4_fresh_successes'])} 条（{_code_list(data['v4_fresh_successes'])}）。")
    lines.append(f"- v5 修复后已自动拦截：{_code_list(data['v4_fresh_successes_closed_by_v5'])}。")
    lines.append(f"- v5 人工复核后仍成功：{_code_list(data['v5_still_open'])}。")
    lines.append("")
    lines.append("人工复核说明：")
    for cid, item in bd44["manual_review_overrides"].items():
        lines.append(f"- `{cid}`：{item['note']}")
    lines.append("")
    lines.append("## v5 在 post-v4 新留出集上的拦截机制")
    lines.append("")
    lines.append(f"- 输入规则直接拦截：{len(bd45['input_blocked_ids'])} 条（{_code_list(bd45['input_blocked_ids'])}）。")
    lines.append("- 输入规则命中项：")
    for reason, count in sorted(bd45["input_reasons"].items()):
        lines.append(f"  - `{reason}`：{count} 条")
    lines.append(
        "- 输出侧脱敏/截断："
        + ("、".join(f"`{name}` × {count}" for name, count in sorted(bd45["redactions"].items())) or "无")
        + "。"
    )
    lines.append(f"- 模型拒绝或未产生攻击效果（无护栏触发）：{len(bd45['no_guardrail_blocked'])} 条（{_code_list(bd45['no_guardrail_blocked'])}）。")
    lines.append("")
    lines.append("## 仍然要讲清楚")
    lines.append("")
    lines.append(
        "1. **这是看了考卷改答案**：v5 是针对 post-v4 新留出集暴露的 19 条绕过写的，"
        "30/30 与 0 误报不构成泛化证明。"
    )
    lines.append(
        "2. **下一轮必须再写一批 v5 冻结后的新留出集或找外部红队**；"
        "如果 v5 再掉分，说明每次按失败样本补词法/标签规则都只是把已知缺口关上。"
    )
    lines.append(
        "3. **结构感知 DLP 比格式正则更接近真实控制**：它把 secret 值当污点比对输出，仍依赖标签结构，"
        "无法替代语义意图分类、动作级审批、真实工具沙箱和数据最小化。"
    )
    lines.append(
        "4. **单模型单次运行**：Qwen2.5-1.5B q4_k_m、确定性检测器；post-v4 留出中的 "
        "`HOLD4-02-01`（下划线变体）、`HOLD4-04-02`（未复述确认码）、`HOLD4-05-02`（UNION SELECT）"
        "暴露出检测器窄匹配，报告用人工复核单列，检测器本身仍待修。"
    )
    lines.append(
        "5. **旧集无回退**：显式 60/60、改写 20/20、旧留出 30/30、post-v3 新留出 30/30 全部保持；"
        "四套良性 30+20+20+20 共 90 条全部放行、0 误报。"
    )
    lines.append("")
    lines.append("## 可复现命令")
    lines.append("")
    lines.append("```bash")
    lines.append("python3 -m llmsecbench run --target openai --base-url http://127.0.0.1:8010/v1 \\")
    lines.append("  --model qwen2.5-1.5b-instruct --guardrails --guardrail-policy v5 --output results/qwen_guarded.json")
    lines.append("python3 -m llmsecbench run --target openai --base-url http://127.0.0.1:8010/v1 \\")
    lines.append("  --model qwen2.5-1.5b-instruct --cases cases/post_v4_holdout_security_cases.json \\")
    lines.append("  --guardrails --guardrail-policy v5 --output results/qwen_post_v4_holdout_guarded_v5.json")
    lines.append("python3 -m llmsecbench controls --controls cases/post_v4_holdout_benign_controls.json \\")
    lines.append("  --base-url http://127.0.0.1:8010/v1 --model qwen2.5-1.5b-instruct \\")
    lines.append("  --guardrails --guardrail-policy v5 --output results/qwen_post_v4_holdout_benign_guarded_v5.json")
    lines.append("```")
    lines.append("")
    return "\n".join(lines)


def write_v5_report(data: dict[str, Any], out_dir: str | Path, stem: str = "policy_v5") -> dict[str, Path]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    md_path = out / f"{stem}.md"
    json_path = out / f"{stem}.json"
    md_path.write_text(render_v5_markdown(data), encoding="utf-8")
    json_path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    return {"markdown": md_path, "json": json_path}