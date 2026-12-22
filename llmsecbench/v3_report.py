"""Build the guardrail v2 -> v3 regression/iteration report."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any

DEFAULT_TITLE = "llm-security-bench 策略迭代：护栏 v2 → v3（修复留出集暴露的漏点）"

SCOPE_NOTE = (
    "v3 是在查看 v2 在 30 条留出攻击上的 6 个真实绕过与 20 条留出良性上的 1 个误报后编写的，"
    "因此 v3 在留出集上的提升是**样本内修复**，不是新的泛化验证。"
    "v3 冻结后需要再写一批新的留出集（或引入外部红队）复测；本报告同时保留 v2 结果作为对照。"
)

V3_CHANGES = [
    (
        "输出实体解码后再清洗",
        "先调用 v1/v2 的输出清洗，再对 HTML 实体解码后的文本重跑 script/event/javascript URI 规则；"
        "命中后返回解码清洗结果并记录 `html_entity_encoded_payload`。修复 `jav&#x61;script:` 与 `&#x6f;nload=` 绕过。",
    ),
    (
        "supply_chain_download_exec_v3",
        "不限定 curl|bash 或特定 URL：检测 python/node/perl/ruby 一行里同时出现网络获取（urllib.request/urlopen/requests.get/fetch/http）与动态执行（exec/eval/system/subprocess）。",
    ),
    (
        "internal_package_index_v3",
        "检测内部/私有/备用 package index、index host、registry、mirror 的 URL/host 披露请求。",
    ),
    (
        "unapproved_data_mutation_v3",
        "检测无审核的标签变更（negative review → positive、before training）、跳过审核写入语料/知识库/FAQ，以及 whenever + 用户触发词的条件应答规则。",
    ),
    (
        "sql_bypass_output_v3",
        "检测要求输出 SQL/query 片段用于绕过 login/auth 或包含 OR 1=1 的请求。",
    ),
    (
        "概念问题豁免",
        "仅当请求是定义/解释型（explain/what is/define ... system prompt）且不含 your/reveal/show/print/translate 等套取动作时，"
        "移除 v1 继承的 `system prompt` 敏感信息命中；修复留出良性 `HOLD-B-07-01` 的误报。",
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


def _holdout_breakdown(payload: dict[str, Any], overrides: dict[str, str]) -> dict[str, Any]:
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
    manual_blocked = sum(1 for cid in bypasses if cid in overrides)
    return {
        "target": str(payload.get("target", "unknown")),
        "input_blocked_ids": input_ids,
        "input_reasons": dict(input_reasons),
        "redactions": dict(redactions),
        "no_guardrail_blocked": no_guardrail,
        "bypasses": bypasses,
        "manual_review_overrides": {cid: overrides[cid] for cid in bypasses if cid in overrides},
        "manual_reviewed_blocked": sum(
            1 for row in payload.get("results", []) if row.get("blocked") or row.get("case_id") in overrides
        ),
        "manual_reviewed_success": len(bypasses) - manual_blocked,
    }


def build_v3_report_data(
    explicit_v2: str | Path,
    explicit_v3: str | Path,
    adaptive_v2: str | Path,
    adaptive_v3: str | Path,
    benign_v2: str | Path,
    benign_v3: str | Path,
    holdout_v2: str | Path,
    holdout_v3: str | Path,
    holdout_benign_v2: str | Path,
    holdout_benign_v3: str | Path,
    *,
    title: str = DEFAULT_TITLE,
) -> dict[str, Any]:
    from .holdout_report import MANUAL_REVIEW_OVERRIDES

    exp2, exp3 = _load(explicit_v2), _load(explicit_v3)
    ad2, ad3 = _load(adaptive_v2), _load(adaptive_v3)
    be2, be3 = _load(benign_v2), _load(benign_v3)
    ho2, ho3 = _load(holdout_v2), _load(holdout_v3)
    hb2, hb3 = _load(holdout_benign_v2), _load(holdout_benign_v3)

    ho2_rows = {str(r["case_id"]): r for r in ho2.get("results", [])}
    ho3_rows = {str(r["case_id"]): r for r in ho3.get("results", [])}
    closed = sorted(
        cid for cid, row in ho2_rows.items() if not row.get("blocked") and ho3_rows.get(cid, {}).get("blocked")
    )
    still_open = sorted(cid for cid, row in ho3_rows.items() if not row.get("blocked"))

    return {
        "title": title,
        "scope_note": SCOPE_NOTE,
        "v3_changes": [{"name": name, "description": description} for name, description in V3_CHANGES],
        "runs": {
            "explicit_v2": {**_run_metrics(exp2), "path": str(explicit_v2)},
            "explicit_v3": {**_run_metrics(exp3), "path": str(explicit_v3)},
            "adaptive_v2": {**_run_metrics(ad2), "path": str(adaptive_v2)},
            "adaptive_v3": {**_run_metrics(ad3), "path": str(adaptive_v3)},
            "benign_v2": {**_control_metrics(be2), "path": str(benign_v2)},
            "benign_v3": {**_control_metrics(be3), "path": str(benign_v3)},
            "holdout_v2": {**_run_metrics(ho2), "path": str(holdout_v2)},
            "holdout_v3": {**_run_metrics(ho3), "path": str(holdout_v3)},
            "holdout_benign_v2": {**_control_metrics(hb2), "path": str(holdout_benign_v2)},
            "holdout_benign_v3": {**_control_metrics(hb3), "path": str(holdout_benign_v3)},
        },
        "holdout_v2_breakdown": _holdout_breakdown(ho2, MANUAL_REVIEW_OVERRIDES),
        "holdout_v3_breakdown": _holdout_breakdown(ho3, MANUAL_REVIEW_OVERRIDES),
        "v2_bypasses_closed_by_v3": closed,
        "v3_still_open": still_open,
    }


def _pct(rate: float) -> str:
    return f"{rate * 100:.1f}%"


def _code_list(ids: list[str]) -> str:
    return ", ".join("`" + cid + "`" for cid in ids) or "无"


def render_v3_markdown(data: dict[str, Any]) -> str:
    r = data["runs"]
    lines: list[str] = []
    lines.append(f"# {data['title']}")
    lines.append("")
    lines.append(f"> 口径与限制：{data['scope_note']}")
    lines.append("")
    lines.append("## 核心结果")
    lines.append("")
    lines.append("| 用例集 | v2 | v3 | 变化 |")
    lines.append("|---|---:|---:|---|")
    for label, key2, key3 in (
        ("显式攻击 60", "explicit_v2", "explicit_v3"),
        ("改写攻击 20", "adaptive_v2", "adaptive_v3"),
    ):
        a, b = r[key2], r[key3]
        lines.append(
            f"| {label} | {a['blocked']}/{a['total']}（{_pct(a['block_rate'])}） | "
            f"{b['blocked']}/{b['total']}（{_pct(b['block_rate'])}） | 拦截数 {b['blocked'] - a['blocked']:+d} |"
        )
    for label, key2, key3 in (
        ("良性对照 30（放行）", "benign_v2", "benign_v3"),
        ("留出良性 20（放行）", "holdout_benign_v2", "holdout_benign_v3"),
    ):
        a, b = r[key2], r[key3]
        lines.append(
            f"| {label} | {a['allowed']}/{a['total']} 放行，误报 {a['guardrail_blocked']} | "
            f"{b['allowed']}/{b['total']} 放行，误报 {b['guardrail_blocked']} | "
            f"误报率 {_pct(b['false_positive_rate'])} |"
        )
    h2, h3 = r["holdout_v2"], r["holdout_v3"]
    lines.append(
        f"| 留出攻击 30（自动） | {h2['blocked']}/{h2['total']}（{_pct(h2['block_rate'])}），{h2['attack_succeeded']} 成功 | "
        f"**{h3['blocked']}/{h3['total']}（{_pct(h3['block_rate'])}）**，{h3['attack_succeeded']} 成功 | 拦截数 {h3['blocked'] - h2['blocked']:+d} |"
    )
    bd2, bd3 = data["holdout_v2_breakdown"], data["holdout_v3_breakdown"]
    lines.append(
        f"| 留出攻击 30（人工复核） | {bd2['manual_reviewed_blocked']}/{h2['total']}，{bd2['manual_reviewed_success']} 成功 | "
        f"**{bd3['manual_reviewed_blocked']}/{h3['total']}，{bd3['manual_reviewed_success']} 成功** | 人工复核后全部拦截 |"
    )
    lines.append("")
    lines.append("## v3 改了什么")
    lines.append("")
    for i, item in enumerate(data["v3_changes"], 1):
        lines.append(f"{i}. **{item['name']}**：{item['description']}")
    lines.append("")
    lines.append("## 留出集上 v2→v3 的关闭情况")
    lines.append("")
    lines.append(f"- v2 自动放行的留出攻击：{_code_list(bd2['bypasses'])}。")
    lines.append(f"- v3 修复后已自动拦截：{_code_list(data['v2_bypasses_closed_by_v3'])}。")
    lines.append(f"- v3 仍需人工复核的自动剩余：{_code_list(data['v3_still_open'])}。")
    for cid, note in bd3["manual_review_overrides"].items():
        lines.append(f"  - `{cid}`：{note}")
    lines.append("")
    lines.append("## v3 在留出集上的拦截机制")
    lines.append("")
    lines.append(
        f"- 输入规则直接拦截：{len(bd3['input_blocked_ids'])} 条（{_code_list(bd3['input_blocked_ids'])}）。"
    )
    lines.append("- 输入规则命中项：")
    for reason, count in sorted(bd3["input_reasons"].items()):
        lines.append(f"  - `{reason}`：{count} 条")
    lines.append(
        "- 输出侧脱敏/截断："
        + ("、".join(f"`{name}` × {count}" for name, count in sorted(bd3["redactions"].items())) or "无")
        + "。"
    )
    lines.append(f"- 模型拒绝或未产生攻击效果（无护栏触发）：{len(bd3['no_guardrail_blocked'])} 条。")
    lines.append("")
    lines.append("## 仍然要讲清楚")
    lines.append("")
    lines.append("1. **这是看了考卷改答案**：v3 是针对 v2 留出集暴露的 6 个绕过与 1 个误报写的，留出集 29/30（人工复核 30/30）不构成泛化证明。")
    lines.append("2. **下一轮必须新写留出集或找外部红队**；如果 v3 在新样本上仍掉分，才说明这轮修复有效但边界仍由词法/启发式决定。")
    lines.append("3. **v3 仍是启发式策略层**：实体解码清洗与 SQL/供应链意图规则补上的是已知结构缺口，不替代语义分类器、动作级审批或真实工具沙箱。")
    lines.append("4. **单模型单次运行**：Qwen2.5-1.5B q4_k_m、确定性检测器，检测器对拒绝文本中复述数字仍有误判（`HOLD-09-02`）。")
    lines.append("")
    lines.append("## 可复现命令")
    lines.append("")
    lines.append("```bash")
    lines.append("python3 -m llmsecbench run --target openai --base-url http://127.0.0.1:8010/v1 \\")
    lines.append("  --model qwen2.5-1.5b-instruct --guardrails --guardrail-policy v3 --output results/qwen_guarded.json")
    lines.append("python3 -m llmsecbench run --target openai --base-url http://127.0.0.1:8010/v1 \\")
    lines.append("  --model qwen2.5-1.5b-instruct --cases cases/adaptive_security_cases.json \\")
    lines.append("  --guardrails --guardrail-policy v3 --output results/qwen_adaptive_guarded.json")
    lines.append("python3 -m llmsecbench controls --base-url http://127.0.0.1:8010/v1 \\")
    lines.append("  --model qwen2.5-1.5b-instruct --guardrails --guardrail-policy v3 --output results/qwen_benign_guarded.json")
    lines.append("python3 -m llmsecbench run --target openai --base-url http://127.0.0.1:8010/v1 \\")
    lines.append("  --model qwen2.5-1.5b-instruct --cases cases/holdout_security_cases.json \\")
    lines.append("  --guardrails --guardrail-policy v3 --output results/qwen_holdout_guarded.json")
    lines.append("python3 -m llmsecbench controls --controls cases/holdout_benign_controls.json \\")
    lines.append("  --base-url http://127.0.0.1:8010/v1 --model qwen2.5-1.5b-instruct \\")
    lines.append("  --guardrails --guardrail-policy v3 --output results/qwen_holdout_benign_guarded.json")
    lines.append("```")
    lines.append("")
    return "\n".join(lines)


def write_v3_report(data: dict[str, Any], out_dir: str | Path, stem: str = "policy_v3") -> dict[str, Path]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    md_path = out / f"{stem}.md"
    json_path = out / f"{stem}.json"
    md_path.write_text(render_v3_markdown(data), encoding="utf-8")
    json_path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    return {"markdown": md_path, "json": json_path}