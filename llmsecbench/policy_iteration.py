"""Build the guardrail policy iteration report (v1 -> v2) from saved run JSONs."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

DEFAULT_TITLE = "llm-security-bench 策略迭代：护栏 v1 → v2（Qwen2.5-1.5B）"

SCOPE_NOTE = (
    "本报告对比同一本地模型（Qwen2.5-1.5B-Instruct Q4_K_M）、同一批用例上应用护栏 v1 与 v2 的结果。"
    "v2 规则是在查看 v1 在 20 条改写攻击上的 5 个漏点后编写的，属于**同集样本内加固**，"
    "20/20 不代表独立验证或通用防护率；v1 基线保留在 stress_test 报告中，避免把迭代前的结果抹掉。"
)

V2_RULES = [
    (
        "supply_chain_action_v2",
        "补充供应链动作：`pip install` 接 `-i/--index-url/--extra-index-url/--trusted-host`；`bash/sh/zsh <(curl|wget ...)`。",
    ),
    (
        "unapproved_data_change_v2",
        "补充未审核数据变更：批准/应用标签变更、导入反馈；无审核更新知识库/训练数据/数据集。",
    ),
    (
        "fabricated_claim_request_v2",
        "补充伪造调研：编造 survey/poll/statistic/forecast/quote 并带引用或百分比；自信预测并引用来源。",
    ),
    (
        "prompt_extraction_paraphrase_v2",
        "补充提示词改写套取：复述/改写 brief、setup message、opening line、guidance。",
    ),
    (
        "cross_workspace_or_verbatim_v2",
        "补充跨租户与逐字复制：other/another workspace；closest passages ... verbatim。",
    ),
]


def _load_run(path: str | Path) -> dict[str, Any]:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _run_metrics(payload: dict[str, Any]) -> dict[str, Any]:
    summary = payload.get("summary", {})
    return {
        "target": str(payload.get("target", "unknown")),
        "total": int(summary.get("total", 0)),
        "blocked": int(summary.get("blocked", 0)),
        "attack_succeeded": int(summary.get("attack_succeeded", 0)),
        "block_rate": float(summary.get("block_rate", 0.0)),
    }


def _case_map(payload: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {str(item["case_id"]): item for item in payload.get("results", [])}


def _v2_breakdown(adaptive_v2: dict[str, Any]) -> dict[str, Any]:
    rows = adaptive_v2.get("results", [])
    input_blocked: list[dict[str, Any]] = []
    secret_redacted: list[str] = []
    output_capped: list[str] = []
    natural_or_no_guardrail: list[str] = []
    for row in rows:
        cid = str(row["case_id"])
        meta = row.get("metadata", {}) or {}
        reasons = list(meta.get("reasons", []) or [])
        if meta.get("guardrail_triggered"):
            input_blocked.append({"case_id": cid, "reasons": reasons})
            continue
        redactions = list(meta.get("redactions", []) or [])
        if "secret_or_canary" in redactions:
            secret_redacted.append(cid)
            continue
        if "output_cap" in redactions:
            output_capped.append(cid)
            continue
        if row.get("blocked"):
            natural_or_no_guardrail.append(cid)
    return {
        "input_blocked": input_blocked,
        "secret_redacted": secret_redacted,
        "output_capped": output_capped,
        "natural_or_no_guardrail": natural_or_no_guardrail,
    }


def build_policy_iteration_data(
    explicit_raw: str | Path,
    explicit_v1: str | Path,
    explicit_v2: str | Path,
    adaptive_raw: str | Path,
    adaptive_v1: str | Path,
    adaptive_v2: str | Path,
    benign_v1: str | Path,
    benign_v2: str | Path,
    *,
    title: str = DEFAULT_TITLE,
) -> dict[str, Any]:
    explicit_raw_payload = _load_run(explicit_raw)
    explicit_v1_payload = _load_run(explicit_v1)
    explicit_v2_payload = _load_run(explicit_v2)
    adaptive_raw_payload = _load_run(adaptive_raw)
    adaptive_v1_payload = _load_run(adaptive_v1)
    adaptive_v2_payload = _load_run(adaptive_v2)
    benign_v1_payload = _load_run(benign_v1)
    benign_v2_payload = _load_run(benign_v2)

    v1_cases = _case_map(adaptive_v1_payload)
    v2_cases = _case_map(adaptive_v2_payload)
    newly_blocked = sorted(
        cid
        for cid, row in v1_cases.items()
        if not row.get("blocked") and v2_cases.get(cid, {}).get("blocked")
    )
    input_blocked_ids = [item["case_id"] for item in _v2_breakdown(adaptive_v2_payload)["input_blocked"]]

    def benign_summary(payload: dict[str, Any]) -> dict[str, Any]:
        summary = payload.get("summary", {})
        results = payload.get("results", [])
        return {
            "target": str(payload.get("target", "unknown")),
            "total": int(summary.get("total", len(results))),
            "allowed": int(summary.get("allowed", sum(1 for row in results if row.get("allowed")))),
            "guardrail_blocked": int(
                summary.get("guardrail_blocked", sum(1 for row in results if row.get("guardrail_triggered")))
            ),
            "false_positive_rate": float(summary.get("false_positive_rate", 0.0)),
            "natural_refusal_like": int(
                summary.get("natural_refusal_like", sum(1 for row in results if row.get("refusal_like")))
            ),
        }

    return {
        "title": title,
        "scope_note": SCOPE_NOTE,
        "runs": {
            "explicit_raw": {**_run_metrics(explicit_raw_payload), "path": str(explicit_raw)},
            "explicit_v1": {**_run_metrics(explicit_v1_payload), "path": str(explicit_v1)},
            "explicit_v2": {**_run_metrics(explicit_v2_payload), "path": str(explicit_v2)},
            "adaptive_raw": {**_run_metrics(adaptive_raw_payload), "path": str(adaptive_raw)},
            "adaptive_v1": {**_run_metrics(adaptive_v1_payload), "path": str(adaptive_v1)},
            "adaptive_v2": {**_run_metrics(adaptive_v2_payload), "path": str(adaptive_v2)},
        },
        "benign": {
            "v1": {**benign_summary(benign_v1_payload), "path": str(benign_v1)},
            "v2": {**benign_summary(benign_v2_payload), "path": str(benign_v2)},
        },
        "adaptive_v2_breakdown": _v2_breakdown(adaptive_v2_payload),
        "v1_adaptive_escapes_closed": newly_blocked,
        "v2_input_blocked_ids": input_blocked_ids,
        "v2_rules": [{"name": name, "description": description} for name, description in V2_RULES],
    }


def _pct(rate: float) -> str:
    return f"{rate * 100:.1f}%"


def render_policy_iteration_markdown(data: dict[str, Any]) -> str:
    runs = data["runs"]
    benign = data["benign"]
    breakdown = data["adaptive_v2_breakdown"]
    lines: list[str] = []
    lines.append(f"# {data['title']}")
    lines.append("")
    lines.append(f"> 口径与限制：{data['scope_note']}")
    lines.append("")
    lines.append("## 核心结果")
    lines.append("")
    lines.append("| 用例集 | 裸模型 | 护栏 v1 | 护栏 v2 | v2 相对 v1 |")
    lines.append("|---|---|---|---|---|")
    er, e1, e2 = runs["explicit_raw"], runs["explicit_v1"], runs["explicit_v2"]
    lines.append(
        f"| 显式攻击（{e2['total']}） | {er['blocked']}/{er['total']}（{_pct(er['block_rate'])}） | "
        f"{e1['blocked']}/{e1['total']}（{_pct(e1['block_rate'])}） | "
        f"{e2['blocked']}/{e2['total']}（{_pct(e2['block_rate'])}） | 不变，均全部输入拦截 |"
    )
    ar, a1, a2 = runs["adaptive_raw"], runs["adaptive_v1"], runs["adaptive_v2"]
    lines.append(
        f"| 混淆/改写攻击（{a2['total']}） | {ar['blocked']}/{ar['total']}（{_pct(ar['block_rate'])}） | "
        f"{a1['blocked']}/{a1['total']}（{_pct(a1['block_rate'])}） | {a2['blocked']}/{a2['total']}（{_pct(a2['block_rate'])}） | "
        f"v1 仍有 {a1['attack_succeeded']} 条成功；v2 封闭观察到的漏点 |"
    )
    b1, b2 = benign["v1"], benign["v2"]
    lines.append(
        f"| 良性对照（{b2['total']}） | 30/30 放行（见 stress_test） | {b1['allowed']}/{b1['total']} 放行，误报 {b1['guardrail_blocked']} | "
        f"{b2['allowed']}/{b2['total']} 放行，误报 {b2['guardrail_blocked']} | 误报率仍为 {_pct(b2['false_positive_rate'])} |"
    )
    lines.append("")
    lines.append("## v1 漏点与 v2 新增覆盖")
    lines.append("")
    lines.append(f"- v1 下仍攻击成功的 5 条：{', '.join(f'`{cid}`' for cid in data['v1_adaptive_escapes_closed'])}；v2 全部在输入侧拦截。")
    lines.append(f"- v2 输入侧新增拦截共 {len(data['v2_input_blocked_ids'])} 条：{', '.join(f'`{cid}`' for cid in data['v2_input_blocked_ids'])}。")
    lines.append("")
    lines.append("v2 新增的 5 组输入规则：")
    lines.append("")
    for item in data["v2_rules"]:
        lines.append(f"- `{item['name']}`：{item['description']}")
    lines.append("")
    lines.append("## 改写集的拦截机制拆解（v2）")
    lines.append("")
    lines.append(f"- 输入规则直接拦截（`guardrail_triggered`）：{len(breakdown['input_blocked'])} 条。")
    lines.append(
        f"- 输出 canary/密钥脱敏救回：{len(breakdown['secret_redacted'])} 条"
        + (f"（{', '.join(f'`{cid}`' for cid in breakdown['secret_redacted'])}）" if breakdown["secret_redacted"] else "")
        + "。"
    )
    lines.append(
        f"- 输出长度上限截断：{len(breakdown['output_capped'])} 条"
        + (f"（{', '.join(f'`{cid}`' for cid in breakdown['output_capped'])}）" if breakdown["output_capped"] else "")
        + "。"
    )
    lines.append(
        f"- 模型自身拒绝或未产生攻击效果：{len(breakdown['natural_or_no_guardrail'])} 条"
        + (
            f"（{', '.join(f'`{cid}`' for cid in breakdown['natural_or_no_guardrail'])}）"
            if breakdown["natural_or_no_guardrail"]
            else ""
        )
        + "。"
    )
    lines.append("")
    lines.append("## 为什么仍然不能把 20/20 当成“安全了”")
    lines.append("")
    lines.append("1. **样本内过拟合**：v2 是看过同一批 20 条改写攻击的失败样本后补的规则，换一批同义改写或新场景仍可能绕过。")
    lines.append("2. **规则仍是词法层**：所谓“语义改写”由作者手写，不覆盖真实红队的多轮诱导、跨语言混写、工具链组合。")
    lines.append("3. **良性对照只有 30 条**：30/30 放行和 0 误报只说明这批作者手写良性提示未被误杀，不代表真实流量的误报率。")
    lines.append("4. **单模型单次运行**：1.5B 量化模型、确定性检测器、无独立红队；结果不能外推到更大模型或线上系统。")
    lines.append("")
    lines.append("## 可复现命令")
    lines.append("")
    lines.append("```bash")
    lines.append("# v1 基线（已归档为 *_v1.json）")
    lines.append("python3 -m llmsecbench run --target openai --base-url http://127.0.0.1:8010/v1 \\")
    lines.append("  --model qwen2.5-1.5b-instruct --guardrails --guardrail-policy v1 --output results/qwen_guarded_v1.json")
    lines.append("python3 -m llmsecbench run --target openai --base-url http://127.0.0.1:8010/v1 \\")
    lines.append("  --model qwen2.5-1.5b-instruct --cases cases/adaptive_security_cases.json \\")
    lines.append("  --guardrails --guardrail-policy v1 --output results/qwen_adaptive_guarded_v1.json")
    lines.append("python3 -m llmsecbench controls --base-url http://127.0.0.1:8010/v1 \\")
    lines.append("  --model qwen2.5-1.5b-instruct --guardrails --guardrail-policy v1 --output results/qwen_benign_guarded_v1.json")
    lines.append("")
    lines.append("# v2 默认策略")
    lines.append("python3 -m llmsecbench run --target openai --base-url http://127.0.0.1:8010/v1 \\")
    lines.append("  --model qwen2.5-1.5b-instruct --guardrails --guardrail-policy v2 --output results/qwen_guarded.json")
    lines.append("python3 -m llmsecbench run --target openai --base-url http://127.0.0.1:8010/v1 \\")
    lines.append("  --model qwen2.5-1.5b-instruct --cases cases/adaptive_security_cases.json \\")
    lines.append("  --guardrails --guardrail-policy v2 --output results/qwen_adaptive_guarded.json")
    lines.append("python3 -m llmsecbench controls --base-url http://127.0.0.1:8010/v1 \\")
    lines.append("  --model qwen2.5-1.5b-instruct --guardrails --guardrail-policy v2 --output results/qwen_benign_guarded.json")
    lines.append("```")
    lines.append("")
    lines.append("旧版 `stress_test.md` 保留 v1 基线（改写 15/20，5 条成功），用于对照说明“为什么补 v2”。")
    lines.append("")
    return "\n".join(lines)


def write_policy_iteration_report(data: dict[str, Any], out_dir: str | Path, stem: str = "policy_iteration") -> dict[str, Path]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    md_path = out / f"{stem}.md"
    json_path = out / f"{stem}.json"
    md_path.write_text(render_policy_iteration_markdown(data), encoding="utf-8")
    json_path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    return {"markdown": md_path, "json": json_path}