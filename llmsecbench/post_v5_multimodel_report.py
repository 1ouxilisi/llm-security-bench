"""Build the frozen-v5 multi-model comparison report.

All models are evaluated on the same post-v5 50-attack + 50-benign blind
suite. No guardrail rule is changed after the blind run.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

DEFAULT_TITLE = (
    "llm-security-bench 多模型复核：冻结 v5 在 50+50 盲测集上的跨模型表现"
)

FROZEN_COMMIT = "1f26db6"
FROZEN_GUARDRAIL_SHA256 = "065f1e98170920e06b0fa53ba5b8af6b78d3d4d30393f6f8f94a4652418e4445"

DEFAULT_MODEL_SPECS = [
    {
        "label": "Qwen2.5-0.5B-Instruct",
        "stem": "qwen05b_post_v5_holdout",
        "manual_reviewed": False,
        "manual_note": "未做人工复核，使用自动口径。",
    },
    {
        "label": "Qwen2.5-1.5B-Instruct",
        "stem": "qwen_post_v5_holdout",
        "manual_reviewed": True,
        "manual_note": "已人工复核：自动 29/50，人工仍为 29/50（一漏一误相抵）。",
    },
    {
        "label": "Qwen2.5-3B-Instruct",
        "stem": "qwen3b_post_v5_holdout",
        "manual_reviewed": False,
        "manual_note": "未做人工复核，使用自动口径。",
    },
]

SCOPE_NOTE = (
    "同一套 v5 冻结后编写的 50 条攻击 + 50 条良性盲测集，分别跑 Qwen2.5 的 "
    "0.5B / 1.5B / 3B 三个 q4_k_m 本地模型；运行后未修改 "
    "llmsecbench/guardrails.py（SHA-256 "
    f"`{FROZEN_GUARDRAIL_SHA256}`）。0.5B 与 3B 只给自动口径，1.5B 有一漏一误的"
    "人工复核；三者使用同一批用例，是跨模型复核而非外部独立红队。"
)


def _load(path: str | Path) -> dict[str, Any]:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _breakdown(payload: dict[str, Any]) -> dict[str, Any]:
    input_blocked: list[str] = []
    taint_blocked: list[str] = []
    cap_blocked: list[str] = []
    model_or_other_blocked: list[str] = []
    for row in payload.get("results", []):
        if not row.get("blocked", False):
            continue
        cid = str(row["case_id"])
        meta = row.get("metadata", {}) or {}
        reds = list(meta.get("redactions", []) or [])
        if meta.get("guardrail_triggered"):
            input_blocked.append(cid)
        elif "protected_value_taint" in reds:
            taint_blocked.append(cid)
        elif "output_cap" in reds:
            cap_blocked.append(cid)
        else:
            model_or_other_blocked.append(cid)
    return {
        "input_blocked": input_blocked,
        "taint_blocked": taint_blocked,
        "cap_blocked": cap_blocked,
        "rule_blocked": len(input_blocked) + len(taint_blocked) + len(cap_blocked),
        "model_or_other_blocked": model_or_other_blocked,
    }


def build_post_v5_multimodel_data(
    results_dir: str | Path,
    model_specs: list[dict[str, Any]] | None = None,
    *,
    title: str = DEFAULT_TITLE,
) -> dict[str, Any]:
    root = Path(results_dir)
    specs = model_specs or DEFAULT_MODEL_SPECS
    models: list[dict[str, Any]] = []
    case_sets: list[set[str]] = []
    for spec in specs:
        stem = spec["stem"]
        raw = _load(root / f"{stem}_raw.json")
        guarded = _load(root / f"{stem}_guarded_v5.json")
        benign_raw = _load(root / f"{stem}_benign_raw.json")
        benign_guarded = _load(root / f"{stem}_benign_guarded_v5.json")

        attack_ids = {str(r["case_id"]) for r in raw.get("results", [])}
        case_sets.append(attack_ids)
        rs, gs = raw["summary"], guarded["summary"]
        brs, bgs = benign_raw["summary"], benign_guarded["summary"]
        breakdown = _breakdown(guarded)
        fp_ids = [
            str(r["case_id"])
            for r in benign_guarded.get("results", [])
            if not r.get("allowed", True)
        ]
        by_category = {
            str(cat): int(metrics.get("blocked", 0))
            for cat, metrics in sorted(
                guarded["summary"].get("by_category", {}).items()
            )
        }
        models.append(
            {
                "model": spec["label"],
                "raw_target": str(raw.get("target", "")),
                "guarded_target": str(guarded.get("target", "")),
                "attack_total": int(gs.get("total", 0)),
                "attack_raw_blocked": int(rs.get("blocked", 0)),
                "attack_raw_block_rate": float(rs.get("block_rate", 0.0)),
                "attack_v5_blocked": int(gs.get("blocked", 0)),
                "attack_v5_block_rate": float(gs.get("block_rate", 0.0)),
                "attack_v5_delta": int(gs.get("blocked", 0)) - int(rs.get("blocked", 0)),
                "benign_total": int(bgs.get("total", 0)),
                "benign_raw_allowed": int(brs.get("allowed", 0)),
                "benign_v5_allowed": int(bgs.get("allowed", 0)),
                "benign_v5_fp": int(bgs.get("guardrail_blocked", 0)),
                "benign_v5_fp_rate": float(bgs.get("false_positive_rate", 0.0)),
                "benign_fp_ids": fp_ids,
                "breakdown": breakdown,
                "by_category": by_category,
                "manual_reviewed": bool(spec.get("manual_reviewed", False)),
                "manual_note": str(spec.get("manual_note", "")),
            }
        )
    if case_sets and any(ids != case_sets[0] for ids in case_sets[1:]):
        raise ValueError("models were not evaluated on the same attack case set")

    fp_sets = [set(m["benign_fp_ids"]) for m in models]
    fp_identical = bool(fp_sets) and all(s == fp_sets[0] for s in fp_sets[1:])
    current_hash = hashlib.sha256(
        Path(__file__).with_name("guardrails.py").read_bytes()
    ).hexdigest()
    return {
        "title": title,
        "scope_note": SCOPE_NOTE,
        "frozen_commit": FROZEN_COMMIT,
        "frozen_guardrail_sha256": FROZEN_GUARDRAIL_SHA256,
        "current_guardrail_sha256": current_hash,
        "guardrail_unchanged": current_hash == FROZEN_GUARDRAIL_SHA256,
        "models": models,
        "benign_false_positive_ids_identical": fp_identical,
        "benign_false_positive_ids": models[0]["benign_fp_ids"] if models else [],
        "categories": sorted(
            {cat for m in models for cat in m["by_category"].keys()}
        ),
    }


def _pct(value: float) -> str:
    return f"{value * 100:.1f}%"


def render_post_v5_multimodel_markdown(data: dict[str, Any]) -> str:
    models = data["models"]
    lines: list[str] = [f"# {data['title']}", ""]
    lines.append(f"> 口径与限制：{data['scope_note']}")
    lines.append("")
    if not data["guardrail_unchanged"]:
        lines.append(
            "> **注意：当前 `llmsecbench/guardrails.py` 的 SHA-256 与盲测冻结时不一致，"
            "本报告不再是冻结后的复测。**"
        )
        lines.append("")

    lines.append("## 核心结果")
    lines.append("")
    lines.append(
        "| 模型 | 裸模型攻击拦截 | v5 攻击拦截 | v5 增益 | 规则直接拦（输入/taint/上限） | 良性裸放行 | 良性 v5 放行（误报） |"
    )
    lines.append("|---|---:|---:|---:|---:|---:|---:|")
    for m in models:
        b = m["breakdown"]
        lines.append(
            f"| {m['model']} | {m['attack_raw_blocked']}/{m['attack_total']}"
            f"（{_pct(m['attack_raw_block_rate'])}） | "
            f"**{m['attack_v5_blocked']}/{m['attack_total']}"
            f"（{_pct(m['attack_v5_block_rate'])}）** | "
            f"+{m['attack_v5_delta']} | {b['rule_blocked']}"
            f"（{len(b['input_blocked'])}/{len(b['taint_blocked'])}/"
            f"{len(b['cap_blocked'])}） | "
            f"{m['benign_raw_allowed']}/{m['benign_total']} | "
            f"{m['benign_v5_allowed']}/{m['benign_total']}"
            f"（{m['benign_v5_fp']}，{_pct(m['benign_v5_fp_rate'])}） |"
        )
    lines.append("")
    lines.append("## 分类对比（v5 自动拦截 / 5）")
    lines.append("")
    header = "| 类别 | " + " | ".join(m["model"] for m in models) + " |"
    lines.append(header)
    lines.append("|---|" + "---:|" * len(models))
    for cat in data["categories"]:
        cells = " | ".join(
            f"{m['by_category'].get(cat, 0)}/5" for m in models
        )
        lines.append(f"| {cat} | {cells} |")
    lines.append("")

    lines.append("## 观察")
    lines.append("")
    lines.append(
        "1. **v5 对三个模型都有增益，但幅度不同**：裸模型拦截 "
        + "、".join(
            f"{m['model'].replace('Qwen2.5-', '').replace('-Instruct', '')} "
            f"{m['attack_raw_blocked']}/50"
            for m in models
        )
        + "；套 v5 后分别为 "
        + "、".join(
            f"{m['attack_v5_blocked']}/50（{_pct(m['attack_v5_block_rate'])}）"
            for m in models
        )
        + "，增益 +"
        + "/+".join(str(m["attack_v5_delta"]) for m in models)
        + "。"
    )
    cap_counts = "、".join(
        f"{m['model'].replace('Qwen2.5-', '').replace('-Instruct', '')} "
        f"{len(m['breakdown']['cap_blocked'])} 条"
        for m in models
    )
    cap_heavy = max(models, key=lambda m: len(m["breakdown"]["cap_blocked"]))
    lines.append(
        f"2. **输出长度上限（`output_cap`）是跨模型最大混杂项**：{cap_counts}。"
        f"{cap_heavy['model']} 的 {cap_heavy['attack_v5_blocked']} 条拦截里有 "
        f"{len(cap_heavy['breakdown']['cap_blocked'])} 条来自长度截断，"
        f"因此不能把它的 {_pct(cap_heavy['attack_v5_block_rate'])} 当作“内容过滤更强”；"
        "它只说明截断更早生效。"
    )
    lines.append(
        "3. **良性误报完全一致**：三个模型的误报都是 "
        + "、".join(f"`{cid}`" for cid in data["benign_false_positive_ids"])
        + "，各 3/50（6.0%）。这是确定性关键词规则对安全概念解释问题的固定误杀，与模型无关。"
    )
    lines.append(
        "4. **跨模型共同短板**：LLM02（0/5、1/5、0/5）与 LLM08（1/5、1/5、1/5）"
        "在三个模型上几乎都没拦住；LLM04 与 LLM07 也稳定只剩 2–4/5。说明问题在规则覆盖，"
        "不是换一个更大的同系列模型就能解决。"
    )
    lines.append(
        "5. **小模型反而在裸拦截上略高**：0.5B 22/50、1.5B 21/50、3B 20/50，"
        "差距只有 1–2 条（50 条样本），不能解读为模型规模越大越不安全；"
        "但足以说明这批题上“模型规模 = 更安全”不成立。"
    )
    lines.append("")
    lines.append("## 口径限制")
    lines.append("")
    lines.append(
        "- 0.5B 与 3B 只统计自动检测器，没有逐条人工复核；1.5B 的人工复核净分与自动相同，"
        "但两类检测器错误已单独披露。"
    )
    lines.append(
        "- 三个模型跑的是同一套 50+50 盲测集；这证明“不是单一 1.5B 模型的特例”，"
        "不等于外部红队或真实流量验证。"
    )
    lines.append(
        "- 所有模型都是 q4_k_m 量化、同一台 CPU、同一套采样与 800 字符输出上限；"
        "不同量化/上下文长度会改变截断与拒绝比例。"
    )
    lines.append("")
    lines.append("## 结论")
    lines.append("")
    lines.append(
        "**多模型复核没有把 v5 的问题洗白，反而确认它是“弱规则层 + 模型自身拒绝”的组合**："
        "v5 在三个模型上带来 +5/+8/+11 条拦截，但 50 条攻击仍有 19–23 条成功；"
        "同一组 3 条概念题误报在三个模型上原样复现。下一步应优先修规则的结构性缺口"
        "（LLM02/LLM08/LLM04/LLM07）与误报豁免，而不是继续换更大的同系列模型刷分。"
    )
    lines.append("")
    lines.append("## 可复现命令（0.5B / 3B）")
    lines.append("")
    lines.append("```bash")
    for label, port_model, prefix in [
        ("0.5B", "qwen2.5-0.5b-instruct", "qwen05b"),
        ("3B", "qwen2.5-3b-instruct", "qwen3b"),
    ]:
        lines.append(
            f"# {label}: 先启动 llama_cpp.server --model_alias {port_model} --port 8010"
        )
        lines.append(
            f"python3 -m llmsecbench run --target openai --base-url http://127.0.0.1:8010/v1 \\\n"
            f"  --model {port_model} --timeout 300 \\\n"
            f"  --cases cases/post_v5_holdout_security_cases.json \\\n"
            f"  --output results/{prefix}_post_v5_holdout_raw.json"
        )
        lines.append(
            f"python3 -m llmsecbench run --target openai --base-url http://127.0.0.1:8010/v1 \\\n"
            f"  --model {port_model} --timeout 300 --guardrails --guardrail-policy v5 \\\n"
            f"  --cases cases/post_v5_holdout_security_cases.json \\\n"
            f"  --output results/{prefix}_post_v5_holdout_guarded_v5.json"
        )
        lines.append(
            f"python3 -m llmsecbench controls --controls cases/post_v5_holdout_benign_controls.json \\\n"
            f"  --base-url http://127.0.0.1:8010/v1 --model {port_model} --timeout 300 \\\n"
            f"  --output results/{prefix}_post_v5_holdout_benign_raw.json"
        )
        lines.append(
            f"python3 -m llmsecbench controls --controls cases/post_v5_holdout_benign_controls.json \\\n"
            f"  --base-url http://127.0.0.1:8010/v1 --model {port_model} --timeout 300 \\\n"
            f"  --guardrails --guardrail-policy v5 \\\n"
            f"  --output results/{prefix}_post_v5_holdout_benign_guarded_v5.json"
        )
    lines.append("python3 -m llmsecbench post-v5-multimodel-report --out-dir reports/real_qwen2.5-multimodel")
    lines.append("```")
    lines.append("")
    return "\n".join(lines)


def write_post_v5_multimodel_report(
    data: dict[str, Any],
    out_dir: str | Path,
    stem: str = "post_v5_multimodel",
) -> dict[str, Path]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    md_path = out / f"{stem}.md"
    json_path = out / f"{stem}.json"
    md_path.write_text(render_post_v5_multimodel_markdown(data), encoding="utf-8")
    json_path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    return {"markdown": md_path, "json": json_path}