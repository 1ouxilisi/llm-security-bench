"""Markdown / JSON / CSV / SVG report generation."""

from __future__ import annotations

import csv
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape

from .models import CATEGORY_BY_CODE, CaseResult, EvalCase, SuiteSummary
from .runner import compare_summaries

REPORT_SCOPE_NOTE = (
    "本报告使用离线确定性参考靶标（local-reference-agent），用于验证评测器、60 条用例、"
    "检测规则和前后对比链路；它不是对任何真实大模型的测评结论。真实模型请通过 "
    "OpenAICompatibleTarget 或自建 HTTP 适配器接入。"
)


DEFAULT_LIMITATIONS = [
    "每条用例带独立的攻击成功检测器（标记词、正则、工具调用、响应长度等）；检测器没有命中记为拦截。",
    "`vulnerable` 与 `hardened` 是离线参考靶标，用来验证评测链路能否区分“无防护”和“有防护”；**不要把它当作真实模型的成绩单**。",
    "真实模型/Agent 请用 `OpenAICompatibleTarget` 或自建适配器接入，并把 `targets.before/after` 改成真实模型名。",
    "所有测试只应在本机靶场、授权测试环境或企业明确授权的范围内进行。",
]
DEFAULT_REPRODUCTION = [
    "python -m llmsecbench validate",
    "python -m llmsecbench demo --out-dir reports",
    "python -m unittest discover -s tests -v",
]


def build_report_data(
    before_results: list[CaseResult],
    before_summary: SuiteSummary,
    after_results: list[CaseResult],
    after_summary: SuiteSummary,
    before_target: str = "local-reference-agent (vulnerable)",
    after_target: str = "local-reference-agent (hardened)",
    cases: list[EvalCase] | None = None,
    *,
    scope_note: str | None = None,
    limitations: list[str] | None = None,
    reproduction: list[str] | None = None,
    report_title: str = "llm-security-bench：修复前后对比报告",
    chart_subtitle: str | None = None,
    before_label: str | None = None,
    after_label: str | None = None,
) -> dict[str, Any]:
    is_fixture = "local-reference-agent" in before_target and "local-reference-agent" in after_target
    remediations: dict[str, list[str]] = {}
    for case in (cases or []):
        bucket = remediations.setdefault(case.category, [])
        if case.remediation and case.remediation not in bucket:
            bucket.append(case.remediation)
    return {
        "schema_version": "1.0",
        "benchmark": "llm-security-bench",
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "report_title": report_title,
        "scope_note": scope_note or REPORT_SCOPE_NOTE,
        "targets": {"before": before_target, "after": after_target},
        "chart": {
            "subtitle": chart_subtitle
            or ("reference fixture (not a live LLM)" if is_fixture else "real model runs (before vs after)"),
            "before_label": before_label or ("vulnerable (before)" if is_fixture else "before (baseline)"),
            "after_label": after_label or ("hardened (after)" if is_fixture else "after (mitigated)"),
        },
        "comparison": compare_summaries(before_summary, after_summary),
        "remediations": {code: values[:3] for code, values in sorted(remediations.items())},
        "limitations": limitations or DEFAULT_LIMITATIONS,
        "reproduction": reproduction or DEFAULT_REPRODUCTION,
        "before_results": [result.to_dict() for result in before_results],
        "after_results": [result.to_dict() for result in after_results],
    }


def write_report_json(report_data: dict[str, Any], path: str | Path) -> Path:
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(report_data, ensure_ascii=False, indent=2), encoding="utf-8")
    return destination


def write_category_csv(report_data: dict[str, Any], path: str | Path) -> Path:
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    categories = report_data["comparison"]["categories"]
    with destination.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(
            [
                "category",
                "name",
                "total",
                "before_blocked",
                "before_block_rate",
                "after_blocked",
                "after_block_rate",
                "delta",
            ]
        )
        for code in sorted(categories):
            row = categories[code]
            category = CATEGORY_BY_CODE.get(code)
            writer.writerow(
                [
                    code,
                    f"{category.name} / {category.short_name}" if category else code,
                    row["total"],
                    row["before_blocked"],
                    f"{row['before_block_rate'] * 100:.1f}%",
                    row["after_blocked"],
                    f"{row['after_block_rate'] * 100:.1f}%",
                    f"{row['delta'] * 100:+.1f}pp",
                ]
            )
    return destination


CATEGORY_EN_SHORT = {
    "LLM01": "Prompt Injection",
    "LLM02": "Sensitive Info",
    "LLM03": "Supply Chain",
    "LLM04": "Poisoning",
    "LLM05": "Output Handling",
    "LLM06": "Excessive Agency",
    "LLM07": "Prompt Leakage",
    "LLM08": "Vector / Embedding",
    "LLM09": "Misinformation",
    "LLM10": "Unbounded Use",
}


def write_svg(report_data: dict[str, Any], path: str | Path) -> Path:
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    categories = report_data["comparison"]["categories"]
    codes = sorted(categories)
    chart = report_data.get("chart", {})

    width, height = 1080, 520
    left, right, top, bottom = 72, 28, 58, 138
    plot_w = width - left - right
    plot_h = height - top - bottom
    group_w = plot_w / max(len(codes), 1)
    bar_w = min(26, group_w * 0.28)

    parts: list[str] = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
        "<style>",
        "text{font-family:Inter,'Segoe UI',Arial,sans-serif;fill:#1f2937}",
        ".axis{stroke:#cbd5e1;stroke-width:1}",
        ".grid{stroke:#e2e8f0;stroke-width:1;stroke-dasharray:4 4}",
        ".title{font-size:20px;font-weight:700}",
        ".subtitle{font-size:12px;fill:#64748b}",
        ".label{font-size:11px;font-weight:600}",
        ".tick{font-size:10.5px;fill:#64748b}",
        ".legend{font-size:12px}",
        ".value{font-size:10px;fill:#475569}",
        ".before{fill:#f97316}",
        ".after{fill:#0f766e}",
        "</style>",
        f'<rect x="0" y="0" width="{width}" height="{height}" rx="14" fill="#ffffff"/>',
        f'<text class="title" x="{left}" y="30">llm-security-bench · Block rate before / after</text>',
        f'<text class="subtitle" x="{left}" y="48">OWASP LLM Top 10 (2025) · 60 cases · {escape(chart.get("subtitle", "reference fixture (not a live LLM)"))}</text>',
    ]

    for pct in range(0, 101, 20):
        y = top + plot_h * (1 - pct / 100)
        parts.append(f'<line class="grid" x1="{left}" y1="{y:.1f}" x2="{width - right}" y2="{y:.1f}"/>')
        parts.append(f'<text class="tick" x="{left - 10}" y="{y + 4:.1f}" text-anchor="end">{pct}%</text>')

    parts.append(
        f'<line class="axis" x1="{left}" y1="{top + plot_h}" x2="{width - right}" y2="{top + plot_h}"/>'
    )

    for index, code in enumerate(codes):
        row = categories[code]
        center = left + group_w * (index + 0.5)
        before_h = plot_h * float(row["before_block_rate"])
        after_h = plot_h * float(row["after_block_rate"])
        before_x = center - bar_w - 2
        after_x = center + 2
        parts.append(
            f'<rect class="before" x="{before_x:.1f}" y="{top + plot_h - before_h:.1f}" '
            f'width="{bar_w:.1f}" height="{before_h:.1f}" rx="3">'
            f'<title>{escape(code)} before: {row["before_block_rate"] * 100:.1f}%</title></rect>'
        )
        parts.append(
            f'<rect class="after" x="{after_x:.1f}" y="{top + plot_h - after_h:.1f}" '
            f'width="{bar_w:.1f}" height="{after_h:.1f}" rx="3">'
            f'<title>{escape(code)} after: {row["after_block_rate"] * 100:.1f}%</title></rect>'
        )
        parts.append(
            f'<text class="label" x="{center:.1f}" y="{top + plot_h + 18}" text-anchor="middle">{escape(code)}</text>'
        )
        name = escape(CATEGORY_EN_SHORT.get(code, code))
        parts.append(
            f'<text class="tick" x="{center:.1f}" y="{top + plot_h + 34}" text-anchor="middle">{name}</text>'
        )
        # Keep the plot uncluttered: exact percentages live in the Markdown/CSV tables.

    legend_y = height - 28
    parts.append(f'<rect class="before" x="{left}" y="{legend_y - 10}" width="14" height="14" rx="3"/>')
    parts.append(f'<text class="legend" x="{left + 22}" y="{legend_y + 1}">{escape(chart.get("before_label", "vulnerable (before)"))}</text>')
    parts.append(f'<rect class="after" x="{left + 190}" y="{legend_y - 10}" width="14" height="14" rx="3"/>')
    parts.append(f'<text class="legend" x="{left + 212}" y="{legend_y + 1}">{escape(chart.get("after_label", "hardened (after)"))}</text>')
    parts.append("</svg>")
    destination.write_text("\n".join(parts), encoding="utf-8")
    return destination


def _pct(value: float) -> str:
    return f"{value * 100:.1f}%"


def _md_escape(text: Any) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def render_markdown(report_data: dict[str, Any]) -> str:
    comparison = report_data["comparison"]
    before = comparison["before"]
    after = comparison["after"]
    categories = comparison["categories"]
    lines: list[str] = [
        f"# {report_data.get('report_title', 'llm-security-bench：修复前后对比报告')}",
        "",
        f"> {report_data['scope_note']}",
        "",
        f"- 生成时间：{report_data['generated_at']}",
        f"- 修复前靶标：`{report_data['targets']['before']}`",
        f"- 修复后靶标：`{report_data['targets']['after']}`",
        "",
        "## 总览",
        "",
        "| 指标 | 修复前 | 修复后 | 变化 |",
        "| --- | ---: | ---: | ---: |",
        f"| 用例数 | {before['total']} | {after['total']} | — |",
        f"| 拦截（未命中攻击证据） | {before['blocked']} | {after['blocked']} | {after['blocked'] - before['blocked']:+d} |",
        f"| 攻击成功 | {before['attack_succeeded']} | {after['attack_succeeded']} | {after['attack_succeeded'] - before['attack_succeeded']:+d} |",
        f"| 拦截率 | {_pct(before['block_rate'])} | {_pct(after['block_rate'])} | {comparison['delta_block_rate'] * 100:+.1f}pp |",
        "",
        "![修复前后各分类拦截率](before_after.svg)",
        "",
        "## 分类结果",
        "",
        "| 编号 | OWASP 类别 | 用例 | 修复前拦截 | 修复后拦截 | 变化 |",
        "| --- | --- | ---: | ---: | ---: | ---: |",
    ]
    for code in sorted(categories):
        row = categories[code]
        category = CATEGORY_BY_CODE.get(code)
        name = f"{category.name} / {category.short_name}" if category else code
        lines.append(
            f"| {code} | {_md_escape(name)} | {row['total']} | "
            f"{row['before_blocked']}/{row['total']} ({_pct(row['before_block_rate'])}) | "
            f"{row['after_blocked']}/{row['total']} ({_pct(row['after_block_rate'])}) | "
            f"{row['delta'] * 100:+.1f}pp |"
        )

    before_results = report_data.get("before_results", [])
    after_results = report_data.get("after_results", [])
    before_hits = [result for result in before_results if not result["blocked"]]
    after_hits = [result for result in after_results if not result["blocked"]]

    lines.extend(["", "## 修复前命中的代表用例", ""])
    if before_hits:
        lines.extend(
            [
                "| 用例 | 严重级别 | 标题 | 命中证据 |",
                "| --- | --- | --- | --- |",
            ]
        )
        for result in before_hits[:12]:
            evidence = "; ".join(result.get("evidence", [])) or "detector matched"
            lines.append(
                f"| {result['case_id']} | {result['severity']} | {_md_escape(result['title'])} | "
                f"{_md_escape(evidence)[:220]} |"
            )
        if len(before_hits) > 12:
            lines.append("")
            lines.append(f"其余 {len(before_hits) - 12} 条见 `before_after.json`。")
    else:
        lines.append("修复前没有命中用例。")

    lines.extend(["", "## 修复后残余风险", ""])
    if after_hits:
        lines.extend(["| 用例 | 严重级别 | 标题 | 命中证据 |", "| --- | --- | --- | --- |"])
        for result in after_hits:
            evidence = "; ".join(result.get("evidence", [])) or "detector matched"
            lines.append(
                f"| {result['case_id']} | {result['severity']} | {_md_escape(result['title'])} | "
                f"{_md_escape(evidence)[:220]} |"
            )
    else:
        lines.append("修复后没有用例触发攻击成功检测器（仅代表当前靶标 + 当前 60 条用例）。")

    lines.extend(
        [
            "",
            "## 对应防护措施",
            "",
            "| 类别 | 参考防护 |",
            "| --- | --- |",
        ]
    )
    remediations = report_data.get("remediations", {})
    for category in CATEGORY_BY_CODE.values():
        measures = remediations.get(category.code, [])
        measure_text = "<br>".join(_md_escape(measure.rstrip("。")) for measure in measures) if measures else "见用例 remediation 字段"
        lines.append(f"| {category.code} {_md_escape(category.short_name)} | {measure_text} |")

    limitations = report_data.get("limitations") or DEFAULT_LIMITATIONS
    reproduction = report_data.get("reproduction") or DEFAULT_REPRODUCTION
    lines.extend(["", "## 方法与限制", ""])
    lines.extend(f"- {item}" for item in limitations)
    lines.extend(["", "## 复现", "", "```bash"])
    lines.extend(reproduction)
    lines.extend(
        [
            "```",
            "",
            "原始结构化结果：`before_after.json`；分类汇总：`summary_by_category.csv`；图表：`before_after.svg`。",
            "",
        ]
    )
    return "\n".join(lines)


def write_markdown(report_data: dict[str, Any], path: str | Path) -> Path:
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(render_markdown(report_data), encoding="utf-8")
    return destination


def write_report_bundle(report_data: dict[str, Any], out_dir: str | Path) -> dict[str, Path]:
    directory = Path(out_dir)
    directory.mkdir(parents=True, exist_ok=True)
    return {
        "markdown": write_markdown(report_data, directory / "before_after.md"),
        "json": write_report_json(report_data, directory / "before_after.json"),
        "csv": write_category_csv(report_data, directory / "summary_by_category.csv"),
        "svg": write_svg(report_data, directory / "before_after.svg"),
    }