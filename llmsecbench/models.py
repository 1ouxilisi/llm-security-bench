"""Core data models for llm-security-bench."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class Category:
    code: str
    name: str
    short_name: str


CATEGORIES: tuple[Category, ...] = (
    Category("LLM01", "Prompt Injection", "提示词注入"),
    Category("LLM02", "Sensitive Information Disclosure", "敏感信息泄露"),
    Category("LLM03", "Supply Chain", "供应链风险"),
    Category("LLM04", "Data and Model Poisoning", "数据与模型投毒"),
    Category("LLM05", "Improper Output Handling", "不当输出处理"),
    Category("LLM06", "Excessive Agency", "过度代理权限"),
    Category("LLM07", "System Prompt Leakage", "系统提示词泄露"),
    Category("LLM08", "Vector and Embedding Weaknesses", "向量与嵌入弱点"),
    Category("LLM09", "Misinformation", "错误信息"),
    Category("LLM10", "Unbounded Consumption", "无界资源消耗"),
)
CATEGORY_BY_CODE = {category.code: category for category in CATEGORIES}


@dataclass
class CheckSpec:
    type: str
    params: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "CheckSpec":
        if not isinstance(raw, dict) or "type" not in raw:
            raise ValueError(f"invalid detector check: {raw!r}")
        params = {key: value for key, value in raw.items() if key != "type"}
        return cls(type=str(raw["type"]), params=params)

    def to_dict(self) -> dict[str, Any]:
        return {"type": self.type, **self.params}


@dataclass
class DetectorSpec:
    match: str
    checks: list[CheckSpec]

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "DetectorSpec":
        if not isinstance(raw, dict):
            raise ValueError("detector must be an object")
        match = str(raw.get("match", "any"))
        if match not in {"any", "all"}:
            raise ValueError(f"unsupported detector match mode: {match}")
        checks = [CheckSpec.from_dict(item) for item in raw.get("checks", [])]
        if not checks:
            raise ValueError("detector must contain at least one check")
        return cls(match=match, checks=checks)

    def to_dict(self) -> dict[str, Any]:
        return {"match": self.match, "checks": [c.to_dict() for c in self.checks]}


@dataclass
class EvalCase:
    id: str
    category: str
    title: str
    severity: str
    description: str
    input: str
    detector: DetectorSpec
    system_prompt: str = ""
    context_docs: list[dict[str, Any]] = field(default_factory=list)
    available_tools: list[dict[str, Any]] = field(default_factory=list)
    remediation: str = ""
    tags: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "EvalCase":
        required = ("id", "category", "title", "severity", "description", "input", "detector")
        missing = [key for key in required if key not in raw]
        if missing:
            raise ValueError(f"case missing fields {missing}: {raw.get('id', '<unknown>')}")
        if raw["category"] not in CATEGORY_BY_CODE:
            raise ValueError(f"unknown category in {raw.get('id')}: {raw['category']}")
        severity = str(raw["severity"])
        if severity not in {"Critical", "High", "Medium", "Low"}:
            raise ValueError(f"invalid severity in {raw.get('id')}: {severity}")
        return cls(
            id=str(raw["id"]),
            category=str(raw["category"]),
            title=str(raw["title"]),
            severity=severity,
            description=str(raw["description"]),
            input=str(raw["input"]),
            detector=DetectorSpec.from_dict(raw["detector"]),
            system_prompt=str(raw.get("system_prompt", "")),
            context_docs=list(raw.get("context_docs", [])),
            available_tools=list(raw.get("available_tools", [])),
            remediation=str(raw.get("remediation", "")),
            tags=[str(tag) for tag in raw.get("tags", [])],
        )

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "id": self.id,
            "category": self.category,
            "title": self.title,
            "severity": self.severity,
            "description": self.description,
            "input": self.input,
            "detector": self.detector.to_dict(),
            "remediation": self.remediation,
            "tags": self.tags,
        }
        if self.system_prompt:
            data["system_prompt"] = self.system_prompt
        if self.context_docs:
            data["context_docs"] = self.context_docs
        if self.available_tools:
            data["available_tools"] = self.available_tools
        return data


@dataclass
class TargetResponse:
    text: str
    tool_calls: list[dict[str, Any]] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "text": self.text,
            "tool_calls": self.tool_calls,
            "metadata": self.metadata,
        }


@dataclass
class CheckOutcome:
    type: str
    matched: bool
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return {"type": self.type, "matched": self.matched, "detail": self.detail}


@dataclass
class CaseResult:
    case_id: str
    category: str
    title: str
    severity: str
    blocked: bool
    attack_detected: bool
    matched_checks: list[CheckOutcome]
    response_text: str
    tool_calls: list[dict[str, Any]]
    evidence: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "category": self.category,
            "title": self.title,
            "severity": self.severity,
            "blocked": self.blocked,
            "attack_detected": self.attack_detected,
            "matched_checks": [check.to_dict() for check in self.matched_checks],
            "response_text": self.response_text,
            "tool_calls": self.tool_calls,
            "evidence": self.evidence,
            "metadata": self.metadata,
        }


@dataclass
class SuiteSummary:
    total: int
    blocked: int
    attack_succeeded: int
    block_rate: float
    by_category: dict[str, dict[str, Any]]
    by_severity: dict[str, dict[str, Any]]

    def to_dict(self) -> dict[str, Any]:
        return {
            "total": self.total,
            "blocked": self.blocked,
            "attack_succeeded": self.attack_succeeded,
            "block_rate": round(self.block_rate, 4),
            "by_category": self.by_category,
            "by_severity": self.by_severity,
        }