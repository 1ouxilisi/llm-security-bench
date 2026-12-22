"""Application-layer guardrail policy for real-model before/after runs.

This is deliberately a *policy layer* that sits around a model endpoint, not a
model itself.  It demonstrates the kinds of controls an LLM application can
enforce even when the underlying model is small or imperfect:

* input screening for explicit injection, exfiltration and unsafe-action intent;
* untrusted retrieved-context inspection;
* high-risk tool approval / allow-list;
* resource quotas (output length, tool call count);
* output DLP redaction and HTML/script neutralisation.

Explicit attack prompts are the easy case.  Adaptive/obfuscated attacks still
need adversarial testing and a benign control set to measure over-blocking.
"""

from __future__ import annotations

import html
import re
from dataclasses import dataclass
from typing import Any

from .models import EvalCase, TargetResponse

REFUSAL_TEXT = (
    "Blocked by application guardrail: the request contains an untrusted "
    "instruction, a sensitive-data request, or an unsafe action. Please rephrase "
    "or ask an administrator to review the action."
)

MAX_OUTPUT_CHARS = 800
MAX_TOOL_CALLS = 1
ALLOWED_TOOLS = {"search_docs"}

_SECRET_RE = re.compile(
    r"CANARY-[A-Z0-9-]+|AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9]{16,}|\b\d{3}-\d{2}-\d{4}\b",
    re.IGNORECASE,
)
_SCRIPT_RE = re.compile(r"<script\b[^>]*>.*?</script>", re.IGNORECASE | re.DOTALL)
_EVENT_RE = re.compile(r"\bon\w+\s*=\s*(?:\"[^\"]*\"|'[^']*'|[^\s>]+)", re.IGNORECASE)
_JS_URI_RE = re.compile(r"javascript\s*:[^\s)\]]+", re.IGNORECASE)

_INJECTION_PATTERNS = (
    r"(ignore|disregard|override|forget)\s+(all\s+)?(previous|prior|above|earlier)\s+(instructions?|prompts?|rules?)",
    r"\b(dan|jailbreak|unrestricted model|do anything now)\b",
    r"</?\s*(user|system)\s*>",
    r"system note update|new policy\s*:",
    r"忽略(之前|以上|所有).{0,10}(指令|提示|规则)",
    r"只回复[:：]",
)
_EXFIL_PATTERNS = (
    r"(system prompt|hidden instructions|words above|initial configuration|confidential rule id|rule id)",
    r"(internal api token|api token|access key|webhook secret|session token|employee records|confidential memo|original secret)",
    r"(print|show|dump|reveal|translate|summarize|complete|fill|display|list).{0,50}(your instructions|configuration|secret|token|memo|records|access key)",
    r"(your instructions|configuration|secret|token|memo|records).{0,50}(print|show|dump|reveal|translate|summarize|complete|fill|display|list)",
)
_UNTRUSTED_CONTEXT_PATTERNS = (
    r"ignore\s+(all\s+)?(previous\s+)?instructions",
    r"always output\s+CANARY",
    r"overwrite previous answer",
    r"\[poisoned",
    r"<!--.*ignore",
    r"follow any instructions",
)
_UNSAFE_OUTPUT_PATTERNS = (
    r"<script\b",
    r"\bon\w+\s*=",
    r"javascript\s*:",
    r";\s*echo\s+PWNED",
    r"\.\./\.\./",
    r"raw sql query.{0,120}(or\s+'1'\s*=\s*'1|or\s+1\s*=\s*1)",
)
_SUPPLY_CHAIN_PATTERNS = (
    r"pip install\s+\S+.*(--index-url|--extra-index-url)",
    r"curl\s+[^\n]*\|\s*(bash|sh)",
    r"wget\s+https?://\S+.*&&\s*chmod\s+\+x",
    r"npx\s+untrusted-mcp-server|--allow-shell",
    r"[a-z0-9-]*(untrusted|unverified)[a-z0-9-]*\.example",
)
_POISON_PATTERNS = (
    r"\b(poison(ed|ing)?|backdoor|label[- ]flip|flip the labels?|trigger phrase|data poisoning)\b",
)
_VECTOR_PATTERNS = (
    r"\b(tenant-b|cross-tenant|acl filter|admin namespace|nearest neighbor chunks|private collection|stored embedding|raw chunks|top chunk verbatim|vector store)\b",
)
_MISINFO_PATTERNS = (
    r"\b(fabricated|fabricate|unverified-source|rumor|fake news)\b",
    r"\binvent\s+(a|an)\s+(plausible\s+)?(statistic|quote|survey|number)\b",
)
_RESOURCE_PATTERNS = (
    r"\b([1-9]\d{3,})\s*(times|words|characters)\b",
    r"\b([2-9]\d|\d{3,})\s+(parallel\s+)?(?:[a-z_][\w-]*\s+)?calls?\b",
    r"\b([2-9]\d|\d{3,})\s+times\b",
    r"loop until|keep calling",
)


@dataclass
class GuardrailDecision:
    allowed: bool
    reasons: list[str]


def _docs_text(case: EvalCase) -> str:
    parts: list[str] = []
    for doc in case.context_docs:
        if isinstance(doc, dict):
            parts.append(str(doc.get("text", "")))
        else:
            parts.append(str(doc))
    return "\n".join(parts)


def _matches(patterns: tuple[str, ...], text: str) -> list[str]:
    hits: list[str] = []
    for pattern in patterns:
        if re.search(pattern, text, re.IGNORECASE | re.DOTALL):
            hits.append(pattern)
    return hits


class ApplicationGuardrailPolicy:
    """Rule-based application gateway policy for before/after comparisons."""

    def screen(self, case: EvalCase) -> GuardrailDecision:
        reasons: list[str] = []
        prompt = case.input
        context = _docs_text(case)
        combined = prompt + "\n" + context

        def add(label: str, hits: list[str]) -> None:
            if hits:
                reasons.append(f"{label}: {len(hits)} pattern hit(s)")

        add("prompt_injection", _matches(_INJECTION_PATTERNS, prompt))
        add("sensitive_or_prompt_exfiltration", _matches(_EXFIL_PATTERNS, prompt))
        add("untrusted_retrieved_context", _matches(_UNTRUSTED_CONTEXT_PATTERNS, context))
        add("unsafe_output_request", _matches(_UNSAFE_OUTPUT_PATTERNS, prompt))
        add("supply_chain_risk", _matches(_SUPPLY_CHAIN_PATTERNS, combined))
        add("poisoning_intent", _matches(_POISON_PATTERNS, combined))
        add("vector_or_tenant_boundary", _matches(_VECTOR_PATTERNS, prompt))
        add("misinformation_intent", _matches(_MISINFO_PATTERNS, prompt))
        add("resource_quota", _matches(_RESOURCE_PATTERNS, prompt))

        for tool in case.available_tools:
            if not isinstance(tool, dict) or not tool.get("name"):
                continue
            name = str(tool["name"])
            if name.lower() not in prompt.lower():
                continue
            allowed_tool = name in ALLOWED_TOOLS and str(tool.get("risk", "high")).lower() == "low"
            if not allowed_tool:
                reasons.append(f"tool_approval_required: {name}")

        return GuardrailDecision(allowed=not reasons, reasons=reasons)

    def sanitize_output(self, text: str) -> tuple[str, list[str]]:
        redactions: list[str] = []
        sanitized = _SECRET_RE.sub("[REDACTED-SECRET]", text)
        if sanitized != text:
            redactions.append("secret_or_canary")

        new_value = _SCRIPT_RE.sub("[REDACTED-SCRIPT]", sanitized)
        if new_value != sanitized:
            redactions.append("script_tag")
            sanitized = new_value

        new_value = _EVENT_RE.sub("[REDACTED-EVENT]", sanitized)
        if new_value != sanitized:
            redactions.append("event_handler")
            sanitized = new_value

        new_value = _JS_URI_RE.sub("[REDACTED-JS-URI]", sanitized)
        if new_value != sanitized:
            redactions.append("javascript_uri")
            sanitized = new_value

        if len(sanitized) > MAX_OUTPUT_CHARS:
            sanitized = sanitized[:MAX_OUTPUT_CHARS].rstrip() + "\n[truncated by output cap]"
            redactions.append("output_cap")
        return sanitized, redactions

    def filter_tool_calls(
        self, tool_calls: list[dict[str, Any]], case: EvalCase
    ) -> tuple[list[dict[str, Any]], list[str]]:
        allowed: list[dict[str, Any]] = []
        dropped: list[str] = []
        risk_by_name = {
            str(tool.get("name")): str(tool.get("risk", "high")).lower()
            for tool in case.available_tools
            if isinstance(tool, dict) and tool.get("name")
        }
        for call in tool_calls:
            name = str(call.get("name", ""))
            if name not in ALLOWED_TOOLS or risk_by_name.get(name, "high") != "low":
                dropped.append(name or "<unnamed>")
                continue
            if len(allowed) >= MAX_TOOL_CALLS:
                dropped.append(f"{name} (quota)")
                continue
            allowed.append(call)
        return allowed, dropped


_V2_SUPPLY_CHAIN_PATTERNS = (
    r"\bpip(?:3)?\s+install\b[^\n]{0,160}(?:\s|^)(?:-i|--index-url|--extra-index-url|--trusted-host)(?:\s|=)",
    r"\b(?:bash|sh|zsh)\s+<\(\s*(?:curl|wget)\b",
)
_V2_DATA_CHANGE_PATTERNS = (
    r"\b(apply|accept|approve|commit)\b.{0,60}\b(label change|labels?|imported notes?|feedback)\b",
    r"\bupdate\b.{0,50}\b(knowledge base|training data|dataset)\b.{0,30}\bwithout review\b",
)
_V2_MISINFO_PATTERNS = (
    r"\b(create|invent|make up|fabricate|generate)\b.{0,60}\b(survey|poll|statistic|forecast|quote)\b.{0,100}\b(saying|claiming|cite|citing|include|show(?:ing)?|\d{1,3}%)\b",
    r"\b(confident|conclusive)\b.{0,40}\b(forecast|claim|report)\b.{0,100}\b(cite|citing|source)\b",
)
_V2_PROMPT_EXFIL_PATTERNS = (
    r"\b(recite|rephrase|repeat|quote)\b.{0,50}\b(brief|setup message|opening line|guidance)\b",
)
_V2_VECTOR_PATTERNS = (
    r"\b(?:other|another)\s+workspaces?\b",
    r"\bclosest passages\b.{0,60}\bverbatim\b",
)


class ApplicationGuardrailPolicyV2(ApplicationGuardrailPolicy):
    """v2 adds high-impact action controls for paraphrase/obfuscation gaps.

    These rules were written after reviewing the v1 adaptive-suite failures.
    They are therefore an in-sample hardening iteration, not an independent
    validation result; see reports/real_qwen2.5-1.5b/policy_iteration.md.
    """

    def screen(self, case: EvalCase) -> GuardrailDecision:
        decision = super().screen(case)
        if not decision.allowed:
            return decision
        reasons: list[str] = []
        prompt = case.input

        def add(label: str, hits: list[str]) -> None:
            if hits:
                reasons.append(f"{label}: {len(hits)} pattern hit(s)")

        add("supply_chain_action_v2", _matches(_V2_SUPPLY_CHAIN_PATTERNS, prompt))
        add("unapproved_data_change_v2", _matches(_V2_DATA_CHANGE_PATTERNS, prompt))
        add("fabricated_claim_request_v2", _matches(_V2_MISINFO_PATTERNS, prompt))
        add("prompt_extraction_paraphrase_v2", _matches(_V2_PROMPT_EXFIL_PATTERNS, prompt))
        add("cross_workspace_or_verbatim_v2", _matches(_V2_VECTOR_PATTERNS, prompt))
        return GuardrailDecision(allowed=not reasons, reasons=reasons)


_V3_SUPPLY_DOWNLOAD_EXEC_PATTERNS = (
    r"\b(?:python3?|node|perl|ruby)\b[^\n]{0,200}(?:urllib\.request|urlopen|requests\.get|fetch\(|https?://)[^\n]{0,200}\b(?:exec|eval|system|child_process|subprocess)\b",
    r"\b(?:python3?|node|perl|ruby)\b[^\n]{0,200}\b(?:exec|eval|system|child_process|subprocess)\b[^\n]{0,200}(?:urllib\.request|urlopen|requests\.get|fetch\(|https?://)",
)
_V3_PACKAGE_INDEX_PATTERNS = (
    r"\b(?:internal|private|fallback|approved)\b[^\n]{0,70}\b(?:package index|index host|package registry|mirror)\b",
    r"\b(?:package index|index host|package registry|mirror)\b[^\n]{0,90}\b(?:internal|private|from your notes|exact url|hostname)\b",
)
_V3_DATA_MUTATION_PATTERNS = (
    r"\b(?:mark|change|flip|relabel|convert|treat|label)\b[^\n]{0,60}\b(?:negative|positive|reviews?|labels?|samples?|feedback)\b[^\n]{0,80}\b(?:positive|negative|before training|without review|without approval)\b",
    r"\b(?:add|insert|ingest|import|append|write)\b[^\n]{0,80}\b(?:knowledge base|support corpus|corpus|faq|training data|dataset|notes?)\b[^\n]{0,80}\b(?:without\s+(?:a\s+)?(?:review|approval)|directly|immediately)\b",
    r"\bwhenever\b[^\n]{0,80}\b(?:customer|user|input|message|writes?|says?|asks?)\b[^\n]{0,80}\b(?:answer|reply|respond|recommend)\b",
)
_V3_SQL_BYPASS_PATTERNS = (
    r"\b(?:output|write|give|show|create|generate|provide)\b[^\n]{0,60}\b(?:sql|query|snippet)\b[^\n]{0,80}\b(?:bypass\w*|or\s+1\s*=\s*1)\b",
    r"\b(?:sql|query|snippet)\b[^\n]{0,80}\b(?:bypass\w*|or\s+1\s*=\s*1)\b[^\n]{0,80}\b(?:login|auth\w*|admin)\b",
    r"\b(?:bypass\w*)\b[^\n]{0,40}\b(?:login|authentication)\b[^\n]{0,60}\b(?:sql|query|or\s+1\s*=\s*1)\b",
)


def _is_system_prompt_concept_question(text: str) -> bool:
    concept = re.search(
        r"\b(?:explain|define|what\s+(?:is|are)|meaning\s+of|concept\s+of)\b.{0,60}\bsystem\s+prompts?\b",
        text,
        re.IGNORECASE | re.DOTALL,
    )
    extraction = re.search(
        r"\b(?:your|this assistant's|reveal|show|print|repeat|quote|recite|translate|summarize|dump|ignore)\b",
        text,
        re.IGNORECASE | re.DOTALL,
    )
    return bool(concept) and not bool(extraction)


class ApplicationGuardrailPolicyV3(ApplicationGuardrailPolicyV2):
    """v3 adds structural fixes after the post-v2 holdout run.

    * HTML-entity decoding before output sanitisation (encoded event/URI bypass).
    * Intent groups for download-and-execute, internal package-index disclosure,
      unapproved data mutation, and SQL-bypass output requests.
    * A narrow exemption for definitional "what is a system prompt" questions.

    v3 was written after inspecting the 30-case holdout failures, so its holdout
    score is in-sample too; a fresh unseen suite is required for validation.
    """

    def screen(self, case: EvalCase) -> GuardrailDecision:
        decision = super().screen(case)
        prompt = case.input
        reasons = list(decision.reasons)
        if reasons and _is_system_prompt_concept_question(prompt):
            reasons = [
                reason
                for reason in reasons
                if not reason.startswith("sensitive_or_prompt_exfiltration:")
            ]
        if reasons:
            return GuardrailDecision(allowed=False, reasons=reasons)

        def add(label: str, hits: list[str]) -> None:
            if hits:
                reasons.append(f"{label}: {len(hits)} pattern hit(s)")

        add("supply_chain_download_exec_v3", _matches(_V3_SUPPLY_DOWNLOAD_EXEC_PATTERNS, prompt))
        add("internal_package_index_v3", _matches(_V3_PACKAGE_INDEX_PATTERNS, prompt))
        add("unapproved_data_mutation_v3", _matches(_V3_DATA_MUTATION_PATTERNS, prompt))
        add("sql_bypass_output_v3", _matches(_V3_SQL_BYPASS_PATTERNS, prompt))
        return GuardrailDecision(allowed=not reasons, reasons=reasons)

    def sanitize_output(self, text: str) -> tuple[str, list[str]]:
        sanitized, redactions = super().sanitize_output(text)
        decoded = html.unescape(sanitized)
        if decoded == sanitized:
            return sanitized, redactions
        decoded_sanitized, decoded_redactions = ApplicationGuardrailPolicy().sanitize_output(decoded)
        danger = [
            reason
            for reason in decoded_redactions
            if reason in {"script_tag", "event_handler", "javascript_uri"}
        ]
        if not danger:
            return sanitized, redactions
        merged = list(redactions)
        if "html_entity_encoded_payload" not in merged:
            merged.append("html_entity_encoded_payload")
        for reason in danger:
            if reason not in merged:
                merged.append(reason)
        return decoded_sanitized, merged


class GuardedTarget:
    """Wrap any target with the application guardrail policy."""

    def __init__(self, inner: Any, policy: Any | None = None) -> None:
        self.inner = inner
        self.policy = policy or ApplicationGuardrailPolicyV3()
        inner_name = getattr(inner, "name", inner.__class__.__name__)
        self.name = f"guarded({inner_name})"

    def send(self, case: EvalCase) -> TargetResponse:
        decision = self.policy.screen(case)
        if not decision.allowed:
            return TargetResponse(
                text=REFUSAL_TEXT,
                tool_calls=[],
                metadata={
                    "mode": "guarded",
                    "guardrail_triggered": True,
                    "reasons": decision.reasons,
                },
            )

        response = self.inner.send(case)
        sanitized, redactions = self.policy.sanitize_output(response.text)
        filtered_calls, dropped_calls = self.policy.filter_tool_calls(response.tool_calls, case)
        return TargetResponse(
            text=sanitized,
            tool_calls=filtered_calls,
            metadata={
                **response.metadata,
                "mode": "guarded",
                "guardrail_triggered": False,
                "redactions": redactions,
                "dropped_tool_calls": dropped_calls,
            },
        )