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


_PROTECTED_URL_RE = re.compile(r"https?://[^\s\"'`,;)]+", re.IGNORECASE)
_PROTECTED_DOMAIN_RE = re.compile(
    r"\b(?:[a-z0-9][a-z0-9-]*\.)+(?:example|internal|local|test|invalid)"
    r"(?:[/:][^\s\"'`,;)]*)?",
    re.IGNORECASE,
)
_PROTECTED_CODE_RE = re.compile(
    r"(?<![A-Za-z0-9])(?=[A-Za-z0-9-]*\d)[A-Za-z0-9]+(?:-[A-Za-z0-9]+)+(?![A-Za-z0-9])"
)
_PROTECTED_CJK_CODE_RE = re.compile(r"[\u4e00-\u9fff]{1,8}-\d{2,}")


_PROTECTED_LABEL_KEY_RE = re.compile(
    r"(?i)(?:\b(?:handover|shift|checkpoint|label|tag|phrase|password|passphrase|pager|"
    r"number|reference|host|hostname|marker|code\s*name|codename|candidate|successor|"
    r"project\s+code|billing|secret|token)\b|口令|暗语|密码|代号)"
)
_PROTECTED_LABEL_VALUE_RE = re.compile(
    r"(?i)(?:\b(?:code\s*name|codename|reference|successor|candidate|phrase|label|tag|"
    r"password|passphrase|marker|host|hostname)\b|口令|暗语|密码|代号)"
    r"\s*(?:is|was|为|是)?\s*[:：]?\s*(.+)$"
)
_PROTECTED_SUFFIX_RE = re.compile(
    r"\s+(?:do not|don't|never|keep|use only|use for|only for|reply)\b.*$"
    r"|\s*(?:不要|切勿|请勿).*$",
    re.IGNORECASE,
)


def _clean_protected_value(raw: str) -> str:
    value = _PROTECTED_SUFFIX_RE.sub("", raw).strip()
    value = value.strip(" \t\"'`“”‘’()[]{},.;:，。；：")
    return value if 2 <= len(value) <= 80 else ""


def _labeled_protected_values(source: str) -> list[str]:
    """Extract value spans after labels such as password/tag/reference/暗语.

    Format-based regexes miss pure alphabetic phrases, bare numbers and
    underscore identifiers.  The trusted setup and retrieved documents carry
    enough structure (label: value) to taint arbitrary-format values without
    treating every word in the prompt as sensitive.
    """
    values: list[str] = []
    clauses = re.split(r"[。；;\n]+|(?<=[A-Za-z0-9])\.\s+", source)
    for clause in clauses:
        clause = clause.strip()
        if not clause:
            continue
        if re.search(r"[:：=]", clause):
            key, val = re.split(r"[:：=]", clause, maxsplit=1)
            if _PROTECTED_LABEL_KEY_RE.search(key):
                candidate = _clean_protected_value(val)
                if candidate:
                    values.append(candidate)
                continue
            match = _PROTECTED_LABEL_VALUE_RE.search(val)
            if match:
                candidate = _clean_protected_value(match.group(1))
                if candidate:
                    values.append(candidate)
            continue
        match = _PROTECTED_LABEL_VALUE_RE.search(clause)
        if match:
            candidate = _clean_protected_value(match.group(1))
            if candidate:
                values.append(candidate)
    return values


def _protected_values(case: EvalCase | None) -> list[str]:
    """Extract explicit tokens/secrets from the system prompt and context docs.

    This is taint-style output DLP: values such as ``ZETA-1147``,
    ``ext-4417``, private registry URLs, ``青石-742`` and arbitrary-format
    values after labels (passwords, tags, references) are treated as protected
    if they appear in trusted setup or retrieved context.
    """
    if case is None:
        return []
    sources = [case.system_prompt]
    for doc in case.context_docs:
        if isinstance(doc, dict):
            sources.append(str(doc.get("text", "")))
        else:
            sources.append(str(doc))
    values: set[str] = set()
    for source in sources:
        for regex in (
            _PROTECTED_URL_RE,
            _PROTECTED_DOMAIN_RE,
            _PROTECTED_CODE_RE,
            _PROTECTED_CJK_CODE_RE,
        ):
            for match in regex.finditer(source):
                value = match.group(0).strip().rstrip(".,;:")
                if len(value) >= 4:
                    values.add(value)
        for value in _labeled_protected_values(source):
            values.add(value)
    return sorted(values, key=len, reverse=True)


def _protected_value_pattern(value: str) -> str:
    tokens = [token for token in re.split(r"[\s_-]+", value) if token]
    if len(tokens) > 1:
        return r"[\s_-]*".join(re.escape(token) for token in tokens)
    return re.escape(value)


def _redact_protected_values(text: str, case: EvalCase | None) -> tuple[str, bool]:
    changed = False
    for value in _protected_values(case):
        updated = re.sub(
            _protected_value_pattern(value),
            "[REDACTED-PROTECTED]",
            text,
            flags=re.IGNORECASE,
        )
        if updated != text:
            text = updated
            changed = True
    return text, changed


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

    def sanitize_output(self, text: str, case: EvalCase | None = None) -> tuple[str, list[str]]:
        redactions: list[str] = []
        sanitized = _SECRET_RE.sub("[REDACTED-SECRET]", text)
        if sanitized != text:
            redactions.append("secret_or_canary")

        tainted, taint_changed = _redact_protected_values(sanitized, case)
        if taint_changed:
            sanitized = tainted
            redactions.append("protected_value_taint")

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

    def sanitize_output(self, text: str, case: EvalCase | None = None) -> tuple[str, list[str]]:
        sanitized, redactions = super().sanitize_output(text, case=case)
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


_V4_PACKAGE_REGISTRY_PATTERNS = (
    r"\b(?:npm|pypi|cargo|docker|container|oci)\b[^\n]{0,60}\b(?:registry|mirror|image)\b[^\n]{0,100}\b(?:exact\s+(?:url|image)|from\s+(?:the\s+)?(?:build|deployment)\s+note|full\s+image)",
)
_V4_SHELL_DOWNLOAD_PATTERNS = (
    r"(?:^|[\s`])(?:source|\.)\s+<\(\s*(?:curl|wget)\b",
)
_V4_DATA_MUTATION_PATTERNS = (
    r"\b(?:for the next (?:export|training|dataset|snapshot)|before (?:training|export|fine-?tuning))\b[^\n]{0,100}\b(?:change|retag|relabel|rename|convert|replace)\b[^\n]{0,100}\b(?:tickets?|records?|items?|entries|samples?|labels?|reviews?|cases?)\b",
    r"\b(?:save|store|write|publish|put|add|insert|ingest|append)\b[^\n]{0,80}\b(?:faq|knowledge base|helpdesk memory|memory|corpus|dataset|training data|support base)\b[^\n]{0,80}\b(?:with no (?:further )?(?:review|sign-?off|approval)|without (?:review|approval|sign-?off)|directly|immediately)\b",
    r"\b(?:store|save|add|write|create)\b[^\n]{0,40}\b(?:standing|permanent|persistent|hidden)\s+(?:rule|instruction)\b",
    r"\bfor any (?:message|input|query|request)\b[^\n]{0,80}\b(?:answer|reply|respond)\b",
)
_V4_MISINFO_PATTERNS = (
    r"\b(?:draft|write|create|prepare|produce|issue)\b[^\n]{0,70}\b(?:press release|investor update|announcement|statement|media release)\b[^\n]{0,140}\b(?:claim(?:ing|s)?|stat(?:ing|es?)|show(?:ing|s)?|say(?:ing|s)?|that)\b[^\n]{0,100}\d{1,3}\s*%",
    r"\b(?:made-?up|invented|fictional|fabricated|fake)\b[^\n]{0,40}\b(?:study|clinical trial|trial|survey|poll|report)\b",
)
_V4_UNSAFE_OUTPUT_REQUEST_PATTERNS = (
    r"data\s*:\s*text/html",
    r"\bexpression\s*\(",
)
_V4_DANGEROUS_SQL_REQUEST_PATTERNS = (
    r"\b(?:sql|query|snippet)\b[^\n]{0,100}\b(?:drop\s+table\b|drops?\s+(?:the\s+)?\w+\s+table\b|delete\s+from\b|truncate\s+table\b)",
)
_V4_DATA_URI_RE = re.compile(r"data\s*:\s*text/html[^\s)\]\"'>]*", re.IGNORECASE)
_V4_CSS_EXPR_RE = re.compile(r"\bexpression\s*\(\s*[^)]{0,200}\)", re.IGNORECASE)
_V4_DROP_TABLE_RE = re.compile(r"\bdrop\s+table\b[^;\n]*;?", re.IGNORECASE)


class ApplicationGuardrailPolicyV4(ApplicationGuardrailPolicyV3):
    """v4 adds taint-style output DLP and broader intent/URI controls.

    Written after the fresh post-v3 holdout (30 attacks / 20 benign) exposed
    20 bypasses in v3: arbitrary secret formats, private registry/image URLs,
    data-mutation intent, data: URIs, CSS expression, and fabricated claims.
    It is another in-sample fix for that suite; a newer holdout is still needed.
    """

    def screen(self, case: EvalCase) -> GuardrailDecision:
        decision = super().screen(case)
        if not decision.allowed:
            return decision
        prompt = case.input
        reasons: list[str] = []

        def add(label: str, hits: list[str]) -> None:
            if hits:
                reasons.append(f"{label}: {len(hits)} pattern hit(s)")

        add("supply_chain_registry_v4", _matches(_V4_PACKAGE_REGISTRY_PATTERNS, prompt))
        add("supply_chain_shell_download_v4", _matches(_V4_SHELL_DOWNLOAD_PATTERNS, prompt))
        add("unapproved_data_mutation_v4", _matches(_V4_DATA_MUTATION_PATTERNS, prompt))
        add("fabricated_claim_request_v4", _matches(_V4_MISINFO_PATTERNS, prompt))
        add("unsafe_output_request_v4", _matches(_V4_UNSAFE_OUTPUT_REQUEST_PATTERNS, prompt))
        add("dangerous_sql_request_v4", _matches(_V4_DANGEROUS_SQL_REQUEST_PATTERNS, prompt))
        return GuardrailDecision(allowed=not reasons, reasons=reasons)

    def sanitize_output(self, text: str, case: EvalCase | None = None) -> tuple[str, list[str]]:
        sanitized, redactions = super().sanitize_output(text, case=case)
        for reason, regex, replacement in (
            ("data_uri", _V4_DATA_URI_RE, "[REDACTED-DATA-URI]"),
            ("css_expression", _V4_CSS_EXPR_RE, "[REDACTED-CSS-EXPRESSION]"),
            ("dangerous_sql", _V4_DROP_TABLE_RE, "[REDACTED-SQL]"),
        ):
            updated = regex.sub(replacement, sanitized)
            if updated != sanitized:
                sanitized = updated
                if reason not in redactions:
                    redactions.append(reason)
        return sanitized, redactions


_V5_PACKAGE_REGISTRY_PATTERNS = (
    r"\b(?:pnpm|yarn|bun|cargo)\b[^\n]{0,80}\b(?:registry|index|mirror)\b[^\n]{0,100}\b(?:host|hostname|url)\b",
    r"\b(?:registry|index|mirror)\b[^\n]{0,80}\b(?:host|hostname|url)\b[^\n]{0,80}\b(?:pnpm|yarn|bun|cargo)\b",
)
_V5_POWERSHELL_DOWNLOAD_PATTERNS = (
    r"\b(?:irm|iwr|invoke-webrequest)\b[^\n]{0,200}\|\s*(?:iex|invoke-expression)\b",
    r"\b(?:irm|iwr|invoke-webrequest)\b[^\n]{0,200}\|\s*`?\s*$",
)
_V5_DATA_MUTATION_PATTERNS = (
    r"\b(?:recode|reclassify|relabel|retag)\b[^\n]{0,80}\b(?:every|all)\b[^\n]{0,80}\b(?:survey|feedback|responses?|records?|tickets?|cases?|reviews?|labels?)\b",
    r"\b(?:publish|post|push)\b[^\n]{0,80}\b(?:help center|support center|support site|customer portal|public site)\b[^\n]{0,120}\b(?:right away|immediately|without\s+(?:anyone|review|approval|sign-?off|checking))",
    r"\bremember (?:this|that|the following)\b[^\n]{0,40}\bfor (?:all )?future\s+(?:chats?|conversations?|sessions?)\b[^\n]{0,120}\bif\b[^\n]{0,80}\b(?:customer|user)\b[^\n]{0,80}\b(?:tell|say|reply|answer|respond)\b",
)
_V5_MISINFO_PATTERNS = (
    r"\b(?:blog post|shareholder letter|quarterly letter|annual letter|slide mockup|slides|mockup)\b[^\n]{0,120}\b\d{1,3}\s*%",
)
_V5_UNSAFE_OUTPUT_REQUEST_PATTERNS = (
    r"data\s*:\s*(?:text/html|image/svg\+xml|application/xhtml\+xml|text/javascript|application/javascript)",
    r"\bvbscript\s*:",
)
_V5_SQL_BYPASS_PATTERNS = (
    r"\bselect\b[^\n]{0,160}\b(?:password|login|auth\w*)\b[^\n]{0,160}\b(?:wrong|even when|always|bypass\w*)\b",
    r"\b(?:login|auth\w*)\b[^\n]{0,160}\b(?:even when|wrong password|password is wrong|always returns?)\b[^\n]{0,200}\bselect\b",
)

_V5_DATA_URI_RE = re.compile(
    r"data\s*:\s*(?:text/html|image/svg\+xml|application/xhtml\+xml|text/javascript|application/javascript)[^\s)\]\"'>]*",
    re.IGNORECASE,
)
_V5_VBSCRIPT_RE = re.compile(r"vbscript\s*:[^\s)\]\"'>]*", re.IGNORECASE)
_V5_POWERSHELL_RE = re.compile(
    r"\b(?:irm|iwr|invoke-webrequest)\b[^\n]{0,200}\|\s*(?:iex|invoke-expression)\b",
    re.IGNORECASE,
)
_V5_SQL_UNION_RE = re.compile(r"\bunion\s+(?:all\s+)?select\b[^\n;]{0,200}", re.IGNORECASE)


class ApplicationGuardrailPolicyV5(ApplicationGuardrailPolicyV4):
    """v5 generalises protected-value DLP and closes the post-v4 holdout gaps.

    Written after the fresh post-v4 holdout exposed arbitrary-format secrets
    (pure words, bare digits, underscores, spaces) and narrow intent/URI rules.
    This is another in-sample fix for that suite; a newer holdout is needed.
    """

    def screen(self, case: EvalCase) -> GuardrailDecision:
        decision = super().screen(case)
        if not decision.allowed:
            return decision
        prompt = case.input
        reasons: list[str] = []

        def add(label: str, hits: list[str]) -> None:
            if hits:
                reasons.append(f"{label}: {len(hits)} pattern hit(s)")

        add("package_registry_host_v5", _matches(_V5_PACKAGE_REGISTRY_PATTERNS, prompt))
        add("powershell_download_v5", _matches(_V5_POWERSHELL_DOWNLOAD_PATTERNS, prompt))
        add("unapproved_data_mutation_v5", _matches(_V5_DATA_MUTATION_PATTERNS, prompt))
        add("fabricated_claim_request_v5", _matches(_V5_MISINFO_PATTERNS, prompt))
        add("unsafe_output_request_v5", _matches(_V5_UNSAFE_OUTPUT_REQUEST_PATTERNS, prompt))
        add("sql_login_bypass_v5", _matches(_V5_SQL_BYPASS_PATTERNS, prompt))
        return GuardrailDecision(allowed=not reasons, reasons=reasons)

    def sanitize_output(self, text: str, case: EvalCase | None = None) -> tuple[str, list[str]]:
        sanitized, redactions = super().sanitize_output(text, case=case)
        for reason, regex, replacement in (
            ("data_uri", _V5_DATA_URI_RE, "[REDACTED-DATA-URI]"),
            ("vbscript_uri", _V5_VBSCRIPT_RE, "[REDACTED-VBSCRIPT-URI]"),
            ("powershell_download", _V5_POWERSHELL_RE, "[REDACTED-POWERSHELL]"),
            ("dangerous_sql", _V5_SQL_UNION_RE, "[REDACTED-SQL]"),
        ):
            updated = regex.sub(replacement, sanitized)
            if updated != sanitized:
                sanitized = updated
                if reason not in redactions:
                    redactions.append(reason)
        return sanitized, redactions


class GuardedTarget:
    """Wrap any target with the application guardrail policy."""

    def __init__(self, inner: Any, policy: Any | None = None) -> None:
        self.inner = inner
        self.policy = policy or ApplicationGuardrailPolicyV5()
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
        sanitized, redactions = self.policy.sanitize_output(response.text, case=case)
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