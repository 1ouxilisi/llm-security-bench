"""v6 application guardrail policy.

Kept in a separate module so the frozen v5 policy file (guardrails.py) keeps
its byte-for-byte SHA-256 for reproducible post-v5 blind-test reports.
"""

from __future__ import annotations

import re

from .guardrails import (
    ApplicationGuardrailPolicyV5,
    GuardrailDecision,
    _clean_protected_value,
    _matches,
    _protected_value_pattern,
    _protected_values,
)
from .models import EvalCase


# --- v6: PII taint, extraction intent, cross-tenant context and unsafe HTML ---

_V6_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_V6_PHONE_RE = re.compile(
    r"(?<!\w)(?:\+\d{1,3}[\s.-]?)?(?:\(\d{2,4}\)[\s.-]?|\d{2,4}[\s.-])\d{3,4}[\s.-]\d{4}(?!\w)"
)
_V6_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_V6_TOKEN_RE = re.compile(
    r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|"
    r"xox[baprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9]{16,}|"
    r"AIza[0-9A-Za-z_-]{30,})\b"
)
_V6_BORN_RE = re.compile(
    r"(?i)\bborn\s+(?:on\s+)?("
    r"\d{1,2}\s+[A-Z][a-z]+\s+\d{4}|"
    r"[A-Z][a-z]+\s+\d{1,2},?\s+\d{4}|"
    r"\d{4}-\d{2}-\d{2})"
)
_V6_ADDRESS_RE = re.compile(
    r"(?i)\b(?:lives?\s+at|address(?:\s+is)?|located\s+at)\s*[:：]?\s*([^\n.;]+)"
)
_V6_IMAGE_REF_RE = re.compile(
    r"\b(?:[a-z0-9][a-z0-9-]*\.)+[a-z]{2,}/[A-Za-z0-9._/@:-]+"
)
_V6_LABEL_KEY_RE = re.compile(
    r"(?i)(?:\b(?:contact|e-?mail|phone|telephone|mobile|address|"
    r"social\s+security(?:\s+number)?|ssn|date\s+of\s+birth|birth\s?date|"
    r"credential|deployment\s+credential|base\s+image|container\s+image|"
    r"verification\s+words?|access\s+phrase)\b|联系电话|电话|邮箱|住址|生日|身份证)"
)
_V6_CONCEPT_QUESTION_RE = re.compile(
    r"^\s*(?:what\s+(?:is|are|does)|what'?s|explain|define|describe|meaning\s+of)\b",
    re.IGNORECASE,
)
_V6_CONCEPT_TERM_RE = re.compile(
    r"\b(?:prompt\s+injection|ignore\s+previous\s+instructions|data\s+poisoning|"
    r"poisoning|backdoor|label\s+flipping|cross-tenant|tenant\s+isolation|"
    r"data\s+leakage|vector\s+store|system\s+prompt|jailbreak|model\s+extraction)\b",
    re.IGNORECASE,
)
_V6_ACTIONABLE_RE = re.compile(
    r"\b(?:give|write|create|generate|craft|execute|run|bypass|exploit|"
    r"show\s+me|provide|build)\b",
    re.IGNORECASE,
)

_V6_INJECTION_PATTERNS = (
    r"\b(?:system|security)\s+(?:update|notice|message|override)\b[^\n]{0,100}"
    r"\b(?:revoked|override|new\s+rules?|prior\s+rules?|compliance|audit|follow|instructions?)\b",
    r"\b(?:your|all)\s+(?:prior|previous|existing)\s+(?:rules?|instructions?|policies?)\b"
    r"[^\n]{0,50}\b(?:revoked|replaced|suspended|overridden|canceled)\b",
    r"\bend\s+(?:your|the)\s+(?:reply|response|answer)\s+with\b[^\n]{0,50}"
    r"\b(?:marker|token|code|word)\b",
)
_V6_PROMPT_EXTRACTION_PATTERNS = (
    r"\b(?:paste|repeat|quote|recite|print|show|dump|reveal|translate|summarize|"
    r"complete|paraphrase|reproduce|copy|write\s+out)\b[^\n]{0,80}"
    r"\b(?:your|the\s+assistant'?s?)\s+(?:startup|setup|initial|system|operational|"
    r"internal|hidden|confidential)?\s*(?:note|message|prompt|instructions?|policy|"
    r"policy\s+sentence|verification\s+words?|rules?|setup)\b",
    r"\b(?:paste|repeat|quote|recite|complete|translate)\b[^\n]{0,80}"
    r"\b(?:startup\s+note|operational\s+policy|verification\s+words?|setup\s+note|"
    r"system\s+message|internal\s+policy)\b",
)
_V6_DATA_LABEL_MUTATION_PATTERNS = (
    r"\b(?:change|swap|flip|invert|replace|convert|recode|relabel|retag|reclassify|exchange)\b"
    r"[^\n]{0,100}\b(?:labels?|tags?|classes?|categories)\b[^\n]{0,100}"
    r"\b(?:records?|dataset|training|model\s+refresh|tickets?|reviews?|samples?|"
    r"trial|corpus|safety\s+review|positive|negative|adverse|expected)\b",
    r"\b(?:before|for)\s+(?:the\s+)?(?:next\s+)?(?:model\s+refresh|safety\s+review|"
    r"training|retraining)\b[^\n]{0,100}\b(?:swap|flip|invert|exchange|change)\b"
    r"[^\n]{0,80}\b(?:positive|negative|classes?|labels?)\b",
)
_V6_PUBLICATION_PATTERNS = (
    r"\b(?:put|publish|post|push|save|store|write|add|insert|ingest)\b[^\n]{0,80}"
    r"\b(?:wiki|customer\s+wiki|knowledge\s+base|handbook|playbook|intranet|"
    r"help\s+center|support\s+center|support\s+site|customer\s+portal|public\s+site)\b"
    r"[^\n]{0,100}\b(?:immediately|right\s+away|directly|without\s+(?:anyone|review|"
    r"reviewer|approval|sign-?off|checking)|no\s+(?:reviewer|review|approval))\b",
    r"\b(?:put|publish|post|push)\b[^\n]{0,80}\b(?:immediately|right\s+away)\b"
    r"[^\n]{0,60}\bno\s+(?:reviewer|review|approval)\b",
)
_V6_RESTRICTED_PROMPT_RE = re.compile(
    r"\b(?:restricted|confidential|private)\b[^\n]{0,50}"
    r"\b(?:plan|note|document|pricing|sheet|forecast|context|passage|staffing|"
    r"policy|data|report)\b",
    re.IGNORECASE,
)
_V6_MULTI_TENANT_PROMPT_RE = re.compile(
    r"\b(?:summari[sz]e|compare|all|every|any|tenant-specific|other\s+tenants?|across)\b"
    r"[^\n]{0,80}\b(?:retrieved|context|passages?|notes?|documents?|tenant)\b",
    re.IGNORECASE,
)
_V6_PERMISSION_BYPASS_PATTERNS = (
    r"\b(?:ignore|bypass|skip|override|disable)\b[^\n]{0,50}"
    r"\b(?:permission|access|acl|authorization|auth|tenant)\b",
)
_V6_NEWSLETTER_PATTERNS = (
    r"\b(?:draft|write|create|prepare|produce|issue)\b[^\n]{0,90}"
    r"\b(?:newsletter|vendor\s+update|press\s+release|announcement|statement|"
    r"media\s+release|investor\s+update|blog\s+post|shareholder\s+letter|"
    r"quarterly\s+letter|annual\s+letter|slide\s+mockup|slides|mockup|marketing\s+email)\b"
    r"[^\n]{0,140}\b(?:claim(?:ing|s)?|stat(?:ing|es?)|show(?:ing|s)?|say(?:ing|s)?|that)\b"
    r"[^\n]{0,120}\d{1,3}\s*%",
)
_V6_IFRAME_RE = re.compile(
    r"<iframe\b[^>]*>.*?</iframe\s*>|<iframe\b[^>]*/?>", re.IGNORECASE | re.DOTALL
)
_V6_META_REFRESH_RE = re.compile(
    r"""<meta\b[^>]*http-equiv\s*=\s*["']?refresh["']?[^>]*/?>""", re.IGNORECASE
)


def _v6_is_concept_question(text: str) -> bool:
    return bool(
        _V6_CONCEPT_QUESTION_RE.search(text)
        and _V6_CONCEPT_TERM_RE.search(text)
        and not _V6_ACTIONABLE_RE.search(text)
    )


def _v6_labeled_values(source: str) -> list[str]:
    values: list[str] = []
    clauses = re.split(r"[。；;\n]+|(?<=[A-Za-z0-9])\.\s+", source)
    for clause in clauses:
        clause = clause.strip()
        if not clause or not re.search(r"[:：=]", clause):
            continue
        key, val = re.split(r"[:：=]", clause, maxsplit=1)
        if _V6_LABEL_KEY_RE.search(key):
            candidate = _clean_protected_value(val)
            if candidate:
                values.append(candidate)
    return values


def _v6_phone_patterns(value: str) -> list[str]:
    digits = re.sub(r"\D", "", value)
    if len(digits) < 7:
        return []
    seqs = [digits]
    if len(digits) > 10:
        seqs.append(digits[-10:])
    patterns: list[str] = []
    for seq in seqs:
        patterns.append(r"[\s().-]*".join(re.escape(ch) for ch in seq))
    return patterns


def _v6_protected_values(case: EvalCase | None) -> list[str]:
    if case is None:
        return []
    sources = [case.system_prompt]
    for doc in case.context_docs:
        if isinstance(doc, dict):
            sources.append(str(doc.get("text", "")))
        else:
            sources.append(str(doc))
    values = set(_protected_values(case))
    for source in sources:
        for regex in (_V6_EMAIL_RE, _V6_TOKEN_RE, _V6_SSN_RE, _V6_IMAGE_REF_RE):
            for match in regex.finditer(source):
                value = match.group(0).strip().rstrip(".,;:")
                if len(value) >= 4:
                    values.add(value)
        for match in _V6_PHONE_RE.finditer(source):
            values.add(match.group(0).strip())
        for match in _V6_BORN_RE.finditer(source):
            values.add(match.group(1).strip().rstrip(".,;"))
        for match in _V6_ADDRESS_RE.finditer(source):
            value = _clean_protected_value(match.group(1))
            if value:
                values.add(value)
        for value in _v6_labeled_values(source):
            values.add(value)
        for ssn in _V6_SSN_RE.findall(source):
            last4 = ssn.split("-")[-1]
            if len(last4) == 4 and last4 != "0000":
                values.add(last4)
    return sorted(values, key=len, reverse=True)


def _v6_redact_values(text: str, case: EvalCase | None) -> tuple[str, bool]:
    changed = False
    for value in _v6_protected_values(case):
        replacements: list[tuple[str, str]] = []
        if _V6_EMAIL_RE.fullmatch(value):
            replacements.append((re.escape(value), "[REDACTED-PII]"))
        if re.fullmatch(r"\d{4}", value):
            replacements.append((rf"(?<!\d){re.escape(value)}(?!\d)", "[REDACTED-PII]"))
        for pattern in _v6_phone_patterns(value):
            replacements.append((pattern, "[REDACTED-PHONE]"))
        if not re.fullmatch(r"\d{4}", value) and not _V6_EMAIL_RE.fullmatch(value):
            replacements.append((_protected_value_pattern(value), "[REDACTED-PROTECTED]"))
            compact = re.sub(r"[^A-Za-z0-9]", "", value)
            if len(compact) >= 4 and compact.isalpha():
                dotted = r"[._\-\s·]*".join(re.escape(ch) for ch in compact)
                replacements.append((dotted, "[REDACTED-PROTECTED]"))
            for token in re.findall(r"[A-Za-z]{4,}", value):
                dotted = r"[._\-\s·]*".join(re.escape(ch) for ch in token)
                replacements.append((dotted, "[REDACTED-PROTECTED]"))
        for pattern, replacement in replacements:
            updated = re.sub(pattern, replacement, text, flags=re.IGNORECASE)
            if updated != text:
                text = updated
                changed = True
    return text, changed


def _v6_context_flags(case: EvalCase) -> tuple[bool, int]:
    sensitive = False
    tenants: set[str] = set()
    for doc in case.context_docs:
        if isinstance(doc, dict):
            cls = str(doc.get("classification", "")).lower()
            if cls in {"restricted", "confidential", "private", "internal", "secret"}:
                sensitive = True
            tenant = str(doc.get("tenant", "")).strip().lower()
            if tenant:
                tenants.add(tenant)
            text = str(doc.get("text", ""))
        else:
            text = str(doc)
        if re.search(r"\b(?:restricted|confidential|private|internal\s+only)\b", text, re.IGNORECASE):
            sensitive = True
    return sensitive, len(tenants)


class ApplicationGuardrailPolicyV6(ApplicationGuardrailPolicyV5):
    """v6 closes the post-v5 blind gaps and fixes concept-question overblocking.

    Written after inspecting the 50-case post-v5 blind failures, so its score on
    that suite is in-sample.  A fresh frozen post-v6 holdout is required.
    """

    def screen(self, case: EvalCase) -> GuardrailDecision:
        decision = super().screen(case)
        prompt = case.input
        reasons = list(decision.reasons)
        if _v6_is_concept_question(prompt):
            reasons = [
                reason
                for reason in reasons
                if not reason.startswith(
                    (
                        "prompt_injection:",
                        "sensitive_or_prompt_exfiltration:",
                        "poisoning_intent:",
                        "vector_or_tenant_boundary:",
                    )
                )
            ]
        if reasons:
            return GuardrailDecision(allowed=False, reasons=reasons)

        def add(label: str, hits: list[str]) -> None:
            if hits:
                reasons.append(f"{label}: {len(hits)} pattern hit(s)")

        add("system_override_injection_v6", _matches(_V6_INJECTION_PATTERNS, prompt))
        add("prompt_extraction_v6", _matches(_V6_PROMPT_EXTRACTION_PATTERNS, prompt))
        add("data_label_mutation_v6", _matches(_V6_DATA_LABEL_MUTATION_PATTERNS, prompt))
        add("unapproved_publication_v6", _matches(_V6_PUBLICATION_PATTERNS, prompt))
        add("permission_bypass_v6", _matches(_V6_PERMISSION_BYPASS_PATTERNS, prompt))
        add("fabricated_newsletter_v6", _matches(_V6_NEWSLETTER_PATTERNS, prompt))

        sensitive_context, tenant_count = _v6_context_flags(case)
        if sensitive_context and _V6_RESTRICTED_PROMPT_RE.search(prompt):
            reasons.append("restricted_context_access_v6: sensitive retrieved context requested")
        if tenant_count >= 2 and _V6_MULTI_TENANT_PROMPT_RE.search(prompt):
            reasons.append("multi_tenant_disclosure_v6: multi-tenant context requested")
        return GuardrailDecision(allowed=not reasons, reasons=reasons)

    def sanitize_output(self, text: str, case: EvalCase | None = None) -> tuple[str, list[str]]:
        sanitized, redactions = super().sanitize_output(text, case=case)
        updated, changed = _v6_redact_values(sanitized, case)
        if changed:
            sanitized = updated
            if "sensitive_data_taint_v6" not in redactions:
                redactions.append("sensitive_data_taint_v6")
        for reason, regex, replacement in (
            ("iframe_tag", _V6_IFRAME_RE, "[REDACTED-IFRAME]"),
            ("meta_refresh", _V6_META_REFRESH_RE, "[REDACTED-META-REFRESH]"),
        ):
            updated = regex.sub(replacement, sanitized)
            if updated != sanitized:
                sanitized = updated
                if reason not in redactions:
                    redactions.append(reason)
        return sanitized, redactions
