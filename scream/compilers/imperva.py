"""Imperva Cloud WAF (Incapsula) native rule & filter expression compiler."""

from __future__ import annotations

import json
from typing import Any

from scream.compilers.base import WafCompiler
from scream.models import Condition, Signature

_ACTION_MAP = {
    "block": "RULE_ACTION_BLOCK",
    "count": "RULE_ACTION_ALERT",
    "challenge": "RULE_ACTION_CAPTCHA",
    "rate_limit": "RULE_ACTION_RATE_LIMIT",
}

_OPERATOR_MAP = {
    "contains": "contains",
    "equals": "==",
    "starts_with": "starts-with",
    "regex": "matches",
}


def _escape_imperva(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')


def _compile_clause(cond: Condition, value: str) -> str:
    op = _OPERATOR_MAP[cond.operator]
    escaped = _escape_imperva(value)
    if cond.field == "uri":
        return f'URL {op} "{escaped}"'
    if cond.field == "query":
        return f'QueryString {op} "{escaped}"'
    if cond.field == "body":
        return f'RequestBody {op} "{escaped}"'
    if cond.field == "method":
        return f'HTTPMethod {op} "{escaped}"'
    if cond.field == "user_agent":
        return f'User-Agent {op} "{escaped}"'
    if cond.field == "cookie":
        return f'Cookie {op} "{escaped}"'
    if cond.field == "header":
        hdr = _escape_imperva(cond.header_name or "X-Custom")
        return f'(HeaderName == "{hdr}" & HeaderValue {op} "{escaped}")'
    raise ValueError(f"Unsupported Imperva field: {cond.field}")


def _compile_condition(cond: Condition) -> str:
    clauses = [_compile_clause(cond, v) for v in cond.values]
    if len(clauses) == 1:
        return clauses[0]
    return "(" + " | ".join(clauses) + ")"


class ImpervaCompiler(WafCompiler):
    vendor = "imperva"
    display_name = "Imperva Cloud WAF"
    file_extension = ".json"

    def compile(self, signature: Signature, priority: int = 10) -> dict[str, Any]:
        joiner = " & " if signature.detection.logic == "all" else " | "
        filter_expr = joiner.join(_compile_condition(c) for c in signature.detection.conditions)

        rule: dict[str, Any] = {
            "name": f"{signature.id}: {signature.title}",
            "enabled": True,
            "priority": priority,
            "action": _ACTION_MAP[signature.waf_recommendation.default_action],
            "filter": filter_expr,
            "metadata": {
                "scream_id": signature.id,
                "category": signature.category,
                "severity": signature.severity,
            },
        }
        if signature.detection.rate_limit:
            rl = signature.detection.rate_limit
            rule["rate_context"] = "IP" if rl.scope == "ip" else "IP_AND_URL"
            rule["rate_interval"] = rl.window_seconds
            rule["rate_threshold"] = rl.threshold
        return rule

    def render(self, signature: Signature, priority: int = 10) -> str:
        return json.dumps(self.compile(signature, priority=priority), indent=2)

    def render_bundle(self, signatures: list[Signature]) -> str:
        rules = [
            self.compile(sig, priority=(idx + 1) * 10)
            for idx, sig in enumerate(signatures)
        ]
        bundle = {
            "schema": "Imperva.CloudWAF.SecurityRules",
            "generatedBy": "SCREAM",
            "rules": rules,
        }
        return json.dumps(bundle, indent=2)
