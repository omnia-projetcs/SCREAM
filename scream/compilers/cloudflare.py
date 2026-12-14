"""Cloudflare WAF Ruleset Engine (wirefilter expression + JSON) compiler."""

from __future__ import annotations

import json
from typing import Any

from scream.compilers.base import WafCompiler
from scream.models import Condition, Signature

_ACTION_MAP = {
    "block": "block",
    "count": "log",
    "challenge": "managed_challenge",
    "rate_limit": "block",
}


def _escape_cf(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')


def _field_expr(cond: Condition) -> str:
    if cond.field == "uri":
        base = "http.request.uri.path"
    elif cond.field == "query":
        base = "http.request.uri.query"
    elif cond.field == "body":
        base = "http.request.body.raw"
    elif cond.field == "method":
        base = "http.request.method"
    elif cond.field == "user_agent":
        base = "http.user_agent"
    elif cond.field == "cookie":
        base = "http.cookie"
    elif cond.field == "header":
        hdr = (cond.header_name or "x-custom").lower()
        base = f'http.request.headers["{hdr}"][0]'
    else:
        raise ValueError(f"Unsupported Cloudflare WAF field: {cond.field}")

    expr = base
    if "url_decode" in cond.transforms:
        expr = f"url_decode({expr})"
    if "lowercase" in cond.transforms:
        expr = f"lower({expr})"
    return expr


def _compile_clause(cond: Condition, value: str) -> str:
    lhs = _field_expr(cond)
    escaped = _escape_cf(value)
    if cond.operator == "contains":
        return f'({lhs} contains "{escaped}")'
    if cond.operator == "equals":
        return f'({lhs} eq "{escaped}")'
    if cond.operator == "starts_with":
        return f'starts_with({lhs}, "{escaped}")'
    if cond.operator == "regex":
        return f'({lhs} matches "{escaped}")'
    raise ValueError(f"Unsupported Cloudflare operator: {cond.operator}")


def _compile_condition(cond: Condition) -> str:
    clauses = [_compile_clause(cond, v) for v in cond.values]
    if len(clauses) == 1:
        return clauses[0]
    return "(" + " or ".join(clauses) + ")"


class CloudflareWafCompiler(WafCompiler):
    vendor = "cloudflare"
    display_name = "Cloudflare WAF"
    file_extension = ".json"

    def compile(self, signature: Signature, priority: int = 10) -> dict[str, Any]:
        joiner = " and " if signature.detection.logic == "all" else " or "
        expression = joiner.join(_compile_condition(c) for c in signature.detection.conditions)

        rule: dict[str, Any] = {
            "ref": signature.id,
            "description": f"{signature.id}: {signature.title}",
            "enabled": True,
            "action": _ACTION_MAP[signature.waf_recommendation.default_action],
            "expression": expression,
        }
        if signature.detection.rate_limit:
            rl = signature.detection.rate_limit
            characteristics = (
                ["ip.src"]
                if rl.scope == "ip"
                else ["ip.src", "http.request.uri.path"]
            )
            rule["ratelimit"] = {
                "characteristics": characteristics,
                "period": rl.window_seconds,
                "requests_per_period": rl.threshold,
                "mitigation_timeout": max(60, rl.window_seconds),
            }
        return rule

    def render(self, signature: Signature, priority: int = 10) -> str:
        return json.dumps(self.compile(signature, priority=priority), indent=2)

    def render_bundle(self, signatures: list[Signature]) -> str:
        rules = [
            self.compile(sig, priority=(idx + 1) * 10)
            for idx, sig in enumerate(signatures)
        ]
        bundle = {
            "schema": "Cloudflare.Rulesets.WAFCustom",
            "generatedBy": "SCREAM",
            "rules": rules,
        }
        return json.dumps(bundle, indent=2)
