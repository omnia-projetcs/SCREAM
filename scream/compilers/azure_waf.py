"""Azure WAF (Application Gateway / Front Door) native Custom Rule JSON compiler."""

from __future__ import annotations

import json
import math
import re
from typing import Any

from scream.compilers.base import WafCompiler
from scream.models import Condition, Signature

_OPERATOR_MAP = {
    "contains": "Contains",
    "regex": "Regex",
    "equals": "Equal",
    "starts_with": "BeginsWith",
}

_TRANSFORM_MAP = {
    "lowercase": "Lowercase",
    "url_decode": "UrlDecode",
    "html_entity_decode": "HtmlEntityDecode",
}

_ACTION_MAP = {
    "block": "Block",
    "count": "Log",
    "challenge": "JSChallenge",
    "rate_limit": "Block",
}


def _azure_rule_name(raw: str) -> str:
    # Azure custom rule names must be alphanumeric
    cleaned = re.sub(r"[^A-Za-z0-9]", "", raw)
    return cleaned[:128]


def _match_variable(cond: Condition) -> dict[str, Any]:
    if cond.field == "uri":
        return {"variableName": "RequestUri"}
    if cond.field == "query":
        return {"variableName": "QueryString"}
    if cond.field == "body":
        return {"variableName": "RequestBody"}
    if cond.field == "method":
        return {"variableName": "RequestMethod"}
    if cond.field == "user_agent":
        return {"variableName": "RequestHeaders", "selector": "User-Agent"}
    if cond.field == "cookie":
        return {"variableName": "Cookies"}
    if cond.field == "header":
        return {"variableName": "RequestHeaders", "selector": cond.header_name}
    raise ValueError(f"Unsupported Azure WAF field: {cond.field}")


def _compile_match_condition(cond: Condition) -> dict[str, Any]:
    transforms = [_TRANSFORM_MAP[t] for t in cond.transforms if t in _TRANSFORM_MAP]
    return {
        "matchVariables": [_match_variable(cond)],
        "operator": _OPERATOR_MAP[cond.operator],
        "negationCondition": False,
        "matchValues": list(cond.values),
        "transforms": transforms,
    }


class AzureWafCompiler(WafCompiler):
    vendor = "azure_waf"
    display_name = "Azure WAF (App Gateway / Front Door)"
    file_extension = ".json"

    def compile(self, signature: Signature, priority: int = 10) -> list[dict[str, Any]]:
        """Return one or more Azure custom rules.

        Azure WAF evaluates matchConditions within a single rule using logical AND.
        When a signature uses 'any' (OR) across multiple conditions, emit one rule
        per condition so OR semantics are preserved natively.
        """
        action = _ACTION_MAP[signature.waf_recommendation.default_action]
        is_rate_limit = signature.detection.rate_limit is not None
        rule_type = "RateLimitRule" if is_rate_limit else "MatchRule"

        def _build_rule(name_suffix: str, prio: int, conds: list[Condition]) -> dict[str, Any]:
            rule: dict[str, Any] = {
                "name": _azure_rule_name(f"{signature.id}{name_suffix}"),
                "priority": prio,
                "ruleType": rule_type,
                "action": action,
                "state": "Enabled",
                "matchConditions": [_compile_match_condition(c) for c in conds],
            }
            if signature.detection.rate_limit:
                rl = signature.detection.rate_limit
                rule["rateLimitDurationInMinutes"] = max(1, math.ceil(rl.window_seconds / 60))
                rule["rateLimitThreshold"] = rl.threshold
            return rule

        conditions = signature.detection.conditions
        if signature.detection.logic == "all" or len(conditions) == 1:
            return [_build_rule("", priority, conditions)]

        return [
            _build_rule(f"Cond{idx + 1}", priority + idx, [cond])
            for idx, cond in enumerate(conditions)
        ]

    def render(self, signature: Signature, priority: int = 10) -> str:
        rules = self.compile(signature, priority=priority)
        payload = rules[0] if len(rules) == 1 else {"customRules": rules}
        return json.dumps(payload, indent=2)

    def render_bundle(self, signatures: list[Signature]) -> str:
        all_rules: list[dict[str, Any]] = []
        next_priority = 10
        for sig in signatures:
            compiled = self.compile(sig, priority=next_priority)
            all_rules.extend(compiled)
            next_priority += max(10, len(compiled) * 5)
        bundle = {
            "schema": "Azure.Network.ApplicationGatewayWebApplicationFirewallPolicies.customRules",
            "generatedBy": "SCREAM",
            "customRules": all_rules,
        }
        return json.dumps(bundle, indent=2)
