"""AWS WAF v2 native JSON rule compiler."""

from __future__ import annotations

import json
import re
from typing import Any

from scream.compilers.base import WafCompiler
from scream.models import Condition, Signature

_TRANSFORM_MAP = {
    "lowercase": "LOWERCASE",
    "url_decode": "URL_DECODE",
    "html_entity_decode": "HTML_ENTITY_DECODE",
}

_POSITIONAL_MAP = {
    "contains": "CONTAINS",
    "equals": "EXACTLY",
    "starts_with": "STARTS_WITH",
}


def _safe_metric_name(sig_id: str) -> str:
    return re.sub(r"[^A-Za-z0-9_-]", "_", sig_id)


def _field_to_match(cond: Condition) -> dict[str, Any]:
    if cond.field == "uri":
        return {"UriPath": {}}
    if cond.field == "query":
        return {"QueryString": {}}
    if cond.field == "body":
        return {"Body": {"OversizeHandling": "CONTINUE"}}
    if cond.field == "method":
        return {"Method": {}}
    if cond.field == "user_agent":
        return {"SingleHeader": {"Name": "user-agent"}}
    if cond.field == "cookie":
        return {"SingleHeader": {"Name": "cookie"}}
    if cond.field == "header":
        return {"SingleHeader": {"Name": (cond.header_name or "x-custom").lower()}}
    raise ValueError(f"Unsupported AWS WAF field: {cond.field}")


def _text_transformations(transforms: list[str]) -> list[dict[str, Any]]:
    if not transforms:
        return [{"Priority": 0, "Type": "NONE"}]
    return [
        {"Priority": idx, "Type": _TRANSFORM_MAP[t]}
        for idx, t in enumerate(transforms)
        if t in _TRANSFORM_MAP
    ] or [{"Priority": 0, "Type": "NONE"}]


def _compile_single_value(cond: Condition, value: str) -> dict[str, Any]:
    field = _field_to_match(cond)
    tx = _text_transformations(cond.transforms)
    if cond.operator == "regex":
        return {
            "RegexMatchStatement": {
                "RegexString": value,
                "FieldToMatch": field,
                "TextTransformations": tx,
            }
        }
    return {
        "ByteMatchStatement": {
            "SearchString": value,
            "FieldToMatch": field,
            "TextTransformations": tx,
            "PositionalConstraint": _POSITIONAL_MAP[cond.operator],
        }
    }


def _compile_condition(cond: Condition) -> dict[str, Any]:
    stmts = [_compile_single_value(cond, val) for val in cond.values]
    if len(stmts) == 1:
        return stmts[0]
    return {"OrStatement": {"Statements": stmts}}


def _compile_action(default_action: str) -> dict[str, Any]:
    if default_action == "count":
        return {"Count": {}}
    if default_action == "challenge":
        return {"Challenge": {}}
    return {"Block": {}}


class AwsWafCompiler(WafCompiler):
    vendor = "aws_waf"
    display_name = "AWS WAF v2"
    file_extension = ".json"

    def compile(self, signature: Signature, priority: int = 10) -> dict[str, Any]:
        cond_stmts = [_compile_condition(c) for c in signature.detection.conditions]
        if len(cond_stmts) == 1:
            base_statement = cond_stmts[0]
        elif signature.detection.logic == "all":
            base_statement = {"AndStatement": {"Statements": cond_stmts}}
        else:
            base_statement = {"OrStatement": {"Statements": cond_stmts}}

        statement: dict[str, Any]
        if signature.detection.rate_limit:
            rl = signature.detection.rate_limit
            # AWS WAF v2 enforces a minimum Limit of 100 and discrete windows
            limit = max(100, rl.threshold)
            valid_windows = [60, 120, 300, 600]
            window = min(valid_windows, key=lambda w: abs(w - rl.window_seconds))
            statement = {
                "RateBasedStatement": {
                    "Limit": limit,
                    "EvaluationWindowSec": window,
                    "AggregateKeyType": "IP",
                    "ScopeDownStatement": base_statement,
                }
            }
        else:
            statement = base_statement

        rule_name = f"{signature.id}-{_safe_metric_name(signature.ai_training.intent_label)}"
        rule: dict[str, Any] = {
            "Name": rule_name[:128],
            "Priority": priority,
            "Action": _compile_action(signature.waf_recommendation.default_action),
            "Statement": statement,
            "VisibilityConfig": {
                "SampledRequestsEnabled": True,
                "CloudWatchMetricsEnabled": True,
                "MetricName": _safe_metric_name(signature.id),
            },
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
            "Schema": "AWS::WAFv2::WebACL::Rules",
            "GeneratedBy": "SCREAM",
            "Rules": rules,
        }
        return json.dumps(bundle, indent=2)
