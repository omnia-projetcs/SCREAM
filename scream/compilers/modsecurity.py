"""ModSecurity / OWASP CRS native SecRule compiler."""

from __future__ import annotations

import re

from scream.compilers.base import WafCompiler
from scream.models import Condition, Signature

_SEVERITY_MAP = {
    "critical": "CRITICAL",
    "high": "ERROR",
    "medium": "WARNING",
    "low": "NOTICE",
}

_TRANSFORM_MAP = {
    "lowercase": "t:lowercase",
    "url_decode": "t:urlDecodeUni",
    "html_entity_decode": "t:htmlEntityDecode",
}


def _escape_modsec(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')


def _variable(cond: Condition) -> str:
    if cond.field == "uri":
        return "REQUEST_URI"
    if cond.field == "query":
        return "QUERY_STRING"
    if cond.field == "body":
        return "REQUEST_BODY"
    if cond.field == "method":
        return "REQUEST_METHOD"
    if cond.field == "user_agent":
        return "REQUEST_HEADERS:User-Agent"
    if cond.field == "cookie":
        return "REQUEST_COOKIES"
    if cond.field == "header":
        return f"REQUEST_HEADERS:{cond.header_name}"
    raise ValueError(f"Unsupported ModSecurity field: {cond.field}")


def _operator_expr(cond: Condition) -> str:
    if cond.operator == "regex":
        combined = "|".join(f"(?:{v})" for v in cond.values) if len(cond.values) > 1 else cond.values[0]
        return f"@rx {combined}"
    if cond.operator == "contains":
        if len(cond.values) == 1:
            return f"@contains {cond.values[0]}"
        escaped = "|".join(re.escape(v) for v in cond.values)
        return f"@rx (?:{escaped})"
    if cond.operator == "equals":
        if len(cond.values) == 1:
            return f"@streq {cond.values[0]}"
        escaped = "|".join(f"^(?:{re.escape(v)})$" for v in cond.values)
        return f"@rx {escaped}"
    if cond.operator == "starts_with":
        if len(cond.values) == 1:
            return f"@beginsWith {cond.values[0]}"
        escaped = "|".join(f"^(?:{re.escape(v)})" for v in cond.values)
        return f"@rx {escaped}"
    raise ValueError(f"Unsupported ModSecurity operator: {cond.operator}")


def _transforms(cond: Condition) -> list[str]:
    tx = ["t:none"]
    for t in cond.transforms:
        if t in _TRANSFORM_MAP:
            tx.append(_TRANSFORM_MAP[t])
    return tx


def _action_tokens(default_action: str) -> list[str]:
    if default_action == "count":
        return ["pass", "log"]
    if default_action == "challenge":
        return ["deny", "status:403", "log"]
    if default_action == "rate_limit":
        return ["deny", "status:429", "log"]
    return ["deny", "status:403", "log"]


class ModSecurityCompiler(WafCompiler):
    vendor = "modsecurity"
    display_name = "ModSecurity / OWASP CRS"
    file_extension = ".conf"

    def compile(self, signature: Signature, priority: int = 10) -> str:
        base_id = 990000 + priority * 10
        sev = _SEVERITY_MAP[signature.severity]
        actions_base = _action_tokens(signature.waf_recommendation.default_action)
        safe_title = signature.title.replace("'", "")

        lines: list[str] = [
            f"# {signature.id} — {signature.title}",
            f"# Category: {signature.category} | Severity: {signature.severity}",
        ]
        if signature.detection.rate_limit:
            rl = signature.detection.rate_limit
            lines.append(
                f"# Rate-limit threshold: {rl.threshold} req / {rl.window_seconds}s (scope: {rl.scope})"
            )

        conditions = signature.detection.conditions
        if signature.detection.logic == "all":
            # Chain conditions in a single ModSecurity SecRule chain
            for idx, cond in enumerate(conditions):
                is_first = idx == 0
                is_last = idx == len(conditions) - 1
                var = _variable(cond)
                op = _escape_modsec(_operator_expr(cond))
                tx = _transforms(cond)

                act: list[str] = []
                if is_first:
                    act.extend([f"id:{base_id}", "phase:2"])
                    act.extend(actions_base)
                    act.extend(tx)
                    act.extend(
                        [
                            f"msg:'{signature.id}: {safe_title}'",
                            f"tag:'SCREAM/{signature.category}'",
                            f"severity:'{sev}'",
                        ]
                    )
                else:
                    act.extend(tx)

                if not is_last:
                    act.append("chain")

                lines.append(f'SecRule {var} "{op}" "{",".join(act)}"')
        else:
            # Emit one independent SecRule per OR branch
            for idx, cond in enumerate(conditions):
                rule_id = base_id + idx
                var = _variable(cond)
                op = _escape_modsec(_operator_expr(cond))
                tx = _transforms(cond)
                act = [
                    f"id:{rule_id}",
                    "phase:2",
                    *actions_base,
                    *tx,
                    f"msg:'{signature.id}: {safe_title}'",
                    f"tag:'SCREAM/{signature.category}'",
                    f"severity:'{sev}'",
                ]
                lines.append(f'SecRule {var} "{op}" "{",".join(act)}"')

        return "\n".join(lines)

    def render(self, signature: Signature, priority: int = 10) -> str:
        return self.compile(signature, priority=priority)

    def render_bundle(self, signatures: list[Signature]) -> str:
        header = [
            "# ==========================================================",
            "# SCREAM — Generated ModSecurity / OWASP CRS Ruleset",
            "# ==========================================================",
            "",
        ]
        blocks = [
            self.compile(sig, priority=idx + 1)
            for idx, sig in enumerate(signatures)
        ]
        return "\n".join(header) + "\n\n".join(blocks) + "\n"
