"""JSONL dataset exporter for specializing AI models on attack detection and WAF rule synthesis."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from scream.compilers import COMPILERS, get_compiler
from scream.models import Signature

SYSTEM_PROMPT_CLASSIFIER = (
    "You are a defensive security detection specialist. Analyze structured HTTP and "
    "correlated host detection signatures to classify threats, identify high-level tactics, "
    "and recommend safe WAF mitigation actions in strict JSON."
)

SYSTEM_PROMPT_WAF_SYNTHESIS = (
    "You are a defensive WAF engineering assistant. Translate canonical SCREAM detection "
    "signatures into accurate, production-ready native WAF rules for the requested platform."
)


def _format_record(
    *,
    fmt: str,
    system_prompt: str,
    user_prompt: str,
    assistant_output: str,
    metadata: dict[str, Any],
) -> dict[str, Any]:
    if fmt == "instruction":
        return {
            "instruction": system_prompt,
            "input": user_prompt,
            "output": assistant_output,
            "metadata": metadata,
        }
    return {
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
            {"role": "assistant", "content": assistant_output},
        ],
        "metadata": metadata,
    }


def build_training_records(
    signatures: list[Signature],
    vendors: list[str] | None = None,
    fmt: str = "chat",
) -> list[dict[str, Any]]:
    """Build structured JSONL training records from canonical signatures."""
    if fmt not in ("chat", "instruction"):
        raise ValueError(f"Unsupported JSONL format '{fmt}'. Use 'chat' or 'instruction'.")

    target_vendors = vendors if vendors is not None else list(COMPILERS.keys())
    records: list[dict[str, Any]] = []

    for idx, sig in enumerate(signatures):
        priority = (idx + 1) * 10
        canonical = sig.to_canonical_dict()

        # 1. Threat classification & defensive triage task
        detection_input = {
            "title": sig.title,
            "description": sig.description,
            "detection": canonical["detection"],
        }
        classification_output = {
            "signature_id": sig.id,
            "category": sig.category,
            "intent_label": sig.ai_training.intent_label,
            "severity": sig.severity,
            "taxonomy": canonical["taxonomy"],
            "recommended_waf_action": sig.waf_recommendation.default_action,
            "detection_rationale": sig.ai_training.detection_rationale,
            "false_positive_notes": sig.waf_recommendation.false_positive_notes,
            "benign_counterexample_note": sig.ai_training.benign_counterexample_note,
        }
        records.append(
            _format_record(
                fmt=fmt,
                system_prompt=SYSTEM_PROMPT_CLASSIFIER,
                user_prompt=(
                    "Classify the following canonical detection signature and provide a "
                    "defensive assessment as JSON:\n"
                    + json.dumps(detection_input, indent=2, ensure_ascii=False)
                ),
                assistant_output=json.dumps(classification_output, indent=2, ensure_ascii=False),
                metadata={
                    "signature_id": sig.id,
                    "task_type": "detection_classification",
                    "category": sig.category,
                    "severity": sig.severity,
                    "intent_label": sig.ai_training.intent_label,
                },
            )
        )

        # 2. Multi-WAF native rule synthesis tasks
        for vendor in target_vendors:
            compiler = get_compiler(vendor)
            rendered_rule = compiler.render(sig, priority=priority)
            synthesis_input = {
                "target_waf": compiler.vendor,
                "target_waf_name": compiler.display_name,
                "signature": {
                    "id": sig.id,
                    "title": sig.title,
                    "category": sig.category,
                    "severity": sig.severity,
                    "detection": canonical["detection"],
                    "waf_recommendation": canonical["waf_recommendation"],
                },
            }
            records.append(
                _format_record(
                    fmt=fmt,
                    system_prompt=SYSTEM_PROMPT_WAF_SYNTHESIS,
                    user_prompt=(
                        f"Generate the native {compiler.display_name} detection rule for this "
                        "SCREAM signature:\n"
                        + json.dumps(synthesis_input, indent=2, ensure_ascii=False)
                    ),
                    assistant_output=rendered_rule,
                    metadata={
                        "signature_id": sig.id,
                        "task_type": "waf_rule_synthesis",
                        "target_waf": compiler.vendor,
                        "category": sig.category,
                        "severity": sig.severity,
                    },
                )
            )

    return records


def export_jsonl(
    signatures: list[Signature],
    output_path: Path,
    vendors: list[str] | None = None,
    fmt: str = "chat",
) -> int:
    """Write training records to a JSONL file and return the record count."""
    records = build_training_records(signatures, vendors=vendors, fmt=fmt)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8") as handle:
        for record in records:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")
    return len(records)
