"""JSONL dataset exporter for specializing AI models on attack detection, FP reduction, and WAF rule synthesis."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from scream.compilers import COMPILERS, get_compiler
from scream.models import Signature

SYSTEM_PROMPT_CLASSIFIER = (
    "You are a defensive security detection specialist. Analyze structured HTTP and "
    "correlated host detection signatures or transactions to classify threats vs benign traffic, "
    "identify high-level tactics, and recommend safe WAF actions in strict JSON."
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


def build_benign_training_records(
    benign_jsonl_path: Path,
    fmt: str = "chat",
) -> list[dict[str, Any]]:
    """Build benign hard-negative classification records from a JSONL file of normal transactions."""
    records: list[dict[str, Any]] = []
    with benign_jsonl_path.open("r", encoding="utf-8") as handle:
        for line_num, raw_line in enumerate(handle, start=1):
            stripped = raw_line.strip()
            if not stripped:
                continue
            tx = json.loads(stripped)
            scenario = str(tx.get("scenario") or f"benign_tx_{line_num}")
            tx_input = {
                k: tx[k]
                for k in ("method", "uri", "query", "headers", "user_agent", "cookie", "body", "status")
                if k in tx and tx[k] not in ("", None, {})
            }
            benign_output = {
                "verdict": "benign",
                "category": "benign_traffic",
                "intent_label": scenario,
                "severity": "none",
                "recommended_waf_action": "allow",
                "rationale": (
                    f"Normal web or network transaction ({scenario.replace('_', ' ')}) with no "
                    "malicious attack pattern; should be allowed to avoid false positives."
                ),
            }
            records.append(
                _format_record(
                    fmt=fmt,
                    system_prompt=SYSTEM_PROMPT_CLASSIFIER,
                    user_prompt=(
                        "Evaluate the following HTTP transaction and classify whether it is "
                        "malicious or benign traffic as JSON:\n"
                        + json.dumps(tx_input, indent=2, ensure_ascii=False)
                    ),
                    assistant_output=json.dumps(benign_output, indent=2, ensure_ascii=False),
                    metadata={
                        "signature_id": f"BENIGN-{line_num:03d}",
                        "task_type": "benign_classification",
                        "category": "benign_traffic",
                        "severity": "none",
                        "scenario": scenario,
                    },
                )
            )
    return records


def build_training_records(
    signatures: list[Signature],
    vendors: list[str] | None = None,
    fmt: str = "chat",
    benign_jsonl_path: Path | None = None,
) -> list[dict[str, Any]]:
    """Build structured JSONL training records from canonical signatures and optional benign hard negatives."""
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
            "verdict": "malicious",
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

    if benign_jsonl_path is not None and benign_jsonl_path.is_file():
        records.extend(build_benign_training_records(benign_jsonl_path, fmt=fmt))

    return records


def _is_eval_record(record: dict[str, Any], eval_ratio: float) -> bool:
    meta = record.get("metadata", {})
    key = f"{meta.get('signature_id', '')}|{meta.get('task_type', '')}|{meta.get('target_waf', '')}"
    digest = hashlib.sha256(key.encode("utf-8")).digest()
    bucket = int.from_bytes(digest[:4], "big") / 0xFFFFFFFF
    return bucket < eval_ratio


def export_jsonl(
    signatures: list[Signature],
    output_path: Path,
    vendors: list[str] | None = None,
    fmt: str = "chat",
    benign_jsonl_path: Path | None = None,
    eval_ratio: float = 0.0,
) -> int:
    """Write training records to a JSONL file (and optional train/eval split) and return total count."""
    records = build_training_records(
        signatures,
        vendors=vendors,
        fmt=fmt,
        benign_jsonl_path=benign_jsonl_path,
    )
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8") as handle:
        for record in records:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")

    if 0.0 < eval_ratio < 1.0:
        train_records = [r for r in records if not _is_eval_record(r, eval_ratio)]
        eval_records = [r for r in records if _is_eval_record(r, eval_ratio)]
        train_path = output_path.with_name(f"{output_path.stem}_train{output_path.suffix}")
        eval_path = output_path.with_name(f"{output_path.stem}_eval{output_path.suffix}")
        with train_path.open("w", encoding="utf-8") as handle:
            for record in train_records:
                handle.write(json.dumps(record, ensure_ascii=False) + "\n")
        with eval_path.open("w", encoding="utf-8") as handle:
            for record in eval_records:
                handle.write(json.dumps(record, ensure_ascii=False) + "\n")

    return len(records)
