"""Schema and semantic validation for SCREAM YAML signatures."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import jsonschema
import yaml

from scream.models import discover_signature_files

_BACKREF_RE = re.compile(r"\\[1-9]")
_LOOKAROUND_RE = re.compile(r"\(\?[=!<]")
_NESTED_QUANT_RE = re.compile(r"\([^)]*[+*][^)]*\)[+*]")
_DOUBLE_DOTSTAR_RE = re.compile(r"\.\*.*\.\*")


@dataclass(frozen=True)
class ValidationErrorItem:
    path: Path
    message: str


def load_schema(schema_path: Path) -> dict[str, Any]:
    with schema_path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def validate_directory(
    signatures_dir: Path,
    schema_path: Path,
) -> list[ValidationErrorItem]:
    """Validate all YAML signatures against JSON Schema and semantic checks."""
    schema = load_schema(schema_path)
    validator = jsonschema.Draft202012Validator(schema)

    errors: list[ValidationErrorItem] = []
    seen_ids: dict[str, Path] = {}

    files = discover_signature_files(signatures_dir)
    if not files:
        errors.append(ValidationErrorItem(signatures_dir, "No YAML signature files found."))
        return errors

    for path in files:
        try:
            with path.open("r", encoding="utf-8") as handle:
                data = yaml.safe_load(handle)
        except yaml.YAMLError as exc:
            errors.append(ValidationErrorItem(path, f"YAML parse error: {exc}"))
            continue

        if not isinstance(data, dict):
            errors.append(ValidationErrorItem(path, "Signature root must be a YAML mapping."))
            continue

        schema_errs = sorted(validator.iter_errors(data), key=lambda e: list(e.path))
        for err in schema_errs:
            loc = ".".join(str(p) for p in err.path) or "<root>"
            errors.append(ValidationErrorItem(path, f"{loc}: {err.message}"))
        if schema_errs:
            continue

        sig_id = data["id"]
        if sig_id in seen_ids:
            errors.append(
                ValidationErrorItem(
                    path,
                    f"Duplicate signature id '{sig_id}' (already defined in {seen_ids[sig_id]}).",
                )
            )
        else:
            seen_ids[sig_id] = path

        # Validate regex patterns compile cleanly and remain WAF/RE2-safe
        for idx, cond in enumerate(data["detection"]["conditions"]):
            if cond["operator"] == "regex":
                for pattern in cond["values"]:
                    try:
                        re.compile(pattern)
                    except re.error as exc:
                        errors.append(
                            ValidationErrorItem(
                                path,
                                f"detection.conditions[{idx}]: invalid regex '{pattern}': {exc}",
                            )
                        )
                        continue
                    if _BACKREF_RE.search(pattern):
                        errors.append(
                            ValidationErrorItem(
                                path,
                                f"detection.conditions[{idx}]: backreference not supported by RE2/AWS/Cloudflare WAF in '{pattern}'",
                            )
                        )
                    if _LOOKAROUND_RE.search(pattern):
                        errors.append(
                            ValidationErrorItem(
                                path,
                                f"detection.conditions[{idx}]: lookaround not supported by RE2/AWS/Cloudflare WAF in '{pattern}'",
                            )
                        )
                    if _NESTED_QUANT_RE.search(pattern) or _DOUBLE_DOTSTAR_RE.search(pattern):
                        errors.append(
                            ValidationErrorItem(
                                path,
                                f"detection.conditions[{idx}]: potential ReDoS/backtracking pattern in '{pattern}'",
                            )
                        )

        # Ensure system_correlated signatures document host correlation context
        if data["category"] == "system_correlated" and "system_correlation" not in data["detection"]:
            errors.append(
                ValidationErrorItem(
                    path,
                    "Category 'system_correlated' requires 'detection.system_correlation'.",
                )
            )

        # Ensure rate_limit recommendation has rate_limit parameters
        if (
            data["waf_recommendation"]["default_action"] == "rate_limit"
            and "rate_limit" not in data["detection"]
        ):
            errors.append(
                ValidationErrorItem(
                    path,
                    "default_action 'rate_limit' requires 'detection.rate_limit'.",
                )
            )

    return errors
