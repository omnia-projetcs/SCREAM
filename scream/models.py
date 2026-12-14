"""Canonical data models and YAML loader for SCREAM signatures."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml


@dataclass(frozen=True)
class Condition:
    field: str
    operator: str
    values: list[str]
    header_name: str | None = None
    transforms: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class RateLimit:
    threshold: int
    window_seconds: int
    scope: str


@dataclass(frozen=True)
class SystemCorrelation:
    signal_summary: str
    correlation_window_seconds: int


@dataclass(frozen=True)
class Detection:
    logic: str
    conditions: list[Condition]
    rate_limit: RateLimit | None = None
    system_correlation: SystemCorrelation | None = None


@dataclass(frozen=True)
class Taxonomy:
    mitre_tactics: list[str]
    owasp: str | None = None
    cve: str | None = None
    exploitdb_id: str | None = None
    port: int | None = None


@dataclass(frozen=True)
class WafRecommendation:
    default_action: str
    false_positive_notes: str


@dataclass(frozen=True)
class AiTraining:
    intent_label: str
    detection_rationale: str
    benign_counterexample_note: str


@dataclass(frozen=True)
class Signature:
    id: str
    title: str
    category: str
    severity: str
    status: str
    description: str
    taxonomy: Taxonomy
    detection: Detection
    waf_recommendation: WafRecommendation
    ai_training: AiTraining
    references: list[str] = field(default_factory=list)
    waf_overrides: dict[str, dict[str, Any]] = field(default_factory=dict)
    source_path: Path | None = None

    def to_canonical_dict(self) -> dict[str, Any]:
        """Return a clean JSON-serializable dictionary of the signature."""
        data: dict[str, Any] = {
            "id": self.id,
            "title": self.title,
            "category": self.category,
            "severity": self.severity,
            "status": self.status,
            "description": self.description,
            "taxonomy": {
                "mitre_tactics": list(self.taxonomy.mitre_tactics),
            },
            "detection": {
                "logic": self.detection.logic,
                "conditions": [
                    {
                        "field": c.field,
                        **({"header_name": c.header_name} if c.header_name else {}),
                        "operator": c.operator,
                        "values": list(c.values),
                        **({"transforms": list(c.transforms)} if c.transforms else {}),
                    }
                    for c in self.detection.conditions
                ],
            },
            "waf_recommendation": {
                "default_action": self.waf_recommendation.default_action,
                "false_positive_notes": self.waf_recommendation.false_positive_notes,
            },
            "ai_training": {
                "intent_label": self.ai_training.intent_label,
                "detection_rationale": self.ai_training.detection_rationale,
                "benign_counterexample_note": self.ai_training.benign_counterexample_note,
            },
        }
        if self.taxonomy.owasp:
            data["taxonomy"]["owasp"] = self.taxonomy.owasp
        if self.taxonomy.cve:
            data["taxonomy"]["cve"] = self.taxonomy.cve
        if self.taxonomy.exploitdb_id:
            data["taxonomy"]["exploitdb_id"] = self.taxonomy.exploitdb_id
        if self.taxonomy.port is not None:
            data["taxonomy"]["port"] = self.taxonomy.port
        if self.detection.rate_limit:
            data["detection"]["rate_limit"] = {
                "threshold": self.detection.rate_limit.threshold,
                "window_seconds": self.detection.rate_limit.window_seconds,
                "scope": self.detection.rate_limit.scope,
            }
        if self.detection.system_correlation:
            data["detection"]["system_correlation"] = {
                "signal_summary": self.detection.system_correlation.signal_summary,
                "correlation_window_seconds": self.detection.system_correlation.correlation_window_seconds,
            }
        if self.references:
            data["references"] = list(self.references)
        if self.waf_overrides:
            data["waf_overrides"] = dict(self.waf_overrides)
        return data


def parse_signature_dict(raw: dict[str, Any], source_path: Path | None = None) -> Signature:
    """Convert a validated dictionary into a Signature dataclass."""
    det = raw["detection"]
    conditions = [
        Condition(
            field=c["field"],
            operator=c["operator"],
            values=list(c["values"]),
            header_name=c.get("header_name"),
            transforms=list(c.get("transforms", [])),
        )
        for c in det["conditions"]
    ]
    rate_limit = None
    if "rate_limit" in det and det["rate_limit"] is not None:
        rl = det["rate_limit"]
        rate_limit = RateLimit(
            threshold=int(rl["threshold"]),
            window_seconds=int(rl["window_seconds"]),
            scope=rl["scope"],
        )
    sys_corr = None
    if "system_correlation" in det and det["system_correlation"] is not None:
        sc = det["system_correlation"]
        sys_corr = SystemCorrelation(
            signal_summary=sc["signal_summary"],
            correlation_window_seconds=int(sc["correlation_window_seconds"]),
        )
    tax = raw["taxonomy"]
    rec = raw["waf_recommendation"]
    ai = raw["ai_training"]

    return Signature(
        id=raw["id"],
        title=raw["title"],
        category=raw["category"],
        severity=raw["severity"],
        status=raw["status"],
        description=raw["description"],
        taxonomy=Taxonomy(
            mitre_tactics=list(tax["mitre_tactics"]),
            owasp=tax.get("owasp"),
            cve=tax.get("cve"),
            exploitdb_id=tax.get("exploitdb_id"),
            port=tax.get("port"),
        ),
        detection=Detection(
            logic=det["logic"],
            conditions=conditions,
            rate_limit=rate_limit,
            system_correlation=sys_corr,
        ),
        waf_recommendation=WafRecommendation(
            default_action=rec["default_action"],
            false_positive_notes=rec["false_positive_notes"],
        ),
        ai_training=AiTraining(
            intent_label=ai["intent_label"],
            detection_rationale=ai["detection_rationale"],
            benign_counterexample_note=ai["benign_counterexample_note"],
        ),
        references=list(raw.get("references", [])),
        waf_overrides=dict(raw.get("waf_overrides", {})),
        source_path=source_path,
    )


def discover_signature_files(signatures_dir: Path) -> list[Path]:
    """Return sorted YAML signature files under signatures_dir."""
    files = list(signatures_dir.rglob("*.yaml")) + list(signatures_dir.rglob("*.yml"))
    return sorted(set(files))


def load_signature(path: Path) -> Signature:
    """Load a single YAML signature file into a Signature object."""
    with path.open("r", encoding="utf-8") as handle:
        raw = yaml.safe_load(handle)
    return parse_signature_dict(raw, source_path=path)


def load_signatures(signatures_dir: Path) -> list[Signature]:
    """Load all YAML signatures under a directory, sorted by signature ID."""
    sigs = [load_signature(path) for path in discover_signature_files(signatures_dir)]
    return sorted(sigs, key=lambda s: s.id)
