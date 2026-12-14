#!/usr/bin/env python3
"""Standalone script to scan an HTTP/WAF log file against SCREAM signatures and build a pro HTML report."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scream.models import load_signatures
from scream.report import write_html_report
from scream.scanner import scan_log_file
from scream.validator import validate_directory


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Analyse un fichier de log avec les signatures SCREAM et génère un rapport HTML professionnel."
    )
    parser.add_argument("log_file", help="Chemin du fichier de log à analyser (CLF, JSON/NDJSON ou key=value).")
    parser.add_argument(
        "-o",
        "--out",
        default=str(ROOT / "dist" / "scream_report.html"),
        help="Chemin du rapport HTML de sortie (défaut: dist/scream_report.html).",
    )
    parser.add_argument(
        "--signatures",
        default=str(ROOT / "signatures"),
        help="Répertoire des signatures YAML.",
    )
    parser.add_argument(
        "--schema",
        default=str(ROOT / "schemas" / "signature.schema.json"),
        help="Chemin du schéma JSON de validation.",
    )
    parser.add_argument(
        "--category",
        choices=[
            "web_owasp",
            "cve",
            "api_abuse",
            "system_correlated",
            "ai_llm_abuse",
            "network_exploits",
        ],
        help="Limiter l'analyse à une seule famille de signatures.",
    )
    parser.add_argument(
        "--rate-threshold",
        type=int,
        default=None,
        help="Surcharger le seuil des règles rate-limit (utile pour des extraits de logs courts).",
    )
    args = parser.parse_args(argv)

    log_path = Path(args.log_file)
    if not log_path.is_file():
        print(f"[ERROR] Fichier de log introuvable : {log_path}", file=sys.stderr)
        return 1

    sig_dir = Path(args.signatures)
    schema_path = Path(args.schema)
    errors = validate_directory(sig_dir, schema_path)
    if errors:
        for err in errors:
            print(f"[ERROR] {err.path}: {err.message}", file=sys.stderr)
        return 1

    signatures = load_signatures(sig_dir)
    if args.category:
        signatures = [s for s in signatures if s.category == args.category]

    result = scan_log_file(
        log_path,
        signatures,
        rate_threshold_override=args.rate_threshold,
    )
    out_path = write_html_report(result, Path(args.out))

    print(
        f"[SCAN] {result.parsed_entries}/{result.total_lines} lignes analysées | "
        f"{len(result.findings)} détection(s) sur {len(result.triggered_signatures)} signature(s)"
    )
    print(
        f"       Critique: {result.severity_counts['critical']} | "
        f"Élevée: {result.severity_counts['high']} | "
        f"Moyenne: {result.severity_counts['medium']} | "
        f"Faible: {result.severity_counts['low']}"
    )
    print(f"[HTML] Rapport généré : {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
