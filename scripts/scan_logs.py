#!/usr/bin/env python3
"""Standalone script to scan an HTTP/WAF log file against SCREAM signatures and build a professional HTML report."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scream.models import load_signatures
from scream.report import write_html_report
from scream.scanner import load_allowlist, scan_log_file, scan_result_to_dict
from scream.validator import validate_directory


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Scan a log file using SCREAM detection signatures and generate a standalone HTML report."
    )
    parser.add_argument(
        "log_file",
        help="Path to the log file to analyze (Apache/Nginx CLF, JSON/NDJSON, or key=value).",
    )
    parser.add_argument(
        "-o",
        "--out",
        default=str(ROOT / "dist" / "scream_report.html"),
        help="Output HTML report path (default: dist/scream_report.html).",
    )
    parser.add_argument(
        "--signatures",
        default=str(ROOT / "signatures"),
        help="Directory containing YAML signatures.",
    )
    parser.add_argument(
        "--schema",
        default=str(ROOT / "schemas" / "signature.schema.json"),
        help="Path to the JSON Schema validation file.",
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
        help="Restrict scanning to a single signature family.",
    )
    parser.add_argument(
        "--rate-threshold",
        type=int,
        default=None,
        help="Override rate-limit rule threshold (useful for short log excerpts).",
    )
    parser.add_argument(
        "--allowlist",
        default=None,
        help="Optional YAML/JSON allowlist file to exempt trusted IPs, URI prefixes, or rule IDs.",
    )
    parser.add_argument(
        "--json-out",
        default=None,
        help="Optional JSON output path for SIEM/SOAR ingestion.",
    )
    parser.add_argument(
        "--no-dedup",
        action="store_true",
        help="Disable generic-vs-specific alert deduplication on the same log line.",
    )
    args = parser.parse_args(argv)

    log_path = Path(args.log_file)
    if not log_path.exists():
        print(f"[ERROR] Log path not found: {log_path}", file=sys.stderr)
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

    allowlist = load_allowlist(Path(args.allowlist)) if args.allowlist else None
    result = scan_log_file(
        log_path,
        signatures,
        rate_threshold_override=args.rate_threshold,
        allowlist=allowlist,
        deduplicate_generic=not args.no_dedup,
    )
    out_path = write_html_report(result, Path(args.out))

    print(
        f"[SCAN] {result.parsed_entries}/{result.total_lines} lines parsed | "
        f"{len(result.findings)} finding(s) across {len(result.triggered_signatures)} signature(s)"
    )
    print(
        f"       Critical: {result.severity_counts['critical']} | "
        f"High: {result.severity_counts['high']} | "
        f"Medium: {result.severity_counts['medium']} | "
        f"Low: {result.severity_counts['low']}"
    )
    print(f"[HTML] Report written to: {out_path}")
    if args.json_out:
        json_path = Path(args.json_out)
        json_path.parent.mkdir(parents=True, exist_ok=True)
        json_path.write_text(
            json.dumps(scan_result_to_dict(result), indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        print(f"[JSON] Findings written to: {json_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
