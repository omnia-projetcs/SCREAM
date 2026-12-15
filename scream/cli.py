"""Command-line interface for SCREAM."""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

from scream.compilers import get_compiler, list_vendors
from scream.dataset import export_jsonl
from scream.exploitdb import fetch_exploitdb_csv, import_exploitdb_signatures
from scream.models import load_signatures
from scream.report import write_html_report
from scream.scanner import load_allowlist, scan_log_file, scan_result_to_dict
from scream.validator import validate_directory

DEFAULT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SIGNATURES_DIR = DEFAULT_ROOT / "signatures"
DEFAULT_SCHEMA_PATH = DEFAULT_ROOT / "schemas" / "signature.schema.json"
DEFAULT_DIST_DIR = DEFAULT_ROOT / "dist"

CATEGORY_CHOICES = [
    "web_owasp",
    "cve",
    "api_abuse",
    "system_correlated",
    "ai_llm_abuse",
    "network_exploits",
]


def _cmd_validate(args: argparse.Namespace) -> int:
    errors = validate_directory(Path(args.signatures), Path(args.schema))
    if errors:
        for err in errors:
            print(f"[ERROR] {err.path}: {err.message}", file=sys.stderr)
        print(f"Validation failed with {len(errors)} error(s).", file=sys.stderr)
        return 1
    sigs = load_signatures(Path(args.signatures))
    print(f"Validation passed: {len(sigs)} signature(s) valid.")
    return 0


def _cmd_list(args: argparse.Namespace) -> int:
    sigs = load_signatures(Path(args.signatures))
    if args.category:
        sigs = [s for s in sigs if s.category == args.category]
    print(f"{'ID':<16} {'SEVERITY':<10} {'CATEGORY':<20} {'ACTION':<12} TITLE")
    print("-" * 92)
    for sig in sigs:
        print(
            f"{sig.id:<16} {sig.severity:<10} {sig.category:<20} "
            f"{sig.waf_recommendation.default_action:<12} {sig.title}"
        )
    return 0


def _cmd_show(args: argparse.Namespace) -> int:
    sigs = load_signatures(Path(args.signatures))
    match = next((s for s in sigs if s.id == args.signature_id), None)
    if match is None:
        print(f"Signature '{args.signature_id}' not found.", file=sys.stderr)
        return 1

    vendors = list_vendors() if args.waf == "all" else [args.waf]
    for vendor in vendors:
        compiler = get_compiler(vendor)
        print(f"=== {compiler.display_name} ({compiler.vendor}) ===")
        print(compiler.render(match, priority=10))
        print()
    return 0


def _cmd_build(args: argparse.Namespace) -> int:
    sig_dir = Path(args.signatures)
    schema_path = Path(args.schema)
    errors = validate_directory(sig_dir, schema_path)
    if errors:
        for err in errors:
            print(f"[ERROR] {err.path}: {err.message}", file=sys.stderr)
        return 1

    sigs = load_signatures(sig_dir)
    out_dir = Path(args.out)
    vendors = list_vendors() if args.waf == "all" else [args.waf]

    for vendor in vendors:
        compiler = get_compiler(vendor)
        vendor_dir = out_dir / vendor
        per_sig_dir = vendor_dir / "rules"
        per_sig_dir.mkdir(parents=True, exist_ok=True)

        bundle_path = vendor_dir / f"scream_{vendor}_ruleset{compiler.file_extension}"
        bundle_path.write_text(compiler.render_bundle(sigs), encoding="utf-8")

        for idx, sig in enumerate(sigs):
            rule_file = per_sig_dir / f"{sig.id.lower()}{compiler.file_extension}"
            rule_file.write_text(
                compiler.render(sig, priority=(idx + 1) * 10) + "\n",
                encoding="utf-8",
            )
        print(f"[BUILT] {compiler.display_name}: {bundle_path} ({len(sigs)} rules)")
    return 0


def _cmd_export_jsonl(args: argparse.Namespace) -> int:
    sig_dir = Path(args.signatures)
    schema_path = Path(args.schema)
    errors = validate_directory(sig_dir, schema_path)
    if errors:
        for err in errors:
            print(f"[ERROR] {err.path}: {err.message}", file=sys.stderr)
        return 1

    sigs = load_signatures(sig_dir)
    vendors = list_vendors() if args.waf == "all" else [args.waf]
    out_path = Path(args.out)
    benign_path = None
    if not args.no_benign and args.benign:
        candidate = Path(args.benign)
        if candidate.is_file():
            benign_path = candidate
    count = export_jsonl(
        sigs,
        out_path,
        vendors=vendors,
        fmt=args.format,
        benign_jsonl_path=benign_path,
        eval_ratio=args.eval_ratio,
    )
    extra = f" (split eval_ratio={args.eval_ratio})" if 0.0 < args.eval_ratio < 1.0 else ""
    print(f"[EXPORTED] {count} training record(s) written to {out_path} (format={args.format}){extra}")
    return 0


def _cmd_scan(args: argparse.Namespace) -> int:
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

    sigs = load_signatures(sig_dir)
    if args.category:
        sigs = [s for s in sigs if s.category == args.category]

    allowlist = load_allowlist(Path(args.allowlist)) if args.allowlist else None
    result = scan_log_file(
        log_path,
        sigs,
        rate_threshold_override=args.rate_threshold,
        allowlist=allowlist,
        deduplicate_generic=not args.no_dedup,
    )
    out_path = write_html_report(result, Path(args.out))
    print(
        f"[SCAN] {result.parsed_entries}/{result.total_lines} lines parsed | "
        f"{len(result.findings)} finding(s) across {len(result.triggered_signatures)} signature(s)"
    )
    print(f"[HTML] Report written to {out_path}")
    if args.json_out:
        json_path = Path(args.json_out)
        json_path.parent.mkdir(parents=True, exist_ok=True)
        json_path.write_text(
            json.dumps(scan_result_to_dict(result), indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        print(f"[JSON] Findings written to {json_path}")
    return 0


def _cmd_test_fp(args: argparse.Namespace) -> int:
    log_path = Path(args.benign_file)
    if not log_path.is_file():
        print(f"[ERROR] Benign transactions file not found: {log_path}", file=sys.stderr)
        return 1

    sig_dir = Path(args.signatures)
    schema_path = Path(args.schema)
    errors = validate_directory(sig_dir, schema_path)
    if errors:
        for err in errors:
            print(f"[ERROR] {err.path}: {err.message}", file=sys.stderr)
        return 1

    sigs = load_signatures(sig_dir)
    if args.category:
        sigs = [s for s in sigs if s.category == args.category]

    allowlist = load_allowlist(Path(args.allowlist)) if args.allowlist else None
    result = scan_log_file(log_path, sigs, allowlist=allowlist)
    fp_count = len(result.findings)
    fp_rate = (fp_count / result.parsed_entries * 100.0) if result.parsed_entries else 0.0

    if args.out:
        out_path = write_html_report(result, Path(args.out))
        print(f"[HTML] False-positive audit report written to {out_path}")

    if fp_count == 0:
        print(
            f"[PASS] 0 false positive(s) across {result.parsed_entries} normal transaction(s) "
            f"and {len(sigs)} signature(s) (FP rate: 0.00%)."
        )
        return 0

    print(
        f"[FAIL] {fp_count} false positive(s) detected across {result.parsed_entries} normal "
        f"transaction(s) (FP rate: {fp_rate:.2f}%):",
        file=sys.stderr,
    )
    for f in result.findings:
        print(
            f"  - L.{f.line_number} {f.signature.id} ({f.signature.title}) on {f.method} {f.uri}",
            file=sys.stderr,
        )
    return 1


def _cmd_import_exploitdb(args: argparse.Namespace) -> int:
    if args.csv:
        csv_path = Path(args.csv)
        if not csv_path.is_file():
            print(f"[ERROR] Exploit-DB CSV not found: {csv_path}", file=sys.stderr)
            return 1
        csv_text = csv_path.read_text(encoding="utf-8", errors="replace")
    elif args.fetch:
        try:
            csv_text = fetch_exploitdb_csv()
        except Exception as exc:
            print(f"[ERROR] Unable to fetch Exploit-DB CSV: {exc}", file=sys.stderr)
            return 1
    else:
        print("[ERROR] Specify either --csv <files_exploits.csv> or --fetch.", file=sys.stderr)
        return 1

    types = tuple(t.strip() for t in args.types.split(",") if t.strip())
    out_dir = Path(args.out)
    written = import_exploitdb_signatures(
        csv_text,
        out_dir,
        types=types,
        platform=args.platform,
        port=args.port,
        verified_only=args.verified_only,
        search=args.search,
        limit=args.limit,
    )
    print(f"[IMPORTED] {len(written)} draft signature(s) written to {out_dir}")
    return 0


def _cmd_benchmark(args: argparse.Namespace) -> int:
    sig_dir = Path(args.signatures)
    schema_path = Path(args.schema)
    errors = validate_directory(sig_dir, schema_path)
    if errors:
        for err in errors:
            print(f"[ERROR] {err.path}: {err.message}", file=sys.stderr)
        return 1

    sigs = load_signatures(sig_dir)
    pos_path = Path(args.attack_log)
    benign_path = Path(args.benign_log)
    if not pos_path.is_file() or not benign_path.is_file():
        print("[ERROR] Attack or benign benchmark file not found.", file=sys.stderr)
        return 1

    t0 = time.perf_counter()
    pos_res = scan_log_file(pos_path, sigs)
    benign_res = scan_log_file(benign_path, sigs)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    total_entries = pos_res.parsed_entries + benign_res.parsed_entries
    throughput = (total_entries / (elapsed_ms / 1000.0)) if elapsed_ms > 0 else 0.0
    fp_count = len(benign_res.findings)
    fp_rate = (fp_count / benign_res.parsed_entries * 100.0) if benign_res.parsed_entries else 0.0
    specificity = 100.0 - fp_rate

    print("=== SCREAM Quality & Performance Benchmark ===")
    print(f"Signatures validated (RE2/ReDoS-safe): {len(sigs)}")
    print(
        f"Attack corpus ({pos_path.name}): {len(pos_res.findings)} finding(s) "
        f"across {len(pos_res.triggered_signatures)} signature(s) ({pos_res.parsed_entries} entries)"
    )
    print(
        f"Benign corpus ({benign_path.name}): {fp_count} false positive(s) / "
        f"{benign_res.parsed_entries} entries (FPR: {fp_rate:.2f}%, Specificity: {specificity:.2f}%)"
    )
    print(f"Scan latency: {elapsed_ms:.1f} ms ({throughput:.0f} entries/sec across {len(sigs)} rules)")
    return 0 if fp_count == 0 else 1


def _cmd_verify_coverage(args: argparse.Namespace) -> int:
    sig_dir = Path(args.signatures)
    schema_path = Path(args.schema)
    errors = validate_directory(sig_dir, schema_path)
    if errors:
        for err in errors:
            print(f"[ERROR] {err.path}: {err.message}", file=sys.stderr)
        return 1

    sigs = load_signatures(sig_dir)
    vendors = list_vendors()
    compiled_total = 0
    for vendor in vendors:
        compiler = get_compiler(vendor)
        for idx, sig in enumerate(sigs):
            compiler.render(sig, priority=(idx + 1) * 10)
            compiled_total += 1

    # Detect exact duplicate single-condition primitives across logic=any signatures
    primitive_owners: dict[tuple[str, str, str, str], list[str]] = {}
    for sig in sigs:
        if sig.detection.logic != "any" or sig.detection.rate_limit is not None:
            continue
        for cond in sig.detection.conditions:
            for val in cond.values:
                key = (cond.field, cond.header_name or "", cond.operator, val.lower())
                primitive_owners.setdefault(key, []).append(sig.id)

    overlaps = {k: v for k, v in primitive_owners.items() if len(set(v)) > 1}
    cat_counts: dict[str, int] = {}
    for sig in sigs:
        cat_counts[sig.category] = cat_counts.get(sig.category, 0) + 1

    print("=== SCREAM Catalog Coverage & Integrity Report ===")
    print(f"Total validated signatures: {len(sigs)}")
    print(f"Compiled WAF rules verified: {compiled_total} ({len(sigs)} x {len(vendors)} WAFs)")
    print("Distribution by family:")
    for cat in sorted(cat_counts):
        print(f"  - {cat:<20}: {cat_counts[cat]}")
    if overlaps:
        print(f"Exact primitive overlaps detected: {len(overlaps)}")
        for (fld, hdr, op, val), owners in sorted(overlaps.items()):
            print(f"  [WARN] {fld}:{hdr} {op} {val!r} -> {', '.join(sorted(set(owners)))}")
    else:
        print("Exact primitive overlaps detected: 0 (clean)")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="scream",
        description="SCREAM — Detection-as-Code signature catalog, multi-WAF compiler, log scanner, and AI JSONL exporter.",
    )
    parser.add_argument(
        "--signatures",
        default=str(DEFAULT_SIGNATURES_DIR),
        help="Path to the YAML signatures directory.",
    )
    parser.add_argument(
        "--schema",
        default=str(DEFAULT_SCHEMA_PATH),
        help="Path to the JSON Schema file.",
    )

    sub = parser.add_subparsers(dest="command", required=True)

    p_val = sub.add_parser("validate", help="Validate all YAML signatures against schema and rules.")
    p_val.set_defaults(func=_cmd_validate)

    p_list = sub.add_parser("list", help="List available detection signatures.")
    p_list.add_argument(
        "--category",
        choices=CATEGORY_CHOICES,
        help="Filter signatures by category.",
    )
    p_list.set_defaults(func=_cmd_list)

    vendor_choices = ["all", *list_vendors()]
    p_show = sub.add_parser("show", help="Render WAF rule proposals for a specific signature ID.")
    p_show.add_argument("signature_id", help="Signature ID (e.g., SCREAM-WEB-001).")
    p_show.add_argument("--waf", choices=vendor_choices, default="all", help="Target WAF vendor.")
    p_show.set_defaults(func=_cmd_show)

    p_build = sub.add_parser("build", help="Compile signatures into native WAF rulesets.")
    p_build.add_argument("--waf", choices=vendor_choices, default="all", help="Target WAF vendor.")
    p_build.add_argument(
        "--out",
        default=str(DEFAULT_DIST_DIR / "waf"),
        help="Output directory for generated WAF rules.",
    )
    p_build.set_defaults(func=_cmd_build)

    p_jsonl = sub.add_parser("export-jsonl", help="Export AI specialization training dataset in JSONL.")
    p_jsonl.add_argument("--waf", choices=vendor_choices, default="all", help="Target WAF vendor(s).")
    p_jsonl.add_argument(
        "--format",
        choices=["chat", "instruction"],
        default="chat",
        help="JSONL training format (chat or instruction).",
    )
    p_jsonl.add_argument(
        "--out",
        default=str(DEFAULT_DIST_DIR / "scream_training.jsonl"),
        help="Output JSONL file path.",
    )
    p_jsonl.add_argument(
        "--benign",
        default=str(DEFAULT_ROOT / "samples" / "benign_transactions.jsonl"),
        help="Optional benign hard-negative JSONL file to include for FP-aware AI training.",
    )
    p_jsonl.add_argument(
        "--no-benign",
        action="store_true",
        help="Exclude benign hard-negative transactions from the exported JSONL dataset.",
    )
    p_jsonl.add_argument(
        "--eval-ratio",
        type=float,
        default=0.0,
        help="Optional deterministic eval split ratio (e.g., 0.15 generates _train.jsonl and _eval.jsonl).",
    )
    p_jsonl.set_defaults(func=_cmd_export_jsonl)

    p_scan = sub.add_parser("scan", help="Scan a log file against signatures and generate a pro HTML report.")
    p_scan.add_argument("log_file", help="Path to the log file to analyze (CLF, JSON/NDJSON, or key=value).")
    p_scan.add_argument(
        "-o",
        "--out",
        default=str(DEFAULT_DIST_DIR / "scream_report.html"),
        help="Output HTML report path.",
    )
    p_scan.add_argument(
        "--category",
        choices=CATEGORY_CHOICES,
        help="Restrict scan to a single signature category.",
    )
    p_scan.add_argument(
        "--rate-threshold",
        type=int,
        default=None,
        help="Override rate-limit rule threshold for short log excerpts.",
    )
    p_scan.add_argument(
        "--allowlist",
        default=None,
        help="Optional YAML/JSON allowlist file to exempt trusted IPs, URI prefixes, or rule IDs.",
    )
    p_scan.add_argument(
        "--json-out",
        default=None,
        help="Optional JSON output path for SIEM/SOAR machine-readable findings.",
    )
    p_scan.add_argument(
        "--no-dedup",
        action="store_true",
        help="Disable generic-vs-specific alert deduplication on the same log line.",
    )
    p_scan.set_defaults(func=_cmd_scan)

    p_fp = sub.add_parser(
        "test-fp",
        help="Run all signatures against a benign transactions JSONL/log file to detect false positives.",
    )
    p_fp.add_argument(
        "benign_file",
        nargs="?",
        default=str(DEFAULT_ROOT / "samples" / "benign_transactions.jsonl"),
        help="Path to the benign transactions JSONL file (default: samples/benign_transactions.jsonl).",
    )
    p_fp.add_argument(
        "--category",
        choices=CATEGORY_CHOICES,
        help="Restrict false-positive check to a single signature category.",
    )
    p_fp.add_argument(
        "-o",
        "--out",
        default=None,
        help="Optional output HTML report path for inspecting false positives.",
    )
    p_fp.add_argument(
        "--allowlist",
        default=None,
        help="Optional YAML/JSON allowlist file for environment-specific exclusions.",
    )
    p_fp.set_defaults(func=_cmd_test_fp)

    p_edb = sub.add_parser(
        "import-exploitdb",
        help="Scaffold defensive draft signatures from Exploit-DB files_exploits.csv metadata.",
    )
    p_edb.add_argument("--csv", help="Path to a local Exploit-DB files_exploits.csv file.")
    p_edb.add_argument(
        "--fetch",
        action="store_true",
        help="Fetch files_exploits.csv directly from Exploit-DB on GitLab.",
    )
    p_edb.add_argument(
        "--types",
        default="remote",
        help="Comma-separated Exploit-DB types to import (default: remote).",
    )
    p_edb.add_argument("--platform", help="Filter by platform (e.g., linux, hardware, multiple).")
    p_edb.add_argument("--port", type=int, help="Filter by target network port (e.g., 80, 443, 8080).")
    p_edb.add_argument("--verified-only", action="store_true", help="Only import verified entries.")
    p_edb.add_argument("--search", help="Keyword filter on Exploit-DB description.")
    p_edb.add_argument("--limit", type=int, default=25, help="Maximum signatures to generate (default: 25).")
    p_edb.add_argument(
        "--out",
        default=str(DEFAULT_SIGNATURES_DIR / "network_exploits" / "imported"),
        help="Output directory for generated draft YAML signatures.",
    )
    p_edb.set_defaults(func=_cmd_import_exploitdb)

    p_bench = sub.add_parser(
        "benchmark",
        help="Run schema/RE2 validation, precision/FP audit, and scanner throughput benchmark.",
    )
    p_bench.add_argument(
        "--attack-log",
        default=str(DEFAULT_ROOT / "samples" / "demo_access.log"),
        help="Path to the attack sample log.",
    )
    p_bench.add_argument(
        "--benign-log",
        default=str(DEFAULT_ROOT / "samples" / "benign_transactions.jsonl"),
        help="Path to the benign hard-negative JSONL log.",
    )
    p_bench.set_defaults(func=_cmd_benchmark)

    p_cov = sub.add_parser(
        "verify-coverage",
        help="Verify all signatures compile across all 5 WAFs and audit for primitive overlaps.",
    )
    p_cov.set_defaults(func=_cmd_verify_coverage)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
