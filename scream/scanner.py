"""Multi-format HTTP/WAF log parser and SCREAM signature scanning engine."""

from __future__ import annotations

import gzip
import html as html_lib
import json
import re
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any, Iterator
from urllib.parse import unquote, urlsplit

import yaml

from scream.models import Condition, Signature

# Apache / Nginx Combined & Common Log Format regex
_CLF_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<ts>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<target>\S+?)(?:\s+HTTP/[0-9.]+)?"\s+'
    r'(?P<status>\d{3}|-)\s+(?P<size>\S+)'
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<ua>[^"]*)")?'
)

# Simple key=value extractor (supports quoted values)
_KV_RE = re.compile(r'([A-Za-z0-9_.-]+)=("(?:[^"\\]|\\.)*"|\S+)')

_CLF_TIME_FORMATS = (
    "%d/%b/%Y:%H:%M:%S %z",
    "%d/%b/%Y:%H:%M:%S",
)


@dataclass
class LogEntry:
    line_number: int
    raw_line: str
    log_format: str
    timestamp: datetime | None = None
    timestamp_raw: str = ""
    client_ip: str = "-"
    method: str = ""
    uri: str = ""
    query: str = ""
    body: str = ""
    user_agent: str = ""
    cookie: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    status_code: int | None = None


@dataclass
class MatchedCondition:
    field: str
    operator: str
    pattern: str
    excerpt: str


@dataclass
class Finding:
    signature: Signature
    line_number: int
    timestamp_raw: str
    timestamp: datetime | None
    client_ip: str
    method: str
    uri: str
    query: str
    status_code: int | None
    user_agent: str
    matched_conditions: list[MatchedCondition]
    raw_excerpt: str
    rate_count: int | None = None


@dataclass
class ScanResult:
    source_path: Path
    scanned_at: datetime
    signatures_loaded: int
    total_lines: int
    parsed_entries: int
    unparsed_lines: int
    findings: list[Finding]
    severity_counts: dict[str, int]
    category_counts: dict[str, int]
    signature_counts: dict[str, int]
    top_source_ips: list[tuple[str, int]]
    triggered_signatures: list[Signature]


def _parse_timestamp(raw: str | None) -> datetime | None:
    if not raw:
        return None
    cleaned = raw.strip()
    for fmt in _CLF_TIME_FORMATS:
        try:
            dt = datetime.strptime(cleaned, fmt)
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    try:
        iso = cleaned.replace("Z", "+00:00")
        dt = datetime.fromisoformat(iso)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _split_target(target: str) -> tuple[str, str]:
    if not target:
        return "", ""
    parsed = urlsplit(target)
    return parsed.path or target, parsed.query or ""


def _normalize_headers(raw_headers: Any) -> dict[str, str]:
    if not isinstance(raw_headers, dict):
        return {}
    result: dict[str, str] = {}
    for key, val in raw_headers.items():
        if isinstance(val, list):
            result[str(key).lower()] = ", ".join(str(v) for v in val)
        elif val is not None:
            result[str(key).lower()] = str(val)
    return result


def _parse_w3c_line(
    stripped: str,
    line_number: int,
    w3c_fields: list[str],
) -> LogEntry | None:
    """Parse a Microsoft IIS / Azure W3C Extended Log Format line using active #Fields columns."""
    parts = stripped.split()
    if len(parts) < min(4, len(w3c_fields)):
        return None
    row = {
        field.lower(): parts[idx]
        for idx, field in enumerate(w3c_fields)
        if idx < len(parts)
    }
    method = row.get("cs-method", "")
    uri_stem = row.get("cs-uri-stem", "")
    if not method and not uri_stem:
        return None
    raw_query = row.get("cs-uri-query", "")
    query = "" if raw_query in ("", "-") else raw_query
    date_part = row.get("date", "")
    time_part = row.get("time", "")
    ts_raw = f"{date_part}T{time_part}Z" if date_part and time_part else (date_part or time_part)
    ua_raw = row.get("cs(user-agent)", "")
    ua = "" if ua_raw == "-" else ua_raw.replace("+", " ")
    cookie_raw = row.get("cs(cookie)", "")
    cookie = "" if cookie_raw == "-" else cookie_raw
    referer_raw = row.get("cs(referer)", "")
    headers: dict[str, str] = {}
    if ua:
        headers["user-agent"] = ua
    if cookie:
        headers["cookie"] = cookie
    if referer_raw and referer_raw != "-":
        headers["referer"] = referer_raw
    raw_status = row.get("sc-status", "")
    status_code = int(raw_status) if raw_status.isdigit() else None
    client_ip = row.get("c-ip") or row.get("s-ip") or "-"
    return LogEntry(
        line_number=line_number,
        raw_line=stripped,
        log_format="w3c",
        timestamp=_parse_timestamp(ts_raw),
        timestamp_raw=ts_raw,
        client_ip=client_ip,
        method=method.upper(),
        uri="" if uri_stem == "-" else uri_stem,
        query=query,
        user_agent=ua,
        cookie=cookie,
        headers=headers,
        status_code=status_code,
    )


def parse_log_line(
    line: str,
    line_number: int,
    w3c_fields: list[str] | None = None,
) -> LogEntry | None:
    """Parse a single log line from JSON/NDJSON, Apache/Nginx CLF, W3C/IIS, or key=value format."""
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return None

    # 0. W3C / IIS Extended Log Format (when #Fields header was seen)
    if w3c_fields and not stripped.startswith("{"):
        w3c_entry = _parse_w3c_line(stripped, line_number, w3c_fields)
        if w3c_entry is not None:
            return w3c_entry

    # 1. JSON / NDJSON line
    if stripped.startswith("{") and stripped.endswith("}"):
        try:
            obj = json.loads(stripped)
        except json.JSONDecodeError:
            obj = None
        if isinstance(obj, dict):
            headers = _normalize_headers(obj.get("headers") or obj.get("request_headers"))
            raw_target = str(
                obj.get("request_uri")
                or obj.get("url")
                or obj.get("uri")
                or obj.get("path")
                or ""
            )
            path, parsed_query = _split_target(raw_target)
            query = str(obj.get("query") or obj.get("query_string") or parsed_query or "")
            ts_raw = str(obj.get("timestamp") or obj.get("time") or obj.get("ts") or "")
            ua = str(
                obj.get("user_agent")
                or obj.get("ua")
                or headers.get("user-agent")
                or ""
            )
            cookie = str(obj.get("cookie") or obj.get("cookies") or headers.get("cookie") or "")
            if ua and "user-agent" not in headers:
                headers["user-agent"] = ua
            if cookie and "cookie" not in headers:
                headers["cookie"] = cookie
            for extra_hdr in ("authorization", "x-original-url", "x-rewrite-url", "x-api-version", "x-middleware-subrequest"):
                if extra_hdr in obj and extra_hdr not in headers:
                    headers[extra_hdr] = str(obj[extra_hdr])

            raw_status = obj.get("status") or obj.get("status_code")
            try:
                status_code = int(raw_status) if raw_status is not None else None
            except (TypeError, ValueError):
                status_code = None

            raw_body = obj.get("body") or obj.get("request_body") or obj.get("payload") or ""
            body = json.dumps(raw_body, ensure_ascii=False) if isinstance(raw_body, (dict, list)) else str(raw_body)

            return LogEntry(
                line_number=line_number,
                raw_line=stripped,
                log_format="json",
                timestamp=_parse_timestamp(ts_raw),
                timestamp_raw=ts_raw,
                client_ip=str(
                    obj.get("client_ip")
                    or obj.get("ip")
                    or obj.get("remote_addr")
                    or obj.get("src_ip")
                    or "-"
                ),
                method=str(obj.get("method") or obj.get("http_method") or "").upper(),
                uri=path,
                query=query,
                body=body,
                user_agent=ua,
                cookie=cookie,
                headers=headers,
                status_code=status_code,
            )

    # 2. Apache / Nginx Combined or Common Log Format
    match = _CLF_RE.match(stripped)
    if match:
        path, query = _split_target(match.group("target"))
        ts_raw = match.group("ts")
        ua = match.group("ua") or ""
        status_str = match.group("status")
        status_code = int(status_str) if status_str.isdigit() else None
        headers: dict[str, str] = {}
        if ua:
            headers["user-agent"] = ua
        referer = match.group("referer")
        if referer and referer != "-":
            headers["referer"] = referer
        return LogEntry(
            line_number=line_number,
            raw_line=stripped,
            log_format="clf",
            timestamp=_parse_timestamp(ts_raw),
            timestamp_raw=ts_raw,
            client_ip=match.group("ip"),
            method=match.group("method").upper(),
            uri=path,
            query=query,
            user_agent=ua,
            headers=headers,
            status_code=status_code,
        )

    # 3. Key=value log lines (syslog / proxy / SIEM exports)
    kv_pairs = _KV_RE.findall(stripped)
    if len(kv_pairs) >= 2:
        kv: dict[str, str] = {}
        for k, v in kv_pairs:
            if len(v) >= 2 and v.startswith('"') and v.endswith('"'):
                v = v[1:-1].replace('\\"', '"')
            kv[k.lower()] = v
        if any(k in kv for k in ("uri", "path", "url", "method", "query", "body")):
            path, parsed_query = _split_target(kv.get("uri") or kv.get("path") or kv.get("url") or "")
            query = kv.get("query") or kv.get("query_string") or parsed_query
            ts_raw = kv.get("timestamp") or kv.get("time") or kv.get("ts") or ""
            ua = kv.get("user_agent") or kv.get("ua") or ""
            cookie = kv.get("cookie") or ""
            headers = {}
            if ua:
                headers["user-agent"] = ua
            if cookie:
                headers["cookie"] = cookie
            for k, v in kv.items():
                if k.startswith("header."):
                    headers[k[len("header.") :]] = v
            raw_status = kv.get("status") or kv.get("status_code") or ""
            status_code = int(raw_status) if raw_status.isdigit() else None
            return LogEntry(
                line_number=line_number,
                raw_line=stripped,
                log_format="kv",
                timestamp=_parse_timestamp(ts_raw),
                timestamp_raw=ts_raw,
                client_ip=kv.get("ip") or kv.get("client_ip") or kv.get("src_ip") or "-",
                method=kv.get("method", "").upper(),
                uri=path,
                query=query,
                body=kv.get("body") or kv.get("payload") or "",
                user_agent=ua,
                cookie=cookie,
                headers=headers,
                status_code=status_code,
            )

    return None


def _apply_transforms(value: str, transforms: list[str]) -> str:
    result = value
    for t in transforms:
        if t == "url_decode":
            # Apply up to two passes to catch double URL encoding defensively
            once = unquote(result)
            result = unquote(once) if once != result else once
        elif t == "html_entity_decode":
            result = html_lib.unescape(result)
        elif t == "lowercase":
            result = result.lower()
    return result


def _extract_field(entry: LogEntry, cond: Condition) -> str:
    if cond.field == "uri":
        return entry.uri
    if cond.field == "query":
        return entry.query
    if cond.field == "body":
        return entry.body
    if cond.field == "method":
        return entry.method
    if cond.field == "user_agent":
        return entry.user_agent or entry.headers.get("user-agent", "")
    if cond.field == "cookie":
        return entry.cookie or entry.headers.get("cookie", "")
    if cond.field == "header":
        return entry.headers.get((cond.header_name or "").lower(), "")
    return ""


@lru_cache(maxsize=2048)
def _compile_regex(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern)


def _open_log_lines(path: Path) -> Iterator[tuple[str, int, str]]:
    """Yield (source_name, line_number, line) for a plain file, .gz archive, or directory of logs."""
    files = sorted(p for p in path.rglob("*") if p.is_file()) if path.is_dir() else [path]
    for file_path in files:
        opener = gzip.open if file_path.suffix == ".gz" else open
        with opener(file_path, "rt", encoding="utf-8", errors="replace") as handle:
            for line_number, raw_line in enumerate(handle, start=1):
                yield file_path.name, line_number, raw_line


def scan_result_to_dict(result: ScanResult) -> dict[str, Any]:
    """Serialize a ScanResult into a clean JSON-ready dictionary for SIEM/SOAR pipelines."""
    return {
        "source": str(result.source_path),
        "scanned_at": result.scanned_at.isoformat(),
        "signatures_loaded": result.signatures_loaded,
        "total_lines": result.total_lines,
        "parsed_entries": result.parsed_entries,
        "unparsed_lines": result.unparsed_lines,
        "total_findings": len(result.findings),
        "severity_counts": dict(result.severity_counts),
        "category_counts": dict(result.category_counts),
        "signature_counts": dict(result.signature_counts),
        "top_source_ips": [
            {"ip": ip, "count": count} for ip, count in result.top_source_ips
        ],
        "findings": [
            {
                "signature_id": f.signature.id,
                "title": f.signature.title,
                "category": f.signature.category,
                "severity": f.signature.severity,
                "recommended_action": f.signature.waf_recommendation.default_action,
                "line_number": f.line_number,
                "timestamp": f.timestamp_raw,
                "client_ip": f.client_ip,
                "method": f.method,
                "uri": f.uri,
                "query": f.query,
                "status_code": f.status_code,
                "user_agent": f.user_agent,
                "rate_count": f.rate_count,
                "matched_conditions": [
                    {
                        "field": mc.field,
                        "operator": mc.operator,
                        "pattern": mc.pattern,
                        "excerpt": mc.excerpt,
                    }
                    for mc in f.matched_conditions
                ],
            }
            for f in result.findings
        ],
    }


def _evaluate_condition(entry: LogEntry, cond: Condition) -> MatchedCondition | None:
    raw_val = _extract_field(entry, cond)
    if not raw_val:
        return None
    val = _apply_transforms(raw_val, cond.transforms)

    for pattern in cond.values:
        cmp_pattern = pattern.lower() if "lowercase" in cond.transforms and cond.operator != "regex" else pattern
        matched = False
        if cond.operator == "contains":
            matched = cmp_pattern in val
        elif cond.operator == "equals":
            matched = val == cmp_pattern
        elif cond.operator == "starts_with":
            matched = val.startswith(cmp_pattern)
        elif cond.operator == "regex":
            matched = _compile_regex(pattern).search(val) is not None

        if matched:
            excerpt = raw_val if len(raw_val) <= 140 else raw_val[:137] + "..."
            field_label = f"header:{cond.header_name}" if cond.field == "header" else cond.field
            return MatchedCondition(
                field=field_label,
                operator=cond.operator,
                pattern=pattern,
                excerpt=excerpt,
            )
    return None


def _match_signature_conditions(entry: LogEntry, sig: Signature) -> list[MatchedCondition] | None:
    matches: list[MatchedCondition] = []
    if sig.detection.logic == "all":
        for cond in sig.detection.conditions:
            hit = _evaluate_condition(entry, cond)
            if hit is None:
                return None
            matches.append(hit)
        return matches

    for cond in sig.detection.conditions:
        hit = _evaluate_condition(entry, cond)
        if hit is not None:
            matches.append(hit)
    return matches if matches else None


@dataclass(frozen=True)
class ScanAllowlist:
    """Environment-specific exclusions to suppress known benign traffic without weakening core signatures."""

    allowlist_ips: frozenset[str] = frozenset()
    exclude_uri_prefixes: tuple[str, ...] = ()
    disable_signatures: frozenset[str] = frozenset()


def load_allowlist(path: Path) -> ScanAllowlist:
    """Load an optional YAML/JSON allowlist configuration for false-positive suppression."""
    with path.open("r", encoding="utf-8") as handle:
        raw = yaml.safe_load(handle) or {}
    return ScanAllowlist(
        allowlist_ips=frozenset(str(ip).strip() for ip in raw.get("allowlist_ips", []) if ip),
        exclude_uri_prefixes=tuple(
            str(prefix).strip().lower()
            for prefix in raw.get("exclude_uri_prefixes", [])
            if prefix
        ),
        disable_signatures=frozenset(
            str(sig).strip() for sig in raw.get("disable_signatures", []) if sig
        ),
    )


# Generic fallback signatures superseded when a more specific CVE or Exploit-DB
# signature matches the exact same log entry (prevents redundant alert noise).
_GENERIC_SUPERSEDABLE_IDS = frozenset(
    {
        "SCREAM-WEB-003",  # Generic path traversal superseded by specific CVE/EDB traversals
    }
)
_SPECIFIC_CATEGORIES = frozenset({"cve", "network_exploits"})


def scan_log_file(
    log_path: Path,
    signatures: list[Signature],
    *,
    rate_threshold_override: int | None = None,
    allowlist: ScanAllowlist | None = None,
    deduplicate_generic: bool = True,
) -> ScanResult:
    """Scan a log file against SCREAM signatures and return structured findings."""
    active_signatures = (
        [s for s in signatures if s.id not in allowlist.disable_signatures]
        if allowlist
        else signatures
    )
    findings: list[Finding] = []
    total_lines = 0
    parsed_entries = 0
    unparsed_lines = 0

    # Sliding windows for rate-limit rules: (sig_id, scope_key) -> deque[float | None]
    rate_windows: dict[tuple[str, str], deque[float | None]] = defaultdict(deque)
    # Track already alerted windows to avoid spamming one finding per burst line after threshold
    rate_alerted_at: dict[tuple[str, str], int] = {}

    w3c_fields: list[str] | None = None
    last_source: str | None = None

    for source_name, line_number, raw_line in _open_log_lines(log_path):
        if source_name != last_source:
            w3c_fields = None
            last_source = source_name
        stripped = raw_line.strip()
        if not stripped:
            continue
        if stripped.startswith("#"):
            if stripped.lower().startswith("#fields:"):
                w3c_fields = stripped.split(":", 1)[1].strip().split()
            continue
        total_lines += 1
        entry = parse_log_line(raw_line, line_number, w3c_fields=w3c_fields)
        if entry is None:
            unparsed_lines += 1
            continue
        parsed_entries += 1

        if allowlist:
            if entry.client_ip in allowlist.allowlist_ips:
                continue
            low_uri = entry.uri.lower()
            if any(low_uri.startswith(p) for p in allowlist.exclude_uri_prefixes):
                continue

        line_findings: list[Finding] = []
        for sig in active_signatures:
            matched = _match_signature_conditions(entry, sig)
            if not matched:
                continue

            rate_count: int | None = None
            if sig.detection.rate_limit is not None:
                rl = sig.detection.rate_limit
                threshold = (
                    rate_threshold_override
                    if rate_threshold_override is not None
                    else rl.threshold
                )
                scope_key = (
                    entry.client_ip
                    if rl.scope == "ip"
                    else f"{entry.client_ip}|{entry.uri.lower()}"
                )
                bucket_key = (sig.id, scope_key)
                window = rate_windows[bucket_key]
                now_ts = entry.timestamp.timestamp() if entry.timestamp else None
                window.append(now_ts)
                if now_ts is not None:
                    cutoff = now_ts - rl.window_seconds
                    while window and window[0] is not None and window[0] < cutoff:
                        window.popleft()

                current_count = len(window)
                if current_count < threshold:
                    continue
                prev_reported = rate_alerted_at.get(bucket_key, 0)
                if prev_reported and current_count < prev_reported + threshold:
                    continue
                rate_alerted_at[bucket_key] = current_count
                rate_count = current_count

            raw_excerpt = (
                entry.raw_line if len(entry.raw_line) <= 260 else entry.raw_line[:257] + "..."
            )
            line_findings.append(
                Finding(
                    signature=sig,
                    line_number=entry.line_number,
                    timestamp_raw=entry.timestamp_raw or "-",
                    timestamp=entry.timestamp,
                    client_ip=entry.client_ip,
                    method=entry.method or "-",
                    uri=entry.uri or "-",
                    query=entry.query,
                    status_code=entry.status_code,
                    user_agent=entry.user_agent or "-",
                    matched_conditions=matched,
                    raw_excerpt=raw_excerpt,
                    rate_count=rate_count,
                )
            )

        if deduplicate_generic and len(line_findings) > 1:
            has_specific = any(
                f.signature.category in _SPECIFIC_CATEGORIES for f in line_findings
            )
            if has_specific:
                line_findings = [
                    f for f in line_findings if f.signature.id not in _GENERIC_SUPERSEDABLE_IDS
                ]
        findings.extend(line_findings)

    severity_order = ("critical", "high", "medium", "low")
    severity_counts = {sev: 0 for sev in severity_order}
    category_counts: Counter[str] = Counter()
    signature_counts: Counter[str] = Counter()
    ip_counts: Counter[str] = Counter()
    triggered_map: dict[str, Signature] = {}

    for f in findings:
        severity_counts[f.signature.severity] = severity_counts.get(f.signature.severity, 0) + 1
        category_counts[f.signature.category] += 1
        signature_counts[f.signature.id] += 1
        if f.client_ip and f.client_ip != "-":
            ip_counts[f.client_ip] += 1
        triggered_map[f.signature.id] = f.signature

    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    triggered_signatures = sorted(
        triggered_map.values(),
        key=lambda s: (sev_rank.get(s.severity, 9), -signature_counts[s.id], s.id),
    )

    return ScanResult(
        source_path=log_path,
        scanned_at=datetime.now(timezone.utc),
        signatures_loaded=len(active_signatures),
        total_lines=total_lines,
        parsed_entries=parsed_entries,
        unparsed_lines=unparsed_lines,
        findings=findings,
        severity_counts=severity_counts,
        category_counts=dict(category_counts),
        signature_counts=dict(signature_counts),
        top_source_ips=ip_counts.most_common(10),
        triggered_signatures=triggered_signatures,
    )
