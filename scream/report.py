"""Professional self-contained HTML security report generator for SCREAM log scans."""

from __future__ import annotations

import html
import math
from pathlib import Path

from scream.compilers import COMPILERS, list_vendors
from scream.scanner import Finding, ScanResult

_SEVERITY_LABELS = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
}

_CATEGORY_LABELS = {
    "web_owasp": "Web / OWASP",
    "cve": "CVE & Exploits",
    "api_abuse": "API Abuse & Bots",
    "system_correlated": "System Correlated",
    "ai_llm_abuse": "AI / LLM Abuse",
    "network_exploits": "Network Exploits (EDB)",
}

_ACTION_LABELS = {
    "block": "Block",
    "count": "Detect (Count)",
    "challenge": "Challenge",
    "rate_limit": "Rate Limit",
}


def _esc(val: object) -> str:
    return html.escape(str(val), quote=True)


def _overall_posture(result: ScanResult) -> tuple[str, str]:
    if result.severity_counts.get("critical", 0) > 0:
        return "Critical Risk", "critical"
    if result.severity_counts.get("high", 0) > 0:
        return "High Risk", "high"
    if result.severity_counts.get("medium", 0) > 0:
        return "Medium Risk", "medium"
    if result.severity_counts.get("low", 0) > 0:
        return "Low Risk", "low"
    return "No Threats Detected", "clean"


def _render_donut_svg(severity_counts: dict[str, int]) -> str:
    total = sum(severity_counts.values())
    radius = 54
    circumference = 2 * math.pi * radius
    if total == 0:
        return (
            '<svg class="donut-svg" viewBox="0 0 140 140" role="img" aria-label="No findings">'
            '<circle cx="70" cy="70" r="54" fill="none" stroke="var(--border)" stroke-width="14"/>'
            '<text x="70" y="68" text-anchor="middle" class="donut-value">0</text>'
            '<text x="70" y="86" text-anchor="middle" class="donut-sub">findings</text>'
            "</svg>"
        )

    order = [
        ("critical", "var(--sev-critical)"),
        ("high", "var(--sev-high)"),
        ("medium", "var(--sev-medium)"),
        ("low", "var(--sev-low)"),
    ]
    segments: list[str] = []
    offset = 0.0
    for key, color in order:
        count = severity_counts.get(key, 0)
        if count <= 0:
            continue
        seg_len = (count / total) * circumference
        segments.append(
            f'<circle cx="70" cy="70" r="{radius}" fill="none" stroke="{color}" '
            f'stroke-width="14" stroke-dasharray="{seg_len:.2f} {circumference:.2f}" '
            f'stroke-dashoffset="{-offset:.2f}" transform="rotate(-90 70 70)"/>'
        )
        offset += seg_len

    return (
        '<svg class="donut-svg" viewBox="0 0 140 140" role="img" '
        f'aria-label="Distribution of {total} findings by severity">'
        '<circle cx="70" cy="70" r="54" fill="none" stroke="var(--surface-muted)" stroke-width="14"/>'
        + "".join(segments)
        + f'<text x="70" y="68" text-anchor="middle" class="donut-value">{total}</text>'
        + '<text x="70" y="86" text-anchor="middle" class="donut-sub">findings</text>'
        + "</svg>"
    )


def _render_category_bars(result: ScanResult) -> str:
    total = max(1, len(result.findings))
    rows: list[str] = []
    for cat_key, cat_label in _CATEGORY_LABELS.items():
        count = result.category_counts.get(cat_key, 0)
        pct = (count / total) * 100 if result.findings else 0.0
        rows.append(
            f"""
            <div class="bar-row">
              <div class="bar-meta">
                <span class="bar-label">{_esc(cat_label)}</span>
                <span class="bar-count">{count} <span class="muted">({pct:.0f}%)</span></span>
              </div>
              <div class="bar-track">
                <div class="bar-fill" style="width:{pct:.1f}%"></div>
              </div>
            </div>
            """
        )
    return "".join(rows)


def _render_timeline_svg(result: ScanResult) -> str:
    """Render a compact chronological SVG bar chart of detections grouped by minute."""
    buckets: dict[str, int] = {}
    for f in result.findings:
        if f.timestamp is None:
            continue
        label = f.timestamp.strftime("%H:%M")
        buckets[label] = buckets.get(label, 0) + 1

    if not buckets:
        return '<p class="empty-note">No timestamped findings available for timeline view.</p>'

    items = sorted(buckets.items())[-16:]
    max_val = max(v for _, v in items)
    width = 520
    height = 112
    pad_x = 12
    pad_bottom = 22
    usable_h = height - pad_bottom - 14
    col_w = (width - 2 * pad_x) / max(1, len(items))
    bar_w = max(8.0, min(28.0, col_w * 0.62))

    bars: list[str] = []
    for idx, (label, count) in enumerate(items):
        bar_h = max(4.0, (count / max_val) * usable_h)
        x = pad_x + idx * col_w + (col_w - bar_w) / 2
        y = height - pad_bottom - bar_h
        tx = x + bar_w / 2
        show_lbl = len(items) <= 10 or idx % 2 == 0 or idx == len(items) - 1
        bars.append(
            f'<rect x="{x:.1f}" y="{y:.1f}" width="{bar_w:.1f}" height="{bar_h:.1f}" '
            f'rx="3" fill="var(--accent)"><title>{_esc(label)} UTC: {count} finding(s)</title></rect>'
            f'<text x="{tx:.1f}" y="{y - 4:.1f}" text-anchor="middle" class="tl-val">{count}</text>'
            + (
                f'<text x="{tx:.1f}" y="{height - 6}" text-anchor="middle" class="tl-lbl">{_esc(label)}</text>'
                if show_lbl
                else ""
            )
        )

    return (
        f'<svg class="timeline-svg" viewBox="0 0 {width} {height}" role="img" '
        'aria-label="Chronological distribution of detections">'
        f'<line x1="{pad_x}" y1="{height - pad_bottom}" x2="{width - pad_x}" '
        f'y2="{height - pad_bottom}" stroke="var(--border)" stroke-width="1"/>'
        + "".join(bars)
        + "</svg>"
    )


def _render_top_ips(result: ScanResult) -> str:
    if not result.top_source_ips:
        return '<p class="empty-note">No suspicious source IP addresses identified.</p>'
    max_hits = result.top_source_ips[0][1]
    items: list[str] = []
    for ip, count in result.top_source_ips[:6]:
        pct = (count / max_hits) * 100 if max_hits else 0
        items.append(
            f"""
            <button type="button" class="ip-row" data-filter-ip="{_esc(ip)}" title="Filter by {_esc(ip)}">
              <span class="mono ip-addr">{_esc(ip)}</span>
              <span class="ip-bar-wrap"><span class="ip-bar" style="width:{pct:.1f}%"></span></span>
              <span class="ip-count">{count}</span>
            </button>
            """
        )
    return "".join(items)


def _render_finding_row(idx: int, finding: Finding) -> str:
    sig = finding.signature
    sev = sig.severity
    sev_label = _SEVERITY_LABELS.get(sev, sev)
    cat_label = _CATEGORY_LABELS.get(sig.category, sig.category)
    action_label = _ACTION_LABELS.get(
        sig.waf_recommendation.default_action, sig.waf_recommendation.default_action
    )
    target_display = f"{finding.uri}?{finding.query}" if finding.query else finding.uri
    if len(target_display) > 90:
        target_short = target_display[:87] + "..."
    else:
        target_short = target_display

    cond_items = "".join(
        f"""
        <li>
          <span class="mono tag-subtle">{_esc(mc.field)}</span>
          <span class="mono op-badge">{_esc(mc.operator)}</span>
          <code class="inline-code">{_esc(mc.pattern)}</code>
          <div class="excerpt-line">Matched value: <code class="inline-code">{_esc(mc.excerpt)}</code></div>
        </li>
        """
        for mc in finding.matched_conditions
    )

    corr_block = ""
    if sig.detection.system_correlation:
        sc = sig.detection.system_correlation
        corr_block = f"""
        <div class="detail-callout">
          <strong>System Correlation ({sc.correlation_window_seconds}s)</strong>
          <p>{_esc(sc.signal_summary)}</p>
        </div>
        """

    rate_badge = ""
    if finding.rate_count is not None and sig.detection.rate_limit:
        rl = sig.detection.rate_limit
        rate_badge = (
            f'<span class="meta-pill">Threshold reached: {finding.rate_count} req / '
            f'{rl.window_seconds}s</span>'
        )

    search_blob = " ".join(
        [
            sig.id,
            sig.title,
            sig.category,
            sev,
            finding.client_ip,
            finding.method,
            target_display,
            finding.user_agent,
        ]
    ).lower()

    status_txt = str(finding.status_code) if finding.status_code is not None else "-"

    return f"""
    <details class="finding-item" data-severity="{_esc(sev)}" data-category="{_esc(sig.category)}" data-ip="{_esc(finding.client_ip)}" data-id="{_esc(sig.id)}" data-title="{_esc(sig.title)}" data-method="{_esc(finding.method)}" data-uri="{_esc(target_display)}" data-ts="{_esc(finding.timestamp_raw)}" data-line="{finding.line_number}" data-search="{_esc(search_blob)}">
      <summary class="finding-summary">
        <span class="sev-badge sev-{_esc(sev)}">{_esc(sev_label)}</span>
        <span class="finding-main">
          <span class="finding-title">
            <span class="mono sig-id">{_esc(sig.id)}</span>
            {_esc(sig.title)}
          </span>
          <span class="finding-sub mono">
            <span class="method-tag">{_esc(finding.method)}</span>
            <span class="uri-preview">{_esc(target_short)}</span>
          </span>
        </span>
        <span class="finding-meta">
          <span class="cat-pill">{_esc(cat_label)}</span>
          <span class="mono ip-pill">{_esc(finding.client_ip)}</span>
          <span class="mono line-pill">L.{finding.line_number}</span>
        </span>
        <svg class="icon chevron" aria-hidden="true"><use href="#ic-chevron"/></svg>
      </summary>
      <div class="finding-body">
        <div class="detail-grid">
          <div class="detail-col">
            <h4>Event Context</h4>
            <dl class="kv-list">
              <dt>Timestamp</dt><dd class="mono">{_esc(finding.timestamp_raw)}</dd>
              <dt>Source IP</dt><dd class="mono">{_esc(finding.client_ip)}</dd>
              <dt>HTTP Status</dt><dd class="mono">{_esc(status_txt)}</dd>
              <dt>User-Agent</dt><dd class="mono break-all">{_esc(finding.user_agent)}</dd>
              <dt>Recommended WAF</dt><dd>{_esc(action_label)}</dd>
            </dl>
            {rate_badge}
          </div>
          <div class="detail-col">
            <h4>Triggered Conditions</h4>
            <ul class="cond-list">{cond_items}</ul>
          </div>
        </div>
        {corr_block}
        <div class="detail-notes">
          <div><strong>Summary:</strong> {_esc(sig.description)}</div>
          <div><strong>Tuning / False Positives:</strong> {_esc(sig.waf_recommendation.false_positive_notes)}</div>
        </div>
        <div class="raw-log-block">
          <span class="raw-label">Raw log line #{finding.line_number}</span>
          <pre class="code-box"><code>{_esc(finding.raw_excerpt)}</code></pre>
        </div>
      </div>
    </details>
    """


def _render_waf_recommendations(result: ScanResult) -> str:
    if not result.triggered_signatures:
        return (
            '<div class="empty-card">'
            "No signatures were triggered on this log file; no priority WAF rules need to be deployed."
            "</div>"
        )

    vendors = list_vendors()
    cards: list[str] = []
    for idx, sig in enumerate(result.triggered_signatures):
        sev_label = _SEVERITY_LABELS.get(sig.severity, sig.severity)
        cat_label = _CATEGORY_LABELS.get(sig.category, sig.category)
        hits = result.signature_counts.get(sig.id, 0)
        tactics = ", ".join(sig.taxonomy.mitre_tactics)
        ref_parts = [p for p in (sig.taxonomy.cve, sig.taxonomy.exploitdb_id, sig.taxonomy.owasp) if p]
        extra_tax = " · ".join(ref_parts)

        tab_buttons: list[str] = []
        tab_panels: list[str] = []
        for v_idx, vendor in enumerate(vendors):
            compiler = COMPILERS[vendor]
            rendered = compiler.render(sig, priority=(idx + 1) * 10)
            active = " active" if v_idx == 0 else ""
            aria_sel = "true" if v_idx == 0 else "false"
            panel_hidden = "" if v_idx == 0 else " hidden"
            panel_id = f"waf-{sig.id}-{vendor}"
            tab_buttons.append(
                f'<button type="button" class="waf-tab{active}" role="tab" '
                f'aria-selected="{aria_sel}" data-tab-target="{_esc(panel_id)}">'
                f"{_esc(compiler.display_name)}</button>"
            )
            tab_panels.append(
                f"""
                <div class="waf-panel" id="{_esc(panel_id)}" role="tabpanel"{panel_hidden}>
                  <div class="code-toolbar">
                    <span class="mono muted">{_esc(compiler.display_name)} · native ({_esc(compiler.file_extension)})</span>
                    <button type="button" class="copy-btn" data-copy-from="{_esc(panel_id)}-code" aria-label="Copy rule">
                      <svg class="icon" aria-hidden="true"><use href="#ic-copy"/></svg>
                      <span>Copy</span>
                    </button>
                  </div>
                  <pre class="code-box"><code id="{_esc(panel_id)}-code">{_esc(rendered)}</code></pre>
                </div>
                """
            )

        cards.append(
            f"""
            <article class="waf-card" id="rec-{_esc(sig.id)}">
              <header class="waf-card-header">
                <div class="waf-card-title-wrap">
                  <span class="sev-badge sev-{_esc(sig.severity)}">{_esc(sev_label)}</span>
                  <h3 class="waf-card-title"><span class="mono">{_esc(sig.id)}</span> — {_esc(sig.title)}</h3>
                </div>
                <div class="waf-card-badges">
                  <span class="cat-pill">{_esc(cat_label)}</span>
                  <span class="hits-pill">{hits} finding{'s' if hits > 1 else ''}</span>
                </div>
              </header>
              <p class="waf-card-desc">{_esc(sig.description)}</p>
              <div class="tax-strip">
                <span><strong>Tactics:</strong> {_esc(tactics)}</span>
                {f'<span><strong>Reference:</strong> {_esc(extra_tax)}</span>' if extra_tax else ''}
                <span><strong>Tuning:</strong> {_esc(sig.waf_recommendation.false_positive_notes)}</span>
              </div>
              <div class="waf-tabs-container">
                <div class="waf-tabs" role="tablist" aria-label="WAF rule proposals for {_esc(sig.id)}">
                  {''.join(tab_buttons)}
                </div>
                {''.join(tab_panels)}
              </div>
            </article>
            """
        )
    return "".join(cards)


def generate_html_report(result: ScanResult) -> str:
    """Render a complete, standalone, print-ready HTML security audit report."""
    posture_label, posture_level = _overall_posture(result)
    scanned_utc = result.scanned_at.strftime("%Y-%m-%d %H:%M:%S UTC")
    parse_pct = (
        (result.parsed_entries / result.total_lines) * 100
        if result.total_lines > 0
        else 100.0
    )
    high_plus_crit = result.severity_counts.get("critical", 0) + result.severity_counts.get("high", 0)
    unique_ips = len(
        {f.client_ip for f in result.findings if f.client_ip and f.client_ip != "-"}
    )

    findings_html = (
        "".join(_render_finding_row(i, f) for i, f in enumerate(result.findings))
        if result.findings
        else '<div class="empty-card">No signatures were triggered across the analyzed log entries.</div>'
    )

    cat_options = "".join(
        f'<option value="{_esc(k)}">{_esc(v)}</option>'
        for k, v in _CATEGORY_LABELS.items()
    )

    sev_legend = "".join(
        f"""
        <div class="legend-item">
          <span class="legend-dot sev-dot-{sev}"></span>
          <span class="legend-name">{_esc(_SEVERITY_LABELS[sev])}</span>
          <span class="legend-val">{result.severity_counts.get(sev, 0)}</span>
        </div>
        """
        for sev in ("critical", "high", "medium", "low")
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>SCREAM — Security Log Analysis Report ({_esc(result.source_path.name)})</title>
  <style>
    :root {{
      --bg: #f6f7f9;
      --surface: #ffffff;
      --surface-muted: #f0f2f5;
      --text: #111418;
      --text-secondary: #525b68;
      --border: #e2e6ec;
      --accent: #0f62fe;
      --accent-soft: rgba(15, 98, 254, 0.08);
      --sev-critical: #c62828;
      --sev-critical-bg: rgba(198, 40, 40, 0.10);
      --sev-high: #c25900;
      --sev-high-bg: rgba(194, 89, 0, 0.11);
      --sev-medium: #9a6700;
      --sev-medium-bg: rgba(154, 103, 0, 0.11);
      --sev-low: #1f6feb;
      --sev-low-bg: rgba(31, 111, 235, 0.10);
      --sev-clean: #1a7f37;
      --sev-clean-bg: rgba(26, 127, 55, 0.10);
      --code-bg: #0f131a;
      --code-text: #e6edf3;
      --radius: 12px;
      --radius-sm: 8px;
      --shadow-float: 0 6px 20px rgba(15, 23, 42, 0.06);
      --font-sans: -apple-system, BlinkMacSystemFont, "SF Pro Text", "Inter", "Segoe UI", Roboto, sans-serif;
      --font-mono: ui-monospace, "SF Mono", "JetBrains Mono", Menlo, Consolas, monospace;
    }}
    [data-theme="dark"] {{
      --bg: #0d1015;
      --surface: #151922;
      --surface-muted: #1c222e;
      --text: #eef2f6;
      --text-secondary: #98a2b3;
      --border: #262e3d;
      --accent: #58a6ff;
      --accent-soft: rgba(88, 166, 255, 0.12);
      --sev-critical: #ff6b6b;
      --sev-critical-bg: rgba(255, 107, 107, 0.15);
      --sev-high: #ffa94d;
      --sev-high-bg: rgba(255, 169, 77, 0.15);
      --sev-medium: #ffd43b;
      --sev-medium-bg: rgba(255, 212, 59, 0.14);
      --sev-low: #74c0fc;
      --sev-low-bg: rgba(116, 192, 252, 0.14);
      --sev-clean: #51cf66;
      --sev-clean-bg: rgba(81, 207, 102, 0.14);
      --code-bg: #0a0d12;
      --code-text: #e6edf3;
      --shadow-float: 0 8px 24px rgba(0, 0, 0, 0.35);
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      background: var(--bg);
      color: var(--text);
      font-family: var(--font-sans);
      font-size: 14px;
      line-height: 1.55;
      -webkit-font-smoothing: antialiased;
    }}
    .mono {{ font-family: var(--font-mono); font-variant-numeric: tabular-nums; }}
    .muted {{ color: var(--text-secondary); }}
    .break-all {{ word-break: break-all; }}
    .icon {{ width: 16px; height: 16px; stroke: currentColor; fill: none; stroke-width: 1.75; stroke-linecap: round; stroke-linejoin: round; flex-shrink: 0; }}

    .page {{ max-width: 1200px; margin: 0 auto; padding: 28px 20px 64px; }}

    /* Header */
    .report-header {{
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 16px;
      padding: 20px 24px;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      margin-bottom: 20px;
    }}
    .brand-group {{ display: flex; align-items: center; gap: 14px; min-width: 0; }}
    .brand-mark {{
      width: 40px; height: 40px; border-radius: 10px;
      background: var(--accent-soft); color: var(--accent);
      display: grid; place-items: center; flex-shrink: 0;
    }}
    .brand-mark svg {{ width: 22px; height: 22px; }}
    .report-title {{ margin: 0; font-size: 19px; font-weight: 650; letter-spacing: -0.02em; }}
    .report-meta {{ display: flex; flex-wrap: wrap; align-items: center; gap: 12px; margin-top: 4px; font-size: 12.5px; color: var(--text-secondary); }}
    .meta-sep {{ width: 1px; height: 12px; background: var(--border); display: inline-block; }}
    .header-actions {{ display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }}
    .posture-pill {{
      display: inline-flex; align-items: center; gap: 7px;
      padding: 6px 12px; border-radius: 999px; font-weight: 600; font-size: 12.5px;
    }}
    .posture-critical {{ background: var(--sev-critical-bg); color: var(--sev-critical); }}
    .posture-high {{ background: var(--sev-high-bg); color: var(--sev-high); }}
    .posture-medium {{ background: var(--sev-medium-bg); color: var(--sev-medium); }}
    .posture-low {{ background: var(--sev-low-bg); color: var(--sev-low); }}
    .posture-clean {{ background: var(--sev-clean-bg); color: var(--sev-clean); }}

    .icon-btn {{
      height: 36px; padding: 0 12px; border-radius: 9px;
      border: 1px solid var(--border); background: var(--surface); color: var(--text);
      font-family: inherit; font-size: 12.5px; font-weight: 500;
      display: inline-flex; align-items: center; gap: 6px; cursor: pointer;
    }}
    .icon-btn:hover {{ background: var(--surface-muted); }}
    .icon-btn:focus-visible, .waf-tab:focus-visible, .copy-btn:focus-visible, .ip-row:focus-visible {{
      outline: 2px solid var(--accent); outline-offset: 2px;
    }}

    /* KPI Strip */
    .kpi-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
      gap: 14px;
      margin-bottom: 20px;
    }}
    .kpi-card {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      padding: 16px 18px;
    }}
    .kpi-label {{ font-size: 12px; font-weight: 500; color: var(--text-secondary); }}
    .kpi-value {{
      margin-top: 6px;
      font-size: 26px; font-weight: 650; letter-spacing: -0.02em;
      font-variant-numeric: tabular-nums;
    }}
    .kpi-sub {{ margin-top: 4px; font-size: 12px; color: var(--text-secondary); }}

    /* Analytics Row */
    .analytics-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(310px, 1fr));
      gap: 16px;
      margin-bottom: 28px;
    }}
    .panel-card {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      padding: 20px;
    }}
    .panel-title {{ margin: 0 0 16px; font-size: 14px; font-weight: 600; letter-spacing: -0.01em; }}
    .donut-layout {{ display: flex; align-items: center; gap: 24px; flex-wrap: wrap; }}
    .donut-svg {{ width: 132px; height: 132px; flex-shrink: 0; }}
    .donut-value {{ font-size: 24px; font-weight: 700; fill: var(--text); font-variant-numeric: tabular-nums; }}
    .donut-sub {{ font-size: 11px; fill: var(--text-secondary); }}
    .legend-list {{ flex: 1; min-width: 140px; display: flex; flex-direction: column; gap: 10px; }}
    .legend-item {{ display: flex; align-items: center; gap: 8px; font-size: 13px; }}
    .legend-dot {{ width: 10px; height: 10px; border-radius: 3px; flex-shrink: 0; }}
    .sev-dot-critical {{ background: var(--sev-critical); }}
    .sev-dot-high {{ background: var(--sev-high); }}
    .sev-dot-medium {{ background: var(--sev-medium); }}
    .sev-dot-low {{ background: var(--sev-low); }}
    .legend-name {{ flex: 1; color: var(--text-secondary); }}
    .legend-val {{ font-weight: 600; font-variant-numeric: tabular-nums; }}

    .bar-row {{ margin-bottom: 12px; }}
    .bar-row:last-child {{ margin-bottom: 0; }}
    .bar-meta {{ display: flex; justify-content: space-between; font-size: 12.5px; margin-bottom: 5px; }}
    .bar-count {{ font-weight: 600; font-variant-numeric: tabular-nums; }}
    .bar-track {{ height: 7px; border-radius: 999px; background: var(--surface-muted); overflow: hidden; }}
    .bar-fill {{ height: 100%; border-radius: 999px; background: var(--accent); }}

    .ip-row {{
      width: 100%; display: flex; align-items: center; gap: 10px;
      padding: 6px 8px; margin-bottom: 4px;
      background: transparent; border: 1px solid transparent; border-radius: 7px;
      color: var(--text); cursor: pointer; text-align: left; font-size: 12.5px;
    }}
    .ip-row:hover {{ background: var(--surface-muted); border-color: var(--border); }}
    .ip-addr {{ width: 124px; flex-shrink: 0; }}
    .ip-bar-wrap {{ flex: 1; height: 6px; background: var(--surface-muted); border-radius: 999px; overflow: hidden; }}
    .ip-bar {{ display: block; height: 100%; background: var(--sev-high); border-radius: 999px; }}
    .ip-count {{ width: 32px; text-align: right; font-weight: 600; font-variant-numeric: tabular-nums; }}
    .timeline-card {{ margin-bottom: 24px; }}
    .timeline-svg {{ width: 100%; height: 112px; display: block; }}
    .tl-val {{ font-size: 10px; font-weight: 600; fill: var(--text-secondary); font-variant-numeric: tabular-nums; }}
    .tl-lbl {{ font-size: 10px; fill: var(--text-secondary); font-family: var(--font-mono); }}

    /* Section headings */
    .section-header {{
      display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center;
      gap: 12px; margin: 28px 0 14px;
    }}
    .section-title {{ margin: 0; font-size: 16px; font-weight: 650; letter-spacing: -0.015em; }}

    /* Compact filter bar */
    .filter-bar {{
      display: flex; flex-wrap: wrap; align-items: center; gap: 8px;
      padding: 8px 12px;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      margin-bottom: 14px;
    }}
    .search-wrap {{
      flex: 1 1 220px; display: flex; align-items: center; gap: 8px;
      padding: 0 8px;
    }}
    .search-wrap input {{
      width: 100%; border: none; outline: none; background: transparent;
      color: var(--text); font-family: inherit; font-size: 13.5px; height: 32px;
    }}
    .filter-sep {{ width: 1px; height: 22px; background: var(--border); }}
    .filter-select {{
      height: 32px; border: 1px solid var(--border); border-radius: 8px;
      background: var(--surface); color: var(--text); font-family: inherit;
      font-size: 12.5px; padding: 0 10px; cursor: pointer;
    }}
    .filter-count {{ font-size: 12px; color: var(--text-secondary); padding: 0 6px; font-variant-numeric: tabular-nums; }}

    /* Findings accordion */
    .findings-list {{ display: flex; flex-direction: column; gap: 8px; }}
    .finding-item {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius-sm);
      overflow: hidden;
    }}
    .finding-item[open] {{ border-color: var(--accent); }}
    .finding-summary {{
      list-style: none;
      display: flex; align-items: center; gap: 12px; flex-wrap: wrap;
      padding: 12px 16px; cursor: pointer;
    }}
    .finding-summary::-webkit-details-marker {{ display: none; }}
    .finding-summary:hover {{ background: var(--surface-muted); }}
    .finding-main {{ flex: 1 1 280px; min-width: 0; display: flex; flex-direction: column; gap: 3px; }}
    .finding-title {{ font-weight: 600; font-size: 13.5px; }}
    .sig-id {{ color: var(--accent); margin-right: 6px; font-size: 12.5px; }}
    .finding-sub {{ font-size: 12px; color: var(--text-secondary); display: flex; align-items: center; gap: 6px; overflow: hidden; }}
    .uri-preview {{ overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }}
    .method-tag {{
      padding: 1px 6px; border-radius: 4px; background: var(--surface-muted);
      color: var(--text); font-weight: 600; font-size: 11px; flex-shrink: 0;
    }}
    .finding-meta {{ display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }}
    .sev-badge {{
      display: inline-flex; align-items: center; justify-content: center;
      min-width: 72px; padding: 3px 9px; border-radius: 999px;
      font-size: 11.5px; font-weight: 650; flex-shrink: 0;
    }}
    .sev-critical {{ background: var(--sev-critical-bg); color: var(--sev-critical); }}
    .sev-high {{ background: var(--sev-high-bg); color: var(--sev-high); }}
    .sev-medium {{ background: var(--sev-medium-bg); color: var(--sev-medium); }}
    .sev-low {{ background: var(--sev-low-bg); color: var(--sev-low); }}

    .cat-pill, .ip-pill, .line-pill, .hits-pill, .meta-pill {{
      padding: 2px 8px; border-radius: 6px; font-size: 11.5px;
      background: var(--surface-muted); color: var(--text-secondary);
      border: 1px solid var(--border);
    }}
    .hits-pill {{ color: var(--text); font-weight: 600; }}
    .chevron {{ transition: transform 0.15s ease; color: var(--text-secondary); }}
    .finding-item[open] .chevron {{ transform: rotate(90deg); }}

    .finding-body {{
      padding: 16px; border-top: 1px solid var(--border);
      background: var(--bg);
      display: flex; flex-direction: column; gap: 14px;
    }}
    .detail-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 16px; }}
    .detail-col h4 {{ margin: 0 0 8px; font-size: 12px; text-transform: uppercase; letter-spacing: 0.04em; color: var(--text-secondary); }}
    .kv-list {{ margin: 0; display: grid; grid-template-columns: 130px 1fr; gap: 5px 10px; font-size: 12.5px; }}
    .kv-list dt {{ color: var(--text-secondary); }}
    .kv-list dd {{ margin: 0; }}
    .cond-list {{ margin: 0; padding-left: 16px; display: flex; flex-direction: column; gap: 8px; font-size: 12.5px; }}
    .tag-subtle {{ padding: 1px 6px; border-radius: 4px; background: var(--surface); border: 1px solid var(--border); }}
    .op-badge {{ color: var(--accent); margin: 0 4px; font-weight: 600; }}
    .inline-code {{
      font-family: var(--font-mono); font-size: 12px;
      padding: 1px 5px; border-radius: 4px; background: var(--surface);
      border: 1px solid var(--border); word-break: break-all;
    }}
    .excerpt-line {{ margin-top: 4px; color: var(--text-secondary); font-size: 12px; }}
    .detail-callout {{
      padding: 10px 14px; border-radius: 8px;
      background: var(--accent-soft); border-left: 3px solid var(--accent);
      font-size: 12.5px;
    }}
    .detail-callout p {{ margin: 4px 0 0; }}
    .detail-notes {{ display: flex; flex-direction: column; gap: 4px; font-size: 12.5px; color: var(--text-secondary); }}
    .detail-notes strong {{ color: var(--text); }}
    .raw-label {{ display: block; font-size: 11.5px; font-weight: 600; color: var(--text-secondary); margin-bottom: 6px; }}

    /* WAF Recommendations */
    .waf-card {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      padding: 18px 20px;
      margin-bottom: 16px;
    }}
    .waf-card-header {{
      display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 10px;
    }}
    .waf-card-title-wrap {{ display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }}
    .waf-card-title {{ margin: 0; font-size: 14.5px; font-weight: 650; }}
    .waf-card-badges {{ display: flex; gap: 8px; align-items: center; }}
    .waf-card-desc {{ margin: 8px 0 10px; color: var(--text-secondary); font-size: 13px; }}
    .tax-strip {{
      display: flex; flex-wrap: wrap; gap: 12px 18px;
      padding: 10px 12px; border-radius: 8px; background: var(--surface-muted);
      font-size: 12px; color: var(--text-secondary); margin-bottom: 14px;
    }}
    .tax-strip strong {{ color: var(--text); }}
    .waf-tabs {{
      display: flex; flex-wrap: wrap; gap: 6px;
      border-bottom: 1px solid var(--border); padding-bottom: 8px; margin-bottom: 10px;
    }}
    .waf-tab {{
      border: 1px solid transparent; background: transparent; color: var(--text-secondary);
      padding: 6px 11px; border-radius: 7px; font-family: inherit; font-size: 12.5px; font-weight: 550;
      cursor: pointer;
    }}
    .waf-tab:hover {{ background: var(--surface-muted); color: var(--text); }}
    .waf-tab.active {{
      background: var(--accent-soft); color: var(--accent); border-color: rgba(15, 98, 254, 0.25);
    }}
    .code-toolbar {{
      display: flex; justify-content: space-between; align-items: center; gap: 8px;
      margin-bottom: 6px; font-size: 12px;
    }}
    .copy-btn {{
      display: inline-flex; align-items: center; gap: 5px;
      padding: 4px 10px; border-radius: 7px;
      border: 1px solid var(--border); background: var(--surface); color: var(--text);
      font-family: inherit; font-size: 12px; cursor: pointer;
    }}
    .copy-btn:hover {{ background: var(--surface-muted); }}
    .code-box {{
      margin: 0; padding: 14px; border-radius: 8px;
      background: var(--code-bg); color: var(--code-text);
      font-family: var(--font-mono); font-size: 12px; line-height: 1.5;
      overflow-x: auto; max-height: 360px;
    }}
    .empty-card, .empty-note {{
      padding: 18px; border-radius: var(--radius-sm);
      background: var(--surface); border: 1px dashed var(--border);
      color: var(--text-secondary); font-size: 13px;
    }}
    .report-footer {{
      margin-top: 36px; padding-top: 16px; border-top: 1px solid var(--border);
      display: flex; justify-content: space-between; flex-wrap: wrap; gap: 10px;
      font-size: 12px; color: var(--text-secondary);
    }}

    @media (prefers-reduced-motion: reduce) {{
      .chevron {{ transition: none; }}
    }}
    @media print {{
      body {{ background: #ffffff; color: #111418; }}
      .header-actions .icon-btn, .filter-bar, .copy-btn {{ display: none !important; }}
      .waf-card, .finding-item, .panel-card, .kpi-card {{ break-inside: avoid; }}
      .code-box {{ max-height: none; white-space: pre-wrap; word-break: break-word; }}
    }}
  </style>
</head>
<body>
  <svg style="display:none" aria-hidden="true">
    <symbol id="ic-shield" viewBox="0 0 24 24">
      <path d="M12 3l7 3v6c0 5-3.5 8-7 9-3.5-1-7-4-7-9V6l7-3z"/>
      <path d="M9.5 12.2l1.8 1.8 3.6-4"/>
    </symbol>
    <symbol id="ic-search" viewBox="0 0 24 24">
      <circle cx="11" cy="11" r="7"/>
      <path d="M20 20l-3.5-3.5"/>
    </symbol>
    <symbol id="ic-chevron" viewBox="0 0 24 24">
      <path d="M9 6l6 6-6 6"/>
    </symbol>
    <symbol id="ic-copy" viewBox="0 0 24 24">
      <rect x="9" y="9" width="11" height="11" rx="2"/>
      <path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>
    </symbol>
    <symbol id="ic-print" viewBox="0 0 24 24">
      <path d="M6 9V3h12v6"/>
      <rect x="4" y="9" width="16" height="8" rx="2"/>
      <path d="M6 14h12v7H6z"/>
    </symbol>
    <symbol id="ic-download" viewBox="0 0 24 24">
      <path d="M12 3v12"/>
      <path d="M7 10l5 5 5-5"/>
      <path d="M4 19h16"/>
    </symbol>
    <symbol id="ic-contrast" viewBox="0 0 24 24">
      <circle cx="12" cy="12" r="9"/>
      <path d="M12 3v18a9 9 0 0 0 0-18z" fill="currentColor" stroke="none"/>
    </symbol>
  </svg>

  <main class="page">
    <header class="report-header">
      <div class="brand-group">
        <div class="brand-mark"><svg class="icon" aria-hidden="true"><use href="#ic-shield"/></svg></div>
        <div>
          <h1 class="report-title">SCREAM — Security Log Analysis Report</h1>
          <div class="report-meta">
            <span>File: <strong class="mono">{_esc(result.source_path.name)}</strong></span>
            <span class="meta-sep"></span>
            <span class="mono">{_esc(scanned_utc)}</span>
            <span class="meta-sep"></span>
            <span>{result.signatures_loaded} signatures loaded</span>
          </div>
        </div>
      </div>
      <div class="header-actions">
        <span class="posture-pill posture-{posture_level}">{_esc(posture_label)}</span>
        <button type="button" class="icon-btn" id="themeToggle" aria-label="Toggle color theme">
          <svg class="icon" aria-hidden="true"><use href="#ic-contrast"/></svg>
          <span>Theme</span>
        </button>
        <button type="button" class="icon-btn" id="exportCsvBtn" aria-label="Export visible findings as CSV">
          <svg class="icon" aria-hidden="true"><use href="#ic-download"/></svg>
          <span>Export CSV</span>
        </button>
        <button type="button" class="icon-btn" id="printBtn" aria-label="Print or export to PDF">
          <svg class="icon" aria-hidden="true"><use href="#ic-print"/></svg>
          <span>Print / PDF</span>
        </button>
      </div>
    </header>

    <section class="kpi-grid" aria-label="Key metrics">
      <div class="kpi-card">
        <div class="kpi-label">Total Findings</div>
        <div class="kpi-value">{len(result.findings)}</div>
        <div class="kpi-sub">{high_plus_crit} critical / high</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Triggered Signatures</div>
        <div class="kpi-value">{len(result.triggered_signatures)} <span class="muted" style="font-size:15px">/ {result.signatures_loaded}</span></div>
        <div class="kpi-sub">{len(result.category_counts)} active family(ies)</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Analyzed Entries</div>
        <div class="kpi-value">{result.parsed_entries}</div>
        <div class="kpi-sub">{parse_pct:.1f}% parsed ({result.unparsed_lines} skipped)</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Distinct Source IPs</div>
        <div class="kpi-value">{unique_ips}</div>
        <div class="kpi-sub">Involved in alerts</div>
      </div>
    </section>

    <section class="analytics-grid" aria-label="Visual summary">
      <div class="panel-card">
        <h2 class="panel-title">Severity Breakdown</h2>
        <div class="donut-layout">
          {_render_donut_svg(result.severity_counts)}
          <div class="legend-list">{sev_legend}</div>
        </div>
      </div>
      <div class="panel-card">
        <h2 class="panel-title">Findings by Attack Family</h2>
        {_render_category_bars(result)}
      </div>
      <div class="panel-card">
        <h2 class="panel-title">Top Source IPs (click to filter)</h2>
        {_render_top_ips(result)}
      </div>
    </section>

    <section class="panel-card timeline-card" aria-label="Detection timeline">
      <h2 class="panel-title">Detection Timeline (UTC)</h2>
      {_render_timeline_svg(result)}
    </section>

    <section aria-labelledby="sec-findings">
      <div class="section-header">
        <h2 class="section-title" id="sec-findings">Detected Events</h2>
      </div>
      <div class="filter-bar" role="search">
        <div class="search-wrap">
          <svg class="icon muted" aria-hidden="true"><use href="#ic-search"/></svg>
          <input type="search" id="findingSearch" placeholder="Filter by ID, IP, URI, method, or keyword..." aria-label="Search findings">
        </div>
        <span class="filter-sep" aria-hidden="true"></span>
        <select id="severityFilter" class="filter-select" aria-label="Filter by severity">
          <option value="">All severities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
        </select>
        <select id="categoryFilter" class="filter-select" aria-label="Filter by family">
          <option value="">All families</option>
          {cat_options}
        </select>
        <button type="button" class="icon-btn" id="resetFilters">Reset</button>
        <span class="filter-count" id="visibleCount">{len(result.findings)} / {len(result.findings)}</span>
      </div>

      <div class="findings-list" id="findingsList">
        {findings_html}
      </div>
    </section>

    <section aria-labelledby="sec-waf">
      <div class="section-header">
        <h2 class="section-title" id="sec-waf">Ready-to-Deploy WAF Rule Proposals</h2>
        <span class="muted" style="font-size:12.5px">AWS WAF v2 · Azure WAF · Imperva · ModSecurity · Cloudflare</span>
      </div>
      {_render_waf_recommendations(result)}
    </section>

    <footer class="report-footer">
      <span>Generated by <strong>SCREAM</strong> — Signature Correlation &amp; Real-time Event Alerting Module</span>
      <span class="mono">Source: {_esc(result.source_path)}</span>
    </footer>
  </main>

  <script>
    (function () {{
      const root = document.documentElement;
      const themeBtn = document.getElementById("themeToggle");
      if (window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches) {{
        root.setAttribute("data-theme", "dark");
      }}
      themeBtn.addEventListener("click", () => {{
        const dark = root.getAttribute("data-theme") === "dark";
        root.setAttribute("data-theme", dark ? "light" : "dark");
      }});
      document.getElementById("printBtn").addEventListener("click", () => window.print());
      document.getElementById("exportCsvBtn").addEventListener("click", () => {{
        const visibleItems = Array.from(document.querySelectorAll(".finding-item")).filter((el) => !el.hidden);
        const headers = ["line", "timestamp", "severity", "category", "signature_id", "title", "client_ip", "method", "uri"];
        const escCsv = (v) => `"${{String(v || "").replace(/"/g, '""')}}"`;
        const rows = [headers.join(",")];
        for (const el of visibleItems) {{
          rows.push([
            el.dataset.line,
            el.dataset.ts,
            el.dataset.severity,
            el.dataset.category,
            el.dataset.id,
            el.dataset.title,
            el.dataset.ip,
            el.dataset.method,
            el.dataset.uri,
          ].map(escCsv).join(","));
        }}
        const blob = new Blob([rows.join("\\n") + "\\n"], {{ type: "text/csv;charset=utf-8;" }});
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = "scream_findings.csv";
        document.body.appendChild(a);
        a.click();
        a.remove();
        URL.revokeObjectURL(url);
      }});

      // Interactive finding filters
      const items = Array.from(document.querySelectorAll(".finding-item"));
      const searchInput = document.getElementById("findingSearch");
      const sevSelect = document.getElementById("severityFilter");
      const catSelect = document.getElementById("categoryFilter");
      const countEl = document.getElementById("visibleCount");

      function applyFilters() {{
        const q = (searchInput.value || "").trim().toLowerCase();
        const sev = sevSelect.value;
        const cat = catSelect.value;
        let visible = 0;
        for (const item of items) {{
          const okSev = !sev || item.dataset.severity === sev;
          const okCat = !cat || item.dataset.category === cat;
          const okQ = !q || (item.dataset.search || "").includes(q);
          const show = okSev && okCat && okQ;
          item.hidden = !show;
          if (show) visible += 1;
        }}
        countEl.textContent = `${{visible}} / ${{items.length}}`;
      }}

      searchInput.addEventListener("input", applyFilters);
      sevSelect.addEventListener("change", applyFilters);
      catSelect.addEventListener("change", applyFilters);
      document.getElementById("resetFilters").addEventListener("click", () => {{
        searchInput.value = "";
        sevSelect.value = "";
        catSelect.value = "";
        applyFilters();
      }});
      document.querySelectorAll("[data-filter-ip]").forEach((btn) => {{
        btn.addEventListener("click", () => {{
          searchInput.value = btn.getAttribute("data-filter-ip") || "";
          applyFilters();
          document.getElementById("sec-findings").scrollIntoView({{ behavior: "smooth" }});
        }});
      }});

      // WAF Tabs
      document.querySelectorAll(".waf-tabs-container").forEach((container) => {{
        const tabs = container.querySelectorAll(".waf-tab");
        const panels = container.querySelectorAll(".waf-panel");
        tabs.forEach((tab) => {{
          tab.addEventListener("click", () => {{
            const targetId = tab.getAttribute("data-tab-target");
            tabs.forEach((t) => {{
              t.classList.toggle("active", t === tab);
              t.setAttribute("aria-selected", t === tab ? "true" : "false");
            }});
            panels.forEach((p) => {{
              p.hidden = p.id !== targetId;
            }});
          }});
        }});
      }});

      // Copy buttons
      document.querySelectorAll(".copy-btn").forEach((btn) => {{
        btn.addEventListener("click", async () => {{
          const codeEl = document.getElementById(btn.getAttribute("data-copy-from"));
          if (!codeEl) return;
          try {{
            await navigator.clipboard.writeText(codeEl.textContent || "");
            const span = btn.querySelector("span");
            const prev = span.textContent;
            span.textContent = "Copied";
            setTimeout(() => {{ span.textContent = prev; }}, 1400);
          }} catch (_) {{}}
        }});
      }});
    }})();
  </script>
</body>
</html>
"""


def write_html_report(result: ScanResult, output_path: Path) -> Path:
    """Write the HTML report to disk and return its path."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(generate_html_report(result), encoding="utf-8")
    return output_path
