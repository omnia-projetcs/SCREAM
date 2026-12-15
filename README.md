<div align="center">

# SCREAM

**Signature Correlation & Real-time Event Alerting Module**

*Detection-as-Code signature catalog, native 5-WAF compiler, multi-format log scanner with standalone HTML reporting, and balanced AI fine-tuning JSONL exporter.*

[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![Signatures](https://img.shields.io/badge/Signatures-140%20RE2--safe-0F62FE?style=flat-square)](#signature-catalog)
[![WAF Targets](https://img.shields.io/badge/WAF%20Targets-5%20Native-1A7F37?style=flat-square)](#supported-waf-platforms)
[![False Positives](https://img.shields.io/badge/FP%20Rate-0.00%25%20(100%20cases)-1A7F37?style=flat-square)](#quality--benchmark)
[![AI Dataset](https://img.shields.io/badge/AI%20Dataset-940%20JSONL-6E40C9?style=flat-square)](#ai-model-specialization-jsonl)
[![License](https://img.shields.io/badge/License-MIT-525B68?style=flat-square)](LICENSE)

[Quick Start](#quick-start) · [Architecture](#architecture) · [Signature Catalog](#signature-catalog) · [Supported WAFs](#supported-waf-platforms) · [Log Scanner](#log-scanner--html-report) · [AI JSONL Export](#ai-model-specialization-jsonl) · [Resources](#resources)

</div>

---

## Overview

**SCREAM** turns defensive attack signatures into a single, version-controlled **YAML source of truth**. From one validated catalog, it automatically:

- **Validates** every signature against a strict JSON Schema and a built-in **RE2 / ReDoS linter** (guaranteeing linear-time execution on AWS WAF v2 and Cloudflare).
- **Compiles** native, deployment-ready rules for **5 major WAF platforms** (`AWS WAF v2`, `Azure WAF`, `Imperva`, `ModSecurity`, `Cloudflare`).
- **Scans** production HTTP/WAF logs (CLF, JSON/NDJSON, IIS/W3C, `key=value`, `.gz`, or directories) with **specificity deduplication** and produces a **standalone HTML audit report** + SIEM-ready JSON.
- **Exports** a balanced **JSONL training dataset** (positive detections + native WAF synthesis + benign hard negatives) with deterministic `train`/`eval` splits to specialize AI security models.

---

## Architecture

```mermaid
flowchart LR
    A["YAML Signatures<br/>(140 rules · 6 families)"] --> B["Schema & RE2/ReDoS<br/>Validator"]
    E["Exploit-DB CSV<br/>(files_exploits.csv)"] -. "import-exploitdb" .-> A
    B --> C["5 Native WAF Compilers<br/>AWS · Azure · Imperva<br/>ModSecurity · Cloudflare"]
    B --> D["Log Scanner Engine<br/>CLF · JSON · W3C/IIS · .gz"]
    B --> F["AI JSONL Exporter<br/>940 balanced records"]
    G["Benign Hard Negatives<br/>(100 normal cases)"] --> D
    G --> F
    D --> H["Standalone HTML Report<br/>+ SIEM JSON + CSV"]
    F --> I["train / eval JSONL<br/>(chat & instruction)"]
```

---

## Signature Catalog

All **140 signatures** are strictly defensive, RE2/ReDoS-verified, and mapped to high-level MITRE ATT&CK tactics, OWASP categories, CVEs, or Exploit-DB IDs.

| Family | Rules | Key Defensive Coverage |
| :--- | :---: | :--- |
| **`web_owasp`** | **30** | SQLi (UNION & blind time-based), XSS, Path Traversal, SSRF & `file://` PDF SSRF, NoSQLi, SSTI (Jinja/SpEL/Freemarker/Velocity), XXE, Prototype Pollution, CRLF, Sensitive Configs, Deserialization (Java/PHP/Pickle/YAML), LDAPi, Open Redirect, HTTP Request Smuggling, Host Header Cache Poisoning, XPathi, PHP Stream Wrappers/RFI, SSI/ESI, WebDAV/TRACE, CORS Origin, CSV Formula, SAML Wrapping, WebSocket CSWSH, HTTP/2 Rapid Reset, Deep JSON DoS |
| **`cve`** | **31** | Log4Shell JNDI, Spring4Shell, Spring Actuator, OGNL, Proxy/Middleware Bypass, MOVEit Transfer, Apache Struts, Exchange ProxyShell/ProxyLogon, F5 BIG-IP iControl, Confluence Setup, Kubernetes Kubelet/etcd, Cisco IOS XE, VMware vCenter, Grafana Traversal, Jira, Pulse/Ivanti VPN, Drupalgeddon, ActiveMQ/Jolokia, FortiOS, GeoServer, TeamCity, OFBiz, Ingress-NGINX, SharePoint ToolPane, Ivanti Sentry, Expedition, PaperCut, CrushFTP, Check Point MyCRL, ScreenConnect |
| **`network_exploits`** | **27** | Exploit-DB remote vulnerabilities, Mirai-class IoT worms, Cloud/Docker/K8s/YARN worms, Legacy Code Red/Nimda worms, Apache Path Normalization, Shellshock CGI, Tomcat Manager, WebLogic Console, Citrix NetScaler, Jenkins CLI, PHP-CGI, GitLab/DevOps, C2 HTTP fingerprints, Reverse HTTP proxy tunnels (`reGeorg`/`Chisel`), Exposed DB/Vault/Registry/SSH/ML (Ray/MLflow/Jupyter)/Observability/ICS/ArgoCD/Portainer/MinIO/Airflow/Nomad |
| **`api_abuse`** | **21** | Auth brute-force, Security scanners (`Nikto`/`SQLMap`/`Nuclei`), Fuzzers (`ffuf`/`Gobuster`/`Feroxbuster`), DAST (`OWASP ZAP`/`Acunetix`/`Nessus`/`Qualys`), Recon path sweeps, GraphQL introspection & batching, BOLA/IDOR enumeration, Password reset floods, JWT `alg: none` & `jku`/`kid` tampering, Expensive endpoint throttling, OAST callbacks, Loopback IP spoofing, Mass Assignment, HTTP Parameter Pollution, gRPC reflection, Query secret leakage, OAuth2 device/token abuse, Swagger external spec, HTTP Method Override |
| **`ai_llm_abuse`** | **16** | Prompt injection, System prompt extraction, Delimiter/tool-call hijacking, RAG document poisoning, Exposed Ollama/local LLM probing, Exposed MCP server `tools/call`, AI model weights theft (`.gguf`/`.safetensors`/`.onnx`), Coding agent sandbox escape, LLM inference rate limit, AI crawlers (`GPTBot`/`ClaudeBot`/`PerplexityBot`), Headless agents (`Playwright`/`Firecrawl`/`Crawl4AI`), Autonomous offensive pentest frameworks (**ARTEX**, ScopeWeaver, AntiFox, PentAGI, HexStrike AI, CyberStrikeAI, CAIRN) |
| **`system_correlated`** | **15** | Webshell + host process anomaly, Command injection + shell telemetry, Script upload + disk write, Internal SSRF + host egress, Admin API + identity change, HTTP exfil + secret read, ARTEX-class tooling + outbound LLM API traffic, Worm lateral HTTP sweep + port scanning, Cloud IMDS headers + IAM anomaly, Reverse tunnel + internal pivot, DB dump download + bulk export, CI/CD webhook + runner execution, ML kernel + GPU compute anomaly, Storage proxy + bulk object reads, Backup DELETE + ransomware telemetry |
| **Total** | **140** | **700 native WAF rules compiled (`140 × 5 platforms`) · 0 exact primitive overlaps** |

<details>
<summary><strong>View example canonical YAML signature</strong> (<code>SCREAM-WEB-001</code>)</summary>

```yaml
id: SCREAM-WEB-001
title: SQL Injection UNION Query Pattern
category: web_owasp
severity: high
status: stable
description: Detects HTTP query or body parameters containing SQL UNION SELECT structural patterns indicative of injection attempts.
taxonomy:
  mitre_tactics:
    - Initial Access
    - Collection
  owasp: Injection
detection:
  logic: any
  conditions:
    - field: query
      operator: regex
      values:
        - "(?i)\\bunion[\\s+]+(?:all[\\s+]+|distinct[\\s+]+)?select\\b"
      transforms:
        - url_decode
        - lowercase
    - field: body
      operator: regex
      values:
        - "(?i)\\bunion[\\s+]+(?:all[\\s+]+|distinct[\\s+]+)?select\\b"
      transforms:
        - url_decode
        - lowercase
waf_recommendation:
  default_action: block
  false_positive_notes: Exclude CMS or documentation endpoints that legitimately submit SQL examples in request bodies.
ai_training:
  intent_label: sql_injection
  detection_rationale: Combining UNION and SELECT keywords in user-supplied HTTP parameters signals potential SQL query manipulation.
  benign_counterexample_note: Technical blog posts or SQL query editors may include these terms legitimately on dedicated endpoints.
```

</details>

---

## Supported WAF Platforms

| Platform | Vendor Key | Native Output Format | Rate Limiting | Generated Ruleset |
| :--- | :--- | :--- | :---: | :--- |
| **AWS WAF v2** | `aws_waf` | `AWS::WAFv2::WebACL::Rules` JSON | `RateBasedStatement` | `dist/waf/aws_waf/scream_aws_waf_ruleset.json` |
| **Azure WAF** *(App Gateway / Front Door)* | `azure_waf` | `customRules` JSON *(native AND/OR split)* | `RateLimitRule` | `dist/waf/azure_waf/scream_azure_waf_ruleset.json` |
| **Imperva Cloud WAF** | `imperva` | Custom Rules JSON + native `filter` syntax | `rate_context` / `rate_threshold` | `dist/waf/imperva/scream_imperva_ruleset.json` |
| **ModSecurity / OWASP CRS** | `modsecurity` | Native `SecRule` `.conf` *(with `chain`)* | Threshold guidance | `dist/waf/modsecurity/scream_modsecurity_ruleset.conf` |
| **Cloudflare WAF** | `cloudflare` | Ruleset Engine JSON + wirefilter `expression` | `ratelimit` block | `dist/waf/cloudflare/scream_cloudflare_ruleset.json` |

---

## Log Scanner & HTML Report

SCREAM scans production logs directly without external infrastructure and generates a **100% self-contained, offline HTML report** (zero CDN dependencies, strict HTML escaping against XSS in logs, light/dark theme, SVG severity donut, UTC chronological timeline, real-time filtering, 1-click CSV export, print/PDF styles, and copy-ready 5-WAF rule tabs per triggered signature).

| Supported Input Format | Examples |
| :--- | :--- |
| **Apache / Nginx CLF & Combined** | Standard web server access logs |
| **JSON / NDJSON / JSONL** | Cloudflare, AWS ALB/WAF, Envoy, Traefik, API Gateways |
| **Microsoft IIS / Azure W3C** | Extended Log Format (`#Fields:` auto-detected) |
| **Key=Value / Syslog** | Reverse proxies & SIEM exports |
| **Archives & Directories** | Plain files, rotated `.gz` logs, or full directories |

> [!TIP]
> Generic fallback signatures (such as generic path traversal) are automatically deduplicated when a more specific CVE or Exploit-DB rule matches the same log entry. Pass `--no-dedup` to inspect raw overlaps, or `--allowlist samples/allowlist.example.yaml` to exempt trusted IPs, URI prefixes, or specific rule IDs.

---

## AI Model Specialization (`JSONL`)

`scream export-jsonl` produces a balanced fine-tuning dataset combining **threat classification**, **5-WAF native rule synthesis**, and **100 benign hard-negative transactions** (`verdict: "benign"`, `recommended_waf_action: "allow"`) so fine-tuned models avoid over-alerting on normal traffic.

- **Formats**: `chat` (`messages: system / user / assistant`) or `instruction` (`instruction / input / output`).
- **Outputs** (`940` records total):
  - `dist/scream_training.jsonl` — Full balanced dataset
  - `dist/scream_training_train.jsonl` & `dist/scream_training_eval.jsonl` — Deterministic split via `--eval-ratio 0.15`

---

## Quality & Benchmark

Measured via `python3 -m scream benchmark` and `python3 -m scream verify-coverage`:

| Metric | Result |
| :--- | :--- |
| **Validated Signatures (Schema + RE2/ReDoS)** | `140 / 140` |
| **Compiled WAF Rules Verified (`140 × 5`)** | `700 / 700` |
| **Exact Primitive Overlaps** | `0` |
| **False Positive Rate (`samples/benign_transactions.jsonl`)** | `0.00%` (`0 / 100` hard negatives · `100.00%` specificity) |
| **Demo Attack Scan (`samples/demo_access.log`)** | `35 findings` across `35 unique signatures` |
| **Scanner Throughput** | `~8,400+ entries/sec` across 140 rules (cached regexes) |
| **Unit Test Suite** | `20 / 20 passing` |

---

## Quick Start

### Prerequisites

- Python **3.10+**
- `PyYAML` and `jsonschema` (`pip install -e .` or `pip install PyYAML jsonschema`)

### Common Commands

```bash
# 1. Validate all YAML signatures (JSON Schema + RE2/ReDoS safety linter)
python3 -m scream validate

# 2. List signatures or filter by family
python3 -m scream list
python3 -m scream list --category ai_llm_abuse

# 3. Preview all 5 native WAF rule proposals for a single signature
python3 -m scream show SCREAM-WEB-001 --waf all

# 4. Build native rulesets for all 5 WAF platforms (dist/waf/)
python3 -m scream build --waf all

# 5. Export the balanced AI training JSONL dataset with deterministic train/eval split
python3 -m scream export-jsonl --format chat --eval-ratio 0.15

# 6. Scan a log file, .gz archive, or directory -> HTML report + optional SIEM JSON
python3 scripts/scan_logs.py /path/to/access.log.gz -o dist/report.html --json-out dist/findings.json --allowlist samples/allowlist.example.yaml
# or via the CLI:
python3 -m scream scan samples/demo_access.log -o dist/scream_report.html --json-out dist/scream_findings.json

# 7. Run false-positive regression, 5-WAF coverage check, and throughput benchmark
python3 -m scream test-fp samples/benign_transactions.jsonl
python3 -m scream verify-coverage
python3 -m scream benchmark

# 8. Scaffold defensive draft signatures from Exploit-DB files_exploits.csv metadata
python3 -m scream import-exploitdb --fetch --types remote --verified-only --limit 50
# or from a local Exploit-DB clone:
python3 -m scream import-exploitdb --csv /path/to/exploitdb/files_exploits.csv --port 443 --limit 50
```

### Run Unit Tests

```bash
python3 -m unittest discover -s tests -v
```

---

## Repository Layout

```text
SCREAM/
├── schemas/
│   └── signature.schema.json         # Strict JSON Schema (Draft 2020-12)
├── signatures/                       # Versioned YAML catalog (140 signatures · 6 families)
│   ├── web_owasp/
│   ├── cve/
│   ├── api_abuse/
│   ├── system_correlated/
│   ├── ai_llm_abuse/
│   └── network_exploits/
├── scream/                           # Core Python package
│   ├── compilers/                    # Native WAF compilers (AWS, Azure, Imperva, ModSecurity, Cloudflare)
│   ├── models.py                     # Canonical dataclasses & YAML loader
│   ├── validator.py                  # JSON Schema + RE2/ReDoS linter
│   ├── scanner.py                    # Multi-format log engine, allowlist, deduplication
│   ├── report.py                     # Standalone HTML report generator
│   ├── dataset.py                    # Balanced AI JSONL exporter (chat / instruction + splits)
│   ├── exploitdb.py                  # Defensive Exploit-DB CSV metadata importer
│   └── cli.py                        # Unified CLI entrypoint (`python3 -m scream`)
├── scripts/
│   └── scan_logs.py                  # Direct log scan -> HTML/JSON report script
├── samples/
│   ├── demo_access.log               # Sample mixed attack log (CLF + JSON)
│   ├── benign_transactions.jsonl     # 100 normal/hard-negative transactions (FP regression)
│   └── allowlist.example.yaml        # Per-environment allowlist template
├── tests/
│   └── test_scream.py                # 20 unit tests covering validation, compilers, scanner & exports
└── dist/                             # Generated WAF rulesets, JSONL datasets, HTML/JSON reports
```

---

## Adding a New Signature

1. Create a YAML file under `signatures/<family>/` matching [schemas/signature.schema.json](schemas/signature.schema.json).
2. Keep all regex patterns **RE2-compatible** (no backreferences, no lookarounds, bounded quantifiers).
3. Run the verification suite before committing:

```bash
python3 -m scream validate && python3 -m scream verify-coverage && python3 -m scream test-fp && python3 -m unittest discover -s tests -v
```

---

## Resources

### Threat Frameworks & Vulnerability Catalogs

- [OWASP Top 10 Web Application Security Risks](https://owasp.org/www-project-top-ten/)
- [OWASP API Security Top 10](https://owasp.org/API-Security/)
- [OWASP Top 10 for LLM & GenAI Applications](https://genai.owasp.org/)
- [MITRE ATT&CK Framework](https://attack.mitre.org/)
- [Exploit-DB Repository (GitLab)](https://gitlab.com/exploit-database/exploitdb)
- [NIST National Vulnerability Database (NVD)](https://nvd.nist.gov/)
- [CISA Known Exploited Vulnerabilities (KEV) Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)

### WAF Documentation & Rule Languages

- [AWS WAF v2 — Rule Statements Reference](https://docs.aws.amazon.com/waf/latest/developerguide/waf-rule-statements-list.html)
- [Azure WAF — Custom Rules Overview](https://learn.microsoft.com/en-us/azure/web-application-firewall/ag/custom-waf-rules-overview)
- [Imperva Cloud WAF — Rule Syntax](https://docs.imperva.com/bundle/cloud-application-security/page/rules/rule-syntax.htm)
- [OWASP Core Rule Set (ModSecurity / CRS)](https://coreruleset.org/)
- [Cloudflare WAF — Ruleset Engine & Rules Language](https://developers.cloudflare.com/ruleset-engine/rules-language/)

### Repository References

- [JSON Schema Specification](schemas/signature.schema.json)
- [Demo Mixed Attack Log](samples/demo_access.log)
- [Benign Hard-Negative Corpus (100 cases)](samples/benign_transactions.jsonl)
- [Per-Environment Allowlist Template](samples/allowlist.example.yaml)

---

## License

Released under the terms of the [LICENSE](LICENSE) file. All signatures and datasets in this repository are strictly intended for **defensive detection, WAF hardening, and security research**.
