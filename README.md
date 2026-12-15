# SCREAM

**Signature Correlation & Real-time Event Alerting Module**

SCREAM is a **Detection-as-Code** catalog of normalized YAML attack detection signatures, paired with a validation CLI, a native multi-WAF rule compiler, a **log scanner with a professional self-contained HTML report**, a false-positive regression suite, and a **JSONL exporter** for specializing AI models on threat detection and WAF rule synthesis.

## Coverage

- **6 signature families (120 signatures)**:
  - `web_owasp`: SQLi (UNION & blind time-based), XSS, Path Traversal, SSRF, NoSQLi, SSTI, XXE, Prototype Pollution, CRLF, Sensitive File Exposure, Deserialization (Java/PHP/Python Pickle/YAML), LDAP Injection, Open Redirect, HTTP Request Smuggling, Host Header Cache Poisoning, XPath Injection, PHP Stream Wrappers / RFI, SSI/ESI Injection, Dangerous WebDAV/TRACE Methods, Suspicious CORS Origin, CSV Formula Injection, SAML XML Wrapping, SpEL Injection, WebSocket CSWSH
  - `cve`: JNDI lookup, ClassLoader binding, Spring Boot Actuator, OGNL, Proxy/Middleware Header Bypass, CMS XML-RPC & Edge probing, MOVEit Transfer ISAPI, Apache Struts Content-Type OGNL, Exchange ProxyShell/ProxyLogon, F5 BIG-IP iControl REST, Confluence setup bypass, Kubernetes Kubelet/etcd, Cisco IOS XE Web UI, VMware vCenter, Grafana plugin traversal, Jira exposed admin/user APIs, Pulse/Ivanti SSL VPN traversal, Drupalgeddon render arrays, ActiveMQ/Jolokia, FortiOS CMDB admin bypass, GeoServer WFS, TeamCity auth bypass, Apache OFBiz, Ingress-NGINX admission, SharePoint ToolPane
  - `api_abuse`: Auth brute-force, Automated scanners (Nikto/SQLMap/Nuclei), Directory fuzzers (ffuf/Gobuster/Feroxbuster), DAST scanners (OWASP ZAP/Acunetix/Nessus/Qualys), Recon path sweeps, GraphQL introspection & query batching, BOLA/IDOR enumeration, Password reset floods, JWT `alg: none` & JKU/KID tampering, Expensive endpoint rate limiting, OAST callback domains, Loopback IP spoofing headers, Mass assignment tampering, HTTP Parameter Pollution, gRPC reflection enumeration, Query credential leakage
  - `system_correlated`: Webshell + host execution, Command injection + host telemetry, Suspicious upload + disk write, Internal SSRF + host egress, Admin API + identity change, HTTP tunneling + sensitive file read, Agentic offensive frameworks (ARTEX-class) correlated with outbound LLM API traffic, Network worm lateral HTTP sweep correlated with host port scanning, Cloud IMDS token headers correlated with IAM anomalies, Web-proxy tunnel pivot correlated with internal port traffic, Database dump download correlated with bulk DB export, CI/CD webhook injection + runner execution, ML/Jupyter kernel execution + GPU compute anomaly
  - `ai_llm_abuse`: Prompt injection, System prompt extraction, Delimiter/tool-call hijacking, RAG document poisoning, Exposed Ollama/local LLM probing, Exposed MCP server tool probing, LLM inference rate limiting, AI crawler bots (`GPTBot`, `ClaudeBot`, `PerplexityBot`, etc.), Headless browser & AI agent recon (`HeadlessChrome`, `Playwright`, `Firecrawl`, `Crawl4AI`, etc.), Autonomous AI manifest probing (`/llms.txt`, `/mcp`, `/openapi.json`), Agentic offensive pentest frameworks (**ARTEX**, ScopeWeaver, AntiFox, PentAGI, HexStrike AI, CyberStrikeAI, CAIRN: fingerprints, high-speed worker bursts, exposed consoles, and API mutation loops)
  - `network_exploits`: Defensive detections modeled after **Exploit-DB** remote/network vulnerabilities, network worms & C2/tunneling (Apache path traversal, Shellshock CGI, Tomcat Manager, WebLogic console, Citrix NetScaler, IoT/Router HNAP, Jenkins CLI, Edge/VPN gateways, PHP-CGI, GitLab/DevOps, Mirai-class IoT worms, Cloud/Container Docker/K8s/YARN worms, Legacy Code Red/Nimda worms, Exposed DB/Elasticsearch/Solr/Vault/Registry/SSH-key/ML-infra/Observability/ICS sweeps, Remote HTTP stager download commands, C2 HTTP fingerprints, Reverse HTTP proxy tunnels, Web RDP/VNC/SSH gateways, SAP NetWeaver ERP) + metadata importer from `files_exploits.csv`
- **5 supported WAF platforms (native output)**:
  - **AWS WAF v2** (JSON `Rules`)
  - **Azure WAF** (Application Gateway / Front Door `customRules` JSON)
  - **Imperva Cloud WAF** (JSON + native `filter` expressions)
  - **ModSecurity / OWASP CRS** (`SecRule` `.conf`)
  - **Cloudflare WAF** (Ruleset JSON + wirefilter expressions)
- **Log Scanner & Standalone HTML Report**:
  - Automatic multi-format log parsing: Apache/Nginx Combined & Common Log Format (CLF), JSON/NDJSON (Cloudflare, ALB, Envoy, API gateways), and `key=value` / syslog, across plain files, `.gz` archives, or entire log directories.
  - Pre-compiled regex caching, normalization transforms (`url_decode`, `html_entity_decode`, `lowercase`), sliding-window rate-limit tracking, and optional `--json-out` export for SIEM/SOAR ingestion.
  - Self-contained HTML report (zero external CDN dependencies, strict HTML escaping, light/dark theme, SVG charts, real-time filtering, copy-ready 5-WAF rule proposals, print/PDF-ready).
- **AI Training Dataset Export (`JSONL`)**:
  - `chat` format (`messages: system / user / assistant`) or `instruction` format (`instruction / input / output`).
  - Balances positive attack/WAF synthesis tasks with **100 benign hard-negative classification records** to minimize AI model false positives, with optional deterministic `train`/`eval` splitting (`--eval-ratio`).
- **False-Positive & WAF Safety Gates**:
  - Built-in RE2/WAF regex linter rejecting backreferences, lookarounds, and catastrophic ReDoS patterns (ensuring compatibility across AWS WAF v2, Cloudflare, Azure WAF, Imperva, and ModSecurity).
  - Automated false-positive regression command (`test-fp`), quality/throughput benchmark (`benchmark`), and per-environment `--allowlist` support.

## Project Structure

```text
SCREAM/
├── schemas/signature.schema.json   # Strict JSON Schema validator
├── signatures/                     # Versioned YAML catalog (6 families, 120 signatures)
├── scream/                         # Python engine (models, validator, 5 WAF compilers, scanner, HTML report, JSONL exporter, Exploit-DB importer, CLI)
├── scripts/scan_logs.py            # Standalone log scan -> HTML/JSON report script
├── samples/
│   ├── demo_access.log             # Mixed CLF + JSON sample log file
│   ├── benign_transactions.jsonl   # 100 normal web/network hard-negative transactions for FP testing
│   └── allowlist.example.yaml      # Example per-environment allowlist for FP suppression
├── tests/                          # Unit test suite
└── dist/                           # Generated outputs (WAF rulesets, AI JSONL dataset, HTML report)
```

## Quick Start

```bash
# 1. Validate all YAML signatures
python3 -m scream validate

# 2. List catalog signatures (optionally filter by family)
python3 -m scream list
python3 -m scream list --category ai_llm_abuse

# 3. Inspect native WAF rules for a single signature
python3 -m scream show SCREAM-WEB-001 --waf all

# 4. Compile native rulesets for all 5 WAF platforms (into dist/waf/)
python3 -m scream build --waf all

# 5. Export the balanced AI specialization JSONL dataset (with benign hard negatives & train/eval split)
python3 -m scream export-jsonl --format chat --eval-ratio 0.15

# 6. Scan a log file, .gz archive, or directory and generate HTML (+ optional JSON) report
python3 scripts/scan_logs.py /path/to/access.log.gz -o dist/report.html --json-out dist/findings.json --allowlist samples/allowlist.example.yaml
# or via the integrated CLI:
python3 -m scream scan samples/demo_access.log -o dist/scream_report.html

# 7. Run false-positive regression tests and quality/throughput benchmark
python3 -m scream test-fp samples/benign_transactions.jsonl
python3 -m scream benchmark

# 8. Scaffold defensive draft signatures from Exploit-DB files_exploits.csv metadata
python3 -m scream import-exploitdb --fetch --types remote --verified-only --limit 50
# or from a local Exploit-DB clone:
python3 -m scream import-exploitdb --csv /path/to/exploitdb/files_exploits.csv --port 443 --limit 50
```

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```
