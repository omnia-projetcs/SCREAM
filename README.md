# SCREAM

**Signature Correlation & Real-time Event Alerting Module**

SCREAM est une base **Detection-as-Code** de signatures d'attaques normalisées en YAML, accompagnée d'un moteur CLI de validation, d'un compilateur multi-WAF au format natif, d'un **scanner de fichiers de logs avec rapport HTML professionnel**, et d'un exporteur **JSONL** pour spécialiser des modèles IA sur la détection.

## Périmètre couvert

- **5 familles de signatures (33 signatures)** :
  - `web_owasp` : SQLi, XSS, Path Traversal, SSRF, NoSQLi, SSTI, XXE, Prototype Pollution, CRLF, Exposition de fichiers sensibles, Désérialisation
  - `cve` : JNDI lookup, ClassLoader binding, Spring Boot Actuator, OGNL, Proxy/Middleware Header Bypass, CMS XML-RPC & Edge probing
  - `api_abuse` : Brute-force auth, Scanners automatisés, GraphQL Introspection, Énumération BOLA/IDOR, Password Reset Flood, JWT `alg: none`, DoS endpoints coûteux
  - `system_correlated` : Webshell + exécution hôte, Command injection + télémétrie processus, Upload suspect + écriture disque, SSRF interne + trafic sortant, Admin API + changement d'identité, Tunneling HTTP + lecture fichier sensible
  - `ai_llm_abuse` : Prompt Injection, Extraction de prompt système, Rate-limit inférence LLM
- **5 WAF supportés (format natif)** :
  - **AWS WAF v2** (JSON `Rules`)
  - **Azure WAF** (Application Gateway / Front Door `customRules` JSON)
  - **Imperva Cloud WAF** (JSON + expressions `filter`)
  - **ModSecurity / OWASP CRS** (`SecRule` `.conf`)
  - **Cloudflare WAF** (Ruleset JSON + expressions wirefilter)
- **Analyse de logs & Rapport HTML autonome** :
  - Support multi-format automatique : Apache/Nginx Combined & Common Log Format (CLF), JSON/NDJSON (Cloudflare, ALB, Envoy, API gateways), et `key=value` / syslog.
  - Évaluation des transformations (`url_decode`, `html_entity_decode`, `lowercase`) et fenêtres glissantes de rate-limiting.
  - Rapport HTML autonome (zéro dépendance externe, mode clair/sombre, graphiques SVG, filtres temps réel, propositions de règles WAF prêtes à copier, imprimable en PDF).
- **Export IA (`JSONL`)** :
  - Format `chat` (`messages: system / user / assistant`) ou `instruction` (`instruction / input / output`).

## Structure du projet

```text
SCREAM/
├── schemas/signature.schema.json   # Schéma JSON de validation stricte
├── signatures/                     # Catalogue YAML (5 familles, 33 signatures)
├── scream/                         # Moteur Python (modèles, validateur, 5 compilateurs, scanner, rapport HTML, export JSONL, CLI)
├── scripts/scan_logs.py            # Script direct d'analyse de logs -> rapport HTML
├── samples/demo_access.log         # Fichier de log de démonstration (CLF + JSON)
├── tests/                          # Tests unitaires
└── dist/                           # Artefacts générés (règles WAF, dataset JSONL, rapport HTML)
```

## Utilisation rapide

```bash
# 1. Valider toutes les signatures YAML
python3 -m scream validate

# 2. Lister le catalogue (ou filtrer par famille)
python3 -m scream list
python3 -m scream list --category ai_llm_abuse

# 3. Compiler les règles natives pour les 5 WAF (dans dist/waf/)
python3 -m scream build --waf all

# 4. Générer le dataset JSONL pour l'apprentissage IA (dans dist/scream_training.jsonl)
python3 -m scream export-jsonl --format chat

# 5. Analyser un fichier de log et générer le rapport HTML pro
python3 scripts/scan_logs.py /chemin/vers/access.log -o dist/rapport.html
# ou via le CLI intégré :
python3 -m scream scan samples/demo_access.log -o dist/scream_report.html
```

## Exécuter les tests

```bash
python3 -m unittest discover -s tests -v
```
