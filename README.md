# SCREAM

**Signature Correlation & Real-time Event Alerting Module**

SCREAM est une base **Detection-as-Code** de signatures d'attaques normalisées en YAML, accompagnée d'un moteur CLI de validation, d'un compilateur multi-WAF au format natif et d'un exporteur **JSONL** pour spécialiser des modèles IA sur la détection et la génération de règles WAF.

## Périmètre couvert

- **WAF supportés (format natif)** :
  - **AWS WAF v2** (JSON `Rules`)
  - **Azure WAF** (Application Gateway / Front Door `customRules` JSON)
  - **Imperva Cloud WAF** (JSON + expressions `filter`)
  - **ModSecurity / OWASP CRS** (`SecRule` `.conf`)
  - **Cloudflare WAF** (Ruleset JSON + expressions wirefilter)
- **Catégories de signatures** :
  - `web_owasp` : SQLi, XSS, Path Traversal, SSRF
  - `cve` : patterns de vulnérabilités critiques (JNDI lookup, ClassLoader binding)
  - `api_abuse` : brute-force d'authentification (rate limiting), scanners automatisés
  - `system_correlated` : requêtes HTTP suspectes corrélées à des signaux hôte/système
- **Export IA (`JSONL`)** :
  - Format `chat` (`messages: system / user / assistant`) ou `instruction` (`instruction / input / output`)
  - Deux types de tâches par signature : classification défensive (`detection_classification`) et traduction multi-WAF (`waf_rule_synthesis`).

## Structure du projet

```text
SCREAM/
├── schemas/signature.schema.json   # Schéma JSON de validation stricte
├── signatures/                     # Catalogue YAML versionné par catégorie
│   ├── web_owasp/
│   ├── cve/
│   ├── api_abuse/
│   └── system_correlated/
├── scream/                         # Moteur Python (modèles, validateur, 5 compilateurs, export JSONL, CLI)
├── tests/                          # Tests unitaires
└── dist/                           # Artefacts générés (règles WAF + dataset JSONL)
```

## Utilisation rapide

```bash
# 1. Valider toutes les signatures YAML
python3 -m scream validate

# 2. Lister le catalogue
python3 -m scream list

# 3. Afficher les propositions WAF pour une signature précise
python3 -m scream show SCREAM-WEB-001 --waf all

# 4. Compiler les règles natives pour les 5 WAF (dans dist/waf/)
python3 -m scream build --waf all

# 5. Générer le dataset JSONL pour l'apprentissage IA (dans dist/scream_training.jsonl)
python3 -m scream export-jsonl --format chat
```

## Exécuter les tests

```bash
python3 -m unittest discover -s tests -v
```
