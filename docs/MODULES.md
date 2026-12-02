# Module guide

## Frontend (`frontend/js`, loaded in this order)
| File | Responsibility |
|---|---|
| `config.js` | `API_BASE` (override with `?api=`), `DATA_BASE` |
| `util.js` | `$` selector, `esc` (HTML escaping), CVE regex, NVD link helper, `delay` |
| `data.js` | Fetches `/data/*.json`, compiles regexes, builds `INC`, `SC`, `KH`, `CVE_DATA`… |
| `engine.js` | Offline engine: `Engine.analyze` (Threat DNA) and `Engine.chat` |
| `api.js` | Detects the backend, calls `/api/*`, falls back to the offline engine; mode badge |
| `cve.js` | CVE search/detail page, CVE references block in analyzer, intel chart |
| `incident.js` | Incident classifier (`incAnalyze`), report rendering, copy-report, prompt template |
| `app.js` | State, routing, dashboard, analyzer, chat, simulator, profile, knowledge hub, breach check, boot |

All text from users or APIs is HTML-escaped with `esc()` before rendering.

## Backend (`backend/app`)
| File | Responsibility |
|---|---|
| `config.py` | Environment settings (dataclass) |
| `knowledge.py` | Loads and indexes `/data`; CVE search and explanations |
| `engine.py` | `analyze_text` (Threat DNA), `classify_incident`, `rule_based_reply`, harmful-request guard |
| `llm.py` | Provider layer for Anthropic and Gemini, `redact`, grounded prompt builders |
| `integrations/safebrowsing.py` | Google Safe Browsing Lookup API → `flagged / clean / error / not_configured` |
| `integrations/virustotal.py` | Reads an existing VirusTotal URL report (never submits) |
| `integrations/hibp.py` | Pwned Passwords range API; email breach lookup (paid key) |
| `integrations/nvd.py` | Optional live CVE lookup (NVD API 2.0) |
| `services.py` | Orchestrates everything; the only place with business logic |
| `db.py` | SQLite event log and `/api/stats` aggregates |
| `ratelimit.py` | In-memory sliding-window limiter |
| `schemas.py` | Pydantic request models |
| `main.py` | FastAPI app, CORS, security headers, static files |

## Feature → module map
| Feature | Frontend | Backend |
|---|---|---|
| Cyber Threat DNA | `engine.js`, `app.js` | `engine.analyze_text` |
| Why Should I Care / Explain Simply | `app.js` | fields `care`, `simple` in the analysis result |
| Incident Analyst | `incident.js` | `engine.classify_incident`, `incidents.json` |
| Incident Response Assistant (chat) | `engine.js` | `engine.rule_based_reply` |
| Scam Simulator / Risk Profile | `app.js` | none (client-side state) |
| CVE Database | `cve.js` | `knowledge.search_cves`, `/api/cve/*` |
| Breach check | `app.js` | `integrations/hibp.py` |
