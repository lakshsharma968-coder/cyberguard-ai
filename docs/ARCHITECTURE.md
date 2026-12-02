# Architecture

```mermaid
flowchart LR
    U[User] --> FE[Frontend<br/>HTML/CSS/JS]
    FE -- "/api/*" --> API[FastAPI routes<br/>main.py]
    FE -. "offline fallback" .-> LOCAL[In-browser engine]
    API --> SVC[Services<br/>services.py]
    SVC --> ENG[Rule engine<br/>engine.py]
    SVC --> KB[(Knowledge base<br/>/data/*.json)]
    SVC --> LLM[LLM layer<br/>Anthropic / Gemini]
    SVC --> INT[Integrations<br/>VirusTotal · Safe Browsing · HIBP · NVD]
    SVC --> DB[(SQLite<br/>usage stats)]
    FE --> KB
    LOCAL --> KB
```

## Design decisions

**One knowledge base, two runtimes.** Rules, incident playbooks, scenarios, topics and CVE data live in `/data/*.json`. The browser (offline mode) and the Python backend read the same files, so content and scoring cannot drift apart. A cross-check of 16 sample inputs (7 scam texts, 9 incident descriptions) gave identical results in both engines. This check also exposed and fixed a bug in the original JS engine.

**Explainable by construction.** The score is the sum of weights of named indicators, so every result can show *why*. This directly addresses the transparency and over-reliance risks described in the AI-in-cybersecurity literature the project draws on.

**The LLM is an add-on, not the brain.** It never decides the risk score. It (1) restates an existing analysis in plain language and (2) improves chat answers. Prompts:
- supply only the analysis and dataset facts as `<context>`,
- wrap the user's text in `<user_input>` and tell the model to treat it as untrusted data,
- forbid invented CVE IDs, attacker names or statistics,
- forbid calling a URL malicious unless a reputation result says so.
Refusals and CVE-fact answers bypass the LLM entirely. If the LLM fails, the rule-based result is returned.

**Thin routes, testable services.** `main.py` only maps HTTP to `services.py`; all logic is plain Python tested without a web framework.

**Privacy.** Passwords are hashed client-side (only a 5-char prefix leaves the browser). The DB stores hashes. Text sent to an LLM is redacted (emails, long numbers). VirusTotal is only *read*, never used to submit URLs.

**Graceful degradation.** No keys → each integration returns `not_configured`; no backend → the UI uses the offline engine and shows "Demo mode".

## Request flow: `POST /api/analyze`
1. Validate length and non-empty text.
2. Rule engine → score, level, type, indicators, advice.
3. Extract up to 3 URLs → Safe Browsing and VirusTotal (if keys exist).
4. If an LLM is enabled → `ai_summary` (failure ignored).
5. Log hash and metadata to SQLite.
6. Return JSON (same shape the offline engine produces, plus `url_checks`, `ai_summary`).

## Data model (`/data`)
| File | Contents |
|---|---|
| `rules.json` | Scam indicator regexes with weights and keys |
| `incidents.json` | 8 incident playbooks (patterns, summary, vectors, NIST phases, prevention, references) |
| `scenarios.json` | 10 simulator scenarios + 7 score categories |
| `knowledge.json` | 18 Knowledge Hub topics |
| `cve_categories.json` | Keyword categories for CVE text (not an official taxonomy) |
| `real_cve_data.json` | 600 CVE records (`id`, `text`) |

Regexes are stored as source strings and compile in both JavaScript and Python (`i` flag).
