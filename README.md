# CYBERGUARD AI

**Your personal AI cybersecurity co-pilot.** Paste a suspicious message, URL or incident description and get a plain-language threat analysis, a risk score, and an actionable response, instead of generic cybersecurity chat.

> College mini project. The analysis engine is rule-based and transparent by design; an LLM and external reputation services are optional add-ons. See [Limitations](#limitations).

![Dashboard](docs/img/dashboard.png)

## What it does

| Feature | What you get |
|---|---|
| **Threat Analyzer + Cyber Threat DNA** | Risk score (0-100), level SAFE → CRITICAL, indicators found, attack technique, do/don't lists, "Why should I care?" and "Explain Simply" |
| **Incident Analyst** | NIST SP 800-61 style report (ransomware, DDoS, phishing, malware, account takeover, data leak, remote-support scam, blue screen) with evidence, confidence and per-phase response |
| **AI Assistant** | Chat with quick prompts; refuses attack-building requests; incident-response checklists; CVE questions grounded in the dataset |
| **Scam Scenario Simulator** | 10 "What would you do?" scenarios that update your score |
| **Personal Cyber Risk Profile** | Seven-category safety score, strongest/weakest area, recommendations, password breach check (k-anonymity) |
| **CVE Database** | 600 CVE records searchable by keyword and category, with beginner explanations and NVD links |
| **Knowledge Hub** | 18 topics (phishing … AI security, adversarial ML, deepfakes) in a 5-part format |
| **Threat Intelligence** | Clearly labelled placeholder panels. No invented news. |

| Threat Analyzer | Incident Analyst |
|---|---|
| ![Analyzer](docs/img/threat-analyzer.png) | ![Incident](docs/img/incident-analyst.png) |

## Quick start

You need Python 3.10 or newer. No Node.js or build step is needed.

**Option A: frontend only (demo mode, no install).** Runs on the in-browser engine.
```bash
python -m http.server 8080          # run from the repo root
# open http://localhost:8080/frontend/
```

**Option B: with the FastAPI backend (recommended).**
```bash
cd backend
python -m venv .venv && source .venv/bin/activate     # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env                                   # optional: add API keys
uvicorn app.main:app --reload --port 8000
# open http://localhost:8000  (API docs at /docs)
```
The page shows a **Backend connected** badge (bottom right) when it reaches the API, and **Demo mode** otherwise.

**Option C: single file.** Open `dist/cyberguard-standalone.html` directly (no server needed; demo mode). Rebuild it after editing the frontend or `/data` with `python tools/build_standalone.py`.

**Option D: Docker** (untested here): `docker compose up --build`

Full instructions, troubleshooting and the API-key guide: [docs/SETUP.md](docs/SETUP.md), [docs/INTEGRATIONS.md](docs/INTEGRATIONS.md).

## Project structure

```
cyberguard-ai/
├── frontend/                 # static site (no build step)
│   ├── index.html
│   ├── css/styles.css
│   └── js/                   # config, util, data loader, engine (offline), api client, cve, incident, app
├── backend/
│   ├── app/
│   │   ├── main.py           # FastAPI routes (thin)
│   │   ├── services.py       # business logic (framework-free)
│   │   ├── engine.py         # Threat DNA, incident classifier, assistant rules
│   │   ├── knowledge.py      # loads /data
│   │   ├── llm.py            # Anthropic / Gemini layer, redaction, grounded prompts
│   │   ├── db.py             # SQLite usage stats (hashes only by default)
│   │   ├── ratelimit.py
│   │   └── integrations/     # virustotal, safebrowsing, hibp, nvd
│   ├── tests/                # pytest
│   ├── requirements*.txt
│   └── .env.example
├── data/                     # shared knowledge base (frontend AND backend read these)
│   ├── rules.json  incidents.json  scenarios.json  knowledge.json
│   ├── cve_categories.json  real_cve_data.json
├── tools/build_standalone.py # builds dist/cyberguard-standalone.html (one self-contained file)
├── dist/cyberguard-standalone.html
└── docs/                     # SETUP, ARCHITECTURE, MODULES, API, INTEGRATIONS, ROADMAP
```

## How it works (60 seconds)

1. The UI sends text to `/api/analyze` (or runs the same logic offline).
2. The **rule engine** matches named indicators (urgency, credential request, link, impersonation…). The score is the sum of their weights, so every number is explainable.
3. If configured, URLs are checked against **Google Safe Browsing** and **VirusTotal**. Only a provider's flag counts as evidence of a malicious URL.
4. If an **LLM** is configured, it rewrites the result in plain language from the supplied context only (no new facts, no invented CVE IDs).
5. Incident descriptions are matched to playbooks that follow the **NIST SP 800-61** lifecycle.

Details: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) · module-by-module: [docs/MODULES.md](docs/MODULES.md).

## Safety and privacy by design

- Defensive only. Requests to build malware, phishing kits, etc. are refused.
- Never labels a URL malicious from guessing; reports "No flag" ≠ safe.
- CVE answers come only from the loaded dataset (or NVD when enabled). Unknown IDs get "not in dataset", never a guess.
- Password checks hash in the browser and send only 5 hash characters (k-anonymity).
- Text sent to an LLM is truncated, wrapped as untrusted input, and has emails and long numbers masked.
- Database stores a SHA-256 hash of inputs, not the text, unless you opt in.

## Tests

```bash
cd backend
pip install -r requirements-dev.txt
pytest -q
```
Covers the engine, knowledge base integrity (every playbook complete), integrations (HTTP mocked), LLM request shapes, services and the rate limiter. Route tests (`test_api.py`) run when FastAPI and httpx are installed.

## Limitations

- The analyzer is **keyword/pattern based**. It will miss novel wording and can false-alarm. Treat results as guidance and confirm with logs or a professional.
- CVE data is a 600-record historical sample (ID and description only, no scores or dates). The keyword categories are not an official taxonomy.
- Threat Intelligence panels are placeholders until you connect a feed (e.g. CISA KEV).
- The Docker files and the FastAPI route layer were written to the documented API but not run in the authoring environment; the service layer behind them is covered by tests and the frontend was verified against it.
- The 2022-23 AI-security report that inspired some content is a dated snapshot.

## Roadmap

See [docs/ROADMAP.md](docs/ROADMAP.md).

## Credits

- CVE sample data: National Vulnerability Database records (supplied dataset).
- Incident structure: NIST SP 800-61. References: MITRE ATT&CK, CISA KEV, CERT-In.
- Inspired by the Kaggle notebooks *Google Gemini AI Cyber Security Analyst* (CRSK) and *Swords and Shields: State of Cybersecurity AI in 2022-2023* (George Vyshnya).
- Breach data: Have I Been Pwned (Troy Hunt). Reputation: VirusTotal, Google Safe Browsing.

Licensed under the MIT License.
