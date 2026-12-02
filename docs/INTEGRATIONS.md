# Integrations and future API work

All integrations are optional and read their keys from `backend/.env`. Without a key the matching check reports `not_configured`. Always check each provider's current terms, quotas and licensing before relying on it (several free tiers are limited to non-commercial use).

## LLM (Anthropic or Google Gemini)
```env
LLM_PROVIDER=anthropic        # or gemini
ANTHROPIC_API_KEY=...         # or GEMINI_API_KEY=...
LLM_MODEL=<a model available to your account>
```
What changes: analyzer and incident results gain an **AI summary** block, and chat answers are rewritten from grounded context. Prompts and safeguards live in `backend/app/llm.py`. To add another provider, add a `_provider` method and a branch in `LLM.complete`.

## VirusTotal (URL reputation)
1. Create a free account and copy your API key.
2. Set `VIRUSTOTAL_API_KEY`.
The backend calls `GET /api/v3/urls/{id}` (id = URL-safe base64 without padding) and reads the last analysis stats. It never submits URLs. A URL VirusTotal has not seen returns `unknown`. Free tiers have low rate limits.

## Google Safe Browsing
1. In Google Cloud, create a project and enable the *Safe Browsing API*.
2. Create an API key and set `GOOGLE_SAFE_BROWSING_KEY`.
The backend uses the v4 `threatMatches:find` endpoint for malware, social engineering, unwanted software and harmful apps.

## Have I Been Pwned
- **Passwords:** free, no key. The browser sends a 5-character SHA-1 prefix to `/api/breach/password-range/{prefix}`, and matching happens in the browser.
- **Email breaches:** needs a paid HIBP key (`HIBP_API_KEY`). The email row in the UI appears only when the backend reports the key as configured.

## NVD (live CVE lookup)
Set `NVD_LOOKUP=true` (and optionally `NVD_API_KEY`). `GET /api/cve/{id}` then falls back to NVD for IDs not in the local dataset and returns the description and CVSS score when available.

## Ideas for further integration
| Feature | How |
|---|---|
| CISA Known Exploited Vulnerabilities feed for the Threat Intelligence page | Add `integrations/kev.py` (download the catalog JSON, cache it), expose `/api/intel/kev`, render in `intelInit()` |
| Persisting the Risk Profile per user | Add auth + a `profiles` table in `db.py` (or MongoDB/MySQL by re-implementing `EventStore`) |
| Larger CVE dataset | Replace `data/real_cve_data.json`; the page and tests adapt (update the counts in `tests/test_knowledge.py`) |
| File/attachment scanning | VirusTotal file hash lookup (hash locally, send only the hash) |
