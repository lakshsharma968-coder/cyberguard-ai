# API reference

Base URL: `http://localhost:8000`. Interactive docs: `/docs`. All bodies are JSON. Input limit: `MAX_INPUT_CHARS` (default 4000). Rate limit: `RATE_LIMIT_PER_MIN` per IP on write/lookup endpoints.

| Method & path | Body / params | Returns |
|---|---|---|
| `GET /api/health` | | `{status, version, capabilities{llm, virustotal, safe_browsing, hibp, nvd_live, cve_records}}` |
| `POST /api/analyze` | `{text, type?}` (`type`: Message, URL, Email, Scenario) | Analysis (below) |
| `POST /api/incident` | `{text}` | `{top:{id,n,conf,hits}\|null, others:[…], ai_summary}` |
| `POST /api/chat` | `{message}` | `{reply, source: "rules"\|"llm"}` |
| `POST /api/url-check` | `{url}` | `{url, safe_browsing, virustotal}` |
| `GET /api/cve/search` | `q, category, limit(≤100), offset` | `{total, items[{id,text,cats,year}]}` |
| `GET /api/cve/{id}` | | CVE record + `explain`; 404 if not found; 400 if malformed |
| `GET /api/breach/password-range/{prefix}` | 5 hex chars | text/plain `SUFFIX:COUNT` lines (HIBP range) |
| `POST /api/breach/email` | `{email}` | `{status: found\|clean\|not_configured\|error, breaches[]}` |
| `GET /api/stats` | | usage counts (no raw inputs) |

## Analysis object (`/api/analyze`)
```json
{
  "score": 91, "level": "CRITICAL", "type": "Phishing",
  "hits": ["Urgency language", "Credential / OTP request", "Link present", "..."],
  "dna": {"Threat Type": "Phishing", "Urgency Manipulation": "High", "...": "..."},
  "technique": "Social Engineering + Credential Phishing",
  "dont": ["..."], "does": ["..."], "next": ["..."], "tips": ["..."],
  "care": "If you enter your password on such a page, ...",
  "simple": "Someone is trying to trick you into ...",
  "url_checks": [{"url": "http://…", "safe_browsing": {"status": "not_configured"}, "virustotal": {"status": "unknown"}}],
  "ai_summary": null,
  "source": "backend"
}
```
URL check `status` values: `flagged`, `clean`, `unknown`, `not_configured`, `error`. `clean` means "not flagged", never "safe".

## Examples
```bash
curl -s localhost:8000/api/health
curl -s -X POST localhost:8000/api/analyze -H 'Content-Type: application/json' \
  -d '{"text":"Your SBI account will be blocked today. Click this link to verify your KYC."}'
curl -s -X POST localhost:8000/api/incident -H 'Content-Type: application/json' \
  -d '{"text":"A web server is unresponsive and its network traffic is very high"}'
curl -s "localhost:8000/api/cve/search?q=sendmail&limit=3"
```

## Errors
`400` invalid input (empty/too long/bad id) · `404` unknown CVE · `422` schema error · `429` rate limited · `502` upstream service unavailable.
