# Setup and running locally

## Requirements
- Python 3.10+ (tested on 3.13 for the core and tests)
- A modern browser
- Optional: API keys (see [INTEGRATIONS.md](INTEGRATIONS.md))

## 1. Frontend only (demo mode)
Browsers block `fetch()` on `file://`, so serve the folder over http. Run from the **repo root** (so `/data/` is reachable):
```bash
python -m http.server 8080
```
Open `http://localhost:8080/frontend/`. The badge shows **Demo mode (offline)**: all analysis runs in the browser.

## 2. Full stack with FastAPI
```bash
cd backend
python -m venv .venv
source .venv/bin/activate            # Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -r requirements.txt
cp .env.example .env                 # edit as needed (all keys optional)
uvicorn app.main:app --reload --port 8000
```
- App: `http://localhost:8000`
- Interactive API docs: `http://localhost:8000/docs`
- Health: `http://localhost:8000/api/health`

If you host the frontend separately (e.g. GitHub Pages), set `CORS_ORIGINS` in `.env` to that origin and open the page with `?api=https://your-backend.example`.

## 3. Environment variables
| Variable | Default | Purpose |
|---|---|---|
| `SERVE_FRONTEND` | `true` | Serve `/frontend` and `/data` from FastAPI |
| `CORS_ORIGINS` | localhost:8080 | Allowed origins when the frontend is hosted elsewhere |
| `RATE_LIMIT_PER_MIN` | `60` | Per-IP limit (in memory); `0` disables |
| `MAX_INPUT_CHARS` | `4000` | Reject longer inputs |
| `DB_PATH` | `backend/cyberguard.db` | SQLite file |
| `STORE_INPUTS` | `false` | Keep raw inputs (default stores only a hash) |
| `LLM_PROVIDER` | `none` | `none`, `anthropic` or `gemini` |
| `LLM_MODEL` | provider default | Set to a model your account can use |
| `ANTHROPIC_API_KEY` / `GEMINI_API_KEY` | empty | LLM credentials |
| `VIRUSTOTAL_API_KEY` | empty | URL reputation |
| `GOOGLE_SAFE_BROWSING_KEY` | empty | URL reputation |
| `HIBP_API_KEY` | empty | Email breach lookups (paid) |
| `NVD_LOOKUP` / `NVD_API_KEY` | `false` / empty | Live lookup of CVEs not in the dataset |

## 4. Run the tests
```bash
cd backend
pip install -r requirements-dev.txt
pytest -q
```

## 5. Docker (optional, untested here)
```bash
docker compose up --build            # then open http://localhost:8000
```

## Troubleshooting
| Symptom | Cause / fix |
|---|---|
| "Could not start CYBERGUARD AI … data" | You opened the file directly or ran the server inside `frontend/`. Serve from the repo root (option 1) or use the backend. |
| Badge says "Demo mode" although the backend runs | The page can't reach `/api/health`. Open it from the backend URL, or add `?api=http://localhost:8000` and check `CORS_ORIGINS`. |
| Password check says "browser needs https or localhost" | `crypto.subtle` is only available on secure contexts. Use `localhost` or https. |
| `429 Too many requests` | Raise `RATE_LIMIT_PER_MIN`. |
| URL reputation shows "Not configured" | Add `VIRUSTOTAL_API_KEY` / `GOOGLE_SAFE_BROWSING_KEY` and restart. |
| `ModuleNotFoundError: app` | Run `uvicorn` from inside the `backend/` folder. |
