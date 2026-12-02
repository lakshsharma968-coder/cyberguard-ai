"""FastAPI entrypoint.  Run from the backend/ folder:  uvicorn app.main:app --reload --port 8000"""
from __future__ import annotations

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import PlainTextResponse
from fastapi.staticfiles import StaticFiles
import requests

from .config import Settings, load_settings
from .ratelimit import RateLimiter
from .schemas import AnalyzeIn, ChatIn, EmailIn, IncidentIn, UrlIn
from .services import VERSION, Services


def create_app(settings: Settings | None = None, services: Services | None = None) -> FastAPI:
    s = settings or load_settings()
    svc = services or Services(s)
    limiter = RateLimiter(s.rate_limit_per_min)

    app = FastAPI(title="CYBERGUARD AI API", version=VERSION, description="Defensive cybersecurity assistant backend.")
    app.add_middleware(CORSMiddleware, allow_origins=s.cors_origins, allow_methods=["GET", "POST"], allow_headers=["Content-Type"])

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        resp = await call_next(request)
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("Referrer-Policy", "no-referrer")
        return resp

    def rate_limit(request: Request) -> None:
        host = request.client.host if request.client else "unknown"
        if not limiter.allow(host):
            raise HTTPException(429, "Too many requests. Please slow down.")

    def guard(fn, *a, **kw):
        """Map service-layer errors to HTTP errors."""
        try:
            return fn(*a, **kw)
        except ValueError as e:
            raise HTTPException(400, str(e))
        except requests.RequestException:
            raise HTTPException(502, "Upstream service unavailable")

    # ---- routes (sync handlers run in FastAPI's threadpool) ----
    @app.get("/api/health")
    def health():
        return svc.health()

    @app.post("/api/analyze", dependencies=[Depends(rate_limit)])
    def analyze(body: AnalyzeIn):
        return guard(svc.analyze, body.text, body.type)

    @app.post("/api/incident", dependencies=[Depends(rate_limit)])
    def incident(body: IncidentIn):
        return guard(svc.incident, body.text)

    @app.post("/api/chat", dependencies=[Depends(rate_limit)])
    def chat(body: ChatIn):
        return guard(svc.chat, body.message)

    @app.post("/api/url-check", dependencies=[Depends(rate_limit)])
    def url_check(body: UrlIn):
        return guard(svc.url_check, body.url)

    @app.get("/api/cve/search")
    def cve_search(q: str = "", category: str = "", limit: int = 20, offset: int = 0):
        return svc.cve_search(q, category, limit, offset)

    @app.get("/api/cve/{cve_id}")
    def cve_get(cve_id: str):
        rec = guard(svc.cve_get, cve_id)
        if not rec:
            raise HTTPException(404, "CVE not found in the local dataset")
        return rec

    @app.get("/api/breach/password-range/{prefix}", response_class=PlainTextResponse, dependencies=[Depends(rate_limit)])
    def password_range(prefix: str):
        return PlainTextResponse(guard(svc.password_range, prefix))

    @app.post("/api/breach/email", dependencies=[Depends(rate_limit)])
    def breach_email(body: EmailIn):
        return guard(svc.email_breach, body.email)

    @app.get("/api/stats")
    def stats():
        return svc.stats()

    # ---- static files: shared data + the frontend (registered last so /api/* wins) ----
    if s.serve_frontend and s.frontend_dir.exists():
        app.mount("/data", StaticFiles(directory=s.data_dir), name="data")
        app.mount("/", StaticFiles(directory=s.frontend_dir, html=True), name="frontend")
    return app


app = create_app()
