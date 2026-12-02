"""Business logic behind the API routes. Framework-free so it can be unit-tested without FastAPI."""
from __future__ import annotations

import re
from typing import Any

from . import engine
from .config import Settings, load_settings
from .db import EventStore
from .integrations import extract_urls, hibp, nvd, safebrowsing, virustotal
from .knowledge import CVE_RE, Knowledge, load_knowledge
from .llm import LLM, LLMError, analysis_prompt, chat_prompt, incident_prompt

VERSION = "1.0.0"
_BARE_DOMAIN = re.compile(r"^[\w-]+(\.[\w-]+)+(/\S*)?$")


class Services:
    def __init__(self, settings: Settings | None = None, kb: Knowledge | None = None, llm: LLM | None = None, db: EventStore | None = None):
        self.s = settings or load_settings()
        self.kb = kb or load_knowledge(self.s.data_dir)
        self.llm = llm or LLM(self.s)
        self.db = db or EventStore(self.s.db_path, self.s.store_inputs)

    # ---- meta ---------------------------------------------------------
    def capabilities(self) -> dict[str, Any]:
        return {
            "llm": {"enabled": self.llm.enabled, "provider": self.llm.provider},
            "virustotal": bool(self.s.virustotal_api_key),
            "safe_browsing": bool(self.s.google_safe_browsing_key),
            "hibp": bool(self.s.hibp_api_key),
            "hibp_passwords": True,
            "nvd_live": self.s.nvd_lookup,
            "cve_records": len(self.kb.cves),
        }

    def health(self) -> dict[str, Any]:
        return {"status": "ok", "version": VERSION, "capabilities": self.capabilities()}

    def check_text(self, text: str) -> str:
        text = (text or "").strip()
        if not text:
            raise ValueError("text must not be empty")
        if len(text) > self.s.max_input_chars:
            raise ValueError(f"text is too long (max {self.s.max_input_chars} characters)")
        return text

    # ---- URL reputation -------------------------------------------------
    def url_check(self, url: str) -> dict[str, Any]:
        return {
            "url": url,
            "safe_browsing": safebrowsing.check_url(url, self.s.google_safe_browsing_key),
            "virustotal": virustotal.check_url(url, self.s.virustotal_api_key),
        }

    def _urls_for(self, text: str, kind: str) -> list[str]:
        urls = extract_urls(text)
        if not urls and kind.upper() == "URL" and _BARE_DOMAIN.match(text.strip()):
            urls = ["http://" + text.strip()]
        return urls

    # ---- analysis -------------------------------------------------------
    def analyze(self, text: str, kind: str = "Message") -> dict[str, Any]:
        text = self.check_text(text)
        result = engine.analyze_text(self.kb, text)
        checks = [self.url_check(u) for u in self._urls_for(text, kind)]
        result["url_checks"] = checks
        result["ai_summary"] = None
        if self.llm.enabled:
            try:
                result["ai_summary"] = self.llm.complete(analysis_prompt(text, result, checks))
            except LLMError:
                pass
        result["source"] = "backend"
        self.db.log("analyze", result["type"], result["score"], text)
        return result

    def incident(self, text: str) -> dict[str, Any]:
        text = self.check_text(text)
        res = engine.classify_incident(self.kb, text)
        res["ai_summary"] = None
        top = res["top"]
        if top and self.llm.enabled:
            inc = engine.incident_by_id(self.kb, top["id"])
            try:
                res["ai_summary"] = self.llm.complete(incident_prompt(text, inc, top))
            except LLMError:
                pass
        self.db.log("incident", top["id"] if top else "unclassified", None, text)
        return res

    def chat(self, message: str) -> dict[str, Any]:
        message = self.check_text(message)
        if engine.is_harmful_request(message):
            self.db.log("chat", "refused", None, message)
            return {"reply": engine.REFUSAL, "source": "rules"}
        draft = engine.rule_based_reply(self.kb, message)
        reply, source = draft, "rules"
        if self.llm.enabled and not CVE_RE.search(message):
            try:
                reply, source = self.llm.complete(chat_prompt(message, draft)), "llm"
            except LLMError:
                pass
        self.db.log("chat", source, None, message)
        return {"reply": reply, "source": source}

    # ---- CVE ------------------------------------------------------------
    def cve_get(self, cve_id: str) -> dict[str, Any] | None:
        if not CVE_RE.fullmatch(cve_id):
            raise ValueError("invalid CVE id")
        rec = self.kb.get_cve(cve_id)
        if rec:
            return {**rec, "explain": self.kb.cve_explain(rec), "source": "local dataset"}
        if self.s.nvd_lookup:
            live = nvd.lookup(cve_id.upper(), self.s.nvd_api_key)
            if live:
                return live
        return None

    def cve_search(self, q: str = "", category: str = "", limit: int = 20, offset: int = 0) -> dict[str, Any]:
        limit = max(1, min(limit, 100))
        total, items = self.kb.search_cves(q, category, limit, max(0, offset))
        return {"total": total, "items": items}

    # ---- breach checks --------------------------------------------------
    def password_range(self, prefix: str) -> str:
        return hibp.password_range(prefix)

    def email_breach(self, email: str) -> dict[str, Any]:
        if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
            raise ValueError("invalid email")
        return hibp.email_breaches(email, self.s.hibp_api_key)

    def stats(self) -> dict[str, Any]:
        return self.db.stats()
