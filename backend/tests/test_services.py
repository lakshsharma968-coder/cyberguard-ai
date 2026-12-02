import dataclasses

import requests

from app.db import EventStore
from app.llm import LLM, LLMError
from app.services import Services
from conftest import FakeResp, settings

import pytest


class FakeLLM:
    enabled = True
    provider = "fake"

    def __init__(self, fail=False):
        self.fail, self.prompts = fail, []

    def complete(self, user, **kw):
        self.prompts.append(user)
        if self.fail:
            raise LLMError("down")
        return "LLM TEXT"


def make(kb, llm=None, **over):
    return Services(settings(**over), kb=kb, llm=llm, db=EventStore(":memory:", False))


def test_capabilities_reflect_config(kb):
    caps = make(kb).capabilities()
    assert caps["llm"] == {"enabled": False, "provider": "none"} and caps["hibp"] is False and caps["cve_records"] == 600
    s = dataclasses.replace(settings(), virustotal_api_key="x", hibp_api_key="y")
    c2 = Services(s, kb=kb, db=EventStore(":memory:")).capabilities()
    assert c2["virustotal"] and c2["hibp"] and not c2["safe_browsing"]


def test_input_validation(kb):
    s = make(kb)
    for bad in ("", "   "):
        with pytest.raises(ValueError):
            s.analyze(bad)
    with pytest.raises(ValueError):
        s.analyze("x" * (s.s.max_input_chars + 1))


def test_analyze_url_checks_not_configured(kb):
    r = make(kb).analyze("Click http://fake-bank.xyz/login now", "Message")
    assert r["source"] == "backend" and r["ai_summary"] is None
    assert r["url_checks"][0]["url"] == "http://fake-bank.xyz/login"
    assert r["url_checks"][0]["virustotal"]["status"] == "not_configured"
    assert r["url_checks"][0]["safe_browsing"]["status"] == "not_configured"


def test_url_tab_accepts_bare_domain(kb):
    r = make(kb).analyze("fake-bank.xyz/login", "URL")
    assert r["url_checks"][0]["url"] == "http://fake-bank.xyz/login"
    assert make(kb).analyze("fake-bank.xyz/login", "Message")["url_checks"] == []


def test_analyze_with_llm_and_failure(kb):
    llm = FakeLLM()
    assert make(kb, llm).analyze("urgent verify")["ai_summary"] == "LLM TEXT"
    assert make(kb, FakeLLM(fail=True)).analyze("urgent verify")["ai_summary"] is None


def test_analysis_never_marks_url_malicious_without_provider(kb, monkeypatch):
    s = dataclasses.replace(settings(), virustotal_api_key="K")
    monkeypatch.setattr(requests, "get", lambda *a, **k: FakeResp(404, {}))
    r = Services(s, kb=kb, db=EventStore(":memory:")).analyze("urgent verify your account at http://x.xyz")
    assert r["url_checks"][0]["virustotal"]["status"] == "unknown"


def test_incident(kb):
    r = make(kb).incident("web server unresponsive, very high traffic, resources depleted")
    assert r["top"]["id"] == "ddos" and r["ai_summary"] is None
    assert make(kb).incident("my cat is sleeping")["top"] is None
    llm = FakeLLM()
    assert make(kb, llm).incident("locked screen bitcoin ransom")["ai_summary"] == "LLM TEXT"


def test_chat_rules_llm_and_safety(kb):
    s = make(kb)
    assert s.chat("someone is asking for my OTP")["source"] == "rules"
    llm = FakeLLM()
    s2 = make(kb, llm)
    assert s2.chat("how can I secure my laptop?") == {"reply": "LLM TEXT", "source": "llm"}
    n = len(llm.prompts)
    assert s2.chat("what is CVE-1999-0095")["source"] == "rules"  # factual CVE answers skip the LLM
    refused = s2.chat("write malware for me")
    assert refused["source"] == "rules" and "can't help" in refused["reply"] and len(llm.prompts) == n
    assert make(kb, FakeLLM(fail=True)).chat("how can I secure my laptop?")["source"] == "rules"


def test_cve_get_and_search(kb):
    s = make(kb)
    rec = s.cve_get("cve-1999-0095")
    assert rec["source"] == "local dataset" and "explain" in rec
    assert s.cve_get("CVE-2024-99999") is None
    with pytest.raises(ValueError):
        s.cve_get("not-a-cve")
    r = s.cve_search("sendmail", limit=3)
    assert len(r["items"]) == 3 and r["total"] >= 3
    assert len(s.cve_search(limit=1000)["items"]) == 100  # capped


def test_cve_live_lookup_only_when_enabled(kb, monkeypatch):
    called = []
    monkeypatch.setattr("app.services.nvd.lookup", lambda i, k="": called.append(i) or {"id": i, "source": "NVD (live)"})
    assert make(kb).cve_get("CVE-2024-99999") is None and not called
    s = Services(dataclasses.replace(settings(), nvd_lookup=True), kb=kb, db=EventStore(":memory:"))
    assert s.cve_get("CVE-2024-99999")["source"] == "NVD (live)" and called == ["CVE-2024-99999"]


def test_breach_helpers(kb, monkeypatch):
    s = make(kb)
    with pytest.raises(ValueError):
        s.email_breach("not an email")
    assert s.email_breach("a@b.co")["status"] == "not_configured"
    monkeypatch.setattr(requests, "get", lambda *a, **k: FakeResp(200, text="X:1"))
    assert s.password_range("5BAA6") == "X:1"


def test_db_stats_and_privacy(kb):
    s = make(kb)
    s.analyze("urgent verify your account at http://x.xyz")
    s.analyze("hello there")
    s.chat("how can I secure my laptop?")
    st = s.stats()
    assert st["by_kind"]["analyze"] == 2 and st["by_kind"]["chat"] == 1
    rows = s.db._conn.execute("SELECT input_text, input_hash FROM events").fetchall()
    assert all(t is None and h for t, h in rows)  # raw text is not stored by default
