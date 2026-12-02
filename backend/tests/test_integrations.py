import pytest
import requests

from app.integrations import extract_urls, hibp, safebrowsing, virustotal
from conftest import FakeResp


def test_extract_urls():
    t = "Visit www.evil.example/login, or https://a.test/x?y=1. Also https://a.test/x?y=1"
    assert extract_urls(t) == ["http://www.evil.example/login", "https://a.test/x?y=1"]
    assert extract_urls("no links here") == []
    assert len(extract_urls(" ".join(f"http://s{i}.test" for i in range(10)), limit=3)) == 3


# ---- Safe Browsing
def test_sb_not_configured():
    assert safebrowsing.check_url("http://x.test", "")["status"] == "not_configured"


def test_sb_flagged_and_clean(monkeypatch):
    calls = {}

    def fake_post(url, params=None, json=None, timeout=None):
        calls["json"], calls["params"] = json, params
        return FakeResp(200, {"matches": [{"threatType": "SOCIAL_ENGINEERING"}]})

    monkeypatch.setattr(requests, "post", fake_post)
    r = safebrowsing.check_url("http://bad.test", "KEY")
    assert r["status"] == "flagged" and "SOCIAL_ENGINEERING" in r["detail"]
    assert calls["params"] == {"key": "KEY"} and calls["json"]["threatInfo"]["threatEntries"] == [{"url": "http://bad.test"}]
    monkeypatch.setattr(requests, "post", lambda *a, **k: FakeResp(200, {}))
    assert safebrowsing.check_url("http://ok.test", "KEY")["status"] == "clean"


def test_sb_errors(monkeypatch):
    monkeypatch.setattr(requests, "post", lambda *a, **k: FakeResp(403, {}))
    assert safebrowsing.check_url("http://x.test", "K")["status"] == "error"

    def boom(*a, **k):
        raise requests.ConnectionError("x")

    monkeypatch.setattr(requests, "post", boom)
    assert safebrowsing.check_url("http://x.test", "K")["status"] == "error"


# ---- VirusTotal
def test_vt_url_id_is_base64url_without_padding():
    assert virustotal.url_id("http://example.com/") == "aHR0cDovL2V4YW1wbGUuY29tLw"


def test_vt_states(monkeypatch):
    assert virustotal.check_url("http://x.test", "")["status"] == "not_configured"
    seen = {}

    def fake_get(url, headers=None, timeout=None):
        seen["url"], seen["headers"] = url, headers
        return FakeResp(200, {"data": {"attributes": {"last_analysis_stats": {"malicious": 3, "suspicious": 1, "harmless": 60, "undetected": 10}}}})

    monkeypatch.setattr(requests, "get", fake_get)
    r = virustotal.check_url("http://bad.test", "KEY")
    assert r["status"] == "flagged" and r["malicious"] == 3 and seen["headers"] == {"x-apikey": "KEY"}
    monkeypatch.setattr(requests, "get", lambda *a, **k: FakeResp(200, {"data": {"attributes": {"last_analysis_stats": {"malicious": 0, "suspicious": 2}}}}))
    ok = virustotal.check_url("http://ok.test", "KEY")
    assert ok["status"] == "clean" and "Not a guarantee" in ok["detail"]
    monkeypatch.setattr(requests, "get", lambda *a, **k: FakeResp(404, {}))
    assert virustotal.check_url("http://new.test", "KEY")["status"] == "unknown"
    monkeypatch.setattr(requests, "get", lambda *a, **k: FakeResp(429, {}))
    assert "rate limit" in virustotal.check_url("http://x.test", "KEY")["detail"]


# ---- HIBP
def test_hibp_prefix_validation():
    with pytest.raises(ValueError):
        hibp.password_range("12345678")
    with pytest.raises(ValueError):
        hibp.password_range("ZZZZZ")


def test_hibp_password_range_sends_only_prefix(monkeypatch):
    seen = {}

    def fake_get(url, headers=None, timeout=None):
        seen["url"] = url
        return FakeResp(200, text="ABC:3\r\nDEF:0")

    monkeypatch.setattr(requests, "get", fake_get)
    assert hibp.password_range("5baa6").startswith("ABC")
    assert seen["url"].endswith("/range/5BAA6")


def test_hibp_email(monkeypatch):
    assert hibp.email_breaches("a@b.co", "")["status"] == "not_configured"
    monkeypatch.setattr(requests, "get", lambda *a, **k: FakeResp(404))
    assert hibp.email_breaches("a@b.co", "K")["status"] == "clean"
    monkeypatch.setattr(requests, "get", lambda *a, **k: FakeResp(200, [{"Name": "Adobe"}, {"Name": "LinkedIn"}]))
    r = hibp.email_breaches("a@b.co", "K")
    assert r["status"] == "found" and r["breaches"] == ["Adobe", "LinkedIn"]
    monkeypatch.setattr(requests, "get", lambda *a, **k: FakeResp(429))
    assert hibp.email_breaches("a@b.co", "K")["status"] == "error"
