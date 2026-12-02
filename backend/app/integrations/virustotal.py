"""VirusTotal API v3 URL report. Docs: https://docs.virustotal.com/reference/url-info

We only READ an existing report. We never submit a URL for scanning automatically,
because a submission can make the URL (and possibly the user's query) visible to others.
"""
from __future__ import annotations

import base64

import requests

from . import not_configured

BASE = "https://www.virustotal.com/api/v3/urls/"


def url_id(url: str) -> str:
    return base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")


def check_url(url: str, api_key: str, timeout: float = 8.0) -> dict:
    if not api_key:
        return not_configured("VIRUSTOTAL_API_KEY")
    try:
        r = requests.get(BASE + url_id(url), headers={"x-apikey": api_key}, timeout=timeout)
    except requests.RequestException as e:
        return {"status": "error", "detail": f"Request failed: {type(e).__name__}"}
    if r.status_code == 404:
        return {"status": "unknown", "detail": "VirusTotal has no report for this URL yet."}
    if r.status_code == 429:
        return {"status": "error", "detail": "VirusTotal rate limit reached. Try again later."}
    if r.status_code != 200:
        return {"status": "error", "detail": f"VirusTotal returned HTTP {r.status_code}"}
    stats = (((r.json() or {}).get("data") or {}).get("attributes") or {}).get("last_analysis_stats") or {}
    mal, sus = int(stats.get("malicious", 0)), int(stats.get("suspicious", 0))
    out = {
        "malicious": mal,
        "suspicious": sus,
        "harmless": int(stats.get("harmless", 0)),
        "undetected": int(stats.get("undetected", 0)),
    }
    if mal > 0:
        return {"status": "flagged", "detail": f"{mal} engine(s) flagged it malicious, {sus} suspicious.", **out}
    return {"status": "clean", "detail": f"0 engines flagged it malicious ({sus} suspicious). Not a guarantee of safety.", **out}
