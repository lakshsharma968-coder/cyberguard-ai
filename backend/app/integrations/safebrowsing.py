"""Google Safe Browsing (Lookup API v4). Docs: https://developers.google.com/safe-browsing"""
from __future__ import annotations

import requests

from . import not_configured

ENDPOINT = "https://safebrowsing.googleapis.com/v4/threatMatches:find"


def check_url(url: str, api_key: str, timeout: float = 8.0) -> dict:
    if not api_key:
        return not_configured("GOOGLE_SAFE_BROWSING_KEY")
    body = {
        "client": {"clientId": "cyberguard-ai", "clientVersion": "1.0"},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }
    try:
        r = requests.post(ENDPOINT, params={"key": api_key}, json=body, timeout=timeout)
    except requests.RequestException as e:
        return {"status": "error", "detail": f"Request failed: {type(e).__name__}"}
    if r.status_code != 200:
        return {"status": "error", "detail": f"Safe Browsing returned HTTP {r.status_code}"}
    matches = (r.json() or {}).get("matches") or []
    if matches:
        kinds = sorted({m.get("threatType", "UNKNOWN") for m in matches})
        return {"status": "flagged", "detail": "Google Safe Browsing lists this URL: " + ", ".join(kinds)}
    return {"status": "clean", "detail": "Not on Google's current unsafe lists (this is not a guarantee of safety)."}
