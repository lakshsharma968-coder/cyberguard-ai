"""Have I Been Pwned. Docs: https://haveibeenpwned.com/API/v3

* Pwned Passwords (range API) is free and uses k-anonymity: only the first 5 hex chars of the SHA-1 are sent.
* Breached-account lookups need a paid API key (HIBP_API_KEY).
"""
from __future__ import annotations

import re
import urllib.parse

import requests

from . import USER_AGENT, not_configured

PREFIX_RE = re.compile(r"^[0-9A-Fa-f]{5}$")


def password_range(prefix: str, timeout: float = 8.0) -> str:
    """Return the raw range response text for a 5-char SHA-1 prefix."""
    if not PREFIX_RE.match(prefix):
        raise ValueError("prefix must be exactly 5 hex characters")
    r = requests.get(
        "https://api.pwnedpasswords.com/range/" + prefix.upper(),
        headers={"User-Agent": USER_AGENT, "Add-Padding": "true"},
        timeout=timeout,
    )
    r.raise_for_status()
    return r.text


def email_breaches(email: str, api_key: str, timeout: float = 8.0) -> dict:
    if not api_key:
        return {**not_configured("HIBP_API_KEY"), "breaches": []}
    url = "https://haveibeenpwned.com/api/v3/breachedaccount/" + urllib.parse.quote(email) + "?truncateResponse=true"
    try:
        r = requests.get(url, headers={"hibp-api-key": api_key, "user-agent": USER_AGENT}, timeout=timeout)
    except requests.RequestException as e:
        return {"status": "error", "detail": f"Request failed: {type(e).__name__}", "breaches": []}
    if r.status_code == 404:
        return {"status": "clean", "breaches": []}
    if r.status_code == 200:
        return {"status": "found", "breaches": [b.get("Name", "?") for b in r.json()]}
    if r.status_code == 429:
        return {"status": "error", "detail": "HIBP rate limit reached. Try again shortly.", "breaches": []}
    return {"status": "error", "detail": f"HIBP returned HTTP {r.status_code}", "breaches": []}
