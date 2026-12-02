"""External reputation / breach integrations. Every function degrades gracefully when no API key is set."""
from __future__ import annotations

import re

URL_RE = re.compile(r"(?:https?://|www\.)[^\s<>\"')]+", re.IGNORECASE)
USER_AGENT = "CyberGuardAI/1.0 (educational project)"


def extract_urls(text: str, limit: int = 3) -> list[str]:
    """Return up to `limit` unique URLs found in text (www. links get an http:// prefix)."""
    seen: list[str] = []
    for m in URL_RE.findall(text):
        u = m.rstrip(".,;:!?")
        if u.lower().startswith("www."):
            u = "http://" + u
        if u not in seen:
            seen.append(u)
        if len(seen) >= limit:
            break
    return seen


def not_configured(env_var: str) -> dict:
    return {"status": "not_configured", "detail": f"Set {env_var} on the backend to enable this check."}
