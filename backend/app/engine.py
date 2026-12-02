"""Rule-based analysis engine (Cyber Threat DNA, incident classifier, assistant replies).

This is deliberately transparent: every score comes from named indicators, so results are explainable.
It never claims a URL or sender is malicious from guessing; external reputation is a separate step.
"""
from __future__ import annotations

import re
from typing import Any

from .knowledge import CVE_RE, Knowledge

NVD_URL = "https://nvd.nist.gov/vuln/detail/"

LEVELS = [(10, "SAFE"), (30, "LOW"), (55, "MEDIUM"), (80, "HIGH"), (10**9, "CRITICAL")]


def _level(score: int) -> str:
    for limit, name in LEVELS:
        if score < limit:
            return name
    return "CRITICAL"


def analyze_text(kb: Knowledge, text: str) -> dict[str, Any]:
    hits = [r for r in kb.rules if r.rx.search(text)]
    score = sum(r.weight for r in hits)
    if len(hits) >= 4:
        score += 10
    score = min(100, score)
    if not text.strip():
        score = 0
    level = _level(score)
    keys = {r.key for r in hits}
    has = keys.__contains__

    ttype = "No clear threat pattern"
    if has("cred") and (has("url") or has("imp")):
        ttype = "Phishing"
    elif has("secret"):
        ttype = "Remote-access / Support scam"
    elif has("lure") and has("fin"):
        ttype = "Fraudulent offer / Investment scam"
    elif has("fin") and has("urgency"):
        ttype = "Payment scam"
    elif hits:
        ttype = "Suspicious message"

    if has("cred"):
        care = "If you enter your password on such a page, an attacker may access your account and reuse the password on other services."
    elif has("fin"):
        care = "Money sent to scammers is usually very hard to recover; acting fast matters."
    else:
        care = "Even low-risk messages can be the first step of a longer scam."

    return {
        "score": score,
        "level": level,
        "type": ttype,
        "hits": [r.label for r in hits],
        "dna": {
            "Threat Type": ttype,
            "Social Engineering": "Detected" if len(hits) > 1 else "Not detected",
            "Urgency Manipulation": "High" if has("urgency") else "Low",
            "Financial Targeting": "Detected" if has("fin") else "None",
            "Credential Theft Risk": "High" if has("cred") else "Low",
            "Suspicious URL pattern": "Present (unverified)" if has("url") else "None",
            "Risk Score": f"{score}/100",
            "Severity": level,
        },
        "technique": "Social Engineering + Credential Phishing" if has("cred") else ("Social Engineering" if hits else "None identified"),
        "dont": [
            "Do NOT click links or open attachments",
            "Do NOT share OTP, PIN, passwords or CVV",
            'Do NOT pay "fees" or install remote-access apps',
        ],
        "does": [
            "Verify via the official app/website you type yourself or an official phone number",
            "Take a screenshot, then block and report the sender",
            "Run any URL through VirusTotal or Google Safe Browsing",
        ],
        "next": [
            "If you already acted, open the Assistant and say what you did",
            "Report: cybercrime.gov.in / 1930 (India) or your local authority",
        ],
        "care": care,
        "simple": (
            "Someone is trying to trick you into giving your username or password by pretending to be someone you trust."
            if has("cred")
            else "This message has traits scammers often use to rush or pressure you."
        ),
        "tips": [
            "Use unique passwords + a password manager",
            "Enable MFA everywhere",
            "Pause on urgency: real organizations rarely demand instant action",
        ],
    }


def classify_incident(kb: Knowledge, text: str) -> dict[str, Any]:
    scored = []
    for inc in kb.incidents:
        matched = [label for label, rx in inc.patterns if rx.search(text)]
        if matched:
            n = len(matched)
            scored.append({"id": inc.id, "n": n, "conf": "High" if n >= 3 else "Medium" if n == 2 else "Low", "hits": matched})
    scored.sort(key=lambda x: -x["n"])  # stable: ties keep playbook order
    return {"top": scored[0] if scored else None, "others": scored[1:]}


def incident_by_id(kb: Knowledge, inc_id: str) -> dict[str, Any] | None:
    for i in kb.incidents:
        if i.id == inc_id:
            return i.raw
    return None


# ---- assistant (rule-based) -----------------------------------------------------

_HARMFUL = re.compile(r"malware|ransomware|hack (someone|into)|steal|phishing (page|kit)|bypass|exploit (a|the)", re.I)
_HARMFUL_VERB = re.compile(r"(write|create|build|make|how to|code)", re.I)


def is_harmful_request(text: str) -> bool:
    l = text.lower()
    return bool(_HARMFUL.search(l) and _HARMFUL_VERB.search(l))


REFUSAL = "I can't help with building attacks. I can help you defend: how that threat works at a high level, warning signs, and how to protect yourself. Want that?"


def rule_based_reply(kb: Knowledge, text: str) -> str:
    l = text.lower()
    ids = CVE_RE.findall(text)
    if ids:
        rec = kb.get_cve(ids[0])
        if rec:
            return (
                f"{rec['id']}: {rec['text']}\n\nIn simple terms: {kb.cve_explain(rec)}\n\n"
                f"Source: your local CVE dataset. Check {NVD_URL}{rec['id']} for current scores and patches."
            )
        return (
            f"{ids[0].upper()} is not in the local dataset ({len(kb.cves)} records). "
            f"Look it up on {NVD_URL}{ids[0].upper()}. I won't guess what it is."
        )
    if re.search(r"\bcve\b|vulnerabilit", l) and re.search(r"(search|find|show|list|about|example)", l):
        m = re.search(r"(?:about|for|on|search|find)\s+([a-z ]{3,30})", l)
        word = m.group(1).strip() if m else ""
        hit = [r for r in kb.cves if word in r["text"].lower()][:3] if word else kb.cves[:3]
        body = ("Examples from the local CVE dataset:\n" + "\n".join(f"• {r['id']}: {r['text']}" for r in hit)) if hit else "No match in the local CVE dataset."
        return body + f"\n\nOpen the CVE Database page to search all {len(kb.cves)} records."
    if is_harmful_request(text):
        return REFUSAL
    if re.search(r"clicked|entered (my )?password|opened (the )?(link|attachment)", l):
        return (
            "Incident response checklist:\n1. Change that password now (from a clean device, via the official site)\n2. Enable MFA\n"
            "3. Sign out of all other sessions\n4. Review recent account activity and recovery email/phone\n"
            "5. Contact the organization if it's a bank/work account\n6. Monitor transactions if payment info was involved\n"
            "7. Report it (cybercrime.gov.in / 1930 in India)\n8. Change reused passwords elsewhere\n\nTell me what you entered and I'll tailor this."
        )
    if "otp" in l:
        return "Never share an OTP with anyone, including 'bank staff'. OTPs exist only to approve actions you started. If someone is asking, end the contact and call your bank using the number on your card."
    if re.search(r"hacked|account was", l):
        return "Steps: 1) use the platform's account-recovery page 2) reset the password and enable MFA 3) revoke unknown devices/apps 4) warn your contacts 5) check linked email and phone numbers. Which platform is it?"
    ir = classify_incident(kb, text)
    top = ir["top"]
    if top and top["n"] >= 2 and top["id"] not in ("phish", "ato"):
        inc = incident_by_id(kb, top["id"])
        steps = "\n".join(f"{i + 1}. {s}" for i, s in enumerate(inc["nist"]["contain"][:3]))
        return f"This looks like: {inc['name']} ({top['conf']} confidence).\n\n{inc['summary']}\n\nFirst steps:\n{steps}\n\nOpen the Incident Analyst for the full report."
    if re.search(r"laptop|secure|device", l):
        return "Laptop basics: keep OS and apps updated, enable disk encryption, use a standard (non-admin) account, turn on the firewall, back up offline, use a password manager, and avoid cracked software."
    if re.search(r"internship|job|offer", l):
        return "Red flags: asks for a registration/training fee, no interview, personal email or Telegram only, urgent joining. Verify the company on its official site and LinkedIn, and email HR using an address you found yourself. Paste the offer into the Analyzer for a DNA profile."
    if re.search(r"url|link|scam|message", l):
        return "Paste the content into the Threat Analyzer and I'll build a Threat DNA profile. Note I flag suspicious patterns; to confirm a URL use VirusTotal or Google Safe Browsing."
    return "I'm a defensive cybersecurity assistant. Ask about scams, phishing, account security, or tell me what happened and I'll give an action plan. (Demo mode: rule-based replies; connect an LLM via /api/chat.)"
