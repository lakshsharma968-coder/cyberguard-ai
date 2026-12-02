"""Optional live CVE lookup against the NVD API 2.0. Docs: https://nvd.nist.gov/developers/vulnerabilities"""
from __future__ import annotations

import requests

ENDPOINT = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def lookup(cve_id: str, api_key: str = "", timeout: float = 10.0) -> dict | None:
    headers = {"apiKey": api_key} if api_key else {}
    r = requests.get(ENDPOINT, params={"cveId": cve_id}, headers=headers, timeout=timeout)
    if r.status_code != 200:
        return None
    vulns = (r.json() or {}).get("vulnerabilities") or []
    if not vulns:
        return None
    cve = vulns[0].get("cve", {})
    desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
    cvss = None
    for key in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30", "cvssMetricV2"):
        m = (cve.get("metrics") or {}).get(key)
        if m:
            d = m[0].get("cvssData", {})
            cvss = {"version": d.get("version"), "score": d.get("baseScore"), "severity": d.get("baseSeverity") or m[0].get("baseSeverity")}
            break
    return {"id": cve.get("id", cve_id), "text": desc, "published": cve.get("published"), "cvss": cvss, "source": "NVD (live)"}
