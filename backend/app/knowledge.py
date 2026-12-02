"""Shared knowledge base: rules, incident playbooks, CVE dataset.

The JSON files in /data are the single source of truth; the frontend reads the same files.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)


def _rx(p: dict[str, str]) -> re.Pattern[str]:
    flags = re.IGNORECASE if "i" in p.get("flags", "i") else 0
    return re.compile(p["pattern"], flags)


@dataclass
class Rule:
    label: str
    rx: re.Pattern[str]
    weight: int
    key: str


@dataclass
class Incident:
    id: str
    name: str
    patterns: list[tuple[str, re.Pattern[str]]]
    raw: dict[str, Any]


@dataclass
class Knowledge:
    rules: list[Rule]
    incidents: list[Incident]
    incident_meta: dict[str, Any]
    cve_categories: list[dict[str, Any]]
    cves: list[dict[str, Any]]
    cve_index: dict[str, dict[str, Any]] = field(default_factory=dict)

    # ---- CVE helpers -------------------------------------------------
    def cve_explain(self, rec: dict[str, Any]) -> str:
        parts = [c["explain"] for c in self.cve_categories if c["name"] in rec["cats"]]
        return " ".join(parts) if parts else (
            "A flaw in software that could be abused by an attacker. Check the official entry for details."
        )

    def get_cve(self, cve_id: str) -> dict[str, Any] | None:
        return self.cve_index.get(cve_id.upper())

    def search_cves(self, q: str = "", category: str = "", limit: int = 20, offset: int = 0) -> tuple[int, list[dict[str, Any]]]:
        ql = q.strip().lower()
        hits = [
            r for r in self.cves
            if (not category or category in r["cats"])
            and (not ql or ql in r["id"].lower() or ql in r["text"].lower())
        ]
        return len(hits), hits[offset: offset + limit]


def load_knowledge(data_dir: Path) -> Knowledge:
    def j(name: str) -> Any:
        return json.loads((data_dir / name).read_text(encoding="utf-8"))

    rules = [Rule(r["label"], _rx(r), int(r["weight"]), r["key"]) for r in j("rules.json")["rules"]]
    inc_doc = j("incidents.json")
    incidents = [
        Incident(i["id"], i["name"], [(p["label"], _rx(p)) for p in i["patterns"]], i)
        for i in inc_doc["incidents"]
    ]
    cats = []
    for c in j("cve_categories.json")["categories"]:
        cats.append({"name": c["name"], "rx": _rx(c), "explain": c["explain"]})
    cves = []
    for r in j("real_cve_data.json"):
        rec = {"id": r["id"], "text": r["text"]}
        rec["cats"] = [c["name"] for c in cats if c["rx"].search(r["text"])]
        rec["year"] = r["id"].split("-")[1]
        cves.append(rec)
    return Knowledge(
        rules=rules,
        incidents=incidents,
        incident_meta={"phases": inc_doc["phases"], "refs": inc_doc["refs"]},
        cve_categories=cats,
        cves=cves,
        cve_index={r["id"].upper(): r for r in cves},
    )
