def test_counts(kb):
    assert len(kb.rules) == 7 and len(kb.incidents) == 8 and len(kb.cves) == 600


def test_every_playbook_is_complete(kb):
    phases = [p[0] for p in kb.incident_meta["phases"]]
    for inc in kb.incidents:
        raw = inc.raw
        for p in phases:
            assert raw["nist"][p], (inc.id, p)
        for key in ("summary", "simple", "ask", "vectors", "attacker", "prevent", "cve_note"):
            assert raw[key], (inc.id, key)
        for ref in raw["refs"]:
            assert ref in kb.incident_meta["refs"], (inc.id, ref)


def test_incident_cve_categories_exist(kb):
    names = {c["name"] for c in kb.cve_categories}
    for inc in kb.incidents:
        c = inc.raw["cve_category"]
        assert c is None or c in names


def test_cve_ids_unique_and_indexed(kb):
    ids = [r["id"] for r in kb.cves]
    assert len(ids) == len(set(ids)) and kb.get_cve("cve-1999-0095")["id"] == "CVE-1999-0095"


def test_search(kb):
    total, items = kb.search_cves("sendmail", limit=5)
    assert total >= 5 and len(items) == 5
    total_dos, _ = kb.search_cves(category="Denial of service")
    assert total_dos == 109  # matches the browser-side classification


def test_cve_explain_has_fallback(kb):
    assert "official entry" in kb.cve_explain({"cats": []})
