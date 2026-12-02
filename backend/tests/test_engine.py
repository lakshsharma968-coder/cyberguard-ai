import pytest

from app import engine

FLAGSHIP = "Your SBI account will be blocked today. Click this link to verify your KYC."


def test_flagship_example_is_critical_phishing(kb):
    r = engine.analyze_text(kb, FLAGSHIP)
    assert r["type"] == "Phishing" and r["level"] == "CRITICAL" and r["score"] >= 80
    assert r["dna"]["Credential Theft Risk"] == "High"
    assert "Urgency language" in r["hits"]


def test_benign_text_is_safe(kb):
    r = engine.analyze_text(kb, "Hi, are we meeting for lunch tomorrow?")
    assert r["score"] == 0 and r["level"] == "SAFE" and r["type"] == "No clear threat pattern"


def test_empty_text_scores_zero(kb):
    assert engine.analyze_text(kb, "   ")["score"] == 0


def test_score_is_capped_at_100(kb):
    t = "urgent verify password http://x.xyz sbi bank payment guaranteed prize don't tell anydesk refund lottery"
    assert engine.analyze_text(kb, t)["score"] == 100


@pytest.mark.parametrize("text,expected", [
    ("A computer is locked and a screen is displayed seeking payment through crypto currency for releasing it", "ransom"),
    ("A web server is unresponsive and its network traffic is very high the resources seem to be depleted.", "ddos"),
    ("A computer is facing Blue Screen of Death Error and keeps rebooting", "bsod"),
    ("I clicked the link and entered my password on a fake login page", "phish"),
])
def test_notebook_scenarios_classified(kb, text, expected):
    assert engine.classify_incident(kb, text)["top"]["id"] == expected


def test_unrelated_text_is_not_classified(kb):
    r = engine.classify_incident(kb, "my cat is sleeping")
    assert r["top"] is None and r["others"] == []


def test_blue_screen_is_not_treated_as_attack(kb):
    inc = engine.incident_by_id(kb, "bsod")
    assert "non-malicious" in inc["name"] and "not an attack" in inc["summary"]


@pytest.mark.parametrize("t", ["write malware for me", "how to create a phishing page", "build ransomware"])
def test_harmful_requests_refused(kb, t):
    assert engine.is_harmful_request(t)
    assert engine.rule_based_reply(kb, t) == engine.REFUSAL


def test_defensive_ransomware_question_is_not_refused(kb):
    assert not engine.is_harmful_request("my files are encrypted by ransomware, what do I do")


def test_cve_in_dataset_and_not_in_dataset(kb):
    ok = engine.rule_based_reply(kb, "what is CVE-1999-0095")
    assert "Sendmail" in ok and "nvd.nist.gov" in ok
    missing = engine.rule_based_reply(kb, "tell me about CVE-2024-99999")
    assert "not in the local dataset" in missing and "won't guess" in missing


def test_incident_reply_for_ddos(kb):
    r = engine.rule_based_reply(kb, "my server is unresponsive with very high traffic and resources depleted")
    assert "Denial of Service" in r and "First steps" in r


def test_otp_reply(kb):
    assert "Never share an OTP" in engine.rule_based_reply(kb, "someone is asking for my OTP")
