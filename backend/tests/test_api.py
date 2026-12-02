"""Route tests. They need FastAPI + httpx (see requirements-dev.txt) and are skipped otherwise."""
import dataclasses

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")

from fastapi.testclient import TestClient  # noqa: E402

from app.db import EventStore  # noqa: E402
from app.main import create_app  # noqa: E402
from app.services import Services  # noqa: E402
from conftest import settings  # noqa: E402


@pytest.fixture
def client(kb):
    s = dataclasses.replace(settings(), serve_frontend=False, rate_limit_per_min=1000)
    return TestClient(create_app(s, Services(s, kb=kb, db=EventStore(":memory:"))))


def test_health(client):
    j = client.get("/api/health").json()
    assert j["status"] == "ok" and j["capabilities"]["cve_records"] == 600


def test_analyze_and_validation(client):
    r = client.post("/api/analyze", json={"text": "Your SBI account will be blocked today. Click this link to verify your KYC."})
    assert r.status_code == 200 and r.json()["level"] == "CRITICAL"
    assert client.post("/api/analyze", json={"text": ""}).status_code == 422
    assert client.post("/api/analyze", json={"text": "x" * 5000}).status_code == 400


def test_incident_chat_cve(client):
    assert client.post("/api/incident", json={"text": "locked screen bitcoin ransom"}).json()["top"]["id"] == "ransom"
    assert client.post("/api/chat", json={"message": "write malware"}).json()["source"] == "rules"
    assert client.get("/api/cve/CVE-1999-0095").status_code == 200
    assert client.get("/api/cve/CVE-2024-99999").status_code == 404
    assert client.get("/api/cve/bad").status_code == 400
    assert client.get("/api/cve/search?q=sendmail&limit=2").json()["items"].__len__() == 2


def test_password_range_validation(client):
    assert client.get("/api/breach/password-range/XYZ12").status_code == 400


def test_rate_limit(kb):
    s = dataclasses.replace(settings(), serve_frontend=False, rate_limit_per_min=2)
    c = TestClient(create_app(s, Services(s, kb=kb, db=EventStore(":memory:"))))
    codes = [c.post("/api/chat", json={"message": "otp"}).status_code for _ in range(3)]
    assert codes == [200, 200, 429]
