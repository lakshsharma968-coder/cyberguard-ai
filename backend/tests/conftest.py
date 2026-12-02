import dataclasses
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.config import load_settings  # noqa: E402
from app.db import EventStore  # noqa: E402
from app.knowledge import load_knowledge  # noqa: E402
from app.services import Services  # noqa: E402

DATA = Path(__file__).resolve().parents[2] / "data"


def settings(**over):
    return dataclasses.replace(
        load_settings(), data_dir=DATA, db_path=":memory:", llm_provider="none",
        anthropic_api_key="", gemini_api_key="", virustotal_api_key="", google_safe_browsing_key="",
        hibp_api_key="", nvd_lookup=False, store_inputs=False, **over,
    )


@pytest.fixture(scope="session")
def kb():
    return load_knowledge(DATA)


@pytest.fixture
def svc(kb):
    s = settings()
    return Services(s, kb=kb, db=EventStore(":memory:", False))


class FakeResp:
    def __init__(self, status=200, js=None, text=""):
        self.status_code, self._js, self.text = status, js, text

    def json(self):
        return self._js

    def raise_for_status(self):
        if self.status_code >= 400:
            import requests
            raise requests.HTTPError(str(self.status_code))
