"""Tiny SQLite store for usage statistics.

By default it stores only metadata and a SHA-256 hash of the input, never the text itself
(set STORE_INPUTS=true to keep raw text for debugging). Swap for MongoDB/MySQL by re-implementing this class.
"""
from __future__ import annotations

import hashlib
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path


class EventStore:
    def __init__(self, path: str, store_inputs: bool = False):
        if path != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._lock = threading.Lock()
        self.store_inputs = store_inputs
        with self._lock:
            self._conn.execute(
                "CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, kind TEXT NOT NULL, "
                "label TEXT, score INTEGER, input_hash TEXT, input_text TEXT)"
            )
            self._conn.commit()

    def log(self, kind: str, label: str, score: int | None, text: str = "") -> None:
        h = hashlib.sha256(text.encode()).hexdigest() if text else None
        with self._lock:
            self._conn.execute(
                "INSERT INTO events (ts, kind, label, score, input_hash, input_text) VALUES (?,?,?,?,?,?)",
                (datetime.now(timezone.utc).isoformat(timespec="seconds"), kind, label, score, h, text if self.store_inputs else None),
            )
            self._conn.commit()

    def stats(self) -> dict:
        with self._lock:
            cur = self._conn.cursor()
            total = dict(cur.execute("SELECT kind, COUNT(*) FROM events GROUP BY kind").fetchall())
            high = cur.execute("SELECT COUNT(*) FROM events WHERE kind='analyze' AND score >= 55").fetchone()[0]
            top = cur.execute(
                "SELECT label, COUNT(*) c FROM events WHERE kind IN ('analyze','incident') AND label IS NOT NULL "
                "GROUP BY label ORDER BY c DESC LIMIT 5"
            ).fetchall()
        return {"by_kind": total, "high_risk_analyses": high, "top_labels": [{"label": l, "count": c} for l, c in top]}
