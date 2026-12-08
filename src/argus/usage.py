"""The usage diary (design decision 26): an owner who wants to see how they use
Argus, to find what is slow, confusing or broken, turns it on for a few weeks.

It keeps, in Argus's own database and nowhere else:

  - page: a page the owner looked at, and for how long;
  - action: a change they made (the route, not the body), its HTTP status, how
    long it took, and the error it answered with, if any;
  - error: an error the UI showed them, word for word;
  - note: a sentence they wrote with the Note button, with the page it was on;
  - alert: an alert Argus sent, and when it resolved.

Never a request body, a form value, a secret or a token. It turns itself off
when its days are up and forgets everything 30 days after that. Off by default.

The owner can make one read token for it, so a helper (a person or an agent)
can read the diary and nothing else.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import sqlite3
from collections.abc import Callable

from .settings import Settings

DAYS = 21
KEEP_DAYS = 30
MAX_ROWS = 100_000
KINDS = ("page", "action", "error", "note", "alert")
TOKEN_PREFIX = "argu_"  # noqa: S105 (a prefix, not a secret)

SCHEMA = """
CREATE TABLE IF NOT EXISTS usage (
    id INTEGER PRIMARY KEY,
    at REAL NOT NULL,
    kind TEXT NOT NULL,
    page TEXT NOT NULL DEFAULT '',
    name TEXT NOT NULL DEFAULT '',
    outcome TEXT NOT NULL DEFAULT '',
    ms INTEGER,
    detail TEXT NOT NULL DEFAULT '',
    signed_in INTEGER NOT NULL DEFAULT 1
);
"""


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


class Usage:
    def __init__(self, db: sqlite3.Connection, settings: Settings,
                 clock: Callable[[], float]) -> None:
        self.db, self.settings, self.clock = db, settings, clock
        with self.db:
            self.db.executescript(SCHEMA)

    # --- on and off ---

    def on(self) -> bool:
        return self.clock() < (self.settings.get("usage.until") or 0)

    def start(self, days: int = DAYS) -> None:
        now = self.clock()
        if not self.on():
            self.settings.set("usage.started", now)
        self.settings.set("usage.until", now + days * 86400)

    def stop(self) -> None:
        if self.on():
            self.settings.set("usage.until", self.clock())

    def forget(self) -> None:
        """Delete every entry and the read token; the diary stays as it was."""
        with self.db:
            self.db.execute("DELETE FROM usage")
        self.settings.set("usage.token", None)

    def _expire(self) -> None:
        until = self.settings.get("usage.until") or 0
        if until and self.clock() > until + KEEP_DAYS * 86400:
            self.forget()
            self.settings.set("usage.until", None)
            self.settings.set("usage.started", None)

    def view(self) -> dict:
        self._expire()
        n = self.db.execute("SELECT COUNT(*) FROM usage").fetchone()[0]
        notes = self.db.execute("SELECT COUNT(*) FROM usage WHERE kind = 'note'").fetchone()[0]
        until = self.settings.get("usage.until")
        return {"on": self.on(), "started": self.settings.get("usage.started"),
                "until": until, "forget_at": until and until + KEEP_DAYS * 86400,
                "entries": n, "notes": notes, "token": bool(self.settings.get("usage.token")),
                "days": DAYS}

    # --- the read token ---

    def new_token(self) -> str:
        token = TOKEN_PREFIX + secrets.token_urlsafe(32)
        self.settings.set("usage.token", _hash(token))
        return token

    def token_ok(self, header: str) -> bool:
        stored = self.settings.get("usage.token")
        scheme, _, token = header.partition(" ")
        if not stored or scheme.lower() != "bearer" or not token.startswith(TOKEN_PREFIX):
            return False
        return hmac.compare_digest(_hash(token.strip()), stored)

    # --- entries ---

    def record(self, kind: str, page: str = "", name: str = "", outcome: str = "",
               ms: int | None = None, detail: str = "", signed_in: bool = True) -> bool:
        if kind not in KINDS or not self.on():
            return False
        with self.db:
            self.db.execute(
                "INSERT INTO usage (at, kind, page, name, outcome, ms, detail, signed_in)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (self.clock(), kind, page[:200], name[:200], outcome[:40],
                 None if ms is None else max(0, min(int(ms), 86_400_000)),
                 detail[:2000], int(signed_in)))
            # A runaway page cannot fill the disk: the oldest go first.
            self.db.execute("DELETE FROM usage WHERE id <= (SELECT MAX(id) FROM usage) - ?",
                            (MAX_ROWS,))
        return True

    def entries(self, since: float = 0, limit: int = 5000) -> list[dict]:
        self._expire()
        rows = self.db.execute(
            "SELECT at, kind, page, name, outcome, ms, detail, signed_in FROM usage"
            " WHERE at > ? ORDER BY at LIMIT ?", (since, max(1, min(limit, 20000))))
        return [{**dict(r), "signed_in": bool(r["signed_in"])} for r in rows]
