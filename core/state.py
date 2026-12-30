"""SQLite-backed shared state: assets, URLs, params, findings, sessions.

All agents read from and write to this one store, which is what lets the
pipeline resume between phases and lets the triage/report agents see
everything the scanning agents discovered.
"""
from __future__ import annotations

import json
import os
import sqlite3
import time
from dataclasses import dataclass, field

SCHEMA = """
CREATE TABLE IF NOT EXISTS subdomains (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    host TEXT UNIQUE, source TEXT, discovered_at TEXT);
CREATE TABLE IF NOT EXISTS urls (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    url TEXT UNIQUE, source TEXT, has_params INTEGER DEFAULT 0,
    status INTEGER DEFAULT 0, note TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS params (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT, url TEXT, method TEXT DEFAULT 'GET', source TEXT,
    UNIQUE(name, url, method));
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    vuln_type TEXT, url TEXT, param TEXT DEFAULT '', payload TEXT DEFAULT '',
    evidence TEXT DEFAULT '', severity TEXT DEFAULT 'medium',
    confidence TEXT DEFAULT 'medium', status TEXT DEFAULT 'new',
    verified INTEGER DEFAULT 0, created_at TEXT);
CREATE TABLE IF NOT EXISTS sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    host TEXT, email TEXT, label TEXT, data TEXT, created_at TEXT);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT, detail TEXT, created_at TEXT);
"""


@dataclass
class Finding:
    vuln_type: str
    url: str
    param: str = ""
    payload: str = ""
    evidence: str = ""
    severity: str = "medium"
    confidence: str = "medium"
    status: str = "new"
    verified: bool = False
    id: int = 0


class State:
    def __init__(self, db_path: str):
        os.makedirs(os.path.dirname(db_path) or ".", exist_ok=True)
        self.db = sqlite3.connect(db_path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)
        self.db.commit()

    def _now(self):
        return time.strftime("%Y-%m-%d %H:%M:%S")

    # -- assets ----------------------------------------------------------

    def add_subdomain(self, host, source="enum"):
        host = (host or "").strip().lower().rstrip(".")
        if not host:
            return
        self.db.execute(
            "INSERT OR IGNORE INTO subdomains(host, source, discovered_at) "
            "VALUES(?,?,?)", (host, source, self._now()))
        self.db.commit()

    def subdomains(self):
        return [r["host"] for r in
                self.db.execute("SELECT host FROM subdomains")]

    # -- urls --------------------------------------------------------------

    def add_url(self, url, source="crawl", status=0, note=""):
        if not url:
            return
        self.db.execute(
            "INSERT OR IGNORE INTO urls(url, source, has_params, status, note) "
            "VALUES(?,?,?,?,?)",
            (url, source, 1 if ("?" in url) else 0, status, note))
        self.db.commit()

    def urls(self, with_params=None):
        # ORDER BY id: deterministic DISCOVERY order. Without it SQLite
        # may serve the scan from the url UNIQUE index — alphabetical
        # order — silently scrambling every "first N URLs" probe window.
        q = "SELECT url FROM urls"
        if with_params is True:
            q += " WHERE has_params=1"
        elif with_params is False:
            q += " WHERE has_params=0"
        q += " ORDER BY id"
        return [r["url"] for r in self.db.execute(q)]

    def url_status(self, url):
        row = self.db.execute("SELECT status FROM urls WHERE url=?",
                               (url,)).fetchone()
        return row["status"] if row else 0

    def set_url_note(self, url, note):
        self.db.execute("UPDATE urls SET note=? WHERE url=?", (note, url))
        self.db.commit()

    # -- params -------------------------------------------------------------

    def add_param(self, name, url, method="GET", source="url"):
        if not name:
            return
        self.db.execute(
            "INSERT OR IGNORE INTO params(name, url, method, source) "
            "VALUES(?,?,?,?)", (name, url, method, source))
        self.db.commit()

    def params(self):
        return [dict(r) for r in
                self.db.execute("SELECT name, url, method, source FROM params")]

    # -- findings -------------------------------------------------------------

    def add_finding(self, f: Finding) -> int:
        cur = self.db.execute(
            "INSERT INTO findings(vuln_type, url, param, payload, evidence, "
            "severity, confidence, status, verified, created_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?)",
            (f.vuln_type, f.url, f.param, f.payload, f.evidence,
             f.severity, f.confidence, f.status,
             1 if f.verified else 0, self._now()))
        self.db.commit()
        return cur.lastrowid

    def findings(self, status=None):
        q = "SELECT * FROM findings"
        args = ()
        if status:
            q += " WHERE status=?"
            args = (status,)
        rows = self.db.execute(q + " ORDER BY id", args).fetchall()
        return [Finding(
            vuln_type=r["vuln_type"], url=r["url"], param=r["param"],
            payload=r["payload"], evidence=r["evidence"],
            severity=r["severity"], confidence=r["confidence"],
            status=r["status"], verified=bool(r["verified"]), id=r["id"])
            for r in rows]

    def update_finding(self, fid: int, **fields):
        if not fields:
            return
        cols = ", ".join(f"{k}=?" for k in fields)
        self.db.execute(f"UPDATE findings SET {cols} WHERE id=?",
                        (*fields.values(), fid))
        self.db.commit()

    def finding_count(self):
        row = self.db.execute("SELECT COUNT(*) c FROM findings").fetchone()
        return row["c"]

    # -- sessions (browser/HTTP auth state we own) -------------------------

    def save_session(self, host, email, label, data: dict):
        self.db.execute(
            "INSERT INTO sessions(host, email, label, data, created_at) "
            "VALUES(?,?,?,?,?)",
            (host, email, label, json.dumps(data), self._now()))
        self.db.commit()

    def sessions(self):
        return [{"host": r["host"], "email": r["email"], "label": r["label"],
                 "data": json.loads(r["data"])}
                for r in self.db.execute("SELECT * FROM sessions")]

    # -- events ---------------------------------------------------------------

    def add_event(self, kind, detail):
        self.db.execute(
            "INSERT INTO events(kind, detail, created_at) VALUES(?,?,?)",
            (kind, str(detail)[:4000], self._now()))
        self.db.commit()

    def events(self, kind=None):
        q, args = "SELECT * FROM events", ()
        if kind:
            q += " WHERE kind=?"
            args = (kind,)
        return [dict(r) for r in self.db.execute(q, args)]

    # -- summary -----------------------------------------------------------

    def summary(self):
        return {
            "subdomains": len(self.subdomains()),
            "urls": len(self.urls()),
            "parameterized_urls": len(self.urls(with_params=True)),
            "params": len(self.params()),
            "findings": self.finding_count(),
            "sessions": len(self.sessions()),
        }

    def close(self):
        self.db.close()
