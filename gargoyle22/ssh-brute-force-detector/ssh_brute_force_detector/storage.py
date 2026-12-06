"""SQLite state and audit trail. Event insertion and input checkpoints commit together."""

from contextlib import contextmanager
import json
import os
from pathlib import Path
import sqlite3


SCHEMA = """
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS checkpoints(source TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS events(
 event_id TEXT PRIMARY KEY, timestamp REAL NOT NULL, host TEXT NOT NULL,
 ip TEXT NOT NULL, username TEXT NOT NULL, result TEXT NOT NULL,
 disposition TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS events_ip_time ON events(ip,timestamp);
CREATE INDEX IF NOT EXISTS events_time ON events(timestamp);
CREATE TABLE IF NOT EXISTS bans(
 ip TEXT NOT NULL, mode TEXT NOT NULL, state TEXT NOT NULL,
 created_at REAL NOT NULL, expires_at REAL NOT NULL, reason TEXT NOT NULL,
 last_error TEXT, PRIMARY KEY(ip,mode)
);
CREATE TABLE IF NOT EXISTS actions(
 id INTEGER PRIMARY KEY AUTOINCREMENT, ip TEXT, mode TEXT NOT NULL,
 operation TEXT NOT NULL, status TEXT NOT NULL, created_at REAL NOT NULL,
 completed_at REAL, expires_at REAL, detail TEXT NOT NULL,
 attempts INTEGER NOT NULL DEFAULT 0, retry_at REAL NOT NULL DEFAULT 0,
 error TEXT
);
CREATE INDEX IF NOT EXISTS actions_pending ON actions(mode,status,retry_at);
CREATE TABLE IF NOT EXISTS counters(name TEXT PRIMARY KEY, value INTEGER NOT NULL);
"""


class Store:
    def __init__(self, path: str):
        self.path = path
        if path != ":memory:":
            target = Path(path).expanduser()
            target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            if target.is_symlink():
                raise ValueError("Refusing a symlink database")
            if not target.exists():
                fd = os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                os.close(fd)
        self.conn = sqlite3.connect(path, timeout=10)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=FULL")
        self.conn.execute("PRAGMA busy_timeout=10000")
        version = self.conn.execute("PRAGMA user_version").fetchone()[0]
        if version not in (0, 1):
            self.conn.close()
            raise ValueError(f"Unsupported database schema version {version}")
        self.conn.executescript(SCHEMA)
        self.conn.execute("PRAGMA user_version=1")
        self.conn.commit()

    @contextmanager
    def transaction(self):
        with self.conn:
            self.conn.execute("BEGIN IMMEDIATE")
            yield

    def close(self):
        self.conn.close()

    def checkpoint(self, source: str) -> dict | None:
        row = self.conn.execute("SELECT value FROM checkpoints WHERE source=?", (source,)).fetchone()
        return json.loads(row[0]) if row else None

    def save_checkpoint(self, source: str | None, checkpoint: dict | None):
        if source is not None and checkpoint is not None:
            self.conn.execute("INSERT INTO checkpoints VALUES(?,?) ON CONFLICT(source) DO UPDATE SET value=excluded.value", (source, json.dumps(checkpoint, sort_keys=True)))

    def count(self, name: str, amount: int = 1):
        self.conn.execute("INSERT INTO counters VALUES(?,?) ON CONFLICT(name) DO UPDATE SET value=value+excluded.value", (name, amount))

    def audit(self, operation: str, detail: str, now: float, *, ip=None, mode="dry-run", status="done", expires_at=None) -> int:
        cursor = self.conn.execute("INSERT INTO actions(ip,mode,operation,status,created_at,completed_at,expires_at,detail) VALUES(?,?,?,?,?,?,?,?)", (ip, mode, operation, status, now, now if status == "done" else None, expires_at, detail))
        return cursor.lastrowid

    def bans(self) -> list[dict]:
        return [dict(row) for row in self.conn.execute("SELECT * FROM bans ORDER BY created_at DESC")]

    def events(self, limit=20) -> list[dict]:
        return [dict(row) for row in self.conn.execute("SELECT * FROM events ORDER BY timestamp DESC, event_id LIMIT ?", (limit,))]

    def status(self) -> dict:
        return {
            "database": self.path,
            "events_retained": self.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0],
            "bans": self.bans(),
            "pending_actions": self.conn.execute("SELECT COUNT(*) FROM actions WHERE status IN ('pending','failed')").fetchone()[0],
            "counters": dict(self.conn.execute("SELECT name,value FROM counters")),
            "health": {r[0]: json.loads(r[1]) for r in self.conn.execute("SELECT key,value FROM meta")},
            "note": "Stored state; use check to inspect prerequisites. Firewall state may change while monitoring is stopped.",
        }

    def health(self, name: str, value):
        self.conn.execute("INSERT INTO meta VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (name, json.dumps(value)))

    def prune(self, now: float, retention_days: int, max_events: int):
        cutoff = now - retention_days * 86400
        self.conn.execute("DELETE FROM events WHERE timestamp < ?", (cutoff,))
        count = self.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        overflow = max(0, count - max_events)
        if overflow:
            self.conn.execute("DELETE FROM events WHERE event_id IN (SELECT event_id FROM events ORDER BY timestamp LIMIT ?)", (overflow,))
            self.count("events_evicted_capacity", overflow)
        self.conn.execute("DELETE FROM actions WHERE status NOT IN ('pending','failed') AND created_at < ?", (cutoff,))
        # Cap audit rows as well; never discard pending firewall operations.
        self.conn.execute("DELETE FROM actions WHERE id IN (SELECT id FROM actions WHERE status NOT IN ('pending','failed') ORDER BY id DESC LIMIT -1 OFFSET ?)", (max_events,))
        self.conn.execute("DELETE FROM bans WHERE state IN ('expired','released') AND expires_at < ?", (cutoff,))
        return overflow
