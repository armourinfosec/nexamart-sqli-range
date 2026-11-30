"""Training state: lab instances, events and progress.

Stored in the ``nexamart_academy`` MySQL schema under Docker (lab database accounts have no access to it) or
in a local SQLite file in preview mode. All statements here are parameterised.
"""
from __future__ import annotations

import json
import secrets
import threading
import time
from datetime import datetime, timezone
from typing import Any

from ..db.engines import Database

_DDL = {
    "mysql": [
        "CREATE TABLE IF NOT EXISTS settings (setting_key VARCHAR(64) NOT NULL PRIMARY KEY, setting_value TEXT NOT NULL) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
        """CREATE TABLE IF NOT EXISTS lab_instances (
            lab_id VARCHAR(16) NOT NULL PRIMARY KEY, engine VARCHAR(16) NOT NULL, db_name VARCHAR(64) NULL,
            db_user VARCHAR(64) NULL, db_password VARCHAR(128) NULL, generation INT NOT NULL DEFAULT 0,
            status VARCHAR(16) NOT NULL, status_detail TEXT NULL, secrets_json TEXT NULL, solved_at DATETIME NULL,
            solved_how VARCHAR(255) NULL, provisioned_at DATETIME NULL, reset_count INT NOT NULL DEFAULT 0
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4""",
        """CREATE TABLE IF NOT EXISTS lab_events (
            id INT NOT NULL AUTO_INCREMENT PRIMARY KEY, lab_id VARCHAR(16) NOT NULL, generation INT NOT NULL,
            kind VARCHAR(32) NOT NULL, message TEXT NOT NULL, created_at DATETIME NOT NULL, INDEX ix_events_lab (lab_id, id)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4""",
        """CREATE TABLE IF NOT EXISTS lab_progress (
            lab_id VARCHAR(16) NOT NULL PRIMARY KEY, hints_revealed INT NOT NULL DEFAULT 0,
            solution_viewed TINYINT NOT NULL DEFAULT 0, launched_at DATETIME NULL, first_solved_at DATETIME NULL,
            solve_count INT NOT NULL DEFAULT 0
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4""",
    ],
    "sqlite": [
        "CREATE TABLE IF NOT EXISTS settings (setting_key TEXT PRIMARY KEY, setting_value TEXT NOT NULL)",
        """CREATE TABLE IF NOT EXISTS lab_instances (
            lab_id TEXT PRIMARY KEY, engine TEXT NOT NULL, db_name TEXT, db_user TEXT, db_password TEXT,
            generation INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL, status_detail TEXT, secrets_json TEXT,
            solved_at TEXT, solved_how TEXT, provisioned_at TEXT, reset_count INTEGER NOT NULL DEFAULT 0)""",
        """CREATE TABLE IF NOT EXISTS lab_events (
            id INTEGER PRIMARY KEY, lab_id TEXT NOT NULL, generation INTEGER NOT NULL, kind TEXT NOT NULL,
            message TEXT NOT NULL, created_at TEXT NOT NULL)""",
        """CREATE TABLE IF NOT EXISTS lab_progress (
            lab_id TEXT PRIMARY KEY, hints_revealed INTEGER NOT NULL DEFAULT 0, solution_viewed INTEGER NOT NULL DEFAULT 0,
            launched_at TEXT, first_solved_at TEXT, solve_count INTEGER NOT NULL DEFAULT 0)""",
    ],
}


def _now() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None).replace(microsecond=0)


class StateStore:
    def __init__(self, db: Database):
        if db.engine not in _DDL:
            raise ValueError("state store must be MySQL or SQLite")
        self.db = db
        self._cache: dict[str, tuple[float, dict | None]] = {}
        self._lock = threading.Lock()

    def ensure_schema(self) -> None:
        for st in _DDL[self.db.engine]:
            self.db.execute(st)

    # ------------------------------------------------------------------ settings
    def setting(self, key: str) -> str | None:
        row = self.db.one("SELECT setting_value FROM settings WHERE setting_key = %s", (key,))
        return row["setting_value"] if row else None

    def set_setting(self, key: str, value: str) -> None:
        if self.setting(key) is None:
            self.db.execute("INSERT INTO settings (setting_key, setting_value) VALUES (%s, %s)", (key, value))
        else:
            self.db.execute("UPDATE settings SET setting_value = %s WHERE setting_key = %s", (value, key))

    def secret_setting(self, key: str) -> str:
        """Return a random secret stored under ``key``, creating it on first use."""
        value = self.setting(key)
        if value is None:
            value = secrets.token_hex(32)
            try:
                self.db.execute("INSERT INTO settings (setting_key, setting_value) VALUES (%s, %s)", (key, value))
            except Exception:
                value = self.setting(key) or value
        return value

    # ------------------------------------------------------------------ instances
    def instance(self, lab_id: str, max_age: float = 0.0) -> dict | None:
        if max_age:
            with self._lock:
                hit = self._cache.get(lab_id)
                if hit and time.monotonic() - hit[0] < max_age:
                    return hit[1]
        row = self.db.one("SELECT * FROM lab_instances WHERE lab_id = %s", (lab_id,))
        if row:
            row["secrets"] = json.loads(row.get("secrets_json") or "{}")
        with self._lock:
            self._cache[lab_id] = (time.monotonic(), row)
        return row

    def instances(self) -> dict[str, dict]:
        out = {}
        for row in self.db.query("SELECT * FROM lab_instances"):
            row["secrets"] = json.loads(row.get("secrets_json") or "{}")
            out[row["lab_id"]] = row
        return out

    def save_instance(self, lab_id: str, **fields: Any) -> None:
        if "secrets" in fields:
            fields["secrets_json"] = json.dumps(fields.pop("secrets"))
        existing = self.db.one("SELECT lab_id FROM lab_instances WHERE lab_id = %s", (lab_id,))
        if existing:
            if fields:
                sets = ", ".join(f"{k} = %s" for k in fields)
                self.db.execute(f"UPDATE lab_instances SET {sets} WHERE lab_id = %s", (*fields.values(), lab_id))
        else:
            fields.setdefault("status", "pending")
            fields.setdefault("engine", "")
            cols = ["lab_id", *fields]
            self.db.execute(
                f"INSERT INTO lab_instances ({', '.join(cols)}) VALUES ({', '.join(['%s'] * len(cols))})",
                (lab_id, *fields.values()),
            )
        with self._lock:
            self._cache.pop(lab_id, None)

    # ------------------------------------------------------------------ events and completion
    def event(self, lab_id: str, generation: int, kind: str, message: str) -> None:
        self.db.execute(
            "INSERT INTO lab_events (lab_id, generation, kind, message, created_at) VALUES (%s, %s, %s, %s, %s)",
            (lab_id, generation, kind, message[:2000], _now()),
        )

    def events(self, lab_id: str | None = None, limit: int = 30) -> list[dict]:
        limit = int(limit)
        if lab_id:
            return self.db.query(
                f"SELECT * FROM lab_events WHERE lab_id = %s ORDER BY id DESC LIMIT {limit}", (lab_id,))
        return self.db.query(f"SELECT * FROM lab_events ORDER BY id DESC LIMIT {limit}")

    def mark_solved(self, lab_id: str, generation: int, how: str) -> bool:
        """Record completion for the current generation. Returns True when newly solved."""
        changed = self.db.execute(
            "UPDATE lab_instances SET solved_at = %s, solved_how = %s WHERE lab_id = %s AND generation = %s AND solved_at IS NULL",
            (_now(), how[:250], lab_id, generation),
        )
        if not changed:
            return False
        self._ensure_progress(lab_id)
        self.db.execute(
            "UPDATE lab_progress SET solve_count = solve_count + 1, first_solved_at = COALESCE(first_solved_at, %s) WHERE lab_id = %s",
            (_now(), lab_id),
        )
        self.event(lab_id, generation, "solved", how)
        with self._lock:
            self._cache.pop(lab_id, None)
        return True

    # ------------------------------------------------------------------ progress
    def _ensure_progress(self, lab_id: str) -> None:
        if not self.db.one("SELECT lab_id FROM lab_progress WHERE lab_id = %s", (lab_id,)):
            try:
                self.db.execute("INSERT INTO lab_progress (lab_id) VALUES (%s)", (lab_id,))
            except Exception:
                pass

    def progress(self) -> dict[str, dict]:
        return {r["lab_id"]: r for r in self.db.query("SELECT * FROM lab_progress")}

    def reveal_hint(self, lab_id: str, total: int) -> int:
        self._ensure_progress(lab_id)
        self.db.execute(
            "UPDATE lab_progress SET hints_revealed = hints_revealed + 1 WHERE lab_id = %s AND hints_revealed < %s",
            (lab_id, total),
        )
        row = self.db.one("SELECT hints_revealed FROM lab_progress WHERE lab_id = %s", (lab_id,))
        return int(row["hints_revealed"]) if row else 0

    def view_solution(self, lab_id: str) -> None:
        self._ensure_progress(lab_id)
        self.db.execute("UPDATE lab_progress SET solution_viewed = 1 WHERE lab_id = %s", (lab_id,))

    def launched(self, lab_id: str) -> None:
        self._ensure_progress(lab_id)
        self.db.execute("UPDATE lab_progress SET launched_at = %s WHERE lab_id = %s", (_now(), lab_id))

    def reset_progress(self) -> None:
        self.db.execute("DELETE FROM lab_progress")
        self.db.execute("UPDATE lab_instances SET solved_at = NULL, solved_how = NULL")
        with self._lock:
            self._cache.clear()
