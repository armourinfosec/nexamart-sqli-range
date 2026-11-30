"""Engine adapters for MySQL, PostgreSQL, SQLite and Microsoft SQL Server.

Two very different kinds of query go through this module:

* ``Database.query/one/scalar/execute/insert`` — the **secure** path. SQL text is fixed, every value is
  bound as a driver parameter (``%s`` placeholders, rewritten to ``?`` for SQLite). Used by
  ``nexamart.storefront.repositories`` and by the provisioner.
* ``Database.raw`` — the **intentionally vulnerable** path. It runs a fully formed SQL string with *no*
  parameters, exactly as a vulnerable application would, and returns rows, error text and the measured
  statement time so lab validators can observe what really happened. It is only called from
  ``nexamart.storefront.vulnerable``. A watchdog cancels any statement that runs longer than
  ``LAB_MAX_QUERY_SECONDS`` and a semaphore bounds concurrent injected statements per lab.
"""
from __future__ import annotations

import re
import sqlite3
import threading
import time
from dataclasses import dataclass, field
from datetime import date, datetime
from decimal import Decimal
from typing import Any, Iterable, Sequence
from urllib.parse import unquote, urlparse

ENGINE_LABELS = {
    "mysql": "MySQL 8",
    "postgres": "PostgreSQL 16",
    "sqlite": "SQLite 3",
    "mssql": "SQL Server 2022",
}


class DatabaseError(Exception):
    """A database driver error, normalised across engines.

    ``engine_message`` is the text the database server (or driver) produced. It is what a misconfigured
    application would leak on an error page.
    """

    def __init__(self, engine: str, message: str, original: BaseException | None = None):
        super().__init__(message)
        self.engine = engine
        self.engine_message = message
        self.original = original
        self.driver_class = type(original).__module__ + "." + type(original).__name__ if original else ""


@dataclass
class RawResult:
    """Outcome of an intentionally vulnerable statement."""

    sql: str
    columns: list[str] = field(default_factory=list)
    tuples: list[tuple] = field(default_factory=list)
    error: DatabaseError | None = None
    elapsed: float = 0.0
    rowcount: int = -1
    cancelled: bool = False

    @property
    def rows(self) -> list[dict]:
        return [dict(zip(self.columns, t)) for t in self.tuples]

    @property
    def ok(self) -> bool:
        return self.error is None

    def cells(self) -> Iterable[Any]:
        for t in self.tuples:
            yield from t


def parse_dsn(dsn: str) -> tuple[str, dict]:
    """``mysql://user:pass@host:port/db`` → (engine, connect kwargs)."""
    if dsn.startswith("sqlite:///"):
        return "sqlite", {"path": dsn[len("sqlite:///"):]}
    u = urlparse(dsn)
    engine = {"mysql": "mysql", "postgres": "postgres", "postgresql": "postgres", "mssql": "mssql"}[u.scheme]
    return engine, {
        "host": u.hostname or "localhost",
        "port": u.port,
        "user": unquote(u.username or ""),
        "password": unquote(u.password or ""),
        "database": (u.path or "/").lstrip("/") or None,
    }


_PLACEHOLDER = re.compile(r"%s")

# Per-lab limiter for injected statements (keyed by Database.label)
_limiters: dict[str, threading.BoundedSemaphore] = {}
_limiters_lock = threading.Lock()


def _limiter(key: str, size: int) -> threading.BoundedSemaphore:
    with _limiters_lock:
        if key not in _limiters:
            _limiters[key] = threading.BoundedSemaphore(max(1, size))
        return _limiters[key]


def _sqlite_adapt() -> None:
    sqlite3.register_adapter(datetime, lambda d: d.isoformat(" ", "seconds"))
    sqlite3.register_adapter(date, lambda d: d.isoformat())
    sqlite3.register_adapter(Decimal, lambda d: float(d))


_sqlite_adapt()


class Database:
    """A connection factory plus helpers for one database (one lab instance, the live store, ...)."""

    def __init__(self, engine: str, label: str = "", **kw: Any):
        if engine not in ENGINE_LABELS:
            raise ValueError(f"unknown engine {engine!r}")
        self.engine = engine
        self.label = label or engine
        self.kw = kw
        self._local = threading.local()

    # ------------------------------------------------------------------ construction
    @classmethod
    def from_dsn(cls, dsn: str, label: str = "") -> "Database":
        engine, kw = parse_dsn(dsn)
        return cls(engine, label=label, **kw)

    def connect(self, timeout: float | None = None):
        """Open a new driver connection in autocommit mode."""
        kw = self.kw
        try:
            if self.engine == "sqlite":
                conn = sqlite3.connect(kw["path"], timeout=10, isolation_level=None, check_same_thread=False)
                conn.execute("PRAGMA foreign_keys = OFF")
                return conn
            if self.engine == "mysql":
                import pymysql

                return pymysql.connect(
                    host=kw.get("host"), port=kw.get("port") or 3306, user=kw.get("user"),
                    password=kw.get("password"), database=kw.get("database"), charset="utf8mb4",
                    autocommit=True, connect_timeout=8, read_timeout=(timeout or 60) + 5,
                    write_timeout=30,
                )
            if self.engine == "postgres":
                import psycopg

                return psycopg.connect(
                    host=kw.get("host"), port=kw.get("port") or 5432, user=kw.get("user"),
                    password=kw.get("password"), dbname=kw.get("database") or "postgres",
                    autocommit=True, connect_timeout=8, application_name="nexamart",
                )
            if self.engine == "mssql":
                import pymssql

                return pymssql.connect(
                    server=kw.get("host"), port=str(kw.get("port") or 1433), user=kw.get("user"),
                    password=kw.get("password"), database=kw.get("database") or "master",
                    login_timeout=8, timeout=int(timeout or 60), autocommit=True, charset="UTF-8",
                    tds_version="7.4",
                )
        except Exception as exc:  # pragma: no cover - depends on engine availability
            raise DatabaseError(self.engine, str(exc), exc) from exc
        raise AssertionError("unreachable")

    # ------------------------------------------------------------------ per-thread connection reuse
    def _conn(self):
        conn = getattr(self._local, "conn", None)
        if conn is None:
            conn = self.connect()
            self._local.conn = conn
        return conn

    def close(self) -> None:
        conn = getattr(self._local, "conn", None)
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
            self._local.conn = None

    # ------------------------------------------------------------------ dialect helpers
    def sql(self, text: str) -> str:
        """Adapt a ``%s``-placeholder statement to this engine's paramstyle."""
        if self.engine == "sqlite":
            return _PLACEHOLDER.sub("?", text)
        return text

    def limit(self, n: int, offset: int = 0) -> str:
        n, offset = int(n), int(offset)
        if self.engine == "mssql":
            return f"OFFSET {offset} ROWS FETCH NEXT {n} ROWS ONLY"
        return f"LIMIT {n} OFFSET {offset}"

    # ------------------------------------------------------------------ secure helpers
    def _run(self, text: str, params: Sequence[Any] = (), fetch: bool = True):
        conn = self._conn()
        try:
            cur = conn.cursor()
            if params:
                cur.execute(self.sql(text), tuple(params))
            else:  # no driver-side interpolation, so literal % signs (e.g. MySQL host '%') stay intact
                cur.execute(self.sql(text))
            if fetch and cur.description:
                cols = [d[0] for d in cur.description]
                rows = [dict(zip(cols, r)) for r in cur.fetchall()]
            else:
                rows = []
            rc = cur.rowcount
            lastrowid = getattr(cur, "lastrowid", None)
            cur.close()
            return rows, rc, lastrowid
        except DatabaseError:
            raise
        except Exception as exc:
            self._reset_after_error()
            raise DatabaseError(self.engine, _message(exc), exc) from exc

    def _reset_after_error(self) -> None:
        # A broken connection should not poison the next statement of this request.
        conn = getattr(self._local, "conn", None)
        if conn is None:
            return
        if self.engine == "mssql":
            self.close()

    def query(self, text: str, params: Sequence[Any] = ()) -> list[dict]:
        return self._run(text, params)[0]

    def one(self, text: str, params: Sequence[Any] = ()) -> dict | None:
        rows = self.query(text, params)
        return rows[0] if rows else None

    def scalar(self, text: str, params: Sequence[Any] = ()) -> Any:
        row = self.one(text, params)
        return next(iter(row.values())) if row else None

    def execute(self, text: str, params: Sequence[Any] = ()) -> int:
        return self._run(text, params, fetch=False)[1]

    def executemany(self, text: str, rows: Iterable[Sequence[Any]]) -> None:
        conn = self._conn()
        try:
            cur = conn.cursor()
            cur.executemany(self.sql(text), [tuple(r) for r in rows])
            cur.close()
        except Exception as exc:
            raise DatabaseError(self.engine, _message(exc), exc) from exc

    def insert(self, table: str, values: dict[str, Any]) -> int:
        cols = list(values)
        ph = ", ".join(["%s"] * len(cols))
        collist = ", ".join(cols)
        if self.engine == "postgres":
            rows, _, _ = self._run(f"INSERT INTO {table} ({collist}) VALUES ({ph}) RETURNING id", list(values.values()))
            return int(rows[0]["id"])
        if self.engine == "mssql":
            rows, _, _ = self._run(
                f"INSERT INTO {table} ({collist}) OUTPUT INSERTED.id VALUES ({ph})", list(values.values())
            )
            return int(rows[0]["id"])
        _, _, last = self._run(f"INSERT INTO {table} ({collist}) VALUES ({ph})", list(values.values()), fetch=False)
        return int(last or 0)

    def script(self, statements: Iterable[str]) -> None:
        for st in statements:
            if st.strip():
                self.execute(st)

    def ping(self) -> bool:
        try:
            conn = self.connect(timeout=5)
            cur = conn.cursor()
            cur.execute("SELECT 1")
            cur.fetchall()
            conn.close()
            return True
        except Exception:
            return False

    # ------------------------------------------------------------------ the vulnerable path
    def raw(self, statement: str, *, max_seconds: float = 12.0, concurrency: int = 4) -> RawResult:
        """Execute an attacker-influenced SQL string with no parameters.

        INTENTIONALLY UNSAFE: callers build ``statement`` by string concatenation. Bounded by a watchdog
        (cancels after ``max_seconds``) and a per-database semaphore (``concurrency``).
        """
        result = RawResult(sql=statement)
        sem = _limiter(self.label, concurrency)
        if not sem.acquire(timeout=max_seconds):
            result.error = DatabaseError(self.engine, "Too many concurrent requests. Please retry.")
            return result
        conn = None
        timer = None
        try:
            conn = self.connect(timeout=max_seconds)
            canceller = self._canceller(conn)
            fired = threading.Event()

            def _cancel() -> None:
                fired.set()
                try:
                    canceller()
                except Exception:
                    pass

            timer = threading.Timer(max_seconds, _cancel)
            timer.daemon = True
            start = time.perf_counter()
            timer.start()
            try:
                cur = conn.cursor()
                cur.execute(statement)
                if cur.description:
                    result.columns = [d[0] for d in cur.description]
                    result.tuples = [tuple(r) for r in cur.fetchall()]
                result.rowcount = cur.rowcount
                # PostgreSQL / SQL Server may return several result sets for stacked statements:
                # keep the first one (what the application renders) but drain the rest so their
                # side effects and delays happen, as they would in the real driver call.
                if self.engine in ("postgres", "mssql"):
                    while _nextset(cur):
                        if cur.description:
                            try:
                                cur.fetchall()
                            except Exception:
                                pass
                cur.close()
            except Exception as exc:
                result.error = DatabaseError(self.engine, _message(exc), exc)
            finally:
                result.elapsed = time.perf_counter() - start
                timer.cancel()
            result.cancelled = fired.is_set()
            if result.cancelled and result.error is None:
                result.error = DatabaseError(self.engine, "Query execution was interrupted (time limit)")
        except DatabaseError as exc:
            result.error = exc
        finally:
            if timer is not None:
                timer.cancel()
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
            sem.release()
        return result

    def _canceller(self, conn):
        if self.engine == "sqlite":
            return conn.interrupt
        if self.engine == "postgres":
            return getattr(conn, "cancel_safe", conn.cancel)
        if self.engine == "mysql":
            thread_id = conn.thread_id()

            def kill() -> None:
                k = self.connect(timeout=5)
                try:
                    cur = k.cursor()
                    cur.execute(f"KILL QUERY {int(thread_id)}")
                finally:
                    k.close()

            return kill
        if self.engine == "mssql":
            def cancel() -> None:  # pymssql enforces the per-connection query timeout itself
                try:
                    conn.cancel()
                except Exception:
                    pass

            return cancel
        return lambda: None


def _nextset(cur) -> bool:
    try:
        return bool(cur.nextset())
    except Exception:
        return False


def _message(exc: BaseException) -> str:
    """Return the server/driver message the way it would typically be printed."""
    mod = type(exc).__module__
    if mod.startswith("pymysql") and getattr(exc, "args", None) and len(exc.args) >= 2:
        return f"({exc.args[0]}, \"{exc.args[1]}\")"
    if mod.startswith("pymssql") and getattr(exc, "args", None):
        a = exc.args
        if len(a) >= 2 and isinstance(a[1], (bytes, bytearray)):
            text = a[1].decode("utf-8", "replace")
            text = text.split("DB-Lib error")[0].strip()
            return f"Msg {a[0]}: {text}"
    return str(exc).strip()
