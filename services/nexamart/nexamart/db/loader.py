"""Create the NexaMart schema in a database and load the deterministic seed data."""
from __future__ import annotations

from datetime import datetime

from . import schema, seed
from .engines import Database


def create_schema(db: Database) -> None:
    for statement in schema.ddl(db.engine):
        db.execute(statement)


def load_seed(db: Database, now: datetime | None = None) -> dict[str, int]:
    data = seed.generate(now)
    counts: dict[str, int] = {}
    for table in schema.TABLE_NAMES:
        rows = data.get(table, [])
        counts[table] = len(rows)
        if not rows:
            continue
        cols = schema.columns(table)
        statement = f"INSERT INTO {table} ({', '.join(cols)}) VALUES ({', '.join(['%s'] * len(cols))})"
        values = [[r.get(c) for c in cols] for r in rows]
        if db.engine == "mssql":
            # explicit ids into IDENTITY columns; one batch per chunk keeps the session setting in scope
            for i in range(0, len(values), 200):
                chunk = values[i:i + 200]
                db.execute(f"SET IDENTITY_INSERT {table} ON")
                db.executemany(statement, chunk)
                db.execute(f"SET IDENTITY_INSERT {table} OFF")
        else:
            for i in range(0, len(values), 500):
                db.executemany(statement, values[i:i + 500])
        if db.engine == "postgres":
            db.execute(f"SELECT setval(pg_get_serial_sequence('{table}', 'id'), (SELECT COALESCE(MAX(id), 1) FROM {table}))")
    return counts


def build(db: Database, now: datetime | None = None) -> dict[str, int]:
    create_schema(db)
    return load_seed(db, now)
