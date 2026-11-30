"""Per-request shop context: which database to use and whether a lab's vulnerable code path is active.

The shopper's Flask session carries ``env = {"lab": id, "mode": "vulnerable"|"secure", "gen": generation}`` set by a
signed launch ticket from the academy. Without it, the shop serves the live store with the secure code only.
Nothing here is ever rendered to the shopper.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from ..config import Settings
from ..db.engines import Database
from ..labs import catalog
from ..labs.runtime import LabRun
from . import vulnerable


@dataclass
class ShopContext:
    db: Database
    settings: Settings
    run: LabRun | None = None

    @property
    def engine(self) -> str:
        return self.db.engine

    @property
    def lab_id(self) -> str:
        return self.run.lab.id if self.run else "live"

    @property
    def verbose_errors(self) -> bool:
        return bool(self.run and self.run.vulnerable and self.run.lab.verbose_errors)

    def vuln(self, feature: str) -> Callable | None:
        """Return the vulnerable implementation for ``feature`` if (and only if) the active lab targets it."""
        if not self.run or not self.run.vulnerable or self.run.lab.feature != feature:
            return None
        spec = vulnerable.for_lab(self.run.lab.id)
        if spec is None or spec.engine != self.db.engine:
            return None
        return spec.func

    def close(self) -> None:
        self.db.close()


def lab_database(settings: Settings, inst: dict) -> Database:
    """Connect to a lab instance with its own least-privilege account (no admin credentials needed)."""
    engine = inst["engine"]
    label = inst["lab_id"]
    if engine == "sqlite":
        return Database("sqlite", label=label, path=str(settings.data_dir / "sqlite" / f"{inst['db_name']}.db"))
    host, port = {
        "mysql": (settings.mysql_host, settings.mysql_port),
        "postgres": (settings.pg_host, settings.pg_port),
        "mssql": (settings.mssql_host, settings.mssql_port),
    }[engine]
    return Database(engine, label=label, host=host, port=port, user=inst["db_user"], password=inst["db_password"],
                    database=inst["db_name"])


def lab_known(lab_id: str) -> bool:
    return catalog.get(lab_id) is not None
