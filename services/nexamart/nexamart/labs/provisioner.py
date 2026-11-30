"""Provision, reset and connect to isolated lab instances.

Each lab instance gets
  * its own database (MySQL schema ``lab_<id>``, PostgreSQL database ``lab_<id>``, SQLite file, or SQL Server
    database), cloned from a template that is built once from ``nexamart.db.schema`` + ``nexamart.db.seed``;
  * its own least-privilege database account (SELECT/INSERT/UPDATE/DELETE on that database only), so an injection
    in one lab can never see another lab or the training state;
  * fresh random secrets (administrator password, reset token, internal coupon code, ...), so solutions cannot be
    copied from the source code or from a previous attempt.

Only the academy runs this module; it holds the engines' admin credentials. Every statement that contains a
value uses driver parameters; identifiers (database and account names) are generated here from a fixed alphabet.
"""
from __future__ import annotations

import logging
import secrets
import shutil
import string
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

from ..config import Settings
from ..db import loader, schema, seed
from ..db.engines import Database, DatabaseError
from . import catalog
from .state import StateStore

log = logging.getLogger("nexamart.provisioner")

TEMPLATE_VERSION = "2024.11.30-4"
ALNUM = string.ascii_lowercase + string.digits


def rand(n: int, alphabet: str = ALNUM) -> str:
    return "".join(secrets.choice(alphabet) for _ in range(n))


def _ident(value: str) -> str:
    if not value or any(ch not in ALNUM + "_" for ch in value):
        raise ValueError(f"unsafe identifier {value!r}")
    return value


def new_secrets(lab: catalog.Lab | None, settings: Settings) -> dict:
    return {
        "admin_password": secrets.token_urlsafe(18),
        "reset_token": rand(20),
        "internal_coupon": "NXSTAFF-" + rand(6, string.ascii_uppercase + string.digits),
        "target_email": f"dana.whitfield.{rand(4)}@example.org",
        "target_phone": f"+1-720-555-01{secrets.randbelow(100):02d}",
        "kb_key": "hdsync_prod_" + rand(24),
        "marker": rand(6, string.ascii_letters + string.digits),
        "collab_id": rand(10),
        "collab_domain": "",  # filled below
    }


def apply_secrets(db: Database, sec: dict) -> None:
    """Write per-instance secrets into a freshly cloned lab database (parameterised)."""
    salt = seed.new_salt()
    db.execute("UPDATE users SET password_hash = %s, password_salt = %s WHERE id = %s",
               (seed.hash_password(sec["admin_password"], salt), salt, seed.ADMIN_ID))
    db.execute("DELETE FROM password_resets WHERE user_id = %s", (seed.ADMIN_ID,))
    now = datetime.now(timezone.utc).replace(tzinfo=None).replace(microsecond=0)
    db.insert("password_resets", {"user_id": seed.ADMIN_ID, "token": sec["reset_token"], "requested_ip": "10.20.4.17",
                                  "created_at": now - timedelta(minutes=12), "expires_at": now + timedelta(days=3),
                                  "used_at": None})
    db.execute("UPDATE coupons SET code = %s WHERE id = %s", (sec["internal_coupon"], seed.INTERNAL_COUPON_ID))
    db.execute("UPDATE users SET email = %s, phone = %s WHERE id = %s",
               (sec["target_email"], sec["target_phone"], seed.TARGET_CUSTOMER_ID))
    db.execute("UPDATE kb_integrations SET api_key = %s WHERE id = 3", (sec["kb_key"],))


# ====================================================================== engine controllers
class EngineControl:
    engine = ""

    def __init__(self, settings: Settings):
        self.settings = settings
        self.lock = threading.Lock()

    def available(self) -> bool:
        raise NotImplementedError

    def ensure_template(self, state: StateStore) -> None:
        raise NotImplementedError

    def create(self, db_name: str, db_user: str, db_password: str, old_user: str | None) -> None:
        raise NotImplementedError

    def lab_db(self, inst: dict, label: str = "") -> Database:
        raise NotImplementedError

    def admin_lab_db(self, db_name: str) -> Database:
        raise NotImplementedError


class SQLiteControl(EngineControl):
    engine = "sqlite"

    @property
    def root(self) -> Path:
        p = self.settings.data_dir / "sqlite"
        p.mkdir(parents=True, exist_ok=True)
        return p

    def available(self) -> bool:
        return True

    def _template(self) -> Path:
        return self.root / f"template-{TEMPLATE_VERSION}.db"

    def ensure_template(self, state: StateStore) -> None:
        t = self._template()
        if t.exists():
            return
        tmp = t.with_suffix(".building")
        tmp.unlink(missing_ok=True)
        db = Database("sqlite", path=str(tmp))
        loader.build(db)
        db.close()
        tmp.rename(t)

    def create(self, db_name, db_user, db_password, old_user) -> None:
        target = self.root / f"{_ident(db_name)}.db"
        tmp = target.with_suffix(".tmp")
        shutil.copyfile(self._template(), tmp)
        tmp.replace(target)

    def lab_db(self, inst, label="") -> Database:
        return Database("sqlite", label=label or inst["lab_id"], path=str(self.root / f"{_ident(inst['db_name'])}.db"))

    def admin_lab_db(self, db_name) -> Database:
        return Database("sqlite", path=str(self.root / f"{_ident(db_name)}.db"))


class MySQLControl(EngineControl):
    engine = "mysql"

    @property
    def TEMPLATE(self) -> str:
        return _ident(f"{self.settings.lab_prefix}nexamart_template")

    def admin(self, database: str | None = None) -> Database:
        s = self.settings
        return Database("mysql", host=s.mysql_host, port=s.mysql_port, user=s.mysql_admin_user,
                        password=s.mysql_admin_password, database=database)

    def available(self) -> bool:
        return bool(self.settings.mysql_host) and self.admin().ping()

    def ensure_template(self, state: StateStore) -> None:
        if state.setting(f"template:mysql:{self.TEMPLATE}") == TEMPLATE_VERSION:
            return
        adm = self.admin()
        adm.execute(f"DROP DATABASE IF EXISTS {self.TEMPLATE}")
        adm.execute(f"CREATE DATABASE {self.TEMPLATE} CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci")
        adm.close()
        tdb = self.admin(self.TEMPLATE)
        loader.build(tdb)
        tdb.close()
        state.set_setting(f"template:mysql:{self.TEMPLATE}", TEMPLATE_VERSION)

    def create(self, db_name, db_user, db_password, old_user) -> None:
        db_name, db_user = _ident(db_name), _ident(db_user)
        adm = self.admin()
        try:
            if old_user:
                adm.execute(f"DROP USER IF EXISTS '{_ident(old_user)}'@'%'")
            adm.execute(f"DROP DATABASE IF EXISTS {db_name}")
            adm.execute(f"CREATE DATABASE {db_name} CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci")
            for table in schema.TABLE_NAMES:
                adm.execute(f"CREATE TABLE {db_name}.{table} LIKE {self.TEMPLATE}.{table}")
                adm.execute(f"INSERT INTO {db_name}.{table} SELECT * FROM {self.TEMPLATE}.{table}")
            adm.execute(f"DROP USER IF EXISTS '{db_user}'@'%'")
            adm.execute(f"CREATE USER '{db_user}'@'%%' IDENTIFIED BY %s WITH MAX_USER_CONNECTIONS 24", (db_password,))
            adm.execute(f"GRANT SELECT, INSERT, UPDATE, DELETE ON {db_name}.* TO '{db_user}'@'%'")
        finally:
            adm.close()

    def drop_user(self, user: str) -> None:
        adm = self.admin()
        try:
            adm.execute(f"DROP USER IF EXISTS '{_ident(user)}'@'%'")
        finally:
            adm.close()

    def lab_db(self, inst, label="") -> Database:
        s = self.settings
        return Database("mysql", label=label or inst["lab_id"], host=s.mysql_host, port=s.mysql_port,
                        user=inst["db_user"], password=inst["db_password"], database=inst["db_name"])

    def admin_lab_db(self, db_name) -> Database:
        return self.admin(db_name)


class PostgresControl(EngineControl):
    engine = "postgres"

    @property
    def TEMPLATE(self) -> str:
        return _ident(f"{self.settings.lab_prefix}nexamart_template")

    def admin(self, database: str = "postgres") -> Database:
        s = self.settings
        return Database("postgres", host=s.pg_host, port=s.pg_port, user=s.pg_admin_user,
                        password=s.pg_admin_password, database=database)

    def available(self) -> bool:
        return bool(self.settings.pg_host) and self.admin().ping()

    def extensions(self) -> list[str]:
        try:
            adm = self.admin()
            rows = adm.query("SELECT name FROM pg_available_extensions WHERE name IN ('dblink', 'http')")
            adm.close()
            return sorted(r["name"] for r in rows)
        except Exception:
            return []

    def ensure_template(self, state: StateStore) -> None:
        if state.setting(f"template:postgres:{self.TEMPLATE}") == TEMPLATE_VERSION:
            return
        adm = self.admin()
        adm.execute("REVOKE CONNECT ON DATABASE postgres FROM PUBLIC")
        if adm.one("SELECT 1 AS x FROM pg_database WHERE datname = %s", (self.TEMPLATE,)):
            adm.execute(f"ALTER DATABASE {self.TEMPLATE} IS_TEMPLATE false")
            adm.execute(f"DROP DATABASE {self.TEMPLATE} WITH (FORCE)")
        adm.execute(f"CREATE DATABASE {self.TEMPLATE}")
        adm.execute(f"REVOKE CONNECT ON DATABASE {self.TEMPLATE} FROM PUBLIC")
        adm.close()
        tdb = self.admin(self.TEMPLATE)
        for ext in self.extensions():
            tdb.execute(f"CREATE EXTENSION IF NOT EXISTS {_ident(ext)}")
        tdb.execute("REVOKE CREATE ON SCHEMA public FROM PUBLIC")
        loader.build(tdb)
        tdb.close()
        adm = self.admin()
        adm.execute(f"ALTER DATABASE {self.TEMPLATE} IS_TEMPLATE true")
        adm.close()
        state.set_setting(f"template:postgres:{self.TEMPLATE}", TEMPLATE_VERSION)

    def create(self, db_name, db_user, db_password, old_user) -> None:
        db_name, db_user = _ident(db_name), _ident(db_user)
        adm = self.admin()
        try:
            adm.execute(f"DROP DATABASE IF EXISTS {db_name} WITH (FORCE)")
            for user in {old_user, db_user} - {None, ""}:
                if adm.one("SELECT 1 AS x FROM pg_roles WHERE rolname = %s", (user,)):
                    adm.execute(f"DROP ROLE {_ident(user)}")
            adm.execute(f"CREATE DATABASE {db_name} TEMPLATE {self.TEMPLATE}")
            # role passwords cannot be bound as parameters in DDL; the value is generated from [a-z0-9]
            adm.execute(f"CREATE ROLE {db_user} LOGIN PASSWORD '{_ident(db_password)}' CONNECTION LIMIT 24")
            adm.execute(f"ALTER ROLE {db_user} SET statement_timeout = '{int(self.settings.max_query_s + 3)}s'")
            adm.execute(f"REVOKE CONNECT ON DATABASE {db_name} FROM PUBLIC")
            adm.execute(f"GRANT CONNECT ON DATABASE {db_name} TO {db_user}")
        finally:
            adm.close()
        ldb = self.admin(db_name)
        try:
            ldb.execute(f"GRANT USAGE ON SCHEMA public TO {db_user}")
            ldb.execute(f"GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO {db_user}")
            ldb.execute(f"GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO {db_user}")
        finally:
            ldb.close()

    def lab_db(self, inst, label="") -> Database:
        s = self.settings
        return Database("postgres", label=label or inst["lab_id"], host=s.pg_host, port=s.pg_port,
                        user=inst["db_user"], password=inst["db_password"], database=inst["db_name"])

    def admin_lab_db(self, db_name) -> Database:
        return self.admin(db_name)


class MSSQLControl(EngineControl):
    engine = "mssql"

    def admin(self, database: str = "master") -> Database:
        s = self.settings
        return Database("mssql", host=s.mssql_host, port=s.mssql_port, user=s.mssql_admin_user,
                        password=s.mssql_admin_password, database=database)

    def available(self) -> bool:
        if not self.settings.mssql_host:
            return False
        import socket

        try:
            socket.getaddrinfo(self.settings.mssql_host, self.settings.mssql_port)
        except OSError:
            return False
        return self.admin().ping()

    def ensure_template(self, state: StateStore) -> None:
        return None  # SQL Server instances are built directly from the schema and seed

    def create(self, db_name, db_user, db_password, old_user) -> None:
        db_name, db_user = _ident(db_name), _ident(db_user)
        adm = self.admin()
        try:
            if adm.one("SELECT 1 AS x FROM sys.databases WHERE name = %s", (db_name,)):
                adm.execute(f"ALTER DATABASE {db_name} SET SINGLE_USER WITH ROLLBACK IMMEDIATE")
                adm.execute(f"DROP DATABASE {db_name}")
            for user in {old_user, db_user} - {None, ""}:
                if adm.one("SELECT 1 AS x FROM sys.server_principals WHERE name = %s", (user,)):
                    adm.execute(f"DROP LOGIN {_ident(user)}")
            adm.execute(f"CREATE DATABASE {db_name}")
            adm.execute(f"CREATE LOGIN {db_user} WITH PASSWORD = '{_ident(db_password)}', CHECK_POLICY = OFF, DEFAULT_DATABASE = {db_name}")
        finally:
            adm.close()
        ldb = self.admin(db_name)
        try:
            loader.build(ldb)
            ldb.execute(f"CREATE USER {db_user} FOR LOGIN {db_user}")
            ldb.execute(f"ALTER ROLE db_datareader ADD MEMBER {db_user}")
            ldb.execute(f"ALTER ROLE db_datawriter ADD MEMBER {db_user}")
        finally:
            ldb.close()

    def lab_db(self, inst, label="") -> Database:
        s = self.settings
        return Database("mssql", label=label or inst["lab_id"], host=s.mssql_host, port=s.mssql_port,
                        user=inst["db_user"], password=inst["db_password"], database=inst["db_name"])

    def admin_lab_db(self, db_name) -> Database:
        return self.admin(db_name)


# ====================================================================== provisioner
class Provisioner:
    def __init__(self, settings: Settings, state: StateStore):
        self.settings = settings
        self.state = state
        self.controls: dict[str, EngineControl] = {
            "sqlite": SQLiteControl(settings), "mysql": MySQLControl(settings),
            "postgres": PostgresControl(settings), "mssql": MSSQLControl(settings),
        }
        self._availability: dict[str, bool] = {}
        self._inflight: set[str] = set()
        self._inflight_lock = threading.Lock()

    # ------------------------------------------------------------------ engines
    def refresh_availability(self) -> dict[str, bool]:
        for name, ctl in self.controls.items():
            try:
                self._availability[name] = ctl.available()
            except Exception:
                self._availability[name] = False
        return dict(self._availability)

    def engine_available(self, engine: str) -> bool:
        if engine not in self._availability:
            self.refresh_availability()
        return self._availability.get(engine, False)

    # ------------------------------------------------------------------ instances
    def lab_db(self, inst: dict) -> Database:
        return self.controls[inst["engine"]].lab_db(inst)

    def provision(self, lab_id: str, reason: str = "provision") -> dict:
        """(Re)build one lab instance from its template. Safe to call repeatedly."""
        lab = catalog.get(lab_id)
        if lab is None:
            raise KeyError(lab_id)
        with self._inflight_lock:
            if lab_id in self._inflight:
                return self.state.instance(lab_id) or {}
            self._inflight.add(lab_id)
        try:
            ctl = self.controls[lab.engine]
            inst = self.state.instance(lab_id) or {}
            generation = int(inst.get("generation") or 0) + 1
            if not self.engine_available(lab.engine) and not self.refresh_availability().get(lab.engine):
                self.state.save_instance(lab_id, engine=lab.engine, status="offline",
                                         status_detail=f"{lab.engine} is not running")
                return self.state.instance(lab_id) or {}
            self.state.save_instance(lab_id, engine=lab.engine, status="provisioning", status_detail=reason)
            with ctl.lock:
                ctl.ensure_template(self.state)
                prefix = self.settings.lab_prefix
                db_name = _ident(f"{prefix}lab_{lab.slug}")
                db_user = f"nx{prefix.rstrip('_')}_{lab.slug}_{rand(6)}" if lab.engine != "sqlite" else ""
                db_password = rand(28) if lab.engine != "sqlite" else ""
                ctl.create(db_name, db_user, db_password, inst.get("db_user"))
                sec = new_secrets(lab, self.settings)
                sec["collab_domain"] = f"{sec['collab_id']}.{self.settings.oast_domain}"
                sec["db_account"] = db_user
                adm = ctl.admin_lab_db(db_name)
                try:
                    apply_secrets(adm, sec)
                finally:
                    adm.close()
            self.state.save_instance(
                lab_id, engine=lab.engine, db_name=db_name, db_user=db_user, db_password=db_password,
                generation=generation, status="ready", status_detail="", secrets=sec, solved_at=None, solved_how=None,
                provisioned_at=datetime.now(timezone.utc).replace(tzinfo=None).replace(microsecond=0),
                reset_count=int(inst.get("reset_count") or 0) + (1 if reason == "reset" else 0),
            )
            self.state.event(lab_id, generation, reason, "Lab instance rebuilt from template with fresh secrets"
                             if reason == "reset" else "Lab instance provisioned")
            return self.state.instance(lab_id) or {}
        except Exception as exc:  # keep the dashboard usable and show why
            log.exception("provisioning %s failed", lab_id)
            self.state.save_instance(lab_id, engine=lab.engine, status="error", status_detail=str(exc)[:500])
            return self.state.instance(lab_id) or {}
        finally:
            with self._inflight_lock:
                self._inflight.discard(lab_id)

    def ensure(self, lab_id: str) -> dict:
        inst = self.state.instance(lab_id)
        if inst and inst.get("status") == "ready":
            return inst
        return self.provision(lab_id)

    def provision_all(self) -> None:
        self.refresh_availability()
        for lab in catalog.LABS:
            inst = self.state.instance(lab.id)
            if inst and inst.get("status") == "ready":
                continue
            if not self._availability.get(lab.engine):
                self.state.save_instance(lab.id, engine=lab.engine, status="offline",
                                         status_detail=f"{lab.engine} is not running")
                continue
            self.provision(lab.id)

    # ------------------------------------------------------------------ the live (non-lab) store
    def ensure_live_store(self) -> None:
        """Build the default NexaMart store used when no lab is active (always the secure code path)."""
        s = self.settings
        if s.live_dsn.startswith("sqlite:///"):
            path = Path(s.live_dsn[len("sqlite:///"):])
            marker = path.with_suffix(".version")
            if path.exists() and marker.exists() and marker.read_text() == TEMPLATE_VERSION:
                return
            path.unlink(missing_ok=True)
            db = Database("sqlite", path=str(path))
            loader.build(db)
            apply_secrets(db, new_secrets(None, s))
            db.close()
            marker.write_text(TEMPLATE_VERSION)
            return
        if self.state.setting("live:mysql") == TEMPLATE_VERSION:
            return
        ctl: MySQLControl = self.controls["mysql"]  # type: ignore[assignment]
        live = Database.from_dsn(s.live_dsn)
        name = _ident(live.kw["database"])
        with ctl.lock:
            ctl.ensure_template(self.state)
            adm = ctl.admin()
            adm.execute(f"DROP DATABASE IF EXISTS {name}")
            adm.execute(f"CREATE DATABASE {name} CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci")
            for table in schema.TABLE_NAMES:
                adm.execute(f"CREATE TABLE {name}.{table} LIKE {ctl.TEMPLATE}.{table}")
                adm.execute(f"INSERT INTO {name}.{table} SELECT * FROM {ctl.TEMPLATE}.{table}")
            adm.close()
            ldb = ctl.admin(name)
            apply_secrets(ldb, new_secrets(None, s))
            ldb.close()
        self.state.set_setting("live:mysql", TEMPLATE_VERSION)


def wait_for(fn, timeout: float = 180.0, interval: float = 2.0) -> bool:
    import time

    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            if fn():
                return True
        except DatabaseError:
            pass
        except Exception:
            pass
        time.sleep(interval)
    return False
