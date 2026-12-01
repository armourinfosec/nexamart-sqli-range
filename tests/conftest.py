"""Shared fixtures: a provisioner, the shop and the academy, wired to whichever engines are reachable.

Locally (`python3 -m pytest -q tests`) only SQLite is available, so MySQL/PostgreSQL/SQL Server tests are skipped.
Inside Docker (`docker compose --profile test run --rm tests`) every engine started by Compose is exercised. Tests
use their own training-state file and a database-name prefix, so they never touch the academy's lab instances.
"""
from __future__ import annotations

import os
import re
import sys
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent  # the repository (app/) or /srv inside the image
# The package lives in services/nexamart/ in the repository and directly under /srv in the image.
PKG_ROOT = ROOT / "services" / "nexamart" if (ROOT / "services" / "nexamart" / "nexamart").is_dir() else ROOT
sys.path.insert(0, str(PKG_ROOT))

if "NEXAMART_DATA_DIR" not in os.environ:
    os.environ["NEXAMART_DATA_DIR"] = tempfile.mkdtemp(prefix="nexamart-tests-")
os.environ.setdefault("LAB_DB_PREFIX", "t_")
os.environ.setdefault("STOREFRONT_PUBLIC_URL", "http://shop.test")


def pytest_configure(config):
    config.addinivalue_line(
        "markers",
        "host: needs the repository checkout and the host's Docker CLI (launcher, README); `./nexamart test` runs these "
        "on the host and every other test inside the disposable test copy, so each test runs exactly once.")


class Env:
    def __init__(self):
        from nexamart.academy import create_app as academy_app
        from nexamart.config import reload_settings
        from nexamart.db.engines import Database
        from nexamart.labs.provisioner import Provisioner
        from nexamart.labs.state import StateStore
        from nexamart.storefront import create_app as shop_app

        self.settings = reload_settings()
        self.state = StateStore(Database.from_dsn(self.settings.state_dsn, label="state"))
        self.state.ensure_schema()
        self.prov = Provisioner(self.settings, self.state)
        self.prov.ensure_live_store()
        self.engines = self.prov.refresh_availability()
        self.shop = shop_app(self.settings, self.state)
        self.academy = academy_app(self.settings, self.state, self.prov, start_threads=False)

    # ------------------------------------------------------------------ helpers
    def require(self, engine: str) -> None:
        if not self.engines.get(engine):
            pytest.skip(f"{engine} is not running (start the Docker Compose environment to test it)")

    def fresh(self, lab_id: str) -> dict:
        inst = self.prov.provision(lab_id, reason="reset")
        assert inst.get("status") == "ready", inst.get("status_detail")
        return inst

    def client(self, lab_id: str, mode: str = "vulnerable"):
        from nexamart.labs import tickets

        inst = self.state.instance(lab_id)
        c = self.shop.test_client()
        t = tickets.issue(self.state.secret_setting("launch_ticket_secret"), lab_id, mode, int(inst["generation"]))
        r = c.get(f"/session/handoff?ticket={t}")
        assert r.status_code == 302
        return c

    def solved(self, lab_id: str) -> bool:
        return bool(self.state.instance(lab_id)["solved_at"])


def csrf(client, path: str = "/account/login") -> str:
    m = re.search(r'name="csrf_token" value="([^"]+)"', client.get(path).get_data(as_text=True))
    assert m, f"no CSRF token on {path}"
    return m.group(1)


def login(client, username: str, password: str):
    return client.post("/account/login", data={"username": username, "password": password, "csrf_token": csrf(client)})


@pytest.fixture(scope="session")
def env() -> Env:
    return Env()
