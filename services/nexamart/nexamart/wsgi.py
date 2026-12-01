"""WSGI entry points used by Gunicorn inside Docker Compose.

    gunicorn 'nexamart.wsgi:storefront_app()'
    gunicorn 'nexamart.wsgi:academy_app()'
"""
from __future__ import annotations

import logging
import time

from .config import settings
from .db.engines import Database
from .labs.provisioner import Provisioner
from .labs.state import StateStore

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("nexamart.wsgi")


def _state(create: bool, timeout: float = 300) -> StateStore:
    s = settings()
    end = time.monotonic() + timeout
    last = None
    while time.monotonic() < end:
        try:
            st = StateStore(Database.from_dsn(s.state_dsn, label="state"))
            if create:
                st.ensure_schema()
            else:
                st.db.scalar("SELECT COUNT(*) AS n FROM lab_instances")
            return st
        except Exception as exc:  # database still starting, or academy has not created the schema yet
            last = exc
            time.sleep(2)
    raise RuntimeError(f"training state store unavailable: {last}")


def storefront_app():
    from .storefront import create_app

    return create_app(settings(), _state(create=False))


def academy_app():
    from .academy import create_app

    s = settings()
    st = _state(create=True)
    app = create_app(s, st, Provisioner(s, st), start_threads=True)
    banner = (f"\n{'=' * 64}\n  NexaMart shop (business app):   {s.storefront_url}\n"
              f"  Security Academy (labs):        {s.academy_url}\n"
              f"  Published on {s.bind_address} only. Stop and remove with: ./nexamart down\n{'=' * 64}")
    log.info(banner)
    return app
