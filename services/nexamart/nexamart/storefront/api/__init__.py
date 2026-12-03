"""NexaMart's APIs, served by the shop on its own port: the mobile REST API (``/api``), the supplier SOAP services
(``/soap``), the GraphQL backend of the new web client (``/graphql``) and the Partner API (``/partners/graphql``),
plus the pages that lead to them.

Requests reach the lab instance the same way every page does: the shop session cookie set by the academy's launch
hand-off selects the lab database (``bind_context`` in ``storefront/__init__.py``). The API paths skip the pages' form
CSRF token and the page-only hooks; they authenticate with what a real API uses (API keys, WS-Security, the shop
sign-in for the first-party web client).
"""
from __future__ import annotations

import hashlib
import hmac
import re
import secrets
from datetime import date, datetime
from decimal import Decimal

from flask import current_app, g, jsonify, request

API_PREFIXES = ("/api/", "/soap/", "/graphql", "/partners/graphql")
_KEY = re.compile(r"nxk_(\d{1,9})_([0-9a-f]{24})")


def is_api_path(path: str) -> bool:
    return path == "/api" or path.startswith(API_PREFIXES)


# ---------------------------------------------------------------------- API keys (shown on the account page)
def api_key_for(user_id: int) -> str:
    secret = str(current_app.secret_key).encode()
    digest = hmac.new(secret, f"nexamart-api:{int(user_id)}".encode(), hashlib.sha256).hexdigest()[:24]
    return f"nxk_{int(user_id)}_{digest}"


def user_from_key(key: str | None) -> dict | None:
    from ..repositories import accounts as accounts_repo

    m = _KEY.fullmatch((key or "").strip())
    if not m or not hmac.compare_digest(api_key_for(int(m.group(1))), m.group(0)):
        return None
    return accounts_repo.get_user(g.ctx.db, int(m.group(1)))


def bearer_user() -> dict | None:
    auth = request.headers.get("Authorization", "")
    key = auth[7:] if auth.lower().startswith("bearer ") else request.headers.get("X-Api-Key")
    return user_from_key(key)


# ---------------------------------------------------------------------- JSON answers
def plain(value):
    if isinstance(value, datetime):
        return value.replace(microsecond=0).isoformat()
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, Decimal):
        return float(value)
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return value


def plain_rows(rows: list[dict]) -> list[dict]:
    return [{k: plain(v) for k, v in r.items()} for r in rows]


def error(status: int, code: str, message: str, headers: dict | None = None, **extra):
    resp = jsonify({"error": code, "message": message, **extra})
    resp.status_code = status
    for k, v in (headers or {}).items():
        resp.headers[k] = v
    return resp


def database_error(err) -> tuple:
    """A database error as a JSON 500. The engine's message is only included where the bound lab shows errors."""
    ref = secrets.token_hex(4).upper()
    current_app.logger.warning("API database error %s on %s: %s", ref, request.path, err.engine_message)
    extra = {"reference": ref}
    if getattr(g, "ctx", None) is not None and g.ctx.verbose_errors:
        extra["detail"] = err.engine_message
    return error(500, "internal_error", "The request could not be completed.", **extra)


def register(app) -> None:
    from .pages import bp as pages_bp
    from .rest import bp as rest_bp
    from .rest_hard import bp as rest_hard_bp
    from .soap import bp as soap_bp
    from .soap_hard import bp as soap_hard_bp

    app.register_blueprint(rest_bp)
    app.register_blueprint(rest_hard_bp)
    app.register_blueprint(soap_bp)
    app.register_blueprint(soap_hard_bp)
    app.register_blueprint(pages_bp)
    try:
        from .gql import bp as graphql_bp
        from .partners import bp as partners_bp
    except ImportError:  # graphql-core is installed in the image; a bare preview without it answers 503
        @app.route("/graphql", methods=["GET", "POST"])
        def graphql_unavailable():
            return error(503, "unavailable", "GraphQL needs graphql-core (pip install -r services/nexamart/requirements.txt).")
    else:
        app.register_blueprint(graphql_bp)
        app.register_blueprint(partners_bp)
