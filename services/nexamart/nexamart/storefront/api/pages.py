"""Shop pages that lead to the APIs: Developers (mobile REST API), Suppliers (SOAP) and NexaMart Next (GraphQL)."""
from __future__ import annotations

from flask import Blueprint, render_template

bp = Blueprint("developers", __name__)


@bp.get("/developers")
def developers():
    return render_template("developers/index.html")


@bp.get("/suppliers")
def suppliers():
    from .soap import SANDBOX_PASSWORD, SANDBOX_USER
    from .soap_hard import SERVICES as MORE

    return render_template("developers/suppliers.html", sandbox_user=SANDBOX_USER, sandbox_password=SANDBOX_PASSWORD,
                           more_services=MORE)


@bp.get("/next")
def next_client():
    return render_template("developers/next.html")


@bp.get("/next/explorer")
def next_explorer():
    return render_template("developers/explorer.html")
