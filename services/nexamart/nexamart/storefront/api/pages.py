"""Shop pages that lead to the APIs: the Developers page (mobile REST API) and the Suppliers page (SOAP)."""
from __future__ import annotations

from flask import Blueprint, render_template

bp = Blueprint("developers", __name__)


@bp.get("/developers")
def developers():
    return render_template("developers/index.html")


@bp.get("/suppliers")
def suppliers():
    from .soap import SANDBOX_PASSWORD, SANDBOX_USER

    return render_template("developers/suppliers.html", sandbox_user=SANDBOX_USER, sandbox_password=SANDBOX_PASSWORD)
