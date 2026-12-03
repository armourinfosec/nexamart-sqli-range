"""Shop pages that lead to the APIs: the Developers page (mobile REST API)."""
from __future__ import annotations

from flask import Blueprint, render_template

bp = Blueprint("developers", __name__)


@bp.get("/developers")
def developers():
    return render_template("developers/index.html")
