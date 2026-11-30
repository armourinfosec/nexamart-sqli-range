"""Small view helpers shared by the shop blueprints."""
from __future__ import annotations

import math
from functools import wraps

from flask import abort, g, redirect, request, session, url_for

from ..labs import runtime


def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if g.user is None:
            return redirect(url_for("account.login", next=request.full_path.rstrip("?")))
        return fn(*args, **kwargs)

    return wrapper


def roles_required(*roles):
    def deco(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            if g.user is None:
                return redirect(url_for("account.login", next=request.full_path.rstrip("?")))
            if g.user.get("role") not in roles:
                abort(403)
            return fn(*args, **kwargs)

        return wrapper

    return deco


def sign_in(user: dict, method: str) -> None:
    """Start an authenticated session and let the lab validator see it."""
    env = session.get("env")
    cart = session.get("cart")
    csrf = session.get("csrf")
    session.clear()
    if env:
        session["env"] = env
    if cart:
        session["cart"] = cart
    if csrf:
        session["csrf"] = csrf
    session["uid"] = int(user["id"])
    runtime.on_session(g.ctx.run, user, method)


class Pager:
    def __init__(self, page: int, per_page: int, total: int):
        self.page = max(1, page)
        self.per_page = per_page
        self.total = total
        self.pages = max(1, math.ceil(total / per_page)) if per_page else 1

    @property
    def has_prev(self) -> bool:
        return self.page > 1

    @property
    def has_next(self) -> bool:
        return self.page < self.pages

    @property
    def first(self) -> int:
        return 0 if self.total == 0 else (self.page - 1) * self.per_page + 1

    @property
    def last(self) -> int:
        return min(self.total, self.page * self.per_page)

    def window(self):
        lo, hi = max(1, self.page - 2), min(self.pages, self.page + 2)
        return range(lo, hi + 1)


def page_arg() -> int:
    try:
        return max(1, int(request.args.get("page", 1)))
    except ValueError:
        return 1


def client_ip() -> str:
    return (request.headers.get("X-Real-IP") or request.remote_addr or "")[:45]
