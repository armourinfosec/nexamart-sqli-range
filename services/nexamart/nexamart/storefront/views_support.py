"""Customer support portal: Help Center and tickets."""
from __future__ import annotations

from flask import Blueprint, abort, flash, g, redirect, render_template, request, url_for

from .helpers import login_required
from .repositories import catalog as catalog_repo
from .repositories import orders as orders_repo
from .repositories import support as repo

bp = Blueprint("support", __name__, url_prefix="/support")

CATEGORIES = ["Delivery", "Returns", "Product", "Billing", "Account"]


@bp.get("")
def home():
    db = g.ctx.db
    return render_template("support/home.html", popular=catalog_repo.help_popular(db), groups=catalog_repo.help_categories(db))


@bp.get("/help")
def help_search():
    ctx = g.ctx
    q = request.args.get("q", "").strip()
    rows = []
    if q:
        fn = ctx.vuln("help.search")
        rows = fn(ctx, q) if fn else catalog_repo.help_search(ctx.db, q)
    return render_template("support/help_results.html", q=q, results=rows)


@bp.get("/help/<slug>")
def article(slug: str):
    art = catalog_repo.help_article(g.ctx.db, slug)
    if not art:
        abort(404)
    return render_template("support/article.html", a=art, related=catalog_repo.help_popular(g.ctx.db, 5))


@bp.get("/tickets")
@login_required
def tickets():
    q, status = request.args.get("q", "").strip(), request.args.get("status", "")
    return render_template("support/tickets.html", tickets=repo.tickets(g.ctx.db, g.user["id"], q, status), q=q, status=status)


@bp.route("/tickets/new", methods=["GET", "POST"])
@login_required
def new_ticket():
    db = g.ctx.db
    orders = orders_repo.history(db, g.user["id"])
    if request.method == "POST":
        subject, body = request.form.get("subject", "").strip(), request.form.get("body", "").strip()
        category = request.form.get("category", "Delivery")
        if category not in CATEGORIES:
            category = "Delivery"
        if not subject or not body:
            flash("Please add a subject and describe the problem.", "error")
        else:
            number = repo.create(db, g.user, subject, category, request.form.get("order_reference", "").strip(), body)
            flash(f"Ticket {number} created. Our team usually replies within one business day.", "success")
            return redirect(url_for("support.ticket", number=number))
    return render_template("support/ticket_new.html", categories=CATEGORIES, orders=orders)


@bp.route("/tickets/<number>", methods=["GET", "POST"])
@login_required
def ticket(number: str):
    db = g.ctx.db
    t, msgs = repo.ticket(db, g.user["id"], number)
    if not t:
        abort(404)
    if request.method == "POST":
        body = request.form.get("body", "").strip()
        if body:
            repo.reply(db, t["id"], g.user, body)
            flash("Reply sent.", "success")
        return redirect(url_for("support.ticket", number=number))
    return render_template("support/ticket.html", t=t, messages=msgs)
