"""Customer account: sign-in, registration, password reset, dashboard, orders, profile, password, exports."""
from __future__ import annotations

import logging
import re
import threading
import time

from flask import Blueprint, abort, flash, g, redirect, render_template, request, session, url_for

from ..db.engines import DatabaseError
from .api import api_key_for
from .context import ShopContext, lab_database
from .helpers import client_ip, login_required, sign_in
from .repositories import accounts as repo
from .repositories import engagement as engagement_repo
from .repositories import orders as orders_repo

bp = Blueprint("account", __name__, url_prefix="/account")
log = logging.getLogger("nexamart.account")
GENERIC = "Incorrect username or password."


def _safe_next(target: str | None) -> str:
    if target and target.startswith("/") and not target.startswith("//"):
        return target
    return ""


@bp.route("/login", methods=["GET", "POST"])
def login():
    ctx = g.ctx
    error = ""
    username = ""
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        fn = ctx.vuln("auth.login")
        if fn:
            res = fn(ctx, username, password)
            user, error = res.user, res.message
        else:
            user = repo.authenticate(ctx.db, username.strip(), password)
            error = "" if user else GENERIC
        if user:
            sign_in(user, "the sign-in form")
            try:
                repo.touch_login(ctx.db, user["id"])
            except DatabaseError:
                pass
            dest = _safe_next(request.args.get("next"))
            if not dest:
                dest = url_for("admin.dashboard") if user.get("role") in ("admin", "analyst", "support") else url_for("account.dashboard")
            return redirect(dest)
    return render_template("account/login.html", error=error, username=username)


@bp.post("/logout")
def logout():
    env = session.get("env")
    session.clear()
    if env:
        session["env"] = env
    flash("You have been signed out.", "info")
    return redirect(url_for("shop.home"))


USERNAME_RE = re.compile(r"^[^\s<>\"\\]{3,80}$")


@bp.route("/register", methods=["GET", "POST"])
def register():
    db = g.ctx.db
    form = {k: request.form.get(k, "").strip() for k in ("username", "email", "first_name", "last_name")}
    errors: list[str] = []
    if request.method == "POST":
        password = request.form.get("password", "")
        if not USERNAME_RE.match(form["username"]):
            errors.append("Usernames must be 3–80 characters with no spaces.")
        if "@" not in form["email"] or len(form["email"]) > 160:
            errors.append("Enter a valid e-mail address.")
        if not form["first_name"] or not form["last_name"]:
            errors.append("Enter your first and last name.")
        if len(password) < 8:
            errors.append("Passwords must be at least 8 characters.")
        if not errors and repo.username_taken(db, form["username"]):
            errors.append("That username is already taken.")
        if not errors and repo.email_taken(db, form["email"]):
            errors.append("An account already exists for that e-mail address.")
        if not errors:
            uid = repo.register(db, form["username"], form["email"], form["first_name"][:60], form["last_name"][:60], password)
            sign_in(repo.get_user(db, uid) or {"id": uid}, "registration")
            flash("Welcome to NexaMart! Your account is ready.", "success")
            return redirect(url_for("account.dashboard"))
    return render_template("account/register.html", form=form, errors=errors)


@bp.route("/forgot-password", methods=["GET", "POST"])
def forgot():
    if request.method == "POST":
        ident = request.form.get("identifier", "").strip()
        if ident:
            repo.create_reset(g.ctx.db, ident, client_ip())
        flash("If an account matches what you entered, we've e-mailed a link to reset your password.", "info")
        return redirect(url_for("account.login"))
    return render_template("account/forgot.html")


@bp.route("/reset-password", methods=["GET", "POST"])
def reset():
    db = g.ctx.db
    token = request.values.get("token", "").strip()
    rec = repo.reset_lookup(db, token) if token else None
    if not rec:
        return render_template("account/reset.html", valid=False, token=token)
    if request.method == "POST":
        pw, pw2 = request.form.get("password", ""), request.form.get("confirm", "")
        if len(pw) < 8 or pw != pw2:
            flash("Passwords must match and be at least 8 characters.", "error")
            return render_template("account/reset.html", valid=True, token=token, username=rec["username"])
        repo.complete_reset(db, rec["id"], rec["user_id"], pw)
        flash("Your password has been changed. You can now sign in.", "success")
        return redirect(url_for("account.login"))
    return render_template("account/reset.html", valid=True, token=token, username=rec["username"])


@bp.get("")
@login_required
def dashboard():
    ctx = g.ctx
    uid = g.user["id"]
    recent = orders_repo.history(ctx.db, uid)[:3]
    saved = engagement_repo.saved_searches(ctx.db, uid)
    fn = ctx.vuln("account.saved_search_matches")
    for s in saved[:5]:
        s["matches"] = fn(ctx, s["query_text"]) if fn else engagement_repo.search_matches(ctx.db, s["query_text"])
    if saved:
        engagement_repo.mark_searches_run(ctx.db, uid)
    return render_template("account/dashboard.html", recent=recent, saved=saved,
                           address=repo.default_address(ctx.db, uid), api_key=api_key_for(uid))


@bp.post("/saved-searches/<int:search_id>/delete")
@login_required
def delete_search(search_id: int):
    engagement_repo.delete_search(g.ctx.db, g.user["id"], search_id)
    flash("Saved search removed.", "info")
    return redirect(url_for("account.dashboard") + "#saved")


@bp.get("/orders")
@login_required
def orders():
    ctx = g.ctx
    status = request.args.get("status", "")
    sort = request.args.get("sort", "placed_at")
    direction = request.args.get("dir", "desc")
    fn = ctx.vuln("orders.history")
    rows = fn(ctx, g.user["id"], status, sort, direction) if fn else orders_repo.history(ctx.db, g.user["id"], status, sort, direction)
    return render_template("account/orders.html", orders=rows, status=status, sort=sort, direction=direction,
                           exports=orders_repo.exports(ctx.db, g.user["id"]))


@bp.get("/orders/<order_number>")
@login_required
def order_detail(order_number: str):
    order, items = orders_repo.detail(g.ctx.db, g.user["id"], order_number)
    if not order:
        abort(404)
    return render_template("account/order_detail.html", order=order, items=items)


@bp.post("/orders/export")
@login_required
def export_orders():
    ctx: ShopContext = g.ctx
    from_date = request.form.get("from_date", "").strip()[:200] or "2024-01-01"
    job_id = orders_repo.create_export(ctx.db, g.user, from_date)
    fn = ctx.vuln("orders.export")
    run, settings, user_id = ctx.run, ctx.settings, g.user["id"]
    inst = run.instance if run else None
    live_dsn = settings.live_dsn

    def job():
        # Runs after the response is sent, on its own connection: nothing about it reaches the shopper.
        time.sleep(settings.export_job_delay_s)
        from ..db.engines import Database

        db = lab_database(settings, inst) if inst else Database.from_dsn(live_dsn, label="live")
        try:
            if run is not None:
                run.db = db
            job_ctx = ShopContext(db=db, settings=settings, run=run)
            if fn:
                fn(job_ctx, user_id, from_date)
            else:
                orders_repo.export_rows(db, user_id, from_date)
            orders_repo.finish_export(db, job_id)
        except Exception:
            log.info("export job %s finished with an error (suppressed)", job_id)
            try:
                orders_repo.finish_export(db, job_id)
            except Exception:
                pass
        finally:
            db.close()

    threading.Thread(target=job, daemon=True, name=f"export-{job_id}").start()
    flash("Your order history export is being prepared. We'll e-mail it to you within a few minutes.", "success")
    return redirect(url_for("account.orders") + "#export")


@bp.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    db = g.ctx.db
    if request.method == "POST":
        first, last = request.form.get("first_name", "").strip()[:60], request.form.get("last_name", "").strip()[:60]
        if not first or not last:
            flash("Enter your first and last name.", "error")
        else:
            repo.update_profile(db, g.user["id"], first, last, request.form.get("phone", "").strip()[:32],
                                request.form.get("opt_in") == "on")
            addr = {k: request.form.get(k, "").strip()[:160] for k in ("recipient", "line1", "line2", "city", "region", "postal_code", "phone")}
            if addr["line1"]:
                repo.save_address(db, g.user["id"], addr)
            flash("Your profile has been updated.", "success")
            return redirect(url_for("account.profile"))
    return render_template("account/profile.html", address=repo.default_address(db, g.user["id"]) or {})


@bp.route("/password", methods=["GET", "POST"])
@login_required
def password():
    ctx = g.ctx
    if request.method == "POST":
        current, new, confirm = (request.form.get(k, "") for k in ("current", "password", "confirm"))
        creds = repo.credentials(ctx.db, g.user["id"])
        if not creds or not repo.verify(creds, current):
            flash("Your current password is incorrect.", "error")
        elif len(new) < 8 or new != confirm:
            flash("New passwords must match and be at least 8 characters.", "error")
        else:
            fn = ctx.vuln("account.change_password")
            if fn:
                fn(ctx, g.user["id"], new)
            else:
                repo.change_password(ctx.db, g.user["id"], new)
            flash("Your password has been changed.", "success")
            return redirect(url_for("account.password"))
    return render_template("account/password.html")
