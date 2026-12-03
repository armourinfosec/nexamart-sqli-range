"""NexaMart — the business application (storefront, customer account, support portal, back office)."""
from __future__ import annotations

import logging
import secrets
from datetime import date, datetime
from decimal import Decimal, InvalidOperation
from pathlib import Path

from flask import Flask, abort, g, redirect, render_template, request, session, url_for

from ..config import Settings
from ..db.engines import Database, DatabaseError
from ..labs import catalog, tickets
from ..labs.runtime import LabRun
from ..labs.state import StateStore
from .api import database_error, error as api_error, is_api_path
from .api import register as register_api
from .context import ShopContext, lab_database
from .repositories import accounts as accounts_repo
from .repositories import catalog as catalog_repo
from .repositories import engagement as engagement_repo

log = logging.getLogger("nexamart.storefront")
HERE = Path(__file__).resolve().parent


def create_app(settings: Settings, state: StateStore) -> Flask:
    app = Flask("nexamart.storefront", template_folder=str(HERE / "templates"), static_folder=str(HERE / "static"),
                static_url_path="/static")
    app.secret_key = state.secret_setting("storefront_secret_key")
    app.config.update(SESSION_COOKIE_NAME="nexamart_session", SESSION_COOKIE_HTTPONLY=True,
                      SESSION_COOKIE_SAMESITE="Lax", MAX_CONTENT_LENGTH=256 * 1024, TEMPLATES_AUTO_RELOAD=False)
    app.extensions["nexamart"] = {"settings": settings, "state": state}

    # ------------------------------------------------------------------ request lifecycle
    @app.before_request
    def bind_context():
        g.settings = settings
        g.state = state
        env = session.get("env")
        run = None
        db = None
        if env:
            inst = state.instance(env.get("lab", ""), max_age=2.0)
            lab = catalog.get(env.get("lab", ""))
            if not inst or not lab or inst.get("status") != "ready" or int(inst.get("generation") or 0) != env.get("gen"):
                session.clear()
            else:
                db = lab_database(settings, inst)
                run = LabRun(lab=lab, instance=inst, mode=env.get("mode", "secure"), state=state, settings=settings, db=db)
        if db is None:
            db = Database.from_dsn(settings.live_dsn, label="live")
        g.ctx = ShopContext(db=db, settings=settings, run=run)
        g.user = None
        uid = session.get("uid")
        if uid:
            try:
                g.user = accounts_repo.get_user(db, uid)
            except DatabaseError:
                g.user = None
            if g.user is None:
                session.pop("uid", None)
        if "csrf" not in session:
            session["csrf"] = secrets.token_urlsafe(24)
        if request.method == "POST" and not request.path.startswith("/session/") and not is_api_path(request.path):
            if request.form.get("csrf_token") != session.get("csrf"):
                abort(400, "Your session expired. Please go back, refresh the page and try again.")
        g.welcome_back = False
        g.new_visitor_id = None
        if request.method == "GET" and _is_page(request.path):
            _personalise()
            _attribute_campaign()

    @app.after_request
    def finish(resp):
        vid = getattr(g, "new_visitor_id", None)
        if vid:
            resp.set_cookie("nx_vid", vid, max_age=60 * 60 * 24 * 365, httponly=True, samesite="Lax")
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("Referrer-Policy", "same-origin")
        return resp

    @app.teardown_request
    def close_db(exc):
        ctx = getattr(g, "ctx", None)
        if ctx is not None:
            ctx.close()

    # ------------------------------------------------------------------ errors
    @app.errorhandler(DatabaseError)
    def db_error(err: DatabaseError):
        if is_api_path(request.path):
            return database_error(err)
        ref = secrets.token_hex(4).upper()
        log.warning("database error %s on %s: %s", ref, request.path, err.engine_message)
        details = None
        if getattr(g, "ctx", None) is not None and g.ctx.verbose_errors:
            details = {"type": err.driver_class or "DatabaseError", "message": err.engine_message,
                       "path": request.full_path.rstrip("?")}
        return render_template("errors/error.html", code=500, title="Something went wrong",
                               message="We couldn't complete your request. Our team has been notified.",
                               reference=ref, details=details), 500

    @app.errorhandler(404)
    def not_found(err):
        if is_api_path(request.path):
            return api_error(404, "not_found", "No such endpoint.")
        return render_template("errors/error.html", code=404, title="Page not found",
                               message="The page you were looking for has moved or no longer exists.", reference=None,
                               details=None), 404

    @app.errorhandler(400)
    def bad_request(err):
        if is_api_path(request.path):
            return api_error(400, "bad_request", getattr(err, "description", "") or "The request could not be read.")
        return render_template("errors/error.html", code=400, title="Request could not be processed",
                               message=getattr(err, "description", "") or "Please try again.", reference=None,
                               details=None), 400

    @app.errorhandler(403)
    def forbidden(err):
        if is_api_path(request.path):
            return api_error(403, "forbidden", "Not allowed.")
        return render_template("errors/error.html", code=403, title="Access denied",
                               message="Your account doesn't have permission to view this page.", reference=None,
                               details=None), 403

    @app.errorhandler(500)
    def server_error(err):
        ref = secrets.token_hex(4).upper()
        log.exception("unhandled error %s on %s", ref, request.path)
        if is_api_path(request.path):
            return api_error(500, "internal_error", "The request could not be completed.", reference=ref)
        return render_template("errors/error.html", code=500, title="Something went wrong",
                               message="We couldn't complete your request. Our team has been notified.",
                               reference=ref, details=None), 500

    @app.errorhandler(405)
    def method_not_allowed(err):
        if is_api_path(request.path):
            allowed = ", ".join(getattr(err, "valid_methods", None) or [])
            return api_error(405, "method_not_allowed", "Only GET and POST reach the API. Clients that need PATCH "
                             "send POST with X-HTTP-Method-Override.", headers={"Allow": allowed} if allowed else None)
        return err

    @app.errorhandler(413)
    def too_large(err):
        if is_api_path(request.path):
            return api_error(413, "too_large", "The request body is too large.")
        return err

    @app.get("/healthz")
    def healthz():
        return {"status": "ok"}

    # ------------------------------------------------------------------ session hand-off from the academy
    @app.get("/session/handoff")
    def handoff():
        secret = state.secret_setting("launch_ticket_secret")
        data = tickets.verify(secret, request.args.get("ticket", ""))
        if not data:
            abort(400, "This link has expired. Please start again.")
        session.clear()
        if data["mode"] != "live":
            session["env"] = {"lab": data["lab"], "mode": data["mode"], "gen": int(data["gen"])}
        return redirect(url_for("shop.home"))

    # ------------------------------------------------------------------ template helpers
    @app.context_processor
    def inject():
        cart = session.get("cart") or {}
        try:
            cats = catalog_repo.categories(g.ctx.db)
        except DatabaseError:
            cats = []
        return {"nav_categories": cats, "cart_count": sum(int(v) for v in cart.values()), "current_user": g.user,
                "csrf_token": session.get("csrf", ""), "welcome_back": g.get("welcome_back", False),
                "year": date.today().year}

    app.jinja_env.filters.update(money=money, dt=fmt_dt, day=fmt_day, stars=stars)
    app.jinja_env.globals.update(product_img=product_img)

    from .views_account import bp as account_bp
    from .views_admin import bp as admin_bp
    from .views_shop import bp as shop_bp
    from .views_support import bp as support_bp

    app.register_blueprint(shop_bp)
    app.register_blueprint(account_bp)
    app.register_blueprint(support_bp)
    app.register_blueprint(admin_bp)
    register_api(app)
    return app


# ---------------------------------------------------------------------- per-page personalisation and attribution
def _is_page(path: str) -> bool:
    return (not path.startswith(("/static", "/media", "/session", "/healthz")) and not path.endswith((".svg", ".csv", "/availability", "/reviews"))
            and not is_api_path(path))


def _personalise() -> None:
    """Greet returning visitors. The cookie lookup is a lab target (NXV-BLD-01); errors never surface."""
    ctx: ShopContext = g.ctx
    vid = request.cookies.get("nx_vid")
    try:
        if vid:
            fn = ctx.vuln("personalization.visitor")
            row = fn(ctx, vid) if fn else engagement_repo.visitor(ctx.db, vid)
            g.welcome_back = bool(row)
            if row and len(vid) <= 64:
                engagement_repo.remember_visitor(ctx.db, vid)
        else:
            vid = secrets.token_hex(16)
            engagement_repo.remember_visitor(ctx.db, vid)
            g.new_visitor_id = vid
    except DatabaseError:
        g.welcome_back = False


def _attribute_campaign() -> None:
    """Attribute the visit to a marketing campaign (lab targets NXV-TIM-01 / NXV-MSS-02); always silent."""
    code = request.args.get("utm_campaign")
    if not code:
        return
    ctx: ShopContext = g.ctx
    try:
        fn = ctx.vuln("marketing.attribution")
        row = fn(ctx, code) if fn else engagement_repo.campaign(ctx.db, code)
        engagement_repo.record_touchpoint(ctx.db, request.cookies.get("nx_vid"), row["id"] if row else None,
                                          request.args.get("utm_source", ""), request.args.get("utm_medium", ""),
                                          request.path)
    except DatabaseError:
        pass


# ---------------------------------------------------------------------- filters
def money(value) -> str:
    if value is None or value == "":
        return ""
    try:
        return f"${Decimal(str(value)):,.2f}"
    except (InvalidOperation, ValueError):
        return str(value)


def _as_dt(value):
    if isinstance(value, (datetime, date)):
        return value
    if isinstance(value, str):
        for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d"):
            try:
                return datetime.strptime(value[:19], fmt)
            except ValueError:
                continue
    return None


def fmt_dt(value) -> str:
    d = _as_dt(value)
    if d is None:
        return "" if value is None else str(value)
    if isinstance(d, datetime):
        return d.strftime("%b %d, %Y · %H:%M")
    return d.strftime("%b %d, %Y")


def fmt_day(value) -> str:
    d = _as_dt(value)
    if d is None:
        return "" if value is None else str(value)
    return d.strftime("%b %d, %Y")


def stars(value) -> int:
    try:
        return max(0, min(5, int(round(float(value)))))
    except (TypeError, ValueError):
        return 0


def product_img(row) -> str:
    try:
        variant = int(row.get("image_variant"))
        hue = int(row.get("image_hue"))
    except (TypeError, ValueError, AttributeError):
        variant, hue = 99, 210
    return f"/media/art/{variant}/{hue}.svg"
