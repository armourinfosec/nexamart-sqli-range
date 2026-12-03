"""NexaMart Security Academy — the training dashboard (separate app, separate port).

Lists the labs, launches them into the shop with a signed ticket, resets them, reveals hints and walkthroughs,
tracks progress and shows the local out-of-band collaborator log. It is clearly labelled as an intentionally
vulnerable training environment; none of this is visible inside the shop.
"""
from __future__ import annotations

import json
import logging
import re
import secrets
import threading
import time
import urllib.request
from urllib.parse import urlparse
from pathlib import Path

from flask import Flask, Response, abort, flash, jsonify, redirect, render_template, request, session, url_for
from markupsafe import Markup

from ..config import Settings
from ..db import seed
from ..db.engines import ENGINE_LABELS
from ..labs import catalog, runtime, tickets
from ..labs.provisioner import Provisioner
from ..labs.state import StateStore
from ..storefront import vulnerable
from . import presentation as view
from .solve_feed import SolveFeed

log = logging.getLogger("nexamart.academy")
HERE = Path(__file__).resolve().parent
# The shared solve-notification files (templates/solve-notification/), copied unchanged and served as /__solve/<name>
# on both origins (the gateway proxies the shop's /__solve/ here).
SOLVE_FILES = {"notify.js": "text/javascript; charset=utf-8", "notify-worker.js": "text/javascript; charset=utf-8",
               "notify.css": "text/css; charset=utf-8"}
_HOST = re.compile(r"[A-Za-z0-9.-]{1,253}|\[[0-9A-Fa-f:.]{2,45}\]")


class OastClient:
    """Reads the local collaborator's interaction log over the internal network."""

    def __init__(self, api_url: str):
        self.api_url = api_url.rstrip("/")

    @property
    def enabled(self) -> bool:
        return bool(self.api_url)

    def interactions(self, collab_id: str | None = None) -> list[dict]:
        if not self.enabled:
            return []
        url = f"{self.api_url}/api/interactions" + (f"?collab={collab_id}" if collab_id else "")
        try:
            with urllib.request.urlopen(url, timeout=3) as resp:  # internal service, fixed URL
                return json.loads(resp.read().decode())
        except Exception:
            return []

    def clear(self, collab_id: str) -> None:
        if not self.enabled or not collab_id:
            return
        try:
            req = urllib.request.Request(f"{self.api_url}/api/interactions?collab={collab_id}", method="DELETE")
            urllib.request.urlopen(req, timeout=3).close()
        except Exception:
            pass

    def healthy(self) -> bool:
        if not self.enabled:
            return False
        try:
            with urllib.request.urlopen(f"{self.api_url}/api/health", timeout=2) as resp:
                return resp.status == 200
        except Exception:
            return False


def learner_email() -> str:
    for u in seed.generate()["users"]:
        if u["id"] == seed.LEARNER_ID:
            return u["email"]
    return ""


def create_app(settings: Settings, state: StateStore, provisioner: Provisioner, start_threads: bool = True,
               watch: bool | None = None) -> Flask:
    """``start_threads`` runs start-up provisioning; ``watch`` (default: the same) runs the solve feed's watcher."""
    app = Flask("nexamart.academy", template_folder=str(HERE / "templates"), static_folder=str(HERE / "static"),
                static_url_path="/static")
    app.secret_key = state.secret_setting("academy_secret_key")
    app.config.update(SESSION_COOKIE_NAME="academy_session", SESSION_COOKIE_SAMESITE="Lax", SESSION_COOKIE_HTTPONLY=True)
    oast = OastClient(settings.oast_api_url)
    app.extensions["academy"] = {"settings": settings, "state": state, "provisioner": provisioner, "oast": oast}
    email_cache: dict[str, str] = {}

    def fill(text: str, inst: dict | None) -> str:
        sec = (inst or {}).get("secrets") or {}
        return (text.replace("{collab}", sec.get("collab_domain") or f"<id>.{settings.oast_domain}")
                    .replace("{marker}", sec.get("marker") or "<marker>")
                    .replace("{threshold}", f"{settings.time_threshold_s:g}")
                    .replace("{cap}", f"{settings.max_query_s:g}"))

    def check_oob(lab: catalog.Lab, inst: dict | None) -> None:
        if not inst or inst.get("status") != "ready" or inst.get("solved_at") or not lab.is_oob:
            return
        how = runtime.check_oast(lab, inst, oast.interactions(inst["secrets"].get("collab_id")))
        if how:
            state.mark_solved(lab.id, int(inst["generation"]), how)

    feed = SolveFeed(state, check_oob, lock_path=settings.data_dir / "solve-timer.lock")
    app.extensions["academy"]["feed"] = feed

    # ------------------------------------------------------------------ hooks
    @app.before_request
    def csrf_protect():
        if request.path.startswith("/__solve/"):
            return None  # the solve-notification contract: no session, JSON-only POST (see solve_settings_set)
        if "csrf" not in session:
            session["csrf"] = secrets.token_urlsafe(24)
        if request.method == "POST" and request.form.get("csrf_token") != session.get("csrf"):
            abort(400)

    shell_cache: dict = {"at": 0.0, "oast": False}

    # Same policy as the other academies: scripts only from this origin (theme.js, academy.js; no inline script).
    # Inline style attributes stay allowed for server-rendered bar widths. Launch forms redirect to the shop.
    shop = urlparse(settings.storefront_url)
    csp = ("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
           "connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; "
           f"form-action 'self' {shop.scheme}://{shop.netloc}; frame-ancestors 'none'")

    @app.after_request
    def security_headers(resp):
        resp.headers.setdefault("Content-Security-Policy", csp)
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        return resp

    @app.context_processor
    def inject():
        # status pills for the top bar (collaborator health is cached briefly to keep pages fast)
        if time.monotonic() - shell_cache["at"] > 10:
            shell_cache.update(at=time.monotonic(), oast=oast.healthy())
        running = view.last_launch(state)
        return {"csrf_token": session.get("csrf", ""), "engine_labels": ENGINE_LABELS, "categories": catalog.CATEGORIES,
                "storefront_url": settings.storefront_url, "fill": fill, "running_lab": running,
                "oast_enabled": oast.enabled, "oast_ready": shell_cache["oast"], "cat_short": view.CATEGORY_SHORT,
                "status_label": view.STATUS_LABEL, "diff_class": view.DIFF_CLASS, "engine_short": view.ENGINE_SHORT,
                "levels": list(catalog.DIFFICULTY_ORDER), "not_disclosed": view.NOT_DISCLOSED,
                "held_back_note": view.HELD_BACK,
                "api_names": catalog.API_NAMES}

    @app.template_filter("html")
    def html(text: str) -> Markup:  # catalogue text is authored HTML from catalog.py, never user input
        return Markup(text)

    # ------------------------------------------------------------------ pages
    @app.get("/healthz")
    def healthz():
        return {"status": "ok"}

    # ------------------------------------------------------------------ solve notification (/__solve/ contract)
    # Served here and, through the gateway, on the shop's origin too. It announces solves; it never decides them.
    academy_port = urlparse(settings.academy_url).port or 80

    def academy_link(lab_id: str) -> str:
        """The lab's academy page on the address this request came in on (127.0.0.1 or the LAN address)."""
        host = (request.host or "").strip()
        host = host[: host.index("]") + 1] if host.startswith("[") and "]" in host else host.rsplit(":", 1)[0]
        if not _HOST.fullmatch(host):
            host = urlparse(settings.academy_url).hostname or "127.0.0.1"
        return f"http://{host}:{academy_port}/labs/{lab_id}"

    def sse(name: str, data: dict) -> str:
        return f"event: {name}\ndata: {json.dumps(data)}\n\n"

    @app.get("/__solve/<name>")
    def solve_file(name: str):
        path = HERE / "solve_notification" / name
        if name not in SOLVE_FILES or not path.is_file():
            abort(404)
        body = path.read_bytes()
        return Response(body, content_type=SOLVE_FILES[name], headers={"Cache-Control": "max-age=3600"})

    @app.get("/__solve/settings")
    def solve_settings():
        return jsonify({"in_app": feed.in_app()})

    @app.post("/__solve/settings")
    def solve_settings_set():
        # JSON only: a plain cross-site form cannot send application/json, so it cannot flip the switch.
        if request.mimetype != "application/json":
            return Response("send application/json\n", 415, mimetype="text/plain")
        body = request.get_json(silent=True)
        if not isinstance(body, dict) or not isinstance(body.get("in_app"), bool):
            return Response('{"in_app": true|false}\n', 400, mimetype="text/plain")
        feed.set_in_app(body["in_app"])
        return Response(status=204)

    @app.get("/__solve/events")
    def solve_events():
        base = academy_link("")  # read now: the stream runs after this request's context is gone

        def stream():
            for name, data in feed.events():  # reads the shared store; ends when the client goes away
                if name == "keepalive":
                    yield ": keepalive\n\n"
                else:
                    yield sse(name, {**data, "academy_url": base + data["lab"]} if name == "solved" else data)

        return Response(stream(), mimetype="text/event-stream",
                        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})

    @app.route("/__solve/", methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"])
    @app.route("/__solve/<path:rest>", methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"])
    def solve_other(rest: str = ""):
        abort(404)

    @app.get("/")
    def dashboard():
        engines = provisioner.refresh_availability()
        rows = view.catalog_rows(state, engines)
        filters = {k: request.args.get(k, "") for k in ("category", "level", "status", "engine", "q")}
        for r in rows:  # server-side fallback for the client-side filters
            r["hidden"] = bool(
                (filters["category"] and r["lab"].category != filters["category"])
                or (filters["level"] and r["lab"].difficulty != filters["level"])
                or (filters["status"] and r["status"] != filters["status"])
                or (filters["engine"] and r["lab"].engine != filters["engine"])
                or (filters["q"] and filters["q"].lower() not in r["search"]))
        return render_template("dashboard.html", rows=rows, stats=view.summary(rows), filters=filters, engines=engines)

    @app.get("/progress")
    def progress_page():
        rows = view.catalog_rows(state, provisioner.refresh_availability())
        return render_template("progress.html", rows=rows, stats=view.summary(rows), events=state.events(None, 15))

    @app.get("/labs/<lab_id>")
    def lab_page(lab_id: str):
        lab = catalog.get(lab_id) or abort(404)
        inst = state.instance(lab.id)
        check_oob(lab, inst)
        inst = state.instance(lab.id)
        prog = state.progress().get(lab.id) or {}
        spec = vulnerable.for_lab(lab.id)
        if "learner" not in email_cache:
            email_cache["learner"] = learner_email()
        running = view.last_launch(state)
        prev_id, next_id = view.neighbours(lab)
        return render_template("lab.html", lab=lab, inst=inst, prog=prog, spec=spec, events=state.events(lab.id, 12),
                               hints_shown=int(prog.get("hints_revealed") or 0), learner_email=email_cache["learner"],
                               engine_ok=provisioner.engine_available(lab.engine), oast_on=oast.enabled,
                               status=view.lab_status(lab.id, state.progress()),
                               launch=running if running and running["lab_id"] == lab.id else None,
                               evidence=view.evidence(lab, settings), flow=view.data_flow(lab, spec),
                               root_cause=view.root_cause(lab), remediation=view.remediation(lab, spec),
                               code=view.code_blocks(spec), manifest=view.reset_manifest(lab, inst),
                               accounts=view.accounts(lab), feature=lab.feature_name,
                               prev_id=prev_id, next_id=next_id)

    @app.get("/labs/<lab_id>/status.json")
    def lab_status(lab_id: str):
        lab = catalog.get(lab_id) or abort(404)
        inst = state.instance(lab.id)
        check_oob(lab, inst)
        inst = state.instance(lab.id) or {}
        prog = state.progress().get(lab.id) or {}
        return jsonify({"lab": lab.id, "status": inst.get("status", "pending"), "solved": bool(inst.get("solved_at")),
                        "solved_at": str(inst.get("solved_at") or ""), "first_solved_at": str(prog.get("first_solved_at") or ""),
                        "solved_how": inst.get("solved_how") or "", "generation": inst.get("generation", 0),
                        "events": [{"kind": e["kind"], "message": e["message"], "at": str(e["created_at"])}
                                   for e in state.events(lab.id, 8)]})

    @app.post("/labs/<lab_id>/launch")
    def launch(lab_id: str):
        lab = catalog.get(lab_id) or abort(404)
        mode = "secure" if request.form.get("mode") == "secure" else "vulnerable"
        inst = provisioner.ensure(lab.id)
        if not inst or inst.get("status") != "ready":
            flash(f"{lab.id} is not available: {(inst or {}).get('status_detail') or 'engine offline'}", "error")
            return redirect(url_for("lab_page", lab_id=lab.id))
        state.launched(lab.id)
        state.event(lab.id, int(inst["generation"]), "launch", f"Launched in {mode} mode")
        ticket = tickets.issue(state.secret_setting("launch_ticket_secret"), lab.id, mode, int(inst["generation"]))
        return redirect(f"{settings.storefront_url}/session/handoff?ticket={ticket}")

    @app.post("/live-store")
    def live_store():
        ticket = tickets.issue(state.secret_setting("launch_ticket_secret"), "live", "live", 0)
        return redirect(f"{settings.storefront_url}/session/handoff?ticket={ticket}")

    @app.post("/labs/<lab_id>/reset")
    def reset(lab_id: str):
        lab = catalog.get(lab_id) or abort(404)
        old = state.instance(lab.id)
        inst = provisioner.provision(lab.id, reason="reset")
        if old:
            oast.clear((old.get("secrets") or {}).get("collab_id", ""))
        if inst.get("status") == "ready":
            flash(f"{lab.id} was reset: fresh database, new secrets. Launch it again to continue.", "success")
        else:
            flash(f"{lab.id} could not be reset: {inst.get('status_detail')}", "error")
        return redirect(url_for("lab_page", lab_id=lab.id))

    @app.post("/labs/<lab_id>/hint")
    def hint(lab_id: str):
        lab = catalog.get(lab_id) or abort(404)
        state.reveal_hint(lab.id, len(lab.hints))
        return redirect(url_for("lab_page", lab_id=lab.id) + "#hints")

    @app.post("/labs/<lab_id>/solution")
    def solution(lab_id: str):
        lab = catalog.get(lab_id) or abort(404)
        state.view_solution(lab.id)
        return redirect(url_for("lab_page", lab_id=lab.id) + "#solution")

    @app.post("/progress/reset")
    def reset_progress():
        state.reset_progress()
        flash("All progress cleared.", "info")
        return redirect(url_for("progress_page"))

    @app.get("/collaborator")
    def collaborator():
        insts = state.instances()
        owner = {(i.get("secrets") or {}).get("collab_id"): lid for lid, i in insts.items()}
        items = []
        for it in oast.interactions():
            it["lab_id"] = owner.get(it.get("collab_id"), "—")
            items.append(it)
        lab_filter = request.args.get("lab", "")
        if lab_filter:
            items = [i for i in items if i["lab_id"] == lab_filter]
        domains = [(lid, (i.get("secrets") or {}).get("collab_domain")) for lid, i in sorted(insts.items())
                   if catalog.get(lid) and catalog.get(lid).is_oob and i.get("status") == "ready"]
        return render_template("collaborator.html", items=items, enabled=oast.enabled, healthy=oast.healthy(),
                               domains=domains, lab_filter=lab_filter)

    @app.get("/environment")
    def environment():
        engines = provisioner.refresh_availability()
        exts = provisioner.controls["postgres"].extensions() if engines.get("postgres") else []
        return render_template("environment.html", engines=engines, settings=settings, oast_ok=oast.healthy(),
                               pg_extensions=exts, specs=vulnerable.all_specs(),
                               hard_labs={lab.id for lab in catalog.LABS if lab.hard})

    # ------------------------------------------------------------------ background work
    def background():
        try:
            provisioner.ensure_live_store()
        except Exception:
            log.exception("live store setup failed")
        try:
            provisioner.provision_all()
        except Exception:
            log.exception("initial provisioning failed")

    if start_threads:
        threading.Thread(target=background, daemon=True, name="academy-background").start()
    if start_threads if watch is None else watch:
        feed.start()  # records out-of-band solves every 3 s and streams every solve, with no academy page open
    return app
