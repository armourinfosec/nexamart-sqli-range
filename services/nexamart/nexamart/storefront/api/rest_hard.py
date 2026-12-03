"""Mobile REST API features behind the Very Hard and Insane REST labs (REST-VH-01..04, REST-INS-01..04).

They are ordinary features of the NexaMart mobile API, served on the shop's port like the rest of ``/api``. Each lab
feature dispatches through ``ctx.vuln(<feature>)``; otherwise the parameterised query in ``repositories/api_hard.py``
runs. Some routes are in the public OpenAPI document, some only in the changelog, the v1 document, a feature flag, a
``Link`` header or the analyst's back office: finding them is part of the Insane labs.
"""
from __future__ import annotations

import csv
import io
import json
import re
import secrets
import unicodedata
from decimal import Decimal, InvalidOperation

from flask import Blueprint, g, jsonify, request

from ...db.engines import DatabaseError
from ..repositories import api_hard as repo
from ..repositories.accounts import now
from . import bearer_user, database_error, error, plain, plain_rows
from .hard_common import BODY_RULES, HEADER_RULES, matched_rule, problem, run_later

bp = Blueprint("api_hard", __name__, url_prefix="/api")

V3_MEDIA_TYPE = "application/vnd.nexamart.v3+json"
V1_HEADERS = {"Deprecation": "true", "Sunset": "Wed, 30 Jun 2027 00:00:00 GMT"}
SKU_ASCII_ALLOWED = re.compile(r"[\x00-\x2c\x2e\x2f\x3a-\x40\x5b-\x60\x7b-\x7f]")  # any ASCII but A-Z a-z 0-9 -
SORT_FIELD_REJECT = re.compile(r"[\s'\"]")
ORDER_NUMBER = re.compile(r"NX-[0-9]{4,10}")
WEBHOOK_EVENTS = ("order.shipped", "order.delivered", "order.cancelled")
REPORT_METRICS = ("revenue", "orders")
ANALYST_ROLES = ("analyst", "admin")


def _json(payload, status: int = 200, headers: dict | None = None, mimetype: str | None = None):
    resp = jsonify(payload)
    resp.status_code = status
    if mimetype:
        resp.headers["Content-Type"] = mimetype
    for k, v in (headers or {}).items():
        resp.headers[k] = v
    return resp


def _customer():
    user = bearer_user()
    if user is None:
        return None, error(401, "unauthorized", "Send the API key from your account page as a bearer token.",
                           headers={"WWW-Authenticate": 'Bearer realm="nexamart"'})
    return user, None


def _body() -> dict | None:
    body = request.get_json(silent=True) if request.is_json else None
    return body if isinstance(body, dict) else None


# ---------------------------------------------------------------------- remote configuration of the mobile apps
@bp.get("/v2/app-config")
def app_config():
    """The apps' remote configuration. Signed-in apps also get the beta flags of their account."""
    config = {"minVersion": "4.2.0", "latestVersion": "4.6.1", "supportUrl": "/support",
              "features": {"wishlist": {"enabled": True}, "scanAndGo": {"enabled": True, "rollout": "stores"},
                           "priceDropAlerts": {"enabled": True, "endpoint": "/api/v2/alerts/price-drop"}}}
    if bearer_user() is not None:
        config["features"]["pickupFinder"] = {"enabled": False, "rollout": "beta",
                                              "endpoint": "/api/v2/account/pickup-options"}
    return _json(config)


# ---------------------------------------------------------------------- REST-VH-01: price-drop alerts
@bp.post("/v2/alerts/price-drop")
def price_drop_alert():
    rule = matched_rule(request.get_data(as_text=True), BODY_RULES)  # the edge reads the raw body
    if rule:
        return error(403, "request_blocked", "The request was blocked by the API edge's rule set.", rule=rule[0],
                     ruleName=rule[1])
    user, problem_ = _customer()
    if problem_ is not None:
        return problem_
    body = _body()
    if body is None or not isinstance(body.get("sku"), str):
        return error(422, "invalid_body", 'Send JSON such as {"sku": "AUD-10013", "targetPrice": 199.0}.')
    sku = body["sku"].strip()
    if not sku or SKU_ASCII_ALLOWED.search(sku):
        return error(422, "invalid_sku", "A SKU is letters, digits and hyphens.")
    sku = unicodedata.normalize("NFKC", sku)  # the apps' keyboards may send full-width characters
    if len(sku) > 120:
        return error(422, "invalid_sku", "A SKU is at most 120 characters.")
    target = body.get("targetPrice")
    if target is not None and (isinstance(target, bool) or not isinstance(target, (int, float))):
        return error(422, "invalid_target", "targetPrice must be a number.")
    ctx = g.ctx
    fn = ctx.vuln("api.alerts.price_drop")
    product = fn(ctx, sku) if fn else repo.alert_product(ctx.db, sku)
    if not product:
        return error(404, "unknown_product", "No released product has that SKU.")
    repo.watch_product(ctx.db, int(product["id"]), user["email"], now())
    return _json({"status": "watching", "sku": product["sku"], "targetPrice": target}, 201)


# ---------------------------------------------------------------------- REST-VH-02: the v3 preview (media type)
def wants_v3() -> bool:
    return V3_MEDIA_TYPE in request.headers.get("Accept", "")


def products_v3():
    """GET /api/v2/products with Accept: application/vnd.nexamart.v3+json (the v3 preview)."""
    ctx = g.ctx
    category = request.args.get("category") or None
    if category and not re.fullmatch(r"[a-z0-9-]{1,40}", category):
        return problem(400, "Invalid category", "category must be a category slug.")
    items = []
    for part in request.args.get("sort", "name:asc").split(","):
        field, _, direction = part.partition(":")
        direction = (direction or "asc").lower()
        if not field or direction not in ("asc", "desc") or SORT_FIELD_REJECT.search(field):
            return problem(400, "Invalid sort", "sort is field:direction pairs separated by commas; a field name has "
                                                "no spaces or quotes.")
        items.append((field, direction))
    if len(items) > 3:
        return problem(400, "Invalid sort", "sort takes at most three fields.")
    fn = ctx.vuln("api.v3.products_sort")
    try:
        rows = fn(ctx, items, category) if fn else repo.products_sorted(ctx.db, items, category)
    except ValueError:
        return problem(400, "Invalid sort", "Unknown sort field.", allowed=sorted(repo.SORT_FIELDS))
    except DatabaseError as err:
        ref = secrets.token_hex(4).upper()
        return problem(500, "Query failed", err.engine_message if ctx.verbose_errors else None, reference=ref)
    return _json({"data": plain_rows(rows), "meta": {"sort": request.args.get("sort", "name:asc"), "count": len(rows)}},
                 mimetype=V3_MEDIA_TYPE)


# ---------------------------------------------------------------------- REST-VH-03: price-match import file
@bp.post("/v2/imports/price-match")
def price_match_import():
    user, problem_ = _customer()
    if problem_ is not None:
        return problem_
    if request.mimetype != "text/csv":
        return error(415, "unsupported_media_type", "Send the price list as text/csv.")
    if request.args.get("dryRun", "true").lower() != "true":
        return error(403, "forbidden", "Committing a price-match import needs a trade account. Dry runs only.")
    text = request.get_data(as_text=True)
    if len(text) > 65536:
        return error(413, "too_large", "Import files are at most 64 KB.")
    reader = csv.reader(io.StringIO(text))
    header = [h.strip().lower() for h in next(reader, [])]
    if header != ["sku", "competitor", "price"]:
        return error(422, "invalid_header", "The first line must be: sku,competitor,price")
    ctx, lines = g.ctx, []
    for number, record in enumerate(reader, start=2):
        if not record or not any(c.strip() for c in record):
            continue
        if len(lines) >= 50:
            return error(422, "too_many_lines", "Import at most 50 lines at a time.")
        if len(record) != 3:
            lines.append({"line": number, "error": "Each line has three fields: sku, competitor, price."})
            continue
        sku, competitor, price = (c.strip() for c in record)
        if any(c[:1] in "=+-@" for c in (sku, competitor, price)):
            lines.append({"line": number, "error": "Fields may not start with = + - or @ (spreadsheet formulas)."})
            continue
        if not sku or len(sku) > 64:
            lines.append({"line": number, "error": "sku is 1 to 64 characters."})
            continue
        try:
            amount = Decimal(price).quantize(Decimal("0.01"))
        except InvalidOperation:
            lines.append({"line": number, "error": "price must be a number."})
            continue
        fn = ctx.vuln("api.imports.price_match")
        try:
            matches = fn(ctx, sku) if fn else repo.price_match_lookup(ctx.db, sku)
        except DatabaseError:
            lines.append({"line": number, "sku": sku, "error": "The lookup failed for this line."})
            continue
        lines.append({"line": number, "sku": sku, "competitor": competitor[:60], "competitorPrice": float(amount),
                      "matches": plain_rows(matches)})
    return _json({"dryRun": True, "lines": lines})


# ---------------------------------------------------------------------- REST-VH-04: quotes with an idempotency key
@bp.post("/v2/checkout/quote")
def checkout_quote():
    key = request.headers.get("Idempotency-Key")
    if key is not None:
        rule = matched_rule(key, HEADER_RULES)
        if rule:
            return error(403, "request_blocked", "The request was blocked by the API edge's rule set.", rule=rule[0],
                         ruleName=rule[1])
        if not 1 <= len(key) <= 255:
            return error(422, "invalid_idempotency_key", "Idempotency-Key is 1 to 255 characters.")
    body = _body()
    items = body.get("items") if body else None
    if not isinstance(items, list) or not 1 <= len(items) <= 20:
        return error(422, "invalid_body", 'Send JSON such as {"items": [{"sku": "AUD-10013", "qty": 1}], '
                                          '"shipping": "standard"}.')
    ctx = g.ctx
    lines, subtotal = [], Decimal("0.00")
    for item in items:
        sku, qty = (item or {}).get("sku"), (item or {}).get("qty", 1)
        if not isinstance(sku, str) or isinstance(qty, bool) or not isinstance(qty, int) or not 1 <= qty <= 10:
            return error(422, "invalid_item", "Each item is a SKU and a quantity from 1 to 10.")
        product = repo.alert_product(ctx.db, sku.strip())
        if not product:
            return error(422, "unknown_product", f"No released product has the SKU {sku[:40]!r}.")
        line_total = (Decimal(str(product["price"])) * qty).quantize(Decimal("0.01"))
        subtotal += line_total
        lines.append({"sku": product["sku"], "qty": qty, "lineTotal": float(line_total)})
    shipping = Decimal("0.00") if subtotal >= 50 else Decimal("6.95")
    if (body.get("shipping") or "standard") == "express":
        shipping += Decimal("12.00")
    tax = (subtotal * Decimal("0.0725")).quantize(Decimal("0.01"))
    if key is not None:
        # Repeats are flagged for fraud review; the quote is answered the same either way.
        fn = ctx.vuln("api.checkout.idempotency")
        seen = fn(ctx, key) if fn else repo.idempotency_seen(ctx.db, key)
        if not seen:
            repo.record_idempotency(ctx.db, key, request.remote_addr or "", now())
    return _json({"lines": lines, "subtotal": float(subtotal), "shipping": float(shipping), "tax": float(tax),
                  "total": float(subtotal + shipping + tax), "currency": "USD"})


# ---------------------------------------------------------------------- REST-INS-01: addresses and pickup options
def _address_out(row: dict | None) -> dict | None:
    if not row:
        return None
    return {k: row.get(k) for k in ("label", "recipient", "line1", "city", "region", "postal_code", "country")}


@bp.post("/v2/account/addresses/default")
def default_address():
    user, problem_ = _customer()
    if problem_ is not None:
        return problem_
    body = _body()
    if body is None:
        return error(422, "invalid_body", 'Send JSON such as {"city": "Austin", "region": "TX"}.')
    limits = {"recipient": 120, "line1": 160, "city": 80, "region": 80, "postal_code": 16}
    values = {}
    for key, limit in limits.items():
        if key in body:
            value = body[key]
            if not isinstance(value, str) or not 1 <= len(value.strip()) <= limit:
                return error(422, "invalid_field", f"{key} is text of 1 to {limit} characters.")
            values[key] = value.strip()
    ctx = g.ctx
    repo.save_default_address(ctx.db, user, values)
    return _json({"address": _address_out(repo.default_address(ctx.db, user["id"]))})


@bp.get("/v2/account/pickup-options")
def pickup_options():
    """Beta (feature flag pickupFinder): is in-store pickup available in the city of the default address?"""
    user, problem_ = _customer()
    if problem_ is not None:
        return problem_
    ctx = g.ctx
    address = repo.default_address(ctx.db, user["id"])
    if not address:
        return error(404, "no_address", "Add a default address first.")
    fn = ctx.vuln("api.account.pickup_options")
    available = fn(ctx, address["city"]) if fn else repo.pickup_available(ctx.db, address["city"])
    return _json({"city": address["city"], "pickupAvailable": bool(available)})


# ---------------------------------------------------------------------- REST-INS-02: the analysts' saved reports
def _analyst():
    user, problem_ = _customer()
    if problem_ is not None:
        return None, problem_
    if user.get("role") not in ANALYST_ROLES:
        return None, error(403, "forbidden", "Saved reports are for analysts.")
    return user, None


@bp.route("/v2/reports/saved", methods=["GET", "POST"])
def saved_reports():
    user, problem_ = _analyst()
    if problem_ is not None:
        return problem_
    ctx = g.ctx
    if request.method == "GET":
        return _json({"reports": [{"id": r["id"], "name": r["name"]} for r in repo.saved_reports(ctx.db, user["id"])]})
    body = _body()
    name, metric, region = (body or {}).get("name"), (body or {}).get("metric", "revenue"), (body or {}).get("region")
    if not isinstance(name, str) or not 1 <= len(name.strip()) <= 80 or metric not in REPORT_METRICS \
            or not isinstance(region, str) or not 1 <= len(region) <= 160:
        return error(422, "invalid_body", 'Send JSON such as {"name": "Texas", "metric": "revenue", "region": "TX"}.')
    definition = json.dumps({"metric": metric, "region": region}, separators=(",", ":"))
    if len(definition) > 255:
        return error(422, "invalid_body", "The report definition is too long.")
    report_id = repo.save_report(ctx.db, user["id"], name.strip(), definition, now())
    return _json({"id": report_id, "name": name.strip(), "run": f"/api/v2/reports/saved/{report_id}/run"}, 201)


@bp.get("/v2/reports/saved/<int:report_id>/run")
def run_saved_report(report_id: int):
    user, problem_ = _analyst()
    if problem_ is not None:
        return problem_
    ctx = g.ctx
    saved = repo.saved_report(ctx.db, user["id"], report_id)
    if not saved:
        return error(404, "not_found", "No saved report with that id.")
    definition = json.loads(saved["query_text"])
    fn = ctx.vuln("api.reports.saved_run")
    try:
        rows = fn(ctx, definition["region"]) if fn else repo.region_report(ctx.db, definition["region"])
    except DatabaseError as err:
        return database_error(err)
    return _json({"report": saved["name"], "metric": definition["metric"], "rows": plain_rows(rows)})


# ---------------------------------------------------------------------- REST-INS-03: webhooks (beta)
def account_links() -> str:
    return '</api/v2/account/orders>; rel="orders", </api/v2/account/webhooks>; rel="webhooks"; title="beta"'


@bp.route("/v2/account/webhooks", methods=["GET", "POST"])
def webhooks():
    user, problem_ = _customer()
    if problem_ is not None:
        return problem_
    ctx = g.ctx
    if request.method == "GET":
        return _json({"webhooks": [_webhook_out(r) for r in repo.webhooks(ctx.db, user["id"])]})
    body = _body() or {}
    url, event, flt = body.get("url"), body.get("event"), body.get("filter") or {}
    if not isinstance(url, str) or not re.fullmatch(r"https://[^\s]{4,150}", url) or event not in WEBHOOK_EVENTS \
            or not isinstance(flt, dict) or not isinstance(flt.get("status", ""), str) \
            or len(flt.get("status", "")) > 200:
        return error(422, "invalid_body", 'Send JSON such as {"url": "https://hooks.example.net/nexamart", '
                                          '"event": "order.shipped", "filter": {"status": "shipped"}}.',
                     events=list(WEBHOOK_EVENTS))
    parameters = json.dumps({"event": event, "status": flt.get("status") or event.split(".")[1]}, separators=(",", ":"))
    if len(parameters) > 255:
        return error(422, "invalid_body", "The webhook filter is too long.")
    hook_id = repo.save_webhook(ctx.db, user["id"], url, parameters, now())
    return _json(_webhook_out(repo.webhook(ctx.db, user["id"], hook_id)), 201)


def _webhook_out(row: dict) -> dict:
    params = json.loads(row["parameters"])
    return {"id": row["id"], "url": row["delivered_to"], "event": params["event"], "filter": {"status": params["status"]},
            "status": row["status"], "test": f"/api/v2/account/webhooks/{row['id']}/test"}


@bp.post("/v2/account/webhooks/<int:hook_id>/test")
def webhook_test(hook_id: int):
    """Queue a test delivery: a background job builds the sample payload from your latest matching order. Test
    deliveries are recorded, not sent; live deliveries start after review."""
    user, problem_ = _customer()
    if problem_ is not None:
        return problem_
    ctx = g.ctx
    hook = repo.webhook(ctx.db, user["id"], hook_id)
    if not hook:
        return error(404, "not_found", "No webhook with that id.")
    status = json.loads(hook["parameters"])["status"]
    fn = ctx.vuln("api.webhooks.test_delivery")
    uid = int(user["id"])

    def work(job_ctx, db):
        sample = fn(job_ctx, uid, status) if fn else repo.webhook_sample(db, uid, status)
        repo.mark_webhook_tested(db, hook_id, bool(sample))

    run_later(ctx, "webhook-test", work)
    return _json({"id": hook_id, "status": "queued", "message": "The test delivery is being prepared."}, 202)


# ---------------------------------------------------------------------- REST-INS-04: returns (v1 creates, v2 reads)
@bp.post("/v1/orders/<number>/returns")
def v1_open_return(number: str):
    user, problem_ = _customer()
    if problem_ is not None:
        return problem_
    ctx = g.ctx
    if not ORDER_NUMBER.fullmatch(number) or not repo.own_order(ctx.db, user["id"], number):
        return error(404, "not_found", "No order of yours has that number.", headers=V1_HEADERS)
    reason = (_body() or {}).get("reason")
    if not isinstance(reason, str) or not 3 <= len(reason.strip()) <= 200:
        return error(422, "invalid_reason", "reason is 3 to 200 characters.", headers=V1_HEADERS)
    rma = repo.open_return(ctx.db, user["id"], number, reason.strip(), now())
    return _json({"rma": rma, "status": "open", "lookup": f"/api/v2/returns/{rma}"}, 201, headers=V1_HEADERS)


@bp.get("/v2/returns/<rma>")
def return_status(rma: str):
    user, problem_ = _customer()
    if problem_ is not None:
        return problem_
    ctx = g.ctx
    row = repo.own_return(ctx.db, user["id"], rma)
    if not row:
        return error(404, "not_found", "No return of yours has that RMA number.")
    fn = ctx.vuln("api.returns.similar")
    try:
        similar = fn(ctx, row["subject"]) if fn else repo.similar_returns(ctx.db, row["subject"])
    except DatabaseError as err:
        return database_error(err)
    return _json({"rma": row["ticket_number"], "status": row["status"], "orderNumber": row["order_reference"],
                  "reason": row["subject"], "similarReturns": int(similar), "openedAt": plain(row["created_at"])})


def register(app) -> None:
    app.register_blueprint(bp)

