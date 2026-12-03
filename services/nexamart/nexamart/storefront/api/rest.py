"""The NexaMart mobile API: ``/api/v2`` (current) and ``/api/v1`` (deprecated, still live), documented in OpenAPI.

Each lab feature dispatches through ``ctx.vuln(<feature>)`` like the shop's pages: the vulnerable query runs only for
the bound lab in vulnerable mode, otherwise the parameterised one in ``repositories/api.py``.
"""
from __future__ import annotations

import base64
import binascii
import json
import re

from flask import Blueprint, Response, current_app, g, jsonify, request
from werkzeug.test import EnvironBuilder, run_wsgi_app

from ..repositories import api as repo
from ..repositories import catalog as catalog_repo
from ..repositories import orders as orders_repo
from ..repositories.accounts import now
from . import bearer_user, error, plain, plain_rows
from . import openapi
from .rest_hard import account_links, products_v3, wants_v3

bp = Blueprint("api", __name__, url_prefix="/api")

SLUG = re.compile(r"[a-z0-9-]{1,40}")
ORDER_NUMBER = re.compile(r"NX-[0-9]{4,10}")
POSTAL_CODE = re.compile(r"[0-9]{5}")
EDGE_CODE = re.compile(r"[A-Za-z0-9-]{1,40}")
BATCH_MAX = 100
V1_HEADERS = {"Deprecation": "true", "Sunset": "Wed, 30 Jun 2027 00:00:00 GMT",
              "Link": '</api/v2/products>; rel="successor-version"'}


def _json(payload, status: int = 200, headers: dict | None = None):
    resp = jsonify(payload)
    resp.status_code = status
    for k, v in (headers or {}).items():
        resp.headers[k] = v
    return resp


# ---------------------------------------------------------------------- the edge request policy
@bp.before_request
def edge_policy():
    """Partner traffic to the coupon check passes a strict code policy. Batch sub-requests are dispatched inside
    the API and never cross the edge, so the policy is not applied to them."""
    if request.endpoint == "api.coupon_check" and not request.environ.get("nexamart.batch"):
        if not EDGE_CODE.fullmatch(request.args.get("code", "")):
            return error(403, "request_blocked", "The request was blocked by the API edge's request policy.",
                         policy="coupon-code-charset")
    return None


# ---------------------------------------------------------------------- index and documents
@bp.get("")
@bp.get("/")
def index():
    return _json({"name": "NexaMart Mobile API", "current": "/api/v2", "deprecated": ["/api/v1"],
                  "openapi": "/api/openapi.json", "docs": "/api/docs/"})


@bp.get("/openapi.json")
@bp.get("/docs/openapi.json")
def openapi_v2():
    return _json(openapi.V2)


@bp.get("/docs/openapi-v1.json")
def openapi_v1():
    return _json(openapi.V1)


@bp.get("/docs/CHANGELOG.md")
def changelog():
    return Response(openapi.CHANGELOG, mimetype="text/markdown")


@bp.get("/docs/")
def docs_index():
    files = [("openapi.json", "OpenAPI 3 document, v2 (current)"), ("openapi-v1.json", "OpenAPI 3 document, v1 (deprecated)"),
             ("CHANGELOG.md", "Changelog")]
    rows = "".join(f'<tr><td><a href="{n}">{n}</a></td><td>{d}</td></tr>' for n, d in files)
    page = ("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Index of /api/docs/</title>"
            "<style>body{font:14px/1.5 system-ui,sans-serif;margin:2rem}td{padding:.2rem 1.5rem .2rem 0}</style>"
            "</head><body><h1>Index of /api/docs/</h1><table><tr><th align=left>Name</th><th align=left>Description"
            f"</th></tr>{rows}</table></body></html>")
    return Response(page, mimetype="text/html")


# ---------------------------------------------------------------------- v1 (deprecated)
@bp.get("/v1/products")
def v1_products():
    ctx = g.ctx
    brand = request.args.get("brand")
    category = request.args.get("category") or None
    if category and not SLUG.fullmatch(category):
        return error(422, "invalid_category", "category must be a category slug.")
    if brand is not None:
        fn = ctx.vuln("api.v1.products_brand")
        rows = fn(ctx, brand) if fn else repo.products_by_brand(ctx.db, brand)
    else:
        rows, _ = catalog_repo.list_products(ctx.db, category=category, per_page=50)
        rows = [{"id": r["id"], "sku": r["sku"], "name": r["name"], "brand": r["brand"], "price": r["price"]}
                for r in rows]
    return _json({"products": plain_rows(rows), "count": len(rows)}, headers=V1_HEADERS)


# ---------------------------------------------------------------------- v2 catalogue
def _product_out(r: dict) -> dict:
    return {"id": r["id"], "sku": r["sku"], "name": r["name"], "brand": r["brand"], "price": plain(r["price"]),
            "rating": plain(r["rating_avg"]), "category": r["category_slug"]}


@bp.get("/v2/products")
def products():
    if wants_v3():  # the v3 preview (media type versioning, see the changelog)
        return products_v3()
    ctx = g.ctx
    category = request.args.get("category") or None
    if category and not SLUG.fullmatch(category):
        return error(422, "invalid_category", "category must be a category slug.")
    fields = request.args.get("fields")
    if fields is not None:
        fn = ctx.vuln("api.products.fields")
        if fn:
            rows = fn(ctx, fields, category or "")
        else:
            wanted = [f.strip() for f in fields.split(",") if f.strip()]
            unknown = [f for f in wanted if f not in repo.PRODUCT_FIELDS]
            if not wanted or unknown:
                return error(422, "invalid_field", "fields lists names that do not exist.",
                             allowed=sorted(repo.PRODUCT_FIELDS))
            rows = repo.products_fields(ctx.db, list(dict.fromkeys(wanted)), category)
        return _json({"products": plain_rows(rows), "count": len(rows)})
    try:
        page = max(1, int(request.args.get("page", 1)))
    except ValueError:
        return error(422, "invalid_page", "page must be a positive integer.")
    brand = request.args.get("brand")
    rows, total = catalog_repo.list_products(ctx.db, category=category, brands=[brand] if brand else None, page=page,
                                             per_page=24)
    return _json({"products": [_product_out(r) for r in rows], "page": page, "total": total})


@bp.get("/v2/products/<int:product_id>")
def product(product_id: int):
    r = catalog_repo.product(g.ctx.db, product_id)
    if not r:
        return error(404, "not_found", "No such product.")
    out = _product_out(r)
    out["description"] = r.get("short_description")
    return _json(out)


def _cursor(after_id) -> str:
    raw = json.dumps({"after_id": after_id}, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


@bp.get("/v2/products/<int:product_id>/reviews")
def reviews(product_id: int):
    ctx = g.ctx
    try:
        limit = min(20, max(1, int(request.args.get("limit", 5))))
    except ValueError:
        return error(400, "invalid_limit", "limit must be a number from 1 to 20.")
    after_id = None
    cursor = request.args.get("cursor")
    if cursor:
        try:
            data = json.loads(base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4)))
            after_id = data["after_id"]
        except (binascii.Error, ValueError, TypeError, KeyError):
            return error(400, "invalid_cursor", "The cursor is not one this API issued.")
    fn = ctx.vuln("api.reviews.cursor")
    if fn and after_id is not None:
        rows = fn(ctx, product_id, after_id, limit)
    else:
        if after_id is not None and (isinstance(after_id, bool) or not isinstance(after_id, int)):
            return error(400, "invalid_cursor", "The cursor is not one this API issued.")
        rows = repo.reviews_page(ctx.db, product_id, after_id, limit)
    page, more = rows[:limit], len(rows) > limit
    last = page[-1].get("id") if page else None
    return _json({"reviews": plain_rows(page), "next_cursor": _cursor(last) if more and last is not None else None})


@bp.post("/v2/products/lookup")
def products_lookup():
    ctx = g.ctx
    if not request.is_json:
        return error(415, "unsupported_media_type", "Send application/json.")
    body = request.get_json(silent=True)
    skus = body.get("skus") if isinstance(body, dict) else None
    if not isinstance(skus, list) or not 1 <= len(skus) <= 50 or not all(isinstance(s, str) for s in skus):
        return error(422, "invalid_body", 'Send {"skus": [...]} with 1 to 50 SKU strings.')
    fn = ctx.vuln("api.products.lookup")
    rows = fn(ctx, skus) if fn else repo.products_by_skus(ctx.db, skus)
    return _json({"products": plain_rows(rows), "count": len(rows)})


@bp.get("/v2/stores")
def stores():
    ctx = g.ctx
    region = request.headers.get("X-Store-Region")
    if region is None or not region.strip():
        return _json({"stores": plain_rows(repo.stores_in_region(ctx.db, None))})
    fn = ctx.vuln("api.stores.region_header")
    if fn:
        rows = fn(ctx, region)
    else:
        if not region.strip().isdigit():
            return error(400, "invalid_region", "X-Store-Region must be a region id.")
        rows = repo.stores_in_region(ctx.db, int(region.strip()))
    return _json({"stores": plain_rows(rows), "region": region})


# ---------------------------------------------------------------------- v2 order status (JSON, form or XML)
def _order_status_body() -> tuple[dict | None, Response | None]:
    ctype = (request.mimetype or "").lower()
    if ctype == "application/json":
        body = request.get_json(silent=True)
        if not isinstance(body, dict):
            return None, error(400, "invalid_json", "The body is not a JSON object.")
        number, postal = body.get("order_number"), body.get("postal_code")
        if not (isinstance(number, str) and ORDER_NUMBER.fullmatch(number)
                and isinstance(postal, str) and POSTAL_CODE.fullmatch(postal)):
            return None, error(422, "invalid_body", "order_number must look like NX-1234 and postal_code like 02139.",
                               schema="#/paths/~1orders~1status/post/requestBody")
        return {"order_number": number, "postal_code": postal}, None
    if ctype == "application/x-www-form-urlencoded":
        # Courier partners' handhelds post forms.
        return {"order_number": request.form.get("order_number", ""), "postal_code": request.form.get("postal_code", "")}, None
    if ctype in ("application/xml", "text/xml"):
        # The parcel-locker integration posts XML.
        from defusedxml import ElementTree as SafeET
        from defusedxml.common import DefusedXmlException

        try:
            root = SafeET.fromstring(request.get_data(), forbid_dtd=True)
        except (SafeET.ParseError, DefusedXmlException):
            return None, error(400, "invalid_xml", "The XML body could not be read.")
        return {"order_number": root.findtext("orderNumber") or "", "postal_code": root.findtext("postalCode") or ""}, None
    return None, error(415, "unsupported_media_type", "Send application/json.")


@bp.post("/v2/orders/status")
def order_status():
    ctx = g.ctx
    body, problem = _order_status_body()
    if problem is not None:
        return problem
    fn = ctx.vuln("api.orders.status")
    rows = (fn(ctx, body["order_number"], body["postal_code"]) if fn
            else repo.order_status(ctx.db, body["order_number"], body["postal_code"]))
    return _json({"orders": plain_rows(rows)})


# ---------------------------------------------------------------------- v2 coupons and batch
@bp.get("/v2/coupons/check")
def coupon_check():
    ctx = g.ctx
    code = request.args.get("code", "")
    if not code:
        return error(400, "missing_code", "code is required.")
    fn = ctx.vuln("api.coupons.check")
    rows = fn(ctx, code) if fn else repo.coupon_check(ctx.db, code)
    return _json({"code": code, "valid": bool(rows)})


@bp.post("/v2/batch")
def batch():
    if not request.is_json:
        return error(415, "unsupported_media_type", "Send application/json.")
    body = request.get_json(silent=True)
    items = body.get("requests") if isinstance(body, dict) else None
    if not isinstance(items, list) or not 1 <= len(items) <= BATCH_MAX or not all(isinstance(i, dict) for i in items):
        return error(422, "invalid_body", f'Send {{"requests": [...]}} with 1 to {BATCH_MAX} items.')
    return _json({"responses": [_sub_request(i, item) for i, item in enumerate(items)]})


def _sub_request(index: int, item: dict) -> dict:
    rid = str(item.get("id", index))
    method = str(item.get("method", "GET")).upper()
    path = str(item.get("path", ""))
    if method != "GET":
        return {"id": rid, "status": 405, "body": {"error": "method_not_allowed", "message": "Batch items are GET only."}}
    if not path.startswith("/api/v2/") or path.split("?")[0].rstrip("/") == "/api/v2/batch":
        return {"id": rid, "status": 400, "body": {"error": "invalid_path", "message": "path must be under /api/v2/."}}
    headers = {k: str(v) for k, v in (item.get("headers") or {}).items()
               if isinstance(k, str) and k.lower() not in ("cookie", "host", "content-length")}
    if "Authorization" in request.headers and not any(k.lower() == "authorization" for k in headers):
        headers["Authorization"] = request.headers["Authorization"]
    if request.headers.get("Cookie"):
        headers["Cookie"] = request.headers["Cookie"]
    route, _, query = path.partition("?")
    environ = EnvironBuilder(path=route, query_string=query, method="GET", headers=headers,
                             environ_base={"REMOTE_ADDR": request.remote_addr or "127.0.0.1"}).get_environ()
    environ["nexamart.batch"] = True
    with current_app.app_context():  # a fresh `g` for the sub-request; the outer request keeps its own
        app_iter, status, resp_headers = run_wsgi_app(current_app.wsgi_app, environ, buffered=True)
        data = b"".join(app_iter)
    text = data.decode("utf-8", "replace")
    try:
        out = json.loads(text) if resp_headers.get("Content-Type", "").startswith("application/json") else text
    except ValueError:
        out = text
    return {"id": rid, "status": int(status.split()[0]), "body": out}


# ---------------------------------------------------------------------- v2 kiosk (internal, not in the OpenAPI document)
@bp.get("/v2/kiosk/products")
def kiosk_products():
    ctx = g.ctx
    barcode = request.args.get("barcode", "")
    if not barcode:
        return error(400, "missing_barcode", "barcode is required.")
    fn = ctx.vuln("api.kiosk.barcode")
    rows = fn(ctx, barcode) if fn else repo.kiosk_products(ctx.db, barcode)
    return _json({"items": plain_rows(rows)})


# ---------------------------------------------------------------------- v2 account and support (API key)
def _customer():
    user = bearer_user()
    if user is None:
        return None, error(401, "unauthorized", "Send the API key from your account page as a bearer token.",
                           headers={"WWW-Authenticate": 'Bearer realm="nexamart"'})
    return user, None


@bp.get("/v2/account")
def account():
    user, problem = _customer()
    if problem is not None:
        return problem
    return _json({k: plain(user.get(k)) for k in ("id", "username", "email", "first_name", "last_name",
                                                   "loyalty_tier", "created_at")}, headers={"Link": account_links()})


@bp.get("/v2/account/orders")
def account_orders():
    user, problem = _customer()
    if problem is not None:
        return problem
    rows = orders_repo.history(g.ctx.db, user["id"])
    return _json({"orders": [{k: plain(r.get(k)) for k in ("order_number", "status", "placed_at", "grand_total")}
                             for r in rows]})


@bp.get("/v2/support/tickets")
def tickets():
    user, problem = _customer()
    if problem is not None:
        return problem
    return _json({"tickets": plain_rows(repo.tickets(g.ctx.db, user["id"]))})


@bp.route("/v2/support/tickets/<number>", methods=["GET", "POST"])
def ticket(number: str):
    user, problem = _customer()
    if problem is not None:
        return problem
    db = g.ctx.db
    row = repo.ticket(db, user["id"], number)
    if row is None:
        return error(404, "not_found", "No such ticket on this account.")
    if request.method == "POST":
        override = request.headers.get("X-HTTP-Method-Override", "").upper()
        if override != "PATCH":
            return error(405, "method_not_allowed", "Tickets accept GET and PATCH.", headers={"Allow": "GET, PATCH"})
        body = request.get_json(silent=True)
        subject = body.get("subject") if isinstance(body, dict) else None
        if not isinstance(subject, str) or not 1 <= len(subject.strip()) <= 200:
            return error(422, "invalid_body", 'Send {"subject": "..."} (1 to 200 characters).')
        repo.rename_ticket(db, row["id"], subject.strip(), now())
        row = repo.ticket(db, user["id"], number)
    row = dict(row)
    row.pop("id", None)
    return _json({k: plain(v) for k, v in row.items()})


@bp.get("/v2/support/tickets/<number>/suggestions")
def ticket_suggestions(number: str):
    user, problem = _customer()
    if problem is not None:
        return problem
    ctx = g.ctx
    row = repo.ticket(ctx.db, user["id"], number)
    if row is None:
        return error(404, "not_found", "No such ticket on this account.")
    fn = ctx.vuln("api.tickets.suggestions")
    rows = fn(ctx, row["subject"]) if fn else repo.ticket_suggestions(ctx.db, row["subject"])
    return _json({"ticket_number": row["ticket_number"], "articles": plain_rows(rows)})

