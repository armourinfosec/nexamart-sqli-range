"""Vulnerable queries behind the NexaMart mobile REST API (REST-01..REST-09).

INTENTIONALLY VULNERABLE. See the package docstring. The API handlers in ``storefront/api/rest.py`` call these only
while the bound lab targets the feature in vulnerable mode; otherwise ``repositories/api.py`` runs.
"""
from __future__ import annotations

from ...labs import runtime
from . import q, vulnerability


def _run(ctx, sql: str, inputs: list):
    result = ctx.db.raw(sql, max_seconds=ctx.settings.max_query_s, concurrency=ctx.settings.max_concurrent_queries)
    runtime.observe(ctx.run, result, [q(i) for i in inputs])
    return result


@vulnerability(
    id="NXV-REST-01", lab="REST-01", feature="api.v1.products_brand", engine="mysql", cwe=("CWE-89",),
    route="GET /api/v1/products", parameter="brand (query string)",
    context="string literal in WHERE p.brand = '…' AND p.is_released = 1",
    secure="nexamart.storefront.repositories.api.products_by_brand")
def v1_products_by_brand(ctx, brand: str) -> list[dict]:
    # VULNERABLE: the retired v1 handler still concatenates the brand filter (v2 binds it).
    sql = ("SELECT p.id, p.sku, p.name, p.brand, p.price FROM products p "
           f"WHERE p.brand = '{q(brand)}' AND p.is_released = 1 ORDER BY p.name")
    result = _run(ctx, sql, [brand])
    if result.error:
        raise result.error
    return result.rows


@vulnerability(
    id="NXV-REST-02", lab="REST-02", feature="api.stores.region_header", engine="postgres", cwe=("CWE-89",),
    route="GET /api/v2/stores", parameter="X-Store-Region (request header)",
    context="unquoted integer in WHERE s.is_public = 1 AND s.region_id = …",
    secure="nexamart.storefront.repositories.api.stores_in_region")
def stores_in_region(ctx, region: str) -> list[dict]:
    # VULNERABLE: the region the app sends in a header is pasted in as a number, never converted or bound.
    sql = ("SELECT s.code, s.name, s.kind, s.city, s.address FROM stores s "
           f"WHERE s.is_public = 1 AND s.region_id = {q(region)} ORDER BY s.name")
    result = _run(ctx, sql, [region])
    if result.error:
        raise result.error
    return result.rows


@vulnerability(
    id="NXV-REST-03", lab="REST-03", feature="api.products.lookup", engine="mysql", cwe=("CWE-89",),
    route="POST /api/v2/products/lookup", parameter="skus (JSON array elements)",
    context="each array element quoted inside IN ( '…', '…' ) (4 columns)",
    secure="nexamart.storefront.repositories.api.products_by_skus")
def products_by_skus(ctx, skus: list) -> list[dict]:
    # VULNERABLE: every element of the JSON array is wrapped in quotes but never escaped.
    listed = ", ".join(f"'{q(sku)}'" for sku in skus)
    sql = f"SELECT p.id, p.sku, p.name, p.price FROM products p WHERE p.is_released = 1 AND p.sku IN ({listed}) ORDER BY p.sku"
    result = _run(ctx, sql, list(skus))
    if result.error:
        raise result.error
    return result.rows


@vulnerability(
    id="NXV-REST-04", lab="REST-04", feature="api.orders.status", engine="mysql", cwe=("CWE-89",),
    route="POST /api/v2/orders/status", parameter="order_number, postal_code (form or XML body)",
    context="string literals in WHERE o.order_number = '…' AND o.ship_postal_code = '…'",
    secure="nexamart.storefront.repositories.api.order_status")
def order_status(ctx, order_number: str, postal_code: str) -> list[dict]:
    # VULNERABLE: both values are concatenated. Only JSON bodies are pattern-checked by the handler; the form and
    # XML bodies the courier partners send reach this query as typed.
    sql = ("SELECT o.order_number, o.status, o.placed_at, o.ship_city, o.grand_total FROM orders o "
           f"WHERE o.order_number = '{q(order_number)}' AND o.ship_postal_code = '{q(postal_code)}' "
           "ORDER BY o.placed_at DESC LIMIT 50")
    result = _run(ctx, sql, [order_number, postal_code])
    if result.error:
        raise result.error
    return result.rows


@vulnerability(
    id="NXV-REST-05", lab="REST-05", feature="api.products.fields", engine="postgres", cwe=("CWE-89", "CWE-209"),
    route="GET /api/v2/products", parameter="fields (query string)",
    context="the SELECT list itself; detailed errors enabled",
    secure="nexamart.storefront.repositories.api.products_fields")
def products_fields(ctx, fields: str, category: str) -> list[dict]:
    # VULNERABLE: the field-selection parameter becomes the SELECT list as typed. (category was checked by the
    # handler against [a-z-]+ before it gets here.)
    where = f" WHERE v.category = '{category}'" if category else ""
    sql = (f"SELECT {q(fields)} FROM (SELECT p.id, p.sku, p.name, p.brand, p.price, p.rating_avg AS rating, "
           "c.slug AS category FROM products p JOIN categories c ON c.id = p.category_id WHERE p.is_released = 1) v"
           f"{where} ORDER BY v.id LIMIT 24")
    result = _run(ctx, sql, [fields])
    if result.error:
        raise result.error
    return result.rows


@vulnerability(
    id="NXV-REST-06", lab="REST-06", feature="api.kiosk.barcode", engine="sqlite", cwe=("CWE-89",),
    route="GET /api/v2/kiosk/products", parameter="barcode (query string)",
    context="string literal in WHERE p.sku = '…' (4 columns), SQLite",
    secure="nexamart.storefront.repositories.api.kiosk_products")
def kiosk_products(ctx, barcode: str) -> list[dict]:
    # VULNERABLE: the in-store kiosks' barcode lookup concatenates the scanned value.
    sql = ("SELECT p.sku, p.name, p.price, c.name AS aisle FROM products p JOIN categories c ON c.id = p.category_id "
           f"WHERE p.sku = '{q(barcode)}' AND p.is_released = 1")
    result = _run(ctx, sql, [barcode])
    if result.error:
        raise result.error
    return result.rows


@vulnerability(
    id="NXV-REST-07", lab="REST-07", feature="api.reviews.cursor", engine="postgres", cwe=("CWE-89",),
    route="GET /api/v2/products/{id}/reviews", parameter="cursor (base64 JSON, after_id)",
    context="unquoted value in WHERE … AND r.id < … ORDER BY r.id DESC LIMIT n (6 columns)",
    secure="nexamart.storefront.repositories.api.reviews_page")
def reviews_after(ctx, product_id: int, after_id, limit: int) -> list[dict]:
    # VULNERABLE: after_id comes out of the client's decoded cursor and is pasted in as if it were always a number.
    sql = ("SELECT r.id, r.author_name, r.title, r.rating, r.body, r.created_at FROM product_reviews r "
           f"WHERE r.product_id = {int(product_id)} AND r.is_published = 1 AND r.id < {q(after_id)} "
           f"ORDER BY r.id DESC LIMIT {int(limit) + 1}")
    result = _run(ctx, sql, [after_id])
    if result.error:
        raise result.error
    return result.rows


@vulnerability(
    id="NXV-REST-08", lab="REST-08", feature="api.coupons.check", engine="mysql", cwe=("CWE-89",),
    route="GET /api/v2/coupons/check (through POST /api/v2/batch)", parameter="code (query string of a sub-request)",
    context="string literal in WHERE c.code = '…' AND c.is_active = 1 AND c.is_internal = 0 (true/false answer)",
    secure="nexamart.storefront.repositories.api.coupon_check")
def coupon_check(ctx, code: str) -> list[dict]:
    # VULNERABLE: the coupon code is concatenated; the answer is only "valid" or "not valid".
    sql = ("SELECT c.code, c.description FROM coupons c "
           f"WHERE c.code = '{q(code)}' AND c.is_active = 1 AND c.is_internal = 0")
    result = _run(ctx, sql, [code])
    return [] if result.error else result.rows  # errors read as "not valid": no error text reaches the client


@vulnerability(
    id="NXV-REST-09", lab="REST-09", feature="api.tickets.suggestions", engine="mysql", cwe=("CWE-89",),
    route="GET /api/v2/support/tickets/{number}/suggestions", parameter="subject (stored by PATCH through "
                                                                      "X-HTTP-Method-Override)",
    context="stored value inside LIKE '%…%' (2 columns), second order",
    secure="nexamart.storefront.repositories.api.ticket_suggestions")
def ticket_suggestions(ctx, subject: str) -> list[dict]:
    # VULNERABLE (second order): the subject was saved with a bound parameter, then pasted in here.
    sql = ("SELECT h.slug, h.title FROM help_articles h "
           f"WHERE h.is_published = 1 AND h.title LIKE '%{q(subject)}%' ORDER BY h.views DESC LIMIT 5")
    result = _run(ctx, sql, [subject])
    if result.error:
        raise result.error
    return result.rows
