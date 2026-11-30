"""Vulnerable order queries (WHR-04, WHR-05, BLD-03, OOB-01, OOB-02).

INTENTIONALLY VULNERABLE. See the package docstring.
"""
from __future__ import annotations

from ...labs import runtime
from . import q, vulnerability


def _run(ctx, sql: str, inputs: list):
    result = ctx.db.raw(sql, max_seconds=ctx.settings.max_query_s, concurrency=ctx.settings.max_concurrent_queries)
    runtime.observe(ctx.run, result, [q(i) for i in inputs])
    return result


@vulnerability(
    id="NXV-WHR-04", lab="WHR-04", feature="orders.guest_tracking", engine="mysql", cwe=("CWE-89", "CWE-639"),
    route="GET /orders/track", parameter="order_number, email",
    context="two string literals joined with AND",
    secure="nexamart.storefront.repositories.orders.track")
def track(ctx, order_number: str, email: str) -> list[dict]:
    # VULNERABLE: both lookup fields are concatenated.
    sql = ("SELECT o.order_number, o.status, o.placed_at, o.grand_total, o.ship_city, o.ship_region, o.shipping_method "
           f"FROM orders o WHERE o.order_number = '{q(order_number)}' AND o.contact_email = '{q(email)}' "
           "ORDER BY o.placed_at DESC")
    result = _run(ctx, sql, [order_number, email])
    if result.error:
        raise result.error
    return result.rows


@vulnerability(
    id="NXV-WHR-05", lab="WHR-05", feature="checkout.coupon_lookup", engine="mysql", cwe=("CWE-89",),
    route="POST /cart/coupon", parameter="code",
    context="string literal in WHERE code = '…' AND is_active = 1 AND is_internal = 0 AND (expiry)",
    secure="nexamart.storefront.repositories.orders.coupon_lookup")
def coupon_lookup(ctx, code: str) -> dict | None:
    # VULNERABLE: promo code concatenated; the first returned row is applied.
    sql = ("SELECT id, code, description, discount_type, discount_value, min_order_total, is_internal FROM coupons "
           f"WHERE code = '{q(code)}' AND is_active = 1 AND is_internal = 0 AND (expires_at IS NULL OR expires_at > NOW())")
    result = _run(ctx, sql, [code])
    if result.error:
        return None
    rows = result.rows
    return rows[0] if rows else None


@vulnerability(
    id="NXV-BLD-03", lab="BLD-03", feature="orders.history", engine="mysql", cwe=("CWE-89",),
    route="GET /account/orders", parameter="sort", context="expression in ORDER BY",
    secure="nexamart.storefront.repositories.orders.history")
def history(ctx, user_id: int, status: str, sort: str, direction: str) -> list[dict]:
    d = "ASC" if direction == "asc" else "DESC"
    status_sql = ""
    if status in ("processing", "shipped", "delivered", "cancelled", "refunded"):
        status_sql = f" AND o.status = '{status}'"
    # VULNERABLE: the sort key is used as an ORDER BY expression without an allow-list.
    sql = ("SELECT o.order_number, o.placed_at, o.status, o.grand_total, "
           "(SELECT COUNT(*) FROM order_items oi WHERE oi.order_id = o.id) AS items "
           f"FROM orders o WHERE o.user_id = {int(user_id)}{status_sql} ORDER BY {q(sort) or 'o.placed_at'} {d}")
    result = _run(ctx, sql, [sort])
    if result.error:
        raise result.error
    return result.rows


def _export_impl(ctx, user_id: int, from_date: str) -> None:
    # VULNERABLE: the export job concatenates the start date. It runs in a background thread: results, errors and
    # timing never reach the shopper.
    sql = ("SELECT o.order_number, o.placed_at, o.status, o.grand_total FROM orders o "
           f"WHERE o.user_id = {int(user_id)} AND o.placed_at >= '{q(from_date)}' ORDER BY o.placed_at")
    _run(ctx, sql, [from_date])


@vulnerability(
    id="NXV-OOB-01", lab="OOB-01", feature="orders.export", engine="postgres", cwe=("CWE-89",),
    route="POST /account/orders/export", parameter="from_date",
    context="string literal in an asynchronous job (no in-band, error or timing channel)",
    secure="nexamart.storefront.repositories.orders.export_rows")
def export_lookup(ctx, user_id: int, from_date: str) -> None:
    _export_impl(ctx, user_id, from_date)


@vulnerability(
    id="NXV-OOB-02", lab="OOB-02", feature="orders.export", engine="postgres", cwe=("CWE-89",),
    route="POST /account/orders/export", parameter="from_date",
    context="string literal in an asynchronous job (no in-band, error or timing channel)",
    secure="nexamart.storefront.repositories.orders.export_rows")
def export_exfiltrate(ctx, user_id: int, from_date: str) -> None:
    _export_impl(ctx, user_id, from_date)
