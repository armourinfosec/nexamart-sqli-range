"""Vulnerable queries behind the Very Hard and Insane REST labs (REST-VH-01..04, REST-INS-01..04).

INTENTIONALLY VULNERABLE. See the package docstring. The handlers in ``storefront/api/rest_hard.py`` call these only
while the bound lab targets the feature in vulnerable mode; otherwise ``repositories/api_hard.py`` runs. The handlers'
own defences (edge rule sets, character checks, length limits) apply in both builds.
"""
from __future__ import annotations

import re

from ...labs import runtime
from ..repositories.api_hard import REGION_SALES
from . import q, vulnerability

_SLUG = re.compile(r"[a-z0-9-]{1,40}")


def _run(ctx, sql: str, inputs: list):
    result = ctx.db.raw(sql, max_seconds=ctx.settings.max_query_s, concurrency=ctx.settings.max_concurrent_queries)
    runtime.observe(ctx.run, result, [q(i) for i in inputs])
    return result


@vulnerability(
    id="NXV-REST-VH-01", lab="REST-VH-01", feature="api.alerts.price_drop", engine="mysql", cwe=("CWE-89", "CWE-180"),
    route="POST /api/v2/alerts/price-drop", parameter="sku (JSON body), after Unicode NFKC normalisation",
    context="string literal in WHERE sku = '…' AND is_released = 1 (the edge rules read the raw body; the SKU "
            "character check runs before normalisation)",
    secure="nexamart.storefront.repositories.api_hard.alert_product")
def alert_product(ctx, sku: str) -> dict | None:
    # VULNERABLE: the SKU is validated, then normalised (NFKC), then concatenated. Full-width characters pass the
    # ASCII check and the edge rules and become quotes, spaces and keywords afterwards.
    result = _run(ctx, f"SELECT id, sku, name FROM products WHERE sku = '{q(sku)}' AND is_released = 1", [sku])
    return None if result.error or not result.rows else result.rows[0]


@vulnerability(
    id="NXV-REST-VH-02", lab="REST-VH-02", feature="api.v3.products_sort", engine="postgres",
    cwe=("CWE-89", "CWE-209"),
    route="GET /api/v2/products (Accept: application/vnd.nexamart.v3+json)", parameter="sort (field of each pair)",
    context="identifier after p. in ORDER BY p.… ASC|DESC (no spaces or quotes allowed)",
    secure="nexamart.storefront.repositories.api_hard.products_sorted")
def products_sorted(ctx, items: list, category: str | None) -> list[dict]:
    # VULNERABLE: the v3 preview pastes each sort field after "p."; the handler only rejects spaces and quotes.
    order = ", ".join(f"p.{q(field)} {direction.upper()}" for field, direction in items)
    where = f" AND c.slug = '{category}'" if category and _SLUG.fullmatch(category) else ""
    sql = ("SELECT p.id, p.sku, p.name, p.brand, p.price, p.rating_avg AS rating FROM products p "
           f"JOIN categories c ON c.id = p.category_id WHERE p.is_released = 1{where} ORDER BY {order}, p.id LIMIT 24")
    result = _run(ctx, sql, [field for field, _ in items])
    if result.error:
        raise result.error
    return result.rows


@vulnerability(
    id="NXV-REST-VH-03", lab="REST-VH-03", feature="api.imports.price_match", engine="sqlite", cwe=("CWE-89",),
    route="POST /api/v2/imports/price-match (text/csv)", parameter="sku (first CSV field of each line)",
    context="string literal in WHERE sku = '…' (3 columns shown per line)",
    secure="nexamart.storefront.repositories.api_hard.price_match_lookup")
def price_match_lookup(ctx, sku: str) -> list[dict]:
    # VULNERABLE: each line's SKU is concatenated. A quoted CSV field may hold commas and quotes.
    result = _run(ctx, f"SELECT sku, name, price FROM products WHERE sku = '{q(sku)}'", [sku])
    if result.error:
        raise result.error
    return result.rows


@vulnerability(
    id="NXV-REST-VH-04", lab="REST-VH-04", feature="api.checkout.idempotency", engine="mssql", cwe=("CWE-89",),
    route="POST /api/v2/checkout/quote", parameter="Idempotency-Key (request header)",
    context="string literal in WHERE action = 'api.quote' AND details = '…' (the answer never changes)",
    secure="nexamart.storefront.repositories.api_hard.idempotency_seen")
def idempotency_seen(ctx, key: str) -> bool:
    # VULNERABLE: the repeat check concatenates the header. Its result only feeds a fraud flag, and errors are
    # swallowed, so the response is the same whatever happens; only time tells.
    result = _run(ctx, f"SELECT COUNT(*) AS n FROM audit_logs WHERE action = 'api.quote' AND details = '{q(key)}'",
                  [key])
    if result.error or not result.rows:
        return False
    return bool(int(result.tuples[0][0] or 0))


@vulnerability(
    id="NXV-REST-INS-01", lab="REST-INS-01", feature="api.account.pickup_options", engine="mysql", cwe=("CWE-89",),
    route="GET /api/v2/account/pickup-options", parameter="city of the default address (stored earlier)",
    context="string literal in WHERE s.is_public = 1 AND s.city = '…'",
    secure="nexamart.storefront.repositories.api_hard.pickup_available")
def pickup_available(ctx, city: str) -> bool:
    # VULNERABLE (second order): the city was stored with a bound statement; the beta pickup finder reads it back
    # and concatenates it.
    result = _run(ctx, f"SELECT COUNT(*) AS n FROM stores s WHERE s.is_public = 1 AND s.city = '{q(city)}'", [city])
    if result.error or not result.rows:
        return False
    return bool(int(result.tuples[0][0] or 0))


@vulnerability(
    id="NXV-REST-INS-02", lab="REST-INS-02", feature="api.reports.saved_run", engine="mysql", cwe=("CWE-89",),
    route="GET /api/v2/reports/saved/{id}/run", parameter="region of a saved report (stored earlier)",
    context="string literal in WHERE t.region = '…' over a derived table of sales by category (3 columns shown)",
    secure="nexamart.storefront.repositories.api_hard.region_report")
def region_report(ctx, region: str) -> list[dict]:
    # VULNERABLE (second order): the saved definition is trusted when the report runs.
    sql = (f"SELECT t.label, t.orders, t.revenue FROM ({REGION_SALES}) t WHERE t.region = '{q(region)}' "
           "ORDER BY t.revenue DESC")
    result = _run(ctx, sql, [region])
    if result.error:
        raise result.error
    return result.rows


@vulnerability(
    id="NXV-REST-INS-03", lab="REST-INS-03", feature="api.webhooks.test_delivery", engine="postgres",
    cwe=("CWE-89",),
    route="POST /api/v2/account/webhooks/{id}/test", parameter="filter.status of a webhook (stored earlier)",
    context="string literal in WHERE user_id = … AND status = '…' (background job; nothing comes back)",
    secure="nexamart.storefront.repositories.api_hard.webhook_sample")
def webhook_sample(ctx, user_id: int, status: str) -> list[dict]:
    # VULNERABLE (second order): the background job builds the sample payload from the stored filter.
    sql = (f"SELECT order_number, status FROM orders WHERE user_id = {int(user_id)} AND status = '{q(status)}' "
           "ORDER BY placed_at DESC LIMIT 1")
    result = _run(ctx, sql, [status])
    return [] if result.error else result.rows


@vulnerability(
    id="NXV-REST-INS-04", lab="REST-INS-04", feature="api.returns.similar", engine="mysql", cwe=("CWE-89", "CWE-209"),
    route="GET /api/v2/returns/{rma}", parameter="reason of a return opened through v1 (stored earlier)",
    context="string literal in WHERE category = 'return' AND subject = '…'",
    secure="nexamart.storefront.repositories.api_hard.similar_returns")
def similar_returns(ctx, subject: str) -> int:
    # VULNERABLE (second order): the v2 status view counts similar returns by pasting the stored reason.
    sql = f"SELECT COUNT(*) AS n FROM support_tickets WHERE category = 'return' AND subject = '{q(subject)}'"
    result = _run(ctx, sql, [subject])
    if result.error:
        raise result.error
    return int(result.tuples[0][0] or 0) if result.rows else 0
