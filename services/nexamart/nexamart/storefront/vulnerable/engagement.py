"""Vulnerable personalisation / marketing / alert queries (BLD-01, TIM-01, TIM-02, MSS-02).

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
    id="NXV-BLD-01", lab="BLD-01", feature="personalization.visitor", engine="mysql", cwe=("CWE-89",),
    route="every storefront page", parameter="nx_vid (cookie)",
    context="string literal in WHERE visitor_id = '…'; only toggles a greeting; errors suppressed",
    secure="nexamart.storefront.repositories.engagement.visitor")
def visitor(ctx, visitor_id: str) -> dict | None:
    # VULNERABLE: the tracking cookie is concatenated into the lookup.
    sql = f"SELECT visitor_id, visits, last_seen FROM visitor_profiles WHERE visitor_id = '{q(visitor_id)}'"
    result = _run(ctx, sql, [visitor_id])
    if result.error:
        return None
    rows = result.rows
    return rows[0] if rows else None


def _campaign(ctx, code: str) -> dict | None:
    # VULNERABLE: utm_campaign concatenated; the result is only used for attribution and errors are ignored.
    sql = f"SELECT id FROM marketing_campaigns WHERE code = '{q(code)}'"
    result = _run(ctx, sql, [code])
    if result.error:
        return None
    rows = result.rows
    return rows[0] if rows else None


@vulnerability(
    id="NXV-TIM-01", lab="TIM-01", feature="marketing.attribution", engine="mysql", cwe=("CWE-89",),
    route="every storefront page", parameter="utm_campaign",
    context="string literal in WHERE code = '…'; result never rendered; errors suppressed",
    secure="nexamart.storefront.repositories.engagement.campaign")
def campaign_mysql(ctx, code: str) -> dict | None:
    return _campaign(ctx, code)


@vulnerability(
    id="NXV-MSS-02", lab="MSS-02", feature="marketing.attribution", engine="mssql", cwe=("CWE-89",),
    route="every storefront page", parameter="utm_campaign",
    context="string literal in WHERE code = '…'; T-SQL batch allows stacked statements",
    secure="nexamart.storefront.repositories.engagement.campaign")
def campaign_mssql(ctx, code: str) -> dict | None:
    return _campaign(ctx, code)


@vulnerability(
    id="NXV-TIM-02", lab="TIM-02", feature="alerts.back_in_stock", engine="postgres", cwe=("CWE-89",),
    route="POST /products/{id}/notify", parameter="email",
    context="string literal in WHERE email = '…'; identical response; errors suppressed",
    secure="nexamart.storefront.repositories.engagement.alert_exists")
def alert_exists(ctx, product_id: int, email: str) -> bool:
    # VULNERABLE: the subscriber e-mail is concatenated into the duplicate check.
    sql = f"SELECT id FROM stock_alerts WHERE product_id = {int(product_id)} AND email = '{q(email)}'"
    result = _run(ctx, sql, [email])
    if result.error:
        return True  # treated as "already subscribed"; the page says the same thing either way
    return bool(result.tuples)
