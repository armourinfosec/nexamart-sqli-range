"""Vulnerable queries behind the Very Hard and Insane GraphQL labs (GQL-VH-01..04, GQL-INS-01..04).

INTENTIONALLY VULNERABLE. See the package docstring. The Partner API's resolvers in ``storefront/api/partners.py`` call
these only while the bound lab targets the feature in vulnerable mode; otherwise ``repositories/api_hard.py`` runs. The
API's own defences (the query-text rules, the alias caps and rate limits, the PartnerID scalar) apply in both builds.
"""
from __future__ import annotations

from ...labs import runtime
from ..repositories.api_hard import CLICKS
from . import q, vulnerability


def _run(ctx, sql: str, inputs: list):
    result = ctx.db.raw(sql, max_seconds=ctx.settings.max_query_s, concurrency=ctx.settings.max_concurrent_queries)
    runtime.observe(ctx.run, result, [q(i) for i in inputs])
    return result


def _count(result) -> int:
    return int(result.tuples[0][0] or 0) if result.rows else 0


@vulnerability(
    id="NXV-GQL-VH-01", lab="GQL-VH-01", feature="partners.referral_code", engine="mysql", cwe=("CWE-89",),
    route="POST /partners/graphql (referralCodeValid)", parameter="code (GraphQL argument)",
    context="string literal in WHERE code = '…' AND channel IN ('referral', 'affiliate'); true/false",
    secure="nexamart.storefront.repositories.api_hard.referral_code_valid")
def referral_code_valid(ctx, code: str) -> bool:
    # VULNERABLE: the referral code is concatenated; a failed check reads as "not valid".
    result = _run(ctx, "SELECT COUNT(*) AS n FROM marketing_campaigns "
                       f"WHERE code = '{q(code)}' AND channel IN ('referral', 'affiliate')", [code])
    return False if result.error else _count(result) > 0


@vulnerability(
    id="NXV-GQL-VH-02", lab="GQL-VH-02", feature="partners.catalogue_market", engine="postgres", cwe=("CWE-89",),
    route="POST /partners/graphql (catalogue @market)", parameter="region (argument of the @market directive)",
    context="string literal in … AND EXISTS (… WHERE i.product_id = p.id AND r.code = '…')",
    secure="nexamart.storefront.repositories.api_hard.catalogue")
def catalogue_market(ctx, category_id: int, region: str) -> list[dict]:
    # VULNERABLE: the directive's region is concatenated into the stocking condition.
    sql = ("SELECT p.id, p.sku, p.name, p.price FROM products p "
           f"WHERE p.category_id = {int(category_id)} AND p.is_released = 1 AND EXISTS (SELECT 1 FROM inventory i "
           "JOIN stores s ON s.id = i.store_id JOIN regions r ON r.id = s.region_id "
           f"WHERE i.product_id = p.id AND r.code = '{q(region)}') ORDER BY p.sku")
    result = _run(ctx, sql, [region])
    if result.error:
        raise result.error
    return result.rows


@vulnerability(
    id="NXV-GQL-VH-03", lab="GQL-VH-03", feature="partners.store_stock", engine="sqlite", cwe=("CWE-89",),
    route="POST /partners/graphql (search … on Store { stock })", parameter="sku (argument of Store.stock)",
    context="string literal in WHERE i.store_id = … AND p.sku = '…' (1 column, an Int field), SQLite",
    secure="nexamart.storefront.repositories.api_hard.store_stock")
def store_stock(ctx, store_id: int, sku: str):
    # VULNERABLE: the SKU is concatenated; the first value found is returned as the stock figure.
    sql = ("SELECT i.quantity FROM inventory i JOIN products p ON p.id = i.product_id "
           f"WHERE i.store_id = {int(store_id)} AND p.sku = '{q(sku)}'")
    result = _run(ctx, sql, [sku])
    if result.error:
        raise result.error
    return result.tuples[0][0] if result.rows else None


@vulnerability(
    id="NXV-GQL-VH-04", lab="GQL-VH-04", feature="partners.commission_report", engine="mssql", cwe=("CWE-89",),
    route="POST /partners/graphql (requestCommissionReport)", parameter="partnerId (a PartnerID variable)",
    context="string literal in WHERE action = 'partner.commission' AND entity_id = '…'; the answer never changes",
    secure="nexamart.storefront.repositories.api_hard.commission_requested")
def commission_requested(ctx, partner_id: str) -> int:
    # VULNERABLE: the partner id from a variable (never checked like a literal) is concatenated; errors are swallowed.
    result = _run(ctx, "SELECT COUNT(*) AS n FROM audit_logs WHERE action = 'partner.commission' "
                       f"AND entity_id = '{q(partner_id)}'", [partner_id])
    return 0 if result.error else _count(result)


@vulnerability(
    id="NXV-GQL-INS-01", lab="GQL-INS-01", feature="partners.click_report", engine="mysql", cwe=("CWE-89",),
    route="POST /partners/graphql (partner { clickReport })", parameter="campaign of the tracking template (stored "
                                                                         "earlier by the deprecated setTrackingTemplate)",
    context="string literal in WHERE r.campaign = '…' (2 columns)",
    secure="nexamart.storefront.repositories.api_hard.click_report")
def click_report(ctx, campaign: str) -> list[dict]:
    # VULNERABLE (second order): the click report trusts the campaign the tracking template stored.
    sql = f"SELECT r.label, r.clicks FROM ({CLICKS}) r WHERE r.campaign = '{q(campaign)}' ORDER BY r.clicks DESC"
    result = _run(ctx, sql, [campaign])
    if result.error:
        raise result.error
    return result.rows


@vulnerability(
    id="NXV-GQL-INS-02", lab="GQL-INS-02", feature="partners.feed_export", engine="postgres", cwe=("CWE-89",),
    route="POST /partners/graphql (startFeedExport)", parameter="brand of a feed export (stored earlier by the "
                                                                "persisted scheduleFeedExport)",
    context="string literal in WHERE is_released = 1 AND brand = '…' (background job)",
    secure="nexamart.storefront.repositories.api_hard.feed_products")
def feed_products(ctx, brand: str) -> int:
    # VULNERABLE (second order): the export job trusts the brand the persisted mutation stored.
    result = _run(ctx, f"SELECT COUNT(*) AS n FROM products WHERE is_released = 1 AND brand = '{q(brand)}'", [brand])
    return 0 if result.error else _count(result)


@vulnerability(
    id="NXV-GQL-INS-03", lab="GQL-INS-03", feature="partners.segment_size", engine="mysql", cwe=("CWE-89", "CWE-209"),
    route="POST /partners/graphql (analytics { segmentSize })", parameter="city of a saved segment (stored earlier by "
                                                                          "analytics { saveSegment })",
    context="string literal in WHERE city = '…'; the GraphQL error carries the database message",
    secure="nexamart.storefront.repositories.api_hard.segment_size")
def segment_size(ctx, city: str) -> int:
    # VULNERABLE (second order): sizing a segment trusts the city its rule stored.
    result = _run(ctx, f"SELECT COUNT(DISTINCT user_id) AS n FROM addresses WHERE city = '{q(city)}'", [city])
    if result.error:
        raise result.error
    return _count(result)


@vulnerability(
    id="NXV-GQL-INS-04", lab="GQL-INS-04", feature="partners.link_health", engine="mysql", cwe=("CWE-89",),
    route="POST /partners/graphql (referralLinkHealth)", parameter="landing path of a referral link (stored earlier "
                                                                   "by createReferralLink)",
    context="string literal in WHERE is_released = 1 AND id = '…'; true/false",
    secure="nexamart.storefront.repositories.api_hard.product_page_live")
def product_page_live(ctx, product_ref: str) -> bool:
    # VULNERABLE (second order): the health check trusts the landing path the link stored.
    result = _run(ctx, f"SELECT COUNT(*) AS n FROM products WHERE is_released = 1 AND id = '{q(product_ref)}'",
                  [product_ref])
    return False if result.error else _count(result) > 0
