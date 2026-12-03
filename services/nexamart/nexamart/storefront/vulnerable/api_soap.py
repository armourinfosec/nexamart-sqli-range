"""Vulnerable queries behind the NexaMart supplier SOAP services (SOAP-01..SOAP-08).

INTENTIONALLY VULNERABLE. See the package docstring. The SOAP handlers in ``storefront/api/soap.py`` call these only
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
    id="NXV-SOAP-01", lab="SOAP-01", feature="soap.inventory.store_stock", engine="mysql", cwe=("CWE-89",),
    route="POST /soap/InventoryService (GetStoreStock)", parameter="storeCode (SOAP body element)",
    context="string literal in WHERE s.is_public = 1 AND s.code = '…' (4 columns)",
    secure="nexamart.storefront.repositories.api.store_stock")
def store_stock(ctx, store_code: str) -> list[dict]:
    # VULNERABLE: the store code from the SOAP body is concatenated into the stock query.
    sql = ("SELECT s.code AS store_code, s.name AS store, p.sku, i.quantity FROM inventory i "
           "JOIN stores s ON s.id = i.store_id JOIN products p ON p.id = i.product_id "
           f"WHERE s.is_public = 1 AND s.code = '{q(store_code)}' ORDER BY p.sku LIMIT 200")
    result = _run(ctx, sql, [store_code])
    if result.error:
        raise result.error
    return result.rows


@vulnerability(
    id="NXV-SOAP-02", lab="SOAP-02", feature="soap.inventory.search_archive", engine="sqlite", cwe=("CWE-89",),
    route="POST /soap/InventoryService (SOAPAction …#SearchArchive)", parameter="term (SOAP body element)",
    context="string literal inside LIKE '%…%' (3 columns), SQLite",
    secure="nexamart.storefront.repositories.api.product_search")
def archive_search(ctx, term: str) -> list[dict]:
    # VULNERABLE: the legacy archive search behind its own SOAPAction concatenates the search term.
    sql = ("SELECT p.sku, p.name, p.brand FROM products p "
           f"WHERE p.is_released = 1 AND p.name LIKE '%{q(term)}%' ORDER BY p.name LIMIT 25")
    result = _run(ctx, sql, [term])
    if result.error:
        raise result.error
    return result.rows


@vulnerability(
    id="NXV-SOAP-03", lab="SOAP-03", feature="soap.inventory.list_catalogue", engine="mysql", cwe=("CWE-89",),
    route="POST /soap/InventoryService (ListCatalogue, SOAP 1.2 binding)", parameter="category (SOAP body element)",
    context="string literal in WHERE c.slug = '…' AND p.is_released = 1",
    secure="nexamart.storefront.repositories.api.catalogue_list")
def catalogue_list(ctx, category: str) -> list[dict]:
    # VULNERABLE: concatenated. Only the SOAP 1.1 binding validates the category against the WSDL's pattern first.
    sql = ("SELECT p.id, p.sku, p.name, p.price FROM products p JOIN categories c ON c.id = p.category_id "
           f"WHERE c.slug = '{q(category)}' AND p.is_released = 1 ORDER BY p.name")
    result = _run(ctx, sql, [category])
    if result.error:
        raise result.error
    return result.rows


@vulnerability(
    id="NXV-SOAP-04", lab="SOAP-04", feature="soap.replenishment.plan", engine="mssql", cwe=("CWE-89", "CWE-209"),
    route="POST /soap/ReplenishmentService (GetReplenishmentPlan)", parameter="storeCode (SOAP body element)",
    context="string literal in WHERE s.code = '…' AND i.quantity <= i.reorder_point; fault details enabled",
    secure="nexamart.storefront.repositories.api.replenishment_plan")
def replenishment_plan(ctx, store_code: str) -> list[dict]:
    # VULNERABLE: concatenated, and the service puts the database's own error text into the SOAP fault's detail.
    sql = ("SELECT p.sku, p.name, i.quantity, i.reorder_point FROM inventory i "
           "JOIN stores s ON s.id = i.store_id JOIN products p ON p.id = i.product_id "
           f"WHERE s.code = '{q(store_code)}' AND i.quantity <= i.reorder_point ORDER BY p.sku")
    result = _run(ctx, sql, [store_code])
    if result.error:
        raise result.error
    return result.rows


@vulnerability(
    id="NXV-SOAP-05", lab="SOAP-05", feature="soap.inventory.find_products", engine="mysql", cwe=("CWE-89",),
    route="POST /soap/InventoryService (FindProducts)", parameter="criteria/priceRange/max (SOAP complex type)",
    context="unquoted number in WHERE … AND p.price <= … ORDER BY p.price LIMIT 50 (4 columns)",
    secure="nexamart.storefront.repositories.api.find_products")
def find_products(ctx, category: str | None, min_price, max_price: str) -> list[dict]:
    # VULNERABLE: category and min were checked by the handler; max is pasted in as if the schema's xs:decimal had
    # been enforced.
    where = f" AND c.slug = '{category}'" if category else ""
    sql = ("SELECT p.sku, p.name, p.brand, p.price FROM products p JOIN categories c ON c.id = p.category_id "
           f"WHERE p.is_released = 1{where} AND p.price >= {min_price} AND p.price <= {q(max_price)} "
           "ORDER BY p.price, p.id LIMIT 50")
    result = _run(ctx, sql, [max_price])
    if result.error:
        raise result.error
    return result.rows


@vulnerability(
    id="NXV-SOAP-06", lab="SOAP-06", feature="soap.inventory.availability", engine="postgres", cwe=("CWE-89",),
    route="POST /soap/InventoryService (CheckAvailability)", parameter="sku (SOAP body element, behind an input filter)",
    context="string literal in WHERE s.is_public = 1 AND p.sku = '…' (answer: available true or false)",
    secure="nexamart.storefront.repositories.api.availability")
def availability(ctx, sku: str) -> int:
    # VULNERABLE: the parsed sku is concatenated. The input filter only looked at the raw XML text.
    sql = ("SELECT COALESCE(SUM(i.quantity - i.reserved), 0) AS units FROM inventory i "
           "JOIN products p ON p.id = i.product_id JOIN stores s ON s.id = i.store_id "
           f"WHERE s.is_public = 1 AND p.sku = '{q(sku)}'")
    result = _run(ctx, sql, [sku])
    if result.error or not result.rows:
        return 0  # read as "not available": no error text reaches the partner
    return int(result.rows[0].get("units") or 0)


@vulnerability(
    id="NXV-SOAP-07", lab="SOAP-07", feature="soap.wss.nonce", engine="mysql", cwe=("CWE-89",),
    route="POST /soap/ReplenishmentService (WS-Security header)", parameter="wsse:Nonce (base64, decoded)",
    context="string literal in WHERE action = 'wss.nonce' AND details = '…' (the replay check)",
    secure="nexamart.storefront.repositories.api.nonce_seen")
def nonce_seen(ctx, nonce: str) -> bool:
    # VULNERABLE: the decoded WS-Security nonce is concatenated into the replay check.
    sql = f"SELECT COUNT(*) AS seen FROM audit_logs WHERE action = 'wss.nonce' AND details = '{q(nonce)}'"
    result = _run(ctx, sql, [nonce])
    if result.error or not result.rows:
        return False
    return bool(int(result.rows[0].get("seen") or 0))


@vulnerability(
    id="NXV-SOAP-08", lab="SOAP-08", feature="soap.replenishment.tracking", engine="postgres", cwe=("CWE-89",),
    route="POST /soap/ReplenishmentService (ConfirmShipment)", parameter="ext:trackingRef (extension namespace)",
    context="string literal in an asynchronous carrier-tracking job (no in-band, error or timing channel)",
    secure="nexamart.storefront.repositories.api.tracking_known")
def tracking_known(ctx, tracking_ref: str) -> bool:
    # VULNERABLE: the carrier tracking job concatenates the reference. It runs after the response is sent.
    sql = f"SELECT COUNT(*) AS n FROM audit_logs WHERE action = 'shipment.tracking' AND details = '{q(tracking_ref)}'"
    result = _run(ctx, sql, [tracking_ref])
    if result.error or not result.rows:
        return False
    return bool(int(result.rows[0].get("n") or 0))
