"""Vulnerable queries behind the Very Hard and Insane SOAP labs (SOAP-VH-01..04, SOAP-INS-01..04).

INTENTIONALLY VULNERABLE. See the package docstring. The services in ``storefront/api/soap_hard.py`` call these only
while the bound lab targets the feature in vulnerable mode; otherwise ``repositories/api_hard.py`` runs. The services'
own defences (the XML gateway, WS-Security, format checks) apply in both builds.
"""
from __future__ import annotations

from ...labs import runtime
from . import q, vulnerability


def _run(ctx, sql: str, inputs: list):
    result = ctx.db.raw(sql, max_seconds=ctx.settings.max_query_s, concurrency=ctx.settings.max_concurrent_queries)
    runtime.observe(ctx.run, result, [q(i) for i in inputs])
    return result


def _count(result) -> int:
    return int(result.tuples[0][0] or 0) if result.rows else 0


@vulnerability(
    id="NXV-SOAP-VH-01", lab="SOAP-VH-01", feature="soap.pricefeed.trade_prices", engine="mysql", cwe=("CWE-89",),
    route="PriceFeedService GetTradePrices", parameter="categoryId (element text, behind the XML gateway)",
    context="unquoted number in WHERE p.category_id = … AND p.is_released = 1",
    secure="nexamart.storefront.repositories.api_hard.trade_prices")
def trade_prices(ctx, category_id: str) -> list[dict]:
    # VULNERABLE: the gateway's rules are the only check; the value is pasted in as a number.
    sql = ("SELECT p.id, p.sku, p.name, p.trade_price FROM products p "
           f"WHERE p.category_id = {q(category_id)} AND p.is_released = 1 ORDER BY p.sku")
    result = _run(ctx, sql, [category_id])
    if result.error:
        raise result.error
    return result.rows


@vulnerability(
    id="NXV-SOAP-VH-02", lab="SOAP-VH-02", feature="soap.ordersync.message_id", engine="postgres", cwe=("CWE-89",),
    route="OrderSyncService AcknowledgeOrders", parameter="wsa:MessageID (WS-Addressing SOAP header)",
    context="string literal in WHERE action = 'soap.message' AND details = '…'; DuplicateMessage fault or success",
    secure="nexamart.storefront.repositories.api_hard.message_seen")
def message_seen(ctx, message_id: str) -> bool:
    # VULNERABLE: the duplicate-message check concatenates the header; a failed check counts as "not seen".
    result = _run(ctx, f"SELECT COUNT(*) AS n FROM audit_logs WHERE action = 'soap.message' AND details = '{q(message_id)}'",
                  [message_id])
    return False if result.error else _count(result) > 0


@vulnerability(
    id="NXV-SOAP-VH-03", lab="SOAP-VH-03", feature="soap.legacyprices.get_prices", engine="sqlite", cwe=("CWE-89",),
    route="LegacyPriceListService GetPrices (rpc/encoded)", parameter="skus array items, including href references",
    context="string literals in WHERE sku IN ('…', '…') (3 columns returned)",
    secure="nexamart.storefront.repositories.api_hard.legacy_prices")
def legacy_prices(ctx, skus: list[str]) -> list[dict]:
    # VULNERABLE: every array item is quoted but not escaped; referenced (multiRef) items were never checked.
    listed = ", ".join(f"'{q(s)}'" for s in skus)
    result = _run(ctx, f"SELECT sku, name, price FROM products WHERE sku IN ({listed}) ORDER BY sku", list(skus))
    if result.error:
        raise result.error
    return result.rows


@vulnerability(
    id="NXV-SOAP-VH-04", lab="SOAP-VH-04", feature="soap.shipments.status", engine="mysql", cwe=("CWE-89", "CWE-209"),
    route="ShipmentService GetShipmentStatus", parameter="poNumber (after its PO- prefix check)",
    context="string literal in WHERE action = 'shipment.tracking' AND entity_id = '…'; fault detail only with the "
            "diagnostics header",
    secure="nexamart.storefront.repositories.api_hard.shipment_status")
def shipment_status(ctx, po_number: str) -> list[dict]:
    # VULNERABLE: only the start of the PO number is checked; the rest is concatenated.
    sql = ("SELECT entity_id AS po_number, details AS tracking_ref, created_at FROM audit_logs "
           f"WHERE action = 'shipment.tracking' AND entity_id = '{q(po_number)}' ORDER BY id")
    result = _run(ctx, sql, [po_number])
    if result.error:
        raise result.error
    return result.rows


@vulnerability(
    id="NXV-SOAP-INS-01", lab="SOAP-INS-01", feature="soap.returns.collection", engine="postgres", cwe=("CWE-89",),
    route="ReturnsService ScheduleCollection (WSDL only)", parameter="carrierInstructions of a return (stored earlier)",
    context="string literal in WHERE action = 'supplier.return' AND details = '…' (background job)",
    secure="nexamart.storefront.repositories.api_hard.similar_collections")
def similar_collections(ctx, instructions: str) -> int:
    # VULNERABLE (second order): the collection planner groups returns by their stored carrier instructions.
    result = _run(ctx, "SELECT COUNT(*) AS n FROM audit_logs WHERE action = 'supplier.return' "
                       f"AND details = '{q(instructions)}'", [instructions])
    return 0 if result.error else _count(result)


@vulnerability(
    id="NXV-SOAP-INS-02", lab="SOAP-INS-02", feature="soap.invoices.reconcile", engine="mysql", cwe=("CWE-89", "CWE-209"),
    route="InvoiceService ReconcileInvoice (second port)", parameter="line references of an invoice (stored earlier)",
    context="string literal in WHERE sku = '…' (one query per line)",
    secure="nexamart.storefront.repositories.api_hard.reference_matches")
def reference_matches(ctx, ref: str) -> int:
    # VULNERABLE (second order): reconciliation trusts the line references SubmitInvoice stored.
    result = _run(ctx, f"SELECT COUNT(*) AS n FROM order_items WHERE sku = '{q(ref)}'", [ref])
    if result.error:
        raise result.error
    return _count(result)


@vulnerability(
    id="NXV-SOAP-INS-03", lab="SOAP-INS-03", feature="soap.pricing.preview", engine="mysql", cwe=("CWE-89",),
    route="PricingService PreviewPriceChange (undocumented)", parameter="reason of a price change (stored earlier)",
    context="string literal in WHERE action = 'price.approved_reason' AND details = '…'; withinPolicy true/false",
    secure="nexamart.storefront.repositories.api_hard.reason_preapproved")
def reason_preapproved(ctx, reason: str) -> bool:
    # VULNERABLE (second order): the preview checks the stored reason against the pre-approved list by concatenation.
    result = _run(ctx, "SELECT COUNT(*) AS n FROM audit_logs WHERE action = 'price.approved_reason' "
                       f"AND details = '{q(reason)}'", [reason])
    return False if result.error else _count(result) > 0


@vulnerability(
    id="NXV-SOAP-INS-04", lab="SOAP-INS-04", feature="soap.transfers.manifests", engine="mssql", cwe=("CWE-89", "CWE-209"),
    route="TransferService ListTransferManifests (imported WSDL)", parameter="warehouseCode",
    context="string literal in WHERE s.is_public = 0 AND s.code = '…' (3 columns returned)",
    secure="nexamart.storefront.repositories.api_hard.transfer_manifests")
def transfer_manifests(ctx, warehouse_code: str) -> list[dict]:
    # VULNERABLE: the internal operation was never reviewed; the warehouse code is concatenated.
    sql = f"SELECT s.code, s.name, s.city FROM stores s WHERE s.is_public = 0 AND s.code = '{q(warehouse_code)}'"
    result = _run(ctx, sql, [warehouse_code])
    if result.error:
        raise result.error
    return result.rows
