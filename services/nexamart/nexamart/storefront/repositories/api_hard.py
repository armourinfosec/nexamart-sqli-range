"""Secure, parameterised data access for the features behind the Very Hard and Insane API labs.

Every value is bound as a driver parameter and identifiers (sort fields, columns) come from allow-lists. These run for
every request that is not bound to the matching lab in vulnerable mode, on all four engines. The edge rule sets in
``api/hard_common.py`` stay in front of both builds: they are not what makes these safe.
"""
from __future__ import annotations

import secrets

from ...db.engines import Database

# ---------------------------------------------------------------------- REST-VH-01 and the quote (REST-VH-04)
def alert_product(db: Database, sku: str) -> dict | None:
    return db.one("SELECT id, sku, name, price FROM products WHERE sku = %s AND is_released = 1", (sku,))


def watch_product(db: Database, product_id: int, email: str, now) -> None:
    db.insert("stock_alerts", {"product_id": int(product_id), "email": email[:160], "created_at": now,
                               "notified_at": None})


# ---------------------------------------------------------------------- REST-VH-02: the v3 preview's sort
SORT_FIELDS = {"name": "p.name", "price": "p.price", "rating": "p.rating_avg", "newest": "p.created_at"}


def products_sorted(db: Database, items: list[tuple[str, str]], category: str | None) -> list[dict]:
    """``items`` are (field, direction) pairs; an unknown field raises ValueError (answered as 400)."""
    order = []
    for field, direction in items:
        if field not in SORT_FIELDS:
            raise ValueError(field)
        order.append(f"{SORT_FIELDS[field]} {'DESC' if direction == 'desc' else 'ASC'}")
    sql = ("SELECT p.id, p.sku, p.name, p.brand, p.price, p.rating_avg AS rating FROM products p "
           "JOIN categories c ON c.id = p.category_id WHERE p.is_released = 1")
    params: list = []
    if category:
        sql += " AND c.slug = %s"
        params.append(category)
    return db.query(sql + f" ORDER BY {', '.join(order)}, p.id " + db.limit(24), params)


# ---------------------------------------------------------------------- REST-VH-03: price-match import
def price_match_lookup(db: Database, sku: str) -> list[dict]:
    return db.query("SELECT sku, name, price FROM products WHERE sku = %s", (sku,))


# ---------------------------------------------------------------------- REST-VH-04: idempotency keys
def idempotency_seen(db: Database, key: str) -> bool:
    row = db.one("SELECT COUNT(*) AS n FROM audit_logs WHERE action = 'api.quote' AND details = %s", (key,))
    return bool(int((row or {}).get("n") or 0))


def record_idempotency(db: Database, key: str, ip: str, now) -> None:
    db.insert("audit_logs", {"actor_user_id": None, "actor_name": "mobile-api", "action": "api.quote",
                             "entity": "checkout", "entity_id": None, "ip_address": ip[:45], "details": key[:255],
                             "created_at": now})


# ---------------------------------------------------------------------- REST-INS-01: default address, pickup
ADDRESS_COLUMNS = ("recipient", "line1", "city", "region", "postal_code")


def default_address(db: Database, user_id: int) -> dict | None:
    rows = db.query("SELECT id, label, recipient, line1, city, region, postal_code, country FROM addresses "
                    "WHERE user_id = %s ORDER BY is_default DESC, id", (int(user_id),))
    return rows[0] if rows else None


def save_default_address(db: Database, user: dict, values: dict) -> None:
    values = {k: v for k, v in values.items() if k in ADDRESS_COLUMNS}
    existing = default_address(db, user["id"])
    if existing:
        if values:
            sets = ", ".join(f"{k} = %s" for k in values)  # column names from ADDRESS_COLUMNS only
            db.execute(f"UPDATE addresses SET {sets} WHERE id = %s AND user_id = %s",
                       (*values.values(), existing["id"], int(user["id"])))
        return
    db.insert("addresses", {"user_id": int(user["id"]), "label": "Home",
                            "recipient": values.get("recipient") or f"{user['first_name']} {user['last_name']}",
                            "line1": values.get("line1", ""), "line2": None, "city": values.get("city", ""),
                            "region": values.get("region", ""), "postal_code": values.get("postal_code", ""),
                            "country": "US", "phone": None, "is_default": 1})


def pickup_available(db: Database, city: str) -> bool:
    row = db.one("SELECT COUNT(*) AS n FROM stores s WHERE s.is_public = 1 AND s.city = %s", (city,))
    return bool(int((row or {}).get("n") or 0))


# ---------------------------------------------------------------------- REST-INS-02: saved reports
REPORT_PREFIX = '{"metric":%'


def saved_reports(db: Database, user_id: int) -> list[dict]:
    return db.query("SELECT id, name FROM saved_searches WHERE user_id = %s AND query_text LIKE %s ORDER BY id",
                    (int(user_id), REPORT_PREFIX))


def save_report(db: Database, user_id: int, name: str, definition: str, now) -> int:
    return db.insert("saved_searches", {"user_id": int(user_id), "name": name[:80], "query_text": definition,
                                        "notify": 0, "created_at": now, "last_run_at": None})


def saved_report(db: Database, user_id: int, report_id: int) -> dict | None:
    return db.one("SELECT id, name, query_text FROM saved_searches WHERE id = %s AND user_id = %s "
                  "AND query_text LIKE %s", (int(report_id), int(user_id), REPORT_PREFIX))


REGION_SALES = ("SELECT c.name AS label, o.ship_region AS region, COUNT(*) AS orders, SUM(oi.line_total) AS revenue "
                "FROM order_items oi JOIN orders o ON o.id = oi.order_id JOIN products p ON p.id = oi.product_id "
                "JOIN categories c ON c.id = p.category_id GROUP BY c.name, o.ship_region")


def region_report(db: Database, region: str) -> list[dict]:
    return db.query(f"SELECT t.label, t.orders, t.revenue FROM ({REGION_SALES}) t WHERE t.region = %s "
                    "ORDER BY t.revenue DESC", (region,))


# ---------------------------------------------------------------------- REST-INS-03: webhooks
def webhooks(db: Database, user_id: int) -> list[dict]:
    return db.query("SELECT id, parameters, status, delivered_to FROM export_jobs WHERE user_id = %s "
                    "AND kind = 'webhook' ORDER BY id", (int(user_id),))


def webhook(db: Database, user_id: int, hook_id: int) -> dict | None:
    return db.one("SELECT id, parameters, status, delivered_to FROM export_jobs WHERE id = %s AND user_id = %s "
                  "AND kind = 'webhook'", (int(hook_id), int(user_id)))


def save_webhook(db: Database, user_id: int, url: str, parameters: str, now) -> int:
    return db.insert("export_jobs", {"user_id": int(user_id), "kind": "webhook", "parameters": parameters,
                                     "status": "pending_review", "delivered_to": url[:160], "created_at": now,
                                     "completed_at": None})


def webhook_sample(db: Database, user_id: int, status: str) -> list[dict]:
    return db.query("SELECT order_number, status FROM orders WHERE user_id = %s AND status = %s "
                    "ORDER BY placed_at DESC " + db.limit(1), (int(user_id), status))


def mark_webhook_tested(db: Database, hook_id: int, found: bool) -> None:
    from .orders import now

    db.execute("UPDATE export_jobs SET status = %s, completed_at = %s WHERE id = %s",
               ("tested" if found else "tested_no_match", now(), int(hook_id)))


# ---------------------------------------------------------------------- REST-INS-04: returns
def own_order(db: Database, user_id: int, number: str) -> bool:
    row = db.one("SELECT COUNT(*) AS n FROM orders WHERE user_id = %s AND order_number = %s", (int(user_id), number))
    return bool(int((row or {}).get("n") or 0))


def open_return(db: Database, user_id: int, number: str, reason: str, now) -> str:
    rma = f"RMA-{secrets.randbelow(900000) + 100000}"
    db.insert("support_tickets", {"ticket_number": rma, "user_id": int(user_id), "subject": reason[:200],
                                  "category": "return", "order_reference": number, "status": "open",
                                  "priority": "normal", "created_at": now, "updated_at": now})
    return rma


def own_return(db: Database, user_id: int, rma: str) -> dict | None:
    return db.one("SELECT ticket_number, subject, status, order_reference, created_at FROM support_tickets "
                  "WHERE user_id = %s AND ticket_number = %s AND category = 'return'", (int(user_id), rma))


def similar_returns(db: Database, subject: str) -> int:
    row = db.one("SELECT COUNT(*) AS n FROM support_tickets WHERE category = 'return' AND subject = %s", (subject,))
    return int((row or {}).get("n") or 0)


# ====================================================================== SOAP (the supplier services)
def _log(db: Database, action: str, actor: str, entity: str, entity_id: str | None, details: str, now) -> int:
    return db.insert("audit_logs", {"actor_user_id": None, "actor_name": actor[:80], "action": action,
                                    "entity": entity, "entity_id": entity_id, "ip_address": None,
                                    "details": details[:255], "created_at": now})


def _logged(db: Database, action: str, entity_id: str) -> dict | None:
    return db.one("SELECT id, actor_name, entity_id, details, created_at FROM audit_logs WHERE action = %s "
                  "AND entity_id = %s", (action, entity_id))


# ---------------------------------------------------------------------- SOAP-VH-01: trade price feed
def trade_prices(db: Database, category_id: int) -> list[dict]:
    return db.query("SELECT p.id, p.sku, p.name, p.trade_price FROM products p WHERE p.category_id = %s "
                    "AND p.is_released = 1 ORDER BY p.sku", (int(category_id),))


# ---------------------------------------------------------------------- SOAP-VH-02: WS-Addressing message ids
def message_seen(db: Database, message_id: str) -> bool:
    row = db.one("SELECT COUNT(*) AS n FROM audit_logs WHERE action = 'soap.message' AND details = %s", (message_id,))
    return bool(int((row or {}).get("n") or 0))


def record_message(db: Database, username: str, message_id: str, now) -> None:
    _log(db, "soap.message", username, "order_sync", None, message_id, now)


def orders_known(db: Database, numbers: list[str]) -> int:
    if not numbers:
        return 0
    marks = ", ".join(["%s"] * len(numbers))
    row = db.one(f"SELECT COUNT(*) AS n FROM orders WHERE order_number IN ({marks})", list(numbers))
    return int((row or {}).get("n") or 0)


# ---------------------------------------------------------------------- SOAP-VH-03: legacy price list
def legacy_prices(db: Database, skus: list[str]) -> list[dict]:
    if not skus:
        return []
    marks = ", ".join(["%s"] * len(skus))
    return db.query(f"SELECT sku, name, price FROM products WHERE sku IN ({marks}) ORDER BY sku", list(skus))


# ---------------------------------------------------------------------- SOAP-VH-04: shipment status
def shipment_status(db: Database, po_number: str) -> list[dict]:
    return db.query("SELECT entity_id AS po_number, details AS tracking_ref, created_at FROM audit_logs "
                    "WHERE action = 'shipment.tracking' AND entity_id = %s ORDER BY id", (po_number,))


# ---------------------------------------------------------------------- SOAP-INS-01: supplier returns
def open_supplier_return(db: Database, username: str, rma: str, instructions: str, now) -> None:
    _log(db, "supplier.return", username, "supplier_return", rma, instructions, now)


def supplier_return(db: Database, rma: str) -> dict | None:
    return _logged(db, "supplier.return", rma)


def similar_collections(db: Database, instructions: str) -> int:
    row = db.one("SELECT COUNT(*) AS n FROM audit_logs WHERE action = 'supplier.return' AND details = %s",
                 (instructions,))
    return int((row or {}).get("n") or 0)


def collection_for(db: Database, rma: str) -> dict | None:
    return _logged(db, "supplier.collection", rma)


def mark_collection(db: Database, rma: str, now) -> None:
    _log(db, "supplier.collection", "collection-planner", "supplier_return", rma, "scheduled", now)


# ---------------------------------------------------------------------- SOAP-INS-02: invoices
def save_invoice(db: Database, username: str, number: str, lines: str, now) -> None:
    _log(db, "supplier.invoice", username, "invoice", number, lines, now)


def invoice(db: Database, number: str) -> dict | None:
    return _logged(db, "supplier.invoice", number)


def reference_matches(db: Database, ref: str) -> int:
    row = db.one("SELECT COUNT(*) AS n FROM order_items WHERE sku = %s", (ref,))
    return int((row or {}).get("n") or 0)


# ---------------------------------------------------------------------- SOAP-INS-03: price changes
def save_price_change(db: Database, username: str, change_id: str, details: str, now) -> None:
    _log(db, "price.change", username, "price_change", change_id, details, now)


def price_change(db: Database, change_id: str) -> dict | None:
    return _logged(db, "price.change", change_id)


def reason_preapproved(db: Database, reason: str) -> bool:
    row = db.one("SELECT COUNT(*) AS n FROM audit_logs WHERE action = 'price.approved_reason' AND details = %s",
                 (reason,))
    return bool(int((row or {}).get("n") or 0))


def product_price(db: Database, sku: str) -> dict | None:
    return db.one("SELECT sku, name, price FROM products WHERE sku = %s", (sku,))


# ---------------------------------------------------------------------- SOAP-INS-04: warehouse transfers
def save_transfer(db: Database, username: str, transfer_id: str, details: str, now) -> None:
    _log(db, "stock.transfer", username, "transfer", transfer_id, details, now)


def transfer(db: Database, transfer_id: str) -> dict | None:
    return _logged(db, "stock.transfer", transfer_id)


def transfer_manifests(db: Database, warehouse_code: str) -> list[dict]:
    return db.query("SELECT s.code, s.name, s.city FROM stores s WHERE s.is_public = 0 AND s.code = %s",
                    (warehouse_code,))


def store_codes(db: Database, codes: list[str]) -> int:
    marks = ", ".join(["%s"] * len(codes))
    row = db.one(f"SELECT COUNT(*) AS n FROM stores WHERE code IN ({marks})", list(codes))
    return int((row or {}).get("n") or 0)


# ====================================================================== GraphQL: the Partner API
def _latest(db: Database, action: str, entity_id: str) -> dict | None:
    rows = db.query("SELECT id, actor_name, entity_id, details, created_at FROM audit_logs WHERE action = %s "
                    "AND entity_id = %s ORDER BY id DESC", (action, entity_id))
    return rows[0] if rows else None


def _n(row: dict | None) -> int:
    return int((row or {}).get("n") or 0)


# ---------------------------------------------------------------------- GQL-VH-01: referral codes
def referral_code_valid(db: Database, code: str) -> bool:
    return _n(db.one("SELECT COUNT(*) AS n FROM marketing_campaigns WHERE code = %s "
                     "AND channel IN ('referral', 'affiliate')", (code,))) > 0


# ---------------------------------------------------------------------- GQL-VH-02: the catalogue and @market
def category_id(db: Database, slug: str) -> int | None:
    row = db.one("SELECT id FROM categories WHERE slug = %s AND is_public = 1", (slug,))
    return int(row["id"]) if row else None


def catalogue(db: Database, category: int, region: str | None = None) -> list[dict]:
    if region is None:
        return db.query("SELECT p.id, p.sku, p.name, p.price FROM products p WHERE p.category_id = %s "
                        "AND p.is_released = 1 ORDER BY p.sku", (int(category),))
    return db.query("SELECT p.id, p.sku, p.name, p.price FROM products p WHERE p.category_id = %s "
                    "AND p.is_released = 1 AND EXISTS (SELECT 1 FROM inventory i JOIN stores s ON s.id = i.store_id "
                    "JOIN regions r ON r.id = s.region_id WHERE i.product_id = p.id AND r.code = %s) ORDER BY p.sku",
                    (int(category), region))


# ---------------------------------------------------------------------- GQL-VH-03: search and store stock
def search_products(db: Database, term: str) -> list[dict]:
    return db.query("SELECT sku, name, brand, price FROM products WHERE is_released = 1 AND LOWER(name) LIKE %s "
                    "ORDER BY name", (f"%{term.lower()}%",))[:20]


def search_stores(db: Database, term: str) -> list[dict]:
    like = f"%{term.lower()}%"
    return db.query("SELECT id, code, name, city FROM stores WHERE is_public = 1 AND (LOWER(name) LIKE %s "
                    "OR LOWER(city) LIKE %s) ORDER BY code", (like, like))[:20]


def store_stock(db: Database, store_id: int, sku: str) -> int | None:
    row = db.one("SELECT i.quantity FROM inventory i JOIN products p ON p.id = i.product_id WHERE i.store_id = %s "
                 "AND p.sku = %s", (int(store_id), sku))
    return int(row["quantity"]) if row else None


# ---------------------------------------------------------------------- GQL-VH-04: commission reports
def commission_requested(db: Database, partner_id: str) -> int:
    return _n(db.one("SELECT COUNT(*) AS n FROM audit_logs WHERE action = 'partner.commission' AND entity_id = %s",
                     (partner_id,)))


def record_commission_request(db: Database, partner: str, partner_id: str, now) -> None:
    _log(db, "partner.commission", partner, "partner", partner_id, "statement requested", now)


# ---------------------------------------------------------------------- GQL-INS-01: tracking templates and clicks
CLICKS = ("SELECT c.code AS campaign, t.landing_path AS label, COUNT(*) AS clicks FROM marketing_touchpoints t "
          "JOIN marketing_campaigns c ON c.id = t.campaign_id GROUP BY c.code, t.landing_path")


def save_tracking_template(db: Database, partner: str, partner_id: str, details: str, now) -> None:
    _log(db, "partner.tracking_template", partner, "partner", partner_id, details, now)


def tracking_template(db: Database, partner_id: str) -> dict | None:
    return _latest(db, "partner.tracking_template", partner_id)


def click_report(db: Database, campaign: str) -> list[dict]:
    return db.query(f"SELECT r.label, r.clicks FROM ({CLICKS}) r WHERE r.campaign = %s ORDER BY r.clicks DESC",
                    (campaign,))


# ---------------------------------------------------------------------- GQL-INS-02: feed exports
def save_feed_export(db: Database, partner: str, export_id: str, details: str, now) -> None:
    _log(db, "partner.feed_export", partner, "feed_export", export_id, details, now)


def feed_export(db: Database, export_id: str) -> dict | None:
    return _logged(db, "partner.feed_export", export_id)


def mark_feed_export(db: Database, export_id: str, now) -> None:
    _log(db, "partner.feed_export.started", "feed-export", "feed_export", export_id, "started", now)


def feed_export_started(db: Database, export_id: str) -> bool:
    return _logged(db, "partner.feed_export.started", export_id) is not None


def feed_products(db: Database, brand: str) -> int:
    return _n(db.one("SELECT COUNT(*) AS n FROM products WHERE is_released = 1 AND brand = %s", (brand,)))


# ---------------------------------------------------------------------- GQL-INS-03: audience segments
def save_segment(db: Database, username: str, segment_id: str, details: str, now) -> None:
    _log(db, "analytics.segment", username, "segment", segment_id, details, now)


def segment(db: Database, segment_id: str) -> dict | None:
    return _logged(db, "analytics.segment", segment_id)


def segments(db: Database) -> list[dict]:
    return db.query("SELECT entity_id, details FROM audit_logs WHERE action = 'analytics.segment' ORDER BY id DESC")


def segment_size(db: Database, city: str) -> int:
    return _n(db.one("SELECT COUNT(DISTINCT user_id) AS n FROM addresses WHERE city = %s", (city,)))


# ---------------------------------------------------------------------- GQL-INS-04: referral links
def save_referral_link(db: Database, partner: str, slug: str, landing_path: str, now) -> None:
    _log(db, "partner.referral_link", partner, "referral_link", slug, landing_path, now)


def referral_link(db: Database, slug: str) -> dict | None:
    return _logged(db, "partner.referral_link", slug)


def product_page_live(db: Database, product_ref: str) -> bool:
    if not product_ref.isdigit() or len(product_ref) > 9:
        return False
    return _n(db.one("SELECT COUNT(*) AS n FROM products WHERE is_released = 1 AND id = %s", (int(product_ref),))) > 0
