"""Secure, parameterised data access for the shop's APIs (REST, SOAP, GraphQL): the comparison implementations.

Every value is bound as a driver parameter; identifiers (field names, operators) come from allow-lists. These run for
every request that is not bound to the matching lab in vulnerable mode, on all four engines.
"""
from __future__ import annotations

from ...db.engines import Database
from .orders import now

# ---------------------------------------------------------------------- REST
PRODUCT_FIELDS = {"id": "p.id", "sku": "p.sku", "name": "p.name", "brand": "p.brand", "price": "p.price",
                  "rating": "p.rating_avg", "category": "c.slug"}


def products_by_brand(db: Database, brand: str) -> list[dict]:
    return db.query("SELECT p.id, p.sku, p.name, p.brand, p.price FROM products p "
                    "WHERE p.brand = %s AND p.is_released = 1 ORDER BY p.name", (brand,))


def stores_in_region(db: Database, region_id: int | None) -> list[dict]:
    sql = "SELECT s.code, s.name, s.kind, s.city, s.address FROM stores s WHERE s.is_public = 1"
    if region_id is None:
        return db.query(sql + " ORDER BY s.name")
    return db.query(sql + " AND s.region_id = %s ORDER BY s.name", (int(region_id),))


def products_by_skus(db: Database, skus: list[str]) -> list[dict]:
    if not skus:
        return []
    ph = ", ".join(["%s"] * len(skus))
    return db.query(f"SELECT p.id, p.sku, p.name, p.price FROM products p WHERE p.is_released = 1 AND p.sku IN ({ph}) "
                    "ORDER BY p.sku", [str(s) for s in skus])


def order_status(db: Database, order_number: str, postal_code: str) -> list[dict]:
    return db.query("SELECT o.order_number, o.status, o.placed_at, o.ship_city, o.grand_total FROM orders o "
                    "WHERE o.order_number = %s AND o.ship_postal_code = %s ORDER BY o.placed_at DESC",
                    (order_number, postal_code))


def products_fields(db: Database, fields: list[str], category: str | None) -> list[dict]:
    """Field selection through an allow-list: unknown names are refused by the handler before this runs."""
    cols = ", ".join(f"{PRODUCT_FIELDS[f]} AS {f}" for f in fields)
    sql = f"SELECT {cols} FROM products p JOIN categories c ON c.id = p.category_id WHERE p.is_released = 1"
    params: list = []
    if category:
        sql += " AND c.slug = %s"
        params.append(category)
    return db.query(sql + " ORDER BY p.id " + db.limit(24), params)


def kiosk_products(db: Database, barcode: str) -> list[dict]:
    return db.query("SELECT p.sku, p.name, p.price, c.name AS aisle FROM products p "
                    "JOIN categories c ON c.id = p.category_id WHERE p.sku = %s AND p.is_released = 1", (barcode,))


def reviews_page(db: Database, product_id: int, after_id: int | None, limit: int) -> list[dict]:
    sql = ("SELECT r.id, r.author_name, r.title, r.rating, r.body, r.created_at FROM product_reviews r "
           "WHERE r.product_id = %s AND r.is_published = 1")
    params: list = [int(product_id)]
    if after_id is not None:
        sql += " AND r.id < %s"
        params.append(int(after_id))
    return db.query(sql + " ORDER BY r.id DESC " + db.limit(int(limit) + 1), params)


def coupon_check(db: Database, code: str) -> list[dict]:
    return db.query("SELECT c.code, c.description FROM coupons c WHERE c.code = %s AND c.is_active = 1 "
                    "AND c.is_internal = 0", (code,))


def ticket_suggestions(db: Database, subject: str) -> list[dict]:
    return db.query("SELECT h.slug, h.title FROM help_articles h WHERE h.is_published = 1 "
                    "AND h.title LIKE %s ORDER BY h.views DESC " + db.limit(5), (f"%{subject}%",))


def ticket(db: Database, user_id: int, number: str) -> dict | None:
    return db.one("SELECT t.id, t.ticket_number, t.subject, t.category, t.status, t.priority, t.created_at, "
                  "t.updated_at FROM support_tickets t WHERE t.ticket_number = %s AND t.user_id = %s",
                  (number, int(user_id)))


def tickets(db: Database, user_id: int) -> list[dict]:
    return db.query("SELECT t.ticket_number, t.subject, t.category, t.status, t.priority, t.created_at "
                    "FROM support_tickets t WHERE t.user_id = %s ORDER BY t.created_at DESC", (int(user_id),))


def rename_ticket(db: Database, ticket_id: int, subject: str, now) -> None:
    db.execute("UPDATE support_tickets SET subject = %s, updated_at = %s WHERE id = %s", (subject, now, int(ticket_id)))


# ---------------------------------------------------------------------- SOAP (supplier inventory sync)
def store_stock(db: Database, store_code: str) -> list[dict]:
    return db.query("SELECT s.code AS store_code, s.name AS store, p.sku, i.quantity FROM inventory i "
                    "JOIN stores s ON s.id = i.store_id JOIN products p ON p.id = i.product_id "
                    "WHERE s.is_public = 1 AND s.code = %s ORDER BY p.sku " + db.limit(200), (store_code,))


def product_search(db: Database, term: str) -> list[dict]:
    """Search and SearchArchive: released products whose name contains the term."""
    return db.query("SELECT p.sku, p.name, p.brand FROM products p WHERE p.is_released = 1 AND p.name LIKE %s "
                    "ORDER BY p.name " + db.limit(25), (f"%{term}%",))


def catalogue_list(db: Database, category: str) -> list[dict]:
    return db.query("SELECT p.id, p.sku, p.name, p.price FROM products p JOIN categories c ON c.id = p.category_id "
                    "WHERE c.slug = %s AND p.is_released = 1 ORDER BY p.name", (category,))


def replenishment_plan(db: Database, store_code: str) -> list[dict]:
    return db.query("SELECT p.sku, p.name, i.quantity, i.reorder_point FROM inventory i "
                    "JOIN stores s ON s.id = i.store_id JOIN products p ON p.id = i.product_id "
                    "WHERE s.code = %s AND i.quantity <= i.reorder_point ORDER BY p.sku", (store_code,))


def find_products(db: Database, category: str | None, min_price, max_price) -> list[dict]:
    sql = ("SELECT p.sku, p.name, p.brand, p.price FROM products p JOIN categories c ON c.id = p.category_id "
           "WHERE p.is_released = 1")
    params: list = []
    if category:
        sql += " AND c.slug = %s"
        params.append(category)
    sql += " AND p.price >= %s AND p.price <= %s ORDER BY p.price, p.id "
    params += [min_price, max_price]
    return db.query(sql + db.limit(50), params)


def availability(db: Database, sku: str) -> int:
    row = db.one("SELECT COALESCE(SUM(i.quantity - i.reserved), 0) AS units FROM inventory i "
                 "JOIN products p ON p.id = i.product_id JOIN stores s ON s.id = i.store_id "
                 "WHERE s.is_public = 1 AND p.sku = %s", (sku,))
    return int((row or {}).get("units") or 0)


def nonce_seen(db: Database, nonce: str) -> bool:
    row = db.one("SELECT COUNT(*) AS seen FROM audit_logs WHERE action = 'wss.nonce' AND details = %s", (nonce,))
    return bool(int((row or {}).get("seen") or 0))


def record_nonce(db: Database, username: str, nonce: str, ip: str, now) -> None:
    db.insert("audit_logs", {"actor_user_id": None, "actor_name": username[:80], "action": "wss.nonce",
                             "entity": "soap", "entity_id": None, "ip_address": ip[:45], "details": nonce[:255],
                             "created_at": now})


def tracking_known(db: Database, tracking_ref: str) -> bool:
    row = db.one("SELECT COUNT(*) AS n FROM audit_logs WHERE action = 'shipment.tracking' AND details = %s",
                 (tracking_ref,))
    return bool(int((row or {}).get("n") or 0))


def record_tracking(db: Database, username: str, po_number: str, tracking_ref: str, now) -> None:
    db.insert("audit_logs", {"actor_user_id": None, "actor_name": username[:80], "action": "shipment.tracking",
                             "entity": "purchase_order", "entity_id": po_number[:40], "ip_address": None,
                             "details": tracking_ref[:255], "created_at": now})


def store_and_product(db: Database, store_code: str, sku: str) -> bool:
    row = db.one("SELECT COUNT(*) AS n FROM stores s, products p WHERE s.code = %s AND p.sku = %s",
                 (store_code, sku))
    return bool(int((row or {}).get("n") or 0))


# ---------------------------------------------------------------------- GraphQL (the NexaMart Next web client)
COUPON_COLS = "c.id, c.code, c.description, c.discount_type, c.discount_value, c.min_order_total, c.is_internal"


def promotion(db: Database, code: str) -> dict | None:
    """The same checks as the basket's promo-code box (orders.coupon_lookup): public, active and not expired."""
    return db.one(f"SELECT {COUPON_COLS} FROM coupons c WHERE c.code = %s AND c.is_active = 1 AND c.is_internal = 0 "
                  "AND (c.expires_at IS NULL OR c.expires_at > %s)", ((code or "").strip().upper(), now()))


def deals(db: Database, tag: str) -> list[dict]:
    return db.query("SELECT p.sku, p.name, p.price FROM products p JOIN categories c ON c.id = p.category_id "
                    "WHERE p.is_released = 1 AND p.compare_at_price IS NOT NULL AND c.slug = %s ORDER BY p.price "
                    + db.limit(12), (tag,))


def username_taken(db: Database, username: str) -> bool:
    row = db.one("SELECT COUNT(*) AS n FROM users WHERE username = %s", (username,))
    return bool(int((row or {}).get("n") or 0))


def category_by_slug(db: Database, slug: str) -> dict | None:
    return db.one("SELECT c.id, c.slug, c.name FROM categories c WHERE c.slug = %s", (slug,))


def category_products(db: Database, category_id: int, brand: str | None) -> list[dict]:
    sql = ("SELECT p.id, p.sku, p.name, p.brand, p.price FROM products p WHERE p.category_id = %s "
           "AND p.is_released = 1")
    params: list = [int(category_id)]
    if brand is not None:
        sql += " AND p.brand = %s"
        params.append(brand)
    return db.query(sql + " ORDER BY p.name", params)


def update_profile(db: Database, user_id: int, values: dict, now) -> None:
    cols = {"firstName": "first_name", "lastName": "last_name", "phone": "phone"}
    sets = [(cols[k], v) for k, v in values.items() if k in cols]
    if not sets:
        return
    db.execute("UPDATE users SET " + ", ".join(f"{c} = %s" for c, _ in sets) + ", updated_at = %s WHERE id = %s",
               [v for _, v in sets] + [now, int(user_id)])


def deliveries(db: Database, user_id: int, first_name: str, last_name: str) -> list[dict]:
    """The customer's own orders addressed to their name: bound, and scoped by customer id (a name is not unique)."""
    return db.query("SELECT o.order_number, o.ship_name, o.ship_city, o.status FROM orders o "
                    "WHERE o.user_id = %s AND o.ship_name = %s ORDER BY o.placed_at DESC " + db.limit(50),
                    (int(user_id), f"{first_name} {last_name}"))


def orders_since(db: Database, user_id: int, placed_after) -> list[dict]:
    sql = "SELECT o.order_number, o.status, o.placed_at, o.grand_total FROM orders o WHERE o.user_id = %s"
    params: list = [int(user_id)]
    if placed_after is not None:
        sql += " AND o.placed_at >= %s"
        params.append(placed_after)
    return db.query(sql + " ORDER BY o.placed_at DESC", params)


def stock_audit(db: Database, warehouse: str) -> list[dict]:
    return db.query("SELECT s.code AS warehouse, p.sku, i.quantity FROM inventory i JOIN stores s ON s.id = i.store_id "
                    "JOIN products p ON p.id = i.product_id WHERE s.kind = 'distribution' AND s.code = %s "
                    "ORDER BY p.sku " + db.limit(100), (warehouse,))


def filtered_product_search(db: Database, brand, max_price) -> list[dict]:
    """productSearch: brand is a name, or {"like": pattern}; maxPrice a number. Everything bound."""
    sql = "SELECT p.id, p.sku, p.name, p.price FROM products p WHERE p.is_released = 1"
    params: list = []
    if isinstance(brand, str):
        sql += " AND p.brand = %s"
        params.append(brand)
    elif isinstance(brand, dict) and isinstance(brand.get("like"), str):
        sql += " AND p.brand LIKE %s"
        params.append(brand["like"])
    if max_price is not None:
        sql += " AND p.price <= %s"
        params.append(max_price)
    return db.query(sql + " ORDER BY p.price, p.id " + db.limit(24), params)
