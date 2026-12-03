"""Secure, parameterised data access for the shop's APIs (REST, SOAP, GraphQL): the comparison implementations.

Every value is bound as a driver parameter; identifiers (field names, operators) come from allow-lists. These run for
every request that is not bound to the matching lab in vulnerable mode, on all four engines.
"""
from __future__ import annotations

from ...db.engines import Database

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
