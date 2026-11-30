"""Secure back-office queries: dashboard, products, inventory, coupons, orders, customers, tickets, reports, audit."""
from __future__ import annotations

from collections import OrderedDict
from datetime import datetime, timedelta, timezone
from decimal import Decimal

from ...db.engines import Database


def now() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None).replace(microsecond=0)


def dashboard(db: Database) -> dict:
    since = now() - timedelta(days=30)
    k = db.one("SELECT COUNT(*) AS orders, COALESCE(SUM(grand_total), 0) AS revenue FROM orders "
               "WHERE placed_at >= %s AND status <> 'cancelled'", (since,)) or {}
    customers = db.scalar("SELECT COUNT(*) AS n FROM users WHERE role_id = 4") or 0
    low = db.scalar("SELECT COUNT(*) AS n FROM inventory i JOIN stores s ON s.id = i.store_id "
                    "WHERE s.is_public = 1 AND i.quantity <= i.reorder_point") or 0
    open_tickets = db.scalar("SELECT COUNT(*) AS n FROM support_tickets WHERE status IN ('open', 'awaiting customer')") or 0
    recent = db.query(f"SELECT order_number, contact_email, status, grand_total, placed_at FROM orders "
                      f"ORDER BY placed_at DESC, id DESC {db.limit(8)}")
    top = db.query("SELECT oi.product_name, SUM(oi.quantity) AS units, SUM(oi.line_total) AS revenue FROM order_items oi "
                   "JOIN orders o ON o.id = oi.order_id WHERE o.placed_at >= %s GROUP BY oi.product_name "
                   f"ORDER BY revenue DESC {db.limit(5)}", (since,))
    daily = OrderedDict()
    for i in range(13, -1, -1):
        daily[(now() - timedelta(days=i)).date().isoformat()] = Decimal("0")
    for r in db.query("SELECT placed_at, grand_total FROM orders WHERE placed_at >= %s AND status <> 'cancelled'",
                      (now() - timedelta(days=14),)):
        key = str(r["placed_at"])[:10]
        if key in daily:
            daily[key] += Decimal(str(r["grand_total"]))
    return {"orders": int(k.get("orders") or 0), "revenue": Decimal(str(k.get("revenue") or 0)), "customers": int(customers),
            "low_stock": int(low), "open_tickets": int(open_tickets), "recent": recent, "top": top, "daily": daily}


def products(db: Database, q: str = "", page: int = 1, per_page: int = 25) -> tuple[list[dict], int]:
    where, params = ["1 = 1"], []
    if q:
        where.append("(LOWER(p.name) LIKE %s OR LOWER(p.sku) LIKE %s)")
        params += [f"%{q.lower()}%"] * 2
    clause = " AND ".join(where)
    total = int(db.scalar(f"SELECT COUNT(*) AS n FROM products p WHERE {clause}", params) or 0)
    rows = db.query(
        "SELECT p.id, p.sku, p.name, p.brand, p.price, p.is_released, p.image_hue, p.image_variant, c.name AS category, "
        "(SELECT COALESCE(SUM(i.quantity), 0) FROM inventory i WHERE i.product_id = p.id) AS stock "
        f"FROM products p JOIN categories c ON c.id = p.category_id WHERE {clause} ORDER BY p.id "
        f"{db.limit(per_page, (max(1, page) - 1) * per_page)}", params)
    return rows, total


def product(db: Database, pid: int) -> dict | None:
    return db.one("SELECT * FROM products WHERE id = %s", (int(pid),))


def update_product(db: Database, pid: int, name: str, price: Decimal, compare_at, released: bool) -> None:
    db.execute("UPDATE products SET name = %s, price = %s, compare_at_price = %s, is_released = %s, updated_at = %s "
               "WHERE id = %s", (name, price, compare_at, 1 if released else 0, now(), int(pid)))


def stores(db: Database) -> list[dict]:
    return db.query("SELECT id, code, name, kind, city, is_public FROM stores ORDER BY id")


def inventory(db: Database, store_id: int | None, low_only: bool, page: int = 1, per_page: int = 40) -> tuple[list[dict], int]:
    where, params = ["1 = 1"], []
    if store_id:
        where.append("i.store_id = %s")
        params.append(int(store_id))
    if low_only:
        where.append("i.quantity <= i.reorder_point")
    clause = " AND ".join(where)
    total = int(db.scalar(f"SELECT COUNT(*) AS n FROM inventory i WHERE {clause}", params) or 0)
    rows = db.query("SELECT i.id, p.sku, p.name AS product, s.name AS store, i.quantity, i.reserved, i.reorder_point, "
                    f"i.updated_at FROM inventory i JOIN products p ON p.id = i.product_id JOIN stores s ON s.id = i.store_id "
                    f"WHERE {clause} ORDER BY i.quantity ASC, i.id ASC {db.limit(per_page, (max(1, page) - 1) * per_page)}",
                    params)
    return rows, total


def adjust_inventory(db: Database, inv_id: int, quantity: int) -> None:
    db.execute("UPDATE inventory SET quantity = %s, updated_at = %s WHERE id = %s", (int(quantity), now(), int(inv_id)))


def coupons(db: Database) -> list[dict]:
    return db.query("SELECT * FROM coupons ORDER BY is_internal, id")


def create_coupon(db: Database, code: str, description: str, kind: str, value: Decimal, minimum: Decimal,
                  internal: bool, admin_id: int) -> None:
    db.insert("coupons", {"code": code.upper()[:40], "description": description[:200], "discount_type": kind,
                          "discount_value": value, "min_order_total": minimum, "is_internal": 1 if internal else 0,
                          "is_active": 1, "starts_at": now(), "expires_at": now() + timedelta(days=90),
                          "max_redemptions": None, "times_redeemed": 0, "created_by": admin_id})


def toggle_coupon(db: Database, coupon_id: int) -> None:
    db.execute("UPDATE coupons SET is_active = 1 - is_active WHERE id = %s", (int(coupon_id),))


def orders(db: Database, status: str = "", page: int = 1, per_page: int = 30) -> tuple[list[dict], int]:
    where, params = ["1 = 1"], []
    if status:
        where.append("status = %s")
        params.append(status)
    clause = " AND ".join(where)
    total = int(db.scalar(f"SELECT COUNT(*) AS n FROM orders WHERE {clause}", params) or 0)
    rows = db.query(f"SELECT order_number, contact_email, ship_name, status, grand_total, placed_at FROM orders WHERE {clause} "
                    f"ORDER BY placed_at DESC, id DESC {db.limit(per_page, (max(1, page) - 1) * per_page)}", params)
    return rows, total


def customers(db: Database, q: str = "", page: int = 1, per_page: int = 30) -> tuple[list[dict], int]:
    where, params = ["u.role_id = 4"], []
    if q:
        where.append("(LOWER(u.username) LIKE %s OR LOWER(u.email) LIKE %s OR LOWER(u.last_name) LIKE %s)")
        params += [f"%{q.lower()}%"] * 3
    clause = " AND ".join(where)
    total = int(db.scalar(f"SELECT COUNT(*) AS n FROM users u WHERE {clause}", params) or 0)
    rows = db.query("SELECT u.id, u.username, u.email, u.first_name, u.last_name, u.loyalty_tier, u.created_at, "
                    "(SELECT COUNT(*) FROM orders o WHERE o.user_id = u.id) AS orders "
                    f"FROM users u WHERE {clause} ORDER BY u.id {db.limit(per_page, (max(1, page) - 1) * per_page)}", params)
    return rows, total


def tickets(db: Database, status: str = "") -> list[dict]:
    params, extra = [], ""
    if status:
        extra, params = " WHERE t.status = %s", [status]
    return db.query("SELECT t.ticket_number, t.subject, t.category, t.status, t.priority, t.updated_at, u.username "
                    f"FROM support_tickets t JOIN users u ON u.id = t.user_id{extra} ORDER BY t.updated_at DESC", params)


def parse_day(value: str, fallback: datetime) -> datetime:
    try:
        return datetime.strptime((value or "").strip()[:10], "%Y-%m-%d")
    except ValueError:
        return fallback


def sales_by_category(db: Database, date_from: str, date_to: str) -> list[dict]:
    """Secure comparison for NXV-ERR-02: dates are parsed and bound."""
    start = parse_day(date_from, now() - timedelta(days=90))
    end = parse_day(date_to, now() + timedelta(days=1))
    return db.query(
        "SELECT c.name AS category, COUNT(DISTINCT o.id) AS orders, SUM(oi.quantity) AS units, SUM(oi.line_total) AS revenue "
        "FROM orders o JOIN order_items oi ON oi.order_id = o.id JOIN products p ON p.id = oi.product_id "
        "JOIN categories c ON c.id = p.category_id "
        "WHERE o.status <> 'cancelled' AND o.placed_at >= %s AND o.placed_at < %s GROUP BY c.name ORDER BY revenue DESC",
        (start, end))


def monthly_revenue(db: Database, months: int = 12) -> OrderedDict:
    start = (now().replace(day=1) - timedelta(days=31 * (months - 1))).replace(day=1)
    out: OrderedDict = OrderedDict()
    cursor = start
    for _ in range(months):
        out[cursor.strftime("%Y-%m")] = Decimal("0")
        cursor = (cursor + timedelta(days=32)).replace(day=1)
    for r in db.query("SELECT placed_at, grand_total FROM orders WHERE placed_at >= %s AND status <> 'cancelled'", (start,)):
        key = str(r["placed_at"])[:7]
        if key in out:
            out[key] += Decimal(str(r["grand_total"]))
    return out


def audit(db: Database, page: int = 1, per_page: int = 40) -> tuple[list[dict], int]:
    total = int(db.scalar("SELECT COUNT(*) AS n FROM audit_logs") or 0)
    rows = db.query(f"SELECT * FROM audit_logs ORDER BY created_at DESC, id DESC {db.limit(per_page, (max(1, page) - 1) * per_page)}")
    return rows, total


def log(db: Database, actor: dict, action: str, entity: str, entity_id: str, ip: str, details: str) -> None:
    db.insert("audit_logs", {"actor_user_id": actor.get("id"), "actor_name": actor.get("username", "")[:80],
                             "action": action, "entity": entity, "entity_id": str(entity_id)[:40], "ip_address": ip[:45],
                             "details": details[:255], "created_at": now()})
