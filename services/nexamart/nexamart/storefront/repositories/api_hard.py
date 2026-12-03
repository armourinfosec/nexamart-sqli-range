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
