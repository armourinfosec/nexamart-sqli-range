"""Secure personalisation, marketing attribution, stock alerts and saved searches."""
from __future__ import annotations

from datetime import datetime, timezone

from ...db.engines import Database


def now() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None).replace(microsecond=0)


def visitor(db: Database, visitor_id: str) -> dict | None:
    return db.one("SELECT visitor_id, visits, last_seen FROM visitor_profiles WHERE visitor_id = %s", (visitor_id,))


def remember_visitor(db: Database, visitor_id: str, product_id: int | None = None) -> None:
    if visitor(db, visitor_id):
        db.execute("UPDATE visitor_profiles SET visits = visits + 1, last_seen = %s WHERE visitor_id = %s",
                   (now(), visitor_id))
    else:
        db.insert("visitor_profiles", {"visitor_id": visitor_id, "first_seen": now(), "last_seen": now(), "visits": 1,
                                       "last_product_id": product_id})


def campaign(db: Database, code: str) -> dict | None:
    return db.one("SELECT id FROM marketing_campaigns WHERE code = %s", (code,))


def record_touchpoint(db: Database, visitor_id: str | None, campaign_id: int | None, source: str, medium: str, path: str) -> None:
    db.insert("marketing_touchpoints", {"visitor_id": visitor_id, "campaign_id": campaign_id,
                                        "utm_source": (source or None) and source[:80], "utm_medium": (medium or None) and medium[:80],
                                        "landing_path": path[:255], "created_at": now()})


def alert_exists(db: Database, product_id: int, email: str) -> bool:
    return db.one("SELECT id FROM stock_alerts WHERE product_id = %s AND email = %s", (int(product_id), email)) is not None


def add_alert(db: Database, product_id: int, email: str) -> None:
    db.insert("stock_alerts", {"product_id": int(product_id), "email": email[:160], "created_at": now(), "notified_at": None})


def saved_searches(db: Database, user_id: int) -> list[dict]:
    return db.query("SELECT id, name, query_text, created_at, last_run_at FROM saved_searches WHERE user_id = %s "
                    "ORDER BY id DESC", (int(user_id),))


def save_search(db: Database, user_id: int, name: str, query_text: str) -> None:
    db.insert("saved_searches", {"user_id": int(user_id), "name": name[:80] or query_text[:80], "query_text": query_text[:255],
                                 "notify": 1, "created_at": now(), "last_run_at": None})


def delete_search(db: Database, user_id: int, search_id: int) -> None:
    db.execute("DELETE FROM saved_searches WHERE id = %s AND user_id = %s", (int(search_id), int(user_id)))


def search_matches(db: Database, query_text: str, limit: int = 4) -> list[dict]:
    """Secure comparison for NXV-SEC-02."""
    like = f"%{(query_text or '').lower()}%"
    return db.query(f"SELECT p.id, p.name, p.price FROM products p WHERE p.is_released = 1 AND LOWER(p.name) LIKE %s "
                    f"ORDER BY p.created_at DESC, p.id ASC {db.limit(limit)}", (like,))


def mark_searches_run(db: Database, user_id: int) -> None:
    db.execute("UPDATE saved_searches SET last_run_at = %s WHERE user_id = %s", (now(), int(user_id)))
