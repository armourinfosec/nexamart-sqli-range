"""Secure customer-support ticket queries."""
from __future__ import annotations

import secrets
from datetime import datetime, timezone

from ...db.engines import Database


def now() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None).replace(microsecond=0)


def tickets(db: Database, user_id: int, q: str = "", status: str = "") -> list[dict]:
    where, params = ["t.user_id = %s"], [int(user_id)]
    if q:
        where.append("(LOWER(t.subject) LIKE %s OR LOWER(t.ticket_number) LIKE %s)")
        like = f"%{q.lower()}%"
        params += [like, like]
    if status:
        where.append("t.status = %s")
        params.append(status)
    return db.query("SELECT t.id, t.ticket_number, t.subject, t.category, t.status, t.priority, t.order_reference, "
                    f"t.created_at, t.updated_at FROM support_tickets t WHERE {' AND '.join(where)} ORDER BY t.updated_at DESC",
                    params)


def ticket(db: Database, user_id: int, number: str) -> tuple[dict | None, list[dict]]:
    t = db.one("SELECT * FROM support_tickets WHERE ticket_number = %s AND user_id = %s", (number, int(user_id)))
    if not t:
        return None, []
    msgs = db.query("SELECT author_name, is_staff, body, created_at FROM support_ticket_messages WHERE ticket_id = %s "
                    "ORDER BY created_at, id", (t["id"],))
    return t, msgs


def create(db: Database, user: dict, subject: str, category: str, order_ref: str, body: str) -> str:
    number = f"SUP-{30000 + secrets.randbelow(69999)}"
    tid = db.insert("support_tickets", {"ticket_number": number, "user_id": user["id"], "subject": subject[:200],
                                        "category": category[:40], "order_reference": order_ref[:20] or None,
                                        "status": "open", "priority": "normal", "created_at": now(), "updated_at": now()})
    reply(db, tid, user, body)
    return number


def reply(db: Database, ticket_id: int, user: dict, body: str) -> None:
    db.insert("support_ticket_messages", {"ticket_id": int(ticket_id), "author_user_id": user["id"],
                                          "author_name": f"{user['first_name']} {user['last_name']}", "is_staff": 0,
                                          "body": body[:5000], "created_at": now()})
    db.execute("UPDATE support_tickets SET updated_at = %s, status = %s WHERE id = %s", (now(), "open", int(ticket_id)))
