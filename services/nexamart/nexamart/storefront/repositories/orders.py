"""Secure order, basket, coupon and export queries."""
from __future__ import annotations

import secrets
from datetime import datetime, timezone
from decimal import ROUND_HALF_UP, Decimal

from ...db.engines import Database

HISTORY_SORTS = {"placed_at": "o.placed_at", "grand_total": "o.grand_total", "status": "o.status",
                 "order_number": "o.order_number"}
TAX_RATE = Decimal("0.0725")
SHIPPING = {"standard": ("Standard (3–5 days)", Decimal("5.99")), "express": ("Express (1–2 days)", Decimal("14.99")),
            "pickup": ("Store pickup", Decimal("0.00"))}


def now() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None).replace(microsecond=0)


def history(db: Database, user_id: int, status: str = "", sort: str = "placed_at", direction: str = "desc") -> list[dict]:
    """Secure comparison for NXV-BLD-03: the sort key is mapped through an allow-list."""
    col = HISTORY_SORTS.get(sort, "o.placed_at")
    d = "ASC" if direction == "asc" else "DESC"
    params: list = [int(user_id)]
    extra = ""
    if status:
        extra = " AND o.status = %s"
        params.append(status)
    return db.query(
        "SELECT o.order_number, o.placed_at, o.status, o.grand_total, "
        "(SELECT COUNT(*) FROM order_items oi WHERE oi.order_id = o.id) AS items "
        f"FROM orders o WHERE o.user_id = %s{extra} ORDER BY {col} {d}, o.id {d}", params)


def detail(db: Database, user_id: int, order_number: str) -> tuple[dict | None, list[dict]]:
    order = db.one("SELECT * FROM orders WHERE order_number = %s AND user_id = %s", (order_number, int(user_id)))
    if not order:
        return None, []
    return order, items(db, order["id"])


def items(db: Database, order_id: int) -> list[dict]:
    return db.query("SELECT oi.*, p.image_hue, p.image_variant FROM order_items oi LEFT JOIN products p ON p.id = oi.product_id "
                    "WHERE oi.order_id = %s ORDER BY oi.id", (int(order_id),))


def track(db: Database, order_number: str, email: str) -> list[dict]:
    return db.query(
        "SELECT o.order_number, o.status, o.placed_at, o.grand_total, o.ship_city, o.ship_region, o.shipping_method "
        "FROM orders o WHERE o.order_number = %s AND o.contact_email = %s ORDER BY o.placed_at DESC",
        ((order_number or "").strip(), (email or "").strip()))


def coupon_lookup(db: Database, code: str) -> dict | None:
    return db.one(
        "SELECT id, code, description, discount_type, discount_value, min_order_total, is_internal FROM coupons "
        "WHERE code = %s AND is_active = 1 AND is_internal = 0 AND (expires_at IS NULL OR expires_at > %s)",
        ((code or "").strip().upper(), now()))


def coupon_by_id(db: Database, coupon_id: int) -> dict | None:
    return db.one("SELECT id, code, description, discount_type, discount_value, min_order_total, is_internal "
                  "FROM coupons WHERE id = %s AND is_active = 1", (int(coupon_id),))


def cart_products(db: Database, ids: list[int]) -> dict[int, dict]:
    if not ids:
        return {}
    ph = ", ".join(["%s"] * len(ids))
    rows = db.query(f"SELECT id, sku, name, brand, price, image_hue, image_variant FROM products "
                    f"WHERE is_released = 1 AND id IN ({ph})", ids)
    return {int(r["id"]): r for r in rows}


def money(v) -> Decimal:
    return Decimal(str(v)).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)


def totals(lines: list[dict], coupon: dict | None, shipping_key: str = "standard") -> dict:
    subtotal = sum((money(l["price"]) * l["qty"] for l in lines), Decimal("0.00"))
    discount = Decimal("0.00")
    coupon_note = ""
    if coupon:
        minimum = money(coupon.get("min_order_total") or 0)
        if subtotal >= minimum:
            value = money(coupon.get("discount_value") or 0)
            if coupon.get("discount_type") == "percent":
                discount = money(subtotal * value / 100)
            else:
                discount = min(value, subtotal)
        else:
            coupon_note = f"Spend ${minimum:,.2f} to use this code"
    label, ship = SHIPPING.get(shipping_key, SHIPPING["standard"])
    if shipping_key == "standard" and subtotal - discount >= 50:
        ship = Decimal("0.00")
    tax = money((subtotal - discount) * TAX_RATE)
    return {"subtotal": subtotal, "discount": discount, "shipping": ship, "shipping_label": label, "tax": tax,
            "total": subtotal - discount + ship + tax, "coupon_note": coupon_note}


def place_order(db: Database, user: dict, lines: list[dict], coupon: dict | None, address: dict,
                shipping_key: str, payment: str) -> str:
    t = totals(lines, coupon, shipping_key)
    number = f"NX-{2000000 + secrets.randbelow(7999999)}"
    order_id = db.insert("orders", {
        "order_number": number, "user_id": user["id"], "contact_email": user["email"], "status": "processing",
        "subtotal": t["subtotal"], "discount_total": t["discount"], "shipping_total": t["shipping"],
        "tax_total": t["tax"], "grand_total": t["total"], "coupon_id": coupon["id"] if coupon else None,
        "ship_name": address.get("recipient") or f"{user['first_name']} {user['last_name']}",
        "ship_line1": address.get("line1") or "", "ship_city": address.get("city") or "",
        "ship_region": address.get("region") or "", "ship_postal_code": address.get("postal_code") or "",
        "ship_country": "US", "shipping_method": t["shipping_label"], "payment_method": payment,
        "placed_at": now(), "updated_at": now(),
    })
    for l in lines:
        price = money(l["price"])
        db.insert("order_items", {"order_id": order_id, "product_id": l["id"], "sku": l["sku"], "product_name": l["name"],
                                  "unit_price": price, "quantity": l["qty"], "line_total": price * l["qty"]})
        db.execute("UPDATE inventory SET quantity = quantity - %s WHERE product_id = %s AND store_id = %s AND quantity >= %s",
                   (l["qty"], l["id"], 12, l["qty"]))
    if coupon:
        db.execute("UPDATE coupons SET times_redeemed = times_redeemed + 1 WHERE id = %s", (coupon["id"],))
    return number


# ---------------------------------------------------------------------- order history export (background job)
def create_export(db: Database, user: dict, from_date: str) -> int:
    return db.insert("export_jobs", {"user_id": user["id"], "kind": "order_history_csv",
                                     "parameters": f"from_date={from_date}"[:255], "status": "queued",
                                     "delivered_to": user["email"], "created_at": now(), "completed_at": None})


def exports(db: Database, user_id: int) -> list[dict]:
    return db.query(f"SELECT id, kind, parameters, status, delivered_to, created_at, completed_at FROM export_jobs "
                    f"WHERE user_id = %s ORDER BY id DESC {db.limit(5)}", (int(user_id),))


def export_rows(db: Database, user_id: int, from_date: str) -> list[dict]:
    """Secure comparison for NXV-OOB-01/02: the date is parsed, then bound."""
    try:
        start = datetime.strptime((from_date or "").strip()[:10], "%Y-%m-%d")
    except ValueError:
        start = datetime(2000, 1, 1)
    return db.query("SELECT o.order_number, o.placed_at, o.status, o.grand_total FROM orders o "
                    "WHERE o.user_id = %s AND o.placed_at >= %s ORDER BY o.placed_at", (int(user_id), start))


def finish_export(db: Database, job_id: int) -> None:
    db.execute("UPDATE export_jobs SET status = 'delivered', completed_at = %s WHERE id = %s", (now(), int(job_id)))
