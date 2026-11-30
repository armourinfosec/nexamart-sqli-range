"""Secure account queries: authentication, registration, profile, password, reset tokens, addresses."""
from __future__ import annotations

import hmac
import secrets
from datetime import datetime, timedelta, timezone

from ...db import seed
from ...db.engines import Database

USER_COLS = ("u.id, u.username, u.email, u.first_name, u.last_name, u.phone, u.loyalty_tier, u.status, "
             "u.created_at, u.last_login_at, r.name AS role")


def now() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None).replace(microsecond=0)


def verify(user_row: dict, password: str) -> bool:
    expected = seed.hash_password(password or "", user_row.get("password_salt") or "")
    return hmac.compare_digest(expected, str(user_row.get("password_hash") or ""))


def authenticate(db: Database, username: str, password: str) -> dict | None:
    """Look the account up with a bound parameter and verify the salted hash in code."""
    row = db.one(f"SELECT {USER_COLS}, u.password_hash, u.password_salt FROM users u JOIN roles r ON r.id = u.role_id "
                 "WHERE u.username = %s AND u.status = 'active'", (username or "",))
    if row and verify(row, password):
        return row
    return None


def get_user(db: Database, user_id: int) -> dict | None:
    return db.one(f"SELECT {USER_COLS} FROM users u JOIN roles r ON r.id = u.role_id WHERE u.id = %s", (int(user_id),))


def touch_login(db: Database, user_id: int) -> None:
    db.execute("UPDATE users SET last_login_at = %s WHERE id = %s", (now(), int(user_id)))


def username_taken(db: Database, username: str) -> bool:
    return db.one("SELECT id FROM users WHERE username = %s", (username,)) is not None


def email_taken(db: Database, email: str) -> bool:
    return db.one("SELECT id FROM users WHERE email = %s", (email,)) is not None


def register(db: Database, username: str, email: str, first: str, last: str, password: str) -> int:
    salt = seed.new_salt()
    return db.insert("users", {
        "username": username, "email": email, "password_hash": seed.hash_password(password, salt),
        "password_salt": salt, "first_name": first, "last_name": last, "phone": None, "role_id": 4,
        "status": "active", "loyalty_tier": "Silver", "marketing_opt_in": 0, "created_at": now(),
        "last_login_at": now(), "updated_at": None,
    })


def credentials(db: Database, user_id: int) -> dict | None:
    return db.one("SELECT id, username, password_hash, password_salt FROM users WHERE id = %s", (int(user_id),))


def change_password(db: Database, user_id: int, new_password: str) -> int:
    """Secure comparison for NXV-SEC-01: the row is addressed by its numeric id, bound as a parameter."""
    salt = seed.new_salt()
    return db.execute("UPDATE users SET password_hash = %s, password_salt = %s, updated_at = %s WHERE id = %s",
                      (seed.hash_password(new_password, salt), salt, now(), int(user_id)))


def update_profile(db: Database, user_id: int, first: str, last: str, phone: str, opt_in: bool) -> None:
    db.execute("UPDATE users SET first_name = %s, last_name = %s, phone = %s, marketing_opt_in = %s, updated_at = %s "
               "WHERE id = %s", (first, last, phone or None, 1 if opt_in else 0, now(), int(user_id)))


def addresses(db: Database, user_id: int) -> list[dict]:
    return db.query("SELECT * FROM addresses WHERE user_id = %s ORDER BY is_default DESC, id", (int(user_id),))


def default_address(db: Database, user_id: int) -> dict | None:
    rows = addresses(db, user_id)
    return rows[0] if rows else None


def save_address(db: Database, user_id: int, data: dict) -> None:
    existing = default_address(db, user_id)
    values = {k: data.get(k) for k in ("recipient", "line1", "line2", "city", "region", "postal_code", "phone")}
    if existing:
        db.execute("UPDATE addresses SET recipient = %s, line1 = %s, line2 = %s, city = %s, region = %s, postal_code = %s, "
                   "phone = %s WHERE id = %s AND user_id = %s", (*values.values(), existing["id"], int(user_id)))
    else:
        db.insert("addresses", {"user_id": int(user_id), "label": "Home", **values, "country": "US", "is_default": 1})


# ---------------------------------------------------------------------- password reset
def create_reset(db: Database, identifier: str, ip: str) -> None:
    user = db.one("SELECT id FROM users WHERE (username = %s OR email = %s) AND status = 'active'",
                  (identifier, identifier))
    if not user:
        return
    db.insert("password_resets", {"user_id": user["id"], "token": secrets.token_hex(20), "requested_ip": ip[:45],
                                  "created_at": now(), "expires_at": now() + timedelta(hours=2), "used_at": None})


def reset_lookup(db: Database, token: str) -> dict | None:
    return db.one("SELECT r.id, r.user_id, u.username FROM password_resets r JOIN users u ON u.id = r.user_id "
                  "WHERE r.token = %s AND r.used_at IS NULL AND r.expires_at > %s", (token or "", now()))


def complete_reset(db: Database, reset_id: int, user_id: int, password: str) -> None:
    change_password(db, user_id, password)
    db.execute("UPDATE password_resets SET used_at = %s WHERE id = %s", (now(), int(reset_id)))
