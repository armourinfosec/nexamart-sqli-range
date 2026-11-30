"""NexaMart schema, defined once and rendered as DDL for each engine.

``python -m nexamart.db.schema`` writes the rendered DDL to ``db/schema/<engine>.sql`` so the
initialisation scripts can be read without running anything.

Portable column types
---------------------
pk        auto-incrementing integer primary key (explicit ids are inserted by the seed)
int       32-bit integer           flag      0/1 small integer (portable boolean)
money     DECIMAL(10,2)            rating    DECIMAL(3,2)
str:N     variable string of N     text      long text
dt        timestamp                day       date
"""
from __future__ import annotations

from pathlib import Path

# (table, [(column, type, nullable)], [unique columns], [indexed columns])
TABLES: list[tuple[str, list[tuple[str, str, bool]], list[str], list[str]]] = [
    ("roles", [("id", "pk", False), ("name", "str:40", False), ("description", "str:200", True)], ["name"], []),
    ("users", [
        ("id", "pk", False), ("username", "str:80", False), ("email", "str:160", False),
        ("password_hash", "str:64", False), ("password_salt", "str:32", False),
        ("first_name", "str:60", False), ("last_name", "str:60", False), ("phone", "str:32", True),
        ("role_id", "int", False), ("status", "str:16", False), ("loyalty_tier", "str:16", False),
        ("marketing_opt_in", "flag", False), ("created_at", "dt", False), ("last_login_at", "dt", True),
        ("updated_at", "dt", True),
    ], ["username", "email"], ["role_id"]),
    ("addresses", [
        ("id", "pk", False), ("user_id", "int", False), ("label", "str:40", False), ("recipient", "str:120", False),
        ("line1", "str:160", False), ("line2", "str:160", True), ("city", "str:80", False),
        ("region", "str:80", False), ("postal_code", "str:16", False), ("country", "str:2", False),
        ("phone", "str:32", True), ("is_default", "flag", False),
    ], [], ["user_id"]),
    ("categories", [
        ("id", "pk", False), ("slug", "str:60", False), ("name", "str:80", False),
        ("description", "str:255", True), ("sort_order", "int", False), ("is_public", "flag", False),
    ], ["slug"], []),
    ("products", [
        ("id", "pk", False), ("sku", "str:32", False), ("slug", "str:160", False), ("name", "str:160", False),
        ("brand", "str:80", False), ("category_id", "int", False), ("short_description", "str:255", False),
        ("description", "text", False), ("price", "money", False), ("compare_at_price", "money", True),
        ("trade_price", "money", False), ("rating_avg", "rating", False), ("rating_count", "int", False),
        ("is_released", "flag", False), ("release_date", "day", True), ("image_hue", "int", False),
        ("image_variant", "int", False), ("created_at", "dt", False), ("updated_at", "dt", True),
    ], ["sku"], ["category_id", "brand"]),
    ("product_reviews", [
        ("id", "pk", False), ("product_id", "int", False), ("user_id", "int", True), ("author_name", "str:80", False),
        ("rating", "int", False), ("title", "str:160", False), ("body", "text", False),
        ("is_published", "flag", False), ("verified_purchase", "flag", False), ("created_at", "dt", False),
    ], [], ["product_id"]),
    ("regions", [("id", "pk", False), ("name", "str:80", False), ("code", "str:8", False)], ["code"], []),
    ("stores", [
        ("id", "pk", False), ("code", "str:16", False), ("name", "str:120", False), ("kind", "str:20", False),
        ("city", "str:80", False), ("region_id", "int", False), ("address", "str:200", False),
        ("is_public", "flag", False), ("opened_at", "day", True),
    ], ["code"], ["region_id"]),
    ("inventory", [
        ("id", "pk", False), ("product_id", "int", False), ("store_id", "int", False), ("quantity", "int", False),
        ("reserved", "int", False), ("reorder_point", "int", False), ("updated_at", "dt", False),
    ], [], ["product_id", "store_id"]),
    ("orders", [
        ("id", "pk", False), ("order_number", "str:20", False), ("user_id", "int", True),
        ("contact_email", "str:160", False), ("status", "str:20", False), ("subtotal", "money", False),
        ("discount_total", "money", False), ("shipping_total", "money", False), ("tax_total", "money", False),
        ("grand_total", "money", False), ("coupon_id", "int", True), ("ship_name", "str:120", False),
        ("ship_line1", "str:160", False), ("ship_city", "str:80", False), ("ship_region", "str:80", False),
        ("ship_postal_code", "str:16", False), ("ship_country", "str:2", False),
        ("shipping_method", "str:40", False), ("payment_method", "str:40", False),
        ("placed_at", "dt", False), ("updated_at", "dt", True),
    ], ["order_number"], ["user_id", "contact_email"]),
    ("order_items", [
        ("id", "pk", False), ("order_id", "int", False), ("product_id", "int", False), ("sku", "str:32", False),
        ("product_name", "str:160", False), ("unit_price", "money", False), ("quantity", "int", False),
        ("line_total", "money", False),
    ], [], ["order_id"]),
    ("coupons", [
        ("id", "pk", False), ("code", "str:40", False), ("description", "str:200", False),
        ("discount_type", "str:10", False), ("discount_value", "money", False), ("min_order_total", "money", False),
        ("is_internal", "flag", False), ("is_active", "flag", False), ("starts_at", "dt", False),
        ("expires_at", "dt", True), ("max_redemptions", "int", True), ("times_redeemed", "int", False),
        ("created_by", "int", True),
    ], ["code"], []),
    ("support_tickets", [
        ("id", "pk", False), ("ticket_number", "str:20", False), ("user_id", "int", False),
        ("subject", "str:200", False), ("category", "str:40", False), ("order_reference", "str:20", True),
        ("status", "str:20", False), ("priority", "str:10", False), ("created_at", "dt", False),
        ("updated_at", "dt", False),
    ], ["ticket_number"], ["user_id"]),
    ("support_ticket_messages", [
        ("id", "pk", False), ("ticket_id", "int", False), ("author_user_id", "int", True),
        ("author_name", "str:80", False), ("is_staff", "flag", False), ("body", "text", False),
        ("created_at", "dt", False),
    ], [], ["ticket_id"]),
    ("saved_searches", [
        ("id", "pk", False), ("user_id", "int", False), ("name", "str:80", False), ("query_text", "str:255", False),
        ("notify", "flag", False), ("created_at", "dt", False), ("last_run_at", "dt", True),
    ], [], ["user_id"]),
    ("password_resets", [
        ("id", "pk", False), ("user_id", "int", False), ("token", "str:64", False), ("requested_ip", "str:45", True),
        ("created_at", "dt", False), ("expires_at", "dt", False), ("used_at", "dt", True),
    ], ["token"], ["user_id"]),
    ("visitor_profiles", [
        ("id", "pk", False), ("visitor_id", "str:64", False), ("first_seen", "dt", False), ("last_seen", "dt", False),
        ("visits", "int", False), ("last_product_id", "int", True),
    ], ["visitor_id"], []),
    ("marketing_campaigns", [
        ("id", "pk", False), ("code", "str:60", False), ("name", "str:120", False), ("channel", "str:30", False),
        ("starts_at", "dt", False), ("ends_at", "dt", True),
    ], ["code"], []),
    ("marketing_touchpoints", [
        ("id", "pk", False), ("visitor_id", "str:64", True), ("campaign_id", "int", True),
        ("utm_source", "str:80", True), ("utm_medium", "str:80", True), ("landing_path", "str:255", False),
        ("created_at", "dt", False),
    ], [], ["campaign_id"]),
    ("stock_alerts", [
        ("id", "pk", False), ("product_id", "int", False), ("email", "str:160", False), ("created_at", "dt", False),
        ("notified_at", "dt", True),
    ], [], ["product_id"]),
    ("export_jobs", [
        ("id", "pk", False), ("user_id", "int", False), ("kind", "str:30", False), ("parameters", "str:255", False),
        ("status", "str:20", False), ("delivered_to", "str:160", False), ("created_at", "dt", False),
        ("completed_at", "dt", True),
    ], [], ["user_id"]),
    ("help_articles", [
        ("id", "pk", False), ("slug", "str:120", False), ("title", "str:200", False), ("category", "str:60", False),
        ("summary", "str:255", False), ("body", "text", False), ("is_published", "flag", False),
        ("views", "int", False), ("updated_at", "dt", False),
    ], ["slug"], []),
    ("kb_integrations", [
        ("id", "pk", False), ("provider", "str:60", False), ("environment", "str:20", False),
        ("api_key", "str:80", False), ("created_at", "dt", False),
    ], [], []),
    ("audit_logs", [
        ("id", "pk", False), ("actor_user_id", "int", True), ("actor_name", "str:80", False),
        ("action", "str:60", False), ("entity", "str:40", False), ("entity_id", "str:40", True),
        ("ip_address", "str:45", True), ("details", "str:255", True), ("created_at", "dt", False),
    ], [], ["created_at"]),
]

TABLE_NAMES = [t[0] for t in TABLES]


def _type(engine: str, t: str) -> str:
    if t.startswith("str:"):
        n = t.split(":")[1]
        return {"mysql": f"VARCHAR({n})", "postgres": f"VARCHAR({n})", "sqlite": "TEXT", "mssql": f"NVARCHAR({n})"}[engine]
    m = {
        "int": {"mysql": "INT", "postgres": "INTEGER", "sqlite": "INTEGER", "mssql": "INT"},
        "flag": {"mysql": "TINYINT", "postgres": "SMALLINT", "sqlite": "INTEGER", "mssql": "TINYINT"},
        "money": {"mysql": "DECIMAL(10,2)", "postgres": "NUMERIC(10,2)", "sqlite": "NUMERIC", "mssql": "DECIMAL(10,2)"},
        "rating": {"mysql": "DECIMAL(3,2)", "postgres": "NUMERIC(3,2)", "sqlite": "NUMERIC", "mssql": "DECIMAL(3,2)"},
        "text": {"mysql": "TEXT", "postgres": "TEXT", "sqlite": "TEXT", "mssql": "NVARCHAR(MAX)"},
        "dt": {"mysql": "DATETIME", "postgres": "TIMESTAMP", "sqlite": "TEXT", "mssql": "DATETIME2(0)"},
        "day": {"mysql": "DATE", "postgres": "DATE", "sqlite": "TEXT", "mssql": "DATE"},
    }
    return m[t][engine]


def _pk(engine: str) -> str:
    return {
        "mysql": "INT NOT NULL AUTO_INCREMENT PRIMARY KEY",
        "postgres": "INTEGER GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY",
        "sqlite": "INTEGER PRIMARY KEY",
        "mssql": "INT IDENTITY(1,1) NOT NULL PRIMARY KEY",
    }[engine]


def ddl(engine: str) -> list[str]:
    """CREATE TABLE / CREATE INDEX statements for one engine."""
    out: list[str] = []
    for name, cols, uniques, indexes in TABLES:
        parts = []
        for col, typ, nullable in cols:
            if typ == "pk":
                parts.append(f"  {col} {_pk(engine)}")
            else:
                parts.append(f"  {col} {_type(engine, typ)} {'NULL' if nullable else 'NOT NULL'}")
        for u in uniques:
            parts.append(f"  CONSTRAINT uq_{name}_{u} UNIQUE ({u})")
        tail = " ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci" if engine == "mysql" else ""
        out.append(f"CREATE TABLE {name} (\n" + ",\n".join(parts) + f"\n){tail}")
        for ix in indexes:
            out.append(f"CREATE INDEX ix_{name}_{ix} ON {name} ({ix})")
    return out


def columns(table: str) -> list[str]:
    for name, cols, _, _ in TABLES:
        if name == table:
            return [c[0] for c in cols]
    raise KeyError(table)


def write_reference_files(root: Path) -> None:
    (root / "db" / "schema").mkdir(parents=True, exist_ok=True)
    for engine in ("mysql", "postgres", "sqlite", "mssql"):
        header = (
            f"-- NexaMart schema for {engine}.\n"
            "-- Generated from nexamart/db/schema.py (python -m nexamart.db.schema). Do not edit by hand.\n"
            "-- Loaded into every lab instance by the academy provisioner.\n\n"
        )
        sep = "\nGO\n" if engine == "mssql" else ";\n\n"
        (root / "db" / "schema" / f"{engine}.sql").write_text(header + sep.join(ddl(engine)) + (sep if engine != "mssql" else "\nGO\n"))


if __name__ == "__main__":  # pragma: no cover
    from nexamart.config import APP_ROOT

    write_reference_files(APP_ROOT)
    print("wrote db/schema/*.sql")
