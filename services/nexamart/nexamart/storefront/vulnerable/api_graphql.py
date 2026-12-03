"""Vulnerable resolvers' queries behind the NexaMart Next GraphQL API (GQL-01..GQL-08).

INTENTIONALLY VULNERABLE. See the package docstring. The resolvers in ``storefront/api/gql.py`` call these only while
the bound lab targets the feature in vulnerable mode; otherwise ``repositories/api.py`` runs.
"""
from __future__ import annotations

from ...labs import runtime
from . import q, vulnerability


def _run(ctx, sql: str, inputs: list):
    result = ctx.db.raw(sql, max_seconds=ctx.settings.max_query_s, concurrency=ctx.settings.max_concurrent_queries)
    runtime.observe(ctx.run, result, [q(i) for i in inputs])
    return result


def _rows(result):
    if result.error:
        raise result.error
    return result.rows


@vulnerability(
    id="NXV-GQL-01", lab="GQL-01", feature="graphql.promotion", engine="mysql", cwe=("CWE-89",),
    route="POST /graphql (promotion, applyPromotion)", parameter="code (GraphQL argument)",
    context="string literal in WHERE c.code = '…' AND c.is_active = 1 AND c.is_internal = 0",
    secure="nexamart.storefront.repositories.api.promotion")
def promotion_lookup(ctx, code: str) -> dict | None:
    # VULNERABLE: the promotion code argument is concatenated; the first row found is applied.
    sql = ("SELECT c.id, c.code, c.description, c.discount_type, c.discount_value, c.min_order_total, c.is_internal "
           f"FROM coupons c WHERE c.code = '{q(code)}' AND c.is_active = 1 AND c.is_internal = 0")
    rows = _rows(_run(ctx, sql, [code]))
    return rows[0] if rows else None


@vulnerability(
    id="NXV-GQL-02", lab="GQL-02", feature="graphql.deals", engine="sqlite", cwe=("CWE-89",),
    route="GET /graphql (deals)", parameter="tag (GraphQL argument, sent in the URL)",
    context="string literal in WHERE … AND c.slug = '…' (3 columns), SQLite",
    secure="nexamart.storefront.repositories.api.deals")
def deals(ctx, tag: str) -> list[dict]:
    # VULNERABLE: the deals widget's tag is concatenated.
    sql = ("SELECT p.sku, p.name, p.price FROM products p JOIN categories c ON c.id = p.category_id "
           f"WHERE p.is_released = 1 AND p.compare_at_price IS NOT NULL AND c.slug = '{q(tag)}' ORDER BY p.price LIMIT 12")
    return _rows(_run(ctx, sql, [tag]))


@vulnerability(
    id="NXV-GQL-03", lab="GQL-03", feature="graphql.username_available", engine="mysql", cwe=("CWE-89",),
    route="POST /graphql (usernameAvailable)", parameter="username (GraphQL argument; aliases allowed)",
    context="string literal in WHERE username = '…' (answer: available true or false)",
    secure="nexamart.storefront.repositories.api.username_taken")
def username_taken(ctx, username: str) -> bool:
    # VULNERABLE: the sign-up form's availability check concatenates the username.
    result = _run(ctx, f"SELECT COUNT(*) AS n FROM users WHERE username = '{q(username)}'", [username])
    if result.error or not result.rows:
        return True  # read as "taken": no error text reaches the client
    return bool(int(result.rows[0].get("n") or 0))


@vulnerability(
    id="NXV-GQL-04", lab="GQL-04", feature="graphql.category_products", engine="postgres", cwe=("CWE-89",),
    route="POST /graphql (category { products(brand:) })", parameter="brand (argument of a nested field)",
    context="string literal in WHERE p.category_id = n AND p.brand = '…' AND p.is_released = 1",
    secure="nexamart.storefront.repositories.api.category_products")
def category_products(ctx, category_id: int, brand: str) -> list[dict]:
    # VULNERABLE: the nested field's brand argument is concatenated.
    sql = ("SELECT p.id, p.sku, p.name, p.brand, p.price FROM products p "
           f"WHERE p.category_id = {int(category_id)} AND p.brand = '{q(brand)}' AND p.is_released = 1 ORDER BY p.name")
    return _rows(_run(ctx, sql, [brand]))


@vulnerability(
    id="NXV-GQL-05", lab="GQL-05", feature="graphql.deliveries", engine="mysql", cwe=("CWE-89",),
    route="POST /graphql (me { deliveries })", parameter="lastName (stored by the updateProfile mutation)",
    context="stored names in WHERE o.ship_name = 'first last' (second order)",
    secure="nexamart.storefront.repositories.api.deliveries")
def deliveries(ctx, first_name: str, last_name: str) -> list[dict]:
    # VULNERABLE (second order): the names were saved with bound parameters, then pasted in here.
    sql = ("SELECT o.order_number, o.ship_name, o.ship_city, o.status FROM orders o "
           f"WHERE o.ship_name = '{q(first_name)} {q(last_name)}' ORDER BY o.placed_at DESC LIMIT 50")
    return _rows(_run(ctx, sql, [first_name, last_name]))


@vulnerability(
    id="NXV-GQL-06", lab="GQL-06", feature="graphql.orders_since", engine="mssql", cwe=("CWE-89",),
    route="POST /graphql (me { orders(placedAfter:) })", parameter="placedAfter (DateTime custom scalar)",
    context="string literal in WHERE o.user_id = n AND o.placed_at >= '…'; T-SQL batch",
    secure="nexamart.storefront.repositories.api.orders_since")
def orders_since(ctx, user_id: int, placed_after: str) -> list[dict]:
    # VULNERABLE: the DateTime scalar only checked the start of the value; the resolver pastes the whole string in.
    sql = ("SELECT o.order_number, o.status, o.placed_at, o.grand_total FROM orders o "
           f"WHERE o.user_id = {int(user_id)} AND o.placed_at >= '{q(placed_after)}' ORDER BY o.placed_at DESC")
    return _rows(_run(ctx, sql, [placed_after]))


@vulnerability(
    id="NXV-GQL-07", lab="GQL-07", feature="graphql.stock_audit", engine="postgres", cwe=("CWE-89", "CWE-209"),
    route="POST /graphql (stockAudit)", parameter="warehouse (GraphQL argument of an unlisted field)",
    context="string literal in WHERE s.kind = 'distribution' AND s.code = '…'; detailed errors enabled",
    secure="nexamart.storefront.repositories.api.stock_audit")
def stock_audit(ctx, warehouse: str) -> list[dict]:
    # VULNERABLE: concatenated, and the GraphQL error carries the database's own message.
    sql = ("SELECT s.code AS warehouse, p.sku, i.quantity FROM inventory i JOIN stores s ON s.id = i.store_id "
           "JOIN products p ON p.id = i.product_id "
           f"WHERE s.kind = 'distribution' AND s.code = '{q(warehouse)}' ORDER BY p.sku LIMIT 100")
    return _rows(_run(ctx, sql, [warehouse]))


@vulnerability(
    id="NXV-GQL-08", lab="GQL-08", feature="graphql.product_search", engine="mssql", cwe=("CWE-89",),
    route="POST /graphql (productSearch)", parameter='filter.brand.like (JSON scalar: an object where a name was expected)',
    context="string literal in WHERE … AND p.brand LIKE '…' (4 columns), SELECT TOP 24",
    secure="nexamart.storefront.repositories.api.filtered_product_search")
def product_search(ctx, brand, max_price) -> list[dict]:
    # VULNERABLE: a brand name is escaped, but the {"like": …} object form, which the JSON scalar lets through, is not.
    where = ["p.is_released = 1"]
    if isinstance(brand, str):
        where.append("p.brand = '" + brand.replace("'", "''") + "'")
    elif isinstance(brand, dict) and isinstance(brand.get("like"), str):
        where.append(f"p.brand LIKE '{q(brand['like'])}'")
    if max_price is not None:
        where.append(f"p.price <= {float(max_price)}")
    sql = "SELECT TOP 24 p.id, p.sku, p.name, p.price FROM products p WHERE " + " AND ".join(where) + " ORDER BY p.price, p.id"
    like = brand.get("like") if isinstance(brand, dict) else brand
    return _rows(_run(ctx, sql, [like]))
