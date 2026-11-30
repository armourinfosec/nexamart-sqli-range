"""Vulnerable catalogue queries (WHR-01, WHR-03, UNI-01..05, ERR-01, SQL-01, MSS-01).

INTENTIONALLY VULNERABLE. See the package docstring.
"""
from __future__ import annotations

from ...db.engines import DatabaseError
from ...labs import runtime
from ..repositories.catalog import FROM_PRODUCTS, PRODUCT_COLS
from . import q, vulnerability


def _run(ctx, sql: str, inputs: list):
    result = ctx.db.raw(sql, max_seconds=ctx.settings.max_query_s, concurrency=ctx.settings.max_concurrent_queries)
    runtime.observe(ctx.run, result, [q(i) for i in inputs])
    return result


@vulnerability(
    id="NXV-WHR-01", lab="WHR-01", feature="catalog.category_filter", engine="mysql", cwe=("CWE-89",),
    route="GET /products", parameter="category",
    context="string literal in WHERE c.slug = '…' AND p.is_released = 1",
    secure="nexamart.storefront.repositories.catalog.list_products")
def category_listing(ctx, category: str, sort_sql: str) -> list[dict]:
    # VULNERABLE: the category slug is concatenated into the WHERE clause.
    sql = (f"SELECT {PRODUCT_COLS} {FROM_PRODUCTS} "
           f"WHERE c.slug = '{q(category)}' AND p.is_released = 1 ORDER BY {sort_sql}")
    result = _run(ctx, sql, [category])
    if result.error:
        raise result.error
    return result.rows


@vulnerability(
    id="NXV-WHR-03", lab="WHR-03", feature="inventory.availability", engine="mysql", cwe=("CWE-89",),
    route="GET /products/{id}/availability", parameter="region",
    context="unquoted integer in WHERE s.region_id = … AND s.is_public = 1",
    secure="nexamart.storefront.repositories.catalog.availability")
def availability(ctx, product_id: int, region: str) -> list[dict]:
    # VULNERABLE: region is expected to be numeric but is never converted or bound.
    sql = ("SELECT s.name AS store_name, s.city, s.kind, i.quantity FROM inventory i JOIN stores s ON s.id = i.store_id "
           f"WHERE i.product_id = {int(product_id)} AND s.region_id = {q(region)} AND s.is_public = 1 ORDER BY s.name")
    result = _run(ctx, sql, [region])
    if result.error:
        raise result.error
    return result.rows


@vulnerability(
    id="NXV-UNI-01", lab="UNI-01", feature="search.products", engine="mysql", cwe=("CWE-89",),
    route="GET /search", parameter="q", context="string literal inside LIKE '%…%' (4 columns)",
    secure="nexamart.storefront.repositories.catalog.search")
def search(ctx, term: str) -> list[dict]:
    # VULNERABLE: the search term is placed inside the LIKE pattern without escaping.
    sql = ("SELECT p.id, p.name, p.brand, p.price FROM products p "
           f"WHERE p.is_released = 1 AND CONCAT(p.name, ' ', p.brand) LIKE '%{q(term)}%' "
           "ORDER BY p.rating_count DESC LIMIT 48")
    result = _run(ctx, sql, [term])
    if result.error:
        raise result.error
    return result.rows


PRICE_LIST_COLUMNS = ("SELECT p.id AS product_id, p.sku, p.price AS unit_price, p.trade_price, "
                      "(SELECT COALESCE(SUM(i.quantity), 0) FROM inventory i WHERE i.product_id = p.id) AS available ")


@vulnerability(
    id="NXV-UNI-02", lab="UNI-02", feature="catalog.price_list", engine="postgres", cwe=("CWE-89",),
    route="GET /catalog/price-list", parameter="category",
    context="string literal in WHERE; columns integer, varchar, numeric, numeric, bigint",
    secure="nexamart.storefront.repositories.catalog.price_list")
def price_list_postgres(ctx, category: str) -> list[dict]:
    # VULNERABLE: concatenated category; PostgreSQL enforces UNION column types itself.
    sql = (f"{PRICE_LIST_COLUMNS}{FROM_PRODUCTS} WHERE c.slug = '{q(category)}' AND p.is_released = 1 ORDER BY p.sku")
    result = _run(ctx, sql, [category])
    if result.error:
        raise result.error
    return result.rows


@vulnerability(
    id="NXV-UNI-05", lab="UNI-05", feature="catalog.price_list", engine="mysql", cwe=("CWE-89",),
    route="GET /catalog/price-list", parameter="category",
    context="string literal in WHERE; the page formats every column but the SKU as a number",
    secure="nexamart.storefront.repositories.catalog.price_list")
def price_list_mysql(ctx, category: str) -> list[dict]:
    # VULNERABLE: concatenated category (MySQL variant).
    sql = (f"{PRICE_LIST_COLUMNS}{FROM_PRODUCTS} WHERE c.slug = '{q(category)}' AND p.is_released = 1 ORDER BY p.sku")
    result = _run(ctx, sql, [category])
    if result.error:
        raise result.error
    return result.rows


@vulnerability(
    id="NXV-MSS-01", lab="MSS-01", feature="catalog.price_list", engine="mssql", cwe=("CWE-89", "CWE-209"),
    route="GET /catalog/price-list", parameter="category",
    context="string literal in WHERE; detailed errors enabled",
    secure="nexamart.storefront.repositories.catalog.price_list")
def price_list_mssql(ctx, category: str) -> list[dict]:
    # VULNERABLE: concatenated category (SQL Server variant).
    sql = (f"{PRICE_LIST_COLUMNS}{FROM_PRODUCTS} WHERE c.slug = '{q(category)}' AND p.is_released = 1 ORDER BY p.sku")
    result = _run(ctx, sql, [category])
    if result.error:
        raise result.error
    return result.rows


@vulnerability(
    id="NXV-UNI-03", lab="UNI-03", feature="catalog.compare", engine="mysql", cwe=("CWE-89",),
    route="GET /products/compare", parameter="ids", context="unquoted list inside IN ( … ) (6 columns)",
    secure="nexamart.storefront.repositories.catalog.compare")
def compare(ctx, ids: str) -> list[dict]:
    # VULNERABLE: the comma-separated id list is pasted into IN ( … ).
    sql = (f"SELECT p.id, p.name, p.brand, p.price, p.rating_avg, c.name AS category {FROM_PRODUCTS} "
           f"WHERE p.is_released = 1 AND p.id IN ({q(ids)}) ORDER BY p.price")
    result = _run(ctx, sql, [ids])
    if result.error:
        raise result.error
    return result.rows


@vulnerability(
    id="NXV-UNI-04", lab="UNI-04", feature="reviews.filter", engine="mysql", cwe=("CWE-89",),
    route="GET /products/{id}/reviews", parameter="rating", context="unquoted integer in WHERE (5 columns)",
    secure="nexamart.storefront.repositories.catalog.reviews")
def reviews(ctx, product_id: int, rating: str) -> list[dict]:
    # VULNERABLE: the star-rating filter is concatenated without conversion.
    sql = ("SELECT r.author_name, r.title, r.body, r.rating, r.created_at FROM product_reviews r "
           f"WHERE r.product_id = {int(product_id)} AND r.is_published = 1 AND r.rating = {q(rating)} "
           "ORDER BY r.created_at DESC LIMIT 30")
    result = _run(ctx, sql, [rating])
    if result.error:
        raise result.error
    return result.rows


@vulnerability(
    id="NXV-ERR-01", lab="ERR-01", feature="product.detail", engine="mysql", cwe=("CWE-89", "CWE-209"),
    route="GET /products/{productId}", parameter="productId (path)",
    context="unquoted value in WHERE p.id = … ; detailed errors enabled",
    secure="nexamart.storefront.repositories.catalog.product")
def product_detail(ctx, product_ref: str) -> dict | None:
    # VULNERABLE: the path segment is used as-is; database errors are shown to the browser.
    sql = (f"SELECT {PRODUCT_COLS}, p.description, p.trade_price, p.release_date {FROM_PRODUCTS} "
           f"WHERE p.id = {q(product_ref)} AND p.is_released = 1")
    result = _run(ctx, sql, [product_ref])
    if result.error:
        raise result.error
    rows = result.rows
    return rows[0] if rows else None


@vulnerability(
    id="NXV-SQL-01", lab="SQL-01", feature="help.search", engine="sqlite", cwe=("CWE-89",),
    route="GET /support/help", parameter="q", context="string literal inside LIKE '%…%' (4 columns)",
    secure="nexamart.storefront.repositories.catalog.help_search")
def help_search(ctx, term: str) -> list[dict]:
    # VULNERABLE: Help Center search term concatenated into a SQLite query.
    sql = ("SELECT slug, title, category, summary FROM help_articles "
           f"WHERE is_published = 1 AND (title || ' ' || summary) LIKE '%{q(term)}%' ORDER BY views DESC")
    result = _run(ctx, sql, [term])
    if result.error:
        raise result.error
    return result.rows


def raise_if(result) -> None:  # pragma: no cover - helper kept for symmetry
    if result.error:
        raise DatabaseError(result.error.engine, result.error.engine_message)
