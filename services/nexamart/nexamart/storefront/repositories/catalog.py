"""Secure catalogue queries: listings, product pages, reviews, availability, comparison, search, price list, help."""
from __future__ import annotations

from decimal import Decimal, InvalidOperation

from ...db.engines import Database

PRODUCT_COLS = ("p.id, p.sku, p.slug, p.name, p.brand, p.price, p.compare_at_price, p.rating_avg, p.rating_count, "
                "p.image_hue, p.image_variant, p.short_description, c.name AS category_name, c.slug AS category_slug")
FROM_PRODUCTS = "FROM products p JOIN categories c ON c.id = p.category_id"

SORTS = {
    "featured": ("Featured", "p.rating_count DESC, p.id ASC"),
    "price_asc": ("Price: low to high", "p.price ASC, p.id ASC"),
    "price_desc": ("Price: high to low", "p.price DESC, p.id ASC"),
    "rating": ("Customer rating", "p.rating_avg DESC, p.rating_count DESC, p.id ASC"),
    "newest": ("Newest", "p.created_at DESC, p.id ASC"),
    "name": ("Name", "p.name ASC, p.id ASC"),
}


def categories(db: Database) -> list[dict]:
    return db.query(
        "SELECT c.id, c.slug, c.name, c.description, "
        "(SELECT COUNT(*) FROM products p WHERE p.category_id = c.id AND p.is_released = 1) AS product_count "
        "FROM categories c WHERE c.is_public = 1 ORDER BY c.sort_order")


def category(db: Database, slug: str) -> dict | None:
    return db.one("SELECT id, slug, name, description FROM categories WHERE slug = %s AND is_public = 1", (slug,))


def brands(db: Database, category_slug: str | None = None) -> list[str]:
    if category_slug:
        rows = db.query(f"SELECT DISTINCT p.brand {FROM_PRODUCTS} WHERE p.is_released = 1 AND c.slug = %s ORDER BY p.brand",
                        (category_slug,))
    else:
        rows = db.query("SELECT DISTINCT brand FROM products WHERE is_released = 1 ORDER BY brand")
    return [r["brand"] for r in rows]


def _dec(value) -> Decimal | None:
    try:
        return Decimal(str(value)) if value not in (None, "") else None
    except InvalidOperation:
        return None


def list_products(db: Database, category: str | None = None, brands: list[str] | None = None,
                  min_price=None, max_price=None, min_rating=None, sort: str = "featured",
                  page: int = 1, per_page: int = 24) -> tuple[list[dict], int]:
    where, params = ["p.is_released = 1", "c.is_public = 1"], []
    if category:
        where.append("c.slug = %s")
        params.append(category)
    if brands:
        where.append(f"p.brand IN ({', '.join(['%s'] * len(brands))})")
        params.extend(brands)
    lo, hi, rating = _dec(min_price), _dec(max_price), _dec(min_rating)
    if lo is not None:
        where.append("p.price >= %s")
        params.append(lo)
    if hi is not None:
        where.append("p.price <= %s")
        params.append(hi)
    if rating is not None:
        where.append("p.rating_avg >= %s")
        params.append(rating)
    clause = " AND ".join(where)
    total = int(db.scalar(f"SELECT COUNT(*) AS n {FROM_PRODUCTS} WHERE {clause}", params) or 0)
    order = SORTS.get(sort, SORTS["featured"])[1]
    offset = max(0, (max(1, page) - 1) * per_page)
    rows = db.query(f"SELECT {PRODUCT_COLS} {FROM_PRODUCTS} WHERE {clause} ORDER BY {order} {db.limit(per_page, offset)}",
                    params)
    return rows, total


def featured(db: Database, limit: int = 8) -> list[dict]:
    return db.query(f"SELECT {PRODUCT_COLS} {FROM_PRODUCTS} WHERE p.is_released = 1 AND c.is_public = 1 "
                    f"ORDER BY p.rating_count DESC, p.id ASC {db.limit(limit)}")


def deals(db: Database, limit: int = 4) -> list[dict]:
    return db.query(f"SELECT {PRODUCT_COLS} {FROM_PRODUCTS} WHERE p.is_released = 1 AND p.compare_at_price IS NOT NULL "
                    f"ORDER BY p.compare_at_price - p.price DESC, p.id ASC {db.limit(limit)}")


def product(db: Database, product_id: int) -> dict | None:
    return db.one(f"SELECT {PRODUCT_COLS}, p.description, p.trade_price, p.release_date {FROM_PRODUCTS} "
                  "WHERE p.id = %s AND p.is_released = 1", (int(product_id),))


def related(db: Database, product: dict, limit: int = 4) -> list[dict]:
    return db.query(f"SELECT {PRODUCT_COLS} {FROM_PRODUCTS} WHERE p.is_released = 1 AND c.slug = %s AND p.id <> %s "
                    f"ORDER BY p.rating_count DESC, p.id ASC {db.limit(limit)}",
                    (product.get("category_slug"), int(product["id"])))


def regions(db: Database) -> list[dict]:
    return db.query("SELECT id, name FROM regions ORDER BY id")


def availability(db: Database, product_id: int, region_id) -> list[dict]:
    try:
        region = int(region_id)
    except (TypeError, ValueError):
        return []
    return db.query(
        "SELECT s.name AS store_name, s.city, s.kind, i.quantity FROM inventory i JOIN stores s ON s.id = i.store_id "
        "WHERE i.product_id = %s AND s.region_id = %s AND s.is_public = 1 ORDER BY s.name", (int(product_id), region))


def reviews(db: Database, product_id: int, rating=None, limit: int = 30) -> list[dict]:
    params: list = [int(product_id)]
    extra = ""
    if rating not in (None, ""):
        try:
            params.append(int(rating))
            extra = " AND r.rating = %s"
        except (TypeError, ValueError):
            return []
    return db.query(
        "SELECT r.author_name, r.title, r.body, r.rating, r.created_at FROM product_reviews r "
        f"WHERE r.product_id = %s AND r.is_published = 1{extra} ORDER BY r.created_at DESC {db.limit(limit)}", params)


def rating_breakdown(db: Database, product_id: int) -> dict[int, int]:
    rows = db.query("SELECT rating, COUNT(*) AS n FROM product_reviews WHERE product_id = %s AND is_published = 1 "
                    "GROUP BY rating", (int(product_id),))
    out = {i: 0 for i in range(1, 6)}
    for r in rows:
        out[int(r["rating"])] = int(r["n"])
    return out


def parse_ids(raw: str, limit: int = 4) -> list[int]:
    out = []
    for part in (raw or "").split(","):
        part = part.strip()
        if part.isdigit():
            out.append(int(part))
    return out[:limit]


def compare(db: Database, ids_raw: str) -> list[dict]:
    ids = parse_ids(ids_raw)
    if not ids:
        return []
    ph = ", ".join(["%s"] * len(ids))
    return db.query(f"SELECT p.id, p.name, p.brand, p.price, p.rating_avg, c.name AS category {FROM_PRODUCTS} "
                    f"WHERE p.is_released = 1 AND p.id IN ({ph}) ORDER BY p.price", ids)


def search(db: Database, q: str, limit: int = 48) -> list[dict]:
    like = f"%{(q or '').lower()}%"
    return db.query(
        "SELECT p.id, p.name, p.brand, p.price, p.compare_at_price, p.rating_avg, p.rating_count, p.image_hue, "
        "p.image_variant, p.sku FROM products p WHERE p.is_released = 1 AND (LOWER(p.name) LIKE %s OR LOWER(p.brand) LIKE %s) "
        f"ORDER BY p.rating_count DESC, p.id ASC {db.limit(limit)}", (like, like))


def price_list(db: Database, category_slug: str) -> list[dict]:
    return db.query(
        "SELECT p.id AS product_id, p.sku, p.price AS unit_price, p.trade_price, "
        "(SELECT COALESCE(SUM(i.quantity), 0) FROM inventory i WHERE i.product_id = p.id) AS available "
        f"{FROM_PRODUCTS} WHERE c.slug = %s AND p.is_released = 1 ORDER BY p.sku", (category_slug,))


def help_search(db: Database, q: str) -> list[dict]:
    like = f"%{(q or '').lower()}%"
    return db.query("SELECT slug, title, category, summary FROM help_articles WHERE is_published = 1 "
                    "AND (LOWER(title) LIKE %s OR LOWER(summary) LIKE %s) ORDER BY views DESC", (like, like))


def help_popular(db: Database, limit: int = 8) -> list[dict]:
    return db.query(f"SELECT slug, title, category, summary FROM help_articles WHERE is_published = 1 "
                    f"ORDER BY views DESC, id ASC {db.limit(limit)}")


def help_categories(db: Database) -> list[dict]:
    return db.query("SELECT category, COUNT(*) AS n FROM help_articles WHERE is_published = 1 GROUP BY category ORDER BY category")


def help_article(db: Database, slug: str) -> dict | None:
    return db.one("SELECT slug, title, category, summary, body, updated_at FROM help_articles "
                  "WHERE slug = %s AND is_published = 1", (slug,))
