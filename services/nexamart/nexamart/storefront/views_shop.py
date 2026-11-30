"""Storefront pages: home, catalogue, product, search, price list, basket, checkout, order tracking, media."""
from __future__ import annotations

import csv
import io
from decimal import Decimal

from flask import Blueprint, Response, abort, flash, g, redirect, render_template, request, session, url_for

from ..db.engines import DatabaseError
from ..labs import runtime
from . import media
from .helpers import Pager, login_required, page_arg
from .repositories import accounts as accounts_repo
from .repositories import catalog as repo
from .repositories import engagement as engagement_repo
from .repositories import orders as orders_repo

bp = Blueprint("shop", __name__)


@bp.get("/")
def home():
    db = g.ctx.db
    return render_template("home.html", featured=repo.featured(db, 8), deals=repo.deals(db, 4),
                           categories=repo.categories(db))


@bp.get("/products")
def products():
    ctx = g.ctx
    category_slug = request.args.get("category", "").strip()
    sort = request.args.get("sort", "featured")
    if sort not in repo.SORTS:
        sort = "featured"
    brands = request.args.getlist("brand")
    min_price, max_price = request.args.get("min_price", ""), request.args.get("max_price", "")
    min_rating = request.args.get("rating", "")
    page = page_arg()
    category = repo.category(ctx.db, category_slug) if category_slug else None
    fn = ctx.vuln("catalog.category_filter") if category_slug else None
    pager = None
    if fn:
        rows = fn(ctx, category_slug, repo.SORTS[sort][1])
        if brands:
            rows = [r for r in rows if r.get("brand") in brands]
    else:
        if category_slug and category is None:
            abort(404)
        rows, total = repo.list_products(ctx.db, category_slug or None, brands, min_price, max_price, min_rating, sort, page, 24)
        pager = Pager(page, 24, total)
    return render_template("products/list.html", products=rows, pager=pager, category=category,
                           category_slug=category_slug, brands=repo.brands(ctx.db, category_slug or None),
                           selected_brands=brands, sort=sort, sorts=repo.SORTS, min_price=min_price,
                           max_price=max_price, rating=min_rating)


@bp.get("/products/compare")
def compare():
    ctx = g.ctx
    ids = request.args.get("ids", "")
    fn = ctx.vuln("catalog.compare")
    rows = fn(ctx, ids) if fn else repo.compare(ctx.db, ids)
    return render_template("products/compare.html", rows=rows, ids=ids)


@bp.get("/products/<product_ref>")
def product(product_ref: str):
    ctx = g.ctx
    fn = ctx.vuln("product.detail")
    if fn:
        item = fn(ctx, product_ref)
    else:
        if not product_ref.isdigit():
            abort(404)
        item = repo.product(ctx.db, int(product_ref))
    if not item:
        abort(404)
    try:
        pid = int(item["id"])
    except (TypeError, ValueError):
        abort(404)
    return render_template("products/detail.html", p=item, reviews=repo.reviews(ctx.db, pid, None, 6),
                           breakdown=repo.rating_breakdown(ctx.db, pid), regions=repo.regions(ctx.db),
                           related=repo.related(ctx.db, item, 4))


@bp.get("/products/<int:product_id>/availability")
def availability(product_id: int):
    ctx = g.ctx
    region = request.args.get("region", "")
    fn = ctx.vuln("inventory.availability")
    rows = fn(ctx, product_id, region) if fn else repo.availability(ctx.db, product_id, region)
    return render_template("partials/availability.html", rows=rows)


@bp.get("/products/<int:product_id>/reviews")
def reviews(product_id: int):
    ctx = g.ctx
    rating = request.args.get("rating", "")
    fn = ctx.vuln("reviews.filter") if rating != "" else None
    rows = fn(ctx, product_id, rating) if fn else repo.reviews(ctx.db, product_id, rating or None)
    if request.headers.get("X-Requested-With") == "fetch":
        return render_template("partials/reviews.html", reviews=rows)
    item = repo.product(ctx.db, product_id)
    if not item:
        abort(404)
    return render_template("products/reviews_page.html", p=item, reviews=rows, rating=rating)


@bp.post("/products/<int:product_id>/notify")
def notify(product_id: int):
    ctx = g.ctx
    email = request.form.get("email", "").strip()
    if not email:
        flash("Enter an e-mail address to be notified.", "error")
        return redirect(url_for("shop.product", product_ref=product_id))
    fn = ctx.vuln("alerts.back_in_stock")
    try:
        exists = fn(ctx, product_id, email) if fn else engagement_repo.alert_exists(ctx.db, product_id, email)
        if not exists and "@" in email and len(email) <= 160:
            engagement_repo.add_alert(ctx.db, product_id, email)
    except DatabaseError:
        pass
    flash("Thanks! We'll e-mail you as soon as new stock arrives.", "success")
    return redirect(url_for("shop.product", product_ref=product_id) + "#notify")


@bp.get("/search")
def search():
    ctx = g.ctx
    q = request.args.get("q", "").strip()
    rows = []
    if q:
        fn = ctx.vuln("search.products")
        rows = fn(ctx, q) if fn else repo.search(ctx.db, q)
    return render_template("search.html", q=q, results=rows)


@bp.post("/search/save")
@login_required
def save_search():
    q = request.form.get("q", "").strip()
    if not q:
        return redirect(url_for("shop.search"))
    engagement_repo.save_search(g.ctx.db, g.user["id"], request.form.get("name", "").strip() or q, q)
    flash("Search saved. We'll show new arrivals that match it on your account dashboard.", "success")
    return redirect(url_for("account.dashboard") + "#saved")


@bp.get("/catalog/price-list")
def price_list():
    ctx = g.ctx
    slug = request.args.get("category", "").strip()
    rows = []
    if slug:
        fn = ctx.vuln("catalog.price_list")
        raw = fn(ctx, slug) if fn else repo.price_list(ctx.db, slug)
        rows = [_price_row(r) for r in raw]
    if request.args.get("format") == "csv" and slug:
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["item", "sku", "list_price", "trade_price", "available"])
        for r in rows:
            w.writerow([r["product_id"], r["sku"], r["unit_price"], r["trade_price"], r["available"]])
        return Response(buf.getvalue(), mimetype="text/csv",
                        headers={"Content-Disposition": f'attachment; filename="nexamart-trade-{slug[:40]}.csv"'})
    return render_template("price_list.html", rows=rows, slug=slug, categories=repo.categories(ctx.db))


def _price_row(r: dict) -> dict:
    """Typed formatting of a price-list row. Text in a numeric column fails here, as in any typed export."""
    def num(v, kind):
        if v is None:
            return None
        return int(v) if kind == "int" else Decimal(str(v)).quantize(Decimal("0.01"))

    return {"product_id": num(r.get("product_id"), "int"), "sku": r.get("sku"),
            "unit_price": num(r.get("unit_price"), "dec"), "trade_price": num(r.get("trade_price"), "dec"),
            "available": num(r.get("available"), "int")}


# ---------------------------------------------------------------------- basket and checkout
def _cart() -> dict:
    return {str(k): int(v) for k, v in (session.get("cart") or {}).items()}


def _lines() -> list[dict]:
    cart = _cart()
    found = orders_repo.cart_products(g.ctx.db, [int(k) for k in cart])
    lines = []
    for k, qty in cart.items():
        p = found.get(int(k))
        if p and qty > 0:
            lines.append({**p, "id": int(p["id"]), "qty": qty, "line_total": orders_repo.money(p["price"]) * qty})
    return lines


def _coupon() -> dict | None:
    cid = session.get("coupon_id")
    return orders_repo.coupon_by_id(g.ctx.db, cid) if cid else None


@bp.get("/cart")
def cart():
    lines = _lines()
    coupon = _coupon()
    return render_template("cart.html", lines=lines, coupon=coupon, totals=orders_repo.totals(lines, coupon))


@bp.post("/cart/add")
def cart_add():
    try:
        pid, qty = int(request.form.get("product_id", 0)), max(1, min(10, int(request.form.get("qty", 1))))
    except ValueError:
        abort(400)
    if not repo.product(g.ctx.db, pid):
        abort(404)
    c = _cart()
    c[str(pid)] = min(10, c.get(str(pid), 0) + qty)
    session["cart"] = c
    flash("Added to your basket.", "success")
    return redirect(request.form.get("next") or url_for("shop.cart"))


@bp.post("/cart/update")
def cart_update():
    c = _cart()
    for key in list(c):
        try:
            qty = int(request.form.get(f"qty_{key}", c[key]))
        except ValueError:
            continue
        if qty <= 0:
            c.pop(key)
        else:
            c[key] = min(10, qty)
    session["cart"] = c
    return redirect(url_for("shop.cart"))


@bp.post("/cart/coupon")
def cart_coupon():
    ctx = g.ctx
    code = request.form.get("code", "").strip()
    if not code:
        return redirect(url_for("shop.cart"))
    fn = ctx.vuln("checkout.coupon_lookup")
    coupon = fn(ctx, code) if fn else orders_repo.coupon_lookup(ctx.db, code)
    if coupon:
        session["coupon_id"] = int(coupon["id"])
        flash(f"Promo code {coupon['code']} applied: {coupon['description']}.", "success")
    else:
        session.pop("coupon_id", None)
        flash("That promo code isn't valid or has expired.", "error")
    return redirect(url_for("shop.cart"))


@bp.post("/cart/coupon/remove")
def cart_coupon_remove():
    session.pop("coupon_id", None)
    return redirect(url_for("shop.cart"))


@bp.route("/checkout", methods=["GET", "POST"])
@login_required
def checkout():
    db = g.ctx.db
    lines = _lines()
    if not lines:
        flash("Your basket is empty.", "info")
        return redirect(url_for("shop.cart"))
    coupon = _coupon()
    address = accounts_repo.default_address(db, g.user["id"]) or {}
    shipping = request.form.get("shipping", request.args.get("shipping", "standard"))
    if shipping not in orders_repo.SHIPPING:
        shipping = "standard"
    if request.method == "POST":
        addr = {k: request.form.get(k, "").strip() for k in ("recipient", "line1", "line2", "city", "region", "postal_code", "phone")}
        missing = [k for k in ("recipient", "line1", "city", "region", "postal_code") if not addr[k]]
        if missing:
            flash("Please complete your delivery address.", "error")
            return render_template("checkout.html", lines=lines, coupon=coupon, address=addr, shipping=shipping,
                                   totals=orders_repo.totals(lines, coupon, shipping), options=orders_repo.SHIPPING)
        accounts_repo.save_address(db, g.user["id"], addr)
        payment = {"invoice": "Business invoice", "nexapay": "NexaPay balance", "cod": "Pay on delivery"}.get(
            request.form.get("payment", "nexapay"), "NexaPay balance")
        number = orders_repo.place_order(db, g.user, lines, coupon, addr, shipping, payment)
        runtime.on_order(g.ctx.run, number, coupon)
        session.pop("cart", None)
        session.pop("coupon_id", None)
        return redirect(url_for("shop.order_complete", order_number=number))
    return render_template("checkout.html", lines=lines, coupon=coupon, address=address, shipping=shipping,
                           totals=orders_repo.totals(lines, coupon, shipping), options=orders_repo.SHIPPING)


@bp.get("/checkout/complete/<order_number>")
@login_required
def order_complete(order_number: str):
    order, items = orders_repo.detail(g.ctx.db, g.user["id"], order_number)
    if not order:
        abort(404)
    return render_template("order_complete.html", order=order, items=items)


@bp.get("/orders/track")
def track():
    ctx = g.ctx
    number, email = request.args.get("order_number", ""), request.args.get("email", "")
    rows, searched = [], bool(number or email)
    if searched:
        fn = ctx.vuln("orders.guest_tracking")
        rows = fn(ctx, number, email) if fn else orders_repo.track(ctx.db, number, email)
    return render_template("track.html", rows=rows, searched=searched, order_number=number, email=email)


# ---------------------------------------------------------------------- media
@bp.get("/media/art/<int:variant>/<int:hue>.svg")
def art(variant: int, hue: int):
    return Response(media.product_svg(variant, hue), mimetype="image/svg+xml",
                    headers={"Cache-Control": "public, max-age=86400"})


@bp.get("/media/category/<slug>.svg")
def category_art(slug: str):
    return Response(media.category_svg(slug[:40]), mimetype="image/svg+xml",
                    headers={"Cache-Control": "public, max-age=86400"})
