"""Back office: dashboard, products, inventory, coupons, orders, customers, tickets, reports, audit log.

All back-office queries are the secure implementations.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation

from flask import Blueprint, abort, flash, g, redirect, render_template, request, url_for

from .helpers import Pager, client_ip, page_arg, roles_required
from .repositories import admin as repo

bp = Blueprint("admin", __name__, url_prefix="/admin")
STAFF = ("admin", "analyst", "support")


@bp.get("")
@roles_required(*STAFF)
def dashboard():
    if g.user["role"] == "analyst":
        return redirect(url_for("admin.reports"))
    if g.user["role"] == "support":
        return redirect(url_for("admin.tickets"))
    return render_template("admin/dashboard.html", d=repo.dashboard(g.ctx.db), section="dashboard")


@bp.get("/products")
@roles_required("admin")
def products():
    q, page = request.args.get("q", "").strip(), page_arg()
    rows, total = repo.products(g.ctx.db, q, page)
    return render_template("admin/products.html", rows=rows, pager=Pager(page, 25, total), q=q, section="products")


@bp.route("/products/<int:pid>", methods=["GET", "POST"])
@roles_required("admin")
def product_edit(pid: int):
    db = g.ctx.db
    p = repo.product(db, pid)
    if not p:
        abort(404)
    if request.method == "POST":
        try:
            price = Decimal(request.form.get("price", "")).quantize(Decimal("0.01"))
            compare_raw = request.form.get("compare_at_price", "").strip()
            compare = Decimal(compare_raw).quantize(Decimal("0.01")) if compare_raw else None
        except InvalidOperation:
            flash("Enter prices as numbers.", "error")
            return render_template("admin/product_edit.html", p=p, section="products")
        name = request.form.get("name", "").strip()[:160] or p["name"]
        repo.update_product(db, pid, name, price, compare, request.form.get("is_released") == "on")
        repo.log(db, g.user, "product.update", "product", str(pid), client_ip(), f"price {price}")
        flash("Product saved.", "success")
        return redirect(url_for("admin.product_edit", pid=pid))
    return render_template("admin/product_edit.html", p=p, section="products")


@bp.route("/inventory", methods=["GET", "POST"])
@roles_required("admin")
def inventory():
    db = g.ctx.db
    if request.method == "POST":
        try:
            inv_id, qty = int(request.form["inventory_id"]), int(request.form["quantity"])
        except (KeyError, ValueError):
            abort(400)
        repo.adjust_inventory(db, inv_id, max(0, qty))
        repo.log(db, g.user, "inventory.adjust", "inventory", str(inv_id), client_ip(), f"set quantity {qty}")
        flash("Stock level updated.", "success")
        return redirect(request.full_path.rstrip("?"))
    try:
        store = int(request.args.get("store", "") or 0) or None
    except ValueError:
        store = None
    low = request.args.get("low") == "1"
    page = page_arg()
    rows, total = repo.inventory(db, store, low, page)
    return render_template("admin/inventory.html", rows=rows, pager=Pager(page, 40, total), stores=repo.stores(db),
                           store=store, low=low, section="inventory")


@bp.route("/coupons", methods=["GET", "POST"])
@roles_required("admin")
def coupons():
    db = g.ctx.db
    if request.method == "POST":
        if request.form.get("action") == "toggle":
            repo.toggle_coupon(db, int(request.form.get("coupon_id", 0)))
            flash("Coupon updated.", "success")
        else:
            try:
                value = Decimal(request.form.get("value", "0"))
                minimum = Decimal(request.form.get("minimum", "0") or "0")
            except InvalidOperation:
                flash("Enter numeric values.", "error")
                return redirect(url_for("admin.coupons"))
            code = request.form.get("code", "").strip()
            if not code:
                flash("Enter a code.", "error")
                return redirect(url_for("admin.coupons"))
            kind = "percent" if request.form.get("kind") == "percent" else "fixed"
            repo.create_coupon(db, code, request.form.get("description", "").strip(), kind, value, minimum,
                               request.form.get("internal") == "on", g.user["id"])
            repo.log(db, g.user, "coupon.create", "coupon", code[:40], client_ip(), "created via back office")
            flash(f"Coupon {code.upper()} created.", "success")
        return redirect(url_for("admin.coupons"))
    return render_template("admin/coupons.html", rows=repo.coupons(db), section="coupons")


@bp.get("/orders")
@roles_required("admin")
def orders():
    status, page = request.args.get("status", ""), page_arg()
    rows, total = repo.orders(g.ctx.db, status, page)
    return render_template("admin/orders.html", rows=rows, pager=Pager(page, 30, total), status=status, section="orders")


@bp.get("/customers")
@roles_required("admin")
def customers():
    q, page = request.args.get("q", "").strip(), page_arg()
    rows, total = repo.customers(g.ctx.db, q, page)
    return render_template("admin/customers.html", rows=rows, pager=Pager(page, 30, total), q=q, section="customers")


@bp.get("/tickets")
@roles_required("admin", "support")
def tickets():
    status = request.args.get("status", "")
    return render_template("admin/tickets.html", rows=repo.tickets(g.ctx.db, status), status=status, section="tickets")


@bp.get("/reports")
@roles_required("admin", "analyst")
def reports():
    db = g.ctx.db
    today = datetime.now(timezone.utc).replace(tzinfo=None).date()
    date_from = request.args.get("from", (today - timedelta(days=90)).isoformat())
    date_to = request.args.get("to", (today + timedelta(days=1)).isoformat())
    rows = repo.sales_by_category(db, date_from, date_to)
    total = sum((Decimal(str(r["revenue"] or 0)) for r in rows), Decimal("0"))
    return render_template("admin/reports.html", rows=rows, total=total, date_from=date_from, date_to=date_to,
                           monthly=repo.monthly_revenue(db), section="reports")


@bp.get("/audit")
@roles_required("admin")
def audit():
    page = page_arg()
    rows, total = repo.audit(g.ctx.db, page)
    return render_template("admin/audit.html", rows=rows, pager=Pager(page, 40, total), section="audit")
