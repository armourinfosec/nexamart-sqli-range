"""The GraphQL backend of NexaMart Next, the new web client (beta): ``/graphql`` on the shop's port.

POST ``application/json`` (``{"query", "variables", "operationName"}``) or GET with the same in the query string
(queries only). The shop sign-in (session cookie) identifies the customer for ``me`` and mutations. Introspection is
on, except while a lab instance whose scenario has it switched off is bound (GQL-07); field suggestions stay on.

Each lab feature dispatches through ``ctx.vuln(<feature>)``; otherwise the parameterised query in
``repositories/api.py`` runs.
"""
from __future__ import annotations

import json
import logging
import re
import secrets
import threading
import time
from collections import deque
from datetime import date, datetime
from functools import wraps

from flask import Blueprint, g, jsonify, request, session
from graphql import (GraphQLError, NoSchemaIntrospectionCustomRule, OperationDefinitionNode, OperationType,
                     StringValueNode, build_schema, execute, parse, specified_rules, validate)
from graphql.language import FieldNode, visit, Visitor
from graphql.utilities import value_from_ast_untyped

from ...db.engines import DatabaseError
from ..repositories import accounts as accounts_repo
from ..repositories import api as repo
from ..repositories import catalog as catalog_repo
from ..repositories.accounts import now
from . import plain

bp = Blueprint("graphql", __name__)
log = logging.getLogger("nexamart.graphql")

SDL = '''
"An ISO-8601 date-time, such as 2024-05-01T00:00:00."
scalar DateTime
"Any JSON value."
scalar JSON

type Query {
  "Released products, optionally of one category."
  products(category: String, first: Int = 24): [Product!]!
  product(sku: String!): Product
  categories: [Category!]!
  category(slug: String!): Category
  "Discounted products for the home-page deals widget (tag = a category slug)."
  deals(tag: String!): [Deal!]!
  "Search the catalogue. filter: {brand: name or {like: pattern}, maxPrice: number}."
  productSearch(filter: JSON!): [Product!]!
  "Is a username free? Used by the sign-up form."
  usernameAvailable(username: String!): Boolean!
  "A public promotion by code."
  promotion(code: String!): Promotion
  "Stock held in a distribution centre (operations)."
  stockAudit(warehouse: String!): [StockAuditLine!]!
  "The signed-in customer."
  me: Customer
}

type Mutation {
  "Change the signed-in customer's name or phone."
  updateProfile(input: ProfileInput!): Customer
  "Apply a promotion to the shop basket."
  applyPromotion(code: String!): Promotion
}

input ProfileInput {
  firstName: String
  lastName: String
  phone: String
}

type Customer {
  id: Int!
  username: String!
  firstName: String
  lastName: String
  email: String
  "Orders, newest first, optionally only those placed at or after a time."
  orders(placedAfter: DateTime): [Order!]!
  "Deliveries addressed to the customer's name."
  deliveries: [Delivery!]!
}

type Order { orderNumber: String, status: String, placedAt: DateTime, total: Float }
type Delivery { orderNumber: String, shipName: String, city: String, status: String }
type Category {
  slug: String!
  name: String!
  "Released products of the category, optionally of one brand."
  products(brand: String): [Product!]!
}
type Product { id: Int, sku: String, name: String, brand: String, price: Float }
type Deal { sku: String, name: String, price: Float }
type Promotion { code: String, description: String, discountType: String, discountValue: Float }
type StockAuditLine { warehouse: String, sku: String, quantity: Int }
'''

USERNAME_CHECKS_PER_MINUTE = 10
STAFF_ROLES = ("admin", "analyst", "support")  # the back office's staff roles
_limits: dict[str, deque] = {}
_limits_lock = threading.Lock()
DATE_PREFIX = re.compile(r"\d{4}-\d{2}-\d{2}")


class Context:
    def __init__(self):
        self.ctx = g.ctx
        self.user = g.user


# ---------------------------------------------------------------------- helpers
def resolver(fn):
    """Database errors become GraphQL errors; the engine's message only where the bound lab shows errors."""
    @wraps(fn)
    def wrapper(parent, info, **kwargs):
        try:
            return fn(parent, info, **kwargs)
        except GraphQLError:
            raise
        except DatabaseError as err:
            ref = secrets.token_hex(4).upper()
            log.warning("GraphQL database error %s in %s: %s", ref, info.field_name, err.engine_message)
            detail = f": {err.engine_message}" if info.context.ctx.verbose_errors else ""
            raise GraphQLError(f"Internal error (reference {ref}){detail}") from None
    return wrapper


def _signed_in(info):
    if info.context.user is None:
        raise GraphQLError("Sign in to NexaMart first.", extensions={"code": "UNAUTHENTICATED"})
    return info.context.user


def _product(r: dict) -> dict:
    return {"id": r.get("id"), "sku": r.get("sku"), "name": r.get("name"), "brand": r.get("brand"),
            "price": plain(r.get("price"))}


def _promotion(row: dict | None) -> dict | None:
    if not row:
        return None
    return {"code": row.get("code"), "description": row.get("description"), "discountType": row.get("discount_type"),
            "discountValue": plain(row.get("discount_value"))}


# ---------------------------------------------------------------------- scalars
def _datetime_value(value):
    if isinstance(value, str) and DATE_PREFIX.match(value):
        return value
    raise GraphQLError(f"DateTime cannot represent {value!r}: expected an ISO-8601 date-time such as 2024-05-01T00:00:00.")


def _datetime_literal(node, _variables=None):
    if isinstance(node, StringValueNode):
        return _datetime_value(node.value)
    raise GraphQLError("DateTime must be a string.")


def _datetime_out(value):
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    return str(value)


# ---------------------------------------------------------------------- Query resolvers
@resolver
def r_products(_, info, category=None, first=24):
    rows, _total = catalog_repo.list_products(info.context.ctx.db, category=category, per_page=max(1, min(int(first), 50)))
    return [_product(r) for r in rows]


@resolver
def r_product(_, info, sku):
    rows = repo.products_by_skus(info.context.ctx.db, [sku])
    return _product(rows[0]) if rows else None


@resolver
def r_categories(_, info):
    return [{"id": c["id"], "slug": c["slug"], "name": c["name"]} for c in catalog_repo.categories(info.context.ctx.db)]


@resolver
def r_category(_, info, slug):
    row = repo.category_by_slug(info.context.ctx.db, slug)
    return dict(row) if row else None


@resolver
def r_category_products(parent, info, brand=None):
    ctx = info.context.ctx
    fn = ctx.vuln("graphql.category_products")
    rows = fn(ctx, parent["id"], brand) if fn and brand is not None else repo.category_products(ctx.db, parent["id"], brand)
    return [_product(r) for r in rows]


@resolver
def r_deals(_, info, tag):
    ctx = info.context.ctx
    fn = ctx.vuln("graphql.deals")
    rows = fn(ctx, tag) if fn else repo.deals(ctx.db, tag)
    return [{"sku": r.get("sku"), "name": r.get("name"), "price": plain(r.get("price"))} for r in rows]


@resolver
def r_product_search(_, info, filter):  # noqa: A002 (the GraphQL argument's name)
    if not isinstance(filter, dict):
        raise GraphQLError('filter must be an object such as {"brand": "Aurevo", "maxPrice": 300}.')
    brand, max_price = filter.get("brand"), filter.get("maxPrice")
    if max_price is not None and (isinstance(max_price, bool) or not isinstance(max_price, (int, float))):
        raise GraphQLError("filter.maxPrice must be a number.")
    ctx = info.context.ctx
    fn = ctx.vuln("graphql.product_search")
    rows = fn(ctx, brand, max_price) if fn else repo.filtered_product_search(ctx.db, brand, max_price)
    return [_product(r) for r in rows]


@resolver
def r_username_available(_, info, username):
    ctx = info.context.ctx
    fn = ctx.vuln("graphql.username_available")
    return not (fn(ctx, username) if fn else repo.username_taken(ctx.db, username))


def _promotion_lookup(info, code):
    ctx = info.context.ctx
    fn = ctx.vuln("graphql.promotion")
    return fn(ctx, code) if fn else repo.promotion(ctx.db, code)


@resolver
def r_promotion(_, info, code):
    return _promotion(_promotion_lookup(info, code))


@resolver
def r_stock_audit(_, info, warehouse):
    ctx = info.context.ctx
    fn = ctx.vuln("graphql.stock_audit")
    if fn:  # the vulnerable build has no check of its own: the field was only hidden (GQL-07)
        rows = fn(ctx, warehouse)
    else:
        if _signed_in(info).get("role") not in STAFF_ROLES:
            raise GraphQLError("stockAudit is for NexaMart staff.", extensions={"code": "FORBIDDEN"})
        rows = repo.stock_audit(ctx.db, warehouse)
    return [{"warehouse": r.get("warehouse"), "sku": r.get("sku"), "quantity": r.get("quantity")} for r in rows]


@resolver
def r_me(_, info):
    user = info.context.user
    return dict(user) if user else None


# ---------------------------------------------------------------------- Customer resolvers
@resolver
def r_customer_orders(parent, info, placedAfter=None):  # noqa: N803 (GraphQL argument name)
    ctx = info.context.ctx
    fn = ctx.vuln("graphql.orders_since")
    if fn and placedAfter is not None:
        rows = fn(ctx, parent["id"], placedAfter)
    else:
        since = None
        if placedAfter is not None:
            try:
                since = datetime.fromisoformat(placedAfter.replace("Z", "+00:00")).replace(tzinfo=None)
            except ValueError:
                raise GraphQLError(f"placedAfter is not a valid DateTime: {placedAfter!r}.") from None
        rows = repo.orders_since(ctx.db, parent["id"], since)
    return [{"orderNumber": r.get("order_number"), "status": r.get("status"), "placedAt": r.get("placed_at"),
             "total": plain(r.get("grand_total"))} for r in rows]


@resolver
def r_customer_deliveries(parent, info):
    ctx = info.context.ctx
    fn = ctx.vuln("graphql.deliveries")
    first, last = parent.get("first_name") or "", parent.get("last_name") or ""
    rows = fn(ctx, first, last) if fn else repo.deliveries(ctx.db, parent["id"], first, last)
    return [{"orderNumber": r.get("order_number"), "shipName": r.get("ship_name"), "city": r.get("ship_city"),
             "status": r.get("status")} for r in rows]


# ---------------------------------------------------------------------- Mutation resolvers
@resolver
def r_update_profile(_, info, input):  # noqa: A002 (the GraphQL argument's name)
    user = _signed_in(info)
    values = {}
    for key, limit in (("firstName", 60), ("lastName", 60), ("phone", 32)):
        value = input.get(key)
        if value is None:
            continue
        value = str(value).strip()
        if not 1 <= len(value) <= limit:
            raise GraphQLError(f"input.{key} must be 1 to {limit} characters.")
        values[key] = value
    db = info.context.ctx.db
    repo.update_profile(db, user["id"], values, now())
    fresh = accounts_repo.get_user(db, user["id"])
    info.context.user = fresh
    return dict(fresh)


@resolver
def r_apply_promotion(_, info, code):
    row = _promotion_lookup(info, code)
    if row:
        session["coupon_id"] = int(row["id"])
    return _promotion(row)


def _build():
    schema = build_schema(SDL)
    q, m = schema.query_type.fields, schema.mutation_type.fields
    for name, fn in (("products", r_products), ("product", r_product), ("categories", r_categories),
                     ("category", r_category), ("deals", r_deals), ("productSearch", r_product_search),
                     ("usernameAvailable", r_username_available), ("promotion", r_promotion),
                     ("stockAudit", r_stock_audit), ("me", r_me)):
        q[name].resolve = fn
    m["updateProfile"].resolve = r_update_profile
    m["applyPromotion"].resolve = r_apply_promotion
    schema.get_type("Category").fields["products"].resolve = r_category_products
    customer = schema.get_type("Customer").fields
    customer["orders"].resolve = r_customer_orders
    customer["deliveries"].resolve = r_customer_deliveries
    for name, key in (("firstName", "first_name"), ("lastName", "last_name")):
        customer[name].resolve = (lambda k: (lambda parent, _info: parent.get(k)))(key)
    dt = schema.get_type("DateTime")
    dt.serialize, dt.parse_value, dt.parse_literal = _datetime_out, _datetime_value, _datetime_literal
    js = schema.get_type("JSON")
    js.serialize, js.parse_value = (lambda v: v), (lambda v: v)
    js.parse_literal = lambda node, variables=None: value_from_ast_untyped(node, variables)
    return schema


SCHEMA = _build()


# ---------------------------------------------------------------------- HTTP
def _answer(payload: dict, status: int = 200):
    resp = jsonify(payload)
    resp.status_code = status
    return resp


def _errors(message: str, status: int):
    return _answer({"errors": [{"message": message}]}, status)


def _introspection_off() -> bool:
    run = g.ctx.run
    return bool(run and run.lab.feature == "graphql.stock_audit")  # this lab's scenario: introspection switched off


def _username_checks(document) -> bool:
    found = []

    class Finder(Visitor):
        def enter_field(self, node: FieldNode, *_):
            if node.name.value == "usernameAvailable":
                found.append(node)

    visit(document, Finder())
    return bool(found)


def _rate_limited() -> bool:
    """Ten requests a minute that check usernames, per browser session. Counted per HTTP request."""
    key = f"{g.ctx.lab_id}:{session.get('csrf', '')}:{request.remote_addr}"
    stamp = time.monotonic()
    with _limits_lock:
        hits = _limits.setdefault(key, deque())
        while hits and stamp - hits[0] > 60:
            hits.popleft()
        if len(hits) >= USERNAME_CHECKS_PER_MINUTE:
            return True
        hits.append(stamp)
        if len(_limits) > 5000:
            _limits.clear()
    return False


@bp.route("/graphql", methods=["GET", "POST"])
def endpoint():
    if request.method == "GET":
        query = request.args.get("query")
        try:
            variables = json.loads(request.args["variables"]) if request.args.get("variables") else None
        except ValueError:
            return _errors("variables must be JSON.", 400)
        operation_name = request.args.get("operationName") or None
    else:
        if not request.is_json:
            return _errors("Send application/json.", 415)
        body = request.get_json(silent=True)
        if not isinstance(body, dict):
            return _errors("The body must be a JSON object.", 400)
        query, variables, operation_name = body.get("query"), body.get("variables"), body.get("operationName")
    if not isinstance(query, str) or not query.strip():
        return _errors("Send a GraphQL query.", 400)
    if variables is not None and not isinstance(variables, dict):
        return _errors("variables must be a JSON object.", 400)
    try:
        document = parse(query)
    except GraphQLError as err:
        return _answer({"errors": [err.formatted]}, 400)
    rules = list(specified_rules) + ([NoSchemaIntrospectionCustomRule] if _introspection_off() else [])
    problems = validate(SCHEMA, document, rules)
    if problems:
        return _answer({"errors": [e.formatted for e in problems]}, 400)
    if request.method == "GET":
        ops = [d for d in document.definitions if isinstance(d, OperationDefinitionNode)
               and (operation_name is None or (d.name and d.name.value == operation_name))]
        if any(op.operation != OperationType.QUERY for op in ops):
            return _errors("Mutations need POST.", 405)
    if _username_checks(document) and _rate_limited():
        return _errors("Too many username checks. Try again in a minute.", 429)
    result = execute(SCHEMA, document, context_value=Context(), variable_values=variables,
                     operation_name=operation_name)
    return _answer(result.formatted)
