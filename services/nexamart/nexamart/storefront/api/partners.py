"""The NexaMart Partner API: a second GraphQL API, for affiliates and marketplace partners, at ``/partners/graphql``.

POST ``application/json``: one operation (``{"query", "variables", "operationName", "extensions"}``) or a batch, a JSON
array of up to 20 of them. Partners send their key in ``X-Partner-Key`` (a sandbox key is on the Partner Hub page,
``/partners``); ``analytics`` answers NexaMart analysts signed in to the shop instead. Introspection is on.

Defences, in the vulnerable and the secure build alike: a partner gateway applies ``QUERY_TEXT_RULES`` to the query
text (not to variables), ``referralCodeValid`` allows 3 fields per operation and 5 requests a minute per key,
``createReferralLink`` 20 fields per operation and 10 requests a minute, the ``PartnerID`` scalar checks literals, and
``scheduleFeedExport`` runs only as a persisted query (version 1, by SHA-256 hash; the Partner Hub's script lists them).

Each lab feature dispatches through ``ctx.vuln(<feature>)``; otherwise ``repositories/api_hard.py`` runs.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import re
import secrets
import threading
import time
from collections import Counter, deque
from functools import wraps

from flask import Blueprint, g, jsonify, request, session
from graphql import GraphQLError, StringValueNode, build_schema, execute, parse, specified_rules, validate
from graphql.execution.values import get_directive_values
from graphql.language import FieldNode, Visitor, visit

from ...db.engines import DatabaseError
from ..repositories import api_hard as repo
from ..repositories.accounts import now
from . import plain
from .hard_common import QUERY_TEXT_RULES, matched_rule, run_later

bp = Blueprint("partners_api", __name__)
log = logging.getLogger("nexamart.partners")

SANDBOX_PARTNER_KEY = "nxp_sandbox_5c1e8a73d24f9b06e7a1"
SANDBOX_PARTNER = {"id": "P-100245", "name": "Sandbox Affiliate", "tier": "sandbox", "campaign": "partner-portal"}
BATCH_MAX = 20
REFERRAL_FIELDS_MAX = 3
REFERRAL_REQUESTS_PER_MINUTE = 5
LINK_FIELDS_MAX = 20
LINK_REQUESTS_PER_MINUTE = 10
ANALYST_ROLES = ("analyst", "admin")
PARTNER_ID = re.compile(r"P-[0-9]{6}")
REGION = re.compile(r"(NE|MW|SO|WE|PN)\b")
PRODUCT_PAGE = "/products/"

SDL = '''
"A partner id: P- and six digits, such as P-100245."
scalar PartnerID

"List only what the stores of one region stock. region: NE, MW, SO, WE or PN."
directive @market(region: String!) on FIELD

type Query {
  "Your partner account (the X-Partner-Key header)."
  partner: Partner
  "Released products of a category (a slug such as audio). Add @market(region: …) to the field for one region."
  catalogue(category: String!): [CatalogueItem!]!
  "Products and stores whose name (or city) matches a term of 2 to 60 characters."
  search(term: String!): [SearchResult!]!
  "Is a referral code valid? Used to attribute sign-ups to a partner."
  referralCodeValid(code: String!): Boolean!
  "Is the landing page of one of your referral links still live?"
  referralLinkHealth(slug: String!): Boolean!
  "Audience analytics for NexaMart analysts (shop sign-in)."
  analytics: Analytics
}

type Mutation {
  "Ask for a commission statement; it is e-mailed to the partner when it is ready."
  requestCommissionReport(partnerId: PartnerID!): ReportRequest!
  "Set the campaign and landing page of your tracking links."
  setTrackingTemplate(campaign: String!, landingPath: String!): TrackingTemplate @deprecated(reason: "Use createReferralLink.")
  "Create a referral link to a product page (/products/<id>)."
  createReferralLink(landingPath: String!): ReferralLink!
  "Schedule a product feed export of one brand (persisted query only). Start it with startFeedExport."
  scheduleFeedExport(brand: String!): FeedExport!
  "Start a scheduled feed export; the file is e-mailed when it is ready."
  startFeedExport(id: ID!): FeedExport!
  "Audience analytics for NexaMart analysts (shop sign-in)."
  analytics: AnalyticsMutations
}

type Partner {
  id: String!
  name: String!
  tier: String!
  "Clicks on your tracking links, by landing page."
  clickReport: [ClickLine!]!
  trackingTemplate: TrackingTemplate @deprecated(reason: "Use referral links.")
}

type ClickLine { label: String, clicks: Int }
type TrackingTemplate { campaign: String, landingPath: String }
type CatalogueItem { id: Int, sku: String, name: String, price: Float }
union SearchResult = Product | Store
type Product { sku: String, name: String, brand: String, price: Float }
type Store {
  code: String
  name: String
  city: String
  "Units of a SKU in stock at this store."
  stock(sku: String!): Int
}
type ReportRequest { partnerId: String, status: String }
type ReferralLink { slug: String, landingPath: String }
type FeedExport { id: ID, brand: String, status: String }
type Segment { id: ID, name: String, city: String }

type Analytics {
  "Saved audience segments."
  segments: [Segment!]!
  "How many customers a saved segment holds."
  segmentSize(id: ID!): Int
}

type AnalyticsMutations {
  "Save an audience segment: customers with an address in a city."
  saveSegment(name: String!, city: String!): Segment
}
'''

PERSISTED_TEXTS = {
    "PartnerCatalogue": "query PartnerCatalogue($category: String!) { catalogue(category: $category) { sku name price } }",
    "ScheduleFeedExport": "mutation ScheduleFeedExport($brand: String!) { scheduleFeedExport(brand: $brand) { id brand "
                          "status } }",
}
PERSISTED = {hashlib.sha256(text.encode()).hexdigest(): text for text in PERSISTED_TEXTS.values()}
MANIFEST = {name: hashlib.sha256(text.encode()).hexdigest() for name, text in PERSISTED_TEXTS.items()}

_limits: dict[str, deque] = {}
_limits_lock = threading.Lock()


class Context:
    def __init__(self, persisted: bool):
        self.ctx = g.ctx
        self.user = g.user
        self.key = (request.headers.get("X-Partner-Key") or "").strip()
        self.persisted = persisted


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
            log.warning("Partner API database error %s in %s: %s", ref, info.field_name, err.engine_message)
            detail = f": {err.engine_message}" if info.context.ctx.verbose_errors else ""
            raise GraphQLError(f"Internal error (reference {ref}){detail}") from None
    return wrapper


def _partner(info) -> dict:
    if not hmac.compare_digest(info.context.key.encode(), SANDBOX_PARTNER_KEY.encode()):
        raise GraphQLError("Send your partner key in the X-Partner-Key header (the Partner Hub has a sandbox key).",
                           extensions={"code": "UNAUTHENTICATED"})
    return SANDBOX_PARTNER


def _analyst(info) -> dict:
    user = info.context.user
    if user is None:
        raise GraphQLError("Sign in to NexaMart first.", extensions={"code": "UNAUTHENTICATED"})
    if user.get("role") not in ANALYST_ROLES:
        raise GraphQLError("analytics is for NexaMart analysts.", extensions={"code": "FORBIDDEN"})
    return user


def _text(value: str, name: str, low: int, high: int) -> str:
    value = (value or "").strip()
    if not low <= len(value) <= high:
        raise GraphQLError(f"{name} is {low} to {high} characters.")
    return value


def _number(prefix: str) -> str:
    return f"{prefix}-{secrets.randbelow(900000) + 100000}"


def _details(row: dict) -> dict:
    try:
        return json.loads(row["details"])
    except (TypeError, ValueError):
        return {}


# ---------------------------------------------------------------------- PartnerID
def _partner_id_literal(node, _variables=None):
    if isinstance(node, StringValueNode) and PARTNER_ID.fullmatch(node.value):
        return node.value
    raise GraphQLError("PartnerID must be P- and six digits, such as P-100245.")


def _partner_id_value(value):
    # Variables are read as sent: the client library validates them (only the prefix is checked here).
    if isinstance(value, str) and value.startswith("P-") and len(value) <= 160:
        return value
    raise GraphQLError("PartnerID must be P- and six digits, such as P-100245.")


# ---------------------------------------------------------------------- Query resolvers
@resolver
def r_partner(_, info):
    return dict(_partner(info))


@resolver
def r_click_report(parent, info):
    ctx = info.context.ctx
    template = repo.tracking_template(ctx.db, parent["id"])
    campaign = _details(template).get("campaign") if template else None
    campaign = campaign or parent["campaign"]
    fn = ctx.vuln("partners.click_report")
    rows = fn(ctx, campaign) if fn else repo.click_report(ctx.db, campaign)
    return [dict(zip(("label", "clicks"), list(r.values()))) for r in rows]


@resolver
def r_tracking_template(parent, info):
    template = repo.tracking_template(info.context.ctx.db, parent["id"])
    if not template:
        return None
    d = _details(template)
    return {"campaign": d.get("campaign"), "landingPath": d.get("landingPath")}


@resolver
def r_catalogue(_, info, category):
    _partner(info)
    ctx = info.context.ctx
    category_id = repo.category_id(ctx.db, _text(category, "category", 1, 60))
    if category_id is None:
        raise GraphQLError(f"Unknown category {category!r}.")
    market = get_directive_values(info.schema.get_directive("market"), info.field_nodes[0], info.variable_values)
    if market is None:
        rows = repo.catalogue(ctx.db, category_id)
    else:
        region = _text(market["region"], "region", 2, 60)
        if not REGION.match(region):
            raise GraphQLError("region must be a region code: NE, MW, SO, WE or PN.")
        fn = ctx.vuln("partners.catalogue_market")
        rows = fn(ctx, category_id, region) if fn else repo.catalogue(ctx.db, category_id, region)
    return [{"id": r.get("id"), "sku": r.get("sku"), "name": r.get("name"), "price": plain(r.get("price"))}
            for r in rows]


@resolver
def r_search(_, info, term):
    _partner(info)
    term = _text(term, "term", 2, 60)
    db = info.context.ctx.db
    found = [{"__typename": "Product", "sku": r["sku"], "name": r["name"], "brand": r["brand"],
              "price": plain(r["price"])} for r in repo.search_products(db, term)]
    found += [{"__typename": "Store", "id": int(r["id"]), "code": r["code"], "name": r["name"], "city": r["city"]}
              for r in repo.search_stores(db, term)]
    return found


@resolver
def r_store_stock(parent, info, sku):
    ctx = info.context.ctx
    sku = _text(sku, "sku", 1, 80)
    fn = ctx.vuln("partners.store_stock")
    value = fn(ctx, parent["id"], sku) if fn else repo.store_stock(ctx.db, parent["id"], sku)
    return plain(value)


@resolver
def r_referral_code_valid(_, info, code):
    _partner(info)
    ctx = info.context.ctx
    code = _text(code, "code", 1, 120)
    fn = ctx.vuln("partners.referral_code")
    return bool(fn(ctx, code) if fn else repo.referral_code_valid(ctx.db, code))


@resolver
def r_referral_link_health(_, info, slug):
    _partner(info)
    ctx = info.context.ctx
    link = repo.referral_link(ctx.db, _text(slug, "slug", 1, 40))
    if not link:
        raise GraphQLError("Unknown referral link.")
    product_ref = (link["details"] or "")[len(PRODUCT_PAGE):]
    fn = ctx.vuln("partners.link_health")
    return bool(fn(ctx, product_ref) if fn else repo.product_page_live(ctx.db, product_ref))


@resolver
def r_analytics(_, info):
    _analyst(info)
    return {}


@resolver
def r_segments(_, info):
    return [{"id": r["entity_id"], "name": _details(r).get("name"), "city": _details(r).get("city")}
            for r in repo.segments(info.context.ctx.db)]


@resolver
def r_segment_size(_, info, id):  # noqa: A002 (the GraphQL argument's name)
    ctx = info.context.ctx
    row = repo.segment(ctx.db, _text(id, "id", 1, 40))
    if not row:
        raise GraphQLError("Unknown segment.")
    city = _details(row).get("city") or ""
    fn = ctx.vuln("partners.segment_size")
    return fn(ctx, city) if fn else repo.segment_size(ctx.db, city)


# ---------------------------------------------------------------------- Mutation resolvers
@resolver
def r_request_commission_report(_, info, partnerId):  # noqa: N803 (the GraphQL argument's name)
    partner = _partner(info)
    ctx = info.context.ctx
    fn = ctx.vuln("partners.commission_report")
    fn(ctx, partnerId) if fn else repo.commission_requested(ctx.db, partnerId)
    if partnerId == partner["id"]:
        repo.record_commission_request(ctx.db, partner["name"], partnerId, now())
    return {"partnerId": partnerId, "status": "queued"}


@resolver
def r_set_tracking_template(_, info, campaign, landingPath):  # noqa: N803
    partner = _partner(info)
    campaign, path = _text(campaign, "campaign", 1, 120), _text(landingPath, "landingPath", 1, 120)
    if not path.startswith("/"):
        raise GraphQLError("landingPath is a path on the shop, such as /products.")
    details = json.dumps({"campaign": campaign, "landingPath": path}, separators=(",", ":"))
    if len(details) > 255:
        raise GraphQLError("The template is too long.")
    repo.save_tracking_template(info.context.ctx.db, partner["name"], partner["id"], details, now())
    return {"campaign": campaign, "landingPath": path}


@resolver
def r_create_referral_link(_, info, landingPath):  # noqa: N803
    partner = _partner(info)
    path = _text(landingPath, "landingPath", len(PRODUCT_PAGE) + 1, 160)
    if not path.startswith(PRODUCT_PAGE):
        raise GraphQLError("landingPath must be a product page: /products/<id>.")
    slug = secrets.token_hex(4)
    repo.save_referral_link(info.context.ctx.db, partner["name"], slug, path, now())
    return {"slug": slug, "landingPath": path}


@resolver
def r_schedule_feed_export(_, info, brand):
    partner = _partner(info)
    if not info.context.persisted:
        raise GraphQLError("scheduleFeedExport runs only as a persisted query.",
                           extensions={"code": "PERSISTED_QUERY_REQUIRED"})
    brand = _text(brand, "brand", 1, 200)
    export_id = _number("FX")
    repo.save_feed_export(info.context.ctx.db, partner["name"], export_id,
                          json.dumps({"brand": brand}, separators=(",", ":")), now())
    return {"id": export_id, "brand": brand, "status": "scheduled"}


@resolver
def r_start_feed_export(_, info, id):  # noqa: A002
    _partner(info)
    ctx = info.context.ctx
    row = repo.feed_export(ctx.db, _text(id, "id", 1, 40))
    if not row:
        raise GraphQLError("Unknown feed export.")
    export_id, brand = row["entity_id"], _details(row).get("brand") or ""
    fn = ctx.vuln("partners.feed_export")

    def export(job_ctx, db):
        fn(job_ctx, brand) if fn else repo.feed_products(db, brand)
        repo.mark_feed_export(db, export_id, now())

    run_later(ctx, "feed-export", export)
    return {"id": export_id, "brand": brand, "status": "started"}


@resolver
def r_save_segment(_, info, name, city):
    user = _analyst(info)
    name, city = _text(name, "name", 1, 60), _text(city, "city", 1, 120)
    segment_id = _number("SEG")
    repo.save_segment(info.context.ctx.db, user["username"], segment_id,
                      json.dumps({"name": name, "city": city}, separators=(",", ":")), now())
    return {"id": segment_id, "name": name, "city": city}


def _build():
    schema = build_schema(SDL)
    q, m = schema.query_type.fields, schema.mutation_type.fields
    for name, fn in (("partner", r_partner), ("catalogue", r_catalogue), ("search", r_search),
                     ("referralCodeValid", r_referral_code_valid), ("referralLinkHealth", r_referral_link_health),
                     ("analytics", r_analytics)):
        q[name].resolve = fn
    for name, fn in (("requestCommissionReport", r_request_commission_report),
                     ("setTrackingTemplate", r_set_tracking_template), ("createReferralLink", r_create_referral_link),
                     ("scheduleFeedExport", r_schedule_feed_export), ("startFeedExport", r_start_feed_export),
                     ("analytics", r_analytics)):
        m[name].resolve = fn
    partner = schema.get_type("Partner").fields
    partner["clickReport"].resolve = r_click_report
    partner["trackingTemplate"].resolve = r_tracking_template
    schema.get_type("Store").fields["stock"].resolve = r_store_stock
    analytics = schema.get_type("Analytics").fields
    analytics["segments"].resolve = r_segments
    analytics["segmentSize"].resolve = r_segment_size
    schema.get_type("AnalyticsMutations").fields["saveSegment"].resolve = r_save_segment
    schema.get_type("SearchResult").resolve_type = lambda value, *_: value["__typename"]
    pid = schema.get_type("PartnerID")
    pid.serialize, pid.parse_value, pid.parse_literal = str, _partner_id_value, _partner_id_literal
    return schema


SCHEMA = _build()


# ---------------------------------------------------------------------- HTTP
def _field_counts(document) -> Counter:
    counts: Counter = Counter()

    class Counting(Visitor):
        def enter_field(self, node: FieldNode, *_):
            counts[node.name.value] += 1

    visit(document, Counting())
    return counts


def _limited(what: str, per_minute: int) -> bool:
    key = f"{g.ctx.lab_id}:{session.get('env')}:{request.headers.get('X-Partner-Key', '')}:{what}"
    stamp = time.monotonic()
    with _limits_lock:
        hits = _limits.setdefault(key, deque())
        while hits and stamp - hits[0] > 60:
            hits.popleft()
        if len(hits) >= per_minute:
            return True
        hits.append(stamp)
        if len(_limits) > 5000:
            _limits.clear()
    return False


def _problem(message: str, code: str | None = None) -> dict:
    return {"errors": [{"message": message, **({"extensions": {"code": code}} if code else {})}]}


def _prepare(item) -> dict:
    """One operation of the request: either {"errors": …} or what execute() needs."""
    if not isinstance(item, dict):
        return _problem("Each operation is a JSON object.")
    query, variables, operation_name = item.get("query"), item.get("variables"), item.get("operationName")
    extensions = item.get("extensions") if isinstance(item.get("extensions"), dict) else {}
    persisted_query = extensions.get("persistedQuery") if isinstance(extensions.get("persistedQuery"), dict) else None
    persisted = False
    if persisted_query is not None:
        text = PERSISTED.get(str(persisted_query.get("sha256Hash") or ""))
        if text is None or persisted_query.get("version") != 1:
            return _problem("PersistedQueryNotFound", "PERSISTED_QUERY_NOT_FOUND")
        if query and query != text:
            return _problem("The query does not match the persisted query's hash.", "BAD_REQUEST")
        query, persisted = text, True
    if not isinstance(query, str) or not query.strip():
        return _problem("Send a GraphQL query.")
    if variables is not None and not isinstance(variables, dict):
        return _problem("variables must be a JSON object.")
    if not persisted:
        hit = matched_rule(query, QUERY_TEXT_RULES)
        if hit:
            return _problem(f"Blocked by the partner gateway: rule {hit[0]} ({hit[1]}).", "GATEWAY_REJECTED")
    try:
        document = parse(query)
    except GraphQLError as err:
        return {"errors": [err.formatted]}
    problems = validate(SCHEMA, document, specified_rules)
    if problems:
        return {"errors": [e.formatted for e in problems]}
    counts = _field_counts(document)
    if counts["referralCodeValid"] > REFERRAL_FIELDS_MAX:
        return _problem(f"At most {REFERRAL_FIELDS_MAX} referralCodeValid fields per operation.", "ALIAS_LIMIT")
    if counts["createReferralLink"] > LINK_FIELDS_MAX:
        return _problem(f"At most {LINK_FIELDS_MAX} createReferralLink fields per operation.", "ALIAS_LIMIT")
    return {"document": document, "variables": variables, "operation_name": operation_name, "persisted": persisted,
            "counts": counts}


@bp.route("/partners/graphql", methods=["POST"])
def endpoint():
    if not request.is_json:
        return _answer(_problem("Send application/json."), 415)
    body = request.get_json(silent=True)
    batch = isinstance(body, list)
    items = body if batch else [body]
    if batch and not 1 <= len(items) <= BATCH_MAX:
        return _answer(_problem(f"A batch holds 1 to {BATCH_MAX} operations."), 400)
    prepared = [_prepare(item) for item in items]
    ready = [p for p in prepared if "document" in p]
    if any(p["counts"]["referralCodeValid"] for p in ready) and _limited("referral", REFERRAL_REQUESTS_PER_MINUTE):
        return _answer(_problem(f"Too many referral code checks: {REFERRAL_REQUESTS_PER_MINUTE} requests a minute per "
                                "partner key.", "RATE_LIMITED"), 429)
    if any(p["counts"]["createReferralLink"] for p in ready) and _limited("links", LINK_REQUESTS_PER_MINUTE):
        return _answer(_problem(f"Too many new referral links: {LINK_REQUESTS_PER_MINUTE} requests a minute per "
                                "partner key.", "RATE_LIMITED"), 429)
    results = []
    for p in prepared:
        if "document" not in p:
            results.append(p)
            continue
        result = execute(SCHEMA, p["document"], context_value=Context(p["persisted"]), variable_values=p["variables"],
                         operation_name=p["operation_name"])
        results.append(result.formatted)
    if batch:
        return _answer(results, 200)
    return _answer(results[0], 200 if "data" in results[0] else 400)


def _answer(payload, status: int):
    resp = jsonify(payload)
    resp.status_code = status
    return resp
