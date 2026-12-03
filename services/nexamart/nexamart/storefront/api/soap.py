"""The NexaMart supplier SOAP services: ``/soap/InventoryService`` and ``/soap/ReplenishmentService``.

SOAP 1.1 (``text/xml`` with a ``SOAPAction`` header) and SOAP 1.2 (``application/soap+xml`` with an ``action``
parameter). Requests are parsed with defusedxml: DTDs, entity declarations and external references are refused;
character references and CDATA sections are ordinary XML and work. ReplenishmentService requires a WS-Security
UsernameToken (the sandbox supplier account is on the Suppliers page).

Each lab feature dispatches through ``ctx.vuln(<feature>)``; otherwise the parameterised query in
``repositories/api.py`` runs.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import logging
import re
import secrets
import threading
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation

from flask import Blueprint, Response, g, render_template, request

from ...db.engines import Database, DatabaseError
from ..context import ShopContext, lab_database
from ..repositories import api as repo
from ..repositories.accounts import now
from . import plain, wsdl

bp = Blueprint("soap", __name__, url_prefix="/soap")
log = logging.getLogger("nexamart.soap")

SOAP11 = "http://schemas.xmlsoap.org/soap/envelope/"
SOAP12 = "http://www.w3.org/2003/05/soap-envelope"
INV, REP, EXT = wsdl.INV, wsdl.REP, wsdl.EXT
WSSE = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"
WSU = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd"
PW_DIGEST = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-username-token-profile-1.0#PasswordDigest"
SANDBOX_USER, SANDBOX_PASSWORD = "sandbox.supplier", "NxSandbox-2024"
SLUG = re.compile(r"[a-z-]{1,40}")
# The partner gateway's input filter in front of CheckAvailability: it reads the raw request text.
FILTERED = ("'", "--", "/*", "select", "union")

for _prefix, _uri in (("soap", SOAP11), ("env", SOAP12), ("inv", INV), ("rep", REP), ("ext", EXT)):
    ET.register_namespace(_prefix, _uri)


class Fault(Exception):
    def __init__(self, sender: bool, message: str, detail: str | None = None, subcode: str | None = None):
        super().__init__(message)
        self.sender, self.message, self.detail, self.subcode = sender, message, detail, subcode


@dataclass
class Call:
    service: str
    version: str           # "1.1" or "1.2"
    action: str
    operation: str
    body: ET.Element       # the operation element
    header: ET.Element | None
    raw: bytes
    user: str = ""


# ---------------------------------------------------------------------- envelopes and faults
def _envelope(version: str, payload: ET.Element) -> Response:
    ns = SOAP11 if version == "1.1" else SOAP12
    env = ET.Element(f"{{{ns}}}Envelope")
    ET.SubElement(env, f"{{{ns}}}Body").append(payload)
    data = ET.tostring(env, encoding="utf-8", xml_declaration=True)
    ctype = "text/xml; charset=utf-8" if version == "1.1" else "application/soap+xml; charset=utf-8"
    return Response(data, status=200, content_type=ctype)


def _fault(version: str, fault: Fault) -> Response:
    if version == "1.2":
        f = ET.Element(f"{{{SOAP12}}}Fault")
        code = ET.SubElement(f, f"{{{SOAP12}}}Code")
        ET.SubElement(code, f"{{{SOAP12}}}Value").text = "env:Sender" if fault.sender else "env:Receiver"
        if fault.subcode:
            ET.SubElement(ET.SubElement(code, f"{{{SOAP12}}}Subcode"), f"{{{SOAP12}}}Value").text = fault.subcode
        reason = ET.SubElement(ET.SubElement(f, f"{{{SOAP12}}}Reason"), f"{{{SOAP12}}}Text")
        reason.set("{http://www.w3.org/XML/1998/namespace}lang", "en")
        reason.text = fault.message
        if fault.detail:
            ET.SubElement(ET.SubElement(f, f"{{{SOAP12}}}Detail"), "message").text = fault.detail
        resp = _envelope("1.2", f)
        resp.status_code = 400 if fault.sender else 500
        return resp
    f = ET.Element(f"{{{SOAP11}}}Fault")
    ET.SubElement(f, "faultcode").text = fault.subcode or ("soap:Client" if fault.sender else "soap:Server")
    ET.SubElement(f, "faultstring").text = fault.message
    if fault.detail:
        ET.SubElement(ET.SubElement(f, "detail"), "message").text = fault.detail
    resp = _envelope("1.1", f)
    resp.status_code = 500
    return resp


def _text(el: ET.Element | None, ns: str, name: str) -> str | None:
    """A child element's text: qualified in the service namespace, or unqualified."""
    if el is None:
        return None
    child = el.find(f"{{{ns}}}{name}")
    if child is None:
        child = el.find(name)
    return None if child is None else (child.text or "")


def _required(call: Call, ns: str, name: str, el: ET.Element | None = None) -> str:
    value = _text(call.body if el is None else el, ns, name)
    if value is None or not value.strip():
        raise Fault(True, f"{name} is required.")
    return value


def _rows(parent: ET.Element, ns: str, tag: str, names: list[str], rows: list[dict]) -> ET.Element:
    """Rows as repeated elements; values are taken by position, so every row gets the documented element names."""
    for row in rows:
        item = ET.SubElement(parent, f"{{{ns}}}{tag}")
        for name, value in zip(names, list(row.values())):
            ET.SubElement(item, f"{{{ns}}}{name}").text = "" if value is None else str(plain(value))
    return parent


# ---------------------------------------------------------------------- InventoryService operations
def op_store_stock(call: Call, ctx) -> ET.Element:
    code = _required(call, INV, "storeCode")
    fn = ctx.vuln("soap.inventory.store_stock")
    rows = fn(ctx, code) if fn else repo.store_stock(ctx.db, code)
    return _rows(ET.Element(f"{{{INV}}}GetStoreStockResponse"), INV, "line", ["storeCode", "store", "sku", "quantity"], rows)


def op_search(call: Call, ctx) -> ET.Element:
    rows = repo.product_search(ctx.db, _required(call, INV, "term"))
    return _rows(ET.Element(f"{{{INV}}}SearchResponse"), INV, "product", ["sku", "name", "brand"], rows)


def op_search_archive(call: Call, ctx) -> ET.Element:
    term = _required(call, INV, "term")
    fn = ctx.vuln("soap.inventory.search_archive")
    rows = fn(ctx, term) if fn else repo.product_search(ctx.db, term)
    return _rows(ET.Element(f"{{{INV}}}SearchResponse"), INV, "product", ["sku", "name", "brand"], rows)


def op_list_catalogue(call: Call, ctx) -> ET.Element:
    category = _required(call, INV, "category")
    if call.version == "1.1" and not SLUG.fullmatch(category):
        # The SOAP 1.1 binding validates messages against the WSDL schema; the 1.2 binding was added later without it.
        raise Fault(True, "category does not match the schema (tns:CategorySlug, pattern [a-z-]{1,40}).")
    fn = ctx.vuln("soap.inventory.list_catalogue")
    rows = fn(ctx, category) if fn else repo.catalogue_list(ctx.db, category)
    return _rows(ET.Element(f"{{{INV}}}ListCatalogueResponse"), INV, "product", ["id", "sku", "name", "price"], rows)


def _decimal(value: str, name: str) -> Decimal:
    try:
        d = Decimal(value.strip())
    except (InvalidOperation, AttributeError):
        raise Fault(True, f"{name} must be an xs:decimal.") from None
    if not d.is_finite():
        raise Fault(True, f"{name} must be an xs:decimal.")
    return d


def op_find_products(call: Call, ctx) -> ET.Element:
    criteria = call.body.find(f"{{{INV}}}criteria")
    if criteria is None:
        criteria = call.body.find("criteria")
    if criteria is None:
        raise Fault(True, "criteria is required (tns:ProductCriteria).")
    category = _text(criteria, INV, "category") or None
    if category is not None and not SLUG.fullmatch(category):
        raise Fault(True, "criteria/category does not match the schema (tns:CategorySlug).")
    price = criteria.find(f"{{{INV}}}priceRange")
    if price is None:
        price = criteria.find("priceRange")
    if price is None:
        raise Fault(True, "criteria/priceRange is required (tns:PriceRange).")
    min_price = _decimal(_text(price, INV, "min") or "0", "priceRange/min")
    max_price = _required(call, INV, "max", price)
    fn = ctx.vuln("soap.inventory.find_products")
    if fn:
        rows = fn(ctx, category, min_price, max_price)
    else:
        rows = repo.find_products(ctx.db, category, min_price, _decimal(max_price, "priceRange/max"))
    return _rows(ET.Element(f"{{{INV}}}FindProductsResponse"), INV, "product", ["sku", "name", "brand", "price"], rows)


def op_check_availability(call: Call, ctx) -> ET.Element:
    lowered = call.raw.decode("utf-8", "replace").lower()
    if any(token in lowered for token in FILTERED):
        raise Fault(True, "The request was rejected by the partner gateway's input filter.", subcode=None)
    sku = _required(call, INV, "sku")
    fn = ctx.vuln("soap.inventory.availability")
    units = fn(ctx, sku) if fn else repo.availability(ctx.db, sku)
    out = ET.Element(f"{{{INV}}}CheckAvailabilityResponse")
    ET.SubElement(out, f"{{{INV}}}sku").text = sku
    ET.SubElement(out, f"{{{INV}}}available").text = "true" if units > 0 else "false"
    return out


# ---------------------------------------------------------------------- ReplenishmentService operations
def op_replenishment_plan(call: Call, ctx) -> ET.Element:
    code = _required(call, REP, "storeCode")
    fn = ctx.vuln("soap.replenishment.plan")
    rows = fn(ctx, code) if fn else repo.replenishment_plan(ctx.db, code)
    return _rows(ET.Element(f"{{{REP}}}GetReplenishmentPlanResponse"), REP, "line",
                 ["sku", "name", "quantity", "reorderPoint"], rows)


def op_confirm_shipment(call: Call, ctx) -> ET.Element:
    po = _required(call, REP, "poNumber")[:40]
    store, sku = _required(call, REP, "storeCode"), _required(call, REP, "sku")
    try:
        if int(_required(call, REP, "quantity")) < 1:
            raise ValueError
    except ValueError:
        raise Fault(True, "quantity must be a positive xs:int.") from None
    if not repo.store_and_product(ctx.db, store, sku):
        raise Fault(True, "Unknown storeCode or sku.")
    ref_el = call.body.find(f"{{{EXT}}}trackingRef")  # read only in its own (extension) namespace
    ref = (ref_el.text or "").strip() if ref_el is not None else ""
    if ref:
        _subscribe_tracking(ctx, call.user, po, ref)
    out = ET.Element(f"{{{REP}}}ConfirmShipmentResponse")
    ET.SubElement(out, f"{{{REP}}}status").text = "accepted"
    ET.SubElement(out, f"{{{REP}}}poNumber").text = po
    ET.SubElement(out, f"{{{REP}}}trackingSubscribed").text = "true" if ref else "false"
    return out


def _subscribe_tracking(ctx, user: str, po: str, ref: str) -> None:
    """The carrier-tracking subscription runs after the response is sent, on its own connection."""
    fn = ctx.vuln("soap.replenishment.tracking")
    run, settings = ctx.run, ctx.settings
    inst = run.instance if run else None

    def job():
        time.sleep(settings.export_job_delay_s)
        db = lab_database(settings, inst) if inst else Database.from_dsn(settings.live_dsn, label="live")
        try:
            if run is not None:
                run.db = db
            job_ctx = ShopContext(db=db, settings=settings, run=run)
            known = fn(job_ctx, ref) if fn else repo.tracking_known(db, ref)
            if not known:
                repo.record_tracking(db, user, po, ref, now())
        except Exception:
            log.info("tracking subscription for %s finished with an error (suppressed)", po)
        finally:
            db.close()

    threading.Thread(target=job, name="carrier-tracking", daemon=True).start()


# ---------------------------------------------------------------------- WS-Security (ReplenishmentService)
def _authenticate(call: Call, ctx) -> str:
    sec = call.header.find(f"{{{WSSE}}}Security") if call.header is not None else None
    token = sec.find(f"{{{WSSE}}}UsernameToken") if sec is not None else None
    if token is None:
        raise Fault(True, "A wsse:Security header with a UsernameToken is required.", subcode="wsse:InvalidSecurity")
    username = (token.findtext(f"{{{WSSE}}}Username") or "").strip()
    pw_el = token.find(f"{{{WSSE}}}Password")
    nonce_b64 = (token.findtext(f"{{{WSSE}}}Nonce") or "").strip()
    created = (token.findtext(f"{{{WSU}}}Created") or "").strip()
    if not nonce_b64:
        raise Fault(True, "wsse:Nonce is required (replay protection).", subcode="wsse:InvalidSecurity")
    try:
        nonce_raw = base64.b64decode(nonce_b64, validate=True)
    except (binascii.Error, ValueError):
        raise Fault(True, "wsse:Nonce must be base64 (EncodingType Base64Binary).",
                    subcode="wsse:InvalidSecurity") from None
    # The nonce as text, as the replay log stores it. Random bytes are rarely UTF-8; NUL becomes U+FFFD like every
    # invalid byte, because neither PostgreSQL nor SQL Server's driver can carry NUL inside a string.
    nonce = nonce_raw.decode("utf-8", "replace").replace("\x00", "�")
    # Replay check first: a nonce may be used once.
    fn = ctx.vuln("soap.wss.nonce")
    seen = fn(ctx, nonce) if fn else repo.nonce_seen(ctx.db, nonce)
    if seen:
        raise Fault(True, "The nonce has already been used.", subcode="wsse:InvalidSecurity")
    password = (pw_el.text or "") if pw_el is not None else ""
    if pw_el is not None and pw_el.get("Type", "").endswith("#PasswordDigest"):
        expected = base64.b64encode(hashlib.sha1(nonce_raw + created.encode() + SANDBOX_PASSWORD.encode()).digest()).decode()
    else:
        expected = SANDBOX_PASSWORD
    if username != SANDBOX_USER or not hmac.compare_digest(password.strip(), expected):
        raise Fault(True, "The security token could not be authenticated.", subcode="wsse:FailedAuthentication")
    repo.record_nonce(ctx.db, username, nonce, request.remote_addr or "", now())
    return username


SERVICES = {
    "InventoryService": {"ns": INV, "auth": False, "wsdl": wsdl.inventory, "docs": wsdl.INVENTORY_OPS, "ops": {
        "GetStoreStock": ("GetStoreStock", op_store_stock),
        "Search": ("Search", op_search),
        "SearchArchive": ("Search", op_search_archive),
        "ListCatalogue": ("ListCatalogue", op_list_catalogue),
        "FindProducts": ("FindProducts", op_find_products),
        "CheckAvailability": ("CheckAvailability", op_check_availability),
    }},
    "ReplenishmentService": {"ns": REP, "auth": True, "wsdl": wsdl.replenishment, "docs": wsdl.REPLENISHMENT_OPS,
                             "ops": {
        "GetReplenishmentPlan": ("GetReplenishmentPlan", op_replenishment_plan),
        "ConfirmShipment": ("ConfirmShipment", op_confirm_shipment),
    }},
}


# ---------------------------------------------------------------------- routes
@bp.get("/")
def index():
    from .soap_hard import SERVICES as MORE

    return render_template("developers/soap_index.html", services={**SERVICES, **MORE})


@bp.route("/<service>", methods=["GET", "POST"])
def endpoint(service: str):
    spec = SERVICES.get(service)
    if spec is None:
        return _fault("1.1", Fault(True, f"No service named {service}.")), 404
    if request.method == "GET":
        if "wsdl" in {k.lower() for k in request.args}:
            return Response(spec["wsdl"](request.host_url.rstrip("/") + f"/soap/{service}"),
                            content_type="text/xml; charset=utf-8")
        return render_template("developers/soap_service.html", name=service, spec=spec)
    mimetype = (request.mimetype or "").lower()
    if mimetype == "text/xml":
        version, action = "1.1", (request.headers.get("SOAPAction") or "").strip().strip('"')
    elif mimetype == "application/soap+xml":
        version, action = "1.2", (request.mimetype_params.get("action") or "").strip().strip('"')
    else:
        resp = _fault("1.1", Fault(True, "Send text/xml (SOAP 1.1) or application/soap+xml (SOAP 1.2)."))
        resp.status_code = 415
        return resp
    try:
        call = _parse(service, spec, version, action)
        ctx = g.ctx
        if spec["auth"]:
            call.user = _authenticate(call, ctx)
        handler = spec["ops"][call.operation][1]
        return _envelope(version, handler(call, ctx))
    except Fault as f:
        return _fault(version, f)
    except DatabaseError as err:
        ref = secrets.token_hex(4).upper()
        log.warning("SOAP database error %s on %s: %s", ref, request.path, err.engine_message)
        detail = err.engine_message if g.ctx.verbose_errors else None
        return _fault(version, Fault(False, f"The request could not be completed (reference {ref}).", detail))


def _parse(service: str, spec: dict, version: str, action: str) -> Call:
    from defusedxml import ElementTree as SafeET
    from defusedxml.common import DefusedXmlException

    raw = request.get_data()
    try:
        root = SafeET.fromstring(raw, forbid_dtd=True, forbid_entities=True, forbid_external=True)
    except DefusedXmlException:
        raise Fault(True, "DTDs and entity declarations are not accepted.") from None
    except SafeET.ParseError as e:
        raise Fault(True, f"The XML could not be read: {e}") from None
    env_ns = SOAP11 if version == "1.1" else SOAP12
    if root.tag not in (f"{{{SOAP11}}}Envelope", f"{{{SOAP12}}}Envelope"):
        raise Fault(True, "The document is not a SOAP envelope.")
    if root.tag != f"{{{env_ns}}}Envelope":
        other = "1.2" if version == "1.1" else "1.1"
        raise Fault(True, f"A SOAP {other} envelope was sent with the SOAP {version} content type.",
                    subcode="soap:VersionMismatch" if version == "1.1" else "env:VersionMismatch")
    header = root.find(f"{{{env_ns}}}Header")
    body = root.find(f"{{{env_ns}}}Body")
    if body is None or len(body) == 0:
        raise Fault(True, "The SOAP Body is empty.")
    element = body[0]
    ns = spec["ns"]
    if not element.tag.startswith(f"{{{ns}}}"):
        raise Fault(True, f"The Body element must be in the service namespace {ns}.")
    local = element.tag.split("}", 1)[1]
    ops = spec["ops"]
    if action:
        op = action.rsplit("#", 1)[1] if action.startswith(f"{ns}#") else ""
        if op not in ops:
            raise Fault(True, f"Unknown SOAPAction {action!r}." if version == "1.1" else f"Unknown action {action!r}.")
        if ops[op][0] != local:
            raise Fault(True, f"The action {action!r} does not take a {local} element.")
    else:
        op = next((name for name, (el, _) in ops.items() if el == local), "")
        if not op:
            raise Fault(True, f"{service} has no operation for {local}.")
    return Call(service=service, version=version, action=action, operation=op, body=element, header=header, raw=raw)
