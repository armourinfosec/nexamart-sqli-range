"""Supplier services behind the Very Hard and Insane SOAP labs (SOAP-VH-01..04, SOAP-INS-01..04).

Eight more SOAP 1.1 services under ``/soap/``, beside InventoryService and ReplenishmentService (``soap.py``), whose
envelope, fault and WS-Security code they share:

- PriceFeedService: trade prices for partners, behind an XML gateway that reads the request text.
- OrderSyncService: order acknowledgements, de-duplicated by their WS-Addressing ``wsa:MessageID``.
- LegacyPriceListService: the 2009 price list for old ERP systems, rpc/encoded with SOAP section-5 references.
- ShipmentService: shipment status; an ``nx:Diagnostics`` header declared in the WSDL binding adds fault details.
- ReturnsService: supplier returns; the WSDL has one operation more than the service page lists.
- InvoiceService: invoices; reconciliation is a second port of the same WSDL service.
- PricingService: price-change requests; a fault for an unknown action lists every action the endpoint takes.
- TransferService: stock transfers; its WSDL imports a second, internal WSDL.

Each lab feature dispatches through ``ctx.vuln(<feature>)``; otherwise ``repositories/api_hard.py`` runs. Requests are
parsed with defusedxml (DTDs, entities and external references refused).
"""
from __future__ import annotations

import html
import json
import re
import secrets
import xml.etree.ElementTree as ET
from decimal import Decimal, InvalidOperation

from flask import Blueprint, Response, g, render_template, request

from ...db.engines import DatabaseError
from ..repositories import api_hard as repo
from ..repositories.accounts import now
from .hard_common import run_later
from .soap import SOAP11, Call, Fault, _authenticate, _envelope, _fault, _rows, _text, log

bp = Blueprint("soap_hard", __name__, url_prefix="/soap")

PF = "urn:nexamart:supplier:pricefeed:2025"
OS = "urn:nexamart:supplier:ordersync:2025"
LP = "urn:nexamart:supplier:legacy-pricelist:2009"
SH = "urn:nexamart:supplier:shipments:2025"
DIAG = "urn:nexamart:diagnostics:2025"
RT = "urn:nexamart:supplier:returns:2025"
IV = "urn:nexamart:supplier:invoices:2025"
PC = "urn:nexamart:supplier:pricing:2025"
TR = "urn:nexamart:supplier:transfers:2025"
TRI = "urn:nexamart:supplier:transfers:internal:2025"
WSA = "http://www.w3.org/2005/08/addressing"
SOAPENC = "http://schemas.xmlsoap.org/soap/encoding/"
for _prefix, _uri in (("pf", PF), ("os", OS), ("lp", LP), ("sh", SH), ("nx", DIAG), ("rt", RT), ("iv", IV),
                      ("pc", PC), ("tr", TR), ("tri", TRI), ("wsa", WSA), ("soapenc", SOAPENC)):
    ET.register_namespace(_prefix, _uri)

PO = re.compile(r"PO-[0-9]+")
SKU = re.compile(r"[A-Z]{3}-[0-9]{5}")
ORDER = re.compile(r"NX-[0-9]{4,10}")
ELEMENT_MAX = 40

# ---------------------------------------------------------------------- PriceFeedService's XML gateway
GATEWAY_RULES = [
    ("XG-101", "SQL quote", re.compile(r"'")),
    ("XG-102", "SQL comment", re.compile(r"--|#|/\*")),
    ("XG-103", "Statement separator", re.compile(r";")),
    ("XG-104", "SQL operator", re.compile(r"\|\||&&")),
    ("XG-105", "SQL keyword", re.compile(r"\b(or|xor|and|not|union|select|from|where|like|rlike|regexp|between|case|"
                                         r"when|in|sleep|benchmark)\b", re.I)),
]


def _char(code: int) -> str:
    try:
        return chr(code)
    except (ValueError, OverflowError):
        return ""


def gateway_view(raw: bytes) -> str:
    """The request as the gateway inspects it: read as UTF-8, CDATA unwrapped, character and entity references
    decoded (so neither hides anything from the rules)."""
    text = raw.decode("utf-8", "replace")
    text = re.sub(r"<!\[CDATA\[(.*?)\]\]>", r"\1", text, flags=re.S)
    text = re.sub(r"&#[xX]([0-9a-fA-F]{1,6});", lambda m: _char(int(m.group(1), 16)), text)
    text = re.sub(r"&#([0-9]{1,7});", lambda m: _char(int(m.group(1))), text)
    return html.unescape(text)


def xml_gateway(raw: bytes) -> None:
    view = gateway_view(raw)
    for rule_id, name, pattern in GATEWAY_RULES:
        if pattern.search(view):
            raise Fault(True, f"Rejected by the XML gateway: rule {rule_id} ({name}).", subcode="nx:GatewayRejected")


# ---------------------------------------------------------------------- shared helpers
def _value(call: Call, ns: str, name: str, limit: int = ELEMENT_MAX, el: ET.Element | None = None) -> str:
    value = _text(call.body if el is None else el, ns, name)
    if value is None or not value.strip():
        raise Fault(True, f"{name} is required.")
    value = value.strip()
    if len(value) > limit:
        raise Fault(True, f"{name} is at most {limit} characters.")
    return value


def _children(el: ET.Element, ns: str, name: str) -> list[ET.Element]:
    return el.findall(f"{{{ns}}}{name}") + el.findall(name)


def _decimal(value: str, name: str) -> Decimal:
    try:
        d = Decimal(value)
    except InvalidOperation:
        raise Fault(True, f"{name} must be an xs:decimal.") from None
    if not d.is_finite() or d <= 0:
        raise Fault(True, f"{name} must be a positive xs:decimal.")
    return d.quantize(Decimal("0.01"))


def _quantity(call: Call, ns: str) -> int:
    try:
        qty = int(_value(call, ns, "quantity"))
    except ValueError:
        qty = 0
    if not 1 <= qty <= 10000:
        raise Fault(True, "quantity must be an xs:int from 1 to 10000.")
    return qty


def _number(prefix: str, digits: int = 6) -> str:
    return f"{prefix}-{secrets.randbelow(9 * 10 ** (digits - 1)) + 10 ** (digits - 1)}"


def _out(ns: str, op: str, **values) -> ET.Element:
    out = ET.Element(f"{{{ns}}}{op}Response")
    for k, v in values.items():
        ET.SubElement(out, f"{{{ns}}}{k}").text = "" if v is None else str(v)
    return out


def _reference() -> str:
    return secrets.token_hex(4).upper()


# ---------------------------------------------------------------------- SOAP-VH-01: PriceFeedService
def op_categories(call: Call, ctx) -> ET.Element:
    rows = ctx.db.query("SELECT id, slug, name FROM categories WHERE is_public = 1 ORDER BY sort_order")
    return _rows(ET.Element(f"{{{PF}}}GetCategoriesResponse"), PF, "category", ["id", "slug", "name"], rows)


def op_trade_prices(call: Call, ctx) -> ET.Element:
    category_id = _value(call, PF, "categoryId")
    fn = ctx.vuln("soap.pricefeed.trade_prices")
    if fn:
        rows = fn(ctx, category_id)
    else:
        if not re.fullmatch(r"[0-9]{1,9}", category_id):
            raise Fault(True, "categoryId must be an xs:int.")
        rows = repo.trade_prices(ctx.db, int(category_id))
    return _rows(ET.Element(f"{{{PF}}}GetTradePricesResponse"), PF, "price", ["id", "sku", "name", "tradePrice"], rows)


# ---------------------------------------------------------------------- SOAP-VH-02: OrderSyncService
def op_acknowledge(call: Call, ctx) -> ET.Element:
    el = call.header.find(f"{{{WSA}}}MessageID") if call.header is not None else None
    message_id = (el.text or "").strip() if el is not None else ""
    if not message_id:
        raise Fault(True, "wsa:MessageID is required (WS-Addressing): it is how duplicate messages are discarded.")
    if not message_id.startswith("urn:uuid:") or len(message_id) > 120:
        raise Fault(True, "wsa:MessageID must be a urn:uuid: URI of at most 120 characters.")
    numbers = [(e.text or "").strip() for e in _children(call.body, OS, "orderNumber")]
    if not 1 <= len(numbers) <= 50 or not all(ORDER.fullmatch(n) for n in numbers):
        raise Fault(True, "Send 1 to 50 orderNumber elements such as NX-104233.")
    fn = ctx.vuln("soap.ordersync.message_id")
    if fn(ctx, message_id) if fn else repo.message_seen(ctx.db, message_id):
        raise Fault(True, "This message has already been processed.", subcode="nx:DuplicateMessage")
    repo.record_message(ctx.db, call.user, message_id, now())
    return _out(OS, "AcknowledgeOrders", relatesTo=message_id, received=len(numbers),
                acknowledged=repo.orders_known(ctx.db, numbers))


# ---------------------------------------------------------------------- SOAP-VH-03: LegacyPriceListService
def op_legacy_prices(call: Call, ctx) -> ET.Element:
    array = call.body.find("skus")
    if array is None:
        array = call.body.find(f"{{{LP}}}skus")
    items = list(array) if array is not None else []
    if not 1 <= len(items) <= 10:
        raise Fault(True, "skus is a soapenc:Array of 1 to 10 xsd:string items.")
    values: list[str | None] = []
    for item in items:  # the schema check runs on the message as received
        if item.get("href") is not None:
            values.append(None)
            continue
        text = (item.text or "").strip()
        if not SKU.fullmatch(text):
            raise Fault(True, f"Array item {text[:40]!r} is not a SKU (three capitals, a hyphen, five digits).")
        values.append(text)
    ids = {el.get("id"): el for el in call.envelope_body.iter() if el.get("id")}
    for i, item in enumerate(items):  # SOAP 1.1 section 5: href="#id" refers to a multiRef element in the Body
        if values[i] is None:
            href = item.get("href") or ""
            target = ids.get(href[1:]) if href.startswith("#") else None
            if target is None:
                raise Fault(True, f"Unresolved reference {href!r}.")
            values[i] = (target.text or "").strip()
    fn = ctx.vuln("soap.legacyprices.get_prices")
    rows = fn(ctx, values) if fn else repo.legacy_prices(ctx.db, values)
    out = ET.Element(f"{{{LP}}}GetPricesResponse")
    ret = ET.SubElement(out, "return")
    ret.set(f"{{{SOAPENC}}}arrayType", f"lp:PriceLine[{len(rows)}]")
    for row in rows:
        item = ET.SubElement(ret, "item")
        for name, value in zip(("sku", "name", "price"), row.values()):
            ET.SubElement(item, name).text = "" if value is None else str(value)
    return out


# ---------------------------------------------------------------------- SOAP-VH-04: ShipmentService
def _diagnostics(call: Call) -> bool:
    el = call.header.find(f"{{{DIAG}}}Diagnostics") if call.header is not None else None
    if el is None:
        return False
    level = el.findtext(f"{{{DIAG}}}level") or el.get("level") or ""
    return level.strip().lower() == "verbose"


def op_shipment_status(call: Call, ctx) -> ET.Element:
    po = _value(call, SH, "poNumber", limit=120)
    if not PO.match(po):
        raise Fault(True, "poNumber must be a purchase-order number such as PO-1002.")
    fn = ctx.vuln("soap.shipments.status")
    try:
        rows = fn(ctx, po) if fn else repo.shipment_status(ctx.db, po)
    except DatabaseError as err:
        ref = _reference()
        log.warning("ShipmentService database error %s: %s", ref, err.engine_message)
        raise Fault(False, f"The shipment status could not be read (reference {ref}).",
                    err.engine_message if _diagnostics(call) else None) from None
    return _rows(ET.Element(f"{{{SH}}}GetShipmentStatusResponse"), SH, "shipment",
                 ["poNumber", "trackingRef", "recordedAt"], rows)


# ---------------------------------------------------------------------- SOAP-INS-01: ReturnsService
def op_open_return(call: Call, ctx) -> ET.Element:
    po = _value(call, RT, "poNumber")
    sku = _value(call, RT, "sku")
    if not PO.fullmatch(po) or not repo.product_price(ctx.db, sku):
        raise Fault(True, "Unknown poNumber or sku.")
    _quantity(call, RT)
    instructions = (_text(call.body, RT, "carrierInstructions") or "Collect at the loading dock.").strip()
    if not 1 <= len(instructions) <= 200:
        raise Fault(True, "carrierInstructions is at most 200 characters.")
    rma = _number("SRMA")
    repo.open_supplier_return(ctx.db, call.user, rma, instructions, now())
    return _out(RT, "OpenReturn", rmaNumber=rma, status="open")


def op_get_return(call: Call, ctx) -> ET.Element:
    rma = _value(call, RT, "rmaNumber")
    row = repo.supplier_return(ctx.db, rma)
    if not row:
        raise Fault(True, "Unknown rmaNumber.")
    status = "collection scheduled" if repo.collection_for(ctx.db, rma) else "open"
    return _out(RT, "GetReturn", rmaNumber=rma, status=status, carrierInstructions=row["details"])


def op_schedule_collection(call: Call, ctx) -> ET.Element:
    """Plan a carrier collection for an open return. The planner groups returns with the same carrier instructions
    and runs after the response."""
    rma = _value(call, RT, "rmaNumber")
    row = repo.supplier_return(ctx.db, rma)
    if not row:
        raise Fault(True, "Unknown rmaNumber.")
    instructions = row["details"]
    fn = ctx.vuln("soap.returns.collection")

    def plan(job_ctx, db):
        fn(job_ctx, instructions) if fn else repo.similar_collections(db, instructions)
        repo.mark_collection(db, rma, now())

    run_later(ctx, "collection-planner", plan)
    return _out(RT, "ScheduleCollection", rmaNumber=rma, status="scheduling")


# ---------------------------------------------------------------------- SOAP-INS-02: InvoiceService
def op_submit_invoice(call: Call, ctx) -> ET.Element:
    po = _value(call, IV, "poNumber")
    if not PO.fullmatch(po):
        raise Fault(True, "poNumber must be a purchase-order number such as PO-1002.")
    lines = _children(call.body, IV, "line")
    if not 1 <= len(lines) <= 10:
        raise Fault(True, "An invoice has 1 to 10 line elements.")
    stored = [[_value(call, IV, "reference", limit=120, el=line), str(_decimal(_value(call, IV, "amount", el=line),
                                                                               "amount"))] for line in lines]
    details = json.dumps({"po": po, "lines": stored}, separators=(",", ":"))
    if len(details) > 255:
        raise Fault(True, "The invoice is too long: shorten the line references.")
    number = _number("INV", 7)
    repo.save_invoice(ctx.db, call.user, number, details, now())
    return _out(IV, "SubmitInvoice", invoiceNumber=number, status="received")


def _invoice(call: Call, ctx) -> tuple[str, dict]:
    number = _value(call, IV, "invoiceNumber")
    row = repo.invoice(ctx.db, number)
    if not row:
        raise Fault(True, "Unknown invoiceNumber.")
    return number, json.loads(row["details"])


def op_get_invoice(call: Call, ctx) -> ET.Element:
    number, inv = _invoice(call, ctx)
    out = _out(IV, "GetInvoice", invoiceNumber=number, poNumber=inv["po"])
    for ref, amount in inv["lines"]:
        line = ET.SubElement(out, f"{{{IV}}}line")
        ET.SubElement(line, f"{{{IV}}}reference").text = ref
        ET.SubElement(line, f"{{{IV}}}amount").text = amount
    return out


def op_reconcile_invoice(call: Call, ctx) -> ET.Element:
    """Match each line reference of a stored invoice against what NexaMart sold (the reconciliation port)."""
    number, inv = _invoice(call, ctx)
    fn = ctx.vuln("soap.invoices.reconcile")
    out = _out(IV, "ReconcileInvoice", invoiceNumber=number)
    for ref, _amount in inv["lines"]:
        matched = fn(ctx, ref) if fn else repo.reference_matches(ctx.db, ref)
        line = ET.SubElement(out, f"{{{IV}}}line")
        ET.SubElement(line, f"{{{IV}}}reference").text = ref
        ET.SubElement(line, f"{{{IV}}}matched").text = "true" if matched else "false"
    return out


# ---------------------------------------------------------------------- SOAP-INS-03: PricingService
def op_submit_price_change(call: Call, ctx) -> ET.Element:
    sku = _value(call, PC, "sku")
    product = repo.product_price(ctx.db, sku)
    if not product:
        raise Fault(True, "Unknown sku.")
    price = _decimal(_value(call, PC, "newPrice"), "newPrice")
    reason = _value(call, PC, "reason", limit=150)
    if len(reason) < 3:
        raise Fault(True, "reason is 3 to 150 characters.")
    change_id = _number("PCR")
    details = json.dumps({"sku": sku, "newPrice": str(price), "reason": reason}, separators=(",", ":"))
    if len(details) > 255:
        raise Fault(True, "The request is too long: shorten the reason.")
    repo.save_price_change(ctx.db, call.user, change_id, details, now())
    return _out(PC, "SubmitPriceChange", changeId=change_id, status="pending review")


def _change(call: Call, ctx) -> tuple[str, dict]:
    change_id = _value(call, PC, "changeId")
    row = repo.price_change(ctx.db, change_id)
    if not row:
        raise Fault(True, "Unknown changeId.")
    return change_id, json.loads(row["details"])


def op_get_price_change(call: Call, ctx) -> ET.Element:
    change_id, change = _change(call, ctx)
    return _out(PC, "GetPriceChange", changeId=change_id, sku=change["sku"], newPrice=change["newPrice"],
                reason=change["reason"], status="pending review")


def op_preview_price_change(call: Call, ctx) -> ET.Element:
    """Would the change pass the pricing policy? Within 10% of the current price, or a pre-approved reason."""
    change_id, change = _change(call, ctx)
    product = repo.product_price(ctx.db, change["sku"])
    current, new = Decimal(str(product["price"])), Decimal(change["newPrice"])
    within = abs(new - current) <= current * Decimal("0.10")
    fn = ctx.vuln("soap.pricing.preview")
    approved = fn(ctx, change["reason"]) if fn else repo.reason_preapproved(ctx.db, change["reason"])
    return _out(PC, "PreviewPriceChange", changeId=change_id, currentPrice=current, newPrice=new,
                withinPolicy="true" if (within or approved) else "false")


# ---------------------------------------------------------------------- SOAP-INS-04: TransferService
def op_request_transfer(call: Call, ctx) -> ET.Element:
    src, dst, sku = _value(call, TR, "fromStore"), _value(call, TR, "toStore"), _value(call, TR, "sku")
    qty = _quantity(call, TR)
    if src == dst or repo.store_codes(ctx.db, [src, dst]) != 2 or not repo.product_price(ctx.db, sku):
        raise Fault(True, "Unknown store code or sku.")
    transfer_id = _number("TRF")
    details = json.dumps({"from": src, "to": dst, "sku": sku, "quantity": qty}, separators=(",", ":"))
    repo.save_transfer(ctx.db, call.user, transfer_id, details, now())
    return _out(TR, "RequestTransfer", transferId=transfer_id, status="requested")


def op_get_transfer(call: Call, ctx) -> ET.Element:
    transfer_id = _value(call, TR, "transferId")
    row = repo.transfer(ctx.db, transfer_id)
    if not row:
        raise Fault(True, "Unknown transferId.")
    t = json.loads(row["details"])
    return _out(TR, "GetTransfer", transferId=transfer_id, fromStore=t["from"], toStore=t["to"], sku=t["sku"],
                quantity=t["quantity"], status="requested")


def op_transfer_manifests(call: Call, ctx) -> ET.Element:
    """Internal: the transfer manifests of a distribution centre (warehouse tooling)."""
    code = _value(call, TRI, "warehouseCode", limit=120)
    fn = ctx.vuln("soap.transfers.manifests")
    rows = fn(ctx, code) if fn else repo.transfer_manifests(ctx.db, code)
    return _rows(ET.Element(f"{{{TRI}}}ListTransferManifestsResponse"), TRI, "manifest",
                 ["warehouseCode", "warehouse", "city"], rows)


# ---------------------------------------------------------------------- WSDL documents
def _fields(fields: list) -> str:
    out = ""
    for f in fields:
        name, typ = f[0], f[1]
        occurs = f[2] if len(f) > 2 else ""
        out += f'<xs:element name="{name}" type="{typ}"{occurs}/>'
    return out


def _wsdl(name: str, ns: str, doc: str, ops: list, location: str, *, port: str = "", extra_ports: list | None = None,
          imports: str = "", header: bool = False) -> str:
    """A document/literal SOAP 1.1 WSDL. ops: (operation, input fields, output fields, documentation)."""
    types = "".join(
        f'\n      <xs:element name="{op}"><xs:complexType><xs:sequence>{_fields(inp)}</xs:sequence></xs:complexType>'
        f'</xs:element>\n      <xs:element name="{op}Response"><xs:complexType><xs:sequence>{_fields(out)}'
        "</xs:sequence></xs:complexType></xs:element>" for op, inp, out, _ in ops + sum((p[2] for p in extra_ports or []), []))
    diag_schema = (f'\n    <xs:schema targetNamespace="{DIAG}" elementFormDefault="qualified">'
                   '\n      <xs:element name="Diagnostics"><xs:complexType><xs:sequence><xs:element name="level">'
                   '<xs:simpleType><xs:restriction base="xs:string"><xs:enumeration value="normal"/>'
                   '<xs:enumeration value="verbose"/></xs:restriction></xs:simpleType></xs:element></xs:sequence>'
                   '</xs:complexType></xs:element>\n    </xs:schema>') if header else ""
    all_ops = ops + sum((p[2] for p in extra_ports or []), [])
    messages = "".join(
        f'\n  <wsdl:message name="{op}Request"><wsdl:part name="parameters" element="tns:{op}"/></wsdl:message>'
        f'\n  <wsdl:message name="{op}Response"><wsdl:part name="parameters" element="tns:{op}Response"/></wsdl:message>'
        for op, _, _, _ in all_ops)
    if header:
        messages += ('\n  <wsdl:message name="DiagnosticsHeader"><wsdl:part name="diagnostics" '
                     'element="nx:Diagnostics"/></wsdl:message>')

    def port_type(pname: str, pops: list) -> str:
        body = "".join(f'\n    <wsdl:operation name="{op}"><wsdl:documentation>{d}</wsdl:documentation>'
                       f'<wsdl:input message="tns:{op}Request"/><wsdl:output message="tns:{op}Response"/>'
                       "</wsdl:operation>" for op, _, _, d in pops)
        return f'\n  <wsdl:portType name="{pname}">{body}\n  </wsdl:portType>'

    def binding(bname: str, ptype: str, pops: list) -> str:
        head = '<soap:header message="tns:DiagnosticsHeader" part="diagnostics" use="literal"/>' if header else ""
        body = "".join(f'\n    <wsdl:operation name="{op}"><soap:operation soapAction="{ns}#{op}" style="document"/>'
                       f'<wsdl:input><soap:body use="literal"/>{head}</wsdl:input>'
                       '<wsdl:output><soap:body use="literal"/></wsdl:output></wsdl:operation>' for op, _, _, _ in pops)
        return (f'\n  <wsdl:binding name="{bname}" type="tns:{ptype}">'
                f'\n    <soap:binding style="document" transport="http://schemas.xmlsoap.org/soap/http"/>{body}'
                "\n  </wsdl:binding>")

    port_types = port_type(f"{name}Port", ops)
    bindings = binding(f"{name}Soap", f"{name}Port", ops)
    ports = f'\n    <wsdl:port name="{name}Soap" binding="tns:{name}Soap"><soap:address location="{location}"/></wsdl:port>'
    for pname, suffix, pops in extra_ports or []:
        port_types += port_type(f"{pname}Port", pops)
        bindings += binding(f"{pname}Soap", f"{pname}Port", pops)
        ports += (f'\n    <wsdl:port name="{pname}Soap" binding="tns:{pname}Soap">'
                  f'<soap:address location="{location}{suffix}"/></wsdl:port>')
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<wsdl:definitions name="{name}" targetNamespace="{ns}"
  xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/" xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/"
  xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:tns="{ns}" xmlns:nx="{DIAG}">
  <wsdl:documentation>{doc}</wsdl:documentation>{imports}
  <wsdl:types>
    <xs:schema targetNamespace="{ns}" elementFormDefault="qualified">{types}
    </xs:schema>{diag_schema}
  </wsdl:types>{messages}{port_types}{bindings}
  <wsdl:service name="{name}">{ports}
  </wsdl:service>
</wsdl:definitions>
"""


S, I, D, OPT, MANY = "xs:string", "xs:int", "xs:decimal", ' minOccurs="0"', ' maxOccurs="unbounded"'
PRICEFEED_OPS = [
    ("GetCategories", [], [("category", "xs:anyType", MANY)], "The catalogue's public categories and their ids."),
    ("GetTradePrices", [("categoryId", I)], [("price", "xs:anyType", MANY)],
     "Trade prices of the released products of one category."),
]
ORDERSYNC_OPS = [
    ("AcknowledgeOrders", [("orderNumber", S, MANY)], [("relatesTo", S), ("received", I), ("acknowledged", I)],
     "Acknowledge orders received by the supplier's system. Every message carries a WS-Addressing wsa:MessageID "
     "(urn:uuid:…); a message already processed gets a nx:DuplicateMessage fault."),
]
SHIPMENT_OPS = [
    ("GetShipmentStatus", [("poNumber", S)], [("shipment", "xs:anyType", MANY)],
     "Tracking references recorded for a purchase order (PO-…)."),
]
RETURNS_OPS = [
    ("OpenReturn", [("poNumber", S), ("sku", S), ("quantity", I), ("carrierInstructions", S, OPT)],
     [("rmaNumber", S), ("status", S)], "Open a return of goods to the supplier. Returns an RMA number."),
    ("GetReturn", [("rmaNumber", S)], [("rmaNumber", S), ("status", S), ("carrierInstructions", S)],
     "The status of a return."),
]
RETURNS_WSDL_ONLY = [
    ("ScheduleCollection", [("rmaNumber", S)], [("rmaNumber", S), ("status", S)],
     "Plan the carrier collection of an open return. The collection planner groups returns that share carrier "
     "instructions; it runs after the response."),
]
INVOICE_OPS = [
    ("SubmitInvoice", [("poNumber", S), ("line", "xs:anyType", MANY)], [("invoiceNumber", S), ("status", S)],
     "Submit an invoice: a purchase order and 1 to 10 lines, each a reference (your line reference or our SKU) and "
     "an amount."),
    ("GetInvoice", [("invoiceNumber", S)], [("invoiceNumber", S), ("poNumber", S), ("line", "xs:anyType", MANY)],
     "An invoice as received."),
]
RECONCILE_OPS = [
    ("ReconcileInvoice", [("invoiceNumber", S)], [("invoiceNumber", S), ("line", "xs:anyType", MANY)],
     "Match each line reference of an invoice against NexaMart's sales (accounts payable)."),
]
PRICING_OPS = [
    ("SubmitPriceChange", [("sku", S), ("newPrice", D), ("reason", S)], [("changeId", S), ("status", S)],
     "Request a change of a product's list price; the pricing team reviews it."),
    ("GetPriceChange", [("changeId", S)], [("changeId", S), ("sku", S), ("newPrice", D), ("reason", S), ("status", S)],
     "A price-change request as submitted."),
]
TRANSFER_OPS = [
    ("RequestTransfer", [("fromStore", S), ("toStore", S), ("sku", S), ("quantity", I)],
     [("transferId", S), ("status", S)], "Request a stock transfer between two locations."),
    ("GetTransfer", [("transferId", S)], [("transferId", S), ("status", S)], "A transfer request."),
]
TRANSFER_INTERNAL_OPS = [
    ("ListTransferManifests", [("warehouseCode", S)], [("manifest", "xs:anyType", MANY)],
     "Internal: transfer manifests of one distribution centre (warehouse tooling)."),
]


def legacy_wsdl(location: str) -> str:
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<wsdl:definitions name="LegacyPriceListService" targetNamespace="{LP}"
  xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/" xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/"
  xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:soapenc="{SOAPENC}" xmlns:tns="{LP}">
  <wsdl:documentation>NexaMart price list for supplier ERP systems (2009). SOAP 1.1, rpc/encoded (section 5):
    arrays are soapenc:Array, and multi-reference values may be sent as href references to multiRef elements.
  </wsdl:documentation>
  <wsdl:types>
    <xsd:schema targetNamespace="{LP}">
      <xsd:simpleType name="Sku"><xsd:restriction base="xsd:string"><xsd:pattern value="[A-Z]{{3}}-[0-9]{{5}}"/>
      </xsd:restriction></xsd:simpleType>
      <xsd:complexType name="ArrayOfSku"><xsd:complexContent><xsd:restriction base="soapenc:Array">
        <xsd:attribute ref="soapenc:arrayType" wsdl:arrayType="tns:Sku[]"/></xsd:restriction></xsd:complexContent>
      </xsd:complexType>
      <xsd:complexType name="PriceLine"><xsd:all><xsd:element name="sku" type="xsd:string"/>
        <xsd:element name="name" type="xsd:string"/><xsd:element name="price" type="xsd:decimal"/></xsd:all>
      </xsd:complexType>
      <xsd:complexType name="ArrayOfPriceLine"><xsd:complexContent><xsd:restriction base="soapenc:Array">
        <xsd:attribute ref="soapenc:arrayType" wsdl:arrayType="tns:PriceLine[]"/></xsd:restriction></xsd:complexContent>
      </xsd:complexType>
    </xsd:schema>
  </wsdl:types>
  <wsdl:message name="GetPricesRequest"><wsdl:part name="skus" type="tns:ArrayOfSku"/></wsdl:message>
  <wsdl:message name="GetPricesResponse"><wsdl:part name="return" type="tns:ArrayOfPriceLine"/></wsdl:message>
  <wsdl:portType name="LegacyPriceListPort">
    <wsdl:operation name="GetPrices"><wsdl:documentation>List prices of 1 to 10 SKUs.</wsdl:documentation>
      <wsdl:input message="tns:GetPricesRequest"/><wsdl:output message="tns:GetPricesResponse"/></wsdl:operation>
  </wsdl:portType>
  <wsdl:binding name="LegacyPriceListSoap" type="tns:LegacyPriceListPort">
    <soap:binding style="rpc" transport="http://schemas.xmlsoap.org/soap/http"/>
    <wsdl:operation name="GetPrices"><soap:operation soapAction="{LP}#GetPrices"/>
      <wsdl:input><soap:body use="encoded" namespace="{LP}" encodingStyle="{SOAPENC}"/></wsdl:input>
      <wsdl:output><soap:body use="encoded" namespace="{LP}" encodingStyle="{SOAPENC}"/></wsdl:output>
    </wsdl:operation>
  </wsdl:binding>
  <wsdl:service name="LegacyPriceListService">
    <wsdl:port name="LegacyPriceListSoap" binding="tns:LegacyPriceListSoap"><soap:address location="{location}"/></wsdl:port>
  </wsdl:service>
</wsdl:definitions>
"""


WSS = " Every request carries a WS-Security UsernameToken (the sandbox supplier account on the Suppliers page)."


def _wsdl_for(service: str, location: str, variant: str) -> str:
    if service == "PriceFeedService":
        return _wsdl(service, PF, "Trade prices for partner systems. Requests pass the partner XML gateway.",
                     PRICEFEED_OPS, location)
    if service == "OrderSyncService":
        return _wsdl(service, OS, "Order acknowledgements from supplier systems, with WS-Addressing." + WSS,
                     ORDERSYNC_OPS, location)
    if service == "LegacyPriceListService":
        return legacy_wsdl(location)
    if service == "ShipmentService":
        return _wsdl(service, SH, "Shipment status for purchase orders." + WSS + " Support may ask you to add the "
                     "nx:Diagnostics header declared in the binding.", SHIPMENT_OPS, location, header=True)
    if service == "ReturnsService":
        return _wsdl(service, RT, "Returns of goods to suppliers." + WSS, RETURNS_OPS + RETURNS_WSDL_ONLY, location)
    if service == "InvoiceService":
        return _wsdl(service, IV, "Supplier invoices and their reconciliation (accounts payable)." + WSS, INVOICE_OPS,
                     location, extra_ports=[("InvoiceReconcile", "/reconcile", RECONCILE_OPS)])
    if service == "PricingService":
        return _wsdl(service, PC, "Price-change requests from suppliers." + WSS, PRICING_OPS, location)
    if service == "TransferService":
        if variant == "internal":
            return _wsdl("TransferInternal", TRI, "Internal warehouse operations of TransferService (same endpoint)."
                         + WSS, TRANSFER_INTERNAL_OPS, location)
        imports = (f'\n  <wsdl:import namespace="{TRI}" location="{location}?wsdl=internal"/>')
        return _wsdl(service, TR, "Stock transfers between NexaMart locations." + WSS, TRANSFER_OPS, location,
                     imports=imports)
    raise KeyError(service)


def _docs(ops: list) -> list:
    return [(op, op, f"{op}Response", d) for op, _, _, d in ops]


# ---------------------------------------------------------------------- services
SERVICES = {
    "PriceFeedService": {"ns": PF, "auth": False, "gateway": True, "docs": _docs(PRICEFEED_OPS),
                         "summary": "Trade prices for partner systems, through the partner XML gateway. No sign-in.",
                         "ops": {"GetCategories": (PF, "GetCategories", op_categories),
                                 "GetTradePrices": (PF, "GetTradePrices", op_trade_prices)}},
    "OrderSyncService": {"ns": OS, "auth": True, "docs": _docs(ORDERSYNC_OPS),
                         "summary": "Order acknowledgements with WS-Addressing message ids. WS-Security.",
                         "ops": {"AcknowledgeOrders": (OS, "AcknowledgeOrders", op_acknowledge)}},
    "LegacyPriceListService": {"ns": LP, "auth": False, "docs": [("GetPrices", "GetPrices", "GetPricesResponse",
                                                                 "List prices of 1 to 10 SKUs (rpc/encoded).")],
                               "summary": "The 2009 price list for older ERP systems (rpc/encoded). No sign-in.",
                               "ops": {"GetPrices": (LP, "GetPrices", op_legacy_prices)}},
    "ShipmentService": {"ns": SH, "auth": True, "docs": _docs(SHIPMENT_OPS),
                        "summary": "Shipment status of purchase orders. WS-Security.",
                        "ops": {"GetShipmentStatus": (SH, "GetShipmentStatus", op_shipment_status)}},
    "ReturnsService": {"ns": RT, "auth": True, "docs": _docs(RETURNS_OPS),
                       "summary": "Returns of goods to suppliers. WS-Security.",
                       "ops": {"OpenReturn": (RT, "OpenReturn", op_open_return),
                               "GetReturn": (RT, "GetReturn", op_get_return),
                               "ScheduleCollection": (RT, "ScheduleCollection", op_schedule_collection)}},
    "InvoiceService": {"ns": IV, "auth": True, "docs": _docs(INVOICE_OPS),
                       "summary": "Supplier invoices. WS-Security.",
                       "ops": {"SubmitInvoice": (IV, "SubmitInvoice", op_submit_invoice),
                               "GetInvoice": (IV, "GetInvoice", op_get_invoice)},
                       "ports": {"reconcile": {"ReconcileInvoice": (IV, "ReconcileInvoice", op_reconcile_invoice)}}},
    "PricingService": {"ns": PC, "auth": True, "docs": _docs(PRICING_OPS), "list_actions": True,
                       "summary": "Price-change requests. WS-Security.",
                       "ops": {"SubmitPriceChange": (PC, "SubmitPriceChange", op_submit_price_change),
                               "GetPriceChange": (PC, "GetPriceChange", op_get_price_change),
                               "PreviewPriceChange": (PC, "PreviewPriceChange", op_preview_price_change)}},
    "TransferService": {"ns": TR, "auth": True, "docs": _docs(TRANSFER_OPS),
                        "summary": "Stock transfers between locations. WS-Security.",
                        "ops": {"RequestTransfer": (TR, "RequestTransfer", op_request_transfer),
                                "GetTransfer": (TR, "GetTransfer", op_get_transfer),
                                "ListTransferManifests": (TRI, "ListTransferManifests", op_transfer_manifests)}},
}


def _parse(service: str, spec: dict, ops: dict, action: str) -> Call:
    from defusedxml import ElementTree as SafeET
    from defusedxml.common import DefusedXmlException

    raw = request.get_data()
    try:
        root = SafeET.fromstring(raw, forbid_dtd=True, forbid_entities=True, forbid_external=True)
    except DefusedXmlException:
        raise Fault(True, "DTDs and entity declarations are not accepted.") from None
    except SafeET.ParseError as e:
        raise Fault(True, f"The XML could not be read: {e}") from None
    if root.tag != f"{{{SOAP11}}}Envelope":
        raise Fault(True, "Send a SOAP 1.1 envelope (text/xml with a SOAPAction header).")
    header, body = root.find(f"{{{SOAP11}}}Header"), root.find(f"{{{SOAP11}}}Body")
    if body is None or len(body) == 0:
        raise Fault(True, "The SOAP Body is empty.")
    element = body[0]

    def unknown(message: str) -> Fault:
        if spec.get("list_actions"):  # this endpoint tells clients what it does accept
            accepted = ", ".join(f"{ns}#{op}" for op, (ns, _, _) in ops.items())
            message += f" This endpoint accepts: {accepted}."
        return Fault(True, message)

    if action:
        ns, _, op = action.rpartition("#")
        if op not in ops or ops[op][0] != ns:
            raise unknown(f"Unknown SOAPAction {action!r}.")
    else:
        op = next((name for name, (ns, el, _) in ops.items() if element.tag == f"{{{ns}}}{el}"), "")
        if not op:
            raise unknown(f"{service} has no operation for {element.tag}.")
    ns, local, _ = ops[op]
    if element.tag != f"{{{ns}}}{local}":
        raise Fault(True, f"The action {op} takes a {{{ns}}}{local} element.")
    call = Call(service=service, version="1.1", action=action, operation=op, body=element, header=header, raw=raw)
    call.envelope_body = body
    return call


def serve(service: str, port: str = ""):
    spec = SERVICES[service]
    ops = spec["ports"][port] if port else spec["ops"]
    if request.method == "GET":
        args = {k.lower(): v for k, v in request.args.items()}
        if "wsdl" in args:
            location = request.host_url.rstrip("/") + f"/soap/{service}"
            return Response(_wsdl_for(service, location, args["wsdl"]), content_type="text/xml; charset=utf-8")
        return render_template("developers/soap_service.html", name=service, spec=spec)
    if (request.mimetype or "").lower() != "text/xml":
        resp = _fault("1.1", Fault(True, "This service speaks SOAP 1.1: send text/xml with a SOAPAction header."))
        resp.status_code = 415
        return resp
    action = (request.headers.get("SOAPAction") or "").strip().strip('"')
    try:
        if spec.get("gateway"):
            xml_gateway(request.get_data())
        call = _parse(service, spec, ops, action)
        ctx = g.ctx
        if spec["auth"]:
            call.user = _authenticate(call, ctx)
        return _envelope("1.1", ops[call.operation][2](call, ctx))
    except Fault as f:
        return _fault("1.1", f)
    except DatabaseError as err:
        ref = _reference()
        log.warning("SOAP database error %s on %s: %s", ref, request.path, err.engine_message)
        detail = err.engine_message if g.ctx.verbose_errors else None
        return _fault("1.1", Fault(False, f"The request could not be completed (reference {ref}).", detail))


def _route(service: str):
    def view():
        return serve(service)

    view.__name__ = f"service_{service}"
    bp.add_url_rule(f"/{service}", view.__name__, view, methods=["GET", "POST"])


for _name in SERVICES:
    _route(_name)


@bp.route("/InvoiceService/reconcile", methods=["GET", "POST"])
def invoice_reconcile():
    return serve("InvoiceService", "reconcile")
