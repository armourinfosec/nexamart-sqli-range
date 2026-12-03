"""The shop's APIs outside any one lab: documents, ways in from the shop, authentication, the JSON error contract,
XML parsing and the batch endpoint. The labs themselves are tested in test_labs.py (vulnerable solves, secure blocks).
"""
from __future__ import annotations

import re

import pytest

from conftest import login


def _client(env, lab_id: str = "REST-06", mode: str = "secure"):
    """A shop client bound to a fresh instance of an API lab (REST-06 runs on SQLite, so no server is needed)."""
    from nexamart.labs import catalog

    env.require(catalog.get(lab_id).engine)
    env.fresh(lab_id)
    return env.client(lab_id, mode)


def test_rest_api_is_documented_and_the_kiosk_endpoint_only_in_the_changelog(env):
    c = _client(env)
    doc = c.get("/api/openapi.json")
    assert doc.status_code == 200 and doc.is_json
    spec = doc.get_json()
    assert spec["openapi"].startswith("3.") and spec["servers"][0]["url"] == "/api/v2"
    for path in ("/products", "/products/{id}/reviews", "/products/lookup", "/stores", "/orders/status",
                 "/coupons/check", "/batch", "/support/tickets/{number}", "/support/tickets/{number}/suggestions"):
        assert path in spec["paths"], path
    assert "patch" in spec["paths"]["/support/tickets/{number}"]
    assert "kiosk" not in doc.get_data(as_text=True)
    assert c.get("/api/docs/openapi.json").get_json() == spec
    v1 = c.get("/api/docs/openapi-v1.json").get_json()
    assert v1["paths"]["/products"]["get"]["deprecated"] is True
    listing = c.get("/api/docs/").get_data(as_text=True)
    for name in ("openapi.json", "openapi-v1.json", "CHANGELOG.md"):
        assert f'href="{name}"' in listing
    changelog = c.get("/api/docs/CHANGELOG.md")
    assert changelog.mimetype == "text/markdown" and "/api/v2/kiosk/products" in changelog.get_data(as_text=True)
    assert c.get("/api/v2/kiosk/products", query_string={"barcode": "AUD-10013"}).get_json()["items"][0]["sku"] == "AUD-10013"


def test_v1_still_answers_and_says_it_is_deprecated(env):
    c = _client(env)
    r = c.get("/api/v1/products", query_string={"brand": "Aurevo"})
    assert r.status_code == 200 and r.headers["Deprecation"] == "true" and "Sunset" in r.headers
    assert 'rel="successor-version"' in r.headers["Link"]
    assert r.get_json()["products"] and all(p["brand"] == "Aurevo" for p in r.get_json()["products"])


def test_api_answers_and_errors_are_json(env):
    c = _client(env)
    assert c.get("/api").get_json()["current"] == "/api/v2"
    r = c.get("/api/v2/nope")
    assert r.status_code == 404 and r.get_json()["error"] == "not_found"
    r = c.patch("/api/v2/support/tickets/SUP-20487", json={"subject": "x"})
    assert r.status_code == 405 and "X-HTTP-Method-Override" in r.get_json()["message"]
    r = c.get("/api/v2/products", query_string={"fields": "sku,password_hash"})
    assert r.status_code == 422 and r.get_json()["allowed"] == ["brand", "category", "id", "name", "price", "rating", "sku"]
    assert c.get("/api/v2/products", query_string={"fields": "sku,price"}).get_json()["products"][0].keys() == {"sku", "price"}
    assert c.post("/api/v2/products/lookup", data="x", content_type="text/plain").status_code == 415
    assert c.post("/api/v2/products/lookup", json={"skus": "AUD-10013"}).status_code == 422
    assert c.get("/api/v2/stores", headers={"X-Store-Region": "1 OR 1=1"}).status_code == 400
    assert c.get("/api/v2/products/1/reviews", query_string={"cursor": "%%%"}).status_code == 400


def test_api_paths_skip_the_page_csrf_token_but_pages_still_need_it(env):
    c = _client(env)
    r = c.post("/api/v2/orders/status", data={"order_number": "NX-1", "postal_code": "00000"})
    assert r.status_code == 200 and r.get_json() == {"orders": []}
    assert c.post("/cart/add", data={"product_id": "1", "qty": "1"}).status_code == 400


def test_xml_bodies_refuse_dtds_and_entities_but_take_character_references_and_cdata(env):
    c = _client(env)
    url, xml = "/api/v2/orders/status", {"Content-Type": "application/xml"}
    ok = c.post(url, headers=xml, data="<r><orderNumber>&#78;X-1</orderNumber><postalCode><![CDATA[00000]]></postalCode></r>")
    assert ok.status_code == 200 and ok.get_json() == {"orders": []}
    for body in ('<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x "NX-1">]><r><orderNumber>&x;</orderNumber></r>',
                 '<!DOCTYPE r SYSTEM "http://127.0.0.1:9/x.dtd"><r/>',
                 '<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]><r>&x;</r>'):
        r = c.post(url, headers=xml, data=body)
        assert r.status_code == 400 and r.get_json()["error"] == "invalid_xml", body
    assert c.post(url, headers={"Content-Type": "text/csv"}, data="a,b").status_code == 415


def test_edge_policy_applies_to_direct_requests_and_batch_items_run_inside_the_api(env):
    c = _client(env)
    blocked = c.get("/api/v2/coupons/check", query_string={"code": "WELCOME10'"})
    assert blocked.status_code == 403 and blocked.get_json()["error"] == "request_blocked"
    assert c.get("/api/v2/coupons/check", query_string={"code": "WELCOME10"}).get_json() == {"code": "WELCOME10", "valid": True}
    items = [{"id": "a", "method": "GET", "path": "/api/v2/coupons/check?code=WELCOME10"},
             {"id": "b", "method": "GET", "path": "/api/v2/coupons/check?code=WELCOME10'"},
             {"id": "c", "method": "GET", "path": "/api/v2/kiosk/products?barcode=AUD-10013"},
             {"id": "d", "method": "POST", "path": "/api/v2/coupons/check?code=WELCOME10"},
             {"id": "e", "method": "GET", "path": "/api/v2/batch"},
             {"id": "f", "method": "GET", "path": "/account"}]
    out = {r["id"]: r for r in c.post("/api/v2/batch", json={"requests": items}).get_json()["responses"]}
    assert out["a"]["status"] == 200 and out["a"]["body"]["valid"] is True
    assert out["b"]["status"] == 200 and out["b"]["body"]["valid"] is False  # past the policy; the bound query finds nothing
    assert out["c"]["status"] == 200 and out["c"]["body"]["items"][0]["sku"] == "AUD-10013"  # same lab database
    assert out["d"]["status"] == 405 and out["e"]["status"] == 400 and out["f"]["status"] == 400
    assert c.post("/api/v2/batch", json={"requests": [{"path": "/api/v2/stores"}] * 101}).status_code == 422


def test_api_key_from_the_account_page_authenticates_account_endpoints(env):
    c = _client(env)
    assert c.get("/api/v2/account").status_code == 401
    assert c.get("/api/v2/account", headers={"Authorization": "Bearer nxk_42_" + "0" * 24}).status_code == 401
    login(c, "casey.morgan", "NexaShop!24")
    page = c.get("/account").get_data(as_text=True)
    key = re.search(r'value="(nxk_42_[0-9a-f]{24})"', page).group(1)
    assert 'id="api-key"' in page and "Developers" in page
    other = env.client("REST-06", "secure")  # a client with no shop sign-in: the key alone identifies the customer
    me = other.get("/api/v2/account", headers={"Authorization": f"Bearer {key}"}).get_json()
    assert me["username"] == "casey.morgan"
    assert other.get("/api/v2/account", headers={"X-Api-Key": key}).get_json()["id"] == 42
    tickets = other.get("/api/v2/support/tickets", headers={"Authorization": f"Bearer {key}"}).get_json()["tickets"]
    assert {"SUP-20487", "SUP-20494"} <= {t["ticket_number"] for t in tickets}
    url = "/api/v2/support/tickets/SUP-20487"
    auth = {"Authorization": f"Bearer {key}"}
    assert other.post(url, headers=auth, json={"subject": "Late parcel"}).status_code == 405  # POST without override
    r = other.post(url, headers={**auth, "X-HTTP-Method-Override": "PATCH"}, json={"subject": "Late parcel"})
    assert r.status_code == 200 and r.get_json()["subject"] == "Late parcel"
    from nexamart.storefront.context import lab_database

    db = lab_database(env.settings, env.state.instance("REST-06"))
    foreign = db.scalar("SELECT ticket_number FROM support_tickets WHERE user_id <> 42 ORDER BY id")
    db.close()
    assert other.get(f"/api/v2/support/tickets/{foreign}", headers=auth).status_code == 404  # another customer's


def test_developers_page_is_linked_from_every_shop_page(env):
    c = _client(env)
    home = c.get("/").get_data(as_text=True)
    assert 'href="/developers"' in home
    page = c.get("/developers").get_data(as_text=True)
    for text in ("/api/openapi.json", "/api/docs/", "X-HTTP-Method-Override", "/api/v2/batch"):
        assert text in page, text


# ---------------------------------------------------------------------- SOAP
SOAP11 = "http://schemas.xmlsoap.org/soap/envelope/"
SOAP12 = "http://www.w3.org/2003/05/soap-envelope"
INV = "urn:nexamart:supplier:inventory:2024"
REP = "urn:nexamart:supplier:replenishment:2024"
WSSE = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"
WSU = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd"


def _soap(c, service: str, action: str, body: str, header: str = "", prolog: str = ""):
    ns = INV if service == "InventoryService" else REP
    env = (f'{prolog}<soap:Envelope xmlns:soap="{SOAP11}" xmlns:inv="{INV}" xmlns:rep="{REP}" xmlns:wsse="{WSSE}" '
           f'xmlns:wsu="{WSU}">{header}<soap:Body>{body}</soap:Body></soap:Envelope>')
    return c.post(f"/soap/{service}", data=env.encode(),
                  headers={"Content-Type": "text/xml; charset=utf-8", "SOAPAction": f'"{ns}#{action}"'})


def _token(nonce: str, password: str = "NxSandbox-2024", digest: bool = False, created: str = "") -> str:
    kind = "PasswordDigest" if digest else "PasswordText"
    return ("<soap:Header><wsse:Security><wsse:UsernameToken><wsse:Username>sandbox.supplier</wsse:Username>"
            f'<wsse:Password Type="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-username-token-profile-1.0#{kind}">'
            f"{password}</wsse:Password><wsse:Nonce>{nonce}</wsse:Nonce><wsu:Created>{created}</wsu:Created>"
            "</wsse:UsernameToken></wsse:Security></soap:Header>")


def test_soap_services_publish_wsdls_and_the_suppliers_page_leads_to_them(env):
    import xml.etree.ElementTree as ET

    c = _client(env, "SOAP-02")
    W = "{http://schemas.xmlsoap.org/wsdl/}"
    r = c.get("/soap/InventoryService?wsdl")
    assert r.status_code == 200 and r.mimetype == "text/xml"
    doc = ET.fromstring(r.data)
    ops = [o.get("name") for o in doc.find(f"{W}portType").findall(f"{W}operation")]
    assert ops == ["GetStoreStock", "Search", "SearchArchive", "ListCatalogue", "FindProducts", "CheckAvailability"]
    assert [b.get("name") for b in doc.findall(f"{W}binding")] == ["InventoryServiceSoap", "InventoryServiceSoap12"]
    assert f'soapAction="{INV}#SearchArchive"' in r.get_data(as_text=True)
    rep = c.get("/soap/ReplenishmentService?WSDL").get_data(as_text=True)
    assert 'targetNamespace="urn:nexamart:supplier:ext:2024"' in rep and 'ref="ext:trackingRef"' in rep
    assert "UsernameToken" in rep
    page = c.get("/soap/InventoryService").get_data(as_text=True)
    assert "CheckAvailability" in page and "?wsdl" in page
    suppliers = c.get("/suppliers").get_data(as_text=True)
    for text in ("sandbox.supplier", "NxSandbox-2024", "/soap/InventoryService?wsdl", "/soap/ReplenishmentService?wsdl"):
        assert text in suppliers, text
    assert 'href="/suppliers"' in c.get("/").get_data(as_text=True)


def test_soap_parser_refuses_dtds_and_entities_but_takes_character_references_and_cdata(env):
    c = _client(env, "SOAP-02")
    ok = _soap(c, "InventoryService", "Search", "<inv:Search><inv:term>&#65;ur<![CDATA[evo]]></inv:term></inv:Search>")
    assert ok.status_code == 200 and ok.mimetype == "text/xml" and b"<inv:brand>Aurevo</inv:brand>" in ok.data
    for prolog in ('<!DOCTYPE x [<!ENTITY a "Aurevo">]>',
                   '<!DOCTYPE x SYSTEM "http://127.0.0.1:9/x.dtd">',
                   '<!DOCTYPE x [<!ENTITY a SYSTEM "file:///etc/passwd">]>',
                   '<!DOCTYPE x [<!ENTITY a "aa"><!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;">]>'):
        r = _soap(c, "InventoryService", "Search", "<inv:Search><inv:term>x</inv:term></inv:Search>", prolog=prolog)
        assert r.status_code == 500 and b"<faultcode>soap:Client</faultcode>" in r.data, prolog
        assert b"DTDs and entity declarations are not accepted" in r.data and b"root:" not in r.data, prolog


def test_soap_versions_actions_and_faults(env):
    c = _client(env, "SOAP-02")
    body = "<inv:Search><inv:term>Aurevo</inv:term></inv:Search>"
    env12 = f'<env:Envelope xmlns:env="{SOAP12}" xmlns:inv="{INV}"><env:Body>{body}</env:Body></env:Envelope>'
    r = c.post("/soap/InventoryService", data=env12, headers={"Content-Type": f'application/soap+xml; action="{INV}#Search"'})
    assert r.status_code == 200 and r.mimetype == "application/soap+xml" and SOAP12.encode() in r.data
    r = c.post("/soap/InventoryService", data=env12, headers={"Content-Type": "text/xml", "SOAPAction": ""})
    assert r.status_code == 500 and b"soap:VersionMismatch" in r.data
    r = c.post("/soap/InventoryService", data=env12, headers={"Content-Type": f'application/soap+xml; action="{INV}#Nope"'})
    assert r.status_code == 400 and b"env:Sender" in r.data and b"Unknown action" in r.data
    assert b"Unknown SOAPAction" in _soap(c, "InventoryService", "Nope", body).data
    assert b"does not take a Search element" in _soap(c, "InventoryService", "CheckAvailability", body).data
    assert c.post("/soap/InventoryService", data="{}", content_type="application/json").status_code == 415
    assert c.get("/soap/NoSuchService").status_code == 404
    unqualified = (f'<soap:Envelope xmlns:soap="{SOAP11}"><soap:Body><Search xmlns="{INV}"><term>Aurevo</term></Search>'
                   "</soap:Body></soap:Envelope>")
    r = c.post("/soap/InventoryService", data=unqualified, headers={"Content-Type": "text/xml"})  # no SOAPAction: by element
    assert r.status_code == 200 and b"Aurevo" in r.data
    r = _soap(c, "InventoryService", "CheckAvailability", "<inv:CheckAvailability><inv:sku>AUD-10013'</inv:sku></inv:CheckAvailability>")
    assert b"input filter" in r.data
    r = _soap(c, "InventoryService", "CheckAvailability", "<inv:CheckAvailability><inv:sku>AUD-10013</inv:sku></inv:CheckAvailability>")
    assert b"<inv:available>true</inv:available>" in r.data


def test_ws_security_is_required_and_nonces_are_single_use(env):
    import base64
    import hashlib
    import os

    c = _client(env, "SOAP-02")
    body = "<rep:GetReplenishmentPlan><rep:storeCode>BOS-SEA</rep:storeCode></rep:GetReplenishmentPlan>"
    r = _soap(c, "ReplenishmentService", "GetReplenishmentPlan", body)
    assert b"<faultcode>wsse:InvalidSecurity</faultcode>" in r.data
    nonce = base64.b64encode(os.urandom(16)).decode()
    r = _soap(c, "ReplenishmentService", "GetReplenishmentPlan", body, _token(nonce, password="wrong"))
    assert b"<faultcode>wsse:FailedAuthentication</faultcode>" in r.data
    nonce = base64.b64encode(os.urandom(16)).decode()
    r = _soap(c, "ReplenishmentService", "GetReplenishmentPlan", body, _token(nonce))
    assert r.status_code == 200 and b"GetReplenishmentPlanResponse" in r.data
    r = _soap(c, "ReplenishmentService", "GetReplenishmentPlan", body, _token(nonce))
    assert b"The nonce has already been used" in r.data
    raw, created = os.urandom(16), "2026-01-01T00:00:00Z"
    digest = base64.b64encode(hashlib.sha1(raw + created.encode() + b"NxSandbox-2024").digest()).decode()
    r = _soap(c, "ReplenishmentService", "GetReplenishmentPlan", body,
              _token(base64.b64encode(raw).decode(), digest, digest=True, created=created))
    assert r.status_code == 200, r.data
    shipment = ('<rep:ConfirmShipment xmlns:ext="urn:nexamart:supplier:ext:2024"><rep:poNumber>PO-1</rep:poNumber>'
                "<rep:storeCode>BOS-SEA</rep:storeCode><rep:sku>AUD-10013</rep:sku><rep:quantity>1</rep:quantity>{ref}"
                "</rep:ConfirmShipment>")
    tok = lambda: _token(base64.b64encode(os.urandom(16)).decode())  # noqa: E731
    r = _soap(c, "ReplenishmentService", "ConfirmShipment", shipment.format(ref="<rep:trackingRef>1Z9</rep:trackingRef>"), tok())
    assert b"<rep:trackingSubscribed>false</rep:trackingSubscribed>" in r.data  # only read in the extension namespace
    r = _soap(c, "ReplenishmentService", "ConfirmShipment", shipment.format(ref="<ext:trackingRef>1Z9</ext:trackingRef>"), tok())
    assert b"<rep:trackingSubscribed>true</rep:trackingSubscribed>" in r.data


# ---------------------------------------------------------------------- GraphQL (NexaMart Next)
def _gql(c, query: str, variables: dict | None = None):
    return c.post("/graphql", json={"query": query, **({"variables": variables} if variables is not None else {})})


def test_graphql_schema_is_open_to_introspection_except_where_a_lab_switches_it_off(env):
    c = _client(env, "GQL-02")
    r = _gql(c, "{ __schema { queryType { fields { name } } mutationType { fields { name } } } }")
    assert r.status_code == 200
    schema = r.get_json()["data"]["__schema"]
    queries = {f["name"] for f in schema["queryType"]["fields"]}
    assert {"products", "deals", "productSearch", "usernameAvailable", "promotion", "stockAudit", "me"} <= queries
    assert {f["name"] for f in schema["mutationType"]["fields"]} == {"updateProfile", "applyPromotion"}
    kinds = _gql(c, '{ __type(name: "DateTime") { kind } j: __type(name: "JSON") { kind } }').get_json()["data"]
    assert kinds == {"__type": {"kind": "SCALAR"}, "j": {"kind": "SCALAR"}}
    off = _client(env, "GQL-07")  # this lab's scenario: introspection off, suggestions still on
    r = _gql(off, "{ __schema { queryType { name } } }")
    assert r.status_code == 400 and "introspection has been disabled" in r.get_json()["errors"][0]["message"]
    assert "Did you mean 'stockAudit'?" in _gql(off, "{ stockaudit }").get_json()["errors"][0]["message"]


def test_graphql_over_get_is_for_queries_only_and_post_must_be_json(env):
    c = _client(env, "GQL-02")
    r = c.get("/graphql", query_string={"query": "query($t: String!) { deals(tag: $t) { sku name price } }",
                                        "variables": '{"t": "audio"}'})
    assert r.status_code == 200 and r.is_json and isinstance(r.get_json()["data"]["deals"], list)
    r = c.get("/graphql", query_string={"query": 'mutation { applyPromotion(code: "WELCOME10") { code } }'})
    assert r.status_code == 405 and r.get_json()["errors"][0]["message"] == "Mutations need POST."
    assert c.get("/graphql", query_string={"query": "{ products { sku } }", "variables": "{"}).status_code == 400
    r = c.post("/graphql", data="query={ products { sku } }", content_type="application/x-www-form-urlencoded")
    assert r.status_code == 415 and r.is_json
    r = _gql(c, "{ products { sku ")
    assert r.status_code == 400 and "Syntax Error" in r.get_json()["errors"][0]["message"]
    r = _gql(c, "{ products { password } }")
    assert r.status_code == 400 and "Cannot query field 'password'" in r.get_json()["errors"][0]["message"]
    r = _gql(c, "{ me { username } }")
    assert r.status_code == 200 and r.get_json()["data"] == {"me": None}


def test_graphql_username_checks_are_limited_per_http_request_not_per_alias(env):
    c = _client(env, "GQL-02")
    r = _gql(c, '{ a: usernameAvailable(username: "administrator") b: usernameAvailable(username: "nosuchuser") }')
    assert r.get_json()["data"] == {"a": False, "b": True}
    for _ in range(9):
        assert _gql(c, '{ usernameAvailable(username: "nosuchuser") }').status_code == 200
    r = _gql(c, '{ usernameAvailable(username: "nosuchuser") }')
    assert r.status_code == 429 and "Too many username checks" in r.get_json()["errors"][0]["message"]
    assert _gql(c, "{ products { sku } }").status_code == 200  # other queries are not limited
    other = _client(env, "GQL-02")  # a different browser session has its own allowance
    assert _gql(other, '{ usernameAvailable(username: "nosuchuser") }').status_code == 200


def test_graphql_scalars_mutations_and_errors(env):
    from conftest import login

    c = _client(env, "GQL-02")
    login(c, "casey.morgan", "NexaShop!24")
    orders = _gql(c, '{ me { username orders(placedAfter: "2024-01-01T00:00:00") { orderNumber placedAt } } }').get_json()
    assert orders["data"]["me"]["username"] == "casey.morgan" and orders["data"]["me"]["orders"]
    r = _gql(c, '{ me { orders(placedAfter: "yesterday") { orderNumber } } }')
    assert r.status_code == 400 and "DateTime cannot represent" in r.get_json()["errors"][0]["message"]
    r = _gql(c, '{ me { orders(placedAfter: "2024-01-01 nonsense") { orderNumber } } }').get_json()
    assert "not a valid DateTime" in r["errors"][0]["message"]  # the secure resolver parses the whole value
    r = _gql(c, "mutation($i: ProfileInput!) { updateProfile(input: $i) { firstName lastName } }",
             {"i": {"firstName": "Casey", "lastName": "Morgan-Lee"}}).get_json()
    assert r["data"]["updateProfile"] == {"firstName": "Casey", "lastName": "Morgan-Lee"}
    r = _gql(c, "mutation($i: ProfileInput!) { updateProfile(input: $i) { lastName } }", {"i": {"lastName": ""}}).get_json()
    assert "1 to 60 characters" in r["errors"][0]["message"]
    search = "query($f: JSON!) { productSearch(filter: $f) { sku price } }"
    found = _gql(c, search, {"f": {"brand": "Aurevo", "maxPrice": 300}}).get_json()["data"]["productSearch"]
    assert found and all(p["price"] <= 300 for p in found)
    assert _gql(c, search, {"f": {"brand": "Aurevo'"}}).get_json()["data"]["productSearch"] == []
    r = _gql(c, "query($f: JSON!) { productSearch(filter: $f) { sku } }", {"f": "Aurevo"}).get_json()
    assert "filter must be an object" in r["errors"][0]["message"]
    anon = _client(env, "GQL-02")
    r = _gql(anon, 'mutation { updateProfile(input: {lastName: "x"}) { lastName } }').get_json()
    assert r["errors"][0]["extensions"]["code"] == "UNAUTHENTICATED"


def test_graphql_database_errors_carry_a_reference_and_detail_only_where_the_lab_shows_errors(env):
    quiet = _client(env, "GQL-02", "vulnerable")
    r = _gql(quiet, 'query { deals(tag: "x\'") { sku } }').get_json()
    assert re.fullmatch(r"Internal error \(reference [0-9A-F]{8}\)", r["errors"][0]["message"])
    env.require("postgres")
    loud = _client(env, "GQL-07", "vulnerable")
    r = _gql(loud, 'query { stockAudit(warehouse: "x\'") { sku } }').get_json()
    assert re.match(r"Internal error \(reference [0-9A-F]{8}\): .+", r["errors"][0]["message"])


def test_next_client_and_explorer_are_linked_from_the_shop(env):
    from conftest import login

    c = _client(env, "GQL-02")
    assert 'href="/next"' in c.get("/").get_data(as_text=True)
    page = c.get("/next").get_data(as_text=True)
    for text in ('id="deals"', 'id="search"', 'id="browse-brand"', 'id="signup-check"', 'href="/next/explorer"',
                 "js/next.js"):
        assert text in page, text
    login(c, "casey.morgan", "NexaShop!24")
    page = c.get("/next").get_data(as_text=True)
    assert 'id="orders"' in page and 'id="deliveries"' in page and 'id="profile"' in page
    assert 'id="explorer"' in c.get("/next/explorer").get_data(as_text=True)
    script = c.get("/static/js/next.js").get_data(as_text=True)
    assert "/graphql" in script and "usernameAvailable" in script and "applyPromotion" not in script


def test_graphql_secure_builds_scope_deliveries_check_promotions_and_keep_stock_audit_for_staff(env):
    from conftest import csrf, login
    from nexamart.storefront.context import lab_database

    env.require("sqlite")
    inst = env.fresh("GQL-02")
    c = env.client("GQL-02", "secure")
    login(c, "casey.morgan", "NexaShop!24")
    own = {o["orderNumber"] for o in _gql(c, "{ me { orders { orderNumber } } }").get_json()["data"]["me"]["orders"]}
    mine = _gql(c, "{ me { deliveries { orderNumber } } }").get_json()["data"]["me"]["deliveries"]
    assert mine and {d["orderNumber"] for d in mine} <= own
    # Taking another customer's name does not show their deliveries: they are matched by customer id too.
    db = lab_database(env.settings, inst)
    other = db.one("SELECT o.ship_name FROM orders o JOIN users u ON u.id = o.user_id "
                   "WHERE u.username <> 'casey.morgan' AND o.ship_name LIKE '% %' ORDER BY o.id")["ship_name"]
    db.close()
    first, last = other.split(" ", 1)
    _gql(c, "mutation($i: ProfileInput!) { updateProfile(input: $i) { lastName } }",
         {"i": {"firstName": first, "lastName": last}})
    assert _gql(c, "{ me { deliveries { orderNumber } } }").get_json()["data"]["me"]["deliveries"] == []
    # Promotions: the same checks as the basket's promo-code box; a staff-only code is not found.
    c.post("/cart/add", data={"product_id": "3", "qty": "1", "csrf_token": csrf(c, "/products/3")})
    staff_code = inst["secrets"]["internal_coupon"]
    assert _gql(c, f'mutation {{ applyPromotion(code: "{staff_code}") {{ code }} }}').get_json()["data"] == {"applyPromotion": None}
    applied = _gql(c, 'mutation { applyPromotion(code: "WELCOME10") { code } }').get_json()["data"]["applyPromotion"]
    assert applied == {"code": "WELCOME10"} and "WELCOME10" in c.get("/cart").get_data(as_text=True)
    # stockAudit: staff only.
    audit = '{ stockAudit(warehouse: "DC-EDI") { warehouse sku quantity } }'
    assert _gql(c, audit).get_json()["errors"][0]["extensions"]["code"] == "FORBIDDEN"
    anon = env.client("GQL-02", "secure")
    assert _gql(anon, audit).get_json()["errors"][0]["extensions"]["code"] == "UNAUTHENTICATED"
    staff = env.client("GQL-02", "secure")
    login(staff, "administrator", inst["secrets"]["admin_password"])
    lines = _gql(staff, audit).get_json()["data"]["stockAudit"]
    assert lines and all(line["warehouse"] == "DC-EDI" for line in lines)


@pytest.mark.parametrize("lab_id", ["SOAP-04", "SOAP-08", "SOAP-02", "SOAP-07"])  # SQL Server, PostgreSQL, SQLite, MySQL
def test_ws_security_nonces_with_any_bytes_work_on_every_engine(env, lab_id):
    """Random nonces often contain a NUL byte, which PostgreSQL and SQL Server's driver cannot carry in a string."""
    import base64

    c = _client(env, lab_id)
    body = "<rep:GetReplenishmentPlan><rep:storeCode>BOS-SEA</rep:storeCode></rep:GetReplenishmentPlan>"
    nonce = base64.b64encode(b"\x00\x01\xff\xfe" + bytes(range(0x20, 0x2c))).decode()
    r = _soap(c, "ReplenishmentService", "GetReplenishmentPlan", body, _token(nonce))
    assert r.status_code == 200 and b"GetReplenishmentPlanResponse" in r.data, r.data
    r = _soap(c, "ReplenishmentService", "GetReplenishmentPlan", body, _token(nonce))
    assert b"The nonce has already been used" in r.data
