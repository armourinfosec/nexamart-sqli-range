"""The shop's APIs outside any one lab: documents, ways in from the shop, authentication, the JSON error contract,
XML parsing and the batch endpoint. The labs themselves are tested in test_labs.py (vulnerable solves, secure blocks).
"""
from __future__ import annotations

import re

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
