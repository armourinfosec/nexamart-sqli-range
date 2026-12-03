"""The mobile API's published documents: OpenAPI 3 for v2 and v1, and the changelog beside them in /api/docs/.

The kiosk barcode endpoint is deliberately missing from both OpenAPI documents (it is mentioned in the changelog
only), as an internal route often is on a real API.
"""
from __future__ import annotations

_ERR = {"description": "Error", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Error"}}}}


def _q(name: str, desc: str, required: bool = False, schema: dict | None = None) -> dict:
    return {"name": name, "in": "query", "required": required, "description": desc, "schema": schema or {"type": "string"}}


V2 = {
    "openapi": "3.0.3",
    "info": {
        "title": "NexaMart Mobile API",
        "version": "2.5.0",
        "description": "The API behind the NexaMart iOS and Android apps: catalogue, stores, order status, reviews, "
                       "coupons and the customer's support tickets. Account endpoints take the API key shown on "
                       "the customer's account page as a bearer token.",
    },
    "servers": [{"url": "/api/v2", "description": "Current"}],
    "components": {
        "securitySchemes": {"apiKey": {"type": "http", "scheme": "bearer", "bearerFormat": "nxk_<id>_<key>"}},
        "schemas": {
            "Error": {"type": "object", "properties": {"error": {"type": "string"}, "message": {"type": "string"}}},
            "Product": {"type": "object", "properties": {
                "id": {"type": "integer"}, "sku": {"type": "string"}, "name": {"type": "string"},
                "brand": {"type": "string"}, "price": {"type": "number"}, "rating": {"type": "number"},
                "category": {"type": "string"}}},
            "Review": {"type": "object", "properties": {
                "id": {"type": "integer"}, "author_name": {"type": "string"}, "title": {"type": "string"},
                "rating": {"type": "integer"}, "body": {"type": "string"}, "created_at": {"type": "string"}}},
            "Store": {"type": "object", "properties": {
                "code": {"type": "string"}, "name": {"type": "string"}, "kind": {"type": "string"},
                "city": {"type": "string"}, "address": {"type": "string"}}},
            "Ticket": {"type": "object", "properties": {
                "ticket_number": {"type": "string"}, "subject": {"type": "string"}, "category": {"type": "string"},
                "status": {"type": "string"}, "priority": {"type": "string"}}},
        },
    },
    "paths": {
        "/products": {"get": {
            "summary": "List released products",
            "parameters": [
                _q("category", "Category slug, for example `audio`."),
                _q("brand", "Brand name."),
                _q("page", "Page number (24 per page).", schema={"type": "integer", "minimum": 1}),
                _q("fields", "Comma-separated fields to return: id, sku, name, brand, price, rating, category."),
            ],
            "responses": {"200": {"description": "Products", "content": {"application/json": {"schema": {
                "type": "object", "properties": {"products": {"type": "array", "items": {
                    "$ref": "#/components/schemas/Product"}}}}}}}, "422": _ERR}}},
        "/products/{id}": {"get": {
            "summary": "One product",
            "parameters": [{"name": "id", "in": "path", "required": True, "schema": {"type": "integer"}}],
            "responses": {"200": {"description": "Product"}, "404": _ERR}}},
        "/products/{id}/reviews": {"get": {
            "summary": "Published reviews, newest first, with cursor pagination",
            "description": "Pass the `next_cursor` of one page as `cursor` to get the next page.",
            "parameters": [
                {"name": "id", "in": "path", "required": True, "schema": {"type": "integer"}},
                _q("limit", "Reviews per page (1-20, default 5).", schema={"type": "integer"}),
                _q("cursor", "Opaque cursor from the previous page."),
            ],
            "responses": {"200": {"description": "A page of reviews", "content": {"application/json": {"schema": {
                "type": "object", "properties": {
                    "reviews": {"type": "array", "items": {"$ref": "#/components/schemas/Review"}},
                    "next_cursor": {"type": "string", "nullable": True}}}}}}, "400": _ERR}}},
        "/products/lookup": {"post": {
            "summary": "Look up several products by SKU (barcode scanner, wish list sync)",
            "requestBody": {"required": True, "content": {"application/json": {"schema": {
                "type": "object", "required": ["skus"], "properties": {
                    "skus": {"type": "array", "maxItems": 50, "items": {"type": "string"}}}}}}},
            "responses": {"200": {"description": "Matching products"}, "415": _ERR, "422": _ERR}}},
        "/stores": {"get": {
            "summary": "Stores near the device",
            "description": "The apps send the region they resolved from the device location in `X-Store-Region`. "
                           "Without it, every store is returned.",
            "parameters": [{"name": "X-Store-Region", "in": "header", "required": False,
                            "description": "Region id (1-5).", "schema": {"type": "integer"}}],
            "responses": {"200": {"description": "Stores", "content": {"application/json": {"schema": {
                "type": "object", "properties": {"stores": {"type": "array", "items": {
                    "$ref": "#/components/schemas/Store"}}}}}}}, "400": _ERR}}},
        "/orders/status": {"post": {
            "summary": "Order status for guests and couriers (order number and delivery postal code)",
            "requestBody": {"required": True, "content": {"application/json": {"schema": {
                "type": "object", "required": ["order_number", "postal_code"], "properties": {
                    "order_number": {"type": "string", "pattern": "^NX-[0-9]{4,10}$"},
                    "postal_code": {"type": "string", "pattern": "^[0-9]{5}$"}}}}}},
            "responses": {"200": {"description": "Matching orders"}, "415": _ERR, "422": _ERR}}},
        "/coupons/check": {"get": {
            "summary": "Is a coupon code valid?",
            "parameters": [_q("code", "Coupon code.", required=True)],
            "responses": {"200": {"description": "`{\"code\": …, \"valid\": true|false}`"}, "403": _ERR}}},
        "/batch": {"post": {
            "summary": "Run several GET requests in one round trip",
            "description": "Each item names a `method` (GET), a `path` under /api/v2/ (with its query string) and "
                           "optional `headers`. Answers come back in the same order. At most 100 items.",
            "requestBody": {"required": True, "content": {"application/json": {"schema": {
                "type": "object", "required": ["requests"], "properties": {"requests": {"type": "array", "items": {
                    "type": "object", "properties": {"id": {"type": "string"}, "method": {"type": "string"},
                                                     "path": {"type": "string"},
                                                     "headers": {"type": "object"}}}}}}}}},
            "responses": {"200": {"description": "`{\"responses\": [{\"id\", \"status\", \"body\"}]}`"}, "422": _ERR}}},
        "/account": {"get": {
            "summary": "The signed-in customer", "security": [{"apiKey": []}],
            "responses": {"200": {"description": "Profile"}, "401": _ERR}}},
        "/account/orders": {"get": {
            "summary": "The customer's orders", "security": [{"apiKey": []}],
            "responses": {"200": {"description": "Orders"}, "401": _ERR}}},
        "/support/tickets": {"get": {
            "summary": "The customer's support tickets", "security": [{"apiKey": []}],
            "responses": {"200": {"description": "Tickets"}, "401": _ERR}}},
        "/support/tickets/{number}": {
            "get": {"summary": "One ticket", "security": [{"apiKey": []}],
                    "parameters": [{"name": "number", "in": "path", "required": True, "schema": {"type": "string"}}],
                    "responses": {"200": {"description": "Ticket"}, "401": _ERR, "404": _ERR}},
            "patch": {"summary": "Rename a ticket", "security": [{"apiKey": []}],
                      "parameters": [{"name": "number", "in": "path", "required": True,
                                      "schema": {"type": "string"}}],
                      "requestBody": {"required": True, "content": {"application/json": {"schema": {
                          "type": "object", "required": ["subject"], "properties": {
                              "subject": {"type": "string", "maxLength": 200}}}}}},
                      "responses": {"200": {"description": "Ticket"}, "401": _ERR, "404": _ERR, "422": _ERR}}},
        "/support/tickets/{number}/suggestions": {"get": {
            "summary": "Help Center articles that may answer the ticket (matched on its subject)",
            "security": [{"apiKey": []}],
            "parameters": [{"name": "number", "in": "path", "required": True, "schema": {"type": "string"}}],
            "responses": {"200": {"description": "Articles"}, "401": _ERR, "404": _ERR}}},
        "/app-config": {"get": {
            "summary": "Remote configuration of the apps (minimum version, feature switches)",
            "description": "Send the customer's API key to get the feature switches of their account as well.",
            "responses": {"200": {"description": "Configuration"}}}},
        "/alerts/price-drop": {"post": {
            "summary": "Watch a product for a price drop", "security": [{"apiKey": []}],
            "requestBody": {"required": True, "content": {"application/json": {"schema": {
                "type": "object", "required": ["sku"], "properties": {
                    "sku": {"type": "string", "description": "Letters, digits and hyphens."},
                    "targetPrice": {"type": "number"}}}}}},
            "responses": {"201": {"description": "`{\"status\": \"watching\"}`"}, "401": _ERR, "403": _ERR,
                          "404": _ERR, "422": _ERR}}},
        "/imports/price-match": {"post": {
            "summary": "Check a competitor price list for price matching (dry run)", "security": [{"apiKey": []}],
            "description": "The body is a CSV file with the header `sku,competitor,price` and at most 50 lines. "
                           "Each line is matched against the catalogue. Committing an import needs a trade account; "
                           "everyone else gets `dryRun=true`.",
            "parameters": [_q("dryRun", "Always `true` for customer accounts.", schema={"type": "boolean"})],
            "requestBody": {"required": True, "content": {"text/csv": {"schema": {"type": "string"}}}},
            "responses": {"200": {"description": "One result per line"}, "401": _ERR, "403": _ERR, "415": _ERR,
                          "422": _ERR}}},
        "/checkout/quote": {"post": {
            "summary": "Price a basket before checkout (subtotal, shipping, tax)",
            "description": "Send an `Idempotency-Key` so a retried request is recognised. The quote is the same "
                           "either way.",
            "parameters": [{"name": "Idempotency-Key", "in": "header", "required": False,
                            "description": "A unique key per basket, at most 255 characters.",
                            "schema": {"type": "string"}}],
            "requestBody": {"required": True, "content": {"application/json": {"schema": {
                "type": "object", "required": ["items"], "properties": {
                    "items": {"type": "array", "maxItems": 20, "items": {"type": "object", "properties": {
                        "sku": {"type": "string"}, "qty": {"type": "integer", "minimum": 1, "maximum": 10}}}},
                    "shipping": {"type": "string", "enum": ["standard", "express"]}}}}}},
            "responses": {"200": {"description": "Quote"}, "403": _ERR, "422": _ERR}}},
        "/account/addresses/default": {"post": {
            "summary": "Change the default delivery address", "security": [{"apiKey": []}],
            "requestBody": {"required": True, "content": {"application/json": {"schema": {
                "type": "object", "properties": {
                    "recipient": {"type": "string", "maxLength": 120}, "line1": {"type": "string", "maxLength": 160},
                    "city": {"type": "string", "maxLength": 80}, "region": {"type": "string", "maxLength": 80},
                    "postal_code": {"type": "string", "maxLength": 16}}}}}},
            "responses": {"200": {"description": "The saved address"}, "401": _ERR, "422": _ERR}}},
        "/returns/{rma}": {"get": {
            "summary": "Status of one of the customer's returns", "security": [{"apiKey": []}],
            "parameters": [{"name": "rma", "in": "path", "required": True, "schema": {"type": "string"},
                            "description": "Return number, for example `RMA-482913`."}],
            "responses": {"200": {"description": "Return"}, "401": _ERR, "404": _ERR}}},
    },
}

V1 = {
    "openapi": "3.0.3",
    "info": {"title": "NexaMart Mobile API (v1, deprecated)", "version": "1.9.0",
             "description": "Kept for app versions older than 5.0. Use v2."},
    "servers": [{"url": "/api/v1"}],
    "paths": {
        "/products": {"get": {
            "summary": "List released products", "deprecated": True,
            "parameters": [_q("category", "Category slug."), _q("brand", "Brand name.")],
            "responses": {"200": {"description": "Products"}}}},
        "/orders/{number}/returns": {"post": {
            "summary": "Open a return for one of the customer's orders", "deprecated": True,
            "security": [{"bearer": []}],
            "parameters": [{"name": "number", "in": "path", "required": True, "schema": {"type": "string"},
                            "description": "Order number, for example `NX-104233`."}],
            "requestBody": {"required": True, "content": {"application/json": {"schema": {
                "type": "object", "required": ["reason"], "properties": {
                    "reason": {"type": "string", "minLength": 3, "maxLength": 200}}}}}},
            "responses": {"201": {"description": "`{\"rma\": \"RMA-…\"}`"}, "404": {"description": "Not found"},
                          "422": {"description": "Invalid reason"}}}},
    },
    "components": {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}}},
}

CHANGELOG = """# NexaMart Mobile API changelog

## 2.5.0
- Preview of v3 on the same paths, selected by media type: send `Accept: application/vnd.nexamart.v3+json` to
  `GET /products` for the new `sort=field:direction,...` parameter and RFC 9457 problem details on errors. The
  preview may change without notice.
- New `GET /app-config` (remote configuration and feature switches), `POST /alerts/price-drop`,
  `POST /imports/price-match` (dry run), `POST /checkout/quote` (with `Idempotency-Key`),
  `POST /account/addresses/default` and `GET /returns/{rma}`.

## 2.4.1
- `GET /products/{id}/reviews` pages with an opaque `cursor` (was `offset`).

## 2.4.0
- New `POST /batch`: several GET requests in one round trip, for the 5.x apps' home screen.
- `GET /coupons/check` is now behind the edge request policy for partner traffic.
- The in-store kiosk lookup `GET /api/v2/kiosk/products?barcode=` moved out of the public document. The kiosks
  still use it; it is not supported for third parties.

## 2.3.0
- `fields` parameter on `GET /products` (field selection) to keep mobile payloads small.
- `POST /orders/status` replaces the v1 courier lookup; JSON bodies are validated against the schema.

## 2.0.0
- v2 released. v1 is deprecated and will be switched off once app 4.x usage drops below 1%.
"""
