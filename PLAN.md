# Plan: 25 API labs (REST, SOAP, GraphQL)

Implements `/e-data/Pentest-lab/templates/api-labs.md` for the NexaMart SQLi Range. Every lab is SQL injection
(CWE-89) delivered through an API the shop really has. Each one needs a skill that only its API type has.

## Where the APIs live

All three are part of the shop (the `storefront` service) and are served through the existing gateway on the shop's
port (`http://127.0.0.1:8380`). No new port, no new container.

| API | Entry point | Documentation | Way in from the shop |
|---|---|---|---|
| REST, the NexaMart mobile API | `/api/v2` (current), `/api/v1` (deprecated, still live) | OpenAPI 3 at `/api/openapi.json`; `/api/docs/` lists the published files | **Developers** page (`/developers`); the account page shows the customer's API key |
| SOAP, the supplier inventory sync service | `/soap/InventoryService`, `/soap/ReplenishmentService` | WSDL at `<service>?wsdl` (SOAP 1.1 and 1.2 bindings) | **Suppliers** page (`/suppliers`) with the sandbox partner account |
| GraphQL, the backend of the new web client | `/graphql` (POST JSON, GET) | the schema by introspection (off only while GQL-07 runs) | **NexaMart Next (beta)** page (`/next`), whose script calls `/graphql` |

- Requests reach the learner's lab instance the way every lab does: the shop session cookie from the academy's
  Launch button selects the lab database. Walkthroughs send it (`-b 'nexamart_session=…'` in curl, or Burp).
- Authentication is part of the setting: REST account endpoints take `Authorization: Bearer <API key>` (shown on
  the account page); SOAP takes a WS-Security `UsernameToken` (the sandbox supplier account on `/suppliers`);
  GraphQL uses the shop sign-in for `me` and mutations, and only accepts `application/json` POSTs.
- The API paths skip the shop's form CSRF token (they never read form posts from pages) and the page-only hooks
  (visitor greeting, campaign attribution).
- SOAP XML is parsed with `defusedxml` (DTDs, entities and external references refused; character references and
  CDATA work). GraphQL uses `graphql-core`. Both are pinned in `services/nexamart/requirements.txt`.
- Each lab is one registered vulnerable function (`storefront/vulnerable/api_rest.py`, `api_soap.py`,
  `api_graphql.py`) with a parameterised twin (`storefront/repositories/api.py`), dispatched by `ctx.vuln(feature)`
  like every other lab. Validators are the existing ones in `labs/runtime.py`; no new completion logic.

## Catalogue changes

- Three new categories after the existing eight: `rest-api` (REST API), `soap-api` (SOAP API), `graphql-api`
  (GraphQL API). Manifests of API labs add `technique` (an existing category), `api` (`rest | soap | graphql`) and
  `application.entry_point`.
- Lab order continues after the 23 existing labs: REST-01..09 (24-32), SOAP-01..08 (33-40), GQL-01..08 (41-48),
  each Beginner to Advanced.
- An API lab whose technique is `oob` is treated as out-of-band wherever the code used to test `category == "oob"`
  (collaborator timer, collaborator panel on the lab page).

## The 25 labs

Engines: 12 MySQL, 7 PostgreSQL, 3 SQLite, 3 SQL Server (optional profile, like MSS-01/02), close to the
existing labs' spread (16 / 4 / 1 / 2).

### REST (9: 3 Beginner, 3 Intermediate, 3 Advanced)

| ID | Title | Level | Technique | Engine | API-only skill | Entry and injection point | Completed when (validator) |
|---|---|---|---|---|---|---|---|
| REST-01 | Brand filter in the retired v1 API | Beginner | where | MySQL | an old API version still live (`/v1` beside `/v2`) | `GET /api/v1/products?brand=` | unreleased products returned (`unreleased_rows`) |
| REST-02 | Store finder region header | Beginner | where | PostgreSQL | header parameters | `GET /api/v2/stores`, header `X-Store-Region` | non-public locations returned (`internal_store_rows`) |
| REST-03 | SKU lookup with a JSON array | Beginner | union | MySQL | typed JSON bodies: an array of strings | `POST /api/v2/products/lookup`, `{"skus": [...]}` | an all-NULL row returned (`null_row`) |
| REST-04 | Order lookup in another content type | Intermediate | where | MySQL | switching the content type (JSON, form, XML on one endpoint) | `POST /api/v2/orders/status`, `order_number` and `postal_code` as form or XML | orders of 5+ other customers returned (`multi_customer_rows`) |
| REST-05 | Field selection on the product API | Intermediate | error | PostgreSQL | sort/filter/field-selection parameters | `GET /api/v2/products?fields=` | a database error disclosed the service account (`error_discloses_db_user`) |
| REST-06 | The kiosk endpoint missing from the docs | Intermediate | engine | SQLite | finding undocumented endpoints next to the OpenAPI document | `GET /api/v2/kiosk/products?barcode=` (listed in `/api/docs/CHANGELOG.md` only) | signed in as administrator after reading the reset token via `sqlite_master` and UNION (`admin_session`) |
| REST-07 | Review pagination cursor | Advanced | union | PostgreSQL | an encoded pagination cursor (base64 JSON) | `GET /api/v2/products/{id}/reviews?cursor=` (`after_id` inside) | Dana Whitfield's e-mail and phone returned (`customer_record_rows`) |
| REST-08 | Coupon checks through the batch endpoint | Advanced | blind | MySQL | a batch endpoint (sub-requests skip the edge's request policy; many questions per request) | `POST /api/v2/batch` → `GET /api/v2/coupons/check?code=` | signed in as administrator with the extracted reset token (`admin_session`) |
| REST-09 | Ticket subjects and article suggestions | Advanced | second | MySQL | HTTP method override (`X-HTTP-Method-Override: PATCH`) | store `subject` via `POST /api/v2/support/tickets/{number}` + override; runs in `GET /api/v2/support/tickets/{number}/suggestions` | Dana Whitfield's e-mail and phone returned (`customer_record_rows`) |

### SOAP (8: 3 Beginner, 3 Intermediate, 2 Advanced)

| ID | Title | Level | Technique | Engine | API-only skill | Entry and injection point | Completed when (validator) |
|---|---|---|---|---|---|---|---|
| SOAP-01 | Store stock from the WSDL | Beginner | where | MySQL | reading the WSDL to find operations and types | `InventoryService` `GetStoreStock` `storeCode` | non-public locations returned (`internal_store_rows`) |
| SOAP-02 | The archive search behind a SOAPAction | Beginner | union | SQLite | the `SOAPAction` header selects the operation | `InventoryService`, `SOAPAction: …#SearchArchive`, `term` | the marker string returned (`marker_row`) |
| SOAP-03 | Catalogue listing over SOAP 1.2 | Beginner | where | MySQL | SOAP 1.1 and 1.2 (envelope namespace, `application/soap+xml`) | `InventoryService` `ListCatalogue` `category`, SOAP 1.2 binding | unreleased products returned (`unreleased_rows`) |
| SOAP-04 | Replenishment plan faults | Intermediate | error | SQL Server | SOAP faults as an error oracle | `ReplenishmentService` `GetReplenishmentPlan` `storeCode` | a database error disclosed the service account (`error_discloses_db_user`) |
| SOAP-05 | Price-range criteria | Intermediate | union | MySQL | complex-type parameters from the WSDL schema | `InventoryService` `FindProducts` `criteria/priceRange/max` | Dana Whitfield's e-mail and phone returned (`customer_record_rows`) |
| SOAP-06 | Availability checks past the XML filter | Intermediate | blind | PostgreSQL | character references (`&#x27;`) and CDATA past an input filter | `InventoryService` `CheckAvailability` `sku` | signed in as administrator with the extracted reset token (`admin_session`) |
| SOAP-07 | WS-Security nonce replay check | Advanced | time | MySQL | WS-Security `UsernameToken` header fields (`Nonce`, base64) | every operation, `wsse:Nonce` | an injected statement ran past the time threshold (`slow_statement`) |
| SOAP-08 | Carrier tracking in an extension namespace | Advanced | oob | PostgreSQL | namespaces (an element read only in its own namespace) | `ReplenishmentService` `ConfirmShipment` `ext:trackingRef` | the collaborator received the reset token (`oast_secret`) |

### GraphQL (8: 2 Beginner, 3 Intermediate, 3 Advanced)

| ID | Title | Level | Technique | Engine | API-only skill | Entry and injection point | Completed when (validator) |
|---|---|---|---|---|---|---|---|
| GQL-01 | A promotion field the client never asks for | Beginner | where | MySQL | introspection to find hidden fields | `applyPromotion(code:)` (and `promotion(code:)`), then checkout | an order placed with an internal coupon (`internal_coupon_order`) |
| GQL-02 | Deals widget GET queries | Beginner | union | SQLite | GET queries (query and variables in the URL) | `GET /graphql?query=…&variables=…`, `deals(tag:)` | an all-NULL row returned (`null_row`) |
| GQL-03 | Username availability with aliases | Intermediate | blind | MySQL | aliases (many attempts in one request) | `usernameAvailable(username:)` | signed in as administrator with the extracted reset token (`admin_session`) |
| GQL-04 | Brand filter on a nested field | Intermediate | where | PostgreSQL | arguments on nested fields and resolvers | `category(slug:) { products(brand:) }` | unreleased products returned (`unreleased_rows`) |
| GQL-05 | Profile names and deliveries | Intermediate | second | MySQL | mutations with input objects | `updateProfile(input: {lastName})`, then `me { deliveries }` | orders of 5+ other customers returned (`multi_customer_rows`) |
| GQL-06 | Order history since a date | Advanced | time | SQL Server | custom scalars (`DateTime`) | `me { orders(placedAfter:) }` | an injected statement ran past the time threshold (`slow_statement`) |
| GQL-07 | Stock audit with introspection off | Advanced | error | PostgreSQL | field suggestions ("Did you mean…?") when introspection is off | `stockAudit(warehouse:)` | a database error disclosed the service account (`error_discloses_db_user`) |
| GQL-08 | Product search filter as JSON | Advanced | union | SQL Server | variables with JSON types (an object where a string was expected) | `productSearch(filter: JSON)`, `{"brand": {"like": …}}` | signed in as administrator with the extracted reset token (`admin_session`) |

## Checks against the spec

- Split: REST 9 (3/3/3), SOAP 8 (3/3/2), GraphQL 8 (2/3/3) = 25 (8 Beginner, 9 Intermediate, 8 Advanced). ✓
- Technique rule, every existing category at least once: where 7 (REST-01, 02, 04, SOAP-01, 03, GQL-01, 04),
  union 6 (REST-03, 07, SOAP-02, 05, GQL-02, 08), error 3 (REST-05, SOAP-04, GQL-07), blind 3 (REST-08, SOAP-06,
  GQL-03), time 2 (SOAP-07, GQL-06), oob 1 (SOAP-08), second 2 (REST-09, GQL-05), engine 1 (REST-06). ✓
- API-only skills: all 9 REST skills, all 8 SOAP skills, and 9 of the 11 GraphQL skills (batched operations and
  fragments appear in walkthroughs as alternatives, not as the required skill). ✓
- Bug class: every lab is SQL injection (CWE-89; the error labs add CWE-209 like ERR-01 and MSS-01). Nothing in
  scope is BOLA, mass assignment, rate limiting or JWT. ✓
- Each lab gets a manifest with every existing field plus `technique`, `api`, `application.entry_point`; a vulnerable
  and a secure build; an existing validator; hints, a walkthrough with exact requests, source-to-sink, root cause,
  remediation; an `EXPLOITS` entry in `tests/test_labs.py` (vulnerable solves, secure blocks); reset as every lab.

## Order of work

1. REST API, the 9 REST labs, the shared catalogue/academy/README changes. Full `./nexamart test`, commit.
2. SOAP services, the 8 SOAP labs. Full test, commit.
3. GraphQL endpoint and web client, the 8 GraphQL labs. Full test, commit.
