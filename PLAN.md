# Plan: API labs (REST, SOAP, GraphQL)

Part 1: the 25 API labs (Beginner to Advanced). Part 2, further down: the 24 Very Hard and Insane API labs.

## Part 1: 25 API labs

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


## Part 2: 24 Very Hard and Insane API labs

Spec: `/e-data/Pentest-lab/templates/hard-labs.md` (user decision 2026-12-03 18:08 IST, replacing an earlier reading
of 8 labs). 4 Very Hard and 4 Insane per API type, all in the existing `rest-api`, `soap-api` and `graphql-api`
categories, with `technique` (the existing category the lab uses) and `api`. Insane labs also list every technique
the chain uses in `techniques`.

### Levels and the dashboard

- `difficulty` gains `Very Hard` and `Insane` (this range writes levels as words). Order everywhere: Beginner,
  Intermediate, Advanced, Very Hard, Insane: catalogue sort, difficulty bars, the filter, the Progress page.
- Badges `b-very-hard` (violet) and `b-insane` (solid deep rose); the two badge rules and the `--insane` /
  `--insane-bg` tokens are copied from `templates/academy-layout/academy.css`. Both themes checked.
- For Very Hard and Insane labs the lab page, the dashboard search and the Environment page's register do not name the
  vulnerable parameter or the query context (they say it is not disclosed at this level); hints stay behind the
  hint button. Insane lab pages name only the API and its base entry point, never the hidden route.

### Shared pieces

- Ids `REST-VH-01..04`, `REST-INS-01..04`, `SOAP-VH-…`, `SOAP-INS-…`, `GQL-VH-…`, `GQL-INS-…`; order 49-72 in the
  spec's order (REST VH, REST INS, SOAP VH, SOAP INS, GraphQL VH, GraphQL INS).
- One lab, one vulnerable function, as in every lab here: the chain's SQL injection steps all go through that one
  function, and every other step is ordinary app behaviour (a page, a role, a workflow, a document).
- New validators (existing ones unchanged): `reset_token_disclosed`, `kb_key_disclosed`, `customer_record_disclosed`,
  `staff_coupon_disclosed` (rows or error text returned to the vulnerable query hold the instance's secret) and the
  collaborator check `oast_kb_key`. Blind and time-based labs end with the administrator takeover (`admin_session`).
- Every lab ships `labs/<id>/solve.py`: a standard-library solution script (`--shop`, `--cookie`, and `--collab` for
  out-of-band labs), printed in full at the end of the walkthrough. `tests/test_labs.py` runs it in-process against
  the vulnerable build (solved) and the secure build (not solved); `tests/test_hard_gateway.py` (Suite 2) runs the
  script itself against the throwaway test copy's gateway, through the shop's port.
- New API surface (nothing existing changes behaviour): REST endpoints under `/api/v2` and `/api/v1`; new SOAP
  services under `/soap/`; a second GraphQL API, the **NexaMart Partner API** at `/partners/graphql`, with a
  **Partner Hub** page (`/partners`, footer link) holding the sandbox partner key. `/graphql` is not touched.

### REST (mobile API, `/api/v2`)

| Id | Title | Level | Technique | Engine |
|---|---|---|---|---|
| REST-VH-01 | Price-drop alerts behind the edge rules | Very Hard | blind | MySQL |
| REST-VH-02 | Sorting in the v3 preview | Very Hard | error | PostgreSQL |
| REST-VH-03 | Price-match import file | Very Hard | engine | SQLite |
| REST-VH-04 | Idempotency keys on order quotes | Very Hard | time | SQL Server |
| REST-INS-01 | Pickup finder behind a feature flag | Insane | blind (+ second) | MySQL |
| REST-INS-02 | Saved reports in the analyst API | Insane | union (+ second) | MySQL |
| REST-INS-03 | Webhook test deliveries | Insane | oob (+ second) | PostgreSQL |
| REST-INS-04 | Returns through the retired v1 API | Insane | error (+ second) | MySQL |

- **REST-VH-01** `POST /api/v2/alerts/price-drop` (API key). Rules met: *layered defences* (an edge rule set on the
  raw body: quotes, comment sequences, SQL keywords; then a SKU character-set check; then NFKC normalisation; 120
  characters), *weak oracle* (201 alert created or 404 unknown product; database errors also 404), *quirk* (the app
  NFKC-normalises after its checks, so full-width characters become ASCII). Objective: administrator takeover.
- **REST-VH-02** `GET /api/v2/products` with `Accept: application/vnd.nexamart.v3+json` (the v3 preview, named only
  in the changelog). Rules met: *unusual way in* (media-type version negotiation), *layered defences* (the v3 `sort`
  field may hold no whitespace, quote, comma or colon, and is prefixed with `p.`), *quirk* (PostgreSQL: comments as
  whitespace, dollar quoting, `CAST` errors; only v3's problem+json carries the database message). Objective: Dana
  Whitfield's e-mail and phone from an error.
- **REST-VH-03** `POST /api/v2/imports/price-match` with a `text/csv` body (API key). Rules met: *unusual way in*
  (an import file), *layered defences* (header check, formula guard, 64-character SKU field), *quirk* (CSV quoting
  carries commas; SQLite's `sqlite_master` instead of `information_schema`). Objective: the Helpdesk Sync production
  API key.
- **REST-VH-04** `POST /api/v2/checkout/quote` with an `Idempotency-Key` header. Rules met: *unusual way in* (a
  header), *layered defences* (edge rules on header values: `--`, `/*`, `;`, `WAITFOR`, `SLEEP`…), *weak oracle*
  (the duplicate check never changes the answer: timing only), *quirk* (T-SQL needs no `;` between statements and
  `EXEC` runs a concatenated string). Objective: administrator takeover.
- **REST-INS-01** Way in: a beta feature flag in the signed-in `GET /api/v2/app-config` points at the undocumented
  `/api/v2/account/pickup-options`. Steps: (page) the account page gives the API key → (REST) app-config reveals the
  endpoint → (REST) pickup options answer only "pickup available: yes/no" for your default address's city → (REST)
  `POST /api/v2/account/addresses/default` stores a city (bound) that the pickup check later concatenates → repeat
  store + check as a Boolean oracle and read the reset token → (page) reset the password and sign in. Techniques:
  second-order + blind. Secret: the administrator's reset token.
- **REST-INS-02** Way in: a feature only the analyst role sees: the back office's Reports page links the saved-reports
  API, which is not in the public OpenAPI. Steps: (page) sign in as the analyst `riley.chen` → (page) the analyst's
  account page gives an API key → (REST) `POST /api/v2/reports/saved` stores a report definition (bound) and returns
  its id → (REST) `GET /api/v2/reports/saved/{id}/run` concatenates the stored region into the report query: UNION →
  first `information_schema` (find the integrations table), then the key in a second saved report. Techniques:
  second-order + UNION. Secret: the Helpdesk Sync production API key.
- **REST-INS-03** Way in: `GET /api/v2/account` answers with a `Link` header to the beta `/api/v2/account/webhooks`.
  Steps: (page) API key → (REST) the Link header → (REST) register a webhook whose event filter is stored (bound) →
  (REST) `POST …/webhooks/{id}/test` queues a test delivery; a background job builds the sample from the stored
  filter, so nothing comes back in band → PostgreSQL `dblink` sends the reset token to the collaborator (academy's
  Collaborator page). Techniques: second-order + out-of-band. Secret: the reset token.
- **REST-INS-04** Way in: the deprecated v1 OpenAPI (`/api/docs/openapi-v1.json`) still documents
  `POST /api/v1/orders/{number}/returns`, which v2 dropped. Steps: (page) your order number from the orders page and
  the API key from the account page → (REST v1) open a return with a reason (stored, bound) → RMA number → (REST v2)
  `GET /api/v2/returns/{rma}` concatenates the stored reason into its "similar returns" query, and the error detail
  carries MySQL's XPath error. Techniques: second-order + error-based. Secret: the staff coupon code.

### SOAP (supplier services, `/soap/`)

| Id | Title | Level | Technique | Engine |
|---|---|---|---|---|
| SOAP-VH-01 | Trade price feed past the XML gateway | Very Hard | where | MySQL |
| SOAP-VH-02 | Message IDs in the order sync | Very Hard | blind | PostgreSQL |
| SOAP-VH-03 | Legacy price list with multiRef arrays | Very Hard | union | SQLite |
| SOAP-VH-04 | Shipment diagnostics header | Very Hard | error | MySQL |
| SOAP-INS-01 | Return collections | Insane | oob (+ second) | PostgreSQL |
| SOAP-INS-02 | Invoice reconciliation port | Insane | second (+ error) | MySQL |
| SOAP-INS-03 | Price-change previews | Insane | second (+ blind) | MySQL |
| SOAP-INS-04 | Warehouse transfer manifests | Insane | engine (+ union) | SQL Server |

- **SOAP-VH-01** `PriceFeedService` `GetTradePrices`. Rules met: *layered defences* (an XML gateway decodes
  character references and CDATA, then applies SQL pattern rules to the text; element text ≤ 40 characters; DTDs
  refused), *quirk* (the XML parser honours an `encoding="UTF-16"` declaration; the gateway reads bytes as UTF-8).
  Objective: list unreleased products.
- **SOAP-VH-02** `OrderSyncService` `AcknowledgeOrders` (WS-Security). Rules met: *unusual way in* (the WS-Addressing
  `wsa:MessageID` header, used by the duplicate check), *weak oracle* (a `DuplicateMessage` fault or success; database
  errors read as success), *layered defences* (`urn:uuid:` prefix, 120 characters, WS-Security). Objective:
  administrator takeover.
- **SOAP-VH-03** `LegacyPriceListService` `GetPrices` (rpc/encoded). Rules met: *unusual way in* (`href` references to
  `multiRef` elements outside the operation element), *layered defences* (every inline array item must look like a
  SKU; at most 10 items), *quirk* (SOAP 1.1 section-5 encoding resolves references after the check). Objective: Dana
  Whitfield's e-mail and phone.
- **SOAP-VH-04** `ShipmentService` `GetShipmentStatus` (WS-Security). Rules met: *unusual way in* (an `nx:Diagnostics`
  SOAP header, declared in the WSDL binding, turns on fault details), *layered defences* (the PO number must start
  with `PO-` and digits; faults are generic without the header), *quirk* (MySQL XPath errors). Objective: make a fault
  disclose the database account.
- **SOAP-INS-01** Way in: `ReturnsService`'s WSDL has `ScheduleCollection`, which its HTML page does not list. Steps:
  (page) the Suppliers page's sandbox account → (SOAP) the WSDL → (SOAP) `OpenReturn` stores carrier instructions
  (bound) and returns an RMA number → (SOAP) `ScheduleCollection(rma)` runs the collection job in the background,
  which concatenates the stored instructions → PostgreSQL `dblink` sends the key to the collaborator. Techniques:
  second-order + out-of-band. Secret: the Helpdesk Sync production API key.
- **SOAP-INS-02** Way in: `InvoiceService`'s WSDL has a second `wsdl:service` port at `/soap/InvoiceService/reconcile`
  with `ReconcileInvoice`. Steps: (page) sandbox account → (SOAP) `SubmitInvoice` stores line references (bound) →
  invoice number → (SOAP) the WSDL's second port → `ReconcileInvoice(number)` concatenates the stored references; the
  fault detail carries MySQL's XPath error. Techniques: second-order + error-based. Secret: the reset token.
- **SOAP-INS-03** Way in: a fault for an unknown SOAPAction lists every action the endpoint accepts, including the
  undocumented `PreviewPriceChange`. Steps: (page) sandbox account → (SOAP) `SubmitPriceChange` stores a reason
  (bound) → change id → (SOAP) the fault → `PreviewPriceChange(id)` answers only `withinPolicy` true/false, computed
  with the stored reason concatenated → Boolean extraction of the reset token → (page) reset and sign in. Techniques:
  second-order + blind. Secret: the reset token.
- **SOAP-INS-04** Way in: `TransferService`'s WSDL imports a second WSDL (`?wsdl=internal`) with
  `ListTransferManifests`. Steps: (page) sandbox account → (SOAP) follow the `wsdl:import` → (SOAP) call the internal
  operation; a fault fingerprints SQL Server → (SOAP) UNION over `INFORMATION_SCHEMA`/`sys.tables` finds the
  integrations table → (SOAP) UNION reads the key. Techniques: engine-specific + UNION. Secret: the Helpdesk Sync
  production API key.

### GraphQL (the Partner API, `/partners/graphql`)

The Partner API is a second GraphQL API for affiliates and marketplace partners: sandbox key on the Partner Hub page
(`X-Partner-Key`), the shop session for staff fields, introspection on (deprecated fields only with
`includeDeprecated`), array batching (up to 20 operations), a per-operation alias cap and per-key rate limits.

| Id | Title | Level | Technique | Engine |
|---|---|---|---|---|
| GQL-VH-01 | Referral code checks against the alias cap | Very Hard | blind | MySQL |
| GQL-VH-02 | Market directive past the query filter | Very Hard | where | PostgreSQL |
| GQL-VH-03 | Store stock inside search results | Very Hard | engine | SQLite |
| GQL-VH-04 | Commission reports with a PartnerID scalar | Very Hard | time | SQL Server |
| GQL-INS-01 | Deprecated tracking templates | Insane | second (+ union) | MySQL |
| GQL-INS-02 | Persisted feed exports | Insane | oob (+ second) | PostgreSQL |
| GQL-INS-03 | Analyst audience segments | Insane | error (+ second) | MySQL |
| GQL-INS-04 | Referral link health checks | Insane | blind (+ second) | MySQL |

- **GQL-VH-01** `referralCodeValid(code:)`. Rules met: *layered defences* (5 HTTP requests a minute per key, at most 3
  fields of the same name per operation), *weak oracle* (true/false), *quirk* (the API takes array batches of up to
  20 operations, each with its own alias allowance). Objective: administrator takeover.
- **GQL-VH-02** `catalogue(category:)` with the `@market(region:)` field directive. Rules met: *unusual way in* (a
  directive argument), *layered defences* (a rule set on the query text, plus a region-prefix check), *quirk*
  (variables are not part of the query text the rules read). Objective: list unreleased products.
- **GQL-VH-03** `search(term:)` returns a union; `Store.stock(sku:)` is reachable only through an inline fragment.
  Rules met: *unusual way in* (an argument nested under a union member), *layered defences* (60 characters), *quirk*
  (SQLite's catalogue, and GraphQL's `Int` coercion of UNION values). Objective: the Helpdesk Sync production key.
- **GQL-VH-04** `requestCommissionReport(partnerId: PartnerID!)`. Rules met: *quirk* (the custom scalar checks
  literals but not variables), *weak oracle* (the answer is always "queued", so timing only), *layered defences* (the
  literal check and a query-text rule set). Objective: administrator takeover.
- **GQL-INS-01** Way in: `setTrackingTemplate` and `Partner.trackingTemplate` are deprecated, so they show only with
  `fields(includeDeprecated: true)`. Steps: (page) the Partner Hub's sandbox key → (GraphQL) introspection with
  `includeDeprecated` → (GraphQL) `setTrackingTemplate` stores a template (bound) → (GraphQL) `partner { clickReport }`
  concatenates the stored template's campaign into its query: UNION. Techniques: second-order + UNION. Secret: Dana
  Whitfield's e-mail and phone.
- **GQL-INS-02** Way in: the Partner Hub page's script carries a persisted-query manifest; `scheduleFeedExport` runs
  only as a persisted query. Steps: (page) the script → hash and variables → (GraphQL) the persisted mutation stores
  a feed filter (bound) → export id → (GraphQL) `startFeedExport(id)` runs the job in the background, which
  concatenates the filter → PostgreSQL `dblink` sends the reset token to the collaborator. Techniques: second-order
  + out-of-band. Secret: the reset token.
- **GQL-INS-03** Way in: a feature only the analyst sees: the Reports page links the Segment builder, and
  `analytics` answers only an analyst's shop session. Steps: (page) sign in as `riley.chen` → (GraphQL, with the
  session) `analytics { saveSegment }` stores a segment rule (bound) → id → (GraphQL) `analytics { segmentSize(id) }`
  concatenates it; the GraphQL error carries MySQL's XPath error. Techniques: second-order + error-based. Secret: the
  reset token.
- **GQL-INS-04** Way in: `referralLinkHealth` is in the schema but not on the Partner Hub page. Steps: (page) sandbox
  key → (GraphQL) introspection → (GraphQL) `createReferralLink` stores a landing path (bound); 20 aliased mutations per
  request → (GraphQL) 20 aliased `referralLinkHealth(slug:)` checks answer live true/false, from the stored path
  concatenated → Boolean extraction of the reset token within the mutation rate limit → (page) reset and sign in.
  Techniques: second-order + blind. Secret: the reset token.

### Checks against the spec

- Spread: REST 4 VH + 4 INS, SOAP 4 + 4, GraphQL 4 + 4 = 12 Very Hard + 12 Insane = 24. ✓
- Every lab is in an API category with `api` set. ✓
- Technique rule, every existing category at least once as `technique`: blind (REST-VH-01, REST-INS-01, SOAP-VH-02,
  GQL-VH-01, GQL-INS-04), engine (REST-VH-03, SOAP-INS-04, GQL-VH-03), error (REST-VH-02, REST-INS-04, SOAP-VH-04,
  GQL-INS-03), oob (REST-INS-03, SOAP-INS-01, GQL-INS-02), second (SOAP-INS-02, SOAP-INS-03, GQL-INS-01), time
  (REST-VH-04, GQL-VH-04), union (REST-INS-02, SOAP-VH-03), where (SOAP-VH-01, GQL-VH-02). ✓ 8 of 8.
- Engines, per API type 4 MySQL, 2 PostgreSQL, 1 SQLite, 1 SQL Server (12 / 6 / 3 / 3 in all), like the range's other
  labs (MySQL first, PostgreSQL second). Out-of-band labs are PostgreSQL (`dblink`). ✓
- Very Hard: each meets at least two rules (listed per lab). Insane: each has 3+ dependent steps, 2 techniques, its own
  API on the key step, a page step, a way in to find, a secret revealed by the last step, and a solution script. ✓
- Every reference script solves in under 5 minutes against a local range with no internet; the most requests (Boolean
  extractions) are about 300.

### Order of work (part 2)

1. This plan.
2. The dashboard's two levels and the 8 REST labs; full `./nexamart test`, 0 failed and 0 skipped; commit.
3. The 8 SOAP labs; full test; commit.
4. The 8 GraphQL labs; full test; commit.
