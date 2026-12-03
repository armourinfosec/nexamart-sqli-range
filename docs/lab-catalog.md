# Lab catalogue

72 labs: 64 run by default and 8 need the optional SQL Server profile. 49 of them are API labs (17 REST, 16 SOAP,
16 GraphQL), taught through the shop's own APIs; see [API labs](#api-labs). 24 of the API labs are
[Very Hard and Insane](#very-hard-and-insane-labs).

| Level | Count | Typical shape |
|---|---|---|
| Beginner | 15 | One injection point, visible results or errors, basic techniques |
| Intermediate | 18 | Several parameters, sign-in required, blind techniques, data extraction |
| Advanced | 15 | Second-order, multi-step workflows, little or no feedback, engine-specific behaviour |
| Very Hard | 12 | API labs: at least two of layered defences, a weak oracle, a quirk to identify, an unusual way in |
| Insane | 12 | API labs: a chain of three or more steps and two or more techniques; finding the way in is part of it |

| Engine | Labs |
|---|---|
| MySQL 8.4 | 40 |
| PostgreSQL 16 | 17 |
| SQLite 3 | 7 |
| SQL Server 2022 (optional) | 8 |

The source of truth is `labs/<lab-id>/lab-manifest.yaml`, one folder per lab (the folder name is the lab id). Each lab page in the academy shows the scenario, prerequisites,
learning objectives, progressive hints and a full, step-by-step **solution walkthrough** with working payloads, with
instance values such as the collaborator domain or marker string filled in. The walkthroughs are not repeated here.

## Summary table

| ID | Title | Class | Level | Engine | Route · parameter | Completed when |
|---|---|---|---|---|---|---|
| WHR-01 | Unreleased products in the category filter | WHERE (string) | Beginner | MySQL | `GET /products` · `category` | The listing query returned at least one product with `is_released = 0` |
| WHR-02 | Sign in as the administrator | WHERE / auth bypass | Beginner | MySQL | `POST /account/login` · `username` | A session exists for `administrator` |
| WHR-03 | Internal stock locations | WHERE (numeric) | Beginner | MySQL | `GET /products/{id}/availability` · `region` | Stock rows from a non-public location were returned |
| WHR-04 | Other customers' orders | WHERE (two parameters) | Intermediate | MySQL | `GET /orders/track` · `order_number`, `email` | Orders of ≥ 5 other customers were returned |
| WHR-05 | Staff-only discount | WHERE (string) | Intermediate | MySQL | `POST /cart/coupon` · `code` | An order was placed with an internal coupon |
| UNI-01 | Determine the number of columns | UNION | Beginner | MySQL | `GET /search` · `q` | The search returned a row made only of NULLs |
| UNI-02 | Find a column that holds text | UNION (type matching) | Beginner | PostgreSQL | `GET /catalog/price-list` · `category` | The database returned the instance's random marker |
| UNI-03 | Read the database version | UNION (numeric IN-list) | Beginner | MySQL | `GET /products/compare` · `ids` | The server version came back from a query, not from the input |
| UNI-04 | Take over an account using other tables | UNION + information_schema | Intermediate | MySQL | `GET /products/{id}/reviews` · `rating` | A session exists for `administrator` |
| UNI-05 | A customer's record through one text column | UNION (single text column) | Intermediate | MySQL | `GET /catalog/price-list` · `category` | Dana Whitfield's e-mail and phone were returned |
| ERR-01 | Verbose database errors on product pages | Error-based | Beginner | MySQL | `GET /products/{productId}` · path | A DB error disclosed the random lab account name |
| BLD-01 | The welcome-back cookie | Boolean blind | Intermediate | MySQL | every page · cookie `nx_vid` | A session exists for `administrator` |
| BLD-02 | Sign-in response differences | Boolean blind (auth state) | Intermediate | MySQL | `POST /account/login` · `username` | A session exists for `administrator` |
| BLD-03 | Sorting order history | Blind (ORDER BY) | Advanced | MySQL | `GET /account/orders` · `sort` | A session exists for `administrator` |
| TIM-01 | Campaign attribution delay | Time-based | Intermediate | MySQL | every page · `utm_campaign` | The injected statement ran ≥ threshold (default 5 s) |
| TIM-02 | Back-in-stock alerts | Time-based extraction | Advanced | PostgreSQL | `POST /products/{id}/notify` · `email` | A session exists for `administrator` |
| OOB-01 | Order export: trigger a lookup | Out-of-band (DNS) | Advanced | PostgreSQL | `POST /account/orders/export` · `from_date` | The collaborator logged an interaction for this lab's domain |
| OOB-02 | Order export: exfiltrate over DNS or HTTP | Out-of-band (exfiltration) | Advanced | PostgreSQL | `POST /account/orders/export` · `from_date` | The collaborator received the instance's reset token |
| SEC-01 | A stored username changes someone else's password | Second-order | Advanced | MySQL | `POST /account/register` → `POST /account/password` | A session exists for `administrator` |
| SEC-02 | Saved searches on the account dashboard | Second-order | Advanced | MySQL | `POST /search/save` → `GET /account` | A session exists for `administrator` |
| SQL-01 | Help Center search on SQLite | Engine-specific (UNION) | Intermediate | SQLite | `GET /support/help` · `q` | The hidden Helpdesk Sync API key was returned |
| MSS-01 | SQL Server conversion errors | Engine-specific (error-based) | Advanced | SQL Server ¹ | `GET /catalog/price-list` · `category` | A session exists for `administrator` |
| MSS-02 | Stacked WAITFOR DELAY | Engine-specific (time-based) | Intermediate | SQL Server ¹ | every page · `utm_campaign` | The injected batch ran ≥ threshold |
| REST-01 | Brand filter in the retired v1 API | REST API · WHERE | Beginner | MySQL | `GET /api/v1/products` · `brand` | The API returned at least one product with `is_released = 0` |
| REST-02 | Store finder region header | REST API · WHERE | Beginner | PostgreSQL | `GET /api/v2/stores` · header `X-Store-Region` | A non-public location was returned |
| REST-03 | SKU lookup with a JSON array | REST API · UNION | Beginner | MySQL | `POST /api/v2/products/lookup` · `skus[]` | The lookup returned a row made only of NULLs |
| REST-04 | Order lookup in another content type | REST API · WHERE | Intermediate | MySQL | `POST /api/v2/orders/status` · `order_number` (form or XML) | Orders of ≥ 5 other customers were returned |
| REST-05 | Field selection on the product API | REST API · Error-based | Intermediate | PostgreSQL | `GET /api/v2/products` · `fields` | A DB error disclosed the random lab account name |
| REST-06 | The kiosk endpoint missing from the docs | REST API · Engine-specific | Intermediate | SQLite | `GET /api/v2/kiosk/products` · `barcode` | A session exists for `administrator` |
| REST-07 | Review pagination cursor | REST API · UNION | Advanced | PostgreSQL | `GET /api/v2/products/{id}/reviews` · `cursor` (`after_id`) | Dana Whitfield's e-mail and phone were returned |
| REST-08 | Coupon checks through the batch endpoint | REST API · Boolean blind | Advanced | MySQL | `POST /api/v2/batch` → `GET /api/v2/coupons/check` · `code` | A session exists for `administrator` |
| REST-09 | Ticket subjects and article suggestions | REST API · Second-order | Advanced | MySQL | `POST /api/v2/support/tickets/{number}` (`X-HTTP-Method-Override: PATCH`) → `…/suggestions` · `subject` | Dana Whitfield's e-mail and phone were returned |
| SOAP-01 | Store stock from the WSDL | SOAP API · WHERE | Beginner | MySQL | `InventoryService` `GetStoreStock` · `storeCode` | Stock from a non-public location was returned |
| SOAP-02 | The archive search behind a SOAPAction | SOAP API · UNION | Beginner | SQLite | `InventoryService` `SearchArchive` (SOAPAction) · `term` | The database returned the instance's random marker |
| SOAP-03 | Catalogue listing over SOAP 1.2 | SOAP API · WHERE | Beginner | MySQL | `InventoryService` `ListCatalogue` (SOAP 1.2) · `category` | The listing returned at least one product with `is_released = 0` |
| SOAP-04 | Replenishment plan faults | SOAP API · Error-based | Intermediate | SQL Server ¹ | `ReplenishmentService` `GetReplenishmentPlan` · `storeCode` | A SOAP fault disclosed the random lab account name |
| SOAP-05 | Price-range criteria | SOAP API · UNION | Intermediate | MySQL | `InventoryService` `FindProducts` · `criteria/priceRange/max` | Dana Whitfield's e-mail and phone were returned |
| SOAP-06 | Availability checks past the XML filter | SOAP API · Boolean blind | Intermediate | PostgreSQL | `InventoryService` `CheckAvailability` · `sku` | A session exists for `administrator` |
| SOAP-07 | WS-Security nonce replay check | SOAP API · Time-based | Advanced | MySQL | `ReplenishmentService` (any operation) · `wsse:Nonce` | The injected statement ran ≥ threshold |
| SOAP-08 | Carrier tracking in an extension namespace | SOAP API · Out-of-band | Advanced | PostgreSQL | `ReplenishmentService` `ConfirmShipment` · `ext:trackingRef` | The collaborator received the instance's reset token |
| GQL-01 | A promotion field the client never asks for | GraphQL API · WHERE | Beginner | MySQL | `POST /graphql` `applyPromotion` · `code` | An order was placed with an internal coupon |
| GQL-02 | Deals widget GET queries | GraphQL API · UNION | Beginner | SQLite | `GET /graphql` `deals` · `tag` (URL variables) | The query returned an all-NULL row |
| GQL-03 | Username availability with aliases | GraphQL API · Boolean blind | Intermediate | MySQL | `POST /graphql` `usernameAvailable` · `username` (aliases) | A session exists for `administrator` |
| GQL-04 | Brand filter on a nested field | GraphQL API · WHERE | Intermediate | PostgreSQL | `POST /graphql` `category { products(brand:) }` · `brand` | The API returned at least one product with `is_released = 0` |
| GQL-05 | Profile names and deliveries | GraphQL API · Second-order | Intermediate | MySQL | `POST /graphql` `updateProfile` → `me { deliveries }` · `lastName` | Orders of at least five other customers were returned |
| GQL-06 | Order history since a date | GraphQL API · Time-based | Advanced | SQL Server ¹ | `POST /graphql` `me { orders(placedAfter:) }` · `DateTime` scalar | The injected statement ran ≥ threshold |
| GQL-07 | Stock audit with introspection off | GraphQL API · Error-based | Advanced | PostgreSQL | `POST /graphql` `stockAudit` · `warehouse` | A GraphQL error disclosed the random lab account name |
| GQL-08 | Product search filter as JSON | GraphQL API · UNION | Advanced | SQL Server ¹ | `POST /graphql` `productSearch` · `filter.brand.like` (JSON) | A session exists for `administrator` |
| REST-VH-01 | Price-drop alerts behind the edge rules | REST API · Boolean blind | Very Hard | MySQL | `POST /api/v2/alerts/price-drop` · not disclosed (part of the lab) | An authenticated session exists in this lab instance for the administrator account. |
| REST-VH-02 | Sorting in the v3 preview | REST API · Error-based | Very Hard | PostgreSQL | `GET /api/v2/products (v3 preview)` · not disclosed (part of the lab) | A response of this lab instance contained Dana Whitfield's e-mail address and phone number, which you did not send. |
| REST-VH-03 | Price-match import file | REST API · Engine-specific | Very Hard | SQLite | `POST /api/v2/imports/price-match` · not disclosed (part of the lab) | A response of this lab instance contained the Helpdesk Sync production API key, which you did not send. |
| REST-VH-04 | Idempotency keys on order quotes | REST API · Time-based | Very Hard | SQL Server ¹ | `POST /api/v2/checkout/quote` · not disclosed (part of the lab) | An authenticated session exists in this lab instance for the administrator account. |
| REST-INS-01 | Pickup finder behind a feature flag | REST API · Boolean blind + Second-order | Insane | MySQL | `/api/` · found during the lab | An authenticated session exists in this lab instance for the administrator account. |
| REST-INS-02 | Saved reports in the analyst API | REST API · Second-order + UNION | Insane | MySQL | `/api/` · found during the lab | A response of this lab instance contained the Helpdesk Sync production API key, which you did not send. |
| REST-INS-03 | Webhook test deliveries | REST API · Out-of-band + Second-order | Insane | PostgreSQL | `/api/` · found during the lab | The collaborator received a DNS lookup or connection carrying this instance's reset token. |
| REST-INS-04 | Returns through the retired v1 API | REST API · Error-based + Second-order | Insane | MySQL | `/api/docs/` · found during the lab | A response of this lab instance contained the active internal coupon's code, which you did not send. |
| SOAP-VH-01 | Trade price feed past the XML gateway | SOAP API · WHERE | Very Hard | MySQL | `PriceFeedService GetTradePrices` · not disclosed (part of the lab) | The trade price query returned at least one product with is_released = 0. |
| SOAP-VH-02 | Message IDs in the order sync | SOAP API · Boolean blind | Very Hard | PostgreSQL | `OrderSyncService AcknowledgeOrders` · not disclosed (part of the lab) | An authenticated session exists in this lab instance for the administrator account. |
| SOAP-VH-03 | Legacy price list with multiRef arrays | SOAP API · UNION | Very Hard | SQLite | `LegacyPriceListService GetPrices` · not disclosed (part of the lab) | A response of this lab instance contained Dana Whitfield's e-mail address and phone number, which you did not send. |
| SOAP-VH-04 | Shipment diagnostics header | SOAP API · Error-based | Very Hard | MySQL | `ShipmentService GetShipmentStatus` · not disclosed (part of the lab) | A database error message disclosed the lab's random database account name. |
| SOAP-INS-01 | Return collections | SOAP API · Out-of-band + Second-order | Insane | PostgreSQL | `/soap/` · found during the lab | The collaborator received a DNS lookup or connection carrying this instance's Helpdesk Sync production API key. |
| SOAP-INS-02 | Invoice reconciliation port | SOAP API · Second-order + Error-based | Insane | MySQL | `/soap/` · found during the lab | A response of this lab instance contained the administrator's reset token, which you did not send. |
| SOAP-INS-03 | Price-change previews | SOAP API · Second-order + Boolean blind | Insane | MySQL | `/soap/` · found during the lab | An authenticated session exists in this lab instance for the administrator account. |
| SOAP-INS-04 | Warehouse transfer manifests | SOAP API · Engine-specific + UNION | Insane | SQL Server ¹ | `/soap/` · found during the lab | A response of this lab instance contained the Helpdesk Sync production API key, which you did not send. |
| GQL-VH-01 | Referral code checks against the alias cap | GraphQL API · Boolean blind | Very Hard | MySQL | `POST /partners/graphql (referralCodeValid)` · not disclosed (part of the lab) | An authenticated session exists in this lab instance for the administrator account. |
| GQL-VH-02 | Market directive past the query filter | GraphQL API · WHERE | Very Hard | PostgreSQL | `POST /partners/graphql (catalogue … @market)` · not disclosed (part of the lab) | The catalogue query returned at least one product with is_released = 0. |
| GQL-VH-03 | Store stock inside search results | GraphQL API · Engine-specific | Very Hard | SQLite | `POST /partners/graphql (search … on Store { stock })` · not disclosed (part of the lab) | A response of this lab instance contained the Helpdesk Sync production API key, which you did not send. |
| GQL-VH-04 | Commission reports with a PartnerID scalar | GraphQL API · Time-based | Very Hard | SQL Server ¹ | `POST /partners/graphql (requestCommissionReport)` · not disclosed (part of the lab) | An authenticated session exists in this lab instance for the administrator account. |
| GQL-INS-01 | Deprecated tracking templates | GraphQL API · Second-order + UNION | Insane | MySQL | `/partners` · found during the lab | A response of this lab instance contained Dana Whitfield's e-mail address and phone number, which you did not send. |
| GQL-INS-02 | Persisted feed exports | GraphQL API · Out-of-band + Second-order | Insane | PostgreSQL | `/partners` · found during the lab | The collaborator received a DNS lookup or connection carrying this instance's reset token. |
| GQL-INS-03 | Analyst audience segments | GraphQL API · Error-based + Second-order | Insane | MySQL | `/admin/reports` · found during the lab | A response of this lab instance contained the administrator's reset token, which you did not send. |
| GQL-INS-04 | Referral link health checks | GraphQL API · Boolean blind + Second-order | Insane | MySQL | `/partners` · found during the lab | An authenticated session exists in this lab instance for the administrator account. |

¹ Optional: set `COMPOSE_PROFILES=mssql` in `.env`, then `./nexamart up`.

The SOAP labs on services that need WS-Security sign in with the sandbox supplier account shown on the shop's Suppliers
page: ReplenishmentService (SOAP-04, SOAP-07, SOAP-08), OrderSyncService (SOAP-VH-02), ShipmentService (SOAP-VH-04),
ReturnsService (SOAP-INS-01), InvoiceService (SOAP-INS-02), PricingService (SOAP-INS-03) and TransferService
(SOAP-INS-04). The Partner API labs (GQL-VH-01..04, GQL-INS-01..04) send the sandbox partner key shown on the shop's
Partners page in the `X-Partner-Key` header.

Several labs share one objective: **take over the administrator account**. The administrator's password is random
and never shown. Each instance has a pending password reset for the administrator (`users.id = 1`), stored in
`password_resets`. Recover that token through the lab's vulnerability, open `/account/reset-password?token=…`,
choose a password and sign in as `administrator`.

Accounts provided where a lab needs them:

| Role | Username | Password |
|---|---|---|
| Customer | `casey.morgan` | `NexaShop!24` |
| Analyst (REST-INS-02, GQL-INS-03) | `riley.chen` | `Insights!24` |

## Labs in detail

### SQL injection in WHERE clauses

| ID | Objective | Business reason for the feature |
|---|---|---|
| WHR-01 | Make any category page display at least one unreleased product. | Embargoed launches live in the catalogue table behind an `is_released` flag. |
| WHR-02 | Sign in as `administrator` without knowing the password. | The legacy login checks username and salted hash in one SQL statement. |
| WHR-03 | List stock from a distribution centre, returns hub or employee store. | The "Check store availability" widget sends a numeric region id. |
| WHR-04 | Make guest order tracking return orders of at least five other customers. | Guests track orders by order number plus checkout e-mail. |
| WHR-05 | Place an order that uses an internal staff coupon. | The promo-code box applies the first coupon the lookup returns. |

### UNION-based

| ID | Objective | Notes |
|---|---|---|
| UNI-01 | Return an extra all-NULL row from the site search. | Four columns. |
| UNI-02 | Make the trade price list show the instance's marker string. | PostgreSQL rejects text in integer or numeric UNION columns; only the SKU column accepts it. |
| UNI-03 | Show the MySQL server version in the comparison table. | Break out of `IN ( … )`. |
| UNI-04 | Enumerate `information_schema`, read the reset token, take over the administrator. | Five columns in the review filter. |
| UNI-05 | Retrieve Dana Whitfield's e-mail address and phone number. | MySQL converts UNION types itself; the page's number formatting leaves only the SKU column for text, so values are concatenated. |

### Error-based

| ID | Objective | Notes |
|---|---|---|
| ERR-01 | Make an error page reveal the database account the shop connects as. | Detailed errors are switched on for this lab; `EXTRACTVALUE()` / `UPDATEXML()` XPath errors carry query results (32-character limit). |
| MSS-01 | Read the reset token from a `CONVERT(int, …)` error and take over the administrator. | SQL Server, detailed errors on. |

### Blind

| ID | Objective | Oracle |
|---|---|---|
| BLD-01 | Take over the administrator. | The "Welcome back!" greeting appears or not, depending on the `nx_vid` cookie lookup. |
| BLD-02 | Take over the administrator. | "We couldn't find an account…" versus "The password you entered is incorrect." |
| BLD-03 | Take over the administrator. | The order of rows or a generic error page, from an expression in `ORDER BY`. |

### Time-based

| ID | Objective | Notes |
|---|---|---|
| TIM-01 | Make the campaign lookup take at least the threshold. | MySQL evaluates `SLEEP()` per row; a UNION or derived table runs it once. |
| TIM-02 | Take over the administrator using conditional `pg_sleep()`. | The response is identical whatever happens; stacked statements are accepted. |
| MSS-02 | Make the lookup take at least the threshold with `WAITFOR DELAY`. | T-SQL batches allow stacked statements. |

Delays are capped at `LAB_MAX_QUERY_SECONDS` (default 12 s); the threshold is `LAB_TIME_THRESHOLD_SECONDS` (default 5 s).

### Out-of-band

| ID | Objective | Notes |
|---|---|---|
| OOB-01 | Make the database look up this lab's collaborator domain. | The export query runs in a background job, so results, errors and timing never reach you. `dblink_connect()` resolves the host name before authenticating; non-superusers must include `password=` in the connection string. |
| OOB-02 | Deliver the administrator's reset token to the collaborator in a DNS name or HTTP request. | DNS labels hold at most 63 characters. `http_get()` works only if `pgsql-http` was installed (see the academy's Environment page). |

Interactions appear in the academy under **Collaborator**, showing the interaction id, timestamp, type, lab and
extracted value.

### Second-order

| ID | Objective | Where the stored value is used |
|---|---|---|
| SEC-01 | Change the administrator's password through your own account. | Registration stores the username with a parameterised INSERT; the change-password feature reads it back and concatenates it into an `UPDATE … WHERE username = '…'`. |
| SEC-02 | Take over the administrator. | Saving a search is safe; the account dashboard re-runs every saved search with string-built SQL and lists "new arrivals". |

### Database-specific

| ID | Objective | Engine specifics |
|---|---|---|
| SQL-01 | Find the Helpdesk Sync production API key in a table the shop never mentions. | No `information_schema`; use `sqlite_master` (`type, name, tbl_name, sql`). `||` concatenation, `sqlite_version()`, and the Python driver refuses stacked statements. |
| UNI-02, TIM-02, OOB-01/02 | see above | PostgreSQL strict UNION typing, `pg_sleep()` returning `void`, `dblink`, optional `http`. |
| MSS-01, MSS-02 | see above | `CONVERT` conversion errors, `TOP`, `WAITFOR DELAY`, batches. |
| REST-06, REST-VH-03, GQL-VH-03 | see [API labs](#api-labs) | The API labs whose technique is engine-specific on SQLite: `sqlite_master`, `||`, no stacked statements. |
| SOAP-INS-04 | see [Very Hard and Insane labs](#very-hard-and-insane-labs) | SQL Server: fingerprinting the engine from its error text, then `sys.tables` and a UNION. |

## API labs

The shop's APIs are part of the shop and are served through the gateway on the shop's port (default
<http://127.0.0.1:8380>). Each API lab's category is its API type; its **technique** (one of the classes above) is
shown as a second badge on its card and page, and the lab page names the API and its entry point. Requests reach
your lab instance the way pages do: send the `nexamart_session` cookie of the tab the academy's Launch button
opened (`curl -b`, or Burp Suite).

### REST: the NexaMart mobile API

`/api/v2` (current) and `/api/v1` (deprecated, still answering). OpenAPI 3 at `/api/openapi.json`; `/api/docs/`
lists the published files. Way in from the shop: the **Developers** page (footer) and the **API key** on the account
page (`Authorization: Bearer nxk_…`, for account and support endpoints).

| ID | Technique | Objective | The API-only skill |
|---|---|---|---|
| REST-01 | WHERE | List unreleased products. | An old API version still live beside the current one. |
| REST-02 | WHERE | List non-public store locations. | A documented request header is the injectable parameter. |
| REST-03 | UNION | Return an all-NULL row. | A typed JSON body: the payload goes inside an element of a string array. |
| REST-04 | WHERE | Return orders of five other customers. | Switching the Content-Type: JSON is schema-checked, form and XML bodies are not. |
| REST-05 | Error-based | Make an error disclose the database account. | A field-selection parameter that becomes the SELECT list. |
| REST-06 | Engine-specific | Take over the administrator. | An endpoint missing from the OpenAPI document, found in the changelog beside it. |
| REST-07 | UNION | Read Dana Whitfield's e-mail and phone. | Decoding, changing and re-encoding a base64 JSON pagination cursor. |
| REST-08 | Boolean blind | Take over the administrator. | A batch endpoint whose items skip the edge request policy and carry 20 questions per request. |
| REST-09 | Second-order | Read Dana Whitfield's e-mail and phone. | `X-HTTP-Method-Override: PATCH`, since the edge refuses `PATCH`. |

### SOAP: the supplier services

`/soap/InventoryService` (no sign-in; SOAP 1.1 and 1.2 bindings) and `/soap/ReplenishmentService` (a WS-Security
`UsernameToken` on every request; the sandbox supplier account `sandbox.supplier` / `NxSandbox-2024` is on the
Suppliers page). Each service's WSDL is at `<service>?wsdl`. Way in from the shop: the **Suppliers** page (footer). The Very Hard and
Insane SOAP labs use eight more services, listed on `/soap/` and the Suppliers page: `PriceFeedService`,
`OrderSyncService`, `LegacyPriceListService`, `ShipmentService`, `ReturnsService`, `InvoiceService` (with a second
port, `/soap/InvoiceService/reconcile`), `PricingService` and `TransferService`.
XML is parsed with `defusedxml`: DTDs, entity declarations and external references are refused; character
references and CDATA sections work.

| ID | Technique | Objective | The API-only skill |
|---|---|---|---|
| SOAP-01 | WHERE | List stock of non-public locations. | Reading the WSDL to find an operation no client calls, and writing its envelope. |
| SOAP-02 | UNION | Return the instance's marker string. | The `SOAPAction` header picks between two operations that share one message. |
| SOAP-03 | WHERE | List unreleased products. | SOAP 1.2 (envelope namespace, `application/soap+xml`, `action` parameter) reaches a binding without schema checks. |
| SOAP-04 | Error-based | Make a fault disclose the database account. | SOAP faults as an error oracle, behind a WS-Security `UsernameToken`. |
| SOAP-05 | UNION | Read Dana Whitfield's e-mail and phone. | A nested complex type from the WSDL schema (`criteria/priceRange/max`). |
| SOAP-06 | Boolean blind | Take over the administrator. | Character references (`&#x27;`) and CDATA get past a filter on the raw XML text. |
| SOAP-07 | Time-based | Make the replay check take the threshold. | The WS-Security header itself: a base64 `wsse:Nonce`. |
| SOAP-08 | Out-of-band | Send the reset token to the collaborator. | XML namespaces: `ext:trackingRef` is read only in its extension namespace. |

### GraphQL: NexaMart Next

`/graphql` is the backend of NexaMart Next, the shop's new web client (beta) at `/next`, with a query explorer at
`/next/explorer`. Way in from the shop: **NexaMart Next (beta)** (footer). POST `application/json` (`query`,
`variables`, `operationName`), or GET with the same as URL parameters for queries (mutations need POST). The shop
sign-in (session cookie) identifies the customer for `me` and the mutations. Introspection is on, except in GQL-07,
whose scenario has it switched off; field suggestions ("Did you mean…?") stay on. Requests that check usernames
are limited to ten a minute per browser session, counted per HTTP request. Database errors come back as
`Internal error (reference …)`, with the engine's message only in GQL-07.

The Very Hard and Insane GraphQL labs use a second GraphQL API, the NexaMart Partner API at `POST /partners/graphql`
(POST `application/json`, one operation or a batch of up to 20). Way in from the shop: the **Partners** page (footer,
`/partners`, the Partner Hub), with the sandbox partner key for the `X-Partner-Key` header and the persisted queries.

| ID | Technique | Objective | The API-only skill |
|---|---|---|---|
| GQL-01 | WHERE | Place an order with a staff-only coupon. | Introspection lists a mutation the client never calls. |
| GQL-02 | UNION | Return an all-NULL row. | A GraphQL query and its variables sent over GET, URL-encoded. |
| GQL-03 | Boolean blind | Take over the administrator. | Aliases put 20 questions in one request, past a per-request rate limit. |
| GQL-04 | WHERE | List unreleased products. | An argument on a nested field (`Category.products(brand:)`), not on the root query. |
| GQL-05 | Second-order | Return orders of five other customers. | A mutation with an input object stores the payload; a field resolver runs it. |
| GQL-06 | Time-based | Make the order-history query take the threshold. | A custom `DateTime` scalar that checks only the start of its value. |
| GQL-07 | Error-based | Make an error disclose the database account. | Recovering the schema from field suggestions with introspection off. |
| GQL-08 | UNION | Take over the administrator. | A `JSON`-typed argument takes an object (`{"like": …}`) where the client sends a string. |

## Very Hard and Insane labs

API labs above Advanced (`templates/hard-labs.md`). The lab page does not name the vulnerable parameter or the query context, and keeps the data flow, root cause and source back until the lab is solved or the walkthrough opened. Each walkthrough ends with the complete solution script `labs/<lab-id>/solve.py`; `tests/test_labs.py` runs it in process against the vulnerable build (solved) and the patched build (not solved), and `tests/test_hard_gateway.py` runs it as a separate process through the gateway.

| ID | Level | API | Techniques | Engine | Objective | What makes it hard |
|---|---|---|---|---|---|---|
| REST-VH-01 | Very Hard | REST | Boolean blind | MySQL | Sign in to the shop as `administrator`. There is a pending password reset for that account; its token (20 lowercase letters and digits) is in `password_resets` (`user_id = 1`). Recover it, open `/account/reset-password?token=…`, choose a new password and sign in. | Layered defences (edge rules on the raw body, an ASCII SKU check), a weak oracle (201 or 404) and a quirk: NFKC normalisation after the checks turns full-width characters into SQL. |
| REST-VH-02 | Very Hard | REST | Error-based | PostgreSQL | Read the e-mail address and phone number of the customer Dana Whitfield. | An unusual way in (the v3 preview, selected by `Accept` media type, named only in the changelog), layered defences (no whitespace, quotes, commas or colons in the sort field) and PostgreSQL quirks (`/**/`, `$$…$$`, a failing `CAST`). |
| REST-VH-03 | Very Hard | REST | Engine-specific | SQLite | Read the production API key of the Helpdesk Sync integration (it starts with `hdsync_prod_`). Where it is stored is part of the lab. | An unusual way in (a CSV import file), layered defences (formula guard, 64-character SKU, dry run only) and a quirk: the engine (SQLite) has to be recognised first. |
| REST-VH-04 | Very Hard | REST | Time-based | SQL Server ¹ | Sign in to the shop as `administrator`. There is a pending password reset for that account; its token (20 lowercase letters and digits) is in `password_resets` (`user_id = 1`). Recover it, open `/account/reset-password?token=…`, choose a new password and sign in. | A weak oracle (the quote never changes: timing only) and layered defences (header rules against comments, `;`, delay functions, `xp_`, `UNION`); SQL Server's `EXEC('WAI'+'TFOR …')` gets past them. |
| REST-INS-01 | Insane | REST | Boolean blind + Second-order | MySQL | Sign in to the shop as `administrator`. There is a pending password reset for that account; its token (20 lowercase letters and digits) is in `password_resets` (`user_id = 1`). Recover it, open `/account/reset-password?token=…`, choose a new password and sign in. | Way in: a beta flag in `GET /api/v2/app-config` (with an API key) names the undocumented `/api/v2/account/pickup-options`. Chain: account page (API key) → app-config → default address stored by `POST /api/v2/account/addresses/default` → pickup-options yes/no → token → reset page. |
| REST-INS-02 | Insane | REST | Second-order + UNION | MySQL | Read the production API key of the Helpdesk Sync integration (it starts with `hdsync_prod_`). Where it is stored is part of the lab. | Way in: a role-only feature: the analyst's back-office Reports page documents the saved-reports API. Chain: sign in as the analyst → API key → `POST /api/v2/reports/saved` stores a region → `GET …/{id}/run` concatenates it: UNION over `information_schema`, then the key. |
| REST-INS-03 | Insane | REST | Out-of-band + Second-order | PostgreSQL | Make the database send the administrator's pending password-reset token (in `password_resets`, `user_id = 1`) to your collaborator (`your collaborator domain`). | Way in: the `Link` header of `GET /api/v2/account` points at the beta `/api/v2/account/webhooks`. Chain: API key → Link header → a webhook's stored filter → `POST …/{id}/test` queues a background job → `dblink` sends the token to the collaborator (lab page). |
| REST-INS-04 | Insane | REST | Error-based + Second-order | MySQL | Read the code of the staff-only coupon (an internal coupon that is active; codes are random per lab instance). | Way in: only the deprecated v1 document (`/api/docs/openapi-v1.json`) describes `POST /api/v1/orders/{number}/returns`. Chain: API key and an order number → v1 stores a reason → `GET /api/v2/returns/{rma}` concatenates it and shows MySQL's XPath error. |
| SOAP-VH-01 | Very Hard | SOAP | WHERE | MySQL | Make the trade price feed list products that are not released yet (`is_released = 0`). | Layered defences (an XML gateway that decodes character references and CDATA, no DTDs, 40 characters per element) and a quirk: the gateway reads bytes as UTF-8 while the parser honours a UTF-16 encoding declaration. |
| SOAP-VH-02 | Very Hard | SOAP | Boolean blind | PostgreSQL | Sign in to the shop as `administrator`. There is a pending password reset for that account; its token (20 lowercase letters and digits) is in `password_resets` (`user_id = 1`). Recover it, open `/account/reset-password?token=…`, choose a new password and sign in. | A weak oracle (a `nx:DuplicateMessage` fault or success; errors read as success) in a SOAP header (`wsa:MessageID`), behind WS-Security, a `urn:uuid:` prefix and 120 characters. |
| SOAP-VH-03 | Very Hard | SOAP | UNION | SQLite | Read the e-mail address and phone number of the customer Dana Whitfield. | An unusual way in (rpc/encoded section-5 `href` references, resolved after the SKU check) and a quirk: the engine (SQLite) has to be recognised first. |
| SOAP-VH-04 | Very Hard | SOAP | Error-based | MySQL | Make a fault disclose the database account the service uses. | A weak oracle (generic faults) until the `nx:Diagnostics` header, declared only in the WSDL binding, asks for details; a PO-number check that anchors only at the start. |
| SOAP-INS-01 | Insane | SOAP | Out-of-band + Second-order | PostgreSQL | Make the database send the production API key of the Helpdesk Sync integration (it starts with `hdsync_prod_`) to your collaborator (`your collaborator domain`). | Way in: `ScheduleCollection` is in ReturnsService's WSDL but not on its page. Chain: Suppliers page (sandbox account) → OpenReturn stores carrier instructions → ScheduleCollection queues the planner → `dblink` sends the key to the collaborator (lab page). |
| SOAP-INS-02 | Insane | SOAP | Second-order + Error-based | MySQL | Read the administrator's pending password-reset token (in `password_resets`, `user_id = 1`). | Way in: the WSDL's `wsdl:service` has a second port, `/soap/InvoiceService/reconcile`. Chain: SubmitInvoice stores line references → ReconcileInvoice on the second port concatenates them and shows MySQL's XPath error. |
| SOAP-INS-03 | Insane | SOAP | Second-order + Boolean blind | MySQL | Sign in to the shop as `administrator`. There is a pending password reset for that account; its token (20 lowercase letters and digits) is in `password_resets` (`user_id = 1`). Recover it, open `/account/reset-password?token=…`, choose a new password and sign in. | Way in: a fault for an unknown SOAPAction lists `PreviewPriceChange`, in neither the WSDL nor the page. Chain: SubmitPriceChange stores a reason → PreviewPriceChange answers `withinPolicy` → token → reset page. |
| SOAP-INS-04 | Insane | SOAP | Engine-specific + UNION | SQL Server ¹ | Read the production API key of the Helpdesk Sync integration (it starts with `hdsync_prod_`). Where it is stored is part of the lab. | Way in: TransferService's WSDL imports `?wsdl=internal`, which describes `ListTransferManifests`. Chain: the imported WSDL → a fault's driver message (SQL Server) → UNION over `sys.tables`, then the key. |
| GQL-VH-01 | Very Hard | GraphQL | Boolean blind | MySQL | Sign in to the shop as `administrator`. There is a pending password reset for that account; its token (20 lowercase letters and digits) is in `password_resets` (`user_id = 1`). Recover it, open `/account/reset-password?token=…`, choose a new password and sign in. | Layered defences (3 `referralCodeValid` fields per operation, 5 requests a minute per key), a weak oracle (true/false) and a quirk: a batch of 20 operations is one request. |
| GQL-VH-02 | Very Hard | GraphQL | WHERE | PostgreSQL | Make the catalogue list products that are not released yet (`is_released = 0`). | An unusual way in (the `@market(region:)` field directive) and layered defences (the gateway's query-text rules, a region-prefix check); variables are not part of the query text. |
| GQL-VH-03 | Very Hard | GraphQL | Engine-specific | SQLite | Read the production API key of the Helpdesk Sync integration (it starts with `hdsync_prod_`). Where it is stored is part of the lab. | An unusual way in (`Store.stock(sku:)`, reachable only through an inline fragment on a union), 80 characters, and quirks: GraphQL's Int coercion error shows the value; SQLite's catalogue. |
| GQL-VH-04 | Very Hard | GraphQL | Time-based | SQL Server ¹ | Sign in to the shop as `administrator`. There is a pending password reset for that account; its token (20 lowercase letters and digits) is in `password_resets` (`user_id = 1`). Recover it, open `/account/reset-password?token=…`, choose a new password and sign in. | A quirk (the `PartnerID` scalar checks literals strictly and variables by their prefix), a weak oracle (always `queued`: timing only) and the gateway's query-text rules. |
| GQL-INS-01 | Insane | GraphQL | Second-order + UNION | MySQL | Read the e-mail address and phone number of the customer Dana Whitfield. | Way in: the deprecated `setTrackingTemplate` shows only with `includeDeprecated`. Chain: Partner Hub (sandbox key) → introspection → `setTrackingTemplate` stores a campaign → `partner { clickReport }` concatenates it: UNION. |
| GQL-INS-02 | Insane | GraphQL | Out-of-band + Second-order | PostgreSQL | Make the database send the administrator's pending password-reset token (in `password_resets`, `user_id = 1`) to your collaborator (`your collaborator domain`). | Way in: the Partner Hub page's script holds persisted-query hashes; `scheduleFeedExport` runs only persisted. Chain: the hash → a stored brand → `startFeedExport` queues a job → `dblink` sends the token to the collaborator (lab page). |
| GQL-INS-03 | Insane | GraphQL | Error-based + Second-order | MySQL | Read the administrator's pending password-reset token (in `password_resets`, `user_id = 1`). | Way in: a role-only feature: the analyst's back-office Reports page documents `analytics`. Chain: sign in as the analyst → `saveSegment` stores a city → `segmentSize` concatenates it and the GraphQL error shows MySQL's XPath error. |
| GQL-INS-04 | Insane | GraphQL | Boolean blind + Second-order | MySQL | Sign in to the shop as `administrator`. There is a pending password reset for that account; its token (20 lowercase letters and digits) is in `password_resets` (`user_id = 1`). Recover it, open `/account/reset-password?token=…`, choose a new password and sign in. | Way in: `referralLinkHealth` is in the schema but not on the Partner Hub. Chain: introspection → 20 aliased `createReferralLink` store paths → 20 aliased health checks answer true/false → token → reset page. |

## Engine differences at a glance

| Topic | MySQL | PostgreSQL | SQLite | SQL Server |
|---|---|---|---|---|
| Comment | `-- ` (needs a trailing space) or `#` | `--` | `--` | `--` |
| Version | `@@version`, `VERSION()` | `version()` | `sqlite_version()` | `@@VERSION` |
| Catalogue | `information_schema` | `information_schema`, `pg_catalog` | `sqlite_master` | `information_schema`, `sys.*` |
| Concatenation | `CONCAT()`, `CONCAT_WS()` | `||` | `||` | `+` |
| UNION type checking | Converts silently | Strict, errors on mismatch | Dynamic typing | Strict, errors on mismatch |
| Delay | `SLEEP(n)` | `pg_sleep(n)` | none built in | `WAITFOR DELAY 'h:m:s'` |
| Stacked statements here | No (driver default) | Yes (no bound parameters) | No (driver refuses) | Yes (T-SQL batch) |
| Error-based helpers | `EXTRACTVALUE`, `UPDATEXML` | `CAST(… AS int)` | n/a | `CONVERT(int, …)` |
