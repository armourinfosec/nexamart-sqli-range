# Architecture

## Overview

```text
 Browser / proxy / sqlmap  (this machine only)
     │ 127.0.0.1:8380                         │ 127.0.0.1:8390
 ┌───▼────────────────────────────────────────▼───┐  network "edge" (IP masquerade disabled)
 │ gateway — nginx 1.27                            │
 └───┬────────────────────────────────────────┬───┘
     │        network "labnet" (internal: true, 172.29.153.0/24)
 ┌───▼───────────────┐   signed ticket    ┌───▼────────────────┐
 │ storefront        │◄───────────────────│ academy            │
 │ NexaMart shop     │                    │ training dashboard │
 │ gunicorn 2×32     │                    │ gunicorn 1×64      │
 └──┬──────┬─────────┘                    └──┬───────┬─────────┘
    │      │ per-lab DB accounts             │admin  │ HTTP API
 ┌──▼──┐ ┌─▼────────┐ ┌──────────────┐       │       ▼
 │MySQL│ │PostgreSQL│ │SQL Server    │◄──────┘    ┌──────────┐
 │ 8.4 │ │16        │ │2022 (profile)│            │ oast     │◄─ DNS / HTTP / PG callbacks
 └─────┘ └──────────┘ └──────────────┘            │.53       │   from PostgreSQL
   SQLite lab files: named volume "lab-files"      └──────────┘
```

| Service | Image | Role |
|---|---|---|
| `gateway` | `nginx:1.27-alpine` | The only container with published ports (`127.0.0.1:8380`, `127.0.0.1:8390`). It forwards requests to `storefront:8000` and `academy:8000`, sends the shop origin's `/__solve/` to the academy and adds the solve-notification script to the shop's HTML pages. |
| `storefront` | built from `services/nexamart/Dockerfile` (`nexamart-sqli-range/app:1.0`, build context = repository root) | The NexaMart business application (Flask). |
| `academy` | same image | The training dashboard, provisioner and out-of-band validator (Flask, one worker with 64 threads, since each open solve-event stream holds one, plus background threads). |
| `oast` | same image | `python -m nexamart.oast.server`: local DNS (53/udp+tcp), HTTP (80), PostgreSQL start-up logger (5432), API (8000). |
| `mysql` | `mysql:8.4` | Primary engine: training state, live store, MySQL lab schemas. |
| `postgres` | built from `services/postgres` | PostgreSQL 16 with `dblink` and, if available, `pgsql-http`. Its DNS points at `oast`. |
| `mssql` | `mcr.microsoft.com/mssql/server:2022-latest` | Optional (`--profile mssql`). |
| `tests` | same image | Optional (`--profile test`): runs `pytest`. |

## Repository layout

```text
nexamart, main.py           launcher (up | stop | down | status | logs | test | reset) and Python entry point
docker-compose.yml, .env.example
labs/<lab-id>/lab-manifest.yaml   lab data, loaded at start-up by nexamart.labs.catalog
labs/<lab-id>/solve.py      the solution script of each Very Hard and Insane lab
services/nexamart/          Dockerfile, requirements.txt and the nexamart package (shop, academy, collaborator)
services/gateway/           nginx.conf          services/mysql/   init/00-bootstrap.sh
services/postgres/          Dockerfile, entrypoint-oast-dns.sh
tests/                      end-to-end tests (run in the same image as the shop)
```

Inside the application image everything sits under `/srv`: the package in `/srv/nexamart`, the manifests in
`/srv/labs`, the tests in `/srv/tests` and runtime data in the `/srv/var` volume.

## Code layout

| Package | Responsibility |
|---|---|
| `services/nexamart/nexamart/config.py` | Settings from environment variables, with defaults for preview mode. |
| `services/nexamart/nexamart/db/engines.py` | `Database`: a connection factory for MySQL (PyMySQL), PostgreSQL (psycopg 3), SQLite and SQL Server (pymssql). It has secure helpers (`query`, `one`, `execute`, `insert`, `limit`) and the deliberately unsafe `raw()` used only by vulnerable modules. |
| `services/nexamart/nexamart/db/schema.py` | One table definition rendered as DDL for each engine. `cd services/nexamart && python3 -m nexamart.db.schema` writes `db/schema/<engine>.sql` there. |
| `services/nexamart/nexamart/db/seed.py`, `loader.py` | Deterministic synthetic data and the loader that creates the schema and inserts it. |
| `labs/<lab-id>/lab-manifest.yaml` | The 72 labs' data (API labs add `technique`, `api` and `application.entry_point`; Insane labs list their chain in `techniques`; Very Hard and Insane labs ship `solve.py` beside it): story, objective, route and parameter, completion condition and validator key, evidence, hints, walkthrough, accounts, source-to-sink notes, root cause, remediation, reset notes. |
| `services/nexamart/nexamart/labs/catalog.py` | Loads and validates the manifests into `Lab` objects (`LABS`, `get()`), plus the category vocabulary. |
| `services/nexamart/nexamart/labs/reset_cli.py` | `./nexamart reset [<lab-id>]`: the academy's Reset lab action from the command line. |
| `services/nexamart/nexamart/labs/provisioner.py` | Engine controllers (`SQLiteControl`, `MySQLControl`, `PostgresControl`, `MSSQLControl`), templates, per-lab databases and accounts, secret rotation, the live store. |
| `services/nexamart/nexamart/labs/runtime.py` | `LabRun` (the lab a request is bound to) and the validators. |
| `services/nexamart/nexamart/labs/state.py` | Training state: settings, lab instances, events, progress. |
| `services/nexamart/nexamart/labs/tickets.py` | HMAC-SHA256 launch tickets. |
| `services/nexamart/nexamart/storefront/` | The shop: request context, views, templates, procedural product art. |
| `services/nexamart/nexamart/storefront/repositories/` | **Secure** parameterised queries, used everywhere by default. |
| `services/nexamart/nexamart/storefront/vulnerable/` | **Intentionally vulnerable** queries, registered with `@vulnerability(...)`. |
| `services/nexamart/nexamart/storefront/api/` | The shop's APIs, served on the shop's port: the mobile REST API (`rest.py`, `/api/v1`, `/api/v2`, OpenAPI documents in `openapi.py`, `/api/docs/`), the supplier SOAP services (`soap.py`, `/soap/<service>`, WSDLs in `wsdl.py`), the GraphQL backend of the NexaMart Next web client (`gql.py`, `/graphql`), helpers for API keys and JSON errors (`__init__.py`), the Very Hard and Insane labs' REST routes (`rest_hard.py`), SOAP services (`soap_hard.py`), Partner API (`partners.py`, `/partners/graphql`) and shared defences (`hard_common.py`), and the pages that lead to them (`pages.py`: `/developers`, `/suppliers`, `/next`, `/next/explorer`, `/partners`). |
| `services/nexamart/nexamart/academy/` | Dashboard, lab pages, collaborator viewer, environment page, background provisioning and out-of-band polling. |
| `services/nexamart/nexamart/oast/server.py` | The collaborator (standard library only). |
| `services/nexamart/nexamart/wsgi.py` | Gunicorn entry points `storefront_app()` and `academy_app()`. |
| `main.py` | `up` + open the academy; `--preview` (no Docker), `--screenshot` and `--self-test`. |

## The shop's APIs

The API labs (`category` `rest-api`, `soap-api` or `graphql-api`; the technique taught is the manifest's `technique`) run through APIs that are
part of the shop itself. They are ordinary Flask routes of the storefront, so the gateway's `location /` on the
shop's port serves them; there is no extra port or container.

- **REST** (`storefront/api/rest.py`): `/api/v2` and the deprecated `/api/v1`. OpenAPI 3 at `/api/openapi.json`;
  `/api/docs/` lists `openapi.json`, `openapi-v1.json` and `CHANGELOG.md` (the only mention of the kiosk endpoint).
  Account and support endpoints take the customer's API key (`nxk_<id>_<hmac>`, shown on the account page) as a
  bearer token. Only GET and POST reach the API (other methods get a JSON 405 that names
  `X-HTTP-Method-Override`). The edge request policy (`edge_policy`) checks direct coupon checks only;
  `POST /api/v2/batch` dispatches its GET items through the shop's own WSGI stack, with the caller's cookie and a
  `nexamart.batch` marker, so they skip that policy. XML bodies are parsed with `defusedxml` with DTDs forbidden.
- **SOAP** (`storefront/api/soap.py`): `/soap/InventoryService` (SOAP 1.1 and 1.2 bindings, no sign-in) and
  `/soap/ReplenishmentService` (WS-Security `UsernameToken`, PasswordText or PasswordDigest, single-use base64
  nonce; the sandbox account is on `/suppliers`). WSDLs at `<service>?wsdl` (`wsdl.py`). The SOAP version comes from
  the content type (`text/xml` with `SOAPAction`, `application/soap+xml` with `action`), which must match the
  envelope namespace; the action selects the operation (two operations share `inv:Search`). XML is parsed with
  `defusedxml` (`forbid_dtd`, `forbid_entities`, `forbid_external`); character references and CDATA work. Errors
  are SOAP faults (Client/Server, or Sender/Receiver in 1.2), with the database message in `detail` only while a lab
  with detailed errors is bound. `ConfirmShipment` reads `ext:trackingRef` only in the extension namespace and
  processes it in a background thread after the response, like the order export.
- **GraphQL** (`storefront/api/gql.py`, graphql-core): `/graphql` takes POST `application/json` (`query`, `variables`,
  `operationName`; anything else gets 415) and GET with the same as URL parameters for queries only (mutations get
  405). Parse and validation errors get 400, everything else 200 with `data` and `errors`. The schema (SDL in
  `gql.py`) has the custom scalars `DateTime` and `JSON`; the shop session identifies the customer for `me`,
  `updateProfile` and `applyPromotion` (which puts the promotion in the basket's session). Introspection is on, except
  while GQL-07 is bound (`NoSchemaIntrospectionCustomRule`); suggestions stay on. Requests that contain
  `usernameAvailable` are limited to ten a minute per lab, browser session and address, counted per HTTP request.
  Database errors become `Internal error (reference …)`, with the engine message only while a lab with detailed
  errors is bound. Outside the vulnerable builds, `stockAudit` needs a staff sign-in, `deliveries` lists only the
  customer's own orders and `applyPromotion` applies the basket's own checks. The client at `/next`
  (`static/js/next.js`) sends its deals query over GET.
- API paths (`/api/`, `/soap/`, `/graphql`, `/partners/graphql`) skip the page form CSRF token and the page-only hooks (visitor greeting,
  campaign attribution), and get JSON answers for 400, 403, 404, 405, 413 and 500, and for database errors (the engine
  message only in `detail`, and only while a lab with detailed errors is bound).
- Each API lab is one registered vulnerable function (`vulnerable/api_rest.py`, `api_soap.py`, `api_graphql.py`) with a parameterised twin
  (`repositories/api.py`), dispatched through `ctx.vuln(feature)` like every page. The validators are the existing
  ones. An API lab whose technique is `oob` counts as out-of-band (`Lab.is_oob`) for the collaborator timer and panel.

## Very Hard and Insane labs

The two levels above Advanced (`templates/hard-labs.md`) are API labs only; `catalog.py` enforces it, and that an
Insane lab's `techniques` name at least two categories and that every such lab ships `labs/<lab-id>/solve.py`.

- **REST** (`storefront/api/rest_hard.py`, blueprint `api_hard` under `/api`): `GET /api/v2/app-config`,
  `POST /api/v2/alerts/price-drop`, `POST /api/v2/imports/price-match` (`text/csv`, dry runs only),
  `POST /api/v2/checkout/quote` (`Idempotency-Key`), `POST /api/v2/account/addresses/default`,
  `GET /api/v2/account/pickup-options` (beta, behind the app-config flag), `GET|POST /api/v2/reports/saved` and
  `GET /api/v2/reports/saved/{id}/run` (analysts; described on the back office's Reports page),
  `GET|POST /api/v2/account/webhooks` and `POST …/{id}/test` (beta, linked from `GET /api/v2/account`'s `Link`
  header), `POST /api/v1/orders/{number}/returns` (in the v1 document only) and `GET /api/v2/returns/{rma}`.
  `GET /api/v2/products` with `Accept: application/vnd.nexamart.v3+json` is the v3 preview (`products_v3`).
- **SOAP** (`storefront/api/soap_hard.py`, blueprint `soap_hard` under `/soap`): eight more SOAP 1.1 services that
  share `soap.py`'s envelope, fault and WS-Security code and are listed on `/soap/` and the Suppliers page:
  `PriceFeedService` (behind `xml_gateway()`, which reads the body as UTF-8, unwraps CDATA and decodes references
  before its rules), `OrderSyncService` (de-duplicated by the `wsa:MessageID` header), `LegacyPriceListService`
  (rpc/encoded, section-5 `href` references), `ShipmentService` (an `nx:Diagnostics` header declared in the WSDL
  binding adds fault details), `ReturnsService` (`ScheduleCollection` is in the WSDL only and queues the collection
  planner with `run_later()`), `InvoiceService` (a second WSDL port, `/soap/InvoiceService/reconcile`, with
  `ReconcileInvoice`), `PricingService` (a fault for an unknown SOAPAction lists every action, among them the
  undocumented `PreviewPriceChange`) and `TransferService` (its WSDL imports `?wsdl=internal`, which describes
  `ListTransferManifests`). Requests are parsed with defusedxml; stored values (carrier instructions, invoice lines,
  price-change reasons) are written with bound statements and read back by the vulnerable step.
- **GraphQL** (`storefront/api/partners.py`, blueprint `partners_api`): the NexaMart Partner API at
  `POST /partners/graphql`, a second GraphQL API beside `/graphql` (which is unchanged), and its Partner Hub page
  `/partners` (footer: Business › Partners) with the sandbox `X-Partner-Key`. A request is one operation or a batch
  (a JSON array of up to 20). Defences in both builds: `QUERY_TEXT_RULES` on the query text (not on variables),
  3 `referralCodeValid` fields per operation and 5 such requests a minute per key, 20 `createReferralLink` fields per
  operation and 10 such requests a minute, the `PartnerID` scalar (strict for literals, a `P-` prefix for variables)
  and persisted-only `scheduleFeedExport` (version-1 persisted queries; the hashes are in the Partner Hub's
  `persisted-queries` JSON, used by `static/js/partners.js`). Fields: `partner { clickReport, trackingTemplate }`,
  `catalogue` with the `@market(region:)` directive, `search` (a `Product | Store` union; `Store.stock(sku:)`),
  `referralCodeValid`, `referralLinkHealth` (not on the Partner Hub), `analytics { segments, segmentSize }` and
  `analytics { saveSegment }` (an analyst's or administrator's shop session; documented on the back office's Reports
  page), `requestCommissionReport`, the deprecated `setTrackingTemplate`, `createReferralLink`, `scheduleFeedExport`
  and `startFeedExport` (a `run_later()` job).
- `storefront/api/hard_common.py` holds what several of them share: the edge rule sets (`BODY_RULES` on raw bodies,
  `HEADER_RULES` on header values, `QUERY_TEXT_RULES` on GraphQL documents), RFC 9457 problem answers and
  `run_later()`, which runs a background job on its own connection to the lab database after the response (as the
  order export does). The rule sets apply in the vulnerable and the secure build alike.
- Vulnerable functions are in `vulnerable/api_rest_hard.py`, `vulnerable/api_soap_hard.py` and
  `vulnerable/api_graphql_hard.py`, their parameterised twins in `repositories/api_hard.py`.
  The validators `reset_token_disclosed`, `kb_key_disclosed`, `customer_record_disclosed`, `staff_coupon_disclosed`
  and the collaborator check `oast_kb_key` (`labs/runtime.py`) were added for these labs.
- The lab page does not name the parameter or the query context (`Lab.hard`), and shows the data flow, root cause and
  source only once the lab is solved or the walkthrough opened; the dashboard search and the Environment page's
  register leave the parameter out too.
- Tests: `tests/test_labs.py` runs each `solve.py` in process (`solve(shop, args)` on a Flask test client) against
  the vulnerable build (solved) and the secure build (not solved); `tests/test_hard_gateway.py` (Suite 2) runs it as
  a separate process through the test copy's gateway; `tests/test_hard_labs.py` checks the catalogue rules, the two
  levels on the dashboard and what the lab pages hold back.

## How a request reaches a lab

1. **Launch.** On a lab page, `POST /labs/<id>/launch` calls `Provisioner.ensure()` and issues a ticket:
   `{lab, mode: vulnerable|secure, gen, exp}`, signed with a random secret kept in the training-state `settings`
   table. The ticket is valid for 300 seconds. The browser is redirected to the shop's `/session/handoff?ticket=…`.
2. **Hand-off.** The shop verifies the signature and expiry, clears the session and stores
   `env = {lab, mode, gen}` in its signed Flask session cookie (`nexamart_session`).
3. **Binding.** On every request, `bind_context()` loads the lab instance (cached for 2 seconds). If the instance is
   missing, not ready, or its `generation` changed because of a reset, the session is cleared. Otherwise the
   request gets a `ShopContext` with a `Database` connected as **that lab's own account**, plus a `LabRun`.
   Without a lab, the context uses the live store (`LIVE_STORE_DSN`).
4. **Dispatch.** Each feature asks `ctx.vuln("<feature>")`. It returns a vulnerable function only if the active lab
   targets that feature, the mode is `vulnerable`, and the function's engine matches the lab database's engine.
   Otherwise the secure repository function runs:

   ```python
   fn = ctx.vuln("catalog.category_filter")
   rows = fn(ctx, category_slug, order_sql) if fn else repo.list_products(ctx.db, ...)
   ```

5. **Observation.** Vulnerable functions run their SQL through `Database.raw()`, which returns rows, error text and
   measured time, and report the outcome to `runtime.observe()`. State-based validators run on sign-in
   (`on_session`) and checkout (`on_order`).
6. **Completion.** A validator that succeeds calls `StateStore.mark_solved()` for the current generation. The lab page
   polls `/labs/<id>/status.json` every 3 seconds and redraws its result box and badges in place, and the
   [solve notification](#solve-notification) announces the solve in the academy and the shop.

## Vulnerable and secure implementations

Every vulnerable function is registered with full documentation:

```python
@vulnerability(
    id="NXV-WHR-01", lab="WHR-01", feature="catalog.category_filter", engine="mysql", cwe=("CWE-89",),
    route="GET /products", parameter="category",
    context="string literal in WHERE c.slug = '…' AND p.is_released = 1",
    secure="nexamart.storefront.repositories.catalog.list_products")
```

The registry (`nexamart.storefront.vulnerable.REGISTRY`) has exactly one entry per lab. The academy's **Environment**
page lists it as a vulnerability register. Secure counterparts bind every value as a driver parameter and map
identifiers (sort columns) through allow-lists.

| Feature key | Vulnerable variant(s) | Secure counterpart |
|---|---|---|
| `catalog.category_filter` | WHR-01 | `repositories.catalog.list_products` |
| `auth.login` | WHR-02, BLD-02 | `repositories.accounts.authenticate` |
| `inventory.availability` | WHR-03 | `repositories.catalog.availability` |
| `orders.guest_tracking` | WHR-04 | `repositories.orders.track` |
| `checkout.coupon_lookup` | WHR-05 | `repositories.orders.coupon_lookup` |
| `search.products` | UNI-01 | `repositories.catalog.search` |
| `catalog.price_list` | UNI-02 (PostgreSQL), UNI-05 (MySQL), MSS-01 (SQL Server) | `repositories.catalog.price_list` |
| `catalog.compare` | UNI-03 | `repositories.catalog.compare` |
| `reviews.filter` | UNI-04 | `repositories.catalog.reviews` |
| `product.detail` | ERR-01 | `repositories.catalog.product` |
| `personalization.visitor` | BLD-01 | `repositories.engagement.visitor` |
| `orders.history` | BLD-03 | `repositories.orders.history` |
| `marketing.attribution` | TIM-01 (MySQL), MSS-02 (SQL Server) | `repositories.engagement.campaign` |
| `alerts.back_in_stock` | TIM-02 | `repositories.engagement.alert_exists` |
| `orders.export` | OOB-01, OOB-02 | `repositories.orders.export_rows` |
| `account.change_password` | SEC-01 | `repositories.accounts.change_password` |
| `account.saved_search_matches` | SEC-02 | `repositories.engagement.search_matches` |
| `help.search` | SQL-01 | `repositories.catalog.help_search` |
| `api.v1.products_brand` | REST-01 | `repositories.api.products_by_brand` |
| `api.stores.region_header` | REST-02 | `repositories.api.stores_in_region` |
| `api.products.lookup` | REST-03 | `repositories.api.products_by_skus` |
| `api.orders.status` | REST-04 | `repositories.api.order_status` |
| `api.products.fields` | REST-05 | `repositories.api.products_fields` |
| `api.kiosk.barcode` | REST-06 | `repositories.api.kiosk_products` |
| `api.reviews.cursor` | REST-07 | `repositories.api.reviews_page` |
| `api.coupons.check` | REST-08 | `repositories.api.coupon_check` |
| `api.tickets.suggestions` | REST-09 | `repositories.api.ticket_suggestions` |
| `soap.inventory.store_stock` | SOAP-01 | `repositories.api.store_stock` |
| `soap.inventory.search_archive` | SOAP-02 | `repositories.api.product_search` |
| `soap.inventory.list_catalogue` | SOAP-03 | `repositories.api.catalogue_list` |
| `soap.replenishment.plan` | SOAP-04 | `repositories.api.replenishment_plan` |
| `soap.inventory.find_products` | SOAP-05 | `repositories.api.find_products` |
| `soap.inventory.availability` | SOAP-06 | `repositories.api.availability` |
| `soap.wss.nonce` | SOAP-07 | `repositories.api.nonce_seen` |
| `soap.replenishment.tracking` | SOAP-08 | `repositories.api.tracking_known` |
| `graphql.promotion` | GQL-01 | `repositories.api.promotion` |
| `graphql.deals` | GQL-02 | `repositories.api.deals` |
| `graphql.username_available` | GQL-03 | `repositories.api.username_taken` |
| `graphql.category_products` | GQL-04 | `repositories.api.category_products` |
| `graphql.deliveries` | GQL-05 | `repositories.api.deliveries` |
| `graphql.orders_since` | GQL-06 | `repositories.api.orders_since` |
| `graphql.stock_audit` | GQL-07 | `repositories.api.stock_audit` |
| `graphql.product_search` | GQL-08 | `repositories.api.filtered_product_search` |
| `api.alerts.price_drop` | REST-VH-01 | `repositories.api_hard.alert_product` |
| `api.v3.products_sort` | REST-VH-02 | `repositories.api_hard.products_sorted` |
| `api.imports.price_match` | REST-VH-03 | `repositories.api_hard.price_match_lookup` |
| `api.checkout.idempotency` | REST-VH-04 | `repositories.api_hard.idempotency_seen` |
| `api.account.pickup_options` | REST-INS-01 | `repositories.api_hard.pickup_available` |
| `api.reports.saved_run` | REST-INS-02 | `repositories.api_hard.region_report` |
| `api.webhooks.test_delivery` | REST-INS-03 | `repositories.api_hard.webhook_sample` |
| `api.returns.similar` | REST-INS-04 | `repositories.api_hard.similar_returns` |
| `soap.pricefeed.trade_prices` | SOAP-VH-01 | `repositories.api_hard.trade_prices` |
| `soap.ordersync.message_id` | SOAP-VH-02 | `repositories.api_hard.message_seen` |
| `soap.legacyprices.get_prices` | SOAP-VH-03 | `repositories.api_hard.legacy_prices` |
| `soap.shipments.status` | SOAP-VH-04 | `repositories.api_hard.shipment_status` |
| `soap.returns.collection` | SOAP-INS-01 | `repositories.api_hard.similar_collections` |
| `soap.invoices.reconcile` | SOAP-INS-02 | `repositories.api_hard.reference_matches` |
| `soap.pricing.preview` | SOAP-INS-03 | `repositories.api_hard.reason_preapproved` |
| `soap.transfers.manifests` | SOAP-INS-04 | `repositories.api_hard.transfer_manifests` |
| `partners.referral_code` | GQL-VH-01 | `repositories.api_hard.referral_code_valid` |
| `partners.catalogue_market` | GQL-VH-02 | `repositories.api_hard.catalogue` |
| `partners.store_stock` | GQL-VH-03 | `repositories.api_hard.store_stock` |
| `partners.commission_report` | GQL-VH-04 | `repositories.api_hard.commission_requested` |
| `partners.click_report` | GQL-INS-01 | `repositories.api_hard.click_report` |
| `partners.feed_export` | GQL-INS-02 | `repositories.api_hard.feed_products` |
| `partners.segment_size` | GQL-INS-03 | `repositories.api_hard.segment_size` |
| `partners.link_health` | GQL-INS-04 | `repositories.api_hard.product_page_live` |

## Provisioning

The academy owns the engines' admin credentials and builds everything:

| Engine | Template | Lab instance | Lab account |
|---|---|---|---|
| MySQL | schema `nexamart_template`, built once per template version | schema `lab_<id>` (for example `lab_whr01`), copied table by table with `CREATE TABLE … LIKE` + `INSERT … SELECT` | `nx_<id>_<random6>`: `SELECT, INSERT, UPDATE, DELETE` on its own schema only, `MAX_USER_CONNECTIONS 24` |
| PostgreSQL | database `nexamart_template` (`IS_TEMPLATE`), with `dblink` and `http` if available | `CREATE DATABASE lab_<id> TEMPLATE nexamart_template` | role with `LOGIN`, `CONNECTION LIMIT 24`, `statement_timeout` = cap + 3 s, `CONNECT` on its database only, DML on its tables |
| SQLite | file `var/sqlite/template-<version>.db` | copied file `var/sqlite/lab_<id>.db` | n/a (file access) |
| SQL Server | none | database built directly from schema and seed | login with `db_datareader` + `db_datawriter` in its database |

After cloning, `apply_secrets()` writes the instance's random values into the lab database using parameterised
statements. Those values are the administrator password, a pending reset token for the administrator, the internal
coupon code, the target customer's e-mail and phone, and the integration API key. **Reset** repeats the whole process
and increments the instance's `generation`.

## The live store

When no lab is bound, the shop uses `LIVE_STORE_DSN`: the `nexamart` MySQL schema under Docker (account
`storefront_svc`), or `var/live-store.db` in preview mode. It is built from the same template and only ever runs the
secure code path.

## Validation

| Validator | Used by | What it checks |
|---|---|---|
| `unreleased_rows` | WHR-01, REST-01, SOAP-03, GQL-04, SOAP-VH-01, GQL-VH-02 | Rows returned by the listing include product ids with `is_released = 0` |
| `admin_session` | WHR-02, UNI-04, BLD-01, BLD-02, BLD-03, TIM-02, SEC-01, SEC-02, MSS-01, REST-06, REST-08, SOAP-06, GQL-03, GQL-08, REST-VH-01, REST-VH-04, REST-INS-01, SOAP-VH-02, SOAP-INS-03, GQL-VH-01, GQL-VH-04, GQL-INS-04 | A session was created for user id 1 or the `admin` role |
| `internal_store_rows` | WHR-03, REST-02, SOAP-01 | Rows include the name of a store with `is_public = 0` |
| `multi_customer_rows` | WHR-04, REST-04, GQL-05 | Returned order numbers belong to ≥ 5 distinct customers other than the learner |
| `internal_coupon_order` | WHR-05, GQL-01 | An order was placed with a coupon whose `is_internal = 1` |
| `null_row` | UNI-01, REST-03, GQL-02 | A returned row consists only of NULLs |
| `marker_row` | UNI-02, SOAP-02 | A returned cell contains the instance's random marker |
| `version_row` | UNI-03 | A returned cell contains `VERSION()`, and the version text was not in the request input |
| `customer_record_rows` | UNI-05, REST-07, REST-09, SOAP-05 | The target customer's current e-mail **and** phone were returned |
| `error_discloses_db_user` | ERR-01, REST-05, SOAP-04, GQL-07, SOAP-VH-04 | A database error message contained the lab account name, and the request input did not |
| `slow_statement` | TIM-01, MSS-02, SOAP-07, GQL-06 | The injected statement ran for at least `LAB_TIME_THRESHOLD_SECONDS` |
| `oast_lookup` | OOB-01 | The collaborator logged an interaction for the lab's collaborator id |
| `oast_secret` | OOB-02, SOAP-08, REST-INS-03, GQL-INS-02 | A logged interaction for the lab contains the instance's reset token |
| `kb_key_rows` | SQL-01 | A returned cell contains the Helpdesk Sync API key |
| `customer_record_disclosed` | REST-VH-02, SOAP-VH-03, GQL-INS-01 | The vulnerable query returned the target customer's current e-mail **and** phone (in its rows or its error text), and the request input did not contain them |
| `kb_key_disclosed` | REST-VH-03, REST-INS-02, SOAP-INS-04, GQL-VH-03 | The vulnerable query returned the Helpdesk Sync API key (in its rows or its error text), and the request input did not contain it |
| `staff_coupon_disclosed` | REST-INS-04 | The vulnerable query returned the internal coupon's code (in its rows or its error text), and the request input did not contain it |
| `oast_kb_key` | SOAP-INS-01 | A logged interaction for the lab contains the Helpdesk Sync API key |
| `reset_token_disclosed` | SOAP-INS-02, GQL-INS-03 | The vulnerable query returned the administrator's pending reset token (in its rows or its error text), and the request input did not contain it |

Out-of-band validators run in the academy, which polls the collaborator API every 3 seconds (the solve feed's timer,
so no academy page needs to be open) and whenever a lab page or its status is requested.

## Training state

Under Docker the state lives in MySQL schema `nexamart_academy` (see [database-design.md](database-design.md#training-state)).
The academy connects as `root`. The shop connects as `storefront_svc`, which has `SELECT, INSERT, UPDATE` on that
schema so it can read instances and record events and completions. Lab accounts have no access to it. In preview
mode the state is a SQLite file, `var/academy-state.db`.

## Solve notification

Implements `templates/solve-notification.md`. It announces solves; it never decides them.

* **Feed.** `academy/solve_feed.py`. Every open event stream reads new `solved` rows of `lab_events` (written by
  `mark_solved()`, whether the shop or the academy recorded the solve) and the `solve:in_app` setting straight from
  the training state once a second, so it does not matter which process recorded a solve or flipped the switch.
  Solves and switch changes go out in the order they happened: a switch change also stores
  `solve:in_app:after_event`, the id of the last event recorded before it, so a read that finds both sends the solves
  recorded before the change, then the `settings` event, then the rest; where the order cannot be told, the
  `settings` event goes first. Otherwise a tab that still believes Off would file a solve made just after the switch
  went On as seen while Off. On connect a stream replays each lab's latest solve of the last 10 minutes, oldest first, and only while it is still
  that lab's current generation (a reset drops it); `solved_at` comes from the stored event, so every replay of a
  solve carries the same value. One academy process also runs the out-of-band labs' collaborator check
  (`check_oob`) every 3 seconds, so those solves are recorded with no academy page open; it holds an exclusive lock
  on `solve-timer.lock` in the data directory, and another process takes over if it goes away.
* **`/__solve/` contract**, served by the academy and, through the gateway, on the shop's origin: `notify.js`,
  `notify-worker.js` and `notify.css` (the shared files in `academy/solve_notification/`, unchanged,
  `Cache-Control: max-age=3600`), `GET/POST /__solve/settings` (`{"in_app": bool}`, JSON-only POST: `415` for any
  other type, `400` without a boolean) and `GET /__solve/events` (Server-Sent Events: `settings`, the replay, then
  each new solve and switch change, and a `: keepalive` comment every 15 s). `academy_url` uses the host the request
  came in on, with the academy's published port. These paths skip the academy's session and CSRF hook: no token, no
  cookie, no CORS headers.
* **Switch.** `in_app` lives in the training state's `settings` table, so it survives `stop`, `up` and resets; `down`
  removes the volume and it starts On again.
* **Gateway.** On both ports, `location ^~ /__solve/` and `location = /__solve/events` proxy to `academy:8000`
  (host and port only) without buffering; the event stream is capped at 20 open connections per client
  (`limit_conn`). The shop's server block adds `<script src="/__solve/notify.js" data-surface="app" defer></script>`
  before the first `</body>` of every HTML response that is not a download (`sub_filter` with a map on
  `Content-Disposition`). JSON and other responses pass unchanged; the shop's code and headers are untouched. Tests
  and validators reach the shop directly, never through the gateway.
* **Capacity.** `notify.js` shares one stream per browser and origin between all tabs through the
  `notify-worker.js` shared worker. Each open stream still holds one academy thread, so the academy runs 64 threads:
  at least 16 streams stay open without starving its pages.
* **Academy pages** load the script in `<head>` (with `data-lab` on a lab's own page) and carry the **On | Off**
  switch and **Desktop alerts** button on the lab page's Lab environment card and the Progress page.
* **Preview.** `python3 main.py --preview` puts a small WSGI stand-in for the gateway (`main.py:_gateway`) in front
  of the shop.

## Bounded execution

`Database.raw()` is the only way vulnerable code executes SQL:

* A timer cancels the statement after `LAB_MAX_QUERY_SECONDS`. On MySQL it sends `KILL QUERY <thread>` from a second
  connection with the same lab account. On PostgreSQL it uses `connection.cancel()`, on SQLite `interrupt()`, and on
  SQL Server the driver's query timeout.
* A per-lab semaphore allows `LAB_MAX_CONCURRENT_QUERIES` injected statements at a time in each shop worker process.
* Server-side backstops: MySQL `--max-execution-time=15000` (SELECT statements) and a per-role PostgreSQL
  `statement_timeout`.

## Out-of-band collaborator

The PostgreSQL container's entrypoint (`services/postgres/entrypoint-oast-dns.sh`) rewrites its `/etc/resolv.conf` to
use the collaborator at `172.29.153.53`. The collaborator does the following:

* answers `A` queries for `*.oast.nexamart.internal` with its own address and logs them; every other name gets
  `NXDOMAIN` and is never forwarded;
* logs HTTP requests on port 80 (from `http_get`, when the extension is present);
* logs PostgreSQL start-up packets on port 5432 (`user`, `database`) from `dblink_connect`, then rejects them;
* keeps up to 5,000 interactions in memory and serves them on its API (`GET/DELETE /api/interactions?collab=`,
  `GET /api/health`), which only the academy uses.

Each lab instance has a collaborator id (10 random characters). The labels to the left of it are shown as the
**extracted value** in the academy's collaborator viewer.
