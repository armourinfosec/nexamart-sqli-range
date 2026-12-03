# NexaMart SQLi Range — Implementation Plan

Status: **approved and implemented.** Scope change: ERR-02 (PostgreSQL type-conversion errors in the back-office sales report) was removed during implementation, so the first delivered catalogue had **23 labs**. The report page uses only the secure query. Two later additions,
planned in [PLAN.md](../PLAN.md), brought it to **72 labs**: 25 API labs (REST-01..09, SOAP-01..08, GQL-01..08) and
24 Very Hard and Insane API labs (REST-VH-01..04, REST-INS-01..04, SOAP-VH-01..04, SOAP-INS-01..04, GQL-VH-01..04,
GQL-INS-01..04). Section 5 below is the initial plan; see [lab-catalog.md](lab-catalog.md) for the delivered list.

## 1. Repository review

| Item | Finding |
|---|---|
| Existing code | None. `app/` is empty; there is no target application to study. |
| Existing conventions | None to inherit. Conventions below are new. |
| Host tooling available | Docker 28.5 + Compose v2.40, Python 3, headless Chromium (screenshots), MySQL/PostgreSQL clients. |

## 2. Technology choices

| Concern | Choice | Why |
|---|---|---|
| Web framework | Python 3.12 + Flask + Jinja2, served by Gunicorn (threaded) | Readable vulnerable/secure code side by side; server-rendered pages look like a classic commerce stack. |
| Primary database | MySQL 8.4 | Required by the request. |
| Additional engines | PostgreSQL 16 (with `dblink` + `pgsql-http`), SQLite 3 (embedded), SQL Server 2022 (opt-in Compose profile) | Real engines for database-specific labs — no emulation. |
| OAST collaborator | Small Python DNS + HTTP + TCP listener on the internal network | Out-of-band labs without touching external infrastructure. |
| Edge | nginx, the only container on a non-internal network, published on `127.0.0.1` | Everything else lives on an `internal: true` network with no egress. |
| Front-end | Hand-written CSS, a little vanilla JS, procedural SVG product art | No CDNs, fonts or trackers (works fully offline). |

## 3. Architecture

```text
 Browser / Burp / sqlmap (localhost only)
   │ 127.0.0.1:8380                 │ 127.0.0.1:8390
 ┌─▼────────────────────────────────▼──┐   network "edge" (no IP masquerade)
 │ gateway (nginx)                      │
 └─┬────────────────────────────────┬──┘
   │            network "labnet" (internal: true, no egress, no host gateway)
 ┌─▼─────────────┐             ┌────▼──────────┐
 │ storefront    │  launch     │ academy       │  lab catalog, hints, walkthroughs,
 │ NexaMart shop │◄──ticket────│ (training UI) │  reset, progress, OAST viewer,
 └─┬──────┬──────┘             └──┬─────┬──────┘  provisioner + validators
   │      │      per-lab DB users │     │
 ┌─▼──┐ ┌─▼───────┐ ┌──────────┐  │  ┌──▼───┐
 │MySQL│ │Postgres │ │SQL Server│  │  │ OAST │◄── DNS/HTTP/TCP callbacks from Postgres
 └─────┘ └─────────┘ └(optional)┘  │  └──────┘
        SQLite lab files live inside the storefront/academy volume
```

* **Storefront** — the business application. It never shows lab names, hints or warnings.
* **Academy** — separate app and port. Clearly labelled *intentionally vulnerable training environment*.
* **Lab instance** — every lab has its own database (MySQL schema / Postgres database / SQLite file /
  SQL Server database), its own least-privilege DB account and its own randomised secrets.
  The whole shop runs against that lab's engine, so the vulnerable feature behaves exactly as that engine does.
* **Launch** — the academy issues a signed, short-lived ticket; the shop exchanges it for a session bound to that
  lab instance (`vulnerable` or `secure` mode). Without a ticket the shop runs the secure "live" store.

## 4. Database schema (per instance)

`roles`, `users`, `addresses`, `categories`, `products`, `product_reviews`, `regions`, `stores`, `inventory`,
`orders`, `order_items`, `coupons`, `support_tickets`, `support_ticket_messages`, `saved_searches`,
`password_resets`, `visitor_profiles`, `marketing_touchpoints`, `stock_alerts`, `export_jobs`,
`help_articles`, `kb_integrations`, `audit_logs`.
Training state (separate schema the lab accounts cannot read): `lab_instances`, `lab_events`, `lab_progress`.
Seed: ~120 products in 10 categories, ~250 fictional customers, ~900 orders, reviews, stores, coupons, tickets,
audit history — generated deterministically by a script and shipped as init SQL per engine.

## 5. Initial lab catalog

| ID | Lab | Class | Level | Engine | Feature (route · parameter) | Completed when (validated from behaviour/state) |
|---|---|---|---|---|---|---|
| WHR-01 | Unreleased products | WHERE | Beginner | MySQL | Category filter `/products` · `category` | The query returned unreleased products to the browser |
| WHR-02 | Sign in as the administrator | Auth bypass | Beginner | MySQL | Login `/account/login` · `username` | A session exists as `administrator` |
| WHR-03 | Internal stock locations | WHERE (numeric) | Beginner | MySQL | Store availability `/products/{id}/availability` · `region` | Rows from non-public warehouses were returned |
| WHR-04 | Other customers' orders | WHERE, two params | Intermediate | MySQL | Guest order tracking `/orders/track` · `order_number`, `email` | Orders of ≥5 other customers were returned |
| WHR-05 | Staff-only discount | WHERE | Intermediate | MySQL | Coupon at checkout `/cart/coupon` · `code` | An order was placed with an internal coupon |
| UNI-01 | Column count | UNION | Beginner | MySQL | Search `/search` · `q` | The result set contained an all-NULL row |
| UNI-02 | Matching column types | UNION | Beginner | PostgreSQL | Trade price list `/catalog/price-list` · `category` | The DB returned the instance's random marker |
| UNI-03 | Database version | UNION | Beginner | MySQL | Compare `/products/compare` · `ids` (numeric list) | The DB version string came back from a query (not from the input) |
| UNI-04 | Account takeover via other tables | UNION | Intermediate | MySQL | Review filter `/products/{id}/reviews` · `rating` | Signed in as `administrator` (reset token extracted) |
| UNI-05 | A customer's record in one column | UNION | Intermediate | MySQL | Trade price list · `category` | The target customer's phone and email were returned |
| ERR-01 | Verbose database errors | Error-based | Beginner | MySQL | Product page `/products/{productId}` | A DB error disclosed the random service-account name |
| ~~ERR-02~~ | ~~Type-conversion errors~~ | — | — | — | Removed from scope | — |
| BLD-01 | Welcome-back cookie | Boolean blind | Intermediate | MySQL | Personalisation cookie `nx_vid` | Signed in as `administrator` |
| BLD-02 | Login response differences | Boolean blind | Intermediate | MySQL | Login · `username` | Signed in as `administrator` |
| BLD-03 | Order history sorting | Blind (conditional errors) | Advanced | MySQL | `/account/orders` · `sort` | Signed in as `administrator` |
| TIM-01 | Campaign attribution delay | Time-based | Intermediate | MySQL | Any page · `utm_campaign` | The injected statement took ≥ threshold seconds |
| TIM-02 | Back-in-stock alerts | Time-based extraction | Advanced | PostgreSQL | `/products/{id}/notify` · `email` | Signed in as `administrator` |
| OOB-01 | Order export lookup | Out-of-band (DNS) | Advanced | PostgreSQL | Async export `/account/orders/export` · `from_date` | The local collaborator logged a lookup for this lab's domain |
| OOB-02 | Exfiltrate over DNS/HTTP | Out-of-band | Advanced | PostgreSQL | Same export job | The collaborator received this instance's secret token |
| SEC-01 | Stored username | Second-order | Advanced | MySQL | Register → change password `/account/password` | Admin password changed by the later query, then signed in as admin |
| SEC-02 | Saved searches | Second-order | Advanced | MySQL | Save search → account dashboard | An order was placed with an internal coupon |
| SQL-01 | Help Center | UNION (SQLite specifics) | Intermediate | SQLite | `/support/help` · `q` | A hidden integration key was returned |
| MSS-01 | Conversion errors | Error-based | Advanced | SQL Server | Trade price list · `category` | Signed in as `administrator` |
| MSS-02 | Stacked `WAITFOR` | Time-based | Intermediate | SQL Server | Any page · `utm_campaign` | The injected batch took ≥ threshold seconds |

Every lab lists prerequisites, objectives, progressive hints and a full walkthrough in the academy.

## 6. Vulnerable vs secure implementations

* `storefront/repositories/` — the secure, parameterised data layer used everywhere by default.
* `storefront/vulnerable/` — one module per vulnerable query, each with a header documenting ID, CWE,
  route, parameter, query context, engine and the secure counterpart.
* A feature calls the vulnerable variant only when the session is bound to that lab in `vulnerable` mode.
  "Launch secure version" in the academy runs the same lab against the parameterised code for comparison.

## 7. Validation

Validators observe real behaviour: rows the database actually returned, database error text, measured statement
time, sessions created, orders placed, rows changed by a later query, and callbacks logged by the local collaborator.
Secrets (admin password, reset token, internal coupon, DB account, marker strings) are randomised on every reset,
and output that merely echoes the attacker's own input does not count. Reset rebuilds only that lab's database.

## 8. Isolation

Ports bound to `127.0.0.1`; app and DB containers on an internal network (no egress, no host gateway, no metadata);
least-privilege DB accounts per lab; no host directories mounted except read-only config; bounded query time
(watchdog + `KILL QUERY`/cancel) and per-lab concurrency limits; `docker compose down -v` removes everything.

## 9. Delivery phases

1. Data layer, schema, seed data, provisioner.
2. Storefront (catalog, product, search, cart/checkout, account, support, admin).
3. Vulnerable modules + validators, lab by lab.
4. Academy dashboard + OAST viewer.
5. Compose hardening, automated tests (every lab exploited in vulnerable mode and blocked in secure mode), docs.
