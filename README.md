<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/brand/armour-infosec-on-dark-1200.png">
    <img src=".github/brand/armour-infosec-on-light-1200.png" alt="Armour Infosec" width="360">
  </picture>
</p>

<p align="center">
  <img src=".github/banner.png" alt="NexaMart SQLi Range — a SQL injection training range with 72 labs across MySQL, PostgreSQL, SQLite and SQL Server" width="100%">
</p>

# NexaMart SQLi Range

> **Intentionally vulnerable.** This project contains deliberate SQL injection flaws for security training.
> Run it only on your own machine. It binds to `127.0.0.1` by default; never expose it to an untrusted network.

NexaMart SQLi Range is a local, self-contained training platform for learning and practising SQL injection.
It has two separate web applications:

| Interface | Address | What it is |
|---|---|---|
| **NexaMart** (the shop) | <http://127.0.0.1:8380> | A realistic fictional e-commerce site: catalogue, search, product pages, basket and checkout, customer accounts, order history, support portal, a back office, the mobile REST API behind its apps, the SOAP services its suppliers use, the GraphQL backend of its new web client and the GraphQL API of its partner programme. It shows no lab names, hints or warnings. |
| **SQLi Range academy** (the training dashboard) | <http://127.0.0.1:8390> | Lab catalogue, objectives, hints, solution walkthroughs, launch and reset controls, progress tracking and a local out-of-band "collaborator" log. |

Each lab runs the whole shop against **its own isolated database** on its intended engine (MySQL, PostgreSQL,
SQLite or SQL Server), with its own least-privilege database account and secrets that are randomised on every reset.
A lab is marked solved only when the application *behaves* as the objective describes. For example, a session exists
for the administrator, an order was placed with a staff-only coupon, the database returned hidden rows, or the local
collaborator received a callback.

When a lab is solved you hear about it at once: a toast and a "Congratulations, you solved the lab!" banner in the
academy, and the same inside NexaMart behind a **Solve messages On | Off** switch. The switch starts On and is one
setting for the whole range. It sits on the academy's lab and Progress pages, and inside NexaMart as a small pill
(bottom left) on the shop's first launch only: every page of the browser tab that first opens the shop, so you can
choose right at the start, until you pick On or Off in it. Picking sets the switch and the pill goes, and it does
not come back on that tab's other pages or reloads. After that the shop shows no pill, and you flip the switch in
the academy. The academy's **Desktop alerts** button adds a desktop notification on `http://127.0.0.1`.

## Quick start

Requirements: Docker Engine with Docker Compose v2, `bash` and `curl`, about 3 GB of free disk, and ports 8380/8390
free on localhost.

```bash
./nexamart up
```

`up` creates `.env` from `.env.example` with random database passwords (first run only), builds the images, starts
everything on 127.0.0.1 (the default) and prints the URLs. Then open the academy at <http://127.0.0.1:8390>, pick a lab and press
**Launch lab**. The shop opens in a new tab, bound to that lab's database. `python3 main.py` does the same and opens
the academy for you.

```bash
./nexamart status            # containers and the URLs the range is running on
./nexamart logs academy      # follow one service's logs
./nexamart reset WHR-01      # rebuild one lab's database with fresh secrets (or: ./nexamart reset for all)
./nexamart test              # every test (282), in a disposable copy of the range; ends with a TOTAL line
./nexamart stop              # stop, keep data
./nexamart down              # stop and remove everything (containers, volumes, networks, the lab's images)
```

### On another machine (trusted lab network only)

The range runs on 127.0.0.1 by default. To reach it from another machine on a trusted, isolated lab network, start it
on one of this computer's IPv4 addresses:

```bash
./nexamart up 192.168.1.7    # this computer's LAN address; shop on :8380, academy on :8390 at that address
./nexamart up                # back to 127.0.0.1
```

> **Warning.** On a network address, this intentionally vulnerable range is reachable by **every machine that can
> reach that address**. Use it only on a trusted, isolated lab network, never on a shared, office or public network.

The address applies to that run only: it is never written to `.env` or any other file, and `./nexamart up` with no
address always returns the range to 127.0.0.1. The launcher refuses `0.0.0.0`, hostnames and addresses that are not
on this computer. `./nexamart status` shows the address the range is actually running on.

Optional SQL Server labs (MSS-01, MSS-02, SOAP-04, GQL-06, GQL-08, REST-VH-04, SOAP-INS-04, GQL-VH-04; large x86-64
image): set `COMPOSE_PROFILES=mssql`
in `.env`, then `./nexamart up`.

To try the shop and the SQLite labs without Docker (Python 3.11+ with the packages in
`services/nexamart/requirements.txt`: `python3 -m pip install -r services/nexamart/requirements.txt`):

```bash
python3 main.py --preview         # shop on :8380, academy on :8390, SQLite labs only
python3 -m pytest -q tests        # runs the parts of the test suite that need no external engine
```

## Labs

72 labs: 15 Beginner, 18 Intermediate, 15 Advanced, 12 Very Hard and 12 Insane. By engine: 40 MySQL, 17 PostgreSQL, 7 SQLite and 8 optional
SQL Server. 49 of them are [API labs](#api-labs), 24 of those at the [Very Hard and Insane](#very-hard-and-insane-labs) levels.
By category: 17 REST API, 16 SOAP API, 16 GraphQL API, 5 WHERE, 5 UNION, 3 Boolean blind, 3 engine-specific,
2 time-based, 2 out-of-band, 2 second-order and 1 error-based. Counting each API lab under its technique (the first
one for Insane chains): 14 WHERE, 12 UNION, 11 Boolean blind, 8 error-based, 8 second-order, 7 engine-specific,
6 time-based and 6 out-of-band.

| Class | Labs |
|---|---|
| SQL injection in WHERE clauses | WHR-01 unreleased products · WHR-02 login bypass · WHR-03 numeric stock lookup · WHR-04 other customers' orders · WHR-05 staff-only coupon |
| UNION-based | UNI-01 column count · UNI-02 text column (PostgreSQL) · UNI-03 database version · UNI-04 account takeover via other tables · UNI-05 customer record in one column |
| Error-based | ERR-01 MySQL XPath errors |
| Boolean blind | BLD-01 welcome-back cookie · BLD-02 sign-in message differences · BLD-03 ORDER BY in order history |
| Time-based blind | TIM-01 campaign attribution (MySQL `SLEEP`) · TIM-02 back-in-stock alerts (PostgreSQL `pg_sleep`) |
| Out-of-band | OOB-01 DNS lookup via `dblink` · OOB-02 exfiltration over DNS/HTTP |
| Second-order | SEC-01 stored username → password change · SEC-02 saved search → account dashboard |
| Engine-specific | SQL-01 SQLite `sqlite_master` enumeration · MSS-01 SQL Server conversion errors (optional) · MSS-02 SQL Server `WAITFOR DELAY` (optional) |
| REST API | REST-01 retired v1 endpoint · REST-02 region header · REST-03 JSON array · REST-04 content-type switch · REST-05 field selection · REST-06 undocumented kiosk endpoint · REST-07 pagination cursor · REST-08 batch endpoint · REST-09 method override |
| SOAP API | SOAP-01 operation from the WSDL · SOAP-02 SOAPAction · SOAP-03 SOAP 1.2 binding · SOAP-04 fault details (optional) · SOAP-05 complex type · SOAP-06 character references and CDATA · SOAP-07 WS-Security nonce · SOAP-08 extension namespace |
| GraphQL API | GQL-01 hidden field found by introspection · GQL-02 query over GET · GQL-03 aliases past a rate limit · GQL-04 nested field argument · GQL-05 mutation input object · GQL-06 custom DateTime scalar (optional) · GQL-07 suggestions with introspection off · GQL-08 JSON-typed variables (optional) |
| Very Hard and Insane (API) | REST-VH-01 price-drop alerts behind the edge rules · REST-VH-02 sorting in the v3 preview · REST-VH-03 price-match import file · REST-VH-04 idempotency keys on order quotes · REST-INS-01 pickup finder behind a feature flag · REST-INS-02 saved reports in the analyst API · REST-INS-03 webhook test deliveries · REST-INS-04 returns through the retired v1 API · SOAP-VH-01 trade price feed past the XML gateway · SOAP-VH-02 message IDs in the order sync · SOAP-VH-03 legacy price list with multiRef arrays · SOAP-VH-04 shipment diagnostics header · SOAP-INS-01 return collections · SOAP-INS-02 invoice reconciliation port · SOAP-INS-03 price-change previews · SOAP-INS-04 warehouse transfer manifests · GQL-VH-01 referral code checks against the alias cap · GQL-VH-02 market directive past the query filter · GQL-VH-03 store stock inside search results · GQL-VH-04 commission reports with a PartnerID scalar · GQL-INS-01 deprecated tracking templates · GQL-INS-02 persisted feed exports · GQL-INS-03 analyst audience segments · GQL-INS-04 referral link health checks |

The full table with routes, parameters and completion conditions is in [docs/lab-catalog.md](docs/lab-catalog.md).
Step-by-step walkthroughs are in the academy, on each lab's page.

## API labs

The shop has the APIs a real retailer would, and API labs teach SQL injection through them. The APIs are part of
the shop and are served on the shop's own port (<http://127.0.0.1:8380>): no extra port or container.

| API | Entry point | Documentation | Way in from the shop |
|---|---|---|---|
| REST, the NexaMart mobile API | `/api/v2` (current), `/api/v1` (deprecated, still live) | OpenAPI 3 at `/api/openapi.json`; `/api/docs/` lists the published files | **Developers** page (footer), and the **API key** on the account page |
| SOAP, the supplier services | `/soap/InventoryService`, `/soap/ReplenishmentService` (WS-Security); for the Very Hard and Insane labs also `/soap/PriceFeedService`, `/soap/OrderSyncService`, `/soap/LegacyPriceListService`, `/soap/ShipmentService`, `/soap/ReturnsService`, `/soap/InvoiceService` (and its `/soap/InvoiceService/reconcile` port), `/soap/PricingService`, `/soap/TransferService` | a WSDL per service at `<service>?wsdl` | **Suppliers** page (footer), with the sandbox supplier account |
| GraphQL, the NexaMart Next web client (beta) | `/graphql` (POST JSON; GET for queries) | introspection (switched off only in GQL-07, whose scenario is about that) | **NexaMart Next (beta)** (footer), with its query explorer at `/next/explorer` |
| GraphQL, the Partner API (GQL-VH-01..04, GQL-INS-01..04) | `/partners/graphql` (POST JSON, `X-Partner-Key` header) | introspection; the Partner Hub lists the persisted queries | **Partners** page (footer, `/partners`), with the sandbox partner key |

Each API lab's category is its API type, and its technique (WHERE, UNION, error-based, blind, time-based,
out-of-band, second-order or engine-specific) is a second badge on its card and page. Each one needs a skill only that
API type has: for REST an old version still live, header parameters, typed JSON bodies, switching the content
type, field selection, undocumented endpoints, encoded cursors, batch requests and method overrides; for SOAP the
WSDL, SOAPAction, SOAP 1.1 and 1.2, faults, complex types, character references and CDATA, WS-Security headers and
namespaces; for GraphQL introspection, queries over GET, aliases, arguments on nested fields, mutations with input
objects, custom scalars, field suggestions and JSON-typed variables. SOAP XML is parsed with DTDs and entities
refused.

| Lab | Level | Technique | Engine |
|---|---|---|---|
| REST-01 Brand filter in the retired v1 API | Beginner | WHERE | MySQL |
| REST-02 Store finder region header | Beginner | WHERE | PostgreSQL |
| REST-03 SKU lookup with a JSON array | Beginner | UNION | MySQL |
| REST-04 Order lookup in another content type | Intermediate | WHERE | MySQL |
| REST-05 Field selection on the product API | Intermediate | Error-based | PostgreSQL |
| REST-06 The kiosk endpoint missing from the docs | Intermediate | Engine-specific | SQLite |
| REST-07 Review pagination cursor | Advanced | UNION | PostgreSQL |
| REST-08 Coupon checks through the batch endpoint | Advanced | Boolean blind | MySQL |
| REST-09 Ticket subjects and article suggestions | Advanced | Second-order | MySQL |
| SOAP-01 Store stock from the WSDL | Beginner | WHERE | MySQL |
| SOAP-02 The archive search behind a SOAPAction | Beginner | UNION | SQLite |
| SOAP-03 Catalogue listing over SOAP 1.2 | Beginner | WHERE | MySQL |
| SOAP-04 Replenishment plan faults | Intermediate | Error-based | SQL Server (optional) |
| SOAP-05 Price-range criteria | Intermediate | UNION | MySQL |
| SOAP-06 Availability checks past the XML filter | Intermediate | Boolean blind | PostgreSQL |
| SOAP-07 WS-Security nonce replay check | Advanced | Time-based | MySQL |
| SOAP-08 Carrier tracking in an extension namespace | Advanced | Out-of-band | PostgreSQL |
| GQL-01 A promotion field the client never asks for | Beginner | WHERE | MySQL |
| GQL-02 Deals widget GET queries | Beginner | UNION | SQLite |
| GQL-03 Username availability with aliases | Intermediate | Boolean blind | MySQL |
| GQL-04 Brand filter on a nested field | Intermediate | WHERE | PostgreSQL |
| GQL-05 Profile names and deliveries | Intermediate | Second-order | MySQL |
| GQL-06 Order history since a date | Advanced | Time-based | SQL Server (optional) |
| GQL-07 Stock audit with introspection off | Advanced | Error-based | PostgreSQL |
| GQL-08 Product search filter as JSON | Advanced | UNION | SQL Server (optional) |
| REST-VH-01 Price-drop alerts behind the edge rules | Very Hard | Boolean blind | MySQL |
| REST-VH-02 Sorting in the v3 preview | Very Hard | Error-based | PostgreSQL |
| REST-VH-03 Price-match import file | Very Hard | Engine-specific | SQLite |
| REST-VH-04 Idempotency keys on order quotes | Very Hard | Time-based | SQL Server (optional) |
| REST-INS-01 Pickup finder behind a feature flag | Insane | Boolean blind + Second-order | MySQL |
| REST-INS-02 Saved reports in the analyst API | Insane | Second-order + UNION | MySQL |
| REST-INS-03 Webhook test deliveries | Insane | Out-of-band + Second-order | PostgreSQL |
| REST-INS-04 Returns through the retired v1 API | Insane | Error-based + Second-order | MySQL |
| SOAP-VH-01 Trade price feed past the XML gateway | Very Hard | WHERE | MySQL |
| SOAP-VH-02 Message IDs in the order sync | Very Hard | Boolean blind | PostgreSQL |
| SOAP-VH-03 Legacy price list with multiRef arrays | Very Hard | UNION | SQLite |
| SOAP-VH-04 Shipment diagnostics header | Very Hard | Error-based | MySQL |
| SOAP-INS-01 Return collections | Insane | Out-of-band + Second-order | PostgreSQL |
| SOAP-INS-02 Invoice reconciliation port | Insane | Second-order + Error-based | MySQL |
| SOAP-INS-03 Price-change previews | Insane | Second-order + Boolean blind | MySQL |
| SOAP-INS-04 Warehouse transfer manifests | Insane | Engine-specific + UNION | SQL Server (optional) |
| GQL-VH-01 Referral code checks against the alias cap | Very Hard | Boolean blind | MySQL |
| GQL-VH-02 Market directive past the query filter | Very Hard | WHERE | PostgreSQL |
| GQL-VH-03 Store stock inside search results | Very Hard | Engine-specific | SQLite |
| GQL-VH-04 Commission reports with a PartnerID scalar | Very Hard | Time-based | SQL Server (optional) |
| GQL-INS-01 Deprecated tracking templates | Insane | Second-order + UNION | MySQL |
| GQL-INS-02 Persisted feed exports | Insane | Out-of-band + Second-order | PostgreSQL |
| GQL-INS-03 Analyst audience segments | Insane | Error-based + Second-order | MySQL |
| GQL-INS-04 Referral link health checks | Insane | Boolean blind + Second-order | MySQL |

To work on an API lab, press **Launch** in the academy, then send the shop tab's `nexamart_session` cookie with every
request (`curl -b 'nexamart_session=…'`, or Burp Suite). Without it the API answers from the live store, not from
your lab. The lab page names the API and its entry point, and the walkthrough gives every request in full.

## Very Hard and Insane labs

24 API labs sit above Advanced: 12 Very Hard and 12 Insane, 4 of each per API type (REST, SOAP, GraphQL). They follow the range's rules: deterministic, standard SQL injection plus ordinary app behaviour, no internet.

- **Very Hard**: each lab combines at least two of layered defences, a weak oracle, a quirk you have to identify first, and an unusual way in. Hints stay behind the hint button; the lab page does not name the vulnerable parameter or the query context.
- **Insane**: a chain of three or more steps using at least two techniques. The lab's own API carries the key step, at least one step goes through a page or another API, finding the way in is part of the lab (an undocumented route, a role-only feature, …), and the secret is revealed only by the last step.
- The lab page keeps the data flow, root cause and source back until you have solved the lab or opened the walkthrough. Every walkthrough ends with a complete solution script, `labs/<lab-id>/solve.py` (standard library; `--shop`, `--cookie` and, for out-of-band labs, `--collab`), which the tests run end to end.

| Lab | Level | API | Techniques | Engine |
|---|---|---|---|---|
| REST-VH-01 Price-drop alerts behind the edge rules | Very Hard | REST | Boolean blind | MySQL |
| REST-VH-02 Sorting in the v3 preview | Very Hard | REST | Error-based | PostgreSQL |
| REST-VH-03 Price-match import file | Very Hard | REST | Engine-specific | SQLite |
| REST-VH-04 Idempotency keys on order quotes | Very Hard | REST | Time-based | SQL Server (optional) |
| REST-INS-01 Pickup finder behind a feature flag | Insane | REST | Boolean blind + Second-order | MySQL |
| REST-INS-02 Saved reports in the analyst API | Insane | REST | Second-order + UNION | MySQL |
| REST-INS-03 Webhook test deliveries | Insane | REST | Out-of-band + Second-order | PostgreSQL |
| REST-INS-04 Returns through the retired v1 API | Insane | REST | Error-based + Second-order | MySQL |
| SOAP-VH-01 Trade price feed past the XML gateway | Very Hard | SOAP | WHERE | MySQL |
| SOAP-VH-02 Message IDs in the order sync | Very Hard | SOAP | Boolean blind | PostgreSQL |
| SOAP-VH-03 Legacy price list with multiRef arrays | Very Hard | SOAP | UNION | SQLite |
| SOAP-VH-04 Shipment diagnostics header | Very Hard | SOAP | Error-based | MySQL |
| SOAP-INS-01 Return collections | Insane | SOAP | Out-of-band + Second-order | PostgreSQL |
| SOAP-INS-02 Invoice reconciliation port | Insane | SOAP | Second-order + Error-based | MySQL |
| SOAP-INS-03 Price-change previews | Insane | SOAP | Second-order + Boolean blind | MySQL |
| SOAP-INS-04 Warehouse transfer manifests | Insane | SOAP | Engine-specific + UNION | SQL Server (optional) |
| GQL-VH-01 Referral code checks against the alias cap | Very Hard | GraphQL | Boolean blind | MySQL |
| GQL-VH-02 Market directive past the query filter | Very Hard | GraphQL | WHERE | PostgreSQL |
| GQL-VH-03 Store stock inside search results | Very Hard | GraphQL | Engine-specific | SQLite |
| GQL-VH-04 Commission reports with a PartnerID scalar | Very Hard | GraphQL | Time-based | SQL Server (optional) |
| GQL-INS-01 Deprecated tracking templates | Insane | GraphQL | Second-order + UNION | MySQL |
| GQL-INS-02 Persisted feed exports | Insane | GraphQL | Out-of-band + Second-order | PostgreSQL |
| GQL-INS-03 Analyst audience segments | Insane | GraphQL | Error-based + Second-order | MySQL |
| GQL-INS-04 Referral link health checks | Insane | GraphQL | Boolean blind + Second-order | MySQL |

## What's inside

```text
nexamart                    launcher: up | stop | down | status | logs [service] | test | reset [<lab-id>]
main.py                     python3 main.py = up + open the academy; --preview, --screenshot, --self-test
docker-compose.yml          the full environment
.env.example                every setting with a safe default (copied to .env by ./nexamart up)
labs/<lab-id>/              one folder per lab: lab-manifest.yaml (story, route, completion, hints, walkthrough…);
                            the Very Hard and Insane labs also hold solve.py, the solution script
services/nexamart/          the shared Python image: Dockerfile, requirements.txt and the nexamart package
  nexamart/db/              engine adapters, schema, deterministic synthetic seed data
  nexamart/labs/            catalogue loader, provisioner, validators, training state, launch tickets
  nexamart/storefront/      the NexaMart shop
    api/                    the shop's APIs (REST: /api/v1, /api/v2; SOAP: /soap/<service>, WSDLs; GraphQL: /graphql
                            and /partners/graphql) and their pages
    repositories/           secure, parameterised data access (the comparison implementations)
    vulnerable/             intentionally vulnerable queries, one registered function per lab
  nexamart/academy/         the training dashboard
  nexamart/oast/            local DNS/HTTP/PostgreSQL collaborator for out-of-band labs
services/gateway/           nginx configuration (the only container with published ports)
services/mysql/             MySQL bootstrap script
services/postgres/          PostgreSQL image (dblink, optional pgsql-http, DNS to the collaborator)
tests/                      end-to-end tests across the shop, the academy and the database engines
docs/                       documentation
```

## Documentation

| Document | Contents |
|---|---|
| [docs/installation.md](docs/installation.md) | Requirements, Docker setup, configuration, preview mode, tests, teardown |
| [docs/architecture.md](docs/architecture.md) | Services, request flow, lab binding, provisioning, validation |
| [docs/lab-catalog.md](docs/lab-catalog.md) | Every lab: class, level, engine, route, parameter, objective, completion condition |
| [docs/database-design.md](docs/database-design.md) | Schema, seed data, per-engine differences, training-state tables |
| [docs/security-model.md](docs/security-model.md) | Isolation controls, intentional weaknesses, limitations |
| [docs/troubleshooting.md](docs/troubleshooting.md) | Common problems and fixes |
| [docs/implementation-plan.md](docs/implementation-plan.md) | The approved build plan |
| [MECHANICS.md](MECHANICS.md) | Limits, timings and sizes that shape lab behaviour |

All people, companies, e-mail addresses (`example.com/.net/.org`) and phone numbers (`555-01xx`) in the data are
fictional.

## License

[MIT](LICENSE) © 2026 Armour Infosec.

The Armour Infosec name and logo are trademarks of Armour Infosec and are not licensed under the MIT
licence. The fictional companies, people and data in this lab are invented for training.
