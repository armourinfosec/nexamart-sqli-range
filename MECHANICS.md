# NexaMart SQLi Range — numbers that shape how it plays

This is a web training platform, not a game: the "mechanics" are the limits, timings and sizes that decide how
the labs behave. There is no original to measure against; every value is a design decision taken from the request
or chosen here, and is marked accordingly. `mechanics.json` holds the same values.

## Interfaces and controls

| Value | Setting | Source |
|---|---|---|
| Shop address | `http://127.0.0.1:8380` | design choice; request §10 (localhost only); `.env` `BIND_ADDRESS`, `NEXAMART_SHOP_PORT` |
| Training dashboard address | `http://127.0.0.1:8390` | design choice; request §3/§11 (separate interface) |
| Start command | `./nexamart up` (or `docker compose up --build`) | request §14; repository layout standard |
| Stop and remove command | `./nexamart down` | request §10 |
| Launch a lab | dashboard → Launch (signed ticket, 300 s validity) | `services/nexamart/nexamart/labs/tickets.py` |
| Secure comparison | dashboard → "Launch the secure version" | request §8 |
| Lab reset | dashboard → Reset lab (rebuilds that lab's database, rotates secrets) | request §9 |

## Solve notification

| Value | Setting | Source |
|---|---|---|
| In-app solve messages | On at start; one range-wide switch, kept in the training state | `templates/solve-notification.md` |
| Shop's On/Off pill | first launch only: every page of the browser tab that first opens the shop (every launch where storage is blocked), until On or Off is picked in it; then gone for that tab's other pages and reloads | `templates/solve-notification.md`; `notify.js` (shared, unchanged) |
| Toast on screen | about 10 s, at most 4 at once | `notify.js` (shared, unchanged) |
| Solves replayed to a newly opened page | each lab's latest of the last 10 minutes, current generation only, oldest first | `templates/solve-notification.md`; `academy/solve_feed.py` |
| Stream keepalive | every 15 s | `templates/solve-notification.md` |
| Solve feed reads the training state | every 1 s | design choice (a solve reaches the stream within about 3 s) |
| Out-of-band collaborator check | every 3 s, with or without an academy page open | `templates/solve-notification.md`; `academy/solve_feed.py` |
| Academy threads (one per open event stream) | 64 (16 or more streams leave its pages responsive) | design choice; `docker-compose.yml` |
| Open event streams per client | 20, then `503` | `templates/solve-notification.md`; gateway `limit_conn` |
| Shared script, worker and stylesheet cache | `max-age=3600` | `templates/solve-notification.md` |

## Labs

| Value | Setting | Source |
|---|---|---|
| Labs | 72 (64 default + 8 optional SQL Server; 49 of them API labs: 17 REST, 16 SOAP, 16 GraphQL; 24 of those Very Hard or Insane) | `labs/*/lab-manifest.yaml` |
| Beginner / Intermediate / Advanced / Very Hard / Insane | 15 / 18 / 15 / 12 / 12 | `labs/*/lab-manifest.yaml` |
| Categories | WHERE, UNION, error, Boolean blind, time-based, out-of-band, second-order, engine-specific; then REST API, SOAP API, GraphQL API (each API lab also names one of the first eight as its technique) | request §4; `templates/api-labs.md` |
| Engines | MySQL 8.4, PostgreSQL 16, SQLite 3, SQL Server 2022 (optional) | request §4.8 |
| Hints per lab | 2–4, revealed one at a time (Very Hard 3–4, Insane 4) | `labs/*/lab-manifest.yaml` |
| GraphQL username checks | 10 requests a minute per browser session, counted per HTTP request (aliases are not counted) | GQL-03 scenario; `storefront/api/gql.py` |
| REST batch | up to 100 GET items under `/api/v2/`, no nesting | REST-08 scenario; `storefront/api/rest.py` |
| Partner API batch | up to 20 operations in one JSON array | Very Hard and Insane GraphQL labs; `storefront/api/partners.py` |
| Partner API referral code checks | 3 `referralCodeValid` fields per operation; 5 such requests a minute per lab, browser session and partner key | GQL-VH-01 scenario; `storefront/api/partners.py` |
| Partner API referral links | 20 `createReferralLink` fields per operation; 10 such requests a minute | GQL-INS-04 scenario; `storefront/api/partners.py` |
| Very Hard and Insane solution scripts | `labs/<lab-id>/solve.py`, standard library only, solve the lab within 5 minutes | `templates/hard-labs.md`; `tests/test_hard_gateway.py` |

## Safety bounds (configurable through environment variables)

| Value | Default | Variable | Source |
|---|---|---|---|
| Time-based success threshold | 5 s | `LAB_TIME_THRESHOLD_SECONDS` | estimated (clearly above normal page time) |
| Hard cap on any injected statement | 12 s, then cancelled | `LAB_MAX_QUERY_SECONDS` | request §4.5 "bounded" |
| Concurrent injected statements per lab | 4 per worker | `LAB_MAX_CONCURRENT_QUERIES` | request §4.5 "prevent resource exhaustion" |
| MySQL server-side SELECT limit | 15 s | `--max-execution-time` | backstop |
| PostgreSQL per-lab `statement_timeout` | 15 s | role setting | backstop |
| DB connections per lab account | 24 | provisioner | estimated |
| Export job delay (out-of-band labs and the background jobs of REST-INS-03, SOAP-INS-01, GQL-INS-02) | 1.5 s | `LAB_EXPORT_JOB_DELAY_SECONDS` | estimated |

## Secrets regenerated on every reset

| Secret | Shape | Source |
|---|---|---|
| Administrator password | 24 URL-safe characters | provisioner |
| Administrator reset token | 20 characters `[a-z0-9]` | provisioner |
| Internal coupon | `NXSTAFF-` + 6 `[A-Z0-9]` | provisioner |
| Lab database account | `nx_<lab>_<6 chars>` | provisioner |
| Collaborator domain | `<10 chars>.oast.nexamart.internal` | provisioner |

## Data volume (synthetic)

| Table | Rows | Source |
|---|---|---|
| Products (8 unreleased) | 128 | `services/nexamart/nexamart/db/seed.py` |
| Users (3 staff) | 255 | seed |
| Orders / order items | 900 / ~1,550 | seed |
| Reviews | ~470 | seed |
| Stores (4 non-public) | 14 | seed |
| Inventory lines | 1,792 | seed |
| Support tickets | 80 | seed |
| Help articles | 30 | seed |
| Audit log entries | 400 | seed |

## Shop rules

| Value | Setting | Source |
|---|---|---|
| Free standard shipping | orders ≥ $50 after discount | estimated |
| Standard / Express shipping | $5.99 / $14.99 | estimated |
| Sales tax | 7.25 % | estimated |
| Products per listing page | 24 | estimated |
| Basket quantity limit | 10 per item | estimated |
