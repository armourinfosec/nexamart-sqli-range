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

## Labs

| Value | Setting | Source |
|---|---|---|
| Labs | 23 (21 default + 2 optional SQL Server) | `labs/*/lab-manifest.yaml` |
| Beginner / Intermediate / Advanced | 7 / 9 / 7 | `labs/*/lab-manifest.yaml` |
| Categories | WHERE, UNION, error, Boolean blind, time-based, out-of-band, second-order, engine-specific | request §4 |
| Engines | MySQL 8.4, PostgreSQL 16, SQLite 3, SQL Server 2022 (optional) | request §4.8 |
| Hints per lab | 2–4, revealed one at a time | `labs/*/lab-manifest.yaml` |

## Safety bounds (configurable through environment variables)

| Value | Default | Variable | Source |
|---|---|---|---|
| Time-based success threshold | 5 s | `LAB_TIME_THRESHOLD_SECONDS` | estimated (clearly above normal page time) |
| Hard cap on any injected statement | 12 s, then cancelled | `LAB_MAX_QUERY_SECONDS` | request §4.5 "bounded" |
| Concurrent injected statements per lab | 4 per worker | `LAB_MAX_CONCURRENT_QUERIES` | request §4.5 "prevent resource exhaustion" |
| MySQL server-side SELECT limit | 15 s | `--max-execution-time` | backstop |
| PostgreSQL per-lab `statement_timeout` | 15 s | role setting | backstop |
| DB connections per lab account | 24 | provisioner | estimated |
| Export job delay (out-of-band labs) | 1.5 s | `LAB_EXPORT_JOB_DELAY_SECONDS` | estimated |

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
