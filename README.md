<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/brand/armour-infosec-on-dark-1200.png">
    <img src=".github/brand/armour-infosec-on-light-1200.png" alt="Armour Infosec" width="360">
  </picture>
</p>

<p align="center">
  <img src=".github/banner.png" alt="NexaMart SQLi Range — a SQL injection training range with 23 labs across MySQL, PostgreSQL, SQLite and SQL Server" width="100%">
</p>

# NexaMart SQLi Range

> **Intentionally vulnerable.** This project contains deliberate SQL injection flaws for security training.
> Run it only on your own machine. It binds to `127.0.0.1` by default; never expose it to an untrusted network.

NexaMart SQLi Range is a local, self-contained training platform for learning and practising SQL injection.
It has two separate web applications:

| Interface | Address | What it is |
|---|---|---|
| **NexaMart** (the shop) | <http://127.0.0.1:8380> | A realistic fictional e-commerce site: catalogue, search, product pages, basket and checkout, customer accounts, order history, support portal and a back office. It shows no lab names, hints or warnings. |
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
./nexamart test              # every test, in a disposable copy of the range; ends with a TOTAL line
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

Optional SQL Server labs (MSS-01, MSS-02, large x86-64 image): set `COMPOSE_PROFILES=mssql` in `.env`, then
`./nexamart up`.

To try the shop and the SQLite lab without Docker (Python 3.11+ with Flask and PyYAML installed):

```bash
python3 main.py --preview         # shop on :8380, academy on :8390, SQLite lab only
python3 -m pytest -q tests        # runs the parts of the test suite that need no external engine
```

## Labs

23 labs: 7 Beginner, 9 Intermediate and 7 Advanced. By engine: 16 MySQL, 4 PostgreSQL, 1 SQLite and 2 optional
SQL Server.

| Class | Labs |
|---|---|
| SQL injection in WHERE clauses | WHR-01 unreleased products · WHR-02 login bypass · WHR-03 numeric stock lookup · WHR-04 other customers' orders · WHR-05 staff-only coupon |
| UNION-based | UNI-01 column count · UNI-02 text column (PostgreSQL) · UNI-03 database version · UNI-04 account takeover via other tables · UNI-05 customer record in one column |
| Error-based | ERR-01 MySQL XPath errors · MSS-01 SQL Server conversion errors (optional) |
| Boolean blind | BLD-01 welcome-back cookie · BLD-02 sign-in message differences · BLD-03 ORDER BY in order history |
| Time-based blind | TIM-01 campaign attribution (MySQL `SLEEP`) · TIM-02 back-in-stock alerts (PostgreSQL `pg_sleep`) · MSS-02 `WAITFOR DELAY` (optional) |
| Out-of-band | OOB-01 DNS lookup via `dblink` · OOB-02 exfiltration over DNS/HTTP |
| Second-order | SEC-01 stored username → password change · SEC-02 saved search → account dashboard |
| Engine-specific | SQL-01 SQLite `sqlite_master` enumeration (plus the PostgreSQL and SQL Server labs above) |

The full table with routes, parameters and completion conditions is in [docs/lab-catalog.md](docs/lab-catalog.md).
Step-by-step walkthroughs are in the academy, on each lab's page.

## What's inside

```text
nexamart                    launcher: up | stop | down | status | logs [service] | test | reset [<lab-id>]
main.py                     python3 main.py = up + open the academy; --preview, --screenshot, --self-test
docker-compose.yml          the full environment
.env.example                every setting with a safe default (copied to .env by ./nexamart up)
labs/<lab-id>/              one folder per lab: lab-manifest.yaml (story, route, completion, hints, walkthrough…)
services/nexamart/          the shared Python image: Dockerfile, requirements.txt and the nexamart package
  nexamart/db/              engine adapters, schema, deterministic synthetic seed data
  nexamart/labs/            catalogue loader, provisioner, validators, training state, launch tickets
  nexamart/storefront/      the NexaMart shop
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
