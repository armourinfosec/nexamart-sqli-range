# Installation

## Requirements

| Requirement | Notes |
|---|---|
| Docker Engine with Compose v2 | `docker compose version` must work. Recent engines (28.x) were used during development. |
| Shell tools | `bash` and `curl` for the `./nexamart` launcher. |
| Disk | About 3 GB for the default images (MySQL 8.4, PostgreSQL 16, Python 3.12, nginx); about 1.5 GB more for the optional SQL Server image. |
| Memory | About 2 GB for the default stack; SQL Server needs at least 2 GB more. |
| CPU architecture | Default stack: x86-64 or ARM64. SQL Server images are x86-64 only. |
| Free local ports | `8380` (shop) and `8390` (academy) on `127.0.0.1`. Both can be changed, see [Configuration](#configuration). |
| Network at build time | Pulling images and `pip install` need internet access. At **run time** nothing needs it. |

> The defaults avoid `8080`, which Burp Suite's proxy listener uses out of the box.


## Start the environment

```bash
./nexamart up
```

`up` checks Docker, creates `.env` from `.env.example` the first time (every `change-me` becomes a random value; if
this computer already has the range's databases, their existing local passwords are kept so labs and progress
survive), builds the images, starts everything and waits until the shop and the academy answer. It then prints the
URLs. `python3 main.py` runs the same command and opens the academy in your browser. Plain
`docker compose up --build` still works and uses the same `.env` (or the built-in defaults when there is none).

### Reaching the range from another machine

By default the range runs on 127.0.0.1 and only this computer can reach it. On a trusted, isolated lab network you
can start it on one of this computer's IPv4 addresses instead:

```bash
./nexamart up 192.168.1.7    # shop: http://192.168.1.7:8380   academy: http://192.168.1.7:8390
./nexamart up                # back to 127.0.0.1
```

> **Warning.** On a network address, this intentionally vulnerable range is reachable by **every machine that can
> reach that address**. Use it only on a trusted, isolated lab network.

- The address must be one of this computer's IPv4 addresses (`ip -4 -o addr show`). The launcher refuses `0.0.0.0`
  (every interface), hostnames, malformed addresses and addresses that are not on this computer with a one-line
  reason and exit code 2, before building or starting anything.
- It applies to that run only. It reaches Docker Compose as `BIND_ADDRESS` in the launcher's environment, after
  `.env` is read, and is never written to `.env` or any other file. `.env` keeps `BIND_ADDRESS=127.0.0.1`.
- Everything follows the address: both published ports (and nothing else), the launcher's readiness checks, the URLs
  it prints, and the academy's links and launch redirects to the shop. Containers keep talking to each other by
  their internal names, and every lab is solvable from the other machine.
- `./nexamart status` reads the address from the running gateway; `stop`, `logs` and `reset` leave the range on the
  address it is running on. `./nexamart test` never publishes anything.

On first start the services come up in this order:

1. `mysql` initialises and runs `services/mysql/init/00-bootstrap.sh`, which creates the `nexamart_academy` (training
   state) and `nexamart` (live store) schemas and the shop's `storefront_svc` account.
2. `postgres` starts from the image built in `services/postgres/`. Its entrypoint points the container's DNS at the
   local collaborator.
3. `oast` (the collaborator) starts on a fixed internal address.
4. `academy` creates the training-state tables, builds a template database per engine from the schema and seed
   data, builds the live store, then provisions every lab whose engine is online. This takes a minute or two
   the first time, and lab cards show **Preparing…** until their instance is ready.
5. `storefront` starts once the training state exists.
6. `gateway` (nginx) publishes the shop and the academy on `127.0.0.1`.

Open the academy at <http://127.0.0.1:8390>. The shop is at <http://127.0.0.1:8380>. Without a lab launched it is the
"live" store and runs only the secure code.

### Optional SQL Server labs

Set `COMPOSE_PROFILES=mssql` in `.env`, then:

```bash
./nexamart up
```

This adds `mcr.microsoft.com/mssql/server:2022-latest` (Developer edition, licence accepted for local non-production
use through `ACCEPT_EULA=Y` in `docker-compose.yml`). SQL Server takes 20 to 40 seconds to accept connections. The
academy marks the eight SQL Server labs (MSS-01, MSS-02, SOAP-04, GQL-06, GQL-08, REST-VH-04, SOAP-INS-04, GQL-VH-04)
as offline until it can reach the server, then provisions them the first time you open or launch them.

### Optional PostgreSQL HTTP extension

`services/postgres/Dockerfile` tries to install `postgresql-16-http` (pgsql-http, which provides `http_get`) from the
PGDG package mirror. If the mirror is unreachable at build time, the build continues without it. In that case
OOB-02 still works over DNS (and the PostgreSQL start-up packet), and the academy's **Environment** page lists which
extensions are actually available. To skip the attempt:

```bash
docker compose build --build-arg INSTALL_PGSQL_HTTP=false postgres
```

## Using the labs

1. Open a lab in the academy and read the scenario, objective and prerequisites. Some labs list a customer account
   (`casey.morgan` / `NexaShop!24`) to sign in with.
2. Press **Launch lab**. The academy issues a signed ticket, valid for 300 seconds, and the shop exchanges it for a
   session bound to that lab instance.
3. Work in the shop with your browser or an intercepting proxy. Tools such as sqlmap or curl must send the shop's
   `nexamart_session` cookie, which carries the lab binding.
4. The lab page polls its status and turns to **Solved** in place once the validator sees the objective met. A toast
   and a banner announce the solve in the academy and, while **Solve messages** is On, inside NexaMart. Flip the
   switch from the academy's lab and Progress pages, or from the shop's pill (bottom left), which shows on the
   shop's first launch only: every page of the browser tab that first opens the shop (remembered in that browser's
   storage; where storage is blocked it shows every time), until you pick On or Off in it. Picking sets the switch
   and the pill goes, not to come back on that tab's other pages or reloads. The switch applies to the whole range
   and survives `stop`, `up` and resets (`down` returns it to On).
5. **Launch the secure version** binds the same data to the parameterised code, so you can confirm a payload no
   longer works.
6. **Reset lab** rebuilds only that lab's database from its template and rotates every secret. Shop sessions bound
   to the previous instance are signed out automatically.

## Configuration

Settings live in `.env` next to `docker-compose.yml`; `.env.example` lists every one with a safe default and
`./nexamart up` creates `.env` from it. `.env` is git-ignored.

| Variable | Default | Effect |
|---|---|---|
| `BIND_ADDRESS` | `127.0.0.1` | Interface plain `docker compose` publishes on. Keep `127.0.0.1`. The launcher always uses 127.0.0.1 unless you pass an address to `./nexamart up` (see above). |
| `NEXAMART_SHOP_PORT` | `8380` | Local port for the shop |
| `NEXAMART_ACADEMY_PORT` | `8390` | Local port for the academy |
| `LAB_TIME_THRESHOLD_SECONDS` | `5` | Statement time that completes TIM-01 / MSS-02 |
| `LAB_MAX_QUERY_SECONDS` | `12` | Hard cap; any injected statement still running is cancelled |
| `LAB_MAX_CONCURRENT_QUERIES` | `4` | Injected statements allowed at once per lab, per shop worker |
| `COMPOSE_PROFILES` | empty | `mssql` adds the eight SQL Server labs |
| `MYSQL_ROOT_PASSWORD`, `STOREFRONT_DB_PASSWORD`, `POSTGRES_PASSWORD`, `MSSQL_SA_PASSWORD` | `change-me` → random | Internal database passwords, fixed when a database is first created |

```bash
# for example, move the ports: edit .env, then
./nexamart up
```

If you change the ports, the academy's launch links follow automatically, because `STOREFRONT_PUBLIC_URL` is derived
from `NEXAMART_SHOP_PORT`.

The database passwords only work inside the internal Docker network. A database keeps the password it was created
with, so to change one later run `./nexamart down` first (this removes every lab database and all progress).

## Run the tests

```bash
./nexamart test                              # every test; ends with one line, e.g. TOTAL: 282 passed, 0 failed, 0 skipped
./nexamart test tests/test_labs.py -k MSS    # extra pytest arguments go to both suites
```

`./nexamart test` starts a **separate, disposable copy** of the range: its own Compose project
(`nexamart-sqli-range-test`), its own internal network (`172.29.163.0/24`), fresh MySQL, PostgreSQL and SQL Server
databases and its own collaborator. Before suite 2 it also starts the copy's own shop, academy and gateway on two free
`127.0.0.1` ports (never 8380/8390), for the gateway's solve-notification tests. The running range and your academy
progress are not touched. It runs two suites, so that every test runs exactly once and none is skipped:

| Suite | Where | What |
|---|---|---|
| 1 | the copy's `tests` container | the shop, the academy and every lab on its own engine (MySQL, PostgreSQL, SQLite, SQL Server), the collaborator and out-of-band labs, isolation and bounded-execution checks |
| 2 | this computer | the launcher (`up [address]`, refused addresses, `.env` untouched), the README's image paths, an API lab solved through the copy's gateway on the shop's port, every Very Hard and Insane lab's `solve.py` run as a separate process against the copy's gateway, and the solve notification through the copy's real gateway (the `/__solve/` contract and shared files on both origins, the script tag on shop HTML only, an academy restart, solves recorded by the shop or by the academy's timer reaching the event stream with no academy page open, no replay after a reset, 16 open streams and the per-client cap, and, in a real headless Chromium with a fresh profile, the shop's pill on its first launch only and gone once On or Off is picked in it): tests marked `host`, which need the repository, the Docker CLI and Chromium or Google Chrome |

It prints each suite's counts and a `TOTAL` line, removes the copy (containers, network and volumes) and exits non-zero
if anything failed. Suite 2 needs `python3` with `pytest`, `flask` and `pyyaml` on this computer
(`python3 -m pip install -r services/nexamart/requirements.txt`), and Chromium or Google Chrome for its browser check.
SQL Server needs an x86-64 machine with about 2 GB
of free memory.

`docker compose --profile test run --rm tests` still works for a quick run of suite 1 against the running range's
engines (prefixed `t_` databases and its own training state, so the academy's lab instances are not touched).

Locally, without Docker, only the tests that need no external engine run. The rest are skipped:

```bash
python3 -m pytest -q tests
```

## Preview without Docker

For a quick look (SQLite labs only), with Python 3.11+ and the packages in
`services/nexamart/requirements.txt` installed (`python3 -m pip install -r services/nexamart/requirements.txt`):

```bash
python3 main.py --preview
```

This serves the shop on `127.0.0.1:8380` and the academy on `127.0.0.1:8390` from one process, with state in
`app/var/`. MySQL, PostgreSQL and SQL Server labs show as **Engine offline**. Two helper modes exist for automated
checks:

```bash
python3 main.py --screenshot shots/labs.png   # start, capture the academy's Labs page with headless Chromium, exit
python3 main.py --self-test shots/self.json   # browse and buy, solve SQL-01, verify secure mode and reset, exit
```

## Reset labs

```bash
./nexamart reset WHR-01   # rebuild one lab's database with fresh secrets
./nexamart reset          # every lab (progress is kept; clear it on the academy's Progress page)
```

## Stop and remove

```bash
./nexamart stop   # stop, keep data
./nexamart down   # stop and remove everything: containers, volumes (all lab databases and progress), networks,
                  # the lab's own images. .env is kept.
```

For preview mode, stop the process with `Ctrl+C` and delete `app/var/` to start fresh.
