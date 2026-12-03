# Troubleshooting

## Start-up

### `Bind for 127.0.0.1:8380 failed: port is already allocated`

Another program uses the port. Choose different ports in `.env`, then start again:

```bash
# .env
NEXAMART_SHOP_PORT=18380
NEXAMART_ACADEMY_PORT=18390
```

```bash
./nexamart up
```

### `Pool overlaps with other one on this address space`

The internal network uses `172.29.153.0/24` (the gateway's network `172.29.154.0/24`) and the collaborator is
pinned to `172.29.153.53`. If those ranges are already used on your machine, set `LABNET_SUBNET`, `EDGE_SUBNET` and
`OAST_IP` in `.env` (the collaborator's address must sit inside `LABNET_SUBNET`), run `./nexamart down` and
`./nexamart up`. `./nexamart test` uses `172.29.163.0/24` and `172.29.164.0/24`; override them with
`NEXAMART_TEST_SUBNET`, `NEXAMART_TEST_EDGE_SUBNET` and `NEXAMART_TEST_OAST_IP` if they collide.

### The academy shows "Preparing…" for a long time

On first start the academy builds a template database for each engine and then provisions every lab. Follow its
progress:

```bash
./nexamart logs academy
```

If MySQL or PostgreSQL started slowly, the affected labs are marked offline. Open the lab page or press **Launch lab**
and the academy re-checks the engine and provisions on demand.

### A lab shows "Engine offline"

| Engine | Check |
|---|---|
| MySQL / PostgreSQL | `./nexamart status`: the container must be `healthy`. Look at `./nexamart logs mysql` or `./nexamart logs postgres`. |
| SQL Server | Set `COMPOSE_PROFILES=mssql` in `.env`, run `./nexamart up` and wait 20–40 s. The image is x86-64 only and needs about 2 GB of RAM. |
| SQLite | Always available. If it shows an error, check the `lab-files` volume permissions in `./nexamart logs academy`. |

### A lab shows "error" in its status

The status detail on the lab page holds the database message. Press **Reset lab** to rebuild it. If the template
itself is damaged, remove the volumes and start again (this deletes all progress):

```bash
./nexamart down
./nexamart up
```

## Labs

### I launched a lab but the shop behaves like the normal store

* The shop binds the lab through its `nexamart_session` cookie. Opening the shop in a different browser profile, or
  in a tool that does not send that cookie, gives you the live store. Copy the cookie into Burp, sqlmap
  (`--cookie`) or curl (`-b`).
* Launch tickets expire after 300 seconds. Launch again from the academy.
* Resetting a lab signs out every shop session bound to the old instance. Launch again.

### My payload works but the lab does not complete

Validators check behaviour, not the payload:

* **Result-based labs** (WHR-01, WHR-03, WHR-04, UNI-01/02/03/05, SQL-01, REST-01/02/03/04/07/09,
  SOAP-01/02/03/05, GQL-02/04/05, SOAP-VH-01, GQL-VH-02) count only rows the vulnerable query actually returned.
  UNI-03 and the labs that disclose the database account in an error (ERR-01, REST-05, SOAP-04, GQL-07, SOAP-VH-04)
  ignore values that also appear in your own request, so type `@@version` or `CURRENT_USER()`, not the literal text.
* **Very Hard and Insane labs that ask for a secret** (REST-VH-02, REST-VH-03, REST-INS-02, REST-INS-04,
  SOAP-VH-03, SOAP-INS-02, SOAP-INS-04, GQL-VH-03, GQL-INS-01, GQL-INS-03) complete when the vulnerable query
  itself returns it, in its rows or its error text, and it does not appear in your request.
* **Account takeover labs** complete when you **sign in** as `administrator`. Finding the reset token is not enough.
  Use it at `/account/reset-password?token=…`, set a password, then sign in.
* **WHR-05** and **GQL-01** complete when the order is **placed** with the internal coupon, not when the coupon is
  applied.
* **Secure mode never completes a lab.** The status box only changes for sessions launched with **Launch lab**.

### Time-based labs do not register

* The default threshold is 5 s (`LAB_TIME_THRESHOLD_SECONDS`) and statements are cancelled at 12 s
  (`LAB_MAX_QUERY_SECONDS`).
* In MySQL, `x' AND SLEEP(6)-- -` never sleeps because no row matches `code = 'x'`. Use a form that runs once:
  `x' UNION SELECT SLEEP(6)-- -`.
* Many parallel attempts can wait on the per-lab concurrency limit (`LAB_MAX_CONCURRENT_QUERIES`). Reduce the
  number of threads in your tool.

### Out-of-band labs show no interactions

1. Check that the collaborator is listening on the academy's **Collaborator** page or **Environment** page.
2. Check that the database's DNS was redirected:

   ```bash
   docker compose logs postgres | grep -i collaborator
   ```

   If you see the warning that DNS could not be pointed at the collaborator, recreate the container:
   `docker compose up -d --force-recreate postgres`.
3. Use the exact collaborator domain shown on the lab page. It changes on every reset.
4. `dblink_connect` needs `password=` in the connection string when called by a non-superuser.
5. The export job runs about 1.5 seconds after you submit the form, in the background. The background jobs of
   SOAP-08, REST-INS-03, SOAP-INS-01 and GQL-INS-02 wait the same 1.5 seconds (`LAB_EXPORT_JOB_DELAY_SECONDS`).

### `function http_get(unknown) does not exist`

The optional `pgsql-http` extension was not installed: the PGDG mirror was unreachable when the PostgreSQL image was
built. The academy's **Environment** page lists available extensions. Use the DNS (`dblink`) technique, or rebuild
when the mirror is reachable:

```bash
docker compose build --no-cache postgres
docker compose up -d postgres
```

After a rebuild that adds the extension, reset the PostgreSQL labs so they are cloned from a template that includes
it. Existing templates are reused until their version changes, so you may need `./nexamart down` once.

## Tests

### `./nexamart test` reports skipped or failed tests

`./nexamart test` starts its own disposable copy with every engine, including SQL Server, so nothing should be
skipped. If SQL Server does not become healthy (`up --wait` times out), check that the machine is x86-64 and has
about 2 GB of free memory. If suite 2 reports that `pytest`, `flask` or `pyyaml` is missing, install them on this
computer: `python3 -m pip install -r services/nexamart/requirements.txt`.

A plain `docker compose --profile test run --rm tests` uses the running range's engines instead, so it skips the
SQL Server tests unless the `mssql` profile is running, and it skips the `host` tests, which need the repository.

### Local `python3 -m pytest` skips most tests

Expected. Without Docker only the SQLite engine is available locally.

## Preview mode (`python3 main.py --preview`)

| Symptom | Fix |
|---|---|
| `ModuleNotFoundError: flask`, `yaml`, `defusedxml` or `graphql` | `python3 -m pip install -r services/nexamart/requirements.txt`. Without `graphql-core`, `/graphql` answers 503, `/partners/graphql` is not served, and the GraphQL tests fail. |
| Address already in use | Stop the other process on 8380/8390. Preview mode uses fixed ports. |
| Only the SQLite labs can be launched (SQL-01, REST-06, SOAP-02, GQL-02, REST-VH-03, SOAP-VH-03, GQL-VH-03) | Expected. The other engines exist only in the Docker environment. |
| Stale data | Stop the process and delete `app/var/`. |
| `--screenshot` fails | Needs Chromium or Google Chrome on `PATH` (or Playwright with Chromium). |

## Clean up

```bash
./nexamart down
```

This removes containers, the `mysql-data`, `pg-data` and `lab-files` volumes, both networks and the images built
for this project. The pulled base images (`mysql:8.4`, `postgres:16-bookworm`, `python:3.12-slim`,
`nginx:1.27-alpine`, SQL Server) are kept. Remove them with `docker image rm` if you no longer need them.
