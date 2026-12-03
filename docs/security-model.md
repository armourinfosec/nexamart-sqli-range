# Security model

NexaMart SQLi Range is **intentionally vulnerable**. Its SQL injection flaws are real and exploitable, so the
environment around them is built to keep the impact on the training databases, on one machine. This document
describes those controls, the weaknesses that exist on purpose, and what the environment does **not** protect against.

## Threat boundary

| Inside the boundary (expected to be attacked) | Outside the boundary (protected) |
|---|---|
| The NexaMart shop and each lab's database | The host, its services and files |
| Lab database accounts | Other labs' databases and the training state |
| The local collaborator | The internet, your LAN and cloud metadata endpoints |

## Isolation controls

### Network

| Control | Where | Effect |
|---|---|---|
| Ports bound to `127.0.0.1` by default | `gateway.ports` in `docker-compose.yml`, `BIND_ADDRESS=127.0.0.1` in `.env` | Shop (`8380`) and academy (`8390`) are not reachable from other machines. `./nexamart up <address>` publishes them on one of this computer's addresses for that run only (never `0.0.0.0`, never written to a file) and warns that every machine reaching it can reach the range; `./nexamart up` returns to 127.0.0.1. |
| Single published service | Only `gateway` (nginx) has `ports:` | Databases, shop, academy and collaborator are never published. |
| Internal network | `labnet` with `internal: true` | No default route: containers on it cannot reach the internet, your LAN or metadata addresses such as `169.254.169.254`. |
| Edge network without masquerading | `edge` with `com.docker.network.bridge.enable_ip_masquerade: "false"` | The gateway, the only container with a second network, cannot originate NATed traffic to the internet. |
| Contained DNS for the database | `services/postgres/entrypoint-oast-dns.sh` | PostgreSQL's resolver points at the local collaborator, which answers only `*.oast.nexamart.internal` and returns `NXDOMAIN` for everything else. Nothing is forwarded. |
| Local collaborator | `services/nexamart/nexamart/oast/server.py` | Out-of-band callbacks (DNS, HTTP, PostgreSQL start-up) go to a container on `labnet`. The interaction log stays in memory. |

### Database privileges

| Account | Privileges |
|---|---|
| Per-lab MySQL account `nx_<lab>_<random>` | `SELECT, INSERT, UPDATE, DELETE` on its own `lab_<lab>` schema only; `MAX_USER_CONNECTIONS 24`. No `FILE`, `PROCESS` or `SUPER`. `information_schema` lists only objects it has privileges on, so other lab schemas and the training state are invisible to it. |
| Per-lab PostgreSQL role | `LOGIN`, `CONNECTION LIMIT 24`, `CONNECT` on its own database only (`CONNECT` revoked from `PUBLIC` on lab, template and `postgres` databases), DML on its tables, per-role `statement_timeout`. Not a superuser, so it cannot use `COPY … PROGRAM`, untrusted languages or file functions, and `dblink` needs a password-authenticated target. |
| Per-lab SQL Server login | `db_datareader` + `db_datawriter` in its own database. |
| `storefront_svc` (MySQL) | `SELECT, INSERT, UPDATE` on `nexamart_academy`; `SELECT, INSERT, UPDATE, DELETE` on `nexamart` (live store). |
| Admin accounts (`root`, `postgres`, `sa`) | Given only to the `academy` and `tests` containers through environment variables. |

The vulnerable code always runs on the lab's own connection, never on `storefront_svc` or an admin account. An
injection in one lab therefore cannot read another lab's data, the training state or the solutions. MySQL also runs
with `--local-infile=0` and `--secure-file-priv=NULL`, which disables file import and export at the server level.
The Python SQLite driver refuses stacked statements, so `ATTACH` and `PRAGMA` cannot be injected into the SQLite labs.

### Containers and host

* No host directories are mounted except read-only configuration: `services/gateway/nginx.conf` and
  `services/mysql/init/`. Data lives in named volumes (`mysql-data`, `pg-data`, `lab-files`).
* Application containers run as an unprivileged user (uid 10001) with `cap_drop: [ALL]`,
  `no-new-privileges:true` and a `tmpfs` `/tmp`.
* The collaborator binds ports 53 and 80 without root, through
  `sysctls: net.ipv4.ip_unprivileged_port_start: "0"` inside its own network namespace.
* Database passwords come from `.env` (git-ignored); `./nexamart up` generates random values on first run. The
  built-in defaults in `docker-compose.yml` are local, throw-away values. Either way they only work on `labnet`.

### Resource limits

| Limit | Default | Mechanism |
|---|---|---|
| Longest injected statement | 12 s (`LAB_MAX_QUERY_SECONDS`) | Watchdog in `Database.raw()`: MySQL `KILL QUERY`, PostgreSQL cancel, SQLite interrupt, SQL Server driver timeout |
| Concurrent injected statements | 4 per lab per shop worker (`LAB_MAX_CONCURRENT_QUERIES`) | Bounded semaphore |
| MySQL SELECT time | 15 s | `--max-execution-time=15000` |
| PostgreSQL statement time | cap + 3 s | `ALTER ROLE … SET statement_timeout` |
| Connections per lab account | 24 | MySQL `MAX_USER_CONNECTIONS`, PostgreSQL `CONNECTION LIMIT` |
| Request body | 256 KB (shop), 1 MB (gateway) | Flask `MAX_CONTENT_LENGTH`, nginx `client_max_body_size` |

### Data

* Every record is synthetic. E-mail addresses use the RFC 2606 reserved domains (`example.com/.net/.org`), phone
  numbers use the fictional `555-01xx` range, and names are combined from short lists.
* Lab secrets are random per instance and **rotated on every reset**: the administrator password, the reset token,
  the internal coupon code, the target customer's contact details, the integration key, the marker, the collaborator
  id and the database account. So a solution cannot be copied from source code or a previous attempt.
* The academy clearly labels the environment as intentionally vulnerable on every page. The shop never shows lab
  names, hints or warnings, so it looks like an ordinary store.

## Secure-by-default application code

Outside the lab features, the shop is written to avoid introducing unrelated vulnerabilities:

| Concern | Control |
|---|---|
| SQL | `services/nexamart/nexamart/storefront/repositories/` binds every value. Sort columns use allow-lists. |
| Output encoding | Jinja2 auto-escaping on every template, including data returned by injected UNION queries. |
| CSRF | A per-session token is required on every POST in the shop and the academy. |
| Sessions | Signed Flask session cookies (random keys stored in the training state), `HttpOnly` and `SameSite=Lax`. |
| Lab binding | HMAC-SHA256 launch tickets with a 300-second expiry. A reset increments the instance generation, which invalidates bound sessions. |
| Redirects | Post-login `next` only accepts same-site paths. |
| Headers | `X-Content-Type-Options: nosniff` and `Referrer-Policy: same-origin` on shop responses. |
| Solve notification | `/__solve/` has no authentication because it changes nothing but the solve messages. Its only write, the On/Off switch, accepts `application/json` only, which a plain cross-site form cannot send. The script draws in its own shadow root, sets lab titles as text and opens no dialogs. The gateway adds it to the shop's HTML; the shop's code, routes and headers are unchanged, and tests and validators reach the shop directly. |

## Intentional weaknesses

| Weakness | CWE | Where | Why it exists |
|---|---|---|---|
| SQL injection | CWE-89 | One registered function per lab in `services/nexamart/nexamart/storefront/vulnerable/` | The subject of the training. Active only when a session is bound to that lab in vulnerable mode. |
| Verbose database errors | CWE-209 | ERR-01 (MySQL) and MSS-01 (SQL Server): the error page shows "Technical details". REST-05, REST-VH-02 and REST-INS-04: the REST problem response's `detail`. SOAP-04, SOAP-INS-02 and SOAP-INS-04: the SOAP fault's detail. GQL-07 and GQL-INS-03: the GraphQL error message. SOAP-VH-04: the fault's detail, only when the request carries the ShipmentService `Diagnostics` header with level `verbose` | Error-based labs need the database's message to reach the browser or the API client. All other labs, and these labs in secure mode, show a generic error with a reference id. |
| Distinguishable sign-in messages | CWE-204 | BLD-02 only | The "unknown account" versus "wrong password" difference is the lab's Boolean oracle. Every other build uses one generic message. |
| Authentication bypass | CWE-287 | WHR-02 | The password check lives inside the injectable statement. |
| Access to other customers' orders | CWE-639 | WHR-04 | The consequence of the injection in guest order tracking. |
| Single salted SHA-256 password hash | CWE-916 (documented simplification) | Every instance (`password_hash = SHA-256(salt + password)`) | Keeps the password check expressible in SQL (`SHA2(CONCAT(password_salt, '…'), 256)`) for WHR-02 and identical across engines. Production systems should use a slow, memory-hard hash such as Argon2 or scrypt. |

## Limitations

* **Not for public exposure.** Do not change the gateway to bind `0.0.0.0`, put it behind a reverse proxy, or run it
  on a shared or internet-facing host. Anyone who can reach the shop can exploit it.
* **Docker isolation is not a sandbox.** Containers share the host kernel. A kernel or Docker escape is out of scope.
  For stronger separation, run the range in a dedicated virtual machine.
* **Host reachability depends on the Docker version.** Whether a container on an internal network can reach the host
  through the bridge's own address depends on Docker's internal-network implementation. The lab accounts' only network
  primitives are PostgreSQL's `dblink` and the optional `http` extension, and their DNS only resolves the collaborator
  domain. Even so, treat the host's own services as reachable by IP from inside the range unless you use a VM.
* **Out-of-band DNS redirection** relies on the PostgreSQL entrypoint rewriting `/etc/resolv.conf`. If the rewrite
  fails, a warning appears in the `postgres` logs and DNS-based out-of-band labs will not register lookups. Name
  resolution still cannot leave `labnet`.
* **The statement watchdog and concurrency limit run per process.** With two shop workers, up to twice the
  configured number of injected statements can run at once.
* **SQL Server** is licensed as the Developer edition for local, non-production use. Its profile accepts the EULA
  on your behalf through `ACCEPT_EULA=Y`, so review the licence before enabling it.
* **The training state is not authenticated.** The academy has no login, and anyone with local access to port
  `8390` can reveal solutions or reset progress. This is fine for a single-user workstation.
