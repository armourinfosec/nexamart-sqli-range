# Database design

## Where the data lives

| Database | Engine | Contents | Who connects |
|---|---|---|---|
| `nexamart_academy` | MySQL | Training state (instances, events, progress, settings) | academy (`root`), shop (`storefront_svc`, SELECT/INSERT/UPDATE) |
| `nexamart` | MySQL | The live store (no lab active) | shop (`storefront_svc`, SELECT/INSERT/UPDATE/DELETE) |
| `nexamart_template` | MySQL, PostgreSQL | Template every lab instance is cloned from | academy only |
| `lab_<id>` | the lab's engine | One isolated copy of the NexaMart schema and data per lab | that lab's own account only |
| `var/sqlite/lab_<id>.db` | SQLite | The SQLite labs' copies: `lab_sql01.db`, `lab_rest06.db`, `lab_soap02.db`, `lab_gql02.db`, `lab_restvh03.db`, `lab_soapvh03.db`, `lab_gqlvh03.db` | the shop process (file access) |

In preview mode (`python3 main.py --preview`) the training state is `var/academy-state.db` and the live store is
`var/live-store.db`.

## Schema

The schema is defined once in `services/nexamart/nexamart/db/schema.py` and rendered for each engine. To write readable copies:

```bash
cd services/nexamart && python3 -m nexamart.db.schema   # writes db/schema/mysql.sql, postgres.sql, sqlite.sql, mssql.sql
```

### Tables

| Table | Purpose | Key columns |
|---|---|---|
| `roles` | Account roles | `name` (admin, analyst, support, customer) |
| `users` | Staff and customers | `username`, `email`, `password_hash`, `password_salt`, `role_id`, `status`, `loyalty_tier` |
| `addresses` | Customer addresses | `user_id`, `line1`, `city`, `region`, `postal_code`, `is_default` |
| `categories` | Catalogue categories | `slug`, `name`, `is_public` |
| `products` | Catalogue | `sku`, `name`, `brand`, `category_id`, `price`, `compare_at_price`, `trade_price`, `is_released`, `image_hue`, `image_variant` |
| `product_reviews` | Reviews | `product_id`, `author_name`, `rating`, `title`, `body`, `is_published` |
| `regions` | Sales regions | `name`, `code` |
| `stores` | Retail stores and internal sites | `name`, `kind` (retail / distribution / internal), `region_id`, `is_public` |
| `inventory` | Stock per product per store | `product_id`, `store_id`, `quantity`, `reserved`, `reorder_point` |
| `orders` | Orders, including guest orders | `order_number`, `user_id` (nullable), `contact_email`, `status`, totals, `coupon_id`, shipping fields |
| `order_items` | Order lines | `order_id`, `product_id`, `sku`, `unit_price`, `quantity`, `line_total` |
| `coupons` | Public and internal promotions | `code`, `discount_type`, `discount_value`, `min_order_total`, `is_internal`, `is_active`, `expires_at` |
| `support_tickets` | Customer support cases | `ticket_number`, `user_id`, `subject`, `category`, `order_reference`, `status`, `priority` |
| `support_ticket_messages` | Ticket conversation | `ticket_id`, `author_name`, `is_staff`, `body` |
| `saved_searches` | Saved searches with new-arrival alerts | `user_id`, `name`, `query_text` |
| `password_resets` | Password-reset tokens | `user_id`, `token`, `expires_at`, `used_at` |
| `visitor_profiles` | Returning-visitor personalisation | `visitor_id` (the `nx_vid` cookie), `visits`, `last_seen` |
| `marketing_campaigns` | Campaign codes for attribution | `code`, `name`, `channel` |
| `marketing_touchpoints` | Attributed visits | `visitor_id`, `campaign_id`, `utm_source`, `utm_medium`, `landing_path` |
| `stock_alerts` | Back-in-stock subscriptions | `product_id`, `email` |
| `export_jobs` | Order-history export requests | `user_id`, `parameters`, `status`, `delivered_to` |
| `help_articles` | Help Center knowledge base | `slug`, `title`, `category`, `summary`, `body`, `views` |
| `kb_integrations` | Help-desk integration keys (internal) | `provider`, `environment`, `api_key` |
| `audit_logs` | Back-office audit trail | `actor_name`, `action`, `entity`, `entity_id`, `ip_address` |

Unique constraints: `roles.name`, `users.username`, `users.email`, `categories.slug`, `products.sku`, `regions.code`,
`stores.code`, `orders.order_number`, `coupons.code`, `support_tickets.ticket_number`, `password_resets.token`,
`visitor_profiles.visitor_id`, `marketing_campaigns.code`, `help_articles.slug`. Secondary indexes cover the usual
lookup columns (for example `products.category_id`, `orders.user_id`, `inventory.product_id`).

Foreign keys are **not declared**. The application maintains the relationships, and keeping the schema free of
constraints lets MySQL lab schemas be cloned table by table quickly. Relationships are implied by the `*_id`
column names.

The API labs, including the Very Hard and Insane ones, add no tables. What they store goes into the tables above:
saved reports into `saved_searches`, webhooks into `export_jobs` (`kind` `webhook`), returns into `support_tickets`,
price-drop alerts into `stock_alerts`, default addresses into `addresses`, and the SOAP and Partner API records (message ids, quotes, supplier returns,
invoices, price changes, transfers, tracking templates, feed exports, segments, referral links, commission
requests) into `audit_logs`, keyed by `action`.

### Portable column types

| Logical type | MySQL | PostgreSQL | SQLite | SQL Server |
|---|---|---|---|---|
| primary key | `INT AUTO_INCREMENT` | `INTEGER GENERATED BY DEFAULT AS IDENTITY` | `INTEGER PRIMARY KEY` | `INT IDENTITY(1,1)` |
| flag (0/1) | `TINYINT` | `SMALLINT` | `INTEGER` | `TINYINT` |
| money | `DECIMAL(10,2)` | `NUMERIC(10,2)` | `NUMERIC` | `DECIMAL(10,2)` |
| string | `VARCHAR(n)` | `VARCHAR(n)` | `TEXT` | `NVARCHAR(n)` |
| long text | `TEXT` | `TEXT` | `TEXT` | `NVARCHAR(MAX)` |
| timestamp | `DATETIME` | `TIMESTAMP` | `TEXT` (ISO 8601) | `DATETIME2(0)` |

Flags are 0/1 integers on every engine, so the same `is_released = 1` predicate works everywhere. MySQL tables use
`utf8mb4` with the case-insensitive `utf8mb4_0900_ai_ci` collation.

## Seed data

`services/nexamart/nexamart/db/seed.py` generates the same rows on every run (fixed random seed). Timestamps are anchored to the load
date so the shop looks current. All data is fictional:

* people are built from short first-name and last-name lists;
* e-mail addresses use the reserved `example.com`, `example.net` and `example.org` domains;
* phone numbers use the fictional `555-01xx` range;
* street names are invented.

| Table | Rows |
|---|---|
| `roles` | 4 |
| `users` | 255 (3 staff: `administrator`, `riley.chen` analyst, `sam.patel` support) |
| `addresses` | 322 |
| `categories` | 10 |
| `products` | 128 (8 unreleased) |
| `product_reviews` | 468 |
| `regions` | 5 |
| `stores` | 14 (10 retail, 2 distribution, 2 internal; 4 non-public) |
| `inventory` | 1,792 |
| `orders` / `order_items` | 900 / 1,545 |
| `coupons` | 10 (2 internal) |
| `support_tickets` / messages | 80 / 141 |
| `saved_searches` | 41 |
| `password_resets` | 6 (plus one pending administrator token per lab instance) |
| `visitor_profiles` | 60 |
| `marketing_campaigns` / `marketing_touchpoints` | 12 / 300 |
| `stock_alerts` | 30 |
| `export_jobs` | 10 |
| `help_articles` | 30 |
| `kb_integrations` | 3 |
| `audit_logs` | 400 |

Well-known records used by the labs:

| Record | Id | Notes |
|---|---|---|
| `administrator` | `users.id = 1` | Role `admin`; password randomised per instance |
| `riley.chen` | `users.id = 2` | Role `analyst` (`Insights!24`); the analyst account of REST-INS-02 and GQL-INS-03 |
| `casey.morgan` | `users.id = 42` | The learner's customer account (`NexaShop!24`), with 7 orders |
| Dana Whitfield | `users.id = 117` | Target of UNI-05, REST-07, REST-09, SOAP-05, REST-VH-02, SOAP-VH-03 and GQL-INS-01; e-mail and phone randomised per instance |
| Employee appreciation coupon | `coupons.id = 9` | Internal, 100 % off (WHR-05, GQL-01, REST-INS-04); code randomised per instance |
| Helpdesk Sync | `kb_integrations.id = 3` | API key randomised per instance (SQL-01, REST-VH-03, REST-INS-02, SOAP-INS-01, SOAP-INS-04, GQL-VH-03) |

### Per-instance secrets

`apply_secrets()` in `services/nexamart/nexamart/labs/provisioner.py` writes these into every new or reset lab database, using
parameterised statements:

```sql
UPDATE users SET password_hash = %s, password_salt = %s WHERE id = 1;          -- random 24-char password
DELETE FROM password_resets WHERE user_id = 1;
INSERT INTO password_resets (user_id, token, ...) VALUES (1, %s, ...);       -- 20 chars [a-z0-9], expires in 3 days
UPDATE coupons SET code = %s WHERE id = 9;                                    -- NXSTAFF-XXXXXX
UPDATE users SET email = %s, phone = %s WHERE id = 117;                        -- target customer
UPDATE kb_integrations SET api_key = %s WHERE id = 3;                         -- hdsync_prod_...
```

The instance also gets a random UNION marker (UNI-02, SOAP-02), a collaborator id (out-of-band labs) and its own database
account name. These are stored only in the training state.

### Password storage

`password_hash` is `SHA-256(password_salt || password)` in hex, with a random 16-hex-character salt per user. This
single, fast hash is a deliberate simplification, kept so that WHR-02 can check credentials inside SQL with
`SHA2(CONCAT(password_salt, '…'), 256)`. A production system should use a slow, memory-hard algorithm; see
[security-model.md](security-model.md#intentional-weaknesses).

## Training state

Created by `StateStore.ensure_schema()` in `services/nexamart/nexamart/labs/state.py`:

| Table | Columns | Purpose |
|---|---|---|
| `settings` | `setting_key`, `setting_value` | Generated secrets (Flask session keys, launch-ticket key) and template versions |
| `lab_instances` | `lab_id`, `engine`, `db_name`, `db_user`, `db_password`, `generation`, `status`, `status_detail`, `secrets_json`, `solved_at`, `solved_how`, `provisioned_at`, `reset_count` | One row per lab: where its database is, its secrets and whether this generation is solved |
| `lab_events` | `id`, `lab_id`, `generation`, `kind`, `message`, `created_at` | Activity: provision, reset, launch, solved, second-order |
| `lab_progress` | `lab_id`, `hints_revealed`, `solution_viewed`, `launched_at`, `first_solved_at`, `solve_count` | Learner progress that survives resets |

A reset clears `solved_at` for the new generation but keeps `first_solved_at`, so the dashboard still counts the lab
as completed. **Clear progress** on the dashboard empties `lab_progress` and clears completion on every instance.
