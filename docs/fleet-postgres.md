# Many computers, one database (Postgres)

Each computer keeps its own scribe as usual, and also sends its history to a central PostgreSQL
database. You can then look at all computers in one place, and their records survive even if a
computer is wiped.

```mermaid
flowchart LR
    a["Laptop<br/>scribed"] -->|TLS| db[("Central Postgres")]
    b["Server<br/>scribed"] -->|TLS| db
    c["Desktop<br/>scribed"] -->|TLS| db
    a --- la[("local SQLite")]
    b --- lb[("local SQLite")]
    c --- lc[("local SQLite")]
```

What each computer has learned (known hosts, alerts) stays in its local SQLite. Only history (the
events you choose) goes to Postgres.

> **Status:** the Postgres history sink works and is tested against Postgres 16, with its own CA,
> client certificates, insert-only accounts and heartbeats if you need them.

## 1. Get a scribed with Postgres

Release builds and packages include Postgres (from the release after 0.3.0-alpha.2). To build it
yourself:

```bash
cargo build --release -p scribe-daemon -p scribe-cli --features scribe-daemon/postgres
```

and install that build (`--from target/release` for the install scripts).

## 2. Prepare the database

As the database admin, create a database and an owner account for scribe:

```sql
CREATE ROLE scribe LOGIN PASSWORD '<a long random password>';
CREATE DATABASE scribe OWNER scribe;
```

scribed creates and upgrades its own tables on first connect, so the first computer (or a test run)
connects with this owner account. That's all you need to try it out.

### Recommended: one insert-only account per computer

With the owner account, any computer could read or erase every computer's history. Instead, give
each computer an account that may only **add** rows, and only rows under its own name. Once the
tables exist, run [`packaging/postgres/roles.sql`](../packaging/postgres/roles.sql) as the owner,
then create one role per computer, named exactly like its `machine` (its host name unless you set
`[daemon] machine`):

```bash
psql -d scribe -f packaging/postgres/roles.sql
```

```sql
CREATE ROLE "anna-laptop" LOGIN PASSWORD '<a long random password>' IN ROLE scribe_writer;
CREATE ROLE analyst LOGIN PASSWORD '<a long random password>' IN ROLE scribe_reader;  -- for people
GRANT scribe_state TO "build-7";  -- only for a computer that keeps its state here too (below)
```

What changes with an insert-only account:

- A computer can't read, change or delete any history, not even its own, and rows naming another
  computer are refused. Someone who breaks into one computer can't cover their tracks in the
  central database.
- scribed can't delete old rows there, so `[storage.retention]`, keep rules and
  `scribe storage prune` don't apply (scribed says so at start). Delete old rows on the server instead; `roles.sql` shows a pg_cron job for it.
- `scribe` commands read history from the local sink.
- A new scribed version that changes the tables needs the owner account once: upgrade one computer
  with the owner's password, or start scribed once with it, then switch back. If computers keep
  their state here too, run `roles.sql` again after it, so `scribe_state` may use new tables
  (schema 7 adds `process_hours`, schema 9 `host_types`).

## 3. Store the password on each computer

The password never goes in the config file. Put it in the system's secret store:

```bash
sudo scribed --set-secret keychain:scribe/postgres
```

Type the password and press Ctrl-D. Use `secret-service:scribe-postgres` on Linux desktops,
`dpapi:C:\Program Files\scribe\data\postgres.dpapi` on Windows, or `file:/etc/scribe/postgres.pass` (a root-only file) on servers.

## 4. Add the sink to each computer's config

```toml
[[storage.sinks]]
name = "central"
kind = "postgres"
url = "postgres://anna-laptop@db.example.com:5432/scribe"   # this computer's account
credentials = "keychain:scribe/postgres"
events = ["flow", "alert", "audit", "heartbeat.beat"]
retention = ""                # keep forever; or e.g. "365d" (owner account only)
```

Keep the local `local-history` sink too, so `scribe` still works offline.

Turn on heartbeats, so the database notices a computer that stops reporting:

```toml
[modules]
enabled = ["url", "heartbeat"]
```

**Each computer is named in its rows.** Every row carries the computer's host name in the
`machine` column. If several computers share a name (`MacBook-Pro`), give each its own:

```toml
[daemon]
machine = "anna-laptop"
```

Restart scribed, then check:

```bash
scribe status
```

The `storage` line should show `sink central: postgres ok`.

### A database with its own CA, or client certificates

If the database's certificate comes from your organisation's CA rather than a public one, give
scribed that CA:

```toml
ca = "tls/company-ca.pem"       # inside the data folder, or an absolute path
```

If the database checks a certificate from each computer (`hostssl … cert` in `pg_hba.conf`), add
the certificate and store its key as a secret:

```bash
sudo scribed --set-secret keychain:scribe/postgres-key < laptop.key
```

```toml
client_cert = "tls/laptop.pem"
client_key = "keychain:scribe/postgres-key"
```

`sslmode = "verify-ca"` accepts any name on a certificate from `ca`, for servers reached by an
address their certificate doesn't list. The default, `verify-full`, also checks the name.

### Optional: keep the state in the same database

scribed's **state** (known hosts, counters, baselines, alert and module state) normally stays in
a SQLite file on each computer. Servers that should share one database can keep it in Postgres
instead, with the same options as the sink:

```toml
[storage.state]
kind = "postgres"
url = "postgres://build-7@db.internal:5432/scribe"
credentials = "keychain:scribe/postgres"
```

Each computer's state stays apart, under its `machine`: two computers never see or change each
other's hosts or baselines. With `roles.sql`, an account in `scribe_state` may read and change
only state rows under its own name, and `scribe_reader` may read everyone's.

Unlike the sink, the state store needs the database when scribed starts. While it is away later,
changes wait in memory (`[storage.buffer]`, up to 50,000 by default) and are written when it is
back; beyond that the oldest are dropped. Keep SQLite as the state store on laptops and other
computers that are often offline.

## How it behaves

- **Encrypted.** A database on another machine is always reached over TLS, with its certificate
  checked against the system's trusted certificates (or `ca`). `sslmode=disable` is refused for it.
- **Offline is fine.** If the database is away, even when scribed starts, events wait on disk
  (`[storage.spool]`) and are sent in order when it is back. `scribe status` shows `sink_spooling` meanwhile.
- **Batched.** Events are written in batches of up to 500, or every second (`batch_max_events`,
  `batch_max_wait`).
- **Safe upgrades.** Several computers can start at once; table upgrades take a lock so they run once.

## Looking at the data

Everything is in the `events` table: `machine` says which computer, `host` where it connected, and
the details are in the `payload` column (JSON). Metric samples are in `metrics`, also with `machine`.

```sql
-- Alerts from every computer in the last day
SELECT ts, machine, host, payload->>'reason' AS reason, payload->>'process_path' AS program
FROM events
WHERE kind = 'alert' AND ts > now() - interval '1 day'
ORDER BY ts;
```

```sql
-- Hosts one computer contacted most
SELECT host, count(*) AS connections
FROM events
WHERE machine = 'anna-laptop' AND kind = 'flow' AND payload->>'kind' = 'new_flow'
GROUP BY host ORDER BY connections DESC LIMIT 20;
```

```sql
-- When each computer last sent anything
SELECT machine, max(ts) AS last_seen FROM events GROUP BY machine ORDER BY last_seen;
```

Rows written by scribe 0.3.0-alpha.2 and older (schema v4 and before) have no `machine`.

## Is every computer still reporting?

With heartbeats on, each computer writes a `heartbeat.beat` row when scribed starts and every minute.
Each beat has a number (`seq`) that keeps counting across restarts.

```sql
-- Computers with no heartbeat in the last 5 minutes
SELECT machine, max(ts) AS last_beat
FROM events WHERE kind = 'heartbeat.beat'
GROUP BY machine
HAVING max(ts) < now() - interval '5 minutes'
ORDER BY last_beat;
```

```sql
-- Missing beat numbers: rows deleted from the database
SELECT machine, seq + 1 AS first_missing, next_seq - 1 AS last_missing
FROM (
    SELECT machine, (payload->>'seq')::bigint AS seq,
           lead((payload->>'seq')::bigint) OVER (PARTITION BY machine
                                                 ORDER BY (payload->>'seq')::bigint) AS next_seq
    FROM events WHERE kind = 'heartbeat.beat'
) beats
WHERE next_seq > seq + 1;
```

A beat with `"first": true` marks a start of scribed; the `audit` rows around it say whether the
previous run stopped cleanly. While scribed hibernates it sends no beats; the `audit` rows show
when hibernation began and ended. Server-side retention (see `roles.sql`) also deletes old beats,
so check for gaps only within the period you keep.
