-- scribe: least-privilege accounts for the central Postgres history (specs 12.1.1).
--
-- Each computer logs in with its own role, named exactly like its `[daemon] machine` (by default
-- its host name). That role may only INSERT history, and row-level security lets it insert only
-- rows whose `machine` is its own name: a compromised computer can't read, change, erase or forge
-- any computer's history, its own included.
--
-- Run as the database owner, in the scribe database, after scribed has created the tables (start
-- scribed once with the owner's account; later upgrades need the owner again):
--
--   psql -d scribe -f roles.sql
--
-- For tables in another schema than `public`, set `search_path` first. Running it again is safe.
--
-- Then one role per computer:
--
--   CREATE ROLE "anna-laptop" LOGIN PASSWORD '<a long random password>' IN ROLE scribe_writer;
--
-- An insert-only account can't delete old rows, so retention is the server's job; scribed notices
-- and leaves it alone (its `retention` setting doesn't apply to this sink), and `scribe` reads
-- history from the local sink. With pg_cron, for example:
--
--   SELECT cron.schedule('scribe-retention', '17 * * * *', $$
--       DELETE FROM events  WHERE ts < now() - interval '365 days';
--       DELETE FROM metrics WHERE ts < now() - interval '365 days'$$);
--
-- People who look at the history get a read-only role in `scribe_reader` (with row-level security
-- on, a role without a policy sees no rows):
--
--   CREATE ROLE analyst LOGIN PASSWORD '<a long random password>' IN ROLE scribe_reader;

DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'scribe_writer') THEN
        CREATE ROLE scribe_writer NOLOGIN;
    END IF;
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'scribe_reader') THEN
        CREATE ROLE scribe_reader NOLOGIN;
    END IF;
    EXECUTE format('GRANT USAGE ON SCHEMA %I TO scribe_writer, scribe_reader', current_schema());
END
$$;

-- scribed checks the schema version when it connects.
GRANT SELECT ON schema_migrations TO scribe_writer;
GRANT INSERT ON events, metrics TO scribe_writer;
GRANT USAGE ON SEQUENCE events_id_seq, metrics_id_seq TO scribe_writer;
GRANT SELECT ON events, metrics TO scribe_reader;

-- The owner bypasses these policies; every other role sees only what a policy allows.
ALTER TABLE events ENABLE ROW LEVEL SECURITY;
ALTER TABLE metrics ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS scribe_writer_insert ON events;
CREATE POLICY scribe_writer_insert ON events FOR INSERT TO scribe_writer
    WITH CHECK (machine = current_user);

DROP POLICY IF EXISTS scribe_writer_insert ON metrics;
CREATE POLICY scribe_writer_insert ON metrics FOR INSERT TO scribe_writer
    WITH CHECK (machine = current_user);

DROP POLICY IF EXISTS scribe_reader_select ON events;
CREATE POLICY scribe_reader_select ON events FOR SELECT TO scribe_reader USING (true);

DROP POLICY IF EXISTS scribe_reader_select ON metrics;
CREATE POLICY scribe_reader_select ON metrics FOR SELECT TO scribe_reader USING (true);
