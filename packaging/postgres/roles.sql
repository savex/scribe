-- scribe: least-privilege accounts for the central Postgres history and state (specs 12.1.1).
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
-- A computer that also keeps its state here (`[storage.state] kind = "postgres"`, schema v6) is
-- added to `scribe_state` as well: it may read and change only state rows under its own name.
--
--   GRANT scribe_state TO "anna-laptop";
--
-- People who look at the history get a read-only role in `scribe_reader` (with row-level security
-- on, a role without a policy sees no rows):
--
--   CREATE ROLE analyst LOGIN PASSWORD '<a long random password>' IN ROLE scribe_reader;

DO $$
BEGIN
    -- Roles belong to the whole server: two runs at once would both find a role missing and the
    -- second CREATE ROLE would fail. The lock makes a second run wait until the first commits.
    PERFORM pg_advisory_xact_lock(hashtext('scribe roles.sql'));
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'scribe_writer') THEN
        CREATE ROLE scribe_writer NOLOGIN;
    END IF;
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'scribe_reader') THEN
        CREATE ROLE scribe_reader NOLOGIN;
    END IF;
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'scribe_state') THEN
        CREATE ROLE scribe_state NOLOGIN;
    END IF;
    EXECUTE format('GRANT USAGE ON SCHEMA %I TO scribe_writer, scribe_reader, scribe_state',
                   current_schema());
END
$$;

-- scribed checks the schema version when it connects.
GRANT SELECT ON schema_migrations TO scribe_writer, scribe_state;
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

-- The state store (schema v9): each computer's own rows only.
GRANT SELECT, INSERT, UPDATE, DELETE
    ON hosts, host_ips, baseline_entries, alert_state, module_state, process_hosts, host_hours,
       process_hours, host_types
    TO scribe_state;
GRANT USAGE ON SEQUENCE hosts_id_seq TO scribe_state;
GRANT SELECT
    ON hosts, host_ips, baseline_entries, alert_state, module_state, process_hosts, host_hours,
       process_hours, host_types
    TO scribe_reader;

DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['hosts', 'host_ips', 'baseline_entries', 'alert_state',
                             'module_state', 'process_hosts', 'host_hours',
                             'process_hours', 'host_types'] LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('DROP POLICY IF EXISTS scribe_state_own ON %I', t);
        EXECUTE format('CREATE POLICY scribe_state_own ON %I TO scribe_state
                            USING (machine = current_user) WITH CHECK (machine = current_user)', t);
        EXECUTE format('DROP POLICY IF EXISTS scribe_reader_select ON %I', t);
        EXECUTE format('CREATE POLICY scribe_reader_select ON %I FOR SELECT TO scribe_reader
                            USING (true)', t);
    END LOOP;
END
$$;
