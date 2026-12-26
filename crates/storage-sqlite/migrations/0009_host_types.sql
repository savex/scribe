-- Schema v9: a host's connections by type (`https`, `dns`, `ssh`, …; `ConnType::id`). `sure_count`
-- are the ones whose content showed the type, the others are guesses from the port or program.
-- scribed fills it once from the stored flow events, then counts every new connection.
-- Runs once (the migration runner records it in schema_migrations).

CREATE TABLE IF NOT EXISTS host_types (
    host       TEXT    NOT NULL,
    conn_type  TEXT    NOT NULL,
    conn_count INTEGER NOT NULL DEFAULT 0,
    sure_count INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (host, conn_type)
);
CREATE INDEX IF NOT EXISTS host_types_type ON host_types(conn_type);
