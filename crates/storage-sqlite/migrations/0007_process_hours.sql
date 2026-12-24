-- Schema v7: hourly counter buckets per program, as `host_hours` keeps them per host (the 24-hour
-- strips on Programs). `hour` is the start of the hour, epoch ms. Counting starts with this
-- version: the hours before it have no per-program split.
-- Runs once (the migration runner records it in schema_migrations).

CREATE TABLE IF NOT EXISTS process_hours (
    process    TEXT    NOT NULL,
    hour       INTEGER NOT NULL,
    conn_count INTEGER NOT NULL DEFAULT 0,
    req_count  INTEGER NOT NULL DEFAULT 0,
    bytes_out  INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (process, hour)
);
CREATE INDEX IF NOT EXISTS process_hours_hour ON process_hours(hour);
