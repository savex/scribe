-- Schema v7: hourly counter buckets per program and computer, as `host_hours` keeps them per host.
-- `hour` is the start of the hour. Counting starts with this version. A computer that logs in
-- with the `scribe_state` role needs packaging/postgres/roles.sql run again after this.

CREATE TABLE IF NOT EXISTS process_hours (
    machine    TEXT        NOT NULL DEFAULT '',
    process    TEXT        NOT NULL,
    hour       TIMESTAMPTZ NOT NULL,
    conn_count BIGINT      NOT NULL DEFAULT 0,
    req_count  BIGINT      NOT NULL DEFAULT 0,
    bytes_out  BIGINT      NOT NULL DEFAULT 0,
    PRIMARY KEY (machine, process, hour)
);
CREATE INDEX IF NOT EXISTS process_hours_hour ON process_hours(hour);
