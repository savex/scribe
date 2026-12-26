-- Schema v9: a host's connections by type (`https`, `dns`, `ssh`, …; `ConnType::id`) and computer.
-- `sure_count` are the ones whose content showed the type, the others are guesses from the port or
-- program. A computer that logs in with the `scribe_state` role needs packaging/postgres/roles.sql
-- run again after this.

CREATE TABLE IF NOT EXISTS host_types (
    machine    TEXT   NOT NULL DEFAULT '',
    host       TEXT   NOT NULL,
    conn_type  TEXT   NOT NULL,
    conn_count BIGINT NOT NULL DEFAULT 0,
    sure_count BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (machine, host, conn_type)
);
CREATE INDEX IF NOT EXISTS host_types_type ON host_types(machine, conn_type);
