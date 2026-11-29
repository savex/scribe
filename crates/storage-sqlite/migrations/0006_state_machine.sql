-- Schema v6: nothing changes for SQLite. v6 gives the Postgres state store a `machine` column so
-- many computers can share one database; a SQLite state store belongs to one computer already.
-- The version stays shared so both backends report the same schema.

SELECT 1;
