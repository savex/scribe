-- Schema v8: an alert's host and program can be silent until a time (`scribe alerts mute`), besides
-- for good (`acknowledged`). NULL: not muted. Runs once (the migration runner records it in
-- schema_migrations).

ALTER TABLE alert_state ADD COLUMN muted_until INTEGER;
