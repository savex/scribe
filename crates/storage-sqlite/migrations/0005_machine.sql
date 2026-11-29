-- Schema v5: the computer that recorded each event and metric sample (`[daemon] machine`, by
-- default its host name), so history gathered from several computers stays apart. Rows written
-- before v5 keep NULL. Runs once (the migration runner records it in schema_migrations).

ALTER TABLE events ADD COLUMN machine TEXT;
ALTER TABLE metrics ADD COLUMN machine TEXT;
