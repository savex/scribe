-- Schema v5: the computer that recorded each event and metric sample (`[daemon] machine`, by
-- default its host name), so a central history from many computers can be told apart. Rows
-- written before v5 keep NULL.

ALTER TABLE events ADD COLUMN IF NOT EXISTS machine TEXT;
ALTER TABLE metrics ADD COLUMN IF NOT EXISTS machine TEXT;
CREATE INDEX IF NOT EXISTS events_machine_ts ON events(machine, ts);
