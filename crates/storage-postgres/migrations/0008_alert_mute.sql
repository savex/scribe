-- Schema v8: an alert's host and program can be silent until a time (`scribe alerts mute`), besides
-- for good (`acknowledged`). NULL: not muted.

ALTER TABLE alert_state ADD COLUMN IF NOT EXISTS muted_until TIMESTAMPTZ;
