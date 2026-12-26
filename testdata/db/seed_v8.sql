-- Data added on top of seed_v7.sql for the schema v8 snapshot: a database that ran v7, was
-- migrated with 0008, then had one host and program muted. Same placeholders as seed_v1.sql.

INSERT INTO schema_migrations (version, applied_at) VALUES (8, :TS(1700700000000));

INSERT INTO alert_state (key, last_alerted, acknowledged, muted_until) VALUES
  ('muted.example.com|/usr/bin/curl', :TS(1700700000000), :FALSE, :TS(1700786400000));
