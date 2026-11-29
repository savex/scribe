-- Data added on top of seed_v5.sql for the schema v6 snapshot: a database that ran v5 and was
-- migrated with 0006. In Postgres the state rows from before v6 belong to machine ''; SQLite's
-- tables are unchanged. Same placeholders as seed_v1.sql.

INSERT INTO schema_migrations (version, applied_at) VALUES (6, :TS(1700500000000));

INSERT INTO events (id, ts, kind, module, host, schema_version, payload, machine) VALUES
  (9, :TS(1700500001000), 'audit', NULL, NULL, 6,
     '{"message":"schema v6"}',
     'laptop.example.com');
