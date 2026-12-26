-- Data added on top of seed_v8.sql for the schema v9 snapshot: a database that ran v8, was
-- migrated with 0009, then had connections of a host counted by type. Same placeholders as
-- seed_v1.sql.

INSERT INTO schema_migrations (version, applied_at) VALUES (9, :TS(1700800000000));

INSERT INTO host_types (host, conn_type, conn_count, sure_count) VALUES
  ('typed.example.com', 'https', 5, 4),
  ('typed.example.com', 'ssh', 2, 0);
