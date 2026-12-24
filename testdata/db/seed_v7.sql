-- Data added on top of seed_v6.sql for the schema v7 snapshot: a database that ran v6, was
-- migrated with 0007, then counted two hours for one program. Same placeholders as seed_v1.sql.

INSERT INTO schema_migrations (version, applied_at) VALUES (7, :TS(1700600000000));

INSERT INTO process_hours (process, hour, conn_count, req_count, bytes_out) VALUES
  ('/usr/bin/curl', :TS(1700596800000), 3, 0, 1536),
  ('/usr/bin/curl', :TS(1700600400000), 1, 0, 512);
