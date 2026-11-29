-- Data added on top of seed_v4.sql for the schema v5 snapshot: a database that ran v4, was
-- migrated with 0005, then stored one flow and one metric sample with the recording computer in
-- `machine`. Rows from before v5 keep NULL. Same placeholders as seed_v1.sql.

INSERT INTO schema_migrations (version, applied_at) VALUES (5, :TS(1700400000000));

INSERT INTO events (id, ts, kind, module, host, schema_version, payload, machine) VALUES
  (8, :TS(1700400001000), 'flow', NULL, 'api.example.com', 5,
     '{"pid":200,"process_path":"/usr/bin/curl","proto":"tcp","src":"10.0.0.2:50010","dst_ip":"192.0.2.10","dst_port":443,"hostname":"api.example.com","ech":false,"notes":{},"security":"tls","bytes_out":512,"kind":"new_flow"}',
     'laptop.example.com');

INSERT INTO metrics (id, ts, module, name, labels, value, machine) VALUES
  (2, :TS(1700400060000), 'url', 'url.requests', '{}', 2, 'laptop.example.com');
