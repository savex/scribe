-- Schema v6: the state store keeps each computer's state apart (`[daemon] machine`), so many
-- computers can share one database as their state store. Every state table gets `machine`, and
-- its keys start with it. Rows from before v6 belong to machine '' (no computer used Postgres as
-- its state store before v6).

ALTER TABLE hosts ADD COLUMN IF NOT EXISTS machine TEXT NOT NULL DEFAULT '';
ALTER TABLE hosts DROP CONSTRAINT IF EXISTS hosts_name_key;
ALTER TABLE hosts DROP CONSTRAINT IF EXISTS hosts_machine_name_key;
ALTER TABLE hosts ADD CONSTRAINT hosts_machine_name_key UNIQUE (machine, name);

ALTER TABLE host_ips ADD COLUMN IF NOT EXISTS machine TEXT NOT NULL DEFAULT '';
UPDATE host_ips i SET machine = h.machine FROM hosts h WHERE h.id = i.host_id;

ALTER TABLE baseline_entries ADD COLUMN IF NOT EXISTS machine TEXT NOT NULL DEFAULT '';
ALTER TABLE baseline_entries DROP CONSTRAINT IF EXISTS baseline_entries_pkey;
ALTER TABLE baseline_entries ADD PRIMARY KEY (machine, profile, host);

ALTER TABLE alert_state ADD COLUMN IF NOT EXISTS machine TEXT NOT NULL DEFAULT '';
ALTER TABLE alert_state DROP CONSTRAINT IF EXISTS alert_state_pkey;
ALTER TABLE alert_state ADD PRIMARY KEY (machine, key);

ALTER TABLE module_state ADD COLUMN IF NOT EXISTS machine TEXT NOT NULL DEFAULT '';
ALTER TABLE module_state DROP CONSTRAINT IF EXISTS module_state_pkey;
ALTER TABLE module_state ADD PRIMARY KEY (machine, module, key);

ALTER TABLE process_hosts ADD COLUMN IF NOT EXISTS machine TEXT NOT NULL DEFAULT '';
ALTER TABLE process_hosts DROP CONSTRAINT IF EXISTS process_hosts_pkey;
ALTER TABLE process_hosts ADD PRIMARY KEY (machine, process, host);
DROP INDEX IF EXISTS process_hosts_host;
CREATE INDEX IF NOT EXISTS process_hosts_machine_host ON process_hosts(machine, host);

ALTER TABLE host_hours ADD COLUMN IF NOT EXISTS machine TEXT NOT NULL DEFAULT '';
ALTER TABLE host_hours DROP CONSTRAINT IF EXISTS host_hours_pkey;
ALTER TABLE host_hours ADD PRIMARY KEY (machine, host, hour);
