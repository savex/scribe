# scribe readiness by module

*2026-12-30: phases 0–15 and 17 (full URLs inside TLS) are done, phase 16 (user interfaces) is ~97%; the overall
state and what is left are in [plan.md](plan.md#next-steps). The text and coverage figures below are from
the end of phase 11; the module table is newer where a row carries a date.*

As of the end of **phase 11** (2026-11-24, commits `2f6cf0e`…`7a84611` plus the docs commit), **milestone M1
is complete**: alerts leave `scribed` through its log and signed HTTPS webhooks, and reach the desktop through
the `scribe notify` agent in the user's session; threat lists download with integrity checks and keep their
last good copy; secrets can live in the macOS keychain, Windows DPAPI or the Linux Secret Service. Capture
runs on the pcap sensor everywhere (phase 6), with each connection's process from the OS socket table
(option P, 2026-11-24); the native sensors for Linux (7B) and Windows (8A) remain, and macOS stays on
the socket table (option 9B). Product code coverage is 89.7%.

**How this was measured**
- **Completion** is an estimate against each module's scope in [plan.md](plan.md).
- **Coverage** is line coverage from `cargo test --workspace --all-features` alone, measured with LLVM
  source-based coverage (rustup `llvm-tools`) on macOS, all rows re-measured after phase 11. 504 tests
  passed and 4 were skipped (Postgres
  conformance needs a database; sensor conformance needs privileges).
- Unit tests written inside source files (`#[cfg(test)]` modules) count as covered lines, which raises
  the percentages of `core`, `daemon` and `cli` somewhat. `crates/daemon/src/config/tests.rs` and
  `tests/` folders are excluded.
- Linux- and Windows-only code (memory lookup, journald) is compile-checked from macOS but only runs in CI.

## Phase 11 delivered (one commit per step)

| Step | Commit | Result |
|---|---|---|
| 1. Dispatcher and log | `2f6cf0e` | `scribe-alerts`: a thread, a queue of 256 and a per-minute rate limit per output, one summary of held-back alerts per minute; `LogOutput`; `[alerts] log`, `max_per_minute`, live on reload |
| 2. Desktop notifications | `1c5609b` | `scribe notify` agent (rate limit, `--min-score`, waits for scribed, shows missed alerts after a reconnect), login files for systemd, launchd and Windows in the release archives; `scribe alerts --watch` |
| 3. Webhooks | `68573eb` | `[[alerts.webhooks]]`: JSON signed in `X-Scribe-Signature`, retries on network errors, 429 and 5xx; `scribe-net` (https only except loopback, OS trust store or pin, same-origin redirects, timeouts, size cap) |
| 4. OS secret stores | `7250cb8` | `keychain:`, `dpapi:`, `secret-service:` in `scribe-secrets`; `store()`; `scribed --set-secret [--generate]` |
| 5. Threat-list downloads | `7a84611` | Background refresh, `sha256` pin, minisign signature, `max_entries`, last good copy in `data_dir` |
| 6. Docs | this commit | Plan, status, readme, specs, conventions, test list; coverage re-measured |

The Linux container suite (`scripts/build/linux.sh check`) passed after step 5: 505 tests, D-Bus
notification and Secret Service code included. Tests per tag: 16 smoke, 430 functional, 31 integration,
30 scenario.

## Phase 10 delivered (one commit per step)

| Step | Commit | Result |
|---|---|---|
| 1. API crate | `920c906` | `proto/scribe/v1/api.proto` built with `protox` (no `protoc`), Unix socket transport, caller identity, access policy, limits |
| 2. Read calls | `cde939e` | `scribed` serves status (critical metrics), health and `grpc.health.v1`, hosts, alerts and their stream, baseline, export, modules; `[api]` config |
| 3. Control calls | `5ceb506` | Mode, baseline edits (`remove_from_baseline`), acknowledgements, reset / reload, hibernate, wakeup; audit events for every call and refusal |
| 4. CLI | `016d47b` | Every `scribe` command over the API, `--json`, `--watch`, aliases, exit codes, `--socket` / `SCRIBE_SOCKET` |
| 5a. Alert state, audit | `159623f` | Acknowledgements and dedupe restored at start (`alert_states`); `scribe audit verify` |
| 5b. Hourly buckets | `4b78d76` | Schema v4 `host_hours`, `[storage.hours] keep`, `scribe hosts --hourly`; snapshots v4 |
| 6a. Named pipe | `cdb1144` | Windows transport: access list, first instance, token identity, server check; `scribe_api::transport` |
| 6b. Module services | `985bf24` | `RecordReader`, the URL module's `Url` service, `scribe url list`, *module … is not enabled* |
| 7. Mocks and docs | this commit | `MockApiServer`, `scribe-mock-api`, UI mocks in the protocol's JSON with a smoke check, CLI scenario tests; docs |

## Phase 6 delivered (one commit per step)

| Step | Commit | Result |
|---|---|---|
| 0. Build scripts | `5fc08d0` | `scripts/build/` for macOS (Terminal, Xcode), Linux (container or native) and Windows |
| 1. Decoder | `f42a76b` | Link layers, IPv4 / IPv6, TCP / UDP; pcap file reader; SMK-13 |
| 2. Flow tracker | `fc1b908` | First bytes, later requests, QUIC follow-ups, DNS responses, closes with bytes; replay; FUN-SN01 |
| 3. Live capture | `bb0490e` | libpcap / Npcap at run time, non-blocking reads, device choice, native → pcap fallback |
| 4. Conformance | `b9a61ae` | Stop / start case; pcap suite passes live on Linux; INT-09 through the pipeline |
| 5. Docs | this commit | Spec 8.4.1, skill, plan, status, test list, readme |

## Phase 5 delivered (one commit per step)

| Step | Commit | Result |
|---|---|---|
| 1. Pipeline core | `39796b2` | `Pipeline::process`: DNS answers, enrichment, QUIC holding, modules, policy → writes; runtime counters |
| 2. Schema v3 | `a5b5fb8` | Per process + host counters, sticky `unresolved` flag; SQLite and Postgres migrations, snapshots, conformance |
| 3. `serve()` | `45175fc` | Sensor thread → bounded queue → pipeline → storage; alerts logged; scenario runner on the real pipeline |
| 4. Run states | `5102dc0` | Hibernate (capped, alerted, audited), wakeup, reset, status; `Command`s for the API; all 19 scenarios pass |
| 5. Config reload | `877accb` | SIGHUP and `Command::Reload`: live keys applied, restart keys reported, broken files refused |
| 6. Security | `a35b813` | Audit and alert chain (`seq`, `prev_hmac`), start / stop / unclean-stop audits, StrictModes |
| 7. Services | `173e2bf` | systemd `Type=notify` and unit, launchd plist, Windows service, `[daemon] user` privilege drop |
| 8. Tests and docs | this commit | Restart, module-state and profile integration tests; spec, skill, plan, status, test list, readme |

## Phase 4 delivered (one commit per step)

| Step | Commit | Result |
|---|---|---|
| 1. Signals | `9c36205` | `scribe-policy`: raw IP, TLD, Shannon entropy, usual ports; threat lists in three formats with CIDR |
| 2. Engine | `7646b71` | `Policy::decide`: mode table, scoring, reason order, learn timer, dedupe from the last alert, acknowledgement, notes on alerts |
| 3. Config | `34eadd8` | Module signal scores in `[policy.scores]` with line numbers; `scribed` builds the policy and loads threat list files |
| 4. Scenarios | `ef17bee` | Scenario runner, one test per file: 16 pass, 3 wait for phase 5 |
| 5. Docs | `424ce91` | Bad scenario files refused with their line (SCN-26); spec, skill, plan, status, test list, test approach, readme |

## Phase 3 delivered (one commit per step)

| Step | Commit | Result |
|---|---|---|
| 1. TLS ClientHello | `5a2ce1b` | SNI (checked, lower case), ALPN, ECH, TLS 1.3 offer; hellos split across records; never panics |
| 2. HTTP and URL privacy | `f204aa7` | Request heads and `Host` (origin, proxy, CONNECT forms) in `enrich`; URL parser and the specs 12.2 rules in `module-url` |
| 3. DNS | `2998eaa` | Response parser (compression with a jump limit, A / AAAA / CNAME) and an IP-to-name cache on `Clock` |
| 4. Enricher | `a3e0840` | Name order SNI > `Host` > sensor name > DNS cache, security, ECH flag; DNS integration test |
| 5. Secrets and URL hash | `b498a56` | `scribe-secrets` (`file:` with owner and mode checks, race-safe key creation; OS stores parsed, in phase 11); `query = "hash"` with HMAC-SHA256; `ModuleContext::data_dir` |
| 6. QUIC | `c11fc71` | Initial decryption with `ring` (v1, v2), CRYPTO reassembly across packets; RFC 9001 / 9369 sample packets; 2 new fixtures |
| 7. Fuzzing | `568ccb9` | `dns_message` and `quic_initial` targets with seeds; seeds tested against the parsers |
| 8. Docs | this commit | Every fixture end to end (INT-18), UDP classification; spec, skill, plan, status, test list, test approach, diagram, changelog |

## Phase 2 delivered (one commit per step)

| Step | Commit | Result |
|---|---|---|
| 1. Retention call | `6122243` | `EventSink::delete_before`; SQLite and doubles; conformance case |
| 2. SQLite worker | `d8e4447` | A worker thread per database; `Reply` futures work on any executor |
| 3. Writer tasks | `d04aa80` | `Storage`: writer per sink, batching by size and time, non-blocking `publish`, retention, counters, shutdown |
| 4. Spool | `fa298ce` | On-disk spool, ordered replay with back-off, shared size and free-disk limits, replay after restart |
| 5. Outage buffer | `59ae1da` | `BufferedState`: ordered buffer within limits, replay, links by name, `Data` errors not buffered |
| 6. Cache and health | `3dbfade` | LRU host cache and baseline cache; `Storage::health` |
| 7. Missing tests | `d24cfef` | In-memory SQLite suites, counter property test, concurrent writers, running-storage integration test |
| 8. Docs | this commit | Spec 0.10 (10.5), skill, plan, status, test list, test approach, changelog |

## Phase 1 delivered (one commit per step)

| Step | Commit | Result |
|---|---|---|
| 1. Row codec | `22d009f` | `scribe_storage_api::codec`: one row layout (kind, module, host, schema, JSON payload) for SQLite and Postgres; schema 1 flows readable |
| 2. Connection, migrations | `9baf087` | `rusqlite` 0.43 bundled; WAL; migration runner with `schema_migrations` / `user_version`; newer schemas refused; health |
| 3. State store | `8f4d1a5` | Delta upserts, min / max seen times, sticky flags, IP links, baselines, alert and module state; state conformance passes |
| 4. Event sink | `29a5b88` | Transactional batches, `events` + `metrics`, merged time-ordered queries with totals; sink conformance passes; manager end to end |
| 5. Docs | this commit | Spec 0.9 (10.4 SQLite backend), skill, plan (98–123 days left), status, test approach, readme |

## Phase 0b delivered (one commit per step)

| Step | Commit | Result |
|---|---|---|
| 1. Module API | `a030cbb` | `scribe-module-api`: `Module`, `Manifest` checks, `FlowHook`, `Source`, `Emitter`, `ConfigDoc` (module config errors keep their line); notes, records and metric samples in `core` |
| 2. Flow events without URLs | `60026ad` | `FlowEvent.notes` replaces `url`, `FlowKind::Payload` replaces `Request`; sensors send `Observation`s with up to 4 KiB of client bytes; fixtures regenerated |
| 3. Storage interface | `1b93348` | `EventKind::Metric` / `Module`, `StoredEvent::Metric` / `Module`, module state in `StateStore`; conformance and routing tests |
| 4. Schema v2 | `3273dbc` | Migration `0002_modules.sql` (SQLite, Postgres), snapshots `v2.db` / `v2_seed.sql`; v1 snapshot unchanged |
| 5. Module conformance | `99019a5` | `scribe-module-conformance`; test modules for hooks and sources; 7 injected faults caught |
| 6. URL module | `96ba5d3` | `scribe-module-url`: manifest, `[modules.url] query`, deprecated `privacy.url_query` honoured, hook and counters; parser stub and fuzz target moved here |
| 7. Config | `d14435b` | `[modules]` with per-module sections checked by the module; sink events accept module kinds; deprecation warning; `--check-config` shows module settings |
| 8. Daemon | `24d948a` | `ModuleHost`: hook budget, panic isolation, source schedules, pause / resume / reconfigure / stop, bounded output queue to storage |
| 9. Docs and CI | this commit | Spec 0.8 (7.4.9 lists five refinements), skill §9b, `CLAUDE.md` module rule, readme, test approach, plan, status; release smoke test checks the URL module |

## Phase 0 delivered (one commit per step)

| Step | Commit | Result |
|---|---|---|
| Changelog | `5e521e9` | [changelog.md](../changelog.md), Keep a Changelog format; `CLAUDE.md` requires an entry per relevant commit |
| 1. Dependencies, error types | `f8862ff` | Workspace dependencies for Rust 1.89; `StorageError` / `SensorError` on `thiserror` |
| 2. Units | `96c046e` | Durations, sizes and percentages with clear errors and property tests |
| 3. Platform | `ced1cfa` | Default paths per OS, total RAM, volume size |
| 4. Config | `534f254` | Full v1 model, errors with line and column, cross-field checks, resolution, `config/scribe.toml` = defaults |
| 5. Logging | `74976d2` | Level / `SCRIBE_LOG`, text / JSON, daily or size rotation, journald / unified logging, stderr fallback |
| 6. Daemon | `adb5b75` | `--config`, `--check-config`, `--version`; startup summary; Ctrl-C / SIGTERM shutdown; exit codes 0 / 1 / 2 |
| 7. CLI | `6b36d08` | All commands on `clap`; `version` works, others report "not implemented yet" |
| 8. Storage manager tests | `dcb99ea` | Registry and routing tests |
| 9. Docs and CI | this commit | Release workflow also checks `scribed --version` and the shipped config; readme, spec, skill, plan, status |

**Also fixed:** `specs.md` §9.2 *Environment variables* and §9.3 *Build options* had been deleted by an
earlier edit (`111411c`); they are restored.

## Phase 16 step 3: manual macOS checklist (elevation)

Hosted runners have no GUI session to answer the Authorization Services prompt, so this is checked
by hand on a Mac with the `.pkg` (or `scripts/install/macos.sh`) installed, as a user in `scribe`
but not in `scribe-admin` (`dseditgroup -o checkmember -m "$USER" scribe-admin` says no), from a
Terminal in the console session.

**Run 2026-12-22** on an Apple silicon Mac (Darwin 27.3.0, `.pkg` `0.4.0-rc.1+25.g59fa30c`, unsigned): steps
1–10 pass; step 11 is still to do (the install is kept for the desktop app checks). `_scribe` accepts
the external form (step 5). Step 6: Hibernate 17 s and Wakeup 4 min 16 s after the password were
accepted; in one `scribe tui` a change 19 min after the password showed the dialog again. Steps 2–4,
the dialogs and the SSH messages are as the tester reported them; the calls, callers and times are from
the log and the audit records (`scribe audit verify`: chain intact).

1. `security authorizationdb read io.github.savex.scribe.control` shows `class user`, `group admin`,
   `timeout 300`.
2. `scribe tui`: the Keys page (`?`) says control works *after an administrator's password
   (authorization)*.
3. `m` (mode), wait for the countdown: the status bar says *asking for an administrator's
   password…* and the system dialog appears; the summary keeps refreshing behind it.
4. Cancel the dialog: *mode: not done: the password prompt was dismissed*; the controls stay usable.
5. `m` again, enter an administrator's name and password: *mode: caution → alert (SetMode,
   audited)*. This also checks that scribed, running as `_scribe`, accepts the external form; if it
   doesn't, the message ends in *the authorization sent is not a valid one* (record it in
   [security-review.md](security-review.md), *Not unprivileged-checkable on macOS*).
6. Within 5 minutes, `h` (hibernate): no dialog, it applies. After 5 minutes the dialog comes back.
7. `sudo grep -h 'control call' /var/log/scribe/*`: the calls name the user with
   `elevated=authorization` (the audit records say the same).
8. Over SSH to the same Mac (`ssh localhost`), `scribe tui`: the Keys page says control is read only
   (*no GUI session for the password prompt (SSH?): use sudo or join the scribe-admin group*), and
   `m` is refused up front with that reason.
9. As a member of `scribe-admin` (or with `sudo scribe tui`): no dialog at any step, and no
   `elevated=` in the log.
10. `cargo nextest run -p scribe-daemon --test functional --run-ignored only -E 'test(made_up)'`:
    passes without any dialog (securityd refuses a made-up external form; about 5 s).
11. `sudo /usr/local/share/scribe/uninstall.sh uninstall` (removes everything, history too;
    `--keep-data` keeps it): the right is gone
    (`security authorizationdb read io.github.savex.scribe.control` fails).

## Product modules

| Module | Plan phase | Completion | What exists | What's missing | Test coverage |
|---|---|---|---|---|---|
| `core` | 0, 0b | **~95%** | Flow event with module notes, `Observation` (incl. `DnsResponse`), modes, sensor interface, clock, alert with notes, module data types, `VERSION`, units, platform defaults | Grows as later phases need shared types | **97%** (457/473) |
| `module-api` | 0b, 10 | **~98%** | `Module`, `Manifest` checks, `FlowHook`, `Source`, `Emitter`, `ModuleContext` (with `data_dir`), `ConfigDoc`, `Signal`, `Reload`, `RecordReader` for module API services | `ProbeHost` (native sensors) | **98%** (156/160) |
| `module-url` | 0b, 3, 10 | **100%** | Manifest, `[modules.url] query` and `hash_key`, request parser, all five `query` modes, flow hook, request counters kept across restarts; `Url` API service and `scribe url list` | — | **94%** (303/321) |
| `storage-api` | 0b, 1–2, 5, 10 | **100%** | Interfaces with module data, schema version 4 (process counters, `unresolved`, hourly buckets), alert notes and port, chain links, row codec, `delete_before`, `remove_from_baseline`, `alert_states` | — | **85%** (326/382) |
| `storage-manager` | 2 | **100%** | Registry, writer task per sink, batching, retention, spool and replay, outage buffer, host cache, health | Live limit changes on reload (later) | **94%** (1100/1172) |
| `storage-sqlite` | 1, 2, 5, 10 | **100%** | Migrations 1–4, every state store and event sink method incl. process counters and hourly buckets, worker thread, health; passes both suites | — | **94%** (763/815) |
| `storage-postgres` | 12 | **Done** (2026-11-29, Tests run `46300885280`) | State store per computer (schema v6, v7 with hours per program, v8 with muted alerts: `machine` in every state table, `scribe_state` role with row-level security, 2026-11-29; passes the state conformance suite against Postgres 16, local container). Event sink: TLS forced off this machine with the certificate checked (`sslmode` verify-full / verify-ca, `ca`, client certificates, 2026-11-29; handshakes tested against a stand-in server), insert-only accounts with row-level security (`packaging/postgres/roles.sql`, 2026-11-29), heartbeats (`scribe-module-heartbeat`, 2026-11-29), a sink away at start no longer stops scribed, `credentials`, `schema`, each row's `machine` (schema v5, 2026-11-29), migrations under an advisory lock, one-statement batches, retention, queries, health; passes the sink conformance suite and INT-15 against Postgres 16 (both suites, INT-15 and the v6 snapshot in the Tests workflow's Postgres job, run `46300885280`) | — | measured after the next coverage run |
| `enrich` | 3 | **100%** | `Enricher`; TLS ClientHello, HTTP heads, DNS answers and cache (clearable), QUIC Initial decryption and reassembly | — | **95%** (609/638) |
| `secrets` | 3, 11 | **~95%** | `file:` references with owner / mode checks and key generation; macOS keychain, Windows DPAPI, Linux Secret Service; `store` and `scribed --set-secret` | Windows ACL checks (phase 13); keychain and Secret Service round trips not run in CI | **80%** (218/272) |
| `policy` | 4, 10 | **100%** | Signals, threat lists, `Policy::decide`; reload setters, learn countdown pause; alert state restored at start | — | **98%** (485/494) |
| `daemon` (`scribed`) | 0, 0b, 5, 6, 10, 11 | **~95%** | Pipeline, run states, reload, audit chain, services; platform sensor with the pcap fallback; the local API (read and control calls, access checks and audit, `grpc.health.v1`, module services), alert state restored at start, hourly buckets pruned; alert outputs and webhooks from `[alerts]`, threat-list downloads, `--set-secret` | Native sensors (phases 7–9) | **90%** (3747/4150) |
| Process attribution (`crates/process`) | P | **100%** | Socket tables on Linux, macOS, Windows; `Resolver`; `Attributed` wrapper on the pcap sensor; `[sensor] process_lookup` | Connections shorter than a lookup keep no process (native sensors, phases 7–9) | measured after the next coverage run |
| `sensor-pcap` | 6 | **100%** | Decoder, flow tracker, pcap replay, live capture (libpcap / Npcap at run time), device choice; conformance passes live on Linux | — | **82%** (676/827; live capture runs as root, measured in the container suite, not here) |
| `sensor-linux` (eBPF) | 7 | **100%** | Record layout and join (tested on every system); eBPF programs (`fentry/tcp_connect`, `fexit/udp_sendmsg`, socket filter), loader, `EbpfSensor`; executable path from the kernel (record v2); privilege split: as `[daemon] user` one thread keeps `CAP_BPF` / `CAP_PERFMON` / `CAP_NET_RAW` and restarts capture after hibernation (checked in the container: `scribed` as `nobody`, wake-up re-attaches, another user's process gets its path); passes sensor conformance and runs in `scribed` in the Linux build container (kernel 6.18 arm64); Sensor tests green on the Ubuntu x86_64 runner (runs `45658825832`, `45681534506` with the privilege split) | Kernel matrix green: 5.8, 5.15, 6.1, 6.18 on x86_64 (job `kernels`, virtme-ng, run `45712541202`); arm64 only in the build container (6.18) | record / owners / join measurable on macOS; the loader is not |
| `sensor-windows` (ETW) | 8 | **100%** | Step 3 (Sensor tests runs `45730673139` and `45737042676` green on Windows: a standard user in the `scribe` group reads the status, 8 of 8 new flows attributed, 140 paths from the rundown; the installed service as `NT SERVICE\scribed` captures with ETW, `scribe` reaches it, `curl.exe` by another account gets its path): process paths from Kernel-Process (no rights over other processes), the service as `NT SERVICE\scribed` (installer, pipe client, CI step `windows-service-check.ps1`). Step 2 (Sensor tests run `45722367989`: `etw_sensor_conforms` green on the Windows runner, ETW alone; Tests run `45722363836` green): the real-time ETW session through `windows-sys` and `EtwSensor` (Npcap packets when it loads, ETW alone otherwise; the daemon's primary sensor on Windows with pcap as fallback), conformance test `etw_sensor_conforms`. Step 1 (Tests run `45719108985` green): Kernel-Network (12 / 28 / 42 / 58) and DNS-Client (3008) events parsed field by field, DNS answers passed on as DNS messages, flows from ETW alone (no Npcap); the join with packets shared with Linux (`scribe_process::join`); synthetic samples (FUN-SN03), all tested on every system | The Npcap mode, unchecked (deferred 2026-11-26: hosted runners have no Npcap, the free edition does not install silently) | event layouts and join measurable on macOS; the session is not |
| `module-kperf` | 15 | **100%** | Steps 1–13, 3a and 4b (2026-12-15/17); the manual PMU check and the root load run on Linux done 2026-12-18 (bare-metal i9-14900KF, kernel 6.8: `pmu yes` on the hybrid PMU, IPC and miss ratios plausible and moving under load; the multiplexing check found each interval scaled by the cumulative factor, which pulled the ratios towards the history: IPC 12 % and the cache-miss ratio 86 % low while another program held counters; fixed in `sensor-linux::perf::Scaled`, within 1 % and 5 % after; `--kperf` with every section as root costs ~0.4 points at 50/s, 1.8 % of one core, kperf spec 11 and load-test.md). Step 13: section 9's tests: the replayed scenario `kperf_three_hosts` (generated capture with per-frame times, three hosts, a slow handshake after a retried SYN, injected retransmits; SCN-28), the smoke test of the real scribed with kperf through `scribe kperf live --json` (SMK-17, Unix), and `scribe-load --kperf <sections>` (INT-21b). Step 12: macOS TCP counters through the root helper (`tcp_stats` probe, `Privilege::RootCounters`), so scribed as `_scribe` logs them again. Step 11: the summary (`scribe kperf summary`, the `summary` live view, `summary = "log"` for demand sections); its TUI and desktop pages wait for phase 16. Step 10: Linux kernel probes for `syscalls`, `fs`, `tracepoints` and more of `sched` and `disk` (system calls, opens, execs, forks, signals, I/O time and size buckets, tracepoint counts). Step 9: sections `cpu`, `mem`, `disk` from OS tables on all three systems (CPU %, faults, swap, available, per-disk I/O), PMU stall ratios. Step 8: timed captures (`scribe kperf capture`, `captures`, `metrics show --capture`; API `StartCapture` / `StopCapture` / `ListCaptures`), stored with `capture=<id>` and a summary sample. Step 7: live view, `scribe kperf live` over the generic `WatchModule` stream (`Module::live`), probes opened for viewers on demand and closed 10 s after the last. Step 4b: `perf` and `skb_drop` probes, IPC / miss ratios with a PMU, drops by reason, scribed's own cost (`getrusage`); per-cgroup counters (`perf_cgroups`). Step 6: `Module::conditions`, the five health checks with hysteresis in `scribe daemon health` / `status` / `kperf status`, `[modules.kperf.health]`. Step 5: metric query in the storage API (SQLite, Postgres), API `QueryMetrics` / `ListMetricSeries`, `scribe metrics list|show`, `scribe kperf status` (`Module::details`), `scribe hosts --quality`, kperf docs with row tables, `--check-config` retention warning. Step 4: `ProbeHost` for modules declaring `Privilege::Bpf`; fixed eBPF probes `runqlat` and `tcp_retransmit` (`kperf.bpf.c`) loaded on a keeper-started thread and read through `mmap`; `kperf.runq_latency_us` with `sched = "log"`; Linux retransmits from probe events (green on the kernel matrix 5.8–6.18, Sensor tests `49671527709`; the macOS `tcpstat` root helper came in step 12). Step 3: `kperf.srtt_ms` and `kperf.retrans` per host from `sock_diag` (Linux), `kperf.retrans` from Kernel-Network retransmit events (Windows, `FlowHook::on_retransmit`; green on the Windows runner 2026-12-15). Step 3a: Kernel-Network data retransmits are id 14, SYN retries 16 (two Sensor tests runs). Step 2: `kperf.connect_rtt_ms` per host and `kperf.dns_ms` per resolver (count, p50, p90, max; `top_hosts` cap with `(other)`) from handshake and DNS times the flow tracker now measures (`Observation::handshake`, `dns_rtt`; `FlowHook::on_dns`). Step 1: system counters from `/proc` (Linux), `sysctl` (macOS), IP Helper and PDH (Windows) as rates per interval; sections `net` / `sched` with `off` / `demand` / `log`; feature `kperf`, not built by default. macOS 27 hides TCP statistics from non-root users (read as none, not zero) | — | — |
| macOS sensor (option 9B) | 9 | **100%** | pcap sensor with `libproc` attribution (option P); hit rate in `scribe daemon status` and health (`attribution_low`); 50 ms scan budget with back-off; load checks (one real read with 400 own connections: 4.7 ms, unprivileged); privilege split (phase 14, 2026-12-15): scribed as `_scribe`, a root helper opens the BPF device read-only and reads the table, root conformance passed on a Mac and in Sensors run `49617998961` (install and pkg checks too) ; programs from packets (2026-12-24): `pktap` through the root helper, after only 36 % of new flows on a Mac got a program (short DNS lookups, Network framework connections) | The Network Extension (option 9A) is a later option, not planned. A root scan of every process is not measured | — |
| Local API (`crates/api`) and `cli` | 10, 11 | **100%** | gRPC protocol (no `protoc` needed), Unix socket and Windows named pipe with caller identity, access policy, limits; every `scribe` command incl. `scribe daemon …`, `scribe modules`, `scribe audit verify`, `scribe url list`, `scribe alerts --watch`, `scribe notify`, `--json`, `--watch` | — | **94%** (261/279) `api`, **85%** (910/1075) `cli`; the named pipe runs only on the Windows CI runner |
| `module-tlsproxy` | 17 | **100%** | Local HTTPS proxy with its own authority, request watcher, `scribe tlsproxy list` / `ca`, process lookup for modules (2026-12-29); checked by hand with `curl` on macOS | HTTP/2 to decrypted hosts, if ever needed | not measured |
| Alert outputs (`crates/alerts`) | 11 | **100%** | Dispatcher (queue and rate limit per output), log, signed webhook; desktop notifications through `scribe notify` | — | **96%** (288/300) |
| Outgoing HTTPS (`crates/net`) | 11 | **100%** | HTTP/1.1 client on rustls: https only except loopback, OS trust store or pin, same-origin redirects, timeouts, size cap; webhook signature | Proxies (not planned) | **90%** (482/534) |
| `ui-core` (`scribe-ui-core`) | 16 | **~90%** of step 1 | Shared crate for `scribe tui` and the desktop app (2026-12-17): connection with back-off and version check, polling and the alert stream, host pages, view models for every page, switch countdowns, actions with up-front refusals; API `ListProcesses`, `GetConfig`, `ListHosts` sort / filter / process (storage conformance case `list_hosts_sorts_and_filters`); CLI `programs`, `hosts --sort/--only/--process`, `daemon config` ; elevation (step 3, 2026-12-17): `Access::Elevate` (polkit on Linux, Authorization Services on macOS), Windows access from the token, "asking…" messages, actions in their own task, refusals that may go another way keep the controls; live view tier A (step 5b, 2026-12-20): module `live` (per-row readings, rates, trends, active only, sort order and reverse), limits as `Severity`, marks with one confirmation; tier B (step 5c, 2026-12-20): module `group` (hosts folded by registrable domain with `psl`), program trees from `ListHosts(process)`; step 6 (2026-12-20): module `kperf` (the page's live view per section over `WatchModule`, captures, `c` capture, `o` refused with the config line), column sets (`v`: traffic / security / quality, quality from kperf's stored times through `QueryMetrics`) | Meters the API doesn't report yet (queues, scribed's CPU / memory), host addresses, `SetModuleConfig` | not measured yet |
| UI: `scribe tui` | 16 | **~90%** | `crates/cli/src/tui` (2026-12-17): every page of `scribe-ui-core` drawn with ratatui as in the mockup, keys, mouse, countdowns, search, host details, `NO_COLOR`, `--ascii`, small terminals, terminal restored on exit / panic / signals, view switches in `tui.toml`; expected screens for every mock scenario in `testdata/ui/tui/` ; control after an administrator's password (step 3: polkit / Authorization Services, `pkttyagent` hint, elevated terminal on Windows); live view (step 5b, 2026-12-20): `d` rates, `x` active only, `F` follow, `<` `>` `r` sort with the arrow in the header, items past a limit coloured (underlined / bold without colour), trend column and summary sparkline, Space / `U` marks with one confirmation; step 5c: `→` / `←` a program's hosts in place, `g` hosts by domain; step 6: the kperf page (sections beside their live view, captures) and the `v` column sets | Other module pages' own lists (url, encdns, heartbeat); the summary's meters (API); the macOS prompt checked by hand only (checklist below) | not measured yet |
| UI: desktop (Tauri) | 16 | **~97%** | Step 8 (code 2026-12-21): packages (`scribe-desktop` `.deb` / `.rpm` with a desktop entry that registers `scribe://`; `Scribe.app` as an optional choice in the `.pkg`, selected by default; the MSI feature `Desktop`, off by default, with the `scribe://` handler and a WebView2 check), built and attested by the Release workflow as `scribe-desktop-<version>-<target>` archives, packaged and signed by `sign-local.sh` (checked locally with `--test-keys` 2026-12-21), checked by the dry run (Release dry run `50854076543` green 2026-12-21) and Release check (`desktop-package-check.sh`, `pkg-check.sh --desktop`); user docs `docs/tui.md`, `docs/desktop.md`, `docs/check-a-download.md`. Step 5 (code 2026-12-19): Overview (figures, all-hosts connections per hour, busiest hosts, latest alerts, daemon card), host drawer, module pages, Settings (read-only config, mode, hibernate, resets with a second click, export, start at login, About), tray icon by state and popover, `scribe://alert` / `host` links (single instance, strict parsing, `scribe notify` adds the link and opens it on Linux), navigation guard, Windows `runas` through `scribe.exe`; ten view-model fixtures, Vitest pages. Step 4 skeleton (2026-12-18): command layer `crates/ui-desktop` (keys, clicks and rows in, `scribe-ui-core` screens out, screens pushed by a pump; view switches in `view.json`), Tauri 2 shell `ui/src-tauri/` (its own workspace, minimum Rust 1.94; only its own commands and the `screen` event allowed, dialog opened by the app, strict CSP), Svelte 5 front end with the mockup's navigation (Modules section), summary, banners, lists, Keys page, status bar with countdown meters, key line; light / dark from the system; view-model fixture from `scribe-ui-core`; built and linted by the UI tests workflow; checked by hand on macOS against `scribe-mock-api` | macOS hand checks done 2026-12-22 on the installed `.pkg` (tray right-click menu, start at login by `launchctl bootstrap`, program trees and domain groups; pages, links, tray icon and popover 2026-12-19), a real login still to be looked at; Windows hand checks done 2026-12-25 (ui-spec step 8), Linux by hand; notification clicks on macOS / Windows; live view (tiers A and B, steps 5b / 5c, code done 2026-12-20: the same keys as the TUI, header clicks sort, confirmation buttons in the status bar, ▸ / ▾ open program trees and domains, six new fixtures); kperf page and column sets (step 6, code done 2026-12-20, not checked by hand yet); Playwright flows and screenshots, the `tauri-driver` smoke test and `cargo deny` / `npm audit` (step 7, code done 2026-12-20; UI tests run `50837390638` green on Linux and Windows 2026-12-21, Linux screenshots committed); packages (step 8): the MSI with the feature built on the Windows PC 2026-12-21 and its tables checked (not installed); the MSI with the app installed, upgraded and modified by hand 2026-12-25; the Linux packages on a real desktop and a release signed with the real keys not run yet; light mode not looked at by hand | n/a (Rust functional tests and Vitest; the app itself by hand) |
| Packaging | 13 | **Done** (2026-12-19) | Release archives with checksums, signed with minisign plus build-provenance attestations (Release job; key `AE1E21F523BB4022` in `packaging/minisign.pub`; signed with it in dry run `45930941832`), a hardened systemd unit (green in Sensor tests run `45927716545`: eBPF capture and a curl attributed under it, `systemd-analyze security` 3.8), service files (systemd unit, launchd plist, Windows install script) and `scribe notify` login files; `.deb` / `.rpm` with nfpm (`packaging/linux/nfpm.yaml`, `scripts/build/linux-packages.sh`, in Release; green in Sensor tests run `45920143732`: the .deb installed with systemd, scribed as `scribe`, a group member reads the status, reinstall keeps the config and restarts, purge leaves nothing; the .rpm installed and removed in Fedora 44); MSI with WiX 6 (`packaging/windows/scribe.wxs`, `scripts/build/windows-msi.ps1`, in Release; green in Sensor tests run `45924956173`: install as NT SERVICE\scribed with ETW on the PATH, a second build upgrades keeping `scribe.toml`, uninstall removes service, programs and PATH entry); manual install / uninstall scripts `scripts/install/` (green on Linux, macOS and Windows in Sensor tests run `45751039049`: install, a `scribe` group member reads the status, upgrade keeps the config, `--purge` leaves nothing); release smoke test (now also a Postgres sink config: releases build with `postgres`); the universal macOS `.pkg`, signed with Developer ID and notarized in Release when the owner's Apple secrets are set (`scripts/build/macos-pkg.sh`; unsigned build inspected locally, 2026-11-29); OpenPGP-signed `.deb` / `.rpm` (signing and `scripts/ci/package-signature-check.sh` checked in a container with a throwaway key, 2026-11-29) ; green in Sensor tests run `46307759734` (the `.pkg` installed, upgraded and removed on macOS) and Release dry run `46307762308` (signed packages checked, `.pkg` installed on the runner) | signing moved to the owner's Mac on 2026-12-19 (`scripts/release/sign-local.sh`; Release ends at a draft, *Release check* checks it; Release dry run `50509796153` green; the owner's keys made and committed 2026-12-19); first signed release `v0.4.0-rc.1` published 2026-12-19 (Release check `50518943168` green); by hand still: the `.deb` on the Linux PC, the MSI on the Windows PC, the `.pkg` on the Mac | n/a |

**Product total:** 10,784 of 12,017 measurable lines covered (**89.7%**); the new code for other systems (DPAPI, Secret Service, D-Bus) is not measurable on macOS.
The coverage targets in the test approach (≥ 80% for `core` and the daemon config) are met.

## Test infrastructure, CI and data

| Module | Completion | What exists | Test coverage |
|---|---|---|---|
| `test-support` | **100%** | Test doubles (with process counters and hourly buckets in `MemoryStore`), packet builders, pcap writer, fixture generator, `MockApiServer` | **90%** (1971/2182) |
| `storage-conformance` | **100%** | Suite every storage backend must pass, with module data, process counters, `unresolved`, hourly buckets, baseline removal and alert-state listing | **99%** (503/509) |
| `sensor-conformance` | **100%** | Suite every sensor must pass, now with stop / start; `names_flows` for sensors that leave naming to enrichment | **34%** (86/252); runs with a real sensor |
| `module-conformance` | **100%** | Suite every module must pass | **85%** (245/289) |
| Test data | **100%** | 16 pcap fixtures (2 QUIC), all checked end to end; RFC 9001 / 9369 sample packets; 19 scenarios (all run), raw sensor samples, v1–v4 database snapshots, 11 UI mock API scenarios checked against the protocol | Checked by the fixture, end-to-end, scenario and snapshot tests |
| Fuzzing | **100%** | 4 targets with seeds (`tls_client_hello`, `dns_message`, `quic_initial`, `http_request`); they compile on stable | 7 clean Fuzz workflow runs in a row (2026-12-14 and 2026-12-19, 4.4 G inputs) |
| Load and soak | **100%** | `scribe-load` and `scripts/soak.sh` (real time or squeezed); NFR-1 – 4 met 2026-12-14; real-time 24 h soak on the Linux PC 2026-12-19/20 met NFR-5: 50/s, 4.32 M flows, none lost, 1.6 % of one core, resident memory +5.1 % and live heap +1 % second to last quarter, open files 19, spool empty ([load-test.md](load-test.md), `workfiles/loadtests/2026-12-19-soak-linux`) | Resident memory steps up about 1.4 MiB every 7–9 h outside the Rust heap (likely SQLite or the allocator); whether it levels off past 24 h is not measured |
| End-to-end scripts | **100% scripted** | Linux, macOS, Windows | Never run (needs installers and CLI commands) |
| CI and versioning | **~90%** | 8 workflows; minimum-version job; release smoke test covers `scribed` and the URL module; Postgres job loads migrations 0001–0006 and their seeds | Tests green on all jobs after phase 12 (run `46300885280`, 2026-11-29, commit `8a701b5`: every Postgres test, incl. the state store); after 8A step 2 (run `45722363836`, commit `0d53717`) and Sensor tests on Windows (run `45722367989`: `etw_sensor_conforms` passed, event layouts and loopback events confirmed; pcap skipped without Npcap); after 8A step 1 (run `45719108985`, 2026-11-25, commit `d60b2fd`: ETW event layouts, DNS answers and ETW-only flows tested on Linux, macOS and Windows; join moved to `scribe-process`), after phase 7 step 4, the privilege split (run `45681530177`, 2026-11-25, commit `e539c3e`), and Sensor tests (run `45681534506`) green on Ubuntu x86_64 (`ebpf_sensor_conforms`, `pcap_sensor_conforms` and `privileges_keeper_restarts_capture_as_a_user` as root) and macOS (pcap), Windows failing only because the runner has no Npcap (known gap); after phase 7 steps 1–3 (run `45658820882`, 2026-11-25, commit `79a513a`: eBPF programs built in CI, MSRV job included) and Sensor tests green on Ubuntu x86_64 (run `45658825832`: `ebpf_sensor_conforms` and `pcap_sensor_conforms` as root); after option 9B was finished (run `45648605321`, 2026-11-25, commit `36d129a`: attribution hit rate, scan budget, live load check on all three systems), after the supply-chain checks and the Postgres sink (run `45533785706`, 2026-11-25, commit `6debbc1`: first `cargo deny` job, sink conformance and INT-15 against Postgres 16), after option P (run `45521781418`, 2026-11-25, commit `23d27b7`) and after phase 11 (run `45452687480`, 2026-11-24, commit `44f0c44`, after Windows test fixes for run `45448523591`); after phase 10 run `45226370809` (460 / 459 / 414 tests; Postgres job loads migrations 1–4); Release run `45322623374` (2026-11-23) published `v0.2.0` for all four targets with `SHA256SUMS`; Sensors, E2E, Fuzz and UI not run yet |

**Overall:** 13,589 of 15,249 measurable lines covered (**89.1%**).

## What this means

- **Phases 0, 0b, 1–11 (7B, 8A, 9B) are done: milestone M1 is complete, M2 is complete (7B, 8A, 9B; the Npcap mode of 8A checked 2026-12-17 on the Windows PC with Npcap 1.10.7: `etw_sensor_with_npcap_conforms` found half the connections without their process and passes after a longer join hold).** Phase 12 (Postgres) is done too (2026-11-29), and phase 15 (the kernel metrics module `kperf`, [kperf-spec.md](kperf-spec.md)) since 2026-12-18. Phase 13 is done (2026-12-19, first signed release `v0.4.0-rc.1`) and phase 14 too (2026-12-20: the real-time 24 h soak on the Linux PC met NFR-5; fuzzing done 2026-12-19 with 7 clean runs in a row; the encrypted DNS detector since 2026-12-14), so milestone M3 is complete. Remaining effort (updated 2026-12-30): 1–2 days ([plan.md, *Next steps*](plan.md#next-steps)), all of it phase 16, the user interfaces (`scribe tui` and the desktop app, with the live-view additions of ui-spec 2.6, draft spec [ui-spec.md](ui-spec.md), choices decided 2026-12-14, TUI first; step 1, `scribe-ui-core` and its API additions, step 2, `scribe tui`, and step 3, elevation for control calls, done 2026-12-17; step 4, the desktop skeleton, done 2026-12-18; step 5, the desktop pages, tray and links, code done 2026-12-19; steps 5b and 5c, live view tiers A and B, step 6, the kperf page and the column sets, and step 7, the UI tests, code done 2026-12-20), with the Linux sensor as option 7B (`libbpf-rs`, C eBPF programs) and macOS on option 9B; option 9A (Network Extension, 13–17 days) stays outside the totals.
- **`scribed` runs end to end with the pcap sensor, is controlled through `scribe` and tells people:** log, signed webhooks and desktop notifications (`scribe notify`), threat lists from files or checked downloads, secrets in the OS key stores.
- **Next steps:**
  1. M1 tagged as `v0.3.0-alpha.2` (2026-11-25, Bump version; Tests green in run `45533785706`). The Network Extension entitlement is needed only if option 9A is picked later.
  2. Option P (process attribution from the OS socket tables) is implemented and green on all three systems (run `45521781418`). Next from
     [plan.md, *Options for the stubbed phases*](plan.md#options-for-the-stubbed-phases): the Postgres event sink (12C), supply-chain
     checks (14) — both done and green in run `45533785706` — then the native sensors for Linux (7B) and Windows (8A). macOS stays on option 9B, finished 2026-11-25 (hit rate in status and health, scan budget, load checks; green in run `45648605321`).
  3. Linux eBPF sensor (7B) done (2026-11-25): sensor conformance and capture after dropping root pass on Linux 5.8, 5.15,
     6.1 and 6.18 (x86_64, Sensor tests run `45712541202`) and in the Linux build container (6.18, arm64); `scribed` runs it as
     `[daemon] user` with only the capture capabilities kept on one thread. Next: the Windows ETW sensor (8A).
- **Not verified here:** the eBPF sensor on kernels outside the matrix (x86_64: 5.8, 5.15, 6.1, 6.18 in run `45712541202`) and on arm64
  kernels other than the build container's 6.18; distribution kernels (the matrix uses Ubuntu mainline builds); the pcap sensor on Windows runners (no Npcap installed); Windows toasts (DPAPI and the `scribe notify` agent over the named pipe passed in run `45452687480`); real desktop notifications on any system (the agent is tested with a fake notifier); keychain and Secret Service round trips (gated: `SCRIBE_TEST_KEYCHAIN=1`, a desktop keyring); the Linux and Windows code paths beyond the Tests workflow, the workflows other than Tests and Release,
  Postgres versions other than 16 (both backends pass against 16 in run `46300885280`), the Windows named pipe outside the Windows runner (its tests passed there in run `45226370809`) and fuzzing beyond 7 Fuzz workflow runs of 30 min per target (`49421848556` and six on 2026-12-19, no crashes).
  Local Linux / Windows compile checks leave out crates with C code (bundled SQLite, `ring`: the daemon, `enrich`,
  `secrets`, `module-url`, test crates); the Tests workflow builds and passes them natively.
