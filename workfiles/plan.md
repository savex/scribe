# Implementation plan for scribe

*Last updated 2026-11-29: phase 12 done (Postgres sink and state store, TLS options, insert-only accounts, heartbeats; Tests run `46300885280` green). Before that 2026-11-25: phase 7 (7B) done: kernel matrix green on 5.8, 5.15, 6.1 and 6.18 (Sensor tests run `45712541202`); privilege split done (executable path from the kernel, one thread keeps the capture capabilities); eBPF programs, loader and sensor pass conformance in the Linux build container; option 9B finished (hit rate in status and health, scan budget, load checks), M1 released as `v0.3.0-alpha.2`; option 9B chosen for macOS (9A kept as a later option); option 7B chosen for the Linux sensor; option P, supply-chain checks and the Postgres sink done. Before that 2026-11-24, after phase 11 (commits `2f6cf0e`…`44f0c44`, milestone M1) with options for the phases still stubbed (section *Options for the stubbed phases*); before that after phase 10 (`920c906`…`e78c339`), phase 6 (commits `f42a76b`…`b9a61ae`), phase 5 (commits `39796b2`…`173e2bf`), phase 4 (commits `9c36205`…`ef17bee`), phase 3 (commits `5a2ce1b`…`568ccb9`), phase 2 (commits `6122243`…`d24cfef`), phase 1 (commit `4216ebc`) and a plan review: secrets crate added to phase 3, phase 2 and 4 scope completed, CI risk and pending decisions added. Progress details: [status.md](status.md).
Decisions and config values: [scribe-conventions skill](../.claude/skills/scribe-conventions/SKILL.md).*

**Assumptions**
- One experienced Rust developer.
- "LOC" means Rust source lines without blanks and comments, except where another language is named.
- Tests are counted separately.
- Effort is in person-days of focused work and doesn't include waiting on Apple or code-signing vendors.

## Progress so far

- **Product code:** phases 0, 0b, 1–6, 10 and 11 done (milestone M1); see [status.md](status.md). `scribed` captures with the pcap sensor on every system, enriches flows (SNI, `Host`, DNS, QUIC), runs the URL module and the policy, stores hosts, counters (per process and per hour), baselines, alerts and audit records on SQLite, and is controlled through the local API: every `scribe` command works, including `scribe daemon …`. Alerts reach the log, signed webhooks and desktop notifications (`scribe notify`); threat lists download with integrity checks; secrets can live in the OS key stores. Native sensors for Linux and Windows (phases 7–8; macOS stays on the socket table, option 9B) and installers (13) remain; the Postgres backend (12) is done (2026-11-29). Automated tests cover 91.0% of product code.
- **Test infrastructure (done):** test doubles (including module doubles), packet builders and fixture generator, storage, sensor and module conformance suites, 14 pcap fixtures with expected results, 19 daemon scenarios, draft raw sensor records, v1 and v2 schema snapshots, fuzz targets, UI mock data, end-to-end scripts. This was not a separate phase in the original plan; it front-loads most of the test work of phases 1–6.
- **Design (done):** [specs.md](specs.md) with use cases and requirements, the v1 config draft [config/scribe.toml](../config/scribe.toml) holding every default, and answers to all open questions (paths, scoring, buffers and limits, URL privacy, crate layout, logging, minimum Rust version). Nothing blocks implementation.
- **CI, versioning and tooling:** tag-based versioning, 8 GitHub workflows (Release and Version tracking automatic, the rest manual), VSCodium launch and task configs, conventions skill and `CLAUDE.md`. The same checks run locally before every commit. Tests run #1 (`45074989995`, 2026-11-22) passed on Linux only; run #2 (`45198461612`, 2026-11-23) ran all three systems: Linux and macOS passed, Windows had 9 test-portability failures; run #3 (`45202847881`, 2026-11-23) passed on all three, and run #4 (`45226370809`) after phase 10; after phase 11 run #5 (`45448523591`) failed on 7 Windows-only test assumptions and run #6 (`45452687480`) passed on all three. Release ran once for `v0.2.0` (`45322623374`); the other manual workflows have not run yet (risk 9).

## Phases

| # | Phase | Main work | Prod LOC | Test LOC | Planned (days) | Status | Remaining (days) |
|---|---|---|---|---|---|---|---|
| 0 | **Foundations** | Upgrade Rust; add tokio, serde, toml, tracing, thiserror, clap; config loading; logging; daemon startup and shutdown; first tests for untested crates; CI on Linux, macOS and Windows (Tests green on GitHub on all three since 2026-11-23, latest run `45226370809` after phase 10) | 400 | 50 | 2–3 | **Done** — dependencies, units, platform defaults, config loading and checks, logging, daemon startup and shutdown, CLI on `clap`, first tests for `core`, daemon, CLI and storage manager | 0 |
| 0b | **Module framework** | `crates/module-api` (`Module`, `FlowHook`, `Source`, manifest, context), `ModuleRegistry` in `scribed`, `[modules]` config with per-module sections, flow notes replacing `FlowEvent.url`, module records, metric samples and module state in `storage-api`, schema v2 snapshot and storage conformance cases, `crates/module-conformance`, `crates/module-url` skeleton, `privacy.url_query` → `[modules.url] query` alias (specs 7.4) | 1,100 | 500 | 8–10 | **Done** — module API, flow notes and observations, storage interface and schema v2, module conformance suite, URL module skeleton, `[modules]` config, `ModuleHost` in `scribed` | 0 |
| 1 | **SQLite backend** | rusqlite (bundled), migration runner, every StateStore and EventSink method, JSON payloads, WAL; must pass conformance | 900 | 250 | 4–5 | **Done** — rusqlite 0.43 (bundled), migration runner, every StateStore and EventSink method, shared JSON row codec, both conformance suites, snapshot migrations | 0 |
| 2 | **Storage manager** | Per-sink async writer tasks, batching, LRU cache, in-memory buffer for state-store outages, spool and replay, retention, health checks. Also: a retention call on `EventSink` (interface change, conformance case, SQLite and Postgres), SQLite calls moved off the async runtime (blocking thread or a worker per backend), the stopgap one-second module-output drain in `serve()` replaced by the writer tasks, and the storage tests still missing (`proptest` counter properties, many writers on one host and on one SQLite file, in-memory SQLite) | 950 | 500 | 6.5–7.5 | **Done** — retention call on `EventSink`, SQLite worker thread, writer task per sink (batching, non-blocking publish, retention), spool and replay, state-store outage buffer, host and baseline cache, storage health, the missing storage tests | 0 |
| 3 | **Enrichment** | DNS answer parser and IP-to-host cache, TLS ClientHello SNI, HTTP request and URL parsing with redaction (`[modules.url] query`), QUIC Initial decryption for SNI (`ring` 0.17); parser tests on recorded sample traffic. The HTTP request and URL parser is written in `crates/module-url` as the first module (specs 7.4.6); core enrichment keeps SNI, `Host`, DNS and QUIC. **Secrets crate** (new, needed first here): one interface over the macOS keychain, Windows DPAPI, Linux Secret Service and root-only `file:` references, used for the `hash` mode key and later by phases 11, 12 and 13 | 1,500 | 600 | 9–12 | **Done** — TLS ClientHello (SNI, ALPN, ECH), HTTP request heads, DNS answers and IP-to-name cache, `Enricher` (name order, security, ECH), QUIC v1 / v2 Initial decryption and reassembly, URL parser and all five `query` modes, `scribe-secrets` with `file:` references; 16 fixtures pass end to end; DNS and QUIC fuzz targets. OS secret stores moved to phase 11 | 0 |
| 4 | **Policy engine** | Learn / caution / alert modes, scoring rules (raw IP, unusual port, high-entropy names, new top-level domain, new process, threat list), alert dedupe and rate limits, automatic switch out of learn mode. Scores for module signals (`url.*` …): `[policy.scores]` gains a table for namespaced reasons, with config checks, the shipped `scribe.toml` and tests | 950 | 500 | 6.5–8.5 | **Done** — `scribe-policy`: signals, threat lists (files), `Policy::decide` with the mode table, scoring with module signals, learn timer, dedupe, acknowledgement, alert notes; `[policy.scores]` module keys; `scribed` builds the policy at start; scenario runner with 16 of 19 scenarios passing (3 need phase 5). Rate limits beyond dedupe moved to phase 11 | 0 |
| 5 | **Daemon pipeline** | Wire sensor → enrichment (a QUIC `InitialReassembler` per UDP flow, DNS responses into the cache) → policy (save baseline additions and alert state, load known processes, pause the learn timer while hibernating) → storage; per-host and per-process counters; run as a systemd, launchd or Windows service; drop privileges. Run states for `scribe daemon` (specs 8.5): runtime metrics registry and health checks, counter reset, cache flush, live config reload (also SIGHUP) with the live / needs-restart split, hibernate and wake up (sensor stop and start again, `--for` timer on `Clock`, `learn_for` paused, `audit` events). Security: StrictModes file-mode checks at start, `daemon.max_hibernate` cap and `hibernated` alert, `audit` events for stops, crashes and refused calls, sequence + `prev_hmac` chain on audit and alert records | 1,500 | 450 | 9.5–11.5 | **Done** — pipeline (enrichment, QUIC holding, DNS answers, modules, policy, writes), per-host and per-process counters (schema v3), `scribed` runs it with a sensor thread; run states (hibernate capped by `[daemon] max_hibernate`, wakeup, reset, status), config reload (SIGHUP) with the live / restart split, audit and alert chain, start / stop / unclean-stop audits, StrictModes, systemd notify, launchd plist, Windows service, `[daemon] user`; all 19 scenarios pass. Hourly buckets and restoring alert state at start moved to phase 10 | 0 |
| 6 | **pcap sensor** (fallback) | libpcap / Npcap capture of SYN, UDP, DNS and ClientHello packets; reassemble the first bytes of each flow. Per phase 0b: send `Observation`s with up to 4 KiB of client bytes and `Payload` observations for later requests on a connection, copy payload past the ClientHello / `Host` header only when an enabled module needs it, and pass the new *stop, then start again* sensor conformance case | 700 | 200 | 4–5 | **Done** — decoder (Ethernet / VLAN, loopback, raw IP, Linux cooked; IPv4, IPv6), pcap file reader and replay, flow tracker (first bytes reassembled, later HTTP requests, QUIC follow-ups, DNS responses, closes with bytes), live capture with libpcap / Npcap loaded at run time, `[sensor] interface`, fallback from the native sensors; passes the sensor conformance suite (with the new stop / start case) live on Linux; every fixture through replay and the pipeline | 0 |
| 7 | **Linux eBPF sensor** | Option **7B** (decided 2026-11-25): eBPF programs in C (`clang -target bpf`, `vmlinux.h`, CO-RE) on `tcp_connect` / `udp_sendmsg` and cgroup sockets, a socket filter for packet contents, loaded through `libbpf-rs` (vendored libbpf) with a generated skeleton, ring-buffer reader, process lookup via `/proc` (shared with option P). Security: privileged part only loads and attaches, keeps only `CAP_BPF` / `CAP_PERFMON`, root-only pinned maps | 1,700 (Rust + C eBPF) | 350 | 12–16 | **Done** (2026-11-25) — record layout and join, eBPF programs (`fentry` / `fexit`, socket filter), loader and `EbpfSensor`; passes sensor conformance in the Linux build container (arm64) and on the Ubuntu runner (x86_64, Sensor tests runs `45658825832` and `45681534506`); privilege split: executable path read by the eBPF programs (record v2), a keeper thread with only `CAP_BPF` / `CAP_PERFMON` / `CAP_NET_RAW` restarts capture as `[daemon] user`. Kernel matrix (job `kernels` in Sensor tests): eBPF and pcap conformance and capture after dropping root pass on Linux 5.8, 5.15, 6.1 and 6.18 (x86_64, virtme-ng guests, run `45712541202`); on the way, records moved to a per-CPU scratch map for 5.8's verifier | 0 |
| 8 | **Windows ETW sensor** | Kernel-Network and DNS-Client providers, process path lookup, Npcap for packet contents. Security: service SID, processing as `NT SERVICE\scribed` where ETW allows | 1,300 | 230 | 11–13 | **Done** (2026-11-26; the Npcap mode is unchecked, deferred: hosted runners have no Npcap and the free edition does not install silently) — step 3: process paths from Kernel-Process and the service as `NT SERVICE\scribed` (installer with ETW provider access, pipe identity through the pipe, CI step), green on Windows (Sensor tests runs `45730673139`, `45737042676`: a standard user's `scribe` checks the server by the pipe's owner). Step 2: the real-time session (`windows-sys`), `EtwSensor` with Npcap packets or ETW alone, `etw_sensor_conforms` green on the Windows runner (Sensor tests run `45722367989`, Tests run `45722363836`). Step 1 (Tests run `45719108985`): event layouts (Kernel-Network 12 / 28 / 42 / 58, DNS-Client 3008) parsed without TDH, DNS answers as DNS messages for the cache, flows from ETW alone when Npcap is missing; the join of reports with packets moved to `scribe_process::join` for both native sensors; samples synthetic (FUN-SN03). Open: the Npcap mode checked on a Windows machine with Npcap (no CI step) | 0 |
| 9 | **macOS sensor** | Option **9B** (decided 2026-11-25): the pcap sensor with process attribution from `libproc` (built as part of option P). Finished 2026-11-25: attribution hit rate (`AttributionStats`) in `scribe daemon status` and the health check (`attribution_low` under 50%), a 50 ms budget per table read with back-off, load checks (100,000 sockets in a fake table; 400 own connections in one real `libproc` read, 4.7 ms unprivileged). The Network Extension (option 9A) is kept for later, outside the totals (section *Later options*) | 150 | 50 | 1–2 | **Done** (2026-11-25, Tests run `45648605321`) — `libproc` socket table and the `Attributed` wrapper with option P (2026-11-24), hit rate, scan budget and load checks; draft XPC format kept for 9A | 0 |
| 10 | **Local API and CLI** | gRPC (tonic) over a Unix socket or named pipe, access control by socket permissions and caller identity (read vs control calls); CLI commands `status`, `hosts`, `mode`, `alerts`, `baseline add/rm`, `alerts ack`, `export`; `scribe daemon status` (with `--json`, `--watch`), `health` (also `grpc.health.v1`), `reset`, `hibernate [--for]`, `wakeup`. Security: socket in a `root:scribe` `0750` directory, named-pipe access list with `first_pipe_instance` / `reject_remote_clients`, OS identity in request extensions, clients check the server, message / timeout / stream limits, `export` streamed and written by the CLI. Modules: `ListModules`, `ModuleStatus`, per-module services, `scribe modules` and module subcommands, per-module section in `daemon status` | 2,000 | 700 | 12–13 | **Done** — `scribe-api` (protocol without `protoc`, Unix socket and Windows named pipe, caller identity, access policy, limits), read and control calls in `scribed` with audit events and `grpc.health.v1`, every CLI command incl. `scribe daemon`, `scribe modules`, `scribe audit verify`, per-module services (`scribe url list`); from phase 5: hourly counter buckets (schema v4), alert state restored at start, audit verification; `MockApiServer` and the UI mocks checked against the protocol | 0 |
| 11 | **Alert outputs** | OS notifications on each platform, structured log, webhook. Security: HTTPS only (loopback excepted), no cross-host redirects, HMAC-signed webhooks with the secret from the keychain, optional pinning; threat-list download with optional `sha256` / `minisign` check, last good list kept, entry cap. OS secret-store backends for `scribe-secrets` (macOS keychain, DPAPI, Secret Service; moved from phase 3), first needed by the webhook secret | 900 | 250 | 5.5–7 | **Done** — `scribe-alerts` (dispatcher with a queue and rate limit per output, log, signed webhook), `scribe-net` (HTTPS rules, pinning), `scribe notify` agent in the user's session (a system service can't reach the desktop) with login files, threat-list downloads with `sha256` / minisign / entry cap and last good copy, keychain / DPAPI / Secret Service and `scribed --set-secret` | 0 |
| 12 | **Postgres backend** | tokio-postgres with a deadpool connection pool, migrations, conformance tests against a Postgres container in CI. Security: TLS via `tokio-postgres-rustls`, default `verify-full`, `disable` / `prefer` rejected off loopback, optional client certificates; `INSERT`-only sink role, one role per host with row-level security; heartbeats | 1,100 | 250 | 5.5–6.5 | **Done** (2026-11-29, Tests run `46300885280`) — event sink done (option 12C, 2026-11-25): `tokio-postgres` on the backend's own worker runtime, TLS through `scribe-net`'s verifier (forced for any server off this machine), password from `credentials`, optional `schema`, migrations under an advisory lock, one-statement batches, passes the sink conformance suite and INT-15 against Postgres 16 (Tests run `45533785706`). Each row names its computer (`machine`, schema v5, 2026-11-29). TLS options `sslmode` (verify-full / verify-ca), `ca`, `client_cert` / `client_key` (2026-11-29); insert-only accounts with row-level security (`packaging/postgres/roles.sql`, retention on the server, 2026-11-29). Heartbeats as the `heartbeat` module (2026-11-29). State store per computer (schema v6, `scribe_state` role, 2026-11-29), passes the state conformance suite against Postgres 16 (Tests run `46300885280`: Postgres job with the v6 snapshot, all Postgres tests and INT-15) | 0 |
| 13 | **Packaging and release** | `.deb` / `.rpm`, MSI (WiX, keeps config / data / logs next to the app across upgrades), macOS `.pkg` with notarization, signing, install and uninstall scripts. Security: hardened systemd unit, `scribe` / `scribe-admin` groups and file modes, signed `SHA256SUMS` and build provenance, signed `.deb` / `.rpm` repositories; optional `storage.encrypt` (SQLCipher, AES-256-GCM spool, key in the OS secret store) | 1,000 (scripts/config + Rust) | 150 | 9–11 | **~90%** (2026-11-29) — Release workflow builds archives for 4 targets with checksums; manual install scripts green on all three systems; `.deb` / `.rpm` with nfpm (step 1, green); MSI with WiX 6 (step 2, green); signing (minisign + attestations; signed with the real key in dry run `45930941832`) and the hardened systemd unit (step 3, green, run `45927716545`); step 4 (2026-11-29, decided then: signed and notarized `.pkg`, signed packages without a repository, encryption at rest after v1, Postgres in releases): the universal macOS `.pkg` (`scripts/build/macos-pkg.sh`, Developer ID signing and notarization in Release, `scripts/ci/pkg-check.sh` in Sensors and Release), OpenPGP-signed `.deb` / `.rpm` (`scripts/ci/package-signature-check.sh`), release builds with `postgres`. Green in Sensor tests run `46307759734` (the `.pkg` installed, upgraded and removed on macOS) and Release dry run `46307762308` (every build, signed `.deb` / `.rpm` checked, unsigned `.pkg` installed on the runner, `SHA256SUMS` signed). Left: the owner's keys (package OpenPGP key, Apple certificates and API key), then the first release with everything | 1 |
| 14 | **Hardening** | Fuzz the packet parsers, performance and memory tests under load, security review, user docs. Encrypted DNS detector module (`encdns`, added 2026-12-01; section *Phase 14* below). Security: `cargo deny` / `cargo audit` in Tests, Actions pinned by SHA with minimal `permissions:` (can be done any time), review against specs 12.1.1 | 850 | 450 | 7–9.5 | **~80%** — fuzzing: first Fuzz workflow run 2026-12-14, 735 M inputs, no crashes (run `49421848556`; 1 of the 7 clean runs the release criteria ask for); encrypted DNS detector done 2026-12-14; security review against specs 12.1.1 done 2026-12-14 ([security-review.md](security-review.md): two fixes, open: macOS privilege split, `storage.encrypt`, UI); load tool and first run 2026-12-14 (NFR-1 – 4 met; NFR-2 restated as < 2 % CPU at 50/s: 1.4 % on macOS and in the Linux build container (after fewer thread wake-ups; 2.0–2.2 % before); 12–14 % at 1,000/s after host-update batching and profiling, from 33 %, [load-test.md](load-test.md)); soak (NFR-5): the first real-time run found the policy's dedupe map growing without limit (fixed 2026-12-15, `f21209a`); a time-squeezed soak (`scripts/soak.sh start --squeeze 24`: 24 h in 1 h, checked against the real soak's per-hour profile) shows NFR-5 holding for the fixed build. macOS privilege split done 2026-12-15 (root helper for capture and the socket table; scribed as `_scribe`). Left: 6 more clean fuzz runs and a real-time 24 h soak before release | 2–3.5 |
| 15 | **Kernel metrics module (`kperf`)** | Moved from *Not included* on 2026-12-01; draft spec [kperf-spec.md](kperf-spec.md). Connection quality per remote host (handshake time, DNS response time, retransmits, smoothed RTT) labelled with scribe's host names, system-wide TCP / UDP / interface counters on all three systems, scheduler run-queue latency on Linux through a new `ProbeHost` (fixed eBPF probes loaded by the privileges keeper); Linux perf events (software and tracepoint counts, hardware counters where a PMU exists, scribed's own cost, packet drops by reason; checked 2026-12-01, spec 2.4); metric query in the storage API, `scribe metrics`, `scribe kperf status`; health checks from the metrics (lossy network, interface errors, slow DNS, CPU pressure) in `scribe daemon health`; sections from the perf-tools map (CPU, scheduler, system calls, file systems, disk, network, memory, tracepoints), each off / on demand / logged, live view, timed captures, summary page with up to three counters per section | 3,550 (Rust + ~580 C) | 1,380 | 20.5–29 | **~95%**: spec decided 2026-12-14 (sections, live / capture modes and summary in section 12); steps 1–2 done 2026-12-15 (`crates/module-kperf`, feature `kperf` off by default: system TCP / UDP / interface counters as rates and the load on all three systems, sections `net` and `sched` loggable; step 2: per-host handshake and per-resolver DNS times from the flow tracker; step 3a: Kernel-Network retransmit ids confirmed on the runner; step 3: per-host srtt and retransmits from `sock_diag` on Linux, per-host retransmits from Kernel-Network events on Windows; step 4: `ProbeHost` with `runqlat` and `tcp_retransmit` eBPF probes read through `mmap`, `kperf.runq_latency_us`; step 5: metric query, `scribe metrics`, `scribe kperf status`, `hosts --quality`, kperf docs; step 6: health checks via `Module::conditions`; step 4b: perf counters, drops by reason, own cost, per-cgroup counters; step 7: live view, `scribe kperf live` over the API's `WatchModule` stream; step 8: timed captures; step 9: `cpu`, `mem`, `disk` from OS tables; step 10: Linux kernel probes for system calls, opens, block I/O, process events and tracepoints; step 11: the summary in the CLI, its UI pages in phase 16; step 12: macOS TCP counters through the root helper; step 13: section 9's replayed scenario and smoke test, `scribe-load --kperf`). Found: macOS 27 shows TCP statistics only to root, so they come through the root helper in its own step after step 4 (+0.5 day) | 0.5–1 (the manual PMU check; a root `scribe-load --kperf` run on Linux) |
| 16 | **User interfaces** | Draft spec [ui-spec.md](ui-spec.md) (2026-12-14). `scribe tui` (ratatui, inside `scribe`) first, then the Tauri 2 desktop and tray app (Svelte 5 front end), both drawing the view models of a shared crate `scribe-ui-core` over the local API: 5-line `top`-style summary, pages per module, switches with a 3 s countdown, status bar and key line (mockups in `workfiles/ui_mockup/`). Additive API calls `ListProcesses`, `GetConfig`, host sort / filter. Security: read-only by default; control calls elevated by the daemon asking the OS (polkit, Authorization Services; UAC on Windows), audited; Tauri capabilities and CSP locked down. Separate `scribe-desktop` package / optional `.pkg` choice / MSI feature | 8,000 (Rust ~4,500 + TS ~3,500) | 2,500 | 20.5–28 | **~55%**: choices decided 2026-12-14 (spec section 10); step 1 done 2026-12-17 (`scribe-ui-core`: connection, polling, view models, switches, actions; API `ListProcesses`, `GetConfig`, host sort / filter / process; CLI `programs`, `hosts --sort/--only/--process`, `daemon config`); step 2 done 2026-12-17 (`scribe tui`: every page, mouse, `NO_COLOR` / `--ascii`, small terminals, expected screens in `testdata/ui/tui/`); step 3 done 2026-12-17 (elevation: scribed asks polkit on Linux and checks the Authorization Services right on macOS, `elevated=…` in audit records, policy file and right in the packages, the privileged polkit test in Sensor tests; the macOS prompt is a manual check); step 4 done 2026-12-18 (desktop skeleton: `ui/src-tauri/` as its own workspace with minimum Rust 1.94, command layer `crates/ui-desktop` in the main one, Svelte 5 layout, capabilities and CSP, UI tests workflow builds it) | 8–13.5 |
| | **Total** | | **~28,400** | **~9,280** | **153.5–197.5** | **phases 0, 0b, 1–6, 9 (9B), 10, 11 done; option P; 7 (7B), 8 (8A), 12 done; 13 ~90%, 14 ~80%, 15 ~95% (steps 1–13), 16 ~55% (steps 1–4)** | **11.5–19** |

With a 20% buffer for unknowns, plan on **14–23 person-days remaining** (updated 2026-12-18, after phase 16 step 4): the owner's keys and first full release (phase 13), the remaining fuzz runs and the real-time soak (phase 14), kperf's manual PMU check and a root load run on Linux (phase 15) and phase 16 (the user interfaces, 8–13.5 of it). That's about 5–7 weeks for one developer; phases 13–15 together are 3.5–5.5 days. Option 9A (the macOS Network Extension, 13–17 days plus Apple's waits) is not in these totals: it stays available for later.

## Milestones

| Milestone | Phases | Result | Planned | Remaining |
|---|---|---|---|---|
| **M1: MVP** | 0, 0b, 1–6, 10, 11 | Runs on all three OSes using pcap (no process attribution), SQLite storage, all three modes, CLI including `scribe daemon`, notifications, local API access control, module framework with the URL module | 67–82.5 days | **Done** (2026-11-24); Tests green on all three systems (run `45452687480`); released as `v0.3.0-alpha.2` (2026-11-25) |
| **M2: Native sensors** | 7, 8, 9 | Every connection with its process on Linux (eBPF, option 7B) and Windows (ETW, 8A); macOS keeps the pcap sensor with `libproc` attribution (option 9B, done 2026-11-25); privilege split | 24–31 days | Done 2026-11-26 (the Npcap mode of 8A checked 2026-12-17 on the Windows PC, `etw_sensor_with_npcap_conforms`, after raising the join hold; 9A later, optional) |
| **M3: Production** | 12, 13, 14 | Postgres over TLS, signed installers and checksums, fuzzed parsers, security review, encrypted DNS detector | 21.5–27 days | 3–4.5 days (phase 13: the owner's keys and first full release; phase 14: 6 more fuzz runs, a real-time 24 h soak) |
| **M4: Connection quality** | 15 | `kperf`: per-host handshake time, DNS time, retransmits and RTT; system counters; Linux run-queue latency and perf events; sections from the perf-tools map with live view, timed captures and a summary | 20.5–29 days | 0.5–1 day (steps 1–13 done 2026-12-15/17; left: the manual PMU check, a root load run on Linux) |
| **M5: User interfaces** | 16 | `scribe tui` and the desktop / tray app over the local API, elevation for control calls, desktop packages | 20.5–28 days | 8–13.5 days (spec draft 2026-12-14, choices decided 2026-12-14; steps 1–3 done 2026-12-17: the TUI with elevation can ship before phase 15; step 4 done 2026-12-18) |

**Parallel work:** after M1, the three native sensors (phases 7, 8 and 9) don't depend on each other, so they can go to different developers. Postgres (phase 12) can be done any time after phase 2.

## Next steps

In this order, because each one turns existing tests and data into real coverage:

0. ~~**Tag a release for M1**~~ tagged `v0.3.0-alpha.2` on 2026-11-25 (Bump version, minor + `alpha.2`; it also carries option P, the supply-chain checks and the Postgres sink). Tests passed on all three systems after phase 11 (run `45452687480`, commit `44f0c44`; the first run, `45448523591`, found 7 Windows-only test problems, fixed in `44f0c44`).
1. ~~Apply for Apple's Network Extension entitlement~~: no longer needed for M2, since macOS uses option 9B. Apply only when option 9A is picked (section *Later options*).
2. **Choose the approach for each stubbed phase** (section *Options for the stubbed phases* below); the recommended order starts with process attribution on all three systems from socket tables (option P), then the native sensors.
3. ~~**M2: native sensors**~~ done 2026-11-26 (7B, 8A, 9B); ~~Postgres (phase 12)~~ done 2026-11-29.
4. **Any time, cheap:** add `cargo deny` / `cargo audit` to the Tests workflow and pin Actions by SHA (phase 14 work that needs no product code).

## Options for the stubbed phases

*Added 2026-11-24, after M1.* Phases 7, 8, 9 and 12 are stubs (a crate that compiles and reports
`unavailable`, or migrations only); 13 and 14 are partly scripted. For each, the realistic ways to
build it, what they cost and what they give. Days are focused person-days like the phase table; the
plan's estimates are for the option marked **plan**. Nothing here is decided until you pick.

### P. Cross-cutting first step: process attribution from socket tables (new option)

**Status: implemented 2026-11-24** (`crates/process`, `[sensor] process_lookup = true`): tests find
the test process's own sockets through the real table on Linux, macOS and Windows (Tests run
`45521781418`, after `45520007761` timed out once on an older SQLite test, fixed in `23d27b7`). Took about a day, well under the 6–8 days estimated,
because one shared `Resolver` and sensor wrapper serve all three tables.

Every native sensor exists mainly for **process attribution**, which the pcap fallback lacks (UC-6).
A cheaper route gives most of it on all three systems now, without kernel programs, drivers or
Apple's entitlement: keep the pcap sensor for packets and names, and look up the owning process of
each new flow in the OS socket table by its 5-tuple.

| System | Source of the socket → process mapping |
|---|---|
| Linux | `NETLINK_SOCK_DIAG` (socket inode for the 5-tuple) and `/proc/<pid>/fd` → path from `/proc/<pid>/exe` |
| Windows | `GetExtendedTcpTable` / `GetExtendedUdpTable` with `OWNER_PID`, then `QueryFullProcessImageNameW` |
| macOS | `libproc`: `proc_listpids` and `proc_pidfdinfo(PROC_PIDFDSOCKETINFO)` per process, cached and refreshed on a miss |

- **Gives:** process path and pid on most flows everywhere; one `ProcessResolver` interface in
  `core`, three small implementations, the sensor conformance suite extended with a process case.
- **Misses:** very short-lived connections (the socket is gone before the lookup) and UDP sockets
  that send once; it reads other processes' tables, so it needs root / Administrator like capture.
- **Cost:** 6–8 days for all three, no new risks. It stays useful afterwards as the attribution
  for the pcap fallback (old kernels, no Npcap ETW rights, no approved extension).
- **Recommendation:** do this first. It turns M2's main promise into something users get within
  about a week and lowers the urgency of the three native sensors.

### Phase 7: Linux sensor

| Option | How | Gives | Costs and risks | Days |
|---|---|---|---|---|
| 7A eBPF with `aya` | Rust eBPF programs on `tcp_connect` / `udp_sendmsg` / cgroup socket hooks, ring buffer, CO-RE via BTF | Every connection with pid, cgroup and the first bytes, no polling races; one language | eBPF programs need nightly Rust and `bpf-linker` to build (kept in a separate crate built by `xtask` / CI, the object embedded); `aya` raises the minimum Rust to 1.98 (risk 8); kernel 5.8+ | 11.5–15.5 |
| **7B eBPF with `libbpf-rs`** (plan, decided 2026-11-25) | Programs in C (`clang -target bpf`, `vmlinux.h`), loaded through libbpf (vendored C) | Most mature loader and verifier coverage across kernels; stable Rust only (`libbpf-rs` 0.27 needs 1.82, `libbpf-sys` 2.0 needs 1.89: no raise of the minimum Rust) | C toolchain and libbpf / libelf in every Linux build; two languages to review | 12–16 |
| 7C No kernel programs | Option P on Linux plus `NETLINK_CONNECTOR` process events and conntrack events (`nfnetlink`) for short-lived flows | Works on any kernel, no eBPF privileges, simple to review | Short flows still racy without conntrack; conntrack needs the module loaded and `CAP_NET_ADMIN` | 5–7 (on top of P: 2–3) |

**Decision (2026-11-25): 7B.** P is in place; the Linux sensor is built with `libbpf-rs` and
eBPF programs in C. What that means for the work:

- Build machines for Linux need `clang` (BPF target), `libelf-dev` and `zlib1g-dev`: the Linux
  build container (`scripts/build/linux.Containerfile`) and the Tests and Release workflows get them
  in phase 7. `libbpf-sys` builds its own libbpf (`vendored-libbpf`); release binaries link libbpf
  statically, libelf and zlib dynamically (present on every distribution).
- The C programs live in `crates/sensor-linux/src/bpf/*.bpf.c` with a checked-in `vmlinux.h`
  (generated once with `bpftool btf dump`, CO-RE relocations make it kernel-independent);
  `libbpf-cargo` generates the Rust skeleton in `build.rs`.
- The privileged part stays small: load, attach, pin maps, drop to `CAP_BPF` / `CAP_PERFMON`;
  reviewing the C programs is part of phase 14.
- macOS and Windows builds don't compile the crate (it is `cfg(target_os = "linux")`), so they
  need nothing new. The minimum Rust stays at 1.89 (risk 8 eases: no 1.98 raise for `aya`).

### Phase 8: Windows sensor

| Option | How | Gives | Costs and risks | Days |
|---|---|---|---|---|
| **8A ETW + Npcap** (plan) | Real-time ETW session on `Microsoft-Windows-Kernel-Network` and `Microsoft-Windows-DNS-Client` (through `windows-sys` or the `ferrisetw` crate); packet contents from the existing pcap sensor joined by 5-tuple | Every connection with pid and the DNS names Windows resolved; SNI and URLs still from Npcap | Kernel-Network events need Administrator / a service with the right privilege; joining two event streams by 5-tuple and time; ETW buffer loss under load must be counted | 11–13 |
| 8B Socket table only | Option P on Windows (IP Helper tables) and Npcap | Process for most flows, almost no new code | Misses short-lived flows; no DNS-client names (pcap DNS still works) | 2–3 (part of P) |
| 8C WFP callout driver or WinDivert | Kernel filter with flow and payload | Exact attribution and payload in one place; the path to blocking later | Needs an EV code-signing certificate and driver review; WinDivert's driver is third-party code in the kernel | 20+ and vendor waits |

**Recommendation:** P (that is 8B) now, then **8A**. 8C only with the later blocking feature.

### Phase 9: macOS sensor

| Option | How | Gives | Costs and risks | Days |
|---|---|---|---|---|
| 9A Network Extension (later option) | Swift System Extension with `NEFilterDataProvider`, XPC to `scribed`, container app, notarized `.pkg` | Every flow with the app's audit token and signing identity, the remote host name the app asked for, the first bytes; the only Apple-supported way | Apple Developer Program, the content-filter entitlement (weeks of waiting, risk 1), notarization, user or MDM approval; Swift and XPC code to secure (risk 7) | 13–17 + waits |
| **9B `libproc` socket table** (plan, decided 2026-11-25) | Option P on macOS (`proc_pidfdinfo`), with the existing pcap sensor | Process path for most flows, no entitlement, works today | Races for short flows; polling cost grows with the number of processes; no per-app signing identity | Done with P; 1–2 to finish |
| 9C Private `NetworkStatistics` framework (what `nettop` uses) | Undocumented API | Every flow with process, no entitlement | Private API can break with any macOS update and blocks notarized distribution through some channels; not recommended | 5–7 |

**Decision (2026-11-25): 9B** is the macOS sensor for M2. It is in place since option P; phase 9 keeps
only the hit-rate metric and a load check of the scan (1–2 days). **9A stays an option for later**
(section *Later options*): nothing in 9B blocks it, the draft XPC message format
(`testdata/events/macos-ne/`) and `macos/ScribeExtension/` are kept, and the Network Extension would
plug in as a native sensor ahead of the pcap one, as on Linux and Windows. 9C stays rejected.

### Phase 12: Postgres backend

| Option | How | Gives | Costs and risks | Days |
|---|---|---|---|---|
| **12A `tokio-postgres` + `deadpool-postgres` + `tokio-postgres-rustls`** (plan) | Hand-written queries through the shared row codec, existing migrations | Fits the async storage manager; TLS on rustls like `scribe-net`; small dependency set | Queries checked only by the conformance suite (which already exists) | 5.5–6.5 |
| 12B `sqlx` (Postgres, rustls) | Compile-time checked queries, its migration runner | Query typos caught at build time | Needs a database or the `.sqlx` offline data at build time; heavier; its migrator would replace the existing one | 6–7 |
| 12C Event sink first, state store later | 12A for `EventSink` only (UC-9, the fleet history), Postgres as state store afterwards | The fleet use case in about half the time | Two steps; config rejects Postgres as state store until step two | 3 + 3 |

**Recommendation:** **12A, delivered as 12C** (sink first): UC-9 is what people ask Postgres for. **Sink done 2026-11-25.** Open point found on the way: the planned `INSERT`-only sink role can't run the sink's retention (`DELETE`) or queries, so with that role retention has to move to the server (a `pg_cron` job or partitioning) and `scribe` would read history from SQLite only. **Decided 2026-11-29:** the sink role is `INSERT` only (retention on the server, scribed notices the missing rights); the state store keeps each computer's state apart (a `machine` column, schema v6); heartbeats are a module.

### Phase 13: packaging and release

| Choice | Options | Recommendation |
|---|---|---|
| Linux packages | `cargo-deb` + `cargo-generate-rpm` (read `Cargo.toml`, Rust tools); or `nfpm` (one YAML for `.deb`, `.rpm`, `.apk`) | **Decided 2026-11-26: `nfpm`**, done: `packaging/linux/nfpm.yaml`, `scripts/build/linux-packages.sh` (nfpm 2.49.0 pinned by checksum), in Release and `linux.sh release`, checked by `scripts/ci/package-check.sh`, green in Sensor tests run `45920143732` |
| Windows installer | WiX v5 through `cargo-wix`; or MSIX | **WiX 6 directly** (2026-11-26; `cargo-wix` targets WiX 3, WiX 7 needs its maintenance-fee licence accepted): `packaging/windows/scribe.wxs`, `scripts/build/windows-msi.ps1` (WiX 6.0.2 as a .NET tool); the service through `install-service.ps1` as a custom action; in Release and `windows.ps1 release`, checked by `scripts/ci/msi-check.ps1`, green in Sensor tests run `45924956173` (MSIX can't install a classic service with files next to the app, specs 9.1) |
| macOS package | `pkgbuild` / `productbuild` + `notarytool` | **Decided 2026-11-29: signed and notarized**, done: one universal `.pkg` with the daemon, CLI and the `scribe notify` agent (`scripts/build/macos-pkg.sh`); the extension joins only if 9A is picked later |
| Linux repositories | Signed packages only; or an apt / dnf repository (e.g. on GitHub Pages) | **Decided 2026-11-29: signed packages only** (OpenPGP signatures on the `.deb` and `.rpm`, key in the release); a repository later if people ask |
| Release signing (open question 13) | cosign keyless (GitHub OIDC, Rekor log); or minisign (a key you keep; offline checks; scribe already verifies minisign for threat lists) | **Decided 2026-11-26:** minisign-signed `SHA256SUMS` plus GitHub build-provenance attestations; the key is made and stored as a repository secret by the owner (last step of phase 13) |
| Encryption at rest | SQLCipher + AES-GCM spool (plan); or leave it to full-disk encryption | **Decided 2026-11-29: after v1**; full-disk encryption meanwhile |

### Phase 14: hardening

| Choice | Options | Recommendation |
|---|---|---|
| Fuzzing | The manual Fuzz workflow (first run 2026-12-14: run `49421848556`, no crashes); a schedule; or OSS-Fuzz | Run the manual workflow before each release (you chose manual triggers, conventions section 11); OSS-Fuzz only once the project is public and stable |
| Supply chain | `cargo deny` + `cargo audit` in Tests, Actions pinned by SHA, minimal `permissions:` | **Done 2026-11-25:** `cargo deny` (advisories cover `cargo audit`) as the Tests job *Dependencies*, 41 Action uses pinned by SHA, permissions already minimal |
| Performance | Criterion benchmarks for the parsers and pipeline; a load test replaying fixtures at high rate with memory limits from NFRs | Replay-based load test first: it checks the < 100 MB memory target directly |
| Encrypted DNS detector (added 2026-12-01) | A module `crates/module-encdns` (`scribe-module-encdns`, feature `encdns`); or rules inside `enrich` / `policy` | **A module** (new functionality goes into modules). It notes each flow to an encrypted DNS resolver: DNS over TLS (TLS on TCP 853, ALPN `dot`), DNS over QUIC (QUIC on UDP 853, ALPN `doq`) and DNS over HTTPS (TLS whose SNI or `Host` is on the resolver list: a built-in list of public DoH endpoints plus `[modules.encdns] resolvers`, a file in the threat-list `domains` format). Records which process uses which resolver; signal `encdns.resolver` for a process not in `[modules.encdns] allow_processes` (scored through `[policy.scores]`, so off until given a score); `scribe encdns list`. Content stays unread: it only says that lookups went around the system resolver, which explains later `unresolved` hosts. About 350 + 150 test LOC, 1–1.5 days: module conformance, a `dot` / `doq` / DoH fixture each (`doh.example.net`), a scenario. **Done 2026-12-14** (about 740 + 560 test LOC: the built-in list, the resolver file and the API added more than estimated); the resolver file is one name per line rather than the full `domains` format |

### Phase 15: kernel metrics (`kperf`)

Draft spec: [kperf-spec.md](kperf-spec.md) (2026-12-01; open questions decided 2026-12-14, spec section 11). Choices proposed there, to confirm when the phase starts:

| Choice | Options | Recommendation |
|---|---|---|
| Kernel probes | Modules ship their own eBPF bytecode; or fixed, named probes in `sensor-linux` loaded by the keeper | **Fixed probes** (`runqlat`, `tcp_retransmit` in `kperf.bpf.c`; `tcp_state` dropped 2026-12-15, handshakes come from packets): the C code stays reviewable and modules never hold capabilities; implemented in step 4, read through `mmap` |
| Per-host labels | Every host; or the top N per interval plus `(other)` | **Top 20** (`top_hosts`): bounds the series count (about 540,000 rows a day at most at `60s`, ~180,000 typical; per interval in spec 7.1) |
| Handshake and DNS timing | Inside the module from raw packets; or additive fields from the flow tracker | **Flow tracker fields** (`handshake`, `dns_rtt`): only the sensors see the packets |
| Default | Built and enabled by default; built but off; not built | **Not built at first**, built by default one release later, enabled only by the user (**decided** 2026-12-14) |
| Health checks from metrics | Now; or a later phase | **Now** (decided 2026-12-14): five checks with hysteresis in `scribe daemon health`, kept apart from the module's own health (spec section 8) |

Decided 2026-12-14 (spec section 11): Windows srtt and macOS per-host retransmits / srtt later; the Windows Kernel-Network retransmit ids confirmed by one approved Sensor tests run before step 3; no PMU on CI, hardware counters checked by hand on a Linux machine with one; at `perf_event_paranoid` 3 / 4 (Debian, older Ubuntu kernels) `perf = true` is refused with the reason, the keeper never gets `CAP_SYS_ADMIN`.

### Phase 16: user interfaces

Draft spec: [ui-spec.md](ui-spec.md) (2026-12-14). Step 1 (`scribe-ui-core` and the API additions), step 2 (`scribe tui`) and step 3 (elevation for control calls: polkit, Authorization Services, UAC reporting) done 2026-12-17; step 4 (the desktop skeleton: Tauri 2 shell, command layer `crates/ui-desktop`, Svelte layout) done 2026-12-18; next is step 5, the desktop pages, tray and links. Choices decided on 2026-12-14 (spec section 10), the recommendations accepted:

| Choice | Options | Decision |
|---|---|---|
| Front-end framework | Svelte 5; React; plain TypeScript | **Decided: Svelte 5** + Vite |
| Elevation for control calls | The daemon asks the OS (polkit, Authorization Services) and UAC `runas` on Windows; the UI runs the CLI elevated everywhere; `scribe-admin` membership only | **Decided: daemon asks the OS**, `runas` on Windows |
| Windows code signing | Authenticode certificate; Azure Trusted Signing; unsigned | **Decided:** MSI feature off by default until signed; the certificate or service is the owner's call |
| Desktop app delivery | Separate `scribe-desktop` package, optional `.pkg` choice, MSI feature; or always installed | **Decided: separate / optional** |
| Notifications | Keep `scribe notify`; the app takes over | **Decided: keep `scribe notify`** |
| TUI by default | Feature `tui` on by default; opt-in | **Decided: on by default** |
| Order | TUI first; desktop first | **Decided: TUI first** (steps 1–3 need nothing from phase 15) |

### Suggested order

1. ~~**P**~~ done 2026-11-24: process attribution on all three systems.
2. ~~**Tag the M1 release**~~ `v0.3.0-alpha.2`, 2026-11-25.
3. ~~**12C** sink~~ done 2026-11-25, and the cheap part of 14 (supply chain done 2026-11-25; fuzzing by hand before releases).
4. ~~**7B** and **8A**~~ done 2026-11-25 / 2026-11-26; ~~the rest of **9B**~~ done 2026-11-25.
5. **13** installers, then the rest of 12 and 14.
6. **15** `kperf` and **16** the user interfaces; the TUI part of 16 (steps 1–3) can go before 15.

P took about a day; with 9B chosen for macOS, M2 was 7B and 8A, finished on 2026-11-25 and 2026-11-26 (the Npcap mode of 8A is unchecked: no Windows machine with Npcap). What P
bought is that process attribution arrived first, and that each native sensor is judged on what it
adds over P: on macOS, 9B (that is, P) is judged enough for now.

## Decisions since the first version

| Decision | Effect on the plan |
|---|---|
| Storage backends limited to SQLite and Postgres | ClickHouse, OpenSearch, file sinks and external gRPC storage plugins dropped |
| `ring` 0.17 for QUIC Initial decryption | Phase 3 adds a C-compiled dependency; fixture checked against RFC 9001 Appendix A |
| Minimum Rust version follows the dependencies: 1.89 now; phase 7 no longer needs 1.98 since it uses `libbpf-rs` (option 7B, 2026-11-25) | No crates pinned to old releases; each raise lands with the dependency that needs it (was risk 6) |
| All test workflows manual, only Release and Version tracking automatic | The test approach's "nightly" stage is run by hand |
| Versions come from `v*` git tags | Release work in phase 13 is down to installers and signing |
| Default paths: OS defaults on Linux / macOS, logs in `/var/log/scribe/`; on Windows config, data and log file next to the app, logs to the Event Viewer when configured (`log.output`) | Phase 0 config and logging, phase 13 installers create these folders |
| Draft v1 config `config/scribe.toml` holds every default (policy scores, cache, buffer, spool, logging) | Phase 0 loads it; phases 2 and 4 implement the limits and scores it defines |
| State store outage: in-memory buffer, oldest dropped on overflow | Phase 2 adds the buffer next to the on-disk sink spool |
| New crates (option A): `crates/policy`, `crates/alerts`, `crates/api` + `proto/scribe/v1/api.proto` | Phases 4, 11 and 10 each start by creating their crate; the CLI uses only the API client |
| `scribe daemon` subcommands: `status`, `health`, `reset`, `hibernate`, `wakeup` (specs 6.2.1, 8.5) | Phase 5 +350 LOC / +2 days for run states, metrics, reload and hibernation; phase 10 +300 LOC / +1.5 days for the API calls and commands; every sensor must stop and start again (new sensor conformance case). M1 +3.5 days |
| Module framework (specs 7.4, implemented in phase 0b): features as compiled-in modules with generic outputs (flow notes, module records, metric samples, module state); URL tracking becomes the first module; kernel metrics is the example of a later one | New phase 0b (8–10 days) before phase 1; phase 10 +2 days for module API and CLI plumbing; schema v2 before SQLite; `privacy.url_query` becomes `[modules.url] query`. M1 +10–12 days |
| Security design for every interaction (specs 12.1.1, NFR-17 – NFR-19; all Proposed) | +2,000 LOC, +730 test LOC, +14.5 days, following the spec's suggested order: phase 5 +1.5 (StrictModes, hibernate cap, audit chain), 7 +1.5, 8 +1, 9 +1 (privilege split, XPC signing), 10 +2 (API access and limits), 11 +1.5 (HTTPS, signed webhooks, threat-list checks), 12 +2 (Postgres TLS, roles, heartbeats), 13 +3 (service hardening, release signing, optional encryption at rest), 14 +1 (`cargo deny` / `audit`, pinned Actions, review). M1 +5 days, M2 +3.5, M3 +6 |
| SQLite through `rusqlite` 0.43 with bundled SQLite (phase 1) | No system SQLite needed on any OS; local Linux / Windows compile checks from macOS leave the `sqlite` feature out (it needs a C cross compiler), so only CI builds it there |
| SQLite calls run synchronously behind a mutex (phase 1) | Resolved in phase 2: each database runs on its own worker thread |
| Plan review 2026-11-22 | Secrets crate in phase 3 (+2–3 days), retention call, async SQLite and missing storage tests in phase 2 (+1.5), module signal scores in phase 4 (+0.5), shared codec saves 0.5 in phase 12; "rare host" removed from phase 4 (it is in neither the spec nor the config). Remaining +3.5–4.5 days, M1 +4–5 |
| Option 9B chosen 2026-11-25 | macOS keeps the pcap sensor with `libproc` attribution (built with option P) instead of a Network Extension: no entitlement, no Swift / XPC code, no Apple waits; short connections may keep no process and there is no per-app signing identity. 9A stays a later option outside the totals. Phase 9: 13–17 → 1–2 days |
| Option 7B chosen 2026-11-25 | The Linux eBPF sensor uses `libbpf-rs` with C programs instead of `aya`: no nightly Rust or `bpf-linker`, no minimum-Rust raise to 1.98; in exchange Linux builds need `clang`, `libelf-dev` and `zlib1g-dev`. +0.5 day (phase 7: 12–16) |
| Phase 12 done 2026-11-29 | Delivered as 12C (sink first, then the state store). No deadpool: one connection on a worker thread per backend is enough for scribed's serialized writes. The sink role is `INSERT` only, so retention moves to the server; the state store keeps each computer apart (schema v6); heartbeats came as a module, without a schema change. Remaining −3 days, M3 −3 |
| Phase 11 done 2026-11-24 | OS notifications come from a `scribe notify` agent in the user's session (a system service can't post to a desktop on any of the three systems), with login files in `packaging/`; outgoing HTTPS through a small own client (`scribe-net`) because no maintained client lets a caller pin a certificate; the webhook sits behind a `scribe-alerts` feature so the CLI stays free of ring's C code. Remaining −5.5–7 days, M1 done |
| Phase 10 done 2026-11-23 | Took in the phase 5 leftovers (hourly buckets as schema v4, alert state at start, `scribe audit verify`); protocol built with `protox`, so no `protoc` on any build machine; the Windows named pipe is compiled locally but only exercised by the Windows CI runner; group creation (`scribe`, `scribe-admin`) stays with the installers (phase 13). Remaining −11.5–12.5 days, M1 −11.5–12.5 |
| Phase 6 done 2026-11-22 | libpcap / Npcap loaded at run time instead of linked (no SDK at build time, `scribed` keeps running without it); the pcap sensor is also the Linux and Windows fallback now. The local build scripts (about a day, outside the phase totals) came first. Remaining −3.5–4.5 days, M1 −3.5–4.5 |
| Phase 5 done 2026-11-22 | Hourly counter buckets (FR-9) and restoring alert state at start (with acknowledgements) moved to phase 10 (+0.5 day); storage limits, sink and log-format changes need a restart for now; heartbeats stay in phase 12. Remaining −9.5–11.5 +0.5 days, M1 −9 to −11 |
| Phase 4 done 2026-11-22 | Alert rate limits beyond the per-host dedupe moved to phase 11 (outputs throttle, no change in days); saving policy state and pausing the learn timer belong to the pipeline (phase 5, already in its estimate). Remaining −5.5–7.5 days, M1 −5.5–7.5 |
| Phase 3 done 2026-11-22 | OS secret-store backends moved to phase 11 (+1–1.5 days; phase 3 ships `file:` references, which the default URL `hash` key uses); joining QUIC ClientHellos split over several datagrams needs per-flow state, so the pipeline (phase 5) keeps the reassembler (no change in days). Remaining −8–11 +1–1.5 days, M1 −7–9.5 |
| Storage manager timers use the runtime's monotonic clock (phase 2) | Batching and retry waits use Tokio time (tested with paused time); wall-clock values (retention cutoffs, stored times) still come from `Clock` |

## Decisions needed before a phase

Open questions from [specs.md](specs.md) section 15 that a phase can't finish without:

| Question | Needed by | Proposed answer |
|---|---|---|
| 9. Does hibernation survive a restart? | Phase 5 | No; a restart always resumes processing |
| 11. Default for `daemon.max_hibernate`, and may it be unlimited? | Phase 5 | Answered: `4h`; `""` = unlimited, warned at every start |
| 12. Group names `scribe` / `scribe-admin`, created by whom? | Phase 10 (checks), 13 (installers) | These names, created by the installers |
| 15. How long `privacy.url_query` stays an alias | Release after phase 3 | One minor version, with a warning |
| 13. Release signing: cosign keyless or minisign | Phase 13 | Answered 2026-11-26: minisign-signed `SHA256SUMS` plus build-provenance attestations |
| Keep `x86_64-apple-darwin` as a release target? Intel Macs stop at macOS 26 and Rosetta ends after macOS 27 (risk 10) | Phase 13, or the next release | Keep building it (cross-compiling needs no Rosetta) while macOS 26 is supported; test it only on an Intel Mac or in CI; drop it when CI loses Intel macOS runners |

## Risks

1. **Apple's Network Extension entitlement and notarization:** approval can take weeks of waiting on top of the work. Off the critical path since option 9B (2026-11-25); it applies again only if option 9A is picked. Notarization of the `.pkg` (phase 13) still needs the Developer Program.
2. **eBPF across kernel versions:** use CO-RE (compile once, run everywhere) and keep pcap as the fallback for kernels older than 5.8.
3. **Windows packet contents:** ETW gives flows but not payloads, so SNI needs Npcap. A WFP driver would remove that dependency but requires EV signing; leave it for a later blocking feature.
4. **Hostname visibility:** DNS-over-HTTPS and Encrypted Client Hello hide hostnames. Detect and report these flows as "unresolved" rather than dropping them.
5. **Alert fatigue:** caution mode's scoring will need tuning on real traffic. Plan for a round of adjustments after M1.
6. **Module framework scope:** a general interface designed with only one real module risks fitting URL tracking alone. A test-only metrics source module (`TicksModule`) already exercises the interface without a flow hook; keep the outputs generic and mark `scribe-module-api` unstable until a second real module exists.
7. **Security scope (new):** the 12.1.1 design touches every phase and three OSes. The privilege split and the API access checks are the riskiest parts: keep the privileged code tiny, test every control call as a read-only peer, and review both in phase 14. Encryption at rest (`storage.encrypt`) is optional and can slip past v1 without blocking a release.
8. **Minimum Rust version (resolved):** policy *follow dependencies*, 1.89 now. Remaining risk: a dependency may require a very recent Rust; that's accepted, since release binaries are built on current stable. The largest expected raise (`aya`, 1.98) is gone with option 7B (`libbpf-rs` fits 1.89).
9. **CI partly run:** Tests run #2 (`45198461612`, 2026-11-23): the whole workspace, including the crates with C code (bundled SQLite, `ring`), builds on Linux, macOS and Windows and passes on Linux and macOS; 9 Windows tests failed on Unix-only paths and TOML escapes; after the fix, run #3 (`45202847881`) passed on all three, and run #4 (`45226370809`, after phase 10) too, with the Windows named pipe and Postgres migrations 1–4. Version tracking has run (`45072299330`, once cited here as Tests by mistake). Release passed for `v0.2.0` (`45322623374`, 4 archives and `SHA256SUMS`); after phase 11, run #5 (`45448523591`) failed on 7 Windows-only test assumptions and run #6 (`45452687480`) passed on all three. Sensors, E2E, Fuzz and UI have not run there yet.

10. **Rosetta retirement (new, 2026-11-22):** macOS 27 is the last release with general-purpose Rosetta; from macOS 28 (autumn 2027) Apple keeps it only for older unmaintained games ([Apple](https://support.apple.com/en-us/102527)). Rosetta for Linux VMs (used by Apple `container` for `amd64` images) is reported to continue, but Apple's support page doesn't say so. So no build or test step may *depend* on Rosetta: Linux release builds cross-compile from a native `arm64` container, `x86_64` Linux tests run natively (WSL2 on the Windows x64 machine, or CI), and `x86_64` macOS tests run in CI. Rosetta stays an optional shortcut while it works.

## Local build scripts (implemented 2026-11-22)

One script per host, the same commands everywhere (`doctor`, `build`, `test`, `check`, `release`, `clean`), versions in one shared file (`scripts/build/config`), and `dist/` archives named exactly as `release.yml` names them, so CI can call the same scripts.

| Host | Script | Builds | Tests |
|---|---|---|---|
| macOS (Apple silicon), Terminal or Xcode | `scripts/build/macos.sh` | `aarch64-apple-darwin` natively; `x86_64-apple-darwin` by cross-compiling (no Rosetta); universal binary with `lipo` | `arm64` natively; `x86_64` in CI. Inside Xcode: reads `CONFIGURATION`, `ARCHS`, `ACTION`, writes to `BUILT_PRODUCTS_DIR`, puts `~/.cargo/bin` on `PATH`, prints Xcode-style errors; an External Build System target now, a Run Script phase for the Network Extension in phase 9 |
| macOS → Linux | `scripts/build/linux.sh` with Apple `container` (falls back to docker / podman) | Native `arm64` Ubuntu container; `x86_64-unknown-linux-gnu` cross-compiled in it (`gcc-x86-64-linux-gnu` or cargo-zigbuild, glibc pinned to the base image or older) | `aarch64` Linux tests in the container; `--arch amd64` under Rosetta only as an optional extra while it exists |
| Windows x64 | `scripts/build/windows.ps1` (PowerShell 7, works on 5.1) | `x86_64-pc-windows-msvc` natively (MSVC Build Tools, Windows SDK; Npcap SDK from phase 6, WiX from phase 13) | Natively, admin for service and sensor tests |
| Windows x64 → Linux | `scripts/build/linux.sh --native` in WSL2 Ubuntu | `x86_64-unknown-linux-gnu` natively | `x86_64` Linux tests natively; WSL2's kernel also suits the eBPF work of phase 7 |
| CI | the same scripts | every release target | every target |

Status: `scripts/build/{config, common.sh, macos.sh, linux.sh, linux.Containerfile, windows.ps1}` exist.
Verified here: `macos.sh doctor / check / release / xcode` (universal binary from a minimal Xcode-like environment);
`linux.sh image / doctor / check / test / release --all-targets` with Apple `container` (native arm64 image, x86_64
cross-compiled, binaries need glibc 2.34; 359 tests pass on Linux). `windows.ps1` parses in PowerShell 7.4 and its
`doctor` runs; it has not run on Windows yet. Not verified: `linux.sh` with docker or podman, and in WSL2. CI doesn't
call the scripts yet.

## Later options (not in the totals)

Work that is designed and could be added at any time, but is not planned now.

| Option | What it adds over the plan | Effort | Before starting |
|---|---|---|---|
| **9A macOS Network Extension** | Every connection on macOS with its process, even the shortest; the app's signing identity (Team ID, bundle ID) per flow; the host name the app asked for; the first bytes without pcap; later, blocking verdicts | 13–17 days (~1,000 Swift, ~500 Rust: XPC bridge, container app), plus Apple's waits | Apple Developer Program; apply for the content-filter entitlement (weeks); notarization; user or MDM approval; the XPC security items (signing requirement both ways, size limits, fuzzed decoder) come back into scope. Kept ready: `macos/ScribeExtension/`, the draft XPC format in `testdata/events/macos-ne/`, FUN-SN04 |

## Not included
- **Tauri UI:** about 4–6k LOC (TypeScript + Rust), 20–30 days. Test folders and mock API data already exist.
- **Blocking connections:** nftables, Network Extension verdicts, WFP; about 15–20 days.
- **Opt-in MITM module for full URLs inside TLS:** about 15 days; would be a module (specs 7.4).
