# Security review against specs 12.1.1 (phase 14)

2026-12-14, against commit `8c072b8` plus the two fixes below. Each requirement of
[specs 12.1.1](specs.md) was checked in the code, packaging and workflows. Result: **met**,
**fixed** in this review, **deviation** (different from the spec text, accepted and recorded), or
**open** (still to do, with where it belongs).

## Local API (CLI / UI ↔ daemon)

| Requirement | Result | Where |
|---|---|---|
| Socket in a `0750` folder with the `scribe` group; socket mode not relied on | **Fixed.** A missing folder was created `0750`, but an existing one was used as found. `bind` now refuses a folder writable by group or others without the sticky bit, and so does the client before connecting (another user could swap the socket between the client's check and its connect) | `crates/api/src/unix.rs` (`check_folder`); test `a_socket_folder_others_may_write_is_refused_unless_sticky` |
| Named pipe: access list, `first_pipe_instance`, `reject_remote_clients` | Met | `crates/api/src/windows.rs` |
| Caller identity from the OS once per connection; claims in messages ignored | Met (`peer_cred`, pipe client token) | `unix.rs` `serve`, `windows.rs` |
| Clients check the server (socket owned by root; pipe served by SYSTEM or `NT SERVICE\scribed`) | Met | `check_server`, `GetNamedPipeServerProcessId` |
| Message size, call timeouts, concurrent streams | Met: 4 MiB, 30 s, 16 calls and 8 streams per connection | `crates/api/src/limits.rs` |
| `export` streams; the daemon never writes a client path | Met; the CLI writes the file `0600` as the caller | `daemon/src/api.rs` `export`, `cli/src/commands.rs` |
| Silencing controls admin only, audited, bounded, alerting | Met: every control call goes through `control()` (refusals audited); `max_hibernate`; `hibernated` alert | `daemon/src/api.rs`, `pipeline/mod.rs` |
| UI read-only, elevation, CSP | Open: phase 16 (decided in [ui-spec.md](ui-spec.md)) | — |

## macOS Network Extension (XPC)

Not applicable: option 9B (pcap + `libproc`) was chosen; the requirements stay for option 9A.

## Sensors and privileges (NFR-8)

| Requirement | Result | Where |
|---|---|---|
| Linux: capture rights on one thread, the rest dropped; no ptrace for paths | Met (phase 7) | `daemon/src/privileges.rs` |
| Parsers run after privileges are dropped | Met on Linux and Windows; **on macOS since 2026-12-15**: scribed continues as `_scribe` (installers) and a root helper (`scribed --privileged-helper`, `crates/daemon/src/helper.rs`) answers only three requests over a socket pair: the socket table (`libproc`), a process path, and a BPF device opened by libpcap, passed back with `SCM_RIGHTS`. Every packet is read and parsed by the unprivileged scribed (`scribe_sensor_pcap::bpf`); requests ≤ 4 KiB, interface ≤ 256 bytes, empty environment. The config stays root's (its folder too), so `_scribe` can't change what root reads at the next start; data moves to `<support>/data`. An existing config without `user` keeps root (the installers print the move) | — |
| systemd unit: `NoNewPrivileges`, `ProtectSystem=strict` + `ReadWritePaths`, `PrivateTmp`, `CapabilityBoundingSet`, `RestrictAddressFamilies`, `MemoryDenyWriteExecute` | Met | `packaging/linux/scribed.service` |
| `SystemCallFilter=@system-service` | **Deviation.** The unit uses a deny list (`~@clock @cpu-emulation @module @mount @obsolete @raw-io @reboot @swap`), because `@system-service` leaves out `bpf()` and `perf_event_open()`, which the eBPF sensor needs. `CAP_DAC_READ_SEARCH` / `CAP_SYS_PTRACE` stay in the bounding set for socket-table attribution while root (pcap fallback); they are dropped with root | same |
| Windows: service SID, not SYSTEM | Met (phase 8A step 3) | `scripts/install/windows/install-service.ps1`, MSI |

## Postgres sink, webhooks, threat lists

| Requirement | Result |
|---|---|
| TLS on with certificate checks off this machine; client certificates; insert-only roles with row-level security; own traffic tagged | Met (phase 12) |
| HTTPS only (`http://` to loopback), pinning, no redirects to other hosts, timeouts, size cap | Met (`crates/net`: same-origin redirects only, 307 / 308 for POST) |
| Signed webhooks (HMAC-SHA256, timestamp), secret by reference | Met (phase 11) |
| Threat lists: `sha256` / minisign, last good copy, entry cap | Met (phase 11) |

## Data at rest

| Requirement | Result |
|---|---|
| Database, spool, logs created `0600` / `0640` | **Fixed.** Modes came only from the systemd unit's `UMask=0027`; under launchd or a shell the umask is usually `0022`, so files were `0644` (packaged macOS installs were protected by their `0750` folders only). `scribed` now sets umask `0027` itself at start (Unix): files `0640`, folders `0750`. The library doesn't, so tests that run scribed in-process are unchanged |
| StrictModes for config, `data_dir`, `file:` secrets | Met (phase 5, `daemon/src/security.rs`; `scribe-secrets`) |
| `storage.encrypt` (SQLCipher, encrypted spool) | Open: phase 13 |
| URL hash key as a secret reference | Met |

## Tamper evidence, remote API, supply chain

| Requirement | Result |
|---|---|
| Audit chain with HMAC links; stops and crashes recorded; heartbeats | Met (phases 5, 10, 12) |
| No TCP listener | Met: no `TcpListener` outside the sensor conformance suite's test traffic |
| Signed `SHA256SUMS`, provenance, signed packages | Met in the Release workflow; real keys are the owner's (phase 13) |
| `cargo deny`; Actions pinned by SHA; `permissions:` in every workflow | Met: every `uses:` pinned, every workflow sets `permissions:`; `cargo deny` caught RUSTSEC-2026-0649 on 2026-12-14 (fixed in `8c072b8`) |

## Still open after this review

1. ~~macOS privilege split~~ done 2026-12-15 (root helper; see *Parsers run after privileges are dropped*). Root side checked on a Mac (arm64) on 2026-12-15: `pcap_sensor_conforms_through_a_handed_over_device` passed twice as root (the whole sensor suite through a read-only BPF descriptor). CI: Sensors run `49617998961` (2026-12-15, `88f5e1e`) green on every system; on macOS the hand-over test passed as root, and the install-script and `.pkg` checks saw scribed as `_scribe` and the helper as root (install, upgrade, `--purge`). Tests run `49614164886` green on Linux and Windows (its macOS job was dropped by GitHub: no arm64 runner within 15 min).
2. `storage.encrypt` (phase 13).
3. UI security (phase 16).
4. ~~Fuzzing~~ done: Fuzz run `49421848556` (2026-12-14, commit `9d13a15`): 30 min per target, no crashes; TLS ClientHello 256 M inputs, HTTP request 196 M, DNS message 145 M, QUIC Initial 138 M (735 M in all). Before each release, as the plan says.
