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
| UI read-only, elevation, CSP | Read-only and elevation **met** (phase 16 step 3, 2026-12-17; reviewed in *Elevation for control calls* below); the desktop app's capabilities and CSP open (step 4) | `crates/api/src/access.rs`, `crates/daemon/src/elevation.rs` |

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
3. UI security (phase 16): elevation done and reviewed (step 3, below); the desktop app's capabilities and CSP with step 4.
4. ~~Fuzzing~~ done: Fuzz run `49421848556` (2026-12-14, commit `9d13a15`): 30 min per target, no crashes; TLS ClientHello 256 M inputs, HTTP request 196 M, DNS message 145 M, QUIC Initial 138 M (735 M in all). Before each release, as the plan says.

## Elevation for control calls (phase 16 step 3)

2026-12-17, the uncommitted change on top of `ff9f618`, in this review's style: what the change
must hold to, checked in the code and tests. Design: [ui-spec.md](ui-spec.md) 2.4 and decision 2.

| Requirement | Result | Where |
|---|---|---|
| No client can claim to be elevated | Met. Linux: scribed asks polkit itself about the process the transport identified (pid, start time and uid read at connect from `SO_PEERCRED` and `/proc/<pid>/stat`); nothing in the request is used. macOS: the only client input is the external form, which scribed turns back into an authorization and checks for the right without interaction, so it holds only if the client really obtained it. Windows: unchanged (the token decides); `uac` is only noted | `access.rs` `authorise`, `elevation.rs`, `unix.rs` `identify` |
| Root and `scribe-admin` never prompted; the OS asked only for others | Met: `allows()` first, the authoriser only after it; read calls never ask | `authorise`; test `root_and_admin_members_are_never_asked` (functional and integration) |
| Fails closed | Met: only polkit's `is_authorized = true` or a successful `AuthorizationCopyRights` give `Allowed`. No bus, polkit errors, an unreadable answer, no pid or start time, a prompt unanswered in 25 s (cancelled with `CancelCheckAuthorization`), a missing, malformed or oversized proof (over 256 bytes, refused before asking) are all refusals | `elevation.rs`, `authorise` |
| The polkit subject can't be swapped | Met: `unix-process` with pid, start time and uid. A pid reused by another process has another start time; a process that changed its uid since connecting (a setuid `exec` keeps pid and start time) is refused by polkit because the uid given no longer matches (the CVE-2013-4288 class) | `polkit::subject`; privileged test |
| scribed may ask after leaving root | Met: the action's `org.freedesktop.policykit.owner` is `unix-user:scribe`; checked on Ubuntu 24.04 (polkit 124): another user gets *only trusted callers…*, the owner gets an answer. A scribed run as another `[daemon] user` needs the policy edited (noted in the policy file) | `packaging/linux/io.github.savex.scribe.policy` |
| Every elevated call audited with how | Met: the audit record names the caller with `elevated=polkit` / `authorization` / `uac`, built by scribed from the grant (no client text); refusals audited as before, with the OS's reason | `api.rs` `control`; integration tests |
| The macOS proof doesn't leak | **Fixed in this review.** The external form is a bearer token for its 5 minutes. The client first sent it to any server `RootOrSelf` accepts, so a server run by the user's own account (a changed `SCRIBE_SOCKET`) could have captured and replayed it. Elevated calls that carry it now connect with `ServerCheck::Root` only (and refuse to send it otherwise); polkit sends nothing, so it keeps `RootOrSelf` | `ui-core/src/driver.rs` `start_action` |
| The proof is tied to the caller | **Accepted limitation.** scribed doesn't bind the authorization to the connecting process: whoever holds the form within its 5 minutes may use it. It exists only in the client's memory and on the root-checked socket; reading it needs the client's own account (or root), which could make the calls anyway | — |
| Not unprivileged-checkable on macOS | **Open (manual check).** scribed runs as `_scribe` after start; whether `AuthorizationCreateFromExternalForm` accepts a form from another user's process there isn't verified (hosted runners have no GUI session). If it doesn't, control calls are refused (`no-proof`) and the fall-back is `sudo` / `scribe-admin`, as before; the checklist in [status.md](status.md) covers it | — |
| No new denial of service | Met: a prompt holds one call (under the 30 s limit, 16 calls per connection) and the prompts appear in the caller's own session; refusals were audited before too | `limits.rs` |
| A made-up external form costs time | **Accepted.** securityd takes about 5 s to refuse 32 bytes that no authorization was externalized as (measured on the local Mac), and other securityd callers on the Mac are slower meanwhile (the trust-store test beside it went from ~5 s to over 15 s, so that check is an ignored test now). scribed checks in `spawn_blocking`, inside the 30 s call limit and the 16 calls per connection; a `scribe` member could keep a few blocking threads busy, nothing more (the same member can already open connections up to the limits) | `crates/daemon/src/elevation.rs` |
| Retained authorization | **Accepted.** `auth_admin_keep` (Linux) and the right's 5 minutes (macOS) let further control calls through without a prompt: on Linux for the caller's session (polkit keeps a process subject's authorization for its session), on macOS for the program holding the authorization. The same model as `sudo`'s timestamp; administrators can make the action `auth_admin` or `no` with a polkit rule, or change the right with `security authorizationdb` | policy file, right plist |
| Dependencies | No new crates: `zbus` 6.5 (already built for the Secret Service) with the same features; the Authorization Services calls are six `extern "C"` functions of `Security.framework` | `Cargo.toml`, `crates/api/src/authorization.rs` |

