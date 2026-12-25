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
| UI read-only, elevation, CSP | Read-only and elevation **met** (phase 16 step 3, 2026-12-17; reviewed in *Elevation for control calls* below); the desktop app's capabilities and CSP **met** (step 4, 2026-12-18; reviewed in *Desktop app* below); the tray, `scribe://` links (navigation guard) and start at login **met** (step 5, 2026-12-19; *Desktop app, step 5* below) | `crates/api/src/access.rs`, `crates/daemon/src/elevation.rs` |

## macOS Network Extension (XPC)

Not applicable: option 9B (pcap + `libproc`) was chosen; the requirements stay for option 9A.

## Sensors and privileges (NFR-8)

| Requirement | Result | Where |
|---|---|---|
| Linux: capture rights on one thread, the rest dropped; no ptrace for paths | Met (phase 7) | `daemon/src/privileges.rs` |
| Parsers run after privileges are dropped | Met on Linux and Windows; **on macOS since 2026-12-15**: scribed continues as `_scribe` (installers) and a root helper (`scribed --privileged-helper`, `crates/daemon/src/helper.rs`) answers only three requests over a socket pair: the socket table (`libproc`), a process path, and a read-only BPF device passed back with `SCM_RIGHTS` (since 2026-12-24 on a `pktap` interface the helper creates for the chosen device and removes with the capture; its header adds the process names and ids of the same traffic). Every packet is read and parsed by the unprivileged scribed (`scribe_sensor_pcap::bpf`); requests ≤ 4 KiB, interface ≤ 256 bytes, empty environment. The config stays root's (its folder too), so `_scribe` can't change what root reads at the next start; data moves to `<support>/data`. An existing config without `user` keeps root (the installers print the move) | — |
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
| Signed `SHA256SUMS`, provenance, signed packages | Met; since 2026-12-19 every signature is made on the owner's Mac (`scripts/release/sign-local.sh`), so no signing key is stored on GitHub and a compromised workflow or account can't sign. Attestations cover the files CI builds (archives, MSI); the packages made from them at signing are covered by the signatures. Real keys are the owner's (phase 13) |
| `cargo deny`; Actions pinned by SHA; `permissions:` in every workflow | Met: every `uses:` pinned, every workflow sets `permissions:`; `cargo deny` caught RUSTSEC-2026-0649 on 2026-12-14 (fixed in `8c072b8`) |

## Still open after this review

1. ~~macOS privilege split~~ done 2026-12-15 (root helper; see *Parsers run after privileges are dropped*). Root side checked on a Mac (arm64) on 2026-12-15: `pcap_sensor_conforms_through_a_handed_over_device` passed twice as root (the whole sensor suite through a read-only BPF descriptor). CI: Sensors run `49617998961` (2026-12-15, `88f5e1e`) green on every system; on macOS the hand-over test passed as root, and the install-script and `.pkg` checks saw scribed as `_scribe` and the helper as root (install, upgrade, `--purge`). Tests run `49614164886` green on Linux and Windows (its macOS job was dropped by GitHub: no arm64 runner within 15 min).
2. `storage.encrypt` (phase 13).
3. UI security (phase 16): elevation done and reviewed (step 3, below); the desktop app's capabilities and CSP reviewed 2026-12-18 (step 4, below); the tray, `scribe://` links with a navigation guard and start at login reviewed 2026-12-19 (step 5, below).
4. ~~Fuzzing~~ done: Fuzz run `49421848556` (2026-12-14, commit `9d13a15`): 30 min per target, no crashes; TLS ClientHello 256 M inputs, HTTP request 196 M, DNS message 145 M, QUIC Initial 138 M (735 M in all). Six more runs one after another on 2026-12-19 (commit `c913c08`, runs `50423751386`, `50427432952`, `50430736037`, `50433905196`, `50436975536`, `50439962226`), all clean: 3,695 M inputs (HTTP request 1,308 M, TLS ClientHello 1,244 M, DNS message 622 M, QUIC Initial 521 M); with the first, 7 clean runs in a row, the release criterion of NFR-11. Before each release, as the plan says.
5. ~~The desktop app's own dependencies~~ covered 2026-12-20 (phase 16 step 7): `cargo deny` on
   `ui/src-tauri/` with `ui/src-tauri/deny.toml` and `npm audit` in the UI tests workflow.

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
| Not unprivileged-checkable on macOS | **Met (manual check, 2026-12-22).** scribed runs as `_scribe` after start, and `AuthorizationCreateFromExternalForm` accepts a form from another user's process there: control calls after the system dialog were applied and recorded with `elevated=authorization`. Hosted runners have no GUI session, so this stays a manual check | checklist in [status.md](status.md) |
| No new denial of service | Met: a prompt holds one call (under the 30 s limit, 16 calls per connection) and the prompts appear in the caller's own session; refusals were audited before too | `limits.rs` |
| A made-up external form costs time | **Accepted.** securityd takes about 5 s to refuse 32 bytes that no authorization was externalized as (measured on the local Mac), and other securityd callers on the Mac are slower meanwhile (the trust-store test beside it went from ~5 s to over 15 s, so that check is an ignored test now). scribed checks in `spawn_blocking`, inside the 30 s call limit and the 16 calls per connection; a `scribe` member could keep a few blocking threads busy, nothing more (the same member can already open connections up to the limits) | `crates/daemon/src/elevation.rs` |
| Retained authorization | **Accepted.** `auth_admin_keep` (Linux) and the right's 5 minutes (macOS) let further control calls through without a prompt: on Linux for the caller's session (polkit keeps a process subject's authorization for its session), on macOS for the program holding the authorization. The same model as `sudo`'s timestamp; administrators can make the action `auth_admin` or `no` with a polkit rule, or change the right with `security authorizationdb` | policy file, right plist |
| Dependencies | No new crates: `zbus` 6.5 (already built for the Secret Service) with the same features; the Authorization Services calls are six `extern "C"` functions of `Security.framework` | `Cargo.toml`, `crates/api/src/authorization.rs` |

## Desktop app (phase 16 step 4)

2026-12-18, the skeleton as committed in `48d1bb3` (`ui/src-tauri/`, `ui/src/`, `crates/ui-desktop`).
Design: [ui-spec.md](ui-spec.md) 2.4 and 4.

| Requirement | Result | Where |
|---|---|---|
| The web view never sees the socket | Met: the Rust side owns the `scribe-ui-core` driver; the web view gets `Screen` JSON through one event and five commands | `ui/src-tauri/src/main.rs`, `crates/ui-desktop` |
| Only the app's own commands | Met: one capability, `main`, with exactly `allow-screen`, `allow-key`, `allow-click-row`, `allow-set-rows`, `allow-export` (the app manifest in `build.rs`) and `core:event:allow-listen` / `unlisten`; no `core:default`, no window, path, menu or webview permissions | `capabilities/main.json`, `build.rs` |
| No shell, fs, http, updater; notifications stay with `scribe notify` | Met: the only plugin is the dialog, and the save dialog is opened from Rust, so the web view has no dialog permission and never names a path; `tauri-plugin-fs` is compiled in as the dialog's dependency but not registered | `Cargo.toml`, `main.rs` `export` |
| Command input can't do more than a key press | Met: `key` takes a `KeyboardEvent.key` name and turns it into one `Key` (single non-control characters and a fixed list of named keys; anything else is ignored); `click_row` an index the `Ui` bounds-checks; `set_rows` clamped to 1–200; `export` takes no argument | `crates/ui-desktop/src/lib.rs` `key_from_dom`, `set_rows` |
| Control calls elevated, never by the web view | Met: the same `Ui` and driver as `scribe tui`: read-only by default, elevation by scribed asking the OS (step 3); nothing in the web view can set `elevated` | `scribe-ui-core` |
| Strict CSP, no remote content, no inline script | Met: `default-src 'self'`, `script-src` / `style-src` / `img-src` / `font-src 'self'`, `connect-src ipc: http://ipc.localhost`, `object-src` / `frame-src` / `worker-src 'none'`, `base-uri` / `form-action 'none'`; the built assets have no inline styles (meters are `<progress>`) or scripts; fonts and icons are bundled | `tauri.conf.json`, `ui/src/app.css` |
| No script injection from data | Met: host names, alert notes and every other string from scribed are drawn as text (Svelte escapes it); no `{@html}`, `innerHTML`, `eval` or links in `ui/src/` | `ui/src/lib/*.svelte` |
| Prototype pollution, global API | Met: `freezePrototype` on, `withGlobalTauri` off (the front end imports `@tauri-apps/api` from its own bundle) | `tauri.conf.json` |
| Development settings stay in development | Met: `devCsp` (inline styles, Vite's socket on 127.0.0.1:5173) applies to `tauri dev` only; release builds use `frontendDist` | `tauri.conf.json` |
| Navigation away from the app | **Met for step 4, guard in step 5.** The front end has no links or forms, and a page from any other origin would get no IPC (the capability names no `remote` URLs). Step 5 added the `on_navigation` guard (below) | — |
| Export written as the user | Met: the dialog's path, written by the app with mode `0600` on a new file (`write_private`, as `scribe export`). **Accepted:** an existing file chosen in the dialog is truncated and keeps its own mode; the user picked it in the save dialog | `scribe-ui-core` `action::export` |
| Settings file | Met: `view.json` in the app's config folder holds only view settings (refresh, sort, filter, window, names, freeze), read through `ViewSettings::checked`; no secrets or socket paths | `crates/ui-desktop/src/prefs.rs` |
| Dependencies | Tauri 2.13 and its dialog plugin in their own workspace and `Cargo.lock` (`ui/src-tauri/`); **Met (step 7, 2026-12-20):** the UI tests workflow runs `cargo deny --manifest-path ui/src-tauri/Cargo.toml --locked check` (its own `deny.toml`: the main policy plus per-crate exceptions, MPL-2.0 for five crates of Tauri's HTML handling and dirs, CC0-1.0 for tiny-keccak) and `npm audit` (any finding fails); both clean on 2026-12-20 | `ui/src-tauri/Cargo.lock`, `ui/package-lock.json` |

## Desktop app, step 5: tray, links, start at login (phase 16)

2026-12-19, step 5 (`ui/src-tauri/`, `ui/src/`, `crates/ui-desktop`, `crates/ui-core/src/uac.rs`).
Design: [ui-spec.md](ui-spec.md) 4 and the step 5 notes in section 8.

| Requirement | Result | Where |
|---|---|---|
| Navigation away from the app | Met: a navigation-guard plugin (`on_navigation`) lets a web view go only to `tauri://localhost` and `http(s)://tauri.localhost` (the exact origin, then `/`, `?`, `#` or nothing: `tauri://localhost.example.com` is refused), and in debug builds to Vite's `http://127.0.0.1:5173`; everything else (remote pages, `file:`, `data:`, `javascript:`, `scribe://`) is refused. Tested | `scribe_ui_desktop::navigation_allowed`, `main.rs` `navigation_guard` |
| `scribe://` links can't do more than open a page | Met: `parse_link` takes only `scribe://alert/<1–20 digits>` and `scribe://host/<name>` (letters, digits, `.-_:`, at most 253, lower-cased; at most 300 characters in all, an optional trailing `/`); anything else, query strings and fragments included, changes nothing. A link opens the alert or the host's drawer and shows the window: no control call, no key. Any program on the computer can open such a link, so that is all a link may do. Tested | `crates/ui-desktop/src/lib.rs` `parse_link`, `Desktop::open_link` |
| A second start hands its link over, nothing else | Met: the single-instance plugin (with its deep-link feature) sends the second start's link to the running app and shows its window; its other arguments and working folder are ignored | `main.rs` |
| Tray popover | Met: its own window `tray` with its own capability: `allow-screen`, `allow-control`, `allow-show-main` and the event listener, nothing else; `control` takes one of five fixed names (anything else does nothing), each going through the same elevation as the Settings page. Same CSP and page origin as the main window | `capabilities/tray.json`, `scribe_ui_core::ui::Control` |
| Plugins used from Rust only | Met: the deep-link, single-instance and autostart plugins are registered, but no capability grants any of their commands; the web view turns start at login on or off only through the app's own `set_autostart(bool)` | `capabilities/main.json` |
| Start at login | Met: off by default; when turned on, a LaunchAgent (macOS), a `.desktop` file in `~/.config/autostart` (Linux) or the user's Run key (Windows), all per user, starting `scribe-desktop --tray`; no system-wide entry, no service | `main.rs` `set_autostart` |
| Windows control (UAC) | Met: a control action the user may not make runs `scribe.exe` from the app's own folder (never a `PATH` lookup) through `ShellExecuteExW` with `runas`, arguments built from the action alone (fixed words, numbers, host names after `--`) and quoted by Windows' rules; the app waits for it and reports its exit code. Actions with no CLI form say *use an elevated terminal* | `crates/ui-core/src/uac.rs` |
| Strict CSP, no inline styles | Met: the Overview and drawer charts are SVG drawn with attributes (no `style`), checked by a component test; the Settings TOML is shown as text in a `<pre>` | `ui/src/lib/Chart.svelte`, `ui/tests/components/pages.test.ts` |
| Links registered at run time | **Accepted:** on Linux (and Windows debug builds) the app registers the scheme itself on start (a `.desktop` file in the user's folder); the Windows and macOS installers register it in step 8. Another program registering `scribe://` first would receive the links: they carry only an alert id or a host name | `main.rs` |

## Config editor and module switch (2026-12-21)

2026-12-21 (`crates/api/src/config_file.rs`, `crates/daemon/src/config/edit.rs`, `crates/cli/src/config_edit.rs`,
`crates/ui-core/src/uac.rs`, `ui/src/lib/SettingsView.svelte`). Design: [ui-spec.md](ui-spec.md) 2.7. Before this,
Settings was read-only and the desktop had no way to change `scribe.toml`; the owner asked for an in-place editor and
module switches and chose the elevated CLI as the writer.

| Requirement | Result | Where |
|---|---|---|
| scribed gains no write access to its config | Met: scribed only reads (`GetConfigFile`, `CheckConfig`, read access); the file is written by `scribe` running as root / Administrator after the OS prompt (UAC, `osascript … with administrator privileges`, `pkexec`) | `config_edit.rs`, `uac.rs` `elevated` |
| Secrets never reach the web view or the client | Met: the text is redacted by scribed (`<set>` for the values of `SECRET_KEYS`, which hold secrets and references such as `keychain:…`, and for URL passwords); the CLI puts saved values back from the file by key path (array entries by `name`, else index); `<set>` where the file has none is refused, not written. `CheckConfig` checks the redacted text first, so its problems can't quote a secret; a problem only a restored secret causes is reported without it | `config_file.rs` `redact` / `restore`, `edit.rs` `check` |
| An administrator click can't redirect data or access | Met: `LOCKED` keys are refused by `CheckConfig` and again by the CLI before writing: `data_dir`, `daemon.user`, `api.*`, `storage.state.*`, the spool folder, each sink's kind, name, path, URL and TLS files, `log.file`, `log.output`, every secret and reference. The page says these are changed in the file with scribed stopped | `config_file.rs` `LOCKED`, `locked_changes` |
| Lost updates and torn writes | Met: the edit carries the SHA-256 fingerprint of the bytes it was made from; the CLI refuses a file that changed (exit 3). The write is a temp file in the same folder, owner and mode copied (`fchown`), renamed, folder `fsync`ed; on Windows `ReplaceFileW`, keeping the ACL | `config_edit.rs` `write_in_place` |
| A bad edit can't leave scribed broken | Met: checked by the running scribed before writing; after writing, `Reset{config}` (audited); if scribed refuses it, the old file is put back (exit 6). A restart needed by the change is done by the CLI and waited for (30 s, exit 8) | `config_edit.rs` `apply` |
| The temp file handed to the elevated CLI | Met: written by the app `0600` in its own temp folder, removed after the run. **Accepted:** a process of the same user could swap it between write and read; it runs as that user already, and scribed's checks and the locked keys still apply | `uac.rs` `write_edit` |
| macOS prompt argument quoting | Met: every argument single-quoted for `do shell script` (embedded `'` as `'\''`), the command an absolute path; exit -128 means cancelled | `uac.rs` `elevated` |
| Web view input | Met: new commands take the editor text (bounded by scribed's 1 MiB limit), a module id that `action::check` requires to be a module scribed reports, and a tab index the `Ui` bounds-checks; the capability lists each command by name | `capabilities/main.json`, `action.rs` |
| Text size and drawer width | Met: kept in the web view's `localStorage`, numbers snapped to fixed lists; applied by attribute and class, so the CSP's no-inline-style rule holds (the tests assert no `[style]`) | `ui/src/lib/prefs.svelte.ts` |
