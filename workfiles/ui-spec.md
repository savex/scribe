# User interfaces (`scribe tui` and the desktop app) — draft spec

**Status:** Draft (2026-12-14), plan phase 16, **steps 1–3 done 2026-12-17** (`crates/ui-core` with the API
additions of 2.5, `scribe tui`, and elevation for control calls), **step 4 done 2026-12-18** (the desktop
skeleton: `crates/ui-desktop`, `ui/src-tauri/`, `ui/src/`), **steps 5b and 5c code done 2026-12-20** (live view tiers A and B), **step 6 code done 2026-12-20** (the kperf page and the column sets), **step 7 code done 2026-12-20** (Playwright, the `tauri-driver` smoke test, `cargo deny` / `npm audit` in the UI tests workflow), **step 8 code done 2026-12-21** (packages, the Release workflow, user docs; Release dry run `50854076543` green); live-view additions from htop, atop and nettop
added 2026-12-18 (2.6, steps 5b and 5c); gaps in section 8's notes. Every value here is **Proposed** until the phase
starts; the choices in section 10 were decided on 2026-12-14 (the recommendations were accepted). Supersedes the short notes in
[specs.md](specs.md) 6.4 and the *UI (after M3)* paragraph of the plan.

Mockups: [ui_mockup/tui.html](ui_mockup/tui.html) (terminal) and
[ui_mockup/tauri.html](ui_mockup/tauri.html) (desktop and tray). Mock API data:
[ui/tests/mocks/api-scenarios/](../ui/tests/mocks/api-scenarios/).

## 1. Purpose and scope

Two interfaces over the same local API, built in this order:

1. **`scribe tui`**: a full-screen terminal UI inside the `scribe` binary, for servers over SSH and
   for anyone at a terminal. No installer, no code signing, no web engine.
2. **Desktop and tray app** (Tauri 2): a window, a tray / menu-bar popover, and the same pages,
   for desktop users who don't live in a terminal.

Both are clients only: they read and control through `scribed`'s local API (specs 6.3), never open
the databases, never capture, and keep working against `MockApiServer`. The daemon and CLI never
depend on them.

Out of scope for phase 16: editing the config file from a UI (only the calls the API already has:
mode, hibernate, baseline, acknowledge, reset, module calls), profile switching (no `SetProfile`
call yet; the profile is shown read-only), auto-update (it would be outgoing traffic; updates come
with the packages), languages other than English, mobile.

## 2. Shared design

### 2.1 Layout (both)

As in the mockups (reworked 2026-12-14):

- **Summary, 5 lines, `top` style**, above every page: version, clock, uptime, run state, mode,
  profile, refresh; flows (total, new/s, payload/s, DNS/s, dropped, QUIC held); hosts (total, new,
  plaintext, unresolved, alerts open / acked); sensor (name, attribution %, queue and cache meters,
  batch); storage per sink, modules, scribed's CPU and memory. Critical metrics (specs 6.2.1) turn
  their field red and are listed first in the status bar.
- **Pages:** Keys, Hosts (with details), Alerts, Programs, then one page per enabled module (url,
  encdns, heartbeat, kperf; every module built in is listed, the ones that are off dimmed), then
  Doctor (2.8). The desktop adds Overview and Settings (the config editable in place, 2.7).
- **Status bar:** switch countdowns, messages (one at a time, newest wins; several applied together
  are joined), connection state.
- **Key line** (HIEW style): page numbers and the main switches; clicking works on the desktop.

### 2.2 Switches

A switch applies after a **3-second countdown** in the status bar; pressing the key again moves to
the next value and restarts the countdown, Enter applies now, Esc cancels, several can count down
together.

| Key | Switch | Values | Kind |
|---|---|---|---|
| `m` | mode | learn / caution / alert, as a choice (2026-12-21): `m` opens it in the status bar, `l` `c` `a` pick, Esc keeps; Alt+L / Alt+C / Alt+A pick at once; each pick counts down as a switch | control (`SetMode`) |
| `h` | hibernate | off / 15m / 1h / 4h (capped by `daemon.max_hibernate`) | control (`Hibernate` / `Wakeup`) |
| `i` | refresh interval | 1s / 2s / 5s / 10s | view |
| `w` | chart window | 1h / 24h / 7d | view |
| `s` | host sort | last seen / connections / sent / name | view |
| `f` | host filter | all / new / plaintext / unresolved / alerted | view |
| `t` | connection type (2026-12-25) | all / one type (`https`, `dns`, `ssh`, …); the desktop has a picker beside the filter buttons | view |
| `z` | freeze | live / frozen | view |
| `o` | kperf section mode | off / demand / log | control (kperf, phase 15) |
| `c` | kperf capture | off / 10s / 60s / 5m | control (kperf, phase 15) |

Sort, filters and grouping (`s` `f` `t` `x` `g`, `SwitchKey::at_once`) apply without a countdown, and the
names switch `n` is gone (2026-12-29): the API never had addresses to show. Programs has the `/` search of Hosts (by path, whatever the case, in the
app; 2026-12-29). Alerts has a cleanup of its own (`CleanupBox.svelte`, shared with Settings).

Every filter that is on has a ✕ of its own on the desktop (`FilterButton.clear`, the chips by the title;
2026-12-28). Settings' *Mode* card shows the picked mode as remembered beside scribe.toml's (`mode_picked`).

A list's switch works only on a page that shows the list (`works_on` in `ui.rs`, 2026-12-28): elsewhere
it, like any other key of another page, says where it works and changes nothing. The key line shows `d`,
`x` and `F` on Hosts and Programs only, and `g` on Hosts (desktop; the terminal's footer names it).

Other keys: `1`–`9`, `0` pages; `?` / F1 keys; `j k ↑ ↓` move; Enter open; Esc back; `a`
acknowledge; `b` add to baseline; `/` search hosts; `q` quit (TUI). The `p` (profile) switch of the
mockups waits for a `SetProfile` call. View switches are remembered per user (TUI:
`~/.config/scribe/tui.toml`; desktop: the app's settings store), never in scribed.

### 2.3 Shared crate `scribe-ui-core`

One Rust crate holds everything that isn't drawing, so the two interfaces behave the same and are
tested once:

- **Connection:** the existing `scribe-api` client (server check, limits), reconnect with back-off
  (1, 2, 5 s; "Can't reach scribed" state), `api_version` check (`version-mismatch` scenario).
- **Data:** polls `GetStatus` at the refresh interval, follows `WatchAlerts` (reconnects after a
  daemon restart), pages hosts (`ListHosts`, 200 per page, only the visible window plus one page),
  `ListHostHours` for charts, module calls for module pages. Redraws are coalesced to the refresh
  interval, so an alert burst (100/s) costs one redraw per interval.
- **View models:** one plain struct per page and for the summary, status bar and key line
  (`serde::Serialize`), built from API messages; formatting of numbers, bytes, ages, meters and
  sparklines lives here.
- **Switch state machine:** countdowns, cycling, Enter / Esc, messages; driven by `scribe_core::Clock`
  so tests control time.
- **Actions:** acknowledge, baseline add / remove, mode, hibernate, reset, export (written by the
  client as the user, as the CLI does), module controls; each returns a message for the status bar
  and is refused up front with the reason when the caller isn't allowed (2.4).

### 2.4 Read-only by default, elevation for control

The user running a UI is normally in the `scribe` group (read calls). Control calls need
`scribe-admin`, and specs 12.1.1 asks the desktop app for elevation instead of permanent
membership. Proposal (decision 2 in section 10): **the daemon asks the OS**, so no client can claim
to be elevated:

| System | How a control call is allowed for a `scribe` member |
|---|---|
| Linux | scribed calls polkit `CheckAuthorization` (D-Bus, `zbus`) for action `io.github.savex.scribe.control` about the calling process (pid + start time from `peer_cred`) with user interaction allowed; the user's polkit agent shows the password dialog (desktop) or `pkttyagent` asks in the terminal (TUI). Policy file from the packages: `auth_admin_keep` (5 min). |
| macOS | The client obtains the Authorization Services right `io.github.savex.scribe.control` (rule `authenticate-admin`, 5 min, added by the `.pkg`) and sends its external form with the call; scribed, as root, checks it (`AuthorizationCreateFromExternalForm` + `AuthorizationCopyRights` without interaction). Over SSH there is no GUI session: the TUI says to use `sudo` or join `scribe-admin`. |
| Windows | The desktop app runs the matching `scribe.exe` command elevated (`ShellExecuteExW` `runas`: the UAC prompt) and shows its result; the pipe ACL already admits Administrators. The TUI says to start an elevated terminal. |

Members of `scribe-admin` and root never see a prompt. Every elevated call is audited as now, with
`elevated = polkit | authorization | uac` in the audit record (as `elevated=polkit` in the caller's
description, step 3). This is a daemon change (access
policy, audit field, polkit and Authorization Services code) and gets its own review in the phase 14
security review's style.

### 2.5 API additions (additive, `API_VERSION` stays 1)

| Call | Why | Notes |
|---|---|---|
| `ListProcesses(offset, limit, sort)` | Programs page without loading every host | From the per-process counters (`process_hosts`); `hosts`, `conns`, `bytes_out`, `new_hosts`, `last_seen_ms` |
| `ListHosts` gains `sort`, `filter` (new / plaintext / unresolved / alerted) and `process` | Server-side sort and filter for 10,000 hosts | Defaults keep today's order |
| `GetConfig` (read only) | Settings page | The loaded config as TOML with secret values and references replaced by `<set>`; `scribe` group |
| `WatchStatus(interval)` | Not added | Polling `GetStatus` at 1–10 s is enough; reconsider if profiling shows a cost |
| Elevation proof | 2.4 | macOS external form in request metadata; nothing on the wire for Linux and Windows |

The mock API scenarios and `MockApiServer` gain the same calls; the `ui_mocks` smoke test keeps the
JSON in step with `proto/`.

### 2.6 Live view (ideas from htop, atop and nettop, added 2026-12-18)

The screens already read like `top` (summary in the header, a sorted live list, a key line). These
additions borrow what those tools do around it: telling what changed since the last refresh from
running totals, drilling down from a program to its connections, and keeping track of a row while
the list re-sorts. All are **Proposed**. Tier A lives in `scribe-ui-core` only, so the TUI and the
desktop get it together; tier B uses API calls that already exist; tier C needs daemon or API work
and is not in the totals of section 8. New display settings are switches as in 2.2 (countdown,
saved in the view settings); keys are chosen not to clash with the ones in use (`a b B c f h i j k
m n o q s w z /`).

| # | Tier | Feature | From | What | Key | Needs | Step |
|---|---|---|---|---|---|---|---|
| 1 | A | Rates since the last refresh | atop, nettop `d` | `conns/s` and `sent/s` from the difference between two polls, beside or instead of the totals | `d` switch: totals / per second | ui-core keeps the previous poll | 5b |
| 2 | A | Active only | atop `a` | hide hosts and programs with nothing since the last refresh | `x` switch: all / active | rates (1) | 5b |
| 3 | A | Follow the row | htop `F` | the cursor stays on the selected host or program when a live sort moves it | `F` | stable row ids in the page model | 5b |
| 4 | A | Sort column in the header | htop `<` `>` `I` | arrow on the sorted column (`conns▼`); `<` `>` step through the sort values, `r` reverses; on the desktop a click on a header sorts | `<` `>` `r` | `sort` switch gains a direction | 5b |
| 5 | A | Colour past a limit | atop | a summary item turns warning / error when it crosses a limit: `dropped` > 0, a store not `ok`, `quic held` rising, a sensor not `ok`, spool growing | — | limits in `format`, a tone per summary item | 5b |
| 6 | A | Trend lines | — | the last 30 polls as a sparkline after `new/s` in the summary and as a column on hosts and programs | — | ring buffer per row in ui-core, capped with the host window | 5b |
| 7 | A | Mark rows, act on all | htop Space `U` | mark rows, then `b` / `B` / `a` act on every marked row (one confirmation, one audited call each) | Space, `U` unmark all | marks in the page model | 5b |
| 8 | B | Program → host tree | nettop, htop `t` | on Programs, `→` / `←` open and close a program's hosts in place, with their counters and flags; Enter still opens the full host list | `→` `←` | `ListHosts(process)` | 5c |
| 9 | B | Group by domain | — | fold `api.example.com` and `docs.example.com` under `example.com` with summed counters | `g` switch: hosts / domains | a public-suffix list (`psl` crate or a bundled list) | 5c |
| 10 | B | Column sets | atop `g` `n` `d` views | per page: *traffic* (conns, sent, rates, trend), *security* (TLS / plain, SNI, ECH, flags, score), *quality* (handshake, DNS, RTT, retransmits from kperf) | `v` switch | kperf calls (phase 15) for *quality* | 6 |
| 11 | C | History | `atop -r` | step through earlier intervals with `t` / `T`: lists as they were at a time (*what connected at 03:00?*) | `t` `T` | an API query at a point in time over `local-history` | after v1 |
| 12 | C | In and out | nettop | `recv` next to `sent` | — | received byte counts from every sensor (check first) | after v1 |
| 13 | C | Filter by interface | nettop | Wi-Fi / wired / VPN, hide loopback | `filter` values | the interface recorded per flow | after v1 |

Rates (1) come first: the trend lines, active only and the *traffic* column set build on them.
The TUI's expected screens (`testdata/ui/tui/`) and the view-model fixtures change with tier A, so
it lands before step 7 freezes the screens in Playwright.

### 2.7 Config editor and module switch (added 2026-12-21)

The owner asked for the config to be editable in place and for modules to be turned on and off from
the UI. scribed can't write `scribe.toml` (root-owned, `0640 root:scribe` on Linux, read-only to the
Windows service) and shouldn't: the write goes through the **elevated `scribe` CLI**, the same way as
the Windows control calls (UAC), and on Linux and macOS through `pkexec` and the macOS administrator
prompt (decided with the owner, 2026-12-21).

- **Read:** `GetConfigFile` (read access) gives the file's text with every secret, secret reference
  and URL password as `<set>`, its path, a SHA-256 fingerprint of its bytes and the note on what can
  be changed here. `CheckConfig(toml, fingerprint)` runs scribed's own load checks on an edited text
  and says which sections a reload applies at once and which need a restart, which locked settings
  it changes and whether the file changed since (stale). Problems carry line and column and never
  quote a secret (the checks read the redacted text). Text over 1 MiB is refused.
- **Editor (desktop):** *Edit* on the config card opens a text area with the redacted file; scribed
  checks it once typing pauses (400 ms). Save is enabled only when that check of this very text
  passed; Cancel re-reads the file. The terminal UI has no editor (it shows the file and the note).
- **Save:** the app writes the edit to a `0600` temp file and runs `scribe daemon config save FILE
  --base FINGERPRINT` elevated. The CLI refuses a changed file (exit 3), checks with scribed (4
  invalid, 5 locked), puts `<set>` values back from the file by key path (array entries by `name`,
  else index), writes atomically keeping owner, mode and comments (Unix: temp, `fchown`, rename,
  directory `fsync`; Windows: `ReplaceFileW`, keeping the ACL), calls `Reset{config}` (audited) and
  restores the old file if that fails (6), restarts the service when a change needs it and waits up
  to 30 s for scribed to answer (8). Exit 7: not allowed.
- **Locked settings** (changed only in the file itself, with scribed stopped): `data_dir`, `[daemon]
  user`, all of `[api]`, `[storage.state]`, the spool folder, each sink's kind, name, path, URL and TLS
  files, the log file and output, and every secret and secret reference. They decide where data goes
  and who may call scribed, so an administrator click in the app must not redirect them.
- **Module switch:** a switch on each module page (`e` in both UIs). The desktop runs `scribe
  modules enable|disable -- ID` elevated: it edits `[modules] enabled` (comments kept), checks and
  writes as above and restarts scribed, since a reload does not start or stop modules (a changed list
  is reported as `needs_restart: modules.enabled`). The terminal UI says the command instead: an OS
  prompt can't share the terminal.
- **Text size and drawer (desktop only):** *Settings > Text size* 90 / 100 / 110 / 125 / 150 %
  (`html[data-scale]` sets `--scale`; no inline styles under the CSP); the host details widen by
  dragging their left edge (280–1,000 px in 20 px steps, `dw-<px>` classes) or expand over most of the
  page. All three are kept in the web view's `localStorage` (`scribe.prefs`).

### 2.8 Doctor (added 2026-12-21)

A page, last in the sidebar (no number key in the desktop; the terminal UI has it in the tabs), that
says why scribe might not be working and what to do, errors first. Built in `scribe-ui-core`
(`doctor`) from the connection state, the status, modules, storage and the capture adapters, plus
facts the app reads on the computer (`LocalFacts`: its version, Npcap on Windows, the OS whose
commands it quotes), so it works when scribed is unreachable. Items: Npcap missing; scribed not
running or unreachable (how to start it per OS); the socket refused (not in `scribe`, or not signed
in again, and how to check); a different API or app version; hibernating; a fallback sensor; no
adapter captured or none connected; no flows after 2 minutes; state store and sinks; critical
metrics not covered above; modules off, failed or unhealthy; access refused. The expected screens
and fixtures use neutral facts (no app version, Linux commands) so they are the same on every OS.

## 3. `scribe tui`

| Item | Value |
|---|---|
| Where | `crates/cli` module `tui`, feature `tui` (on by default); `scribe tui [--socket] [--page N]` |
| Libraries | `ratatui` + `crossterm` (Linux, macOS, Windows terminals); MSRV checked when added (both are below 1.89 today) |
| Size | 100 × 30 is the design size; narrower than 80 columns drops the sparkline and flags columns; under 24 rows the summary shrinks to 2 lines |
| Colour | 16-colour palette that reads on dark and light terminals; `NO_COLOR` honoured; `--ascii` for terminals without block characters |
| Mouse | Optional (click tabs, rows and key-line blocks); off with `--no-mouse` |
| Terminal state | Raw mode and the alternate screen are restored on exit, on panic (hook) and on SIGTERM / Ctrl-C |
| Cost | Target under 1 % of one core at 2 s refresh with 10,000 hosts; memory under 30 MB. **Met** (macOS arm64, 2026-12-22, `scribe-mock-api --live many-hosts`): 0.2 % on Hosts, 0.3 % by domain, 11–14 MiB resident |

## 4. Desktop and tray app

| Item | Value |
|---|---|
| Where | `ui/` (already holds the test plan and mocks): `ui/src-tauri/` (Tauri shell, a workspace of its own), its command layer `crates/ui-desktop` (uses `scribe-ui-core`), `ui/src/` (front end) |
| Framework | Tauri 2; front end in TypeScript with **Svelte 5** + Vite (decision 1); Vitest + Testing Library and Playwright as `ui/tests/README.md` already plans |
| IPC | Tauri commands return the view models of 2.3 as JSON; the front end only draws and sends keys / clicks. Events push status-bar messages and alert-stream updates |
| Security | Tauri capabilities allow only the app's own commands plus the dialog (save file for export) and notification plugins; no shell, fs, http or updater plugins; strict CSP (`default-src 'self'`, no remote content, no inline script); the web view never sees the socket |
| Window | Navigation with a Modules section, summary, page, status bar, key line (mockup); light / dark from the system; minimum 900 × 600; keyboard for everything |
| Tray | Popover: run state, mode, today's connections, open alerts, latest alert, *Open scribe*, *Pause 1 h* (elevation); icon shows state (recording / hibernating / degraded / not reachable) |
| Notifications | Stay with `scribe notify` (decision 5). The app does not notify; it registers `scribe://alert/<id>` so a notification click opens the alert |
| Start | Optional start at login (off by default), into the tray |
| Web engine | WebKitGTK 4.1 (Linux, a package dependency), WKWebView (macOS), WebView2 (Windows 10 / 11, preinstalled; the installer checks and points to Microsoft's installer if missing, never downloads it itself) |
| Cost | Target idle under 1 % CPU and under 200 MB memory (web view included). **Met** in the tray (macOS arm64, 2026-12-22, the same mock, all its processes): 0.08 % of a core, about 120 MB; before, about 4.4 %, as hidden windows drew every refresh: screens now go only to the windows that show (`Shown` in `crates/ui-desktop`), and one that opens gets the current screen first. With the window open 3.2 %, about 165 MB |

## 5. Pages

| Page | TUI | Desktop | Data |
|---|---|---|---|
| Keys | yes | yes | static + switch table |
| Overview | summary only | KPIs, connections per hour, busiest hosts, latest alerts, daemon card | `GetStatus`, `ListHosts`, `ListHostHours`, `ListAlerts` |
| Hosts | list, details (programs, chart, url requests) | list, side drawer | `ListHosts`, `ListHostHours`, `Url.List` |
| Alerts | list, notes, `a`, `b` | same | `ListAlerts`, `WatchAlerts` |
| Programs | list, Enter → hosts of the program | same | `ListProcesses`, `ListHosts(process)` |
| url, encdns, heartbeat | module pages | same | module services, `GetModule` |
| kperf | sections beside the summary, live view, captures (kperf-spec 12) | same | `WatchModule` (views `summary` for the summary, section names for a section), `StartCapture`, `SetModuleConfig`; the summary's rows as `scribe kperf summary` prints them (kperf step 11, 2026-12-16) |
| Settings | — | config with an in-place editor (2.7), text size, mode (radio buttons), hibernate, reset, capture adapters (a box each, or every connected one), the history (sizes, *Clean up now…* with a count before the second yes, keep-rule editor; desktop only by the user's choice, the terminal has `scribe storage`), export, about | `GetStorage`, `PruneHistory`, `EditKeepRules`, `GetConfig`, `GetConfigFile`, `CheckConfig`, `ListInterfaces`, controls, `SetInterfaces`; saving through the elevated `scribe daemon config save` (2.7) |
| States | daemon down, version mismatch, hibernating banner, first launch, module failed | same | mock scenarios |

## 6. Packaging

| Item | Value |
|---|---|
| TUI | Ships inside `scribe` in every existing package and archive; nothing new |
| Linux | Separate package `scribe-desktop` (`.deb`, `.rpm` through nfpm; depends on `scribe` and WebKitGTK 4.1), desktop file, icons, polkit policy (the policy itself ships with `scribe`, so the TUI can use it too) |
| macOS | `Scribe.app` in the existing `.pkg` as an optional choice, signed with the Developer ID and notarized with the rest; the Authorization Services right is added by the `.pkg` |
| Windows | A feature in the existing MSI, off by default (picked in the MSI's feature list, or `DESKTOP=1`; Settings > Apps > Modify removes only the app or everything); Authenticode signing needs a code-signing certificate the owner doesn't have yet (decision 3); unsigned, SmartScreen warns |
| Release | Release workflow builds the app on each system (Tauri bundler not used for installers; the existing nfpm / WiX / pkgbuild scripts take the binary) |

## 7. Tests

| Tag / tool | What |
|---|---|
| functional (`scribe-ui-core`) | View models from every mock scenario; formatting; switch state machine with `FakeClock` (countdown, cycle, Enter, Esc, several at once); reconnect and version-mismatch states; burst coalescing |
| functional (TUI) | `ratatui` `TestBackend`: each page and state rendered to text and compared with expected screens in `testdata/ui/tui/` (written by `scripts/gen-tui-screens.sh`, checked up to date by the same test); key handling; narrow and short terminals; `NO_COLOR` |
| integration (`scribe-tests`) | `scribe-ui-core` against `MockApiServer` over the real transport for each scenario; control calls change the mock's state; `ListProcesses` / `GetConfig` against a real `scribed` |
| integration, privileged (Sensor tests, Linux) | polkit: allowed with a test rule (a JavaScript rule in `/etc/polkit-1/rules.d/` for a test user: polkit 0.106 and later, Ubuntu 24.04 has 124; the `.pkla` local authority with `ResultAny=yes` is the older form), refused without; audit field set |
| manual (macOS) | Authorization Services prompt and the external-form check; checklist in `workfiles/status.md` (hosted runners have no GUI session to answer the prompt) |
| Vitest | Components (host table, counters, switch countdown, alert list) with view-model fixtures; empty / loading / error states |
| Playwright | Front end in Chromium with Tauri IPC mocked from view-model JSON generated by `scribe-ui-core` from the mock scenarios (`ui/tests/mocks/view-models/`, checked up to date); flows of `ui/tests/README.md`; screenshots light / dark, narrow, long names |
| smoke (`tauri-driver`) | Linux and Windows: the built app against `MockApiServer` opens, shows hosts, applies a view switch; macOS by hand |
| UI tests workflow | Manual; `npm audit`, type checks, Vitest, Playwright, `cargo deny` on `ui/src-tauri`, the Tauri build and the smoke test on Linux and Windows (step 7). The view models are generated and checked by the Rust `fixture` test in Tests |

The Rust tests follow the repository rules (one tag each, isolation, fast run under 120 s); the
JavaScript tests run only in the UI tests workflow.

## 8. Steps and effort

| Step | Work | Days |
|---|---|---|
| 1 | `scribe-ui-core`: connection, polling and streams, view models, switch state machine, actions; API additions (2.5) with mocks and conformance | 3–4 |
| 2 | `scribe tui`: pages, keys, status bar, key line, details, search, small terminals, `TestBackend` screens | 3–4 |
| 3 | Elevation (2.4): polkit (Linux), Authorization Services (macOS), UAC (Windows), access policy, audit field, policy files in the packages, tests | 3–4 |
| 4 | Desktop skeleton: Tauri 2, capabilities, CSP, IPC over the view models, Svelte layout, summary, status bar, key line, switches | 2–3 |
| 5 | Desktop pages and states, tray popover, `scribe://` links, start at login | 4–5 |
| 5b | Live view tier A (2.6 items 1–7): rates, active only, follow, sort header, colour past a limit, trend lines, marks; both UIs, regenerated TUI screens and view models | 2–3 |
| 5c | Live view tier B (2.6 items 8–9): program → host tree, group by domain | 1.5–2 |
| 6 | kperf pages in both (needs phase 15's calls), with the column sets of 2.6 item 10 | 2–2.5 |
| 7 | Vitest, Playwright with generated view models, `tauri-driver` smoke, UI tests workflow (with `cargo deny` on `ui/src-tauri` and `npm audit`, security review 2026-12-18) | 2–3 |
| 8 | Packaging (6), Release workflow, user docs and screenshots | 2–3 |
| | **Total** (≈ 5,300 Rust + 3,900 TypeScript / Svelte prod, ≈ 2,900 test) | **25–33.5** |

Tier C of 2.6 (history, in and out, interface filter) is not in the total: it needs daemon and API work and comes after v1.

Steps 1–3 can start any time after phase 14 (they need nothing from phase 15) and give a usable
TUI on their own; step 6 waits for phase 15.

**Step 1 (done 2026-12-17).** `scribe-ui-core` (`crates/ui-core`): `driver` (connection with back-off
and the `api_version` check, `GetStatus` polling, `WatchAlerts`, host pages, requests), `data`
(model, host window, redraw gate), `view` (the `Screen` of summary, tabs, page, banners, status bar
and key line, all `Serialize`), `switch` (countdowns on `Clock`), `action` (up-front refusals,
calls, messages), `ui` (keys and pages: what `scribe tui` and the desktop app drive), `format`,
`settings`, `access` (`scribe-admin` membership on Unix; Windows says *unknown* until step 3).
API: `ListProcesses`, `ListHosts` `sort` / `filter` / `process`, `GetConfig` (secrets as `<set>`);
CLI `scribe programs`, `scribe hosts --sort / --only / --process`, `scribe daemon config`. Left
for later steps, because the API doesn't carry them yet: queue, cache and batch meters and
scribed's CPU / memory in the summary (`Status` has none), per-row sparklines (only the details chart), URL requests in host details,
`SetModuleConfig` for module switches (refused with a message), the kperf capture state (step 6).
`ListHosts` with a sort reads the hosts without an index (no schema change); `alerted` lists the
hosts of `alert_states`.

**Step 2 (done 2026-12-17).** `scribe tui [--page N] [--ascii] [--no-mouse]` in `crates/cli`
(`src/tui/`, feature `tui` on by default; ratatui 0.30.2 needs Rust 1.88, crossterm 0.29, so no
MSRV raise): the summary (2 lines under 24 rows), tabs, banners, every page of `scribe-ui-core`,
status bar and key line as in the mockup; host details, search, countdowns; mouse clicks on tabs,
key-line blocks and rows (`Ui::click_row`), the wheel moves the selection; `NO_COLOR`, `--ascii`;
the flags column goes under 80 columns; raw mode and the alternate screen are restored on exit, on
a panic, on SIGTERM / SIGHUP and when start-up fails; view switches saved in `tui.toml` on exit.
Without a terminal it exits 1 and names the `--json` commands. Tests: `TestBackend` screens for
every page of every mock scenario and six other screens in `testdata/ui/tui/`, written by
`scripts/gen-tui-screens.sh` (the functional test with `SCRIBE_WRITE_SCREENS=1`, instead of a
separate binary) and checked by the same test; looks, keys, clicks, the settings file and the
binary without a terminal. Checked by hand in a pseudo-terminal against `scribe-mock-api`.
Differences from the mockup, because the API doesn't carry the data yet: no per-host sparkline
column, no queue / cache meters, CPU or memory in the summary, and the module pages show the
module's state, health and details (`details_json`) rather than its own lists (url requests,
encdns resolvers, beats: module calls in `scribe-ui-core`, with step 6). `Mods:` moved to the
sensor line, which has room. The cost target (under 1 % of a core, 30 MB) is met (2026-12-22, section 3).

**Step 3 (done 2026-12-17).** Elevation for control calls (2.4). `scribe-api`: `elevation`
(names, `Elevation`, `Refusal`), `access::Authoriser` and `AccessPolicy::authorise` (root and
`scribe-admin` first, never asked; then the authoriser; a refusal is `permission denied` with
metadata `scribe-elevation` = `denied` / `dismissed` / `no-agent` / `no-proof` / `unavailable` /
`timeout`), the caller's process start time (Linux) and UAC flag (Windows) from the transport, and
`authorization` (macOS: six `Security.framework` calls; client `Client::proof`, daemon `check`).
scribed: `elevation::os()` (polkit `CheckAuthorization` over `zbus` with the `unix-process`
subject pid, start time and uid and user interaction allowed, 25 s for the prompt, then
`CancelCheckAuthorization`; Authorization Services from the `scribe-authorization-bin` metadata),
asked by `control()`; audit records name the caller with `elevated=polkit` / `authorization` /
`uac`; `ServeOptions::authoriser` (`serve` passes the OS's, tests a fake or none). No schema change:
the elevation is in the audit message. `scribe-ui-core`: `Access::Elevate(by)` from `access::detect`
(Linux with the polkit policy installed; macOS in a GUI session; Windows: SYSTEM, an elevated
Administrators group or the admin group, else *start an elevated terminal*), "asking…" in the
status bar, actions in their own task (polling goes on during a prompt) with a 40 s call limit,
the macOS right obtained before the call and sent only to a root-run scribed, and refusals that may
go another way (dismissed, no agent, timeout, denied) not making the controls read-only; no agent
points to `pkttyagent --process <pid>`. Packages: the polkit policy
`/usr/share/polkit-1/actions/io.github.savex.scribe.policy` (`auth_admin_keep`, owner
`unix-user:scribe`) in the `.deb` / `.rpm`, the install script and the Linux archives; the right
`io.github.savex.scribe.control` (`authenticate-admin`'s fields, 300 s) written by the `.pkg` and
`scripts/install/macos.sh`, removed on uninstall. Tests: functional (the policy with fake
authorisers, polkit's answers and subject, Authorization results, `scribe-ui-core`'s messages and
refusals), INT-12 (a fake authoriser behind a real scribed and socket; the driver against it), the
privileged polkit test in Sensor tests (Linux; passed on the Linux PC against polkit 124), a manual
macOS checklist in `workfiles/status.md`; reviewed in [security-review.md](security-review.md)
(one fix: the macOS proof only to a root-run scribed). The desktop's `runas` path is step 5. The
CLI wasn't changed: on Linux scribed asks polkit for its control commands too (an agent in a
desktop session answers; the CLI's 10 s call limit can cut a slow prompt short), on macOS it sends
no authorization, so `sudo` or the admin group stay its way (a follow-up).

**Step 4 (done 2026-12-18).** The desktop skeleton. Layout of the Rust side: the command layer is
a workspace crate, `scribe-ui-desktop` (`crates/ui-desktop`), with no Tauri in it: `Desktop`
owns a `Ui` of flavour `Desktop` and the `scribe-ui-core` driver as `scribe tui` does; `key`
(the web view's `KeyboardEvent.key` names through `key_from_dom`), `click_row`, `set_rows` and
`export` each answer with the `Screen`, and a pump task pushes a `Screen` whenever
`Ui::redraw_due` says so (data at the refresh interval, messages, countdowns at 200 ms, the
alert stream); view switches in `view.json` in the app's config folder (`prefs`). It builds and
is tested with the rest of the workspace (MSRV 1.89, the fast run). The Tauri shell
`ui/src-tauri/` (`scribe-desktop`) is a workspace of its own, excluded from the main one, with its
own `Cargo.lock` and minimum Rust **1.94** (Tauri 2.13 needs 1.92, tauri-plugin-dialog 2.9 needs
1.94): the normal cargo checks never build WebKitGTK and never need Node; the UI tests workflow
builds and lints it (job *Desktop app*, Linux). Commands `screen`, `key`, `click_row`,
`set_rows`, `export` (since 2026-12-25 also `scroll_hosts`) and one event, `screen`; `--socket`, else `SCRIBE_SOCKET`, else the OS
default. Security: the commands have permissions of their own (`tauri-build` app manifest) and
the one capability (`main`) grants exactly those plus `core:event:allow-listen` / `unlisten` — not
`core:default`; plugins: only the dialog, and the app opens the save dialog itself, so the web
view has no dialog permission and never names a path (the notification plugin is left out: the
app does not notify, decision 5; `tauri-plugin-fs` is compiled in as a dependency of the dialog
plugin but not registered); CSP `default-src 'self'`, `script-src` / `style-src 'self'`,
`connect-src ipc: http://ipc.localhost`, `object-src` / `frame-src` / `worker-src 'none'`, no
inline styles anywhere (the countdown meters are `<progress>`), `freezePrototype`,
`withGlobalTauri` off; `devCsp` allows inline styles and Vite's socket for `tauri dev` only.
Front end `ui/src/` (Svelte 5, Vite 8, TypeScript): navigation with a Modules section (from a
new `Tab.section` in `scribe-ui-core`: main / modules / more), the 5-line summary, banners, the
page, the status bar with a countdown meter per switch and *Apply now* / *Cancel*, the key line;
clicks send the key they stand for, nothing takes focus, so every key reaches scribe (Ctrl / Cmd /
Alt shortcuts stay the system's); light / dark from the system; minimum 900 × 600. Pages: the
host, alert and program lists and Keys are drawn plainly; host details, module pages and Settings
are placeholders (step 5). Tests: functional `scribe-ui-desktop` (FUN-UI09, against
`MockApiServer`), the view-model fixture `ui/tests/mocks/view-models/typical.json` written by
`scribe-ui-core` (checked by the same test, `SCRIBE_WRITE_VIEW_MODELS=1` writes it), and Vitest
(`ui/tests/components/skeleton.test.ts`) drawing the skeleton from it. Checked by hand on macOS
against `scribe-mock-api` (a debug `.app`): summary, lists, pages by key and click, two
countdowns at once applied by themselves, the unreachable banner and the reconnect, `view.json`
written on quit; dark mode (the Mac's setting) only. The mode switch went the step-3 way
(Authorization Services prompt, not answered). The Keys page still lists `q quit`, which the
desktop ignores (step 5).

**Step 5 (code done 2026-12-19; partly checked by hand).** Checked by hand on macOS against
`scribe-mock-api` (a debug `.app`): the Overview, the drawer from a busiest host, Settings, the url
module page, `scribe://host/…` and `scribe://alert/…` from `open` (the window comes back on the
page), the tray icon (degraded for `typical`, tooltip `scribe: degraded`), the popover under the
icon on a second monitor, *Pause 1 h* (scribed's answer in the status bar: against the user-run
mock the macOS authorization is withheld, as step 3 means), *Open scribe*, closing to the tray.
Fixes that came of it: a link selects the host's row; About shows scribe's version rather than the
shell's stale one; the popover is placed with the scale of the monitor holding the icon (it landed
far off on a second monitor) and takes the first click (`accept_first_mouse`: a tray click
doesn't make the app active on macOS); a shorter popover with square corners. Checked by hand on
macOS 2026-12-22 (the installed `.pkg`): the tray's right-click menu (*Open scribe*, *Quit scribe*)
and start at login (its LaunchAgent loaded with `launchctl bootstrap` starts the app hidden in the
tray; a real login is still to be looked at). Not checked by hand: Linux and Windows. The mock's hourly counts are fixed in 2023, so against the real clock the charts are
empty; the fixtures use the scenario's fixed time. Pages and states:
- **Overview** is the desktop's start page (the TUI keeps Hosts and its summary): five figures
  (connections, hosts, new, open alerts, sent), connections per hour over the last 24 h for every
  host, the five busiest hosts (a click opens the drawer), the four latest alerts and a daemon card;
  the first-launch text when nothing is recorded. Read every 30 s at most (`OVERVIEW_EVERY`).
  API addition (additive, `API_VERSION` stays 1): `ListHostHours` with an empty `host` adds every
  host's buckets up per hour (SQLite, Postgres, the fake store, the conformance case
  `hourly_buckets_add_up`, the mock server, INT); an older scribed answers *host required*, and the
  Overview then says it has no hourly counts.
- **Hosts** opens a host in a drawer beside the list (`HostsPage.detail`); the terminal keeps its
  host-detail page. **Module pages** show state, health, budget, drops, the module's details and
  conditions (its own lists are step 6). **Settings**: the config as scribed reads it (read only,
  secrets as `<set>`), mode (the `m` switch), *Hibernate for 1 hour* / *Wake up*, *Reset
  counters* and *Clear caches* (a second click confirms), *Reload config*, export, start at login,
  About. The Keys page lists no `q` on the desktop.
- **Controls** from buttons go through `Ui::control` (`pause_hour`, `wakeup`, `reset_counters`,
  `reset_caches`, `reload_config`), the same actions and elevation as the keys.
- **Tray** (`Screen.tray`): the icon shows recording / hibernating / degraded / not reachable
  (four PNGs from `scripts/ui/gen-tray-icons.py`); a left click shows the popover (window `tray`,
  `tray.html`: state, mode, connections, open alerts, the latest one, *Open scribe*, *Pause 1 h* /
  *Wake up*), hidden when it loses focus; the menu has *Open scribe* and *Quit scribe*. Closing
  the window keeps the app in the tray.
- **Links**: `scribe://alert/<id>` and `scribe://host/<name>` (tauri-plugin-deep-link, with
  single-instance so a second start hands its link over); `parse_link` is strict and a link only
  opens a page. `scribe notify` puts `scribe://alert/<id>` on each alert's notification and, on
  Linux, opens it (`xdg-open`) when the notification is clicked. **Gap:** notify-rust has no click
  action on macOS and Windows, so there a click opens nothing yet (a follow-up; step 8 registers the
  scheme in the installers, so the links work from anywhere else).
- **Start at login** (tauri-plugin-autostart): off by default, per user, `scribe-desktop --tray`
  (starts hidden in the tray).
- **Windows `runas`**: when the user may not make a control call, `scribe-ui-core` (`uac`) runs
  the `scribe.exe` next to the app elevated (`ShellExecuteExW` `runas`, the matching `scribe`
  command with `--socket`) and waits; cancelling the UAC prompt is *cancelled*. Actions with no CLI
  form say *use an elevated terminal*. Checked by unit tests only (no Windows run yet).
- **Navigation guard** (`navigation_allowed`): the web views may load only the app's own pages.

The tray, deep-link, single-instance and autostart plugins need Rust 1.90, below the app's 1.94.
Tests: `scribe-ui-core` functional `desktop` (8) and `uac` (3), `scribe-ui-desktop` links,
navigation and controls, ten view-model fixtures (`typical` is the Overview; `hosts`,
`host-drawer`, `alerts`, `programs`, `settings`, `module-url`, `daemon-down`, `hibernating`,
`first-launch`), Vitest `pages.test.ts` (Overview, drawer, module, Settings, tray popover).

**Step 5b (code done 2026-12-20).** Live view tier A (2.6 items 1–7) in `scribe-ui-core`, drawn by
both UIs with the same keys. Module `live`: a `Tracker` keeps each host's and program's last
readings (30 polls, `TREND_POLLS`; a reading less than 500 ms after the last replaces it; a gap
over 60 s or a total that went down starts again; 2,000 rows at most, the least recently read go
first). The summary keeps `new/s` for the trend after it.
- **Rates** (`d`, switch `rates`: totals / per second): `conns/s` and `sent/s` from the last two
  readings of the row; the columns are relabelled.
- **Active only** (`x`, switch `active`: all / active): one `ListHosts` by last seen (500 hosts,
  `ACTIVE_LIMIT`), kept when the row rose between readings or was seen after the previous refresh,
  then sorted by the sort switch in ui-core; programs the same from `ListProcesses`.
- **Follow** (`F`): the cursor stays on the host or program it is on when the order moves it.
- **Sort header**: an arrow on the sorted column (`conns▼`); `<` `>` step through the sort values,
  `r` reverses (setting `reverse`); on the desktop a click on a header sorts by it, a second click
  reverses (command `sort`, `Ui::sort_by`). The API sorts one way only, so a reversed list reads
  its pages from the end (row *i* is the server's row *total − 1 − i*).
- **Colour past a limit** (`format::Severity`, a `tone` per summary item): `dropped` > 0 error,
  `quic held` rising warning, a sensor, module or store not `ok` warning (`down`, `detached`,
  `failed` error), a sink
  spooling warning and its spool growing error. The terminal underlines warnings and bolds errors,
  so `NO_COLOR` still shows them.
- **Trend lines**: a sparkline of the last polls after `new/s` and a trend column on hosts and
  programs (terminal: 80 columns and up).
  Since 2026-12-24 the column holds the *last 24 hours* while totals are shown, see below; the trend
  of the polls goes with the rates (`d`).
- **Last 24 hours** (chosen by the owner from drawn options, 2026-12-24): a strip per host, domain
  (its hosts added up) and program, a cell an hour, in seven fixed shades (0, 1, 3, 10, 30, 100,
  300 connections and more, `format::SHADE_STEPS`), so rows, pages and refreshes compare; and a chart
  above the list with every connection per hour and the selected row's part of it. Hours come from
  `ListRowHours` for the rows on screen only (rows that come on screen at once, all again every
  30 s) and `ListHostHours("")` for the whole. Terminal: `·░▒▓█` (ASCII `.:+%#`), an hour a cell
  from 104 columns, else two hours a cell (the busier one's shade); the chart takes five lines
  from a page height of 18. A scribed without `ListRowHours` keeps the polls' trend, silently.
- **Marks** (Space marks and moves down, `U` clears): on Hosts `b` / `B` act on every marked host,
  on Alerts `a` on every marked open alert and `b` on their hosts; one confirmation in the status
  bar (the same key or Enter: yes, Esc: no, 5 s, `CONFIRM_FOR`), then one audited call per row;
  the marks are cleared after. Programs have no marks.

Missing from the API, so done with what is there: sinks report no spool count (it is read from the
detail text, `spooling: 1,204 events`); the server can't sort by rate, so the rates are not a sort
value; programs are read only on the Programs page, so their rates and trends start there; follow
finds a row only in the loaded pages (the active list holds every row); on Windows each marked call
through `runas` asks UAC once. `scribe-mock-api --live` moves a third of the hosts every second for
hand checks (`MockApiServer::step`). A re-sorted or re-filtered host list is drawn as soon as its
page comes back rather than at the next refresh (found by hand: a header click left the list empty
for up to the 5 s refresh). Checked by hand on macOS against `scribe-mock-api --live typical`: the
TUI in a pseudo-terminal (rates, trends, active only, `<` `>` `r`, marks with the confirmation, Esc,
Enter, follow, Programs) and the debug `.app` (header clicks and their reversal, trends, tones,
marks with *Yes* / *No*, active only and per second, follow on Programs, marks on Alerts); the
marked calls reached the mock and were refused by the step-3 macOS rule (no authorization sent to a
user-run scribed). Tests: functional `scribe-ui-core` `live` (17), TUI screens
`typical-live-*`, `typical-sort-reversed`, `typical-marks-confirm` (with 72 × 30, 100 × 20 and
`--ascii`), four new view-model fixtures (`hosts-live`, `hosts-active`, `programs-live`,
`alerts-marked`), `scribe-ui-desktop` live test against the mock, Vitest `live.test.ts`.

**Step 5c (code done 2026-12-20).** Live view tier B (2.6 items 8–9) in `scribe-ui-core`, the same
keys in both UIs (new: `Key::Right` / `Key::Left`, `ArrowRight` / `ArrowLeft` on the desktop).
- **Program → host tree**: on Programs `→` opens the selected program's hosts under it (one
  `ListHosts(process)` of `TREE_HOSTS` = 50 in the sort switch's order, re-read at each refresh
  and after a new sort; `+N more · Enter: all of them` past that), `→` again steps into them, `←`
  closes the tree (from the program or one of its hosts), Enter on a host opens its details,
  Enter on the program still opens the full host list. The cursor, clicks and `F` move over
  programs and their open hosts as one list (`ProgramRow.index`, `HostRow.index`). Each program
  shows `▸` / `▾`; on the desktop a click on it opens or closes the tree.
- **Group by domain** (`g`, switch `group`: hosts / domains): hosts fold under their registrable
  domain (`group::domain_of`, the public suffix list compiled into the `psl` crate, 2.1, no MSRV
  raise): `a.example.co.uk` under `example.co.uk`; addresses and names the list doesn't know stay
  as they are, and a domain with one host shows the host. A group's row adds its hosts' counters
  up (newest last seen, on the baseline only when all are, TLS / plaintext / unresolved / alert
  when any is) and has its own rate and trend. Enter or `→` opens a group, `←` closes it (on a
  host under it too), Space marks all its hosts, `b` / `B` on it act on all of them after one
  confirmation. Like active only, the list is one read (`DOMAIN_LIMIT` = 2,000 hosts in the
  sort's order, the cut said in the footer; with `x`, the active-only read), folded and sorted in
  ui-core; the footer counts rows.

Missing from the API, so done with what is there: `ListHosts(process)` filters the hosts by
program but returns each host's totals over every program (the per-program counters are in the
store, `process_hosts`, but no call returns them), so a tree's hosts show their totals and the
footer says so; hosts by domain beyond 2,000 are not folded. Checked by hand on macOS against
`scribe-mock-api --live typical`: the TUI in a pseudo-terminal (a tree opened, stepped into and
closed; domains folded, opened, closed from a member, marked). The
desktop app was checked by hand on macOS 2026-12-22 against the installed scribed: trees and domain
groups by click and by key. The left and right arrows did nothing at first (`keys.ts` dropped them;
fixed in `6cc8e33`, then checked again). Tests:
functional `scribe-ui-core` `tree` (10: the domain of a name, folding and its sums and order,
`g` with Enter / `→` / `←`, marks and `b` on a group, a group's rate, domains with active only
and the 2,000 cut, opening and closing a tree, clicks and refreshes, `+N more`, the Keys page),
TUI screens `typical-tree*` and `typical-domains*` (100 × 30, 72 × 30, `--ascii`), view-model
fixtures `programs-tree` and `hosts-domains`, a `scribe-ui-desktop` test against the mock, Vitest
`tree.test.ts`.

**Step 6 (code done 2026-12-20).** kperf's page and the column sets of 2.6 item 10, in
`scribe-ui-core` (module `kperf`), drawn by both UIs.
- **kperf page** (the module's tab): the summary and the eight sections (kperf spec 12) on the
  left, each with its mode (`log`, `live` for demand, `off`) from `details_json`; beside them the
  selected row's values in groups (2026-12-24, options 2 and 4 of the drawn ones; `kperf_groups`):
  the summary by question — *How full?* (shares, limit marks), *How slow?* (one logarithmic scale,
  1–1,000 ms), *How busy?* (rates, each with its own trend of the last 16 frames), *Anything
  failing?* (the bar is the share of the limit), *Also* (values without a scale) — `—` for those
  with no source on this system, sections that are off left out; a section by what its series
  measure (tables per interface, disk or cgroup; spans p50–p90 or p99 with a line to the longest
  per host, resolver or disk; histograms as shares), a series no group knows under *Other*. Limits
  come from the module's details (`limits`), none from an older kperf. Every row this system can
  have is there from the start with `—` (the details' `metrics`; an older kperf: what its frames
  hold), groups named by what is seen (interfaces, hosts) hold a *waiting…* / *none seen yet* row,
  and a row once shown stays (kept per section, also when it is opened again). A ring beside the
  clock is the share of values that are in (`KperfPanel.loading`); it goes when all are, or after
  two frames once an interval has passed. Sections are watched with the extra view `interval`
  (*net*, *sched*). Each item and column has an `about` text for its tooltip. One `WatchModule` at a time
  (views `summary` or the section, every = the refresh switch, 250 ms – 10 s); moving the
  selection replaces it, an off section follows nothing and says so, leaving the page stops it
  (`Request::Watch(None)`), a failed view says why and is followed again at the next refresh.
  `j k ↑ ↓ Home End PgUp PgDn` move, Esc / `←` go back to the summary, a click selects. Captures:
  `ListCaptures` on opening, every 10 s, and at every refresh while one runs (the newest five, the
  running one in the header with its time left). `c` counts down and starts a capture of the
  selected section (or the summary) every 1 s for the switch's window (`StartCapture`, needs
  `scribe-admin`); refused for an off section.
- **Moving about (2026-12-24)**: Hosts with a program filter has a back arrow by it (key
  Backspace, both UIs): Programs as it was left (`Ui::back_to_programs`). A single host opened from
  a program's tree has it too (`HostsPage.back`, 2026-12-25), and goes back to that host's row. Programs and Alerts scroll
  in `.list.scrolls` under a sticky header, and the selected row is scrolled to when the selection
  changes, not on a refresh. Hosts counts its rows by their drawn height.
- **Navigation (desktop, 2026-12-25)**: no number keys next to the page names (the user's choice);
  the keys still open the pages.
- **Alerts (desktop, 2026-12-25)**: ○ / ● in front of each row marks it (`mark_alert` by the alert's
  id, the selection stays); *Acknowledge* by the filters is the key `a`. The selection follows its
  alert's id when others come in.
- **Alert actions (2026-12-25)**: `M` asks how long to mute (`1` hour, `2` day, `3` week: digits, as
  the letters are switches; Esc or Enter does nothing), `u` undoes the last acknowledgement or mute
  of this session, or reopens the selected silent alert (Cmd+Z / Ctrl+Z in the desktop app; a
  shortcut only, no button, the user's choice), `Enter` host, `p` program (with Backspace back to
  Alerts), `A` mark all listed. The desktop has buttons for all but undo, and shows the choices in
  place of the buttons (`AlertsPage.muting`). `StatusBar.choice`: a question Enter can't answer, so
  no *Yes* button (mode, mute).
- **Alert details (2026-12-25)**: `D` or *Details* (`AlertsPage.detail`, built by
  `view::alert_detail` from what is loaded, no extra call). A panel beside the list in the desktop,
  in place of the list in the terminal; it follows the selection, Esc closes it. Facts are labelled
  values, so both draw what comes; notes that are JSON objects become a fact per field. Times: UTC
  from the core, the computer's own zone in the desktop.
- **Scrolling Hosts (desktop, 2026-12-25)**: the page still has only the rows on screen. They are
  pinned in a box as tall as the whole list (`.list.window`); scrolling it asks for the row on top
  (`Ui::scroll_hosts`, one call at a time, then the latest place). The selection stays and may be
  off screen; a refresh leaves the list there, and moving the selection brings it back in sight.
- **Program paths (desktop, host details)**: a row per program with its name; a click opens the
  whole path under it, wrapped at separators, selectable, with *Copy* (`ProgramPaths.svelte`,
  options B and C of the drawn ones). An only program is open by default; choices last while the
  host is shown.
- **Tooltips (desktop)**: `data-tip` (`tip.ts`) shows after `TIP_DELAY_MS` (3 s, a constant, not a
  setting); kperf's texts come with the view model, the others from `about.ts`. Placed through the
  style object, which the CSP allows.
- **Column sets** (`v`, switch `columns`: traffic / security / quality, setting `columns`): Hosts
  and Programs (and a program's open hosts) show other columns; the rows carry them as `cells`.
  *Security*: TLS / plain, ECH, score, flags, last seen (hosts); hosts, new, alerts, score, last
  (programs). *Quality*: conns or hosts, handshake (`kperf.connect_rtt_ms`), RTT (`kperf.srtt_ms`),
  retransmits (`kperf.retrans`), last; the newest p50 per host and program of the last hour
  (`QueryMetrics` without `since_ms`, every 30 s at most while the set is shown and kperf runs),
  a host's value the median over its programs, retransmits summed. The footer says what the set
  means and when there is nothing (kperf not running, none stored, `by_process` off).

Missing from the API, so done with what is there (no API change): there is no
`SetModuleConfig`, so `o` (a section's mode) is refused up front with the `scribe.toml` line to set
and how to reload; `Host` has no TLS name (SNI) or score, so the security set shows the score of
the alerts held for the host and no SNI column; DNS times are per resolver in kperf
(`kperf.dns_ms`), not per host, so the quality set has no DNS column (the kperf page's Network
section shows them); programs' quality columns need kperf's `by_process`. The mock's stored times
and captures are dated 2023 (the scenario's fixed time), so against the real clock the capture
times read as old. Tests: functional `scribe-ui-core` `kperf` (15: the summary and captures, a
section replacing the view with trends, an off section, leaving the page, a failed view, `c` and
its refusal, `o`'s refusal, a running capture, the three column sets and their notes) and
`format::value`; `MockApiServer` streams `live` frames per module or view and serves `metrics`
and `captures` (scenario `kperf.json`); TUI screens `kperf-*` (summary, a section, an off section;
72 × 30, 100 × 20, `--ascii`), `typical-columns-security`, `typical-programs-security`,
`kperf-hosts-quality*`, `kperf-programs-quality`; the Keys page names the switches it has no room
for; view-model fixtures `kperf`, `kperf-net`, `hosts-security`, `programs-quality`; two
`scribe-ui-desktop` tests against the mock (the page's live view and captures, the quality
columns); Vitest `kperf.test.ts`.

**Step 7 (code done 2026-12-20).** The UI tests, all in the UI tests workflow (manual).
- **Playwright** (`ui/playwright.config.ts`, Chromium, the built `dist/` served by Vite's preview
  server): the Tauri IPC is mocked in the page (`ui/tests/e2e/app.ts`: `__TAURI_INTERNALS__`
  answers the app's commands from the view-model fixtures, records each call and follows a script
  of steps, a call → the next fixture; `push` sends the `screen` event). Flows
  (`tests/e2e/flows.spec.ts`, 9): the navigation, switch mode (countdown, *Apply now*),
  acknowledge an alert and `b`, the confirmation of marked alerts, search, filter, a row click and
  a sort header, the kperf page, the column sets; each checks the commands sent and the screen
  drawn. Screenshots (`tests/visual/screens.spec.ts`, 24): ten pages light and dark, three at the
  smallest window (900 × 600), long host names, the tray popover; kept per platform in
  `tests/visual/screens/<platform>/`.
- New view-model fixtures for the flows' states: `hosts-countdown`, `hosts-search`,
  `hosts-searched`, `hosts-filter-new`, `alerts-acked` (the driver's answer to `AckAlert` given as
  it would come). `replay::Daemon` now filters host pages by name and filter as `MockApiServer`
  does (no expected TUI screen changed).
- **Smoke test** (`ui/tests/smoke/desktop.ts`, Node with plain WebDriver over `fetch`, no client
  library): `scribe-mock-api typical` on a temp socket (a named pipe on Windows), `tauri-driver`
  2.2.0 (WebKitWebDriver under Xvfb on Linux, the WebView2's `msedgedriver` on Windows), the built
  app with `--socket`: it must connect, list the mock's hosts after a click on Hosts, and show
  `Conns/s` after `d` and Enter. A new Windows job builds the app for it.
- **Dependencies** (security review 2026-12-18): `npm audit` (any finding fails) and `cargo deny`
  on `ui/src-tauri/` with its own `deny.toml`: the main policy plus per-crate exceptions, MPL-2.0
  for cssparser, cssparser-macros, dtoa-short, selectors (Tauri's HTML handling) and option-ext
  (the autostart plugin's dirs), CC0-1.0 for tiny-keccak (the deep-link plugin's rust-ini); both
  clean.

UI tests run `50837390638` (2026-12-21, `f6b424f`) green on every job: the front end (npm audit,
type checks, Vitest, Playwright), `cargo deny` on `ui/src-tauri`, and the smoke test on Linux and
Windows. Getting there took three fixes: Ubuntu 26.04 names WebKitWebDriver's package
`webkitgtk-webdriver`; `msedgedriver` turns each app argument into a `--` switch, so the socket goes
as `--socket=<path>`, and wry sets WebView2's browser arguments in code, so debug builds add
`WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS` for the DevTools port; WebKitWebDriver's element text
leaves out table cells' plain text, so rows are read with `textContent`. The Linux screenshots from
that run are in `tests/visual/screens/linux/`, the macOS ones in `tests/visual/screens/darwin/`.
At the smallest window (900 × 600) the Hosts page's Flags column ran past the right edge (a second
badge was cut off) on both systems; fixed 2026-12-21: the name column takes the width the others
leave and shrinks with an ellipsis (`td.name`). Tests: Playwright 33
(9 flows, 24 screenshots), Vitest 29, the new fixtures through the `fixture` test.

**Step 8 (code done 2026-12-21).** Packaging (6), the Release workflow and the user docs. The Tauri
bundler stays off; the existing scripts take the `scribe-desktop` binary:

- **Linux**: package `scribe-desktop` (`packaging/linux/nfpm-desktop.yaml`,
  `scripts/build/linux-packages.sh --desktop <folder>`): the binary, the desktop entry
  `io.github.savex.scribe.desktop.desktop` (named after the app id so the window finds its icon;
  `MimeType=x-scheme-handler/scribe;` registers the links system-wide, the app's own run-time
  registration stays for archives) and hicolor icons; depends on `scribe`, WebKitGTK 4.1, GTK 3,
  libxdo and Ayatana AppIndicator. The polkit policy stays in `scribe`.
- **macOS**: `macos-pkg.sh --desktop <arm64> <x86_64>` puts `Scribe.app` together (universal binary,
  `packaging/macos/desktop/Info.plist` with `CFBundleURLTypes` `scribe`, `icon.icns`), signs it with
  the hardened runtime and no entitlements, and adds it as component `io.github.savex.scribe.desktop`
  and an optional choice, **selected by default** (WKWebView is part of macOS; the app is signed
  and notarized with the rest); a postinstall registers it with the console user's Launch
  Services. The Authorization Services right stays in the main component. `uninstall.sh` removes
  the app.
- **Windows**: `windows-msi.ps1 -Desktop <folder>` adds the feature `Desktop`, off by default
  (`DESKTOP=1`, or `ADDLOCAL` / `REMOVE`): `scribe-desktop.exe` beside `scribe.exe` (for `runas`), a
  Start menu shortcut, `HKLM\Software\Classes\scribe`; without the WebView2 Runtime the install
  stops with Microsoft's download page in the message. Since 2026-12-21 such an MSI also has WiX's
  feature-tree dialogs without the licence page, and *Modify* in Settings > Apps: *Change* removes
  only the app and keeps scribed, *Remove* takes everything (the owner asked that uninstalling the
  app offers to remove the service too; one MSI kept, no second Apps entry). The service actions
  run only when the product isn't installed yet, so Change and Repair keep the service.
- **Release workflow**: each build job also builds the app (`npx tauri build --no-bundle --target
  <target>`, `SCRIBE_VERSION` from the tag) into `scribe-desktop-<version>-<target>` archives, which
  are attested with the rest; the Windows job puts it into the MSI. `sign-local.sh` makes and signs
  the desktop `.deb` / `.rpm` and the `.pkg` with the choice; `check.sh` wants them; the dry run and
  Release check install the desktop packages in clean `ubuntu:26.04` and `fedora:44` containers
  (`scripts/ci/desktop-package-check.sh`: `ldd`, `desktop-file-validate`) and the `.pkg` with and
  without the app (`pkg-check.sh --desktop`).
- **Docs**: `docs/tui.md`, `docs/desktop.md`, `docs/check-a-download.md`; `packaging/README.md`,
  `docs/install.md` and the readme updated.

Checked 2026-12-21: `sign-local.sh --from … --test-keys` on the Mac with the release app built for
both Mac targets (the `.pkg` with `Scribe.app`, both desktop packages signed); on the Windows PC, `windows.sh check-all` green and the MSI built
with `-Desktop` (a stand-in exe: no Node there) and without it, its tables as intended (feature level
1000 raised by `DESKTOP=1`, the HKLM handler, the WebView2 stop after `CostFinalize`, the shortcut).
Release dry run `50854076543` (2026-12-21, `1136567`) green: the app built for all four targets,
the MSI with the desktop feature, `sign-local.sh --test-keys` with the desktop packages and
`Scribe.app`, the `.pkg` installed, upgraded and removed with the app and installed without it
(`pkg-check.sh --desktop`), and both desktop packages in clean `ubuntu:26.04` and `fedora:44`
containers. Not checked yet: the Linux desktop hand checks and a release with the app signed with the
real keys. Release dry run `51846480926` (2026-12-25, `70f58c0`) green.

Checked by hand on the Windows PC 2026-12-25 with that run's MSI: the upgrade of a 21 December build
(config, history, service and app kept), window, tray and popover, lists, program paths, kperf, the UAC
prompt for a module switch, `scribe://host/` into the running app, light and dark mode, start at login
over a real sign-in, *Modify* removing only the app (scribed not restarted). Found and fixed: *Modify*
could not add the app (WebView2 reported missing: `WEBVIEW2MACHINE` / `WEBVIEW2USER` were not secure
properties, so the elevated part didn't get the dialogs' search result), the app's start at login entry
stayed after its removal, no way back from a single host, the chart's legend under wide host details. The
installer fixes were checked there with a test MSI; the two page fixes only on the Mac. Screenshots for the docs come from the UI
tests (`ui/tests/visual/screens/`).

Running app (2026-12-25): the uninstall in Settings > Apps left the open app running and its exe set
aside until a restart: Windows' own files-in-use step can't close an app that hides in the tray. The MSI
now has `util:CloseApplication` (`CloseDesktop`): Retry / Ignore (ended) / Cancel, silent runs end it;
scheduled right after `RemoveExistingProducts`, since WiX's default place is after `RemoveFiles`.
Checked on the PC with a stand-in package (every answer, silent uninstall and upgrade);
`scripts/ci/msi-check.ps1` covers the silent ones with the real MSI.

## 9. Risks

| Risk | Mitigation |
|---|---|
| polkit agents missing on minimal servers | `pkttyagent` in the TUI; otherwise `scribe-admin` membership, as today |
| Authorization Services `AuthorizationExecuteWithPrivileges`-style APIs deprecated | Only the external-form check is used, which Apple's privileged-helper samples still use; fall back to `scribe-admin` if it goes |
| WebKitGTK differences on older distributions | Support the distributions the `.deb` / `.rpm` target; visual tests in Chromium plus the Linux smoke test on WebKitGTK |
| Unsigned Windows app | Ship the MSI feature off by default until a certificate exists (decision 3) |
| Two UIs drift apart | All logic in `scribe-ui-core`; both draw the same view models; one set of mock scenarios |

## 10. Choices (decided 2026-12-14)

| # | Question | Options | Decision (2026-12-14) |
|---|---|---|---|
| 1 | Front-end framework | Svelte 5; React; plain TypeScript | **Decided: Svelte 5**: small output, little runtime, Testing Library support; React if contributors are more likely to know it |
| 2 | Elevation | Daemon asks the OS (2.4); the UI runs the CLI elevated everywhere (`pkexec`, `osascript … with administrator privileges`, `runas`); `scribe-admin` membership only | **Decided: daemon asks the OS** on Linux and macOS, `runas` on Windows: no client can fake it, and prompts look native |
| 3 | Windows code signing | Buy an Authenticode certificate (owner); Azure Trusted Signing; ship unsigned | **Decided:** the MSI feature stays off by default until the app is signed; which certificate or service stays the owner's call (like the other keys) |
| 4 | Where the desktop app ships | Separate `scribe-desktop` package / optional `.pkg` choice / MSI feature; or always installed | **Decided: separate / optional**: servers never get a web engine |
| 5 | Notifications | Keep `scribe notify`; the app takes over when running | **Decided: keep `scribe notify`**, the app only opens alerts from notification clicks |
| 6 | TUI by default | Feature on by default in `scribe`; opt-in | **Decided: on by default** (adds about 1 MB to `scribe`) |
| 7 | Order | TUI first; desktop first; together | **Decided: TUI first** (steps 1–3), it ships with the next release without new installers |
