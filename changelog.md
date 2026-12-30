# Changelog

All notable changes to scribe, newest first. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Versions come from `v*` git tags (see [readme.md](readme.md#versioning)).

Every commit that changes behaviour, configuration, interfaces, tooling or documents adds a line under
**Unreleased**. On release, **Bump version** turns that section into the new version.

Sections: **Added**, **Changed**, **Deprecated**, **Removed**, **Fixed**, **Security**.

## [Unreleased]

### Added
- Full URLs inside TLS: a new module, `tlsproxy`, off until listed in `[modules] enabled`. It is a local HTTPS
  proxy (`127.0.0.1:8899`) for the programs you point at it. It decrypts only the hosts in
  `[modules.tlsproxy] decrypt` (never those in `never`), checks their certificates first, and records method,
  URL (shortened by `[modules.url] query`) and program; every other connection passes through untouched.
  Headers, cookies and content are never stored. Its certificate authority is made on your computer:
  `scribe tlsproxy ca` prints the certificate, `scribe tlsproxy list` the requests.
- Alerts can be cleaned up like connections: *Clean up…* on Alerts in the desktop app deletes those older than
  1, 3 (the default), 7, 30 or 90 days, after showing how many go; `scribe alerts prune` (`--older-than`, `--host`,
  `--program` …, `--include-kept`, `--dry-run`, `--yes`) does the same. Open alerts go too; what was
  acknowledged or muted stays silent, keep rules hold, and it is audited. API: `PruneAlerts` (additive).
- Terminal UI: a line above Hosts, Alerts and Programs shows what narrows the list (filters, type, search,
  program, grouping, marks, *following*), each with a ✕ to click. `X`, in the desktop app too, clears the
  filters and the search at once.
- Terminal UI: `C` cleans up old alerts (on Alerts) or old connections (on Hosts and Programs), as *Clean up…*
  does in the desktop app: 1, 3, 7, 30 or 90 days, counted first, deleted on Enter. It also shows the
  history's size, periods and keep rules.
- Terminal UI: the mode question names the mode in scribe.toml when scribed runs in a picked one; the key line
  has `g`, `C` and the keys of Alerts where there is room.
- Programs can be searched like Hosts: `/`, or *Search programs…* in the desktop app (Hosts has the same
  button), lists the programs whose path contains the text; ✕ or Esc shows all again.
- Desktop app: Settings has a *Mode* section: the mode, whether it is remembered after a restart, the one in
  scribe.toml, and a button back to that one.
- Desktop app: everything that narrows a list has a ✕ that takes that one away: *Active*, *New*, *Flagged*,
  *Open*, *Acknowledged*, the type, search and program, *By domain*; also marks and *following*. The
  *Plaintext* and *Unresolved* filters of `f` show as buttons while they are on.
- Desktop app: a *By domain* button beside the Hosts filters turns grouping by domain on and off; `g` is in
  the key line there.
- History has limits of its own (`[storage.retention]`): `default` for connections, module records and
  metrics, `alerts` (90 days) and `audit` (1 year) for those, and `max_size`, over which the oldest
  connections go first (SQLite). Space freed goes back to the disk. New installs keep 7 days and at
  most 500 MiB. Changes apply on reload.
- Keep rules (`[[storage.keep]]`): connections by program, host, port, address range, type, hosts that
  raised an alert or hosts not on the baseline stay longer than the rest, or forever, also when
  `max_size` is reached. `scribe storage keep add|rm` adds and removes rules without editing the config.
- `scribe storage status` shows the history's size, records, periods and keep rules; `scribe storage
  prune` deletes history now (`--older-than 3d`, `--max-size 200MiB`, `--program`, `--host`, `--port`,
  `--address`, `--type`, `--alerted`, `--new`): it shows what would go and asks first. It never deletes
  alerts or the audit log, nor what a keep rule holds unless told to; every cleanup and rule change is
  written to the audit log.
- Desktop app: a *History* card in Settings with the sizes, *Clean up now…* (counts first, then asks)
  and a simple editor for keep rules; a *Keep history* button in the host details and on Programs.
- API: `GetStorage`, `PruneHistory`, `EditKeepRules` (additive in API version 1).
- Connections are labelled by type: HTTPS, HTTP, DNS, SSH, discovery, Apple device, mail, NTP, AirPlay,
  push, call, DHCP, VPN, files, remote desktop, database, BitTorrent, encrypted or other. The type comes
  from the connection's first bytes; when they don't show it, from the port, marked as a guess
  (`SSH?`). Hosts has a *type* column and a type filter (`t`, a picker in the desktop app), host details
  count connections per type, alert details name the alert's type; `scribe hosts` shows `TYPE` and takes
  `--type dns`. API: `Host.types`, `ListHostsRequest.conn_type`, `Alert.conn_type`.
- After the upgrade scribed labels the connections in the stored history once (up to 90 days back), all
  as guesses.
- Schema version 9 (`host_types`). A database opened by this version can't be opened by an older scribe.
  Computers that keep their state in Postgres with a `scribe_state` account need
  `packaging/postgres/roles.sql` run again.
- Desktop app, Alerts: an empty circle in front of each alert marks it with a click, and an
  *Acknowledge* button acts on the marked alerts, or on the selected one.
- Alerts can be muted for a while: silent for that host and program until the time is over, then they
  may alert again. `M` in both UIs (or *Mute…* in the desktop app), then 1 hour, 1 day or 1 week;
  `scribe alerts mute <id> --for 1d` (one minute to one year). API: `MuteAlert`, `Alert.muted_until_ms`.
- An acknowledgement or a mute can be taken back: `u` on Alerts (in the desktop app Cmd+Z / Ctrl+Z
  too) opens the last ones again, or the selected silent alert; `scribe alerts unack <id>`. API:
  `UnackAlert`.
- Alerts: `Enter` shows the alert's host, `p` its program and `A` marks all alerts listed; Backspace
  goes back to Alerts. The desktop app has buttons for these and for *Add to baseline*.
- Alerts: *Details* (or `D`, in the terminal UI too) shows everything known about the selected alert:
  the reason in words, score, exact time, address and port, the whole program path, module notes, how
  long it is muted, whether the host is on the baseline and how often the same host and program
  alerted. The desktop app can copy it all as text.
- Schema version 8 (`alert_state.muted_until`). A database opened by this version can't be opened by
  an older scribe.
- Desktop app, host details: programs are listed by name; a click opens the whole path under the
  name, wrapped, with a Copy button. A host's only program is open from the start.
- Hosts opened from a program: a small back arrow next to the program filter (or Backspace, in the
  terminal UI too) goes back to Programs as it was left, with the same row selected, the same
  programs open and the same scroll position.
- kperf page: every value this system can give is listed from the start, as `—` until it is in, and
  a row once shown never disappears, also when a section is left and opened again. A ring at the
  panel's top right shows how many values are in. The Network and Scheduler sections also show the
  last interval's per-host times and run-queue latency, which their live views didn't carry.
  `GetModule`'s kperf details have the metrics per section (`metrics`) and whether an interval has
  passed (`interval_done`); `WatchModule` takes the extra view `interval`.
- Desktop app: resting the pointer on a value's label for three seconds explains what the value is
  (kperf, the lists' columns, the Overview, the host details).
- Hosts and Programs (desktop app and terminal UI): each row shows its last 24 hours, a cell an hour,
  in shades that mean the same count on every row, and a chart above the list shows every connection
  per hour with the selected row's part. With rates on (`d`) the column shows the live trend of the
  last refreshes as before. Terminals with room for it show the chart; an older scribed leaves the
  live trend.
- Hourly counters per program, kept as long as the hosts' (`[storage.hours] keep`): schema version 7
  (`process_hours`). They fill from the upgrade on; earlier hours of a program stay empty. API:
  `ListRowHours` (hours of up to 2,000 hosts or programs in one read call, additive in API version 1).
  Postgres state stores: run `packaging/postgres/roles.sql` again after the upgrade, or accounts in
  `scribe_state` may not use the new table.
- kperf page: the summary groups its values by the question they answer (How full? How slow? How
  busy? Anything failing?), each group on a scale of its own kind, with the health limits marked and
  values past them in red; a section shows its series in groups (Network: traffic per interface,
  errors against their limits, connection times by host and DNS by resolver as bars from p50 to p90
  with a line to the longest). The live summary view also carries CPU pressure, the busiest disk,
  network bytes, interface errors, failed connects and retransmit timeouts (not logged), and
  `scribe kperf status`'s details the limits in effect (`limits`).
- Desktop app: edit `scribe.toml` in place from *Settings > Config* (Edit). scribed checks the text
  as you type (syntax, scribed's own checks, which settings apply at once and which restart it) and
  shows problems at their line; Save asks the OS for an administrator (UAC, the macOS admin prompt,
  pkexec) and the elevated `scribe daemon config save` writes the file (comments, owner and
  permissions kept; refused if the file changed meanwhile), reloads scribed, and restarts it when a
  change needs it. Secrets stay `<set>` and keep their values. The settings that decide where data
  goes and who may call scribed are changed only in the file itself with scribed stopped; the page
  says which. API: `GetConfigFile`, `CheckConfig` (read calls, additive in API version 1).
- Modules can be turned on and off from their page (a switch; the desktop asks for an
  administrator and restarts scribed) or with `scribe modules enable|disable <id>`. Every module
  built in is listed, the ones that are off dimmed, and each page says what the module is for
  (`Module.description`, from its manifest; the descriptions are now full sentences).
- Doctor page (desktop sidebar and terminal UI): why scribe might not be working and what to do,
  also when scribed can't be reached: not running, socket refused (not in the `scribe` group, or not
  signed in again), a different version, Npcap missing (Windows), no adapter captured or connected,
  no traffic, sinks and state store, modules off, failed or unhealthy, active warnings.
- `scribe daemon config [file | check FILE | save FILE]` and `scribe daemon restart`.
- Desktop app: text size in *Settings* (90–150 %, kept across restarts); the host details beside
  the list widen by dragging their left edge or expand over most of the page (kept across
  restarts); a program's trend opens under its row from the icon next to it; the active search and
  a program filter (Hosts opened from Programs) show by the Hosts title, each with a close icon.
  The terminal UI shows the program filter or search on the Hosts tab.
- Capture on several network adapters: `[sensor] interfaces` (a list; empty = every adapter that
  is up, connected and has a real address, Linux `any`), one capture per adapter. `scribe
  interfaces` lists them (captured, connected, addresses), `scribe interfaces set <name>…` /
  `--auto` chooses (control, audited), and the desktop app's *Settings > Capture* has a box per
  adapter; that choice is kept in the data folder until `scribe.toml`'s list changes. API:
  `ListInterfaces`, `SetInterfaces` (additive in API version 1). A reload applies a changed list
  without a restart.
- Desktop app: filter buttons above the lists (Hosts: Active / New / Flagged / All; Alerts: Open /
  Acknowledged / All; Programs: Active / All), resizable columns in Hosts, Alerts and Programs
  (drag a header's edge, double-click to reset; kept per table), and a *Loading …* notice while a
  page just opened waits for scribed (the terminal UI says it in the status bar).
- Mode keys: Alt+L, Alt+C and Alt+A (Option on a Mac) pick learn, caution and alert, with the same
  countdown, in both interfaces; `f` on the Alerts page lists open, acknowledged or all alerts.
- Desktop app packages (phase 16 step 8): `scribe-desktop` `.deb` / `.rpm` on Linux (the app, its
  desktop entry and icons; depends on `scribe` and WebKitGTK 4.1), *Scribe.app* as an optional choice
  in the macOS `.pkg` (selected by default, signed and notarized with the rest; `uninstall.sh`
  removes it), and the MSI feature `Desktop`, off by default until the app is code signed
  (`msiexec /i … DESKTOP=1`; it stops without the WebView2 Runtime and names Microsoft's download
  page). Each installer registers `scribe://` links. The Release workflow builds the app for every
  target as `scribe-desktop-<version>-<target>` archives, attests them and puts the app into the
  MSI; `sign-local.sh` builds and signs the desktop packages and the `.pkg` choice; the dry run and
  Release check install the desktop packages in clean Ubuntu and Fedora containers
  (`scripts/ci/desktop-package-check.sh`) and the `.pkg` with and without the app (Release dry run
  `50854076543` green).
- User guides: [the terminal UI](docs/tui.md), [the desktop app](docs/desktop.md) and
  [checking a download](docs/check-a-download.md).
- UI tests for the desktop app (phase 16 step 7): Playwright drives the built front end in
  Chromium with the app mocked from the view models `scribe-ui-core` makes (switch mode, acknowledge
  an alert, confirm marked rows, search, filter, sort, the kperf page, column sets) and keeps
  screenshots of the main pages light and dark, at the smallest window and of the tray popover; a
  smoke test starts the built app against `scribe-mock-api` through `tauri-driver` on Linux and
  Windows. The UI tests workflow now also runs `npm audit` and `cargo deny` on the desktop app's own
  dependencies (`ui/src-tauri/deny.toml`).
- kperf page in `scribe tui` and the desktop app (phase 16 step 6): the summary and the eight
  sections with their modes, the selected one's live view beside them (counters, or each series
  with a trend line), the captures with the running one's time left; `c` captures the selected
  section every second (needs `scribe-admin`); `o` says which `scribe.toml` line sets a section's
  mode (the API has no call for it yet). The `v` switch shows other columns on Hosts and Programs:
  *security* (TLS, ECH, score, flags) or *quality* (handshake, RTT and retransmits from kperf's
  last hour). The terminal's Keys page names the switches it has no room for. `scribe-mock-api`
  streams live frames and serves stored metrics and captures (scenario `kperf`).
- Live view in `scribe tui` and the desktop app (phase 16 step 5b, ui-spec 2.6 items 1–7), the same
  keys in both: `d` connections and bytes per second instead of totals, `x` only hosts and programs
  with something new, `F` follows the selected row, `<` `>` step the sort column and `r` reverses it
  (an arrow on the sorted column; a header click on the desktop), summary items past a limit turn
  warning or error (underlined or bold without colour), trend lines after `new/s` and on hosts and
  programs, and Space / `U` marks so `b` / `B` / `a` act on every marked host or alert after one
  confirmation. `scribe-mock-api --live` moves its traffic every second.
- Live view tier B (phase 16 step 5c, ui-spec 2.6 items 8–9) in both UIs: on Programs `→` lists a
  program's hosts under it and `←` closes them (on the desktop, a click on ▸ / ▾); the `g` switch
  folds hosts under their domain (`api.example.com` and `docs.example.com` under `example.com`,
  public suffix list from the `psl` crate) with counters added up, opened and closed with Enter,
  `→` and `←`, and Space / `b` / `B` on a domain act on all its hosts.
- Desktop app pages and tray (phase 16 step 5, ui-spec 4–5): an Overview start page (connections,
  hosts, new, open alerts and data sent; connections per hour over 24 h for every host; the five
  busiest hosts; the latest alerts; a daemon card; the first-launch text), a host drawer beside the
  host list, module pages with details and conditions, and Settings (the config read only, mode,
  hibernate for an hour or wake up, reset counters and clear caches after a second click, reload
  config, export, start at login, About). A tray / menu-bar icon shows recording, hibernating,
  degraded or not reachable; its popover has the state, mode, connections, open alerts, the latest
  one, *Open scribe* and *Pause 1 h*; closing the window keeps the app in the tray.
- `scribe://alert/<id>` and `scribe://host/<name>` links open the alert or the host in the desktop
  app (one running app; a second start hands its link over); `scribe notify` puts the alert's link
  on its notification and, on Linux, opens it when the notification is clicked.
- Desktop app: start at login (off by default, per user, into the tray, `scribe-desktop --tray`);
  on Windows, a control action the user may not make runs the `scribe.exe` beside the app through
  UAC.
- API: `ListHostHours` with an empty host adds every host's hourly counts up (additive; an older
  scribed answers *host required*).

### Security
- `zbus` 6.11.0 (desktop app: 5.19.2) instead of 6.5.0 (5.19.0): on Linux, one message from another local
  program could cut scribed or the apps off from D-Bus or make them use up to 3 GiB of memory
  (RUSTSEC-2026-0724, RUSTSEC-2026-0740). `pin-project-lite` 0.2.19 replaces a withdrawn release.
- Desktop app: a navigation guard keeps the web views on the app's own pages; `scribe://` links are
  parsed strictly and only open a page; the tray popover has its own capability (its screen, its
  two buttons); the deep-link, single-instance and autostart plugins are used from Rust only
  (reviewed in `workfiles/security-review.md`).

### Changed
- Readme rewritten where it was out of date (modules on by default, packages, history limits), with new pictures
  of both interfaces; `scripts/gen-readme-screenshots.sh` makes them from a made-up scenario (`showcase`).
- Plan and status: where the tests stand on each system, and what is left before `v0.4.0`.
- macOS: the `.pkg` and `scripts/install/macos.sh` start `scribe notify` for everyone logged in, and restart it on
  an upgrade; no `launchctl` command is needed any more. Turned off with `launchctl disable`, it stays off.
- Filters and grouping apply at once, without the 3-second countdown: `f`, `t`, `x`, `g` and the buttons for
  them. Enter then opens the selected row, as always.
- `kperf` is built by default. It still collects nothing until it is listed in `[modules] enabled`.
- `s` sorts Hosts and Programs at once instead of after the 3-second countdown, and an opened or re-sorted
  program tree is drawn when it arrives, not at the next refresh.
- Alerts stay 90 days and the audit log a year, unless `[storage.retention]` says otherwise; they went
  with the connections after 30 days before. A config without `[storage.retention]` keeps connections 30
  days as before. **Linux packages** replace a scribe.toml that was never edited: those computers keep 7
  days after the upgrade; set `[storage.retention] default = "30d"` before it to keep more.
- `scribe audit verify` no longer reports records as missing that scribed deleted because their time was
  over: it notes them first, signed, in `audit.removed` in the data folder.
- `[[storage.sinks]] retention` replaces `[storage.retention] default` for one sink; `"forever"` means the
  same as `""`, and `1y` is accepted.
- `EventSink::delete_before` is now `prune`, with `usage`, `nth_oldest` and `compact` beside it.
- Desktop app: the navigation no longer shows the number key of each page; the keys still work.
- Docs: the desktop app's Windows hand checks are done.
- macOS: uninstalling removes everything scribe made, without `--purge`: the config, history, logs, user
  and groups, and now also each person's app settings, web data, caches, start at login and
  `~/.config/scribe`; the running app and the notify agent are stopped. `--keep-data` keeps the
  config, data, logs and settings.
- Docs: the desktop app's open macOS hand checks are done (tray right-click menu, start at login, program
  trees and domain groups); a real login, Linux and Windows are still to check.
- Docs: the macOS password prompt checklist was run on an installed `.pkg`; steps 1–10 pass and the open
  point in the security review is closed (scribed as `_scribe` accepts the caller's authorization).
- Desktop Overview: the figures and the latest three alerts on the left and the daemon card on the
  right of one row of the same height; connections per hour and the busiest hosts (now up to 25)
  across the page, the busiest down to the bottom of the window.
- UI mockups (`workfiles/ui_mockup/`) and their shots in `docs/images/`: the new Overview rows, Doctor,
  module descriptions and switches (an off module dimmed), the text size and the in-place config
  editor, the search chip with its close icon; the terminal mockup's `·off` tab and Doctor page.
- The key line lists only the pages in use (modules that are off and Doctor stay in the tabs);
  pages past the tenth have no number key and are opened by a click.
- Packet capture with automatic choice no longer takes the first adapter that is up: on Windows,
  Npcap lists disconnected Bluetooth and Wi-Fi Direct adapters first, so scribed recorded nothing;
  adapters reported disconnected or with only a self-assigned address are passed over, and every
  other one is captured.
- `heartbeat` and `encdns` are enabled by default with `url` (`[modules] enabled = ["url",
  "heartbeat", "encdns"]`); release builds now include `kperf` (still off until listed), without
  waiting a release as planned before.
- The mode is a choice: `m` asks which (`l` / `c` / `a`, Esc keeps) instead of stepping to the next
  mode; the desktop app's Settings shows learn, caution and alert as radio buttons. Columns of the
  desktop lists keep fixed widths, so updates no longer move them.
- "Refused by the socket" now says to sign out and back in after joining the `scribe` group (a new
  group counts from the next sign-in), in the desktop app, the tray and the CLI.
- Windows: the MSI and `scripts/install/windows.ps1 install` add the person installing to the
  `scribe` group, as the macOS `.pkg` and the other install scripts do (`NOJOIN=1` / `-NoJoin` skip
  it): without it the desktop app showed *refused by the socket* until someone ran
  `net localgroup`. The docs name that message (desktop, troubleshooting) and the new behaviour.
  Reinstalling or upgrading when that person is already in the group no longer fails the MSI (1603;
  `net.exe` stderr under `Stop`), and uninstalling no longer stops early when the service account
  isn't in Performance Log Users.
- Windows: the MSI with the desktop app has dialogs: a feature list when it is opened by hand, and
  *Modify* in Settings > Apps, whose *Change* removes only the desktop app (scribed keeps running)
  and *Remove* everything, the service too. Change and Repair no longer re-run the service setup
  (it failed on the existing service and its rollback deleted it). `/qn` installs are unchanged.
- Release tooling for the desktop app: `scripts/build/linux-packages.sh --desktop`,
  `macos-pkg.sh --desktop <arm64> <x86_64>`, `windows-msi.ps1 -Desktop`, `pkg-check.sh --desktop`;
  `sign-local.sh` now needs the `scribe-desktop-<version>-…` archives of Linux and both Macs among
  the build files and finds the version from the `scribe-<version>-…` Linux archive only; `check.sh`
  wants the desktop packages and archives in a release.
- Conventions skill: the desktop smoke test's fixes (the socket as one argument, the main window made
  in `setup` so debug builds on Windows pass `WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS` to both web
  views, the pages saved on a failure).
- readme: the interfaces section shows the real interfaces instead of mockups: the desktop app's
  Hosts page, tray popover and kperf page (from the visual tests' screenshots) and the Hosts screen
  of `scribe tui` (its expected screen).
- readme: the status table and the interfaces section say what is done (kperf, `scribe tui` and the
  desktop app in progress, the soak test, the first signed release) instead of *planned*.
- Conventions skill: the UI tests of phase 16 step 7 (the UI tests workflow's jobs, `npm audit`,
  `cargo deny` with `ui/src-tauri/deny.toml`, the smoke test, the Playwright screenshots folder, the
  flows' view-model fixtures, `replay::Daemon` filtering host pages).
- Conventions skill: the live view's tier B values (step 5c: `g` group switch, `DOMAIN_LIMIT`,
  `TREE_HOSTS`, `psl`, program trees showing hosts' totals).
- Phase 14 done: the real-time 24 h soak on the Linux PC met NFR-5 (50 new flows/s, 4.32 M flows,
  none lost, 1.6 % of one core, resident memory +5.1 % and live heap +1 % second to last quarter,
  open files and spool flat); its samples and report in `workfiles/loadtests/2026-12-19-soak-linux`;
  milestone M3 complete; 11.5–18 person-days remaining with buffer (load-test.md, plan, status).
- Docs: ui-spec step 5 notes, security review, test list (FUN-UI10), conventions, plan and status
  (phase 16 ~55%, 14–22 person-days remaining with buffer).
- UI tests workflow: the desktop job installs `libayatana-appindicator3-dev` for the tray icon.
- Plan and status: phase 13 done with the first signed release `v0.4.0-rc.1` (2026-12-19, Release
  check `50518943168` green); remaining effort 17–27 person-days with buffer.

### Removed
- The `n` switch (host names / addresses): Hosts always shows names, and never had addresses to show.

### Fixed
- Terminal UI: the key line names the TLS proxy page `Proxy` instead of cutting it to `TLS p…`.
- TLS proxy (`tlsproxy`): a host with a dead address, such as broken IPv6, no longer takes seconds or fails: the
  next address is tried after a quarter of a second.
- Desktop app: Programs no longer jumps back when a refresh lands right as you scroll.
- The `learn_for` countdown goes on after a restart of scribed instead of starting anew, so learn mode ends
  when it should. Time while scribed is stopped counts; hibernation still doesn't.
- A mode picked with `scribe mode` or in the apps, or reached when `learn_for` ended, stays after scribed
  restarts; it went back to scribe.toml's, so an upgrade could end caution mode unnoticed. Changing
  `mode` in scribe.toml replaces the picked one.
- Keys that did nothing or worked out of sight: `s` `<` `>` `r` `f` `t` `n` `g` `d` `x` `v` `w` changed the
  Hosts or Programs list also from pages that don't show it, so a list could turn up grouped or filtered later;
  now they work where the list is, and any other key says in the status bar where it works.
- Desktop app: with a host's details open, the arrows, `j` and `k` go to the next host. Keys work
  again after a click on a checkbox in Settings, and Esc leaves a picker or a field.
- The Keys page lists `e`, Backspace and undo (Ctrl+Z / Cmd+Z) too.
- `scribe audit verify` no longer reports the newest record as missing when it is written during the check.
- Desktop app: *Clean up now…*, the keep-rule editor and *Keep history* did nothing: the window was not
  allowed to call their commands. A test now compares the commands the window uses with those allowed.
- Windows installer: with the desktop app still open, an uninstall, Modify or upgrade asks to quit it
  (Retry, Ignore to have it closed, Cancel) instead of leaving it running without scribed and its file
  behind until the next restart. Silent runs (`/qn`) close it without asking.
- Desktop app: while a mode is being chosen the status bar no longer offers *Yes*, which did nothing.
- Alerts: the selection stays on its alert when a new one comes in, instead of on its row number.
- Desktop app: the Hosts table scrolls with the mouse wheel, trackpad and touch gestures and a scroll
  bar; only the keys moved it. It stays where it was scrolled to when new data comes in, until the
  selection moves.
- A list sorted, filtered or scrolled while the screen is frozen (`z`) shows its rows when they arrive.
- Windows MSI: *Modify* can add the desktop app later; it stopped with a message that the WebView2 Runtime
  is missing although it was installed. Removing the app also removes its start at login entry.
- A single host opened from a program's hosts has the way back too: the arrow (or Backspace) returns to
  Programs with that host selected.
- Desktop app: wide host details no longer cover the chart's legend in a small window; the legend goes
  on more lines and the details take at most 65 % of the page.
- macOS: connections that had no program get one. The root helper now captures through a `pktap`
  interface, where macOS names the program of each packet, so short DNS lookups and connections of
  apps on Apple's Network framework are no longer missed; the socket table stays as the fallback. A
  connection a system service makes for an app (e.g. mDNSResponder's lookups) shows the app. The
  path is looked up as soon as a packet names the program; one that had already ended shows its short
  name.
- Lint with Rust 1.101 (needless closures in `scribe-core` and kperf); Linux screenshots of the desktop app
  updated.
- Desktop app: moving the selection with the keys keeps the selected row in sight in Programs and
  Alerts, which now scroll under a fixed header with the title and chart in place, and in Hosts,
  where the last row could be cut off.
- Doctor no longer reports different versions of scribed and the app on builds made between
  releases.
- Desktop app: hidden in the tray it uses under 0.1 % of a core instead of about 4 %: its windows are
  drawn only while they show, and get the current screen when they open.
- Desktop app: the left and right arrow keys work: they open and close a program's hosts and a
  domain's group. The window dropped them before they reached the app.
- QUIC connections already open when capture starts (scribed starting or waking) are no longer called
  plaintext, which raised false `plaintext` alerts in caution and alert mode; their security is
  `unknown`. DNS and other readable UDP is still plaintext.
- Docs: programs other than Apple's own can also be missing from the socket table on macOS.
- Capture that couldn't start is tried again, after 2 s and then less often, at most a minute apart.
  scribed that was up before the network (a Mac starting with Wi-Fi) recorded nothing until it was
  restarted. Capture that runs on no connected adapter, because it began on one nothing goes
  through or its adapter went away, moves to a connected one within about 15 s.
- A reload with a changed `[modules] enabled` list said the modules were applied but neither
  started nor stopped any: it now says scribed must restart (`modules.enabled`) and keeps the
  running list until it does.
- Desktop app: at the smallest window (900 × 600) the Hosts table ran past the right edge and cut off
  the Flags column's second badge; the host name column now takes the width the other columns leave
  and shrinks with an ellipsis.
- UI tests workflow: the Linux desktop job installs WebKitWebDriver as `webkitgtk-webdriver`;
  `ubuntu-latest` is now Ubuntu 26.04, which has no `webkit2gtk-driver` package.
- UI tests workflow: when the Windows smoke test fails, `ui/tests/smoke/diagnose-windows.ps1` starts the
  app with WebView2's debugging port and `msedgedriver` with a verbose log, and uploads what it finds
  (artifact `smoke-diagnostics-windows`).
- Desktop smoke test on Windows: the socket goes to the app as one argument (`--socket=<path>`;
  `msedgedriver` turns each argument into a `--` switch and reorders them), and debug builds of the
  app add `WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS` to wry's browser arguments for both web views (wry
  sets them in code, so WebView2 never opened `msedgedriver`'s DevTools port); the main window is
  made in code from `tauri.conf.json` for that. On a failure the smoke test saves a screenshot and
  the page source (artifacts `smoke-page-linux`, `smoke-diagnostics-windows`).
- Desktop smoke test on Linux: rows and headers are read with a script in the page (`textContent`);
  WebKitWebDriver's element text left out the plain text of table cells and gave only the badges.
- UI tests: the Linux screenshots (`ui/tests/visual/screens/linux/`, written by UI tests run
  50837390638), so the workflow now checks them instead of writing them.
- `sign-local.sh`: the `.deb` and `.rpm` of a pre-release are named with `-` instead of `~`
  (`scribe_0.4.0-rc.1_amd64.deb`), because GitHub turns `~` in asset names into `.` and the files
  no longer matched `SHA256SUMS`; a rerun removes the signed files an earlier run put on the draft,
  and names GitHub would change are refused before uploading.

## [0.4.0-rc.1] - 2026-12-19

### Added
- Desktop app skeleton (phase 16 step 4, ui-spec 4): `scribe-desktop`, a Tauri 2 window over the
  local API that draws the same `scribe-ui-core` view models as `scribe tui`: navigation with a
  Modules section, the 5-line summary, banners, the host / alert / program lists and the Keys page,
  the status bar with a meter per switch countdown (Apply now / Cancel), the key line; every key
  works as in the TUI, clicks send the key they stand for; light / dark from the system; minimum
  900 × 600; view switches remembered in `view.json`. Command layer `crates/ui-desktop`
  (`scribe-ui-desktop`, no Tauri, in the main workspace and its fast run); the Tauri shell
  `ui/src-tauri/` is a workspace of its own (minimum Rust 1.94 for Tauri 2.13 and its dialog
  plugin; the main workspace stays at 1.89) and `ui/src/` a Svelte 5 + Vite + TypeScript front
  end. Security: the web view may call only the app's five commands and listen to its `screen`
  event (no `core:default`), the save dialog for export is opened by the app, no shell / fs / http
  / updater / notification plugins, CSP `default-src 'self'` without inline script or style.
  `Tab.section` (main / modules / more) in `scribe-ui-core`'s screen. Tests: FUN-UI09 against
  `MockApiServer`, a view-model fixture written by `scribe-ui-core`
  (`ui/tests/mocks/view-models/typical.json`), Vitest drawing the skeleton from it. Host details,
  module pages, Settings, tray and `scribe://` links are step 5.
- Elevation for control calls (phase 16 step 3, ui-spec 2.4): a user in the `scribe` group but
  not in `scribe-admin` may change the mode, hibernate, edit the baseline, acknowledge alerts and
  reset once the OS says yes. Linux: scribed asks polkit (`CheckAuthorization` over `zbus`) for
  action `io.github.savex.scribe.control` about the calling process (pid, start time and uid from
  the connection), so the user's polkit agent asks for an administrator's password
  (`auth_admin_keep`); `scribe tui` names `pkttyagent --process <pid>` when no agent answered.
  macOS: `scribe tui` obtains the Authorization Services right of the same name (an
  administrator's password, kept 5 minutes) and sends its external form with the call, only to a
  scribed run by root; scribed checks it without interaction. Windows: `scribe tui` tells whether
  this terminal may control (SYSTEM, an elevated Administrator or `scribe-admin`) instead of
  *unknown*. Root and `scribe-admin` are never asked. Audit records name how a call was elevated
  (`elevated=polkit` / `authorization` / `uac`); a refusal carries its kind to the client
  (`scribe-elevation` metadata). Additive: `API_VERSION` stays 1. The polkit policy ships in the
  `.deb` / `.rpm`, the Linux archives and `scripts/install/linux.sh`; the right is written by the
  `.pkg` and `scripts/install/macos.sh` and removed on uninstall. Tests: functional (fake
  authorisers), INT-23 over the real socket, the privileged polkit test in Sensor tests (Linux),
  a manual macOS checklist in `workfiles/status.md`; reviewed in `workfiles/security-review.md`.
- `workfiles/linux-remote-host.md`: a Linux PC as a remote build and test host over SSH (key-only
  sshd, ufw, passwordless sudo, no sleep or automatic updates, toolchain), syncing with
  `git ls-files` through rsync, `linux.sh --native check` and the privileged tests there; first run
  recorded (2026-12-17).
- `scribe tui` (phase 16 step 2): a full-screen terminal UI over the local API, as in the
  mockup: 5-line summary, pages for keys, hosts (details, search), alerts, programs and each
  module, switches with a 3 s countdown, status bar, key line, mouse clicks; `--page`,
  `--ascii`, `--no-mouse`, `NO_COLOR`; view switches kept in `tui.toml` in the user's config
  folder. Feature `tui` of `scribe-cli`, on by default (ratatui 0.30, crossterm 0.29). Expected
  screens for every UI mock scenario in `testdata/ui/tui/` (`scripts/gen-tui-screens.sh`);
  `scribe-ui-core` gains `replay` (a `Ui` fed from fixed API data) and `Ui::click_row`.
- Phase 16 step 1: new crate `scribe-ui-core`, the shared logic of `scribe tui` and the
  desktop app (connection with back-off and version check, polling and the alert stream, host
  pages, view models, switch countdowns, actions). API (additive, `API_VERSION` 1):
  `ListProcesses`, `GetConfig` (secrets shown as `<set>`), `ListHosts` `sort` / `filter` /
  `process`; CLI `scribe programs`, `scribe hosts --sort / --only / --process`,
  `scribe daemon config`. Storage API: `HostQuery` sort and filters (conformance case added);
  mock API scenarios gain `processes` and `config`.
- Sensor conformance: `etw_sensor_with_npcap_conforms` (Windows, ignored) checks the ETW sensor
  with packets from Npcap's loopback adapter: process, first bytes, flows. `Joiner::set_hold`.
- kperf step 13: `scribe-load --kperf <sections>` runs kperf beside the load with only those
  sections logged, to measure their CPU cost; tests: a replayed three-host capture through the
  pipeline into kperf (`testdata/pcap/kperf_three_hosts.pcap`; fixtures can set each frame's
  time) and a smoke test of scribed with kperf through `scribe kperf live --json`.
- kperf step 12: on macOS, scribed running as `_scribe` gets the system TCP counters (shown to root
  only) from its root helper, so they are logged again; `scribe kperf status` shows the source
  under `tcp_stats`. Module API: probe `tcp_stats`, `ProbeReading::Raw`, `Privilege::RootCounters`.
- kperf summary (step 11): `scribe kperf summary [--watch]` shows up to three counters from
  each section (the `summary` live view, also for captures); `summary = "log"` (default) stores
  them every interval as `kperf.summary {section, counter}` for the sections on demand.
- kperf step 10, Linux kernel probes: sections `syscalls` (calls per second by name and program,
  error share), `fs` (opens, failed opens, dirty and writeback pages) and `tracepoints` (counts
  of `[modules.kperf.tracepoints] allow`) can be logged and watched; `sched` adds execs, forks
  and signals, `disk` I/O time and size buckets with p50 / p99.
- kperf sections `cpu`, `mem` and `disk` from the system's own tables on Linux, macOS and Windows:
  CPU % (`cpu = "log"` no longer needs `perf = true`), page faults, swap, memory available (and
  pressure on Linux), and per disk operations and MB per second each way, average time per
  operation (and % busy on Linux); live views and captures of `mem` and `disk`; with a PMU the
  share of cycles stalled in the front end and back end.
- `scripts/remote/windows.sh watch`: follow every remote command's output live from any terminal;
  each command's output is also kept in `target/remote/<host>.log`.
- `scribe kperf capture [section …] --every 1s --for 60s`: stores kperf's counters every step for a
  while (labelled `capture=<id>`), then stops by itself; `--stop`, `scribe kperf captures`,
  `scribe metrics show --capture <id>`, kperf option `capture_max` (default 10m). API
  `StartCapture`, `StopCapture`, `ListCaptures` for any module with a live view.
- Integration tests: the test daemon now gives modules their config sections (it ran every module
  with its defaults before).
- `scripts/ci/local.sh`: the Tests workflow's jobs (lint, deny, msrv, test per system, SQLite,
  Postgres) on this machine; Linux tests in the build container, Windows over `scripts/remote/windows.sh`,
  Postgres in a `postgres:16` container; per-job logs in `target/local-ci/` and a summary.
- `scribe kperf live [section …] [--every 1s]`: kperf's counters as they change, a frame every step,
  nothing stored; perf counters and the drop probe are opened for viewers on demand. API
  `WatchModule` streams any module's live view (`Module::live` in the module API).
- kperf `perf_cgroups` (Linux): CPU time, context switches and, with a PMU, instructions per cycle
  per listed cgroup, such as a systemd service (`kperf.cgroup_cpu_ms {cgroup}` etc.); a cgroup that
  doesn't exist yet is a health warning and is tried again every 10 intervals.
- kperf perf counters (plan phase 15, step 4b) with `perf = true`: on Linux, context switches and
  CPU migrations per second, instructions per cycle and cache and branch miss ratios where the CPU
  has a PMU (`perf_hardware`), and packets dropped per second by reason (`kperf.skb_drops`); on
  Linux and macOS scribed's own CPU time, context switches and page faults. The `cpu` section can
  now be logged. Probes `perf` and `skb_drop` in the probe host.
- kperf health checks (plan phase 15, step 6): `kperf.retrans_high`, `kperf.if_errors`,
  `kperf.dns_slow`, `kperf.cpu_pressure` and `kperf.runq_slow`, raised after 5 bad intervals in a
  row and cleared after 5 clean ones, shown by `scribe daemon health` as degraded, by `scribe daemon
  status` and `scribe kperf status`; thresholds in `[modules.kperf.health]`. Modules can report
  such conditions through a new optional `Module::conditions()`; `GetModule` returns them.
- Reading metric samples back (plan phase 15, step 5): `scribe metrics list` and `scribe metrics
  show <name> [--host] [--label k=v] [--since]` (values over time with a sparkline), API calls
  `QueryMetrics` and `ListMetricSeries`, and `EventSink::metrics` / `metric_series` in the storage
  API (SQLite and Postgres; a Postgres sink reads only its own computer's rows).
- `scribe kperf status`: kperf's settings, sources, probes and last interval, from a new optional
  `Module::details()` that `GetModule` returns as `details_json`.
- `scribe hosts --quality`: round-trip time and retransmits per host from kperf's last hour.
- `scribed --check-config` warns when kperf is enabled and a sink keeps metric samples forever or
  longer than 30 days, with the rows a day to expect; `docs/configuration.md` documents
  `[modules.kperf]` with its rows and sizes per interval.
- Kernel probes for modules (plan phase 15, step 4): `ProbeHost` in the module API
  (`scribe_module_api::probe`, `ModuleContext::probes`), given only to modules that declare
  `Privilege::Bpf`. On Linux, scribed loads fixed probes from `kperf.bpf.c` (`runqlat`,
  `tcp_retransmit`) in its privileged part, one thread per probe, and the module reads them through
  `mmap` without privileges; a dropped probe is detached, so hibernation stops them.
- `kperf.runq_latency_us` (Linux, `[modules.kperf.sections] sched = "log"`): run-queue latency per
  interval as cumulative `{le}` buckets from 2 µs to 131 ms and `{stat = p50 | p99}`;
  `runq_scope = "scribed"` (default, scribed's threads) or `"all"`.
- `kperf.retrans` on Linux counts every retransmitted segment from the `tcp_retransmit` probe when
  it loads, including SYN retries and connections that closed between ticks; `sock_diag` stays the
  fallback.
- `FakeProbeHost` in `scribe-test-support`; privileged test `sensors::kperf_probes_load_and_read`.
- `kperf` per-host smoothed RTT and retransmits on Linux (plan phase 15, step 3):
  `kperf.srtt_ms {host, stat}` and `kperf.retrans {host, stat}` from the open TCP sockets
  (`sock_diag` with `tcp_info`, no privileges), read every interval and named after the flow each
  socket belongs to (else its IP); accepted connections and loopback are left out. A kernel without
  `CONFIG_INET_DIAG` gives a health warning.
- `kperf` per-host retransmits on Windows (plan phase 15, step 3): the ETW sensor now reads
  Kernel-Network events 14 / 30 (data retransmitted) and 16 / 32 (SYN retried) and passes each as a
  `FlowKind::Retransmit` observation; flow hooks get a new `on_retransmit` call (no-op by default)
  and `kperf.retrans {host, stat}` counts them per connection. `kperf.retrans` now has a value only
  for connections that retransmitted in the interval, on Linux too (`count` = such connections).
- Tests workflow: the Linux fast run sets `SCRIBE_REQUIRE_SOCK_DIAG`, so kperf's real `sock_diag`
  dump test fails there instead of skipping when the kernel can't answer.
- Remote Windows host: `scripts/remote/windows-host.ps1` prepares a Windows PC for SSH key login
  (OpenSSH Server, key, firewall, optional toolchain) and `scripts/remote/windows.sh` syncs this
  checkout to it and runs `scripts\build\windows.ps1` there; procedure in
  `workfiles/windows-remote-host.md`.
- Sensor tests (Windows): step *Kernel-Network retransmit events* (`scripts/ci/etw-retransmit-check.ps1`,
  kperf step 3a) records which Kernel-Network ETW events report TCP retransmits, and with which
  fields, while it forces SYN retries and data retransmits; exploratory, for the per-host retransmits
  of kperf step 3.
- `kperf` connection quality (plan phase 15, step 2): handshake time per remote host
  (`kperf.connect_rtt_ms`) and DNS answer time per resolver (`kperf.dns_ms`) as count, p50, p90 and
  max per interval, for the `top_hosts` busiest (default 20) and `(other)`; options `hosts`,
  `top_hosts`, `by_process`. The packet sensors now time SYN to SYN-ACK and DNS queries to their
  answers; flow hooks get the handshake time and a new `on_dns` call for timed answers.
- Kernel metrics module `kperf`, first step (plan phase 15; `--features kperf`, not built by
  default): system TCP / UDP counters and per-interface bytes, errors and drops as rates per second,
  and the load, logged every `interval` as `kperf.*` metric samples on Linux, macOS and Windows;
  sections `net` and `sched` with `off` / `demand` / `log`. On macOS 27 the TCP counters are
  visible to root only and are left out until the root helper serves them.
- macOS privilege split: scribed started as root with `[daemon] user` keeps a small root helper
  (`scribed --privileged-helper`) that only reads the socket table and opens the capture device,
  passing it back; every packet is read and parsed as that user, after hibernation too. The
  installer and `.pkg` create the hidden user `_scribe` and, for a new config, set it with a
  `data` folder; an existing config keeps root and gets a note (docs/install.md has the move).
- Time-squeezed soak: `scripts/soak.sh start --squeeze N` runs scribed on a clock N times faster
  with N times the traffic (`scribe-load --time-scale`; 24 h at 50/s in 1 h), samples from inside
  scribe-load (`--samples`: memory, live heap from a counting allocator, open files, data, spool),
  and `soak.sh compare` checks it hour by hour against a profile of the real soak
  (`scripts/soak-profile.py`, `workfiles/loadtests/2026-12-15-soak-50/profile.json`). The daemon
  takes its clock from `ServeOptions::clock`; `ScaledClock` is in `scribe-test-support`. First run:
  the fixed build holds NFR-5 (live heap 8.9 → 8.7 MiB), the old policy fails it as the real soak did.
- `workfiles/loadtests/`: raw load-test reports and profiles (2026-12-14), the soak's scripts and samples, and
  the mid-run memory analysis (charts, `analyse.py`) pointing at the unpruned policy dedupe map.
- `scripts/soak.sh`: `start` runs the 24 h soak (NFR-5) detached with a sampler every 5 minutes;
  `status` shows progress, memory, open files, spool and the NFR-5 verdict so far.
- Linux load results (build container, arm64 VM): 1,000 new connections/s with nothing lost, 26 MiB,
  p99 267 ms; CPU 2.0–2.2 % at 50/s, just over NFR-2, still to check on real hardware
  (`workfiles/load-test.md`).
- Phase 16 choices decided: Svelte 5 front end, elevation checked by scribed (polkit, Authorization
  Services; UAC on Windows), the desktop app as a separate or optional install (Windows feature off
  until signed), notifications stay with `scribe notify`, `scribe tui` on by default and built first.
- Plan phase 16, user interfaces (draft spec `workfiles/ui-spec.md`): `scribe tui` and the Tauri
  desktop and tray app on a shared view-model crate, elevation for control calls through polkit,
  Authorization Services and UAC, small API additions, packaging and tests; 20.5–28 days, TUI first.
- UI mockups: the kperf page shows the section list beside a summary of up to three counters per
  section; a section page has live values, the source of each metric and its mode (off / live /
  logged, switch o); c captures a section or the summary every second for 10 s, 60 s or 5 min.
- kperf spec: sections taken from the perf-tools map (CPU, scheduler, system calls, file systems, disk,
  network, memory, tracepoints), each off, on demand or logged; a live view, timed captures stored
  at up to 250 ms steps, and a summary page with up to three counters per section (section 12).
  Phase 15 is now 20.5–29 days.
- `scribe-load` (in `scribe-tests`): runs the real scribed pipeline with generated traffic at a set
  rate of new connections and reports CPU, memory, database lag and lost flows against NFR-1 – NFR-4
  (`--check` fails on a miss). First results in `workfiles/load-test.md`: 1,000 new connections/s
  with nothing lost, 31 MiB peak, p99 lag 262 ms; CPU 33 % of one core, over the 2 % target.
- kperf spec: open questions decided (built by default one release later, enabled by the user;
  health checks now; Windows srtt and macOS per-host fields later; retransmit ids and PMU checked
  first), rows per day for each interval, and why `perf_event_paranoid` 3 / 4 can block perf
  counters on Debian and Ubuntu. Phase 15 is now 11.5–16.5 days.
- Encrypted DNS detector module (`encdns`, built by default, enabled through `[modules] enabled`):
  notes connections to DNS-over-TLS, DNS-over-QUIC and DNS-over-HTTPS resolvers (built-in list of
  public DoH names, plus `resolvers` and `resolver_file`), records which program used which resolver
  (`scribe encdns list`, API `Encdns.List`), and raises the signal `encdns.resolver` for programs not
  in `allow_processes` (counts only with a score in `[policy.scores]`). New fixtures `dot` and `doq`;
  the `doh` fixture now expects the module's note.
- `workfiles/ui_mockup/tauri.html`: a clickable mockup of the planned Tauri desktop / tray app
  (overview, hosts with details, alerts, processes, modules, settings, OS elevation prompt for
  changes), switching between four of the mock API scenarios; made-up data.
- `workfiles/ui_mockup/tui.html`: a clickable mockup of a proposed terminal UI (`scribe tui`),
  self-contained, with made-up data.
- Both UI mockups reworked: a five-line summary at the top in the style of `top` (state, mode,
  profile, flow and host counts, sensor queue and cache, stores, modules, CPU and memory); one page
  per module (url, encdns, heartbeat, kperf); keys on their own page; a key line at the bottom with
  pages and shortcuts in blocks, as in HIEW; switches for mode, refresh interval, hibernation,
  profile, chart window, sort, filter, names or addresses and freeze, each applied after a 3-second
  countdown (Enter now, Esc cancels; admin switches then ask for the password); messages in a status
  bar instead of pop-ups.
- readme: *Planned interfaces* section with screenshots of both UI mockups (`docs/images/`). The
  mockups take `?shot` (with `page` / `view` and `switch`) to show only the window, for screenshots.
- macOS installer: one universal `.pkg` for Apple silicon and Intel (macOS 11+), signed with a
  Developer ID and notarized in Release once the Apple secrets are set. It starts scribed, adds you to
  the `scribe` group, keeps the config on upgrades, and ships `uninstall.sh`. Sensors and Release
  install, upgrade and remove it (`scripts/ci/pkg-check.sh`).
- The `.deb` and `.rpm` are signed with OpenPGP (key `scribe-packages.asc` in the release), checked by
  `scripts/ci/package-signature-check.sh`.
- Release builds include the Postgres backend (`RELEASE_FEATURES` in `scripts/build/config`).
- Postgres as the state store (`[storage.state] kind = "postgres"`, schema v6): each computer's
  hosts, counters, baselines and alert and module state are kept apart under its `[daemon] machine`,
  so servers can share one database. `roles.sql` adds `scribe_state`, which may read and change only
  its own computer's state rows. The fleet guide explains when to use it (not on laptops).
- Heartbeat module (`heartbeat`, built by default, enabled through `[modules] enabled`): a numbered
  `heartbeat.beat` record at start and every `[modules.heartbeat] every` (default 60 s), so a central
  Postgres shows computers that stopped reporting and gaps where rows were deleted. The fleet guide
  has queries for both.
- Postgres insert-only accounts: `packaging/postgres/roles.sql` sets up `scribe_writer` and
  `scribe_reader` with row-level security, so each computer may only add rows under its own name and
  can't read or delete history. scribed notices such an account, leaves retention to the server and
  reads history from another sink.
- Postgres TLS options: `sslmode` (`verify-full`, `verify-ca`, `require`, `prefer`, `disable`, also read
  from the URL), `ca` (trust only these CA certificates) and `client_cert` / `client_key` (a TLS client
  certificate, the key kept as a secret), in `[storage.state]` and `[[storage.sinks]]`. A server on
  another machine always gets its certificate checked (`verify-full` or `verify-ca`).
- Schema v5: every event and metric row names the computer that recorded it (`machine` column, both
  backends), so a central Postgres history keeps computers apart. New config key `[daemon] machine`
  (default: the host name; needs a restart), also sent by webhooks.
- More docs in `docs/`: install and uninstall, troubleshooting, privacy and data, security model,
  fleet history with Postgres, writing a module.
- User docs in `docs/`: how scribe works (with a diagram), status and health warnings, configuration,
  the local API and the tech stack; linked from the readme.
- The minisign public key `packaging/minisign.pub`: releases are signed from now on.
- Release signing: `SHA256SUMS` signed with minisign (`SHA256SUMS.minisig`, secret `MINISIGN_SECRET_KEY`, public key
  `packaging/minisign.pub`) and a build-provenance attestation for every file; Release dispatched with `dry_run` builds,
  packages and signs a branch without publishing. How to check a download: `packaging/README.md`.
- Windows MSI built with WiX 6 (`packaging/windows/scribe.wxs`, `scripts/build/windows-msi.ps1`), attached to releases
  and made by `scripts\build\windows.ps1 release`: installs to `C:\Program Files\scribe` on the PATH, sets up the
  service with `install-service.ps1`, upgrades in place keeping `scribe.toml`, keeps config, data and logs on
  uninstall. Sensor tests check it (`scripts/ci/msi-check.ps1`).
- Linux packages: `.deb` and `.rpm` built with nfpm (`packaging/linux/nfpm.yaml`, `scripts/build/linux-packages.sh`,
  nfpm 2.49.0 pinned by checksum), attached to releases and made by `scripts/build/linux.sh release`. They create the
  `scribe` user and groups, ship the config with `user = "scribe"`, enable and start scribed; a deb purge removes
  everything. Sensor tests check them (`scripts/ci/package-check.sh`: the .deb on Ubuntu, the .rpm in Fedora 44).

- Manual install scripts `scripts/install/linux.sh`, `macos.sh` and `windows.ps1` (`install`, `uninstall`,
  `--purge`): programs, config, data and log folders with their owners, the `scribe` / `scribe-admin` groups,
  the service started (Linux as the user `scribe`, Windows as `NT SERVICE\scribed`), the notify unit for users;
  shipped in release archives as `install.sh` / `install.ps1` (local packaging now also ships the notify files,
  as the Release workflow does). Sensor tests run them on all three runners. scribed gives an API socket folder
  it creates the `scribe` group, since `/run` and `/var/run` are emptied at boot.
- VSCodium tasks for the local build scripts (`local: doctor / build / test / check / release archives / clean`
  per system, `linux container: …` including the privileged eBPF tests and a shell, macOS `all`, Windows
  `service-test`) and test tags in the local CI sequence; the privileged sensor and Postgres tasks, the crate
  list and the debug configurations follow the current test targets (`functional`, `smoke`, `integration`,
  `scenario`).
- License: MIT OR Apache-2.0 (`LICENSE-MIT`, `LICENSE-APACHE`, `license` in every crate, a License section in
  the readme); release archives include both files. The eBPF programs are `GPL-2.0-only OR BSD-2-Clause`
  (their SPDX headers said `LGPL-2.1 OR BSD-2-Clause`, unlike the `Dual BSD/GPL` the kernel sees).
- `scribe daemon status` shows how many new flows got their process from the OS socket table and how long
  reading the table takes (`process` row; API `Sensor.attribution`); under 50% of at least 100 new flows is
  the critical metric `attribution_low` and makes health degraded. A table read over 50 ms spaces out the
  next ones (ten times its length, at most 5 s). Finishes the macOS sensor (plan option 9B).
- Linux eBPF sensor (plan option 7B), step 1: the kernel record layout (`struct scribe_flow` v1, shared C
  header and its Rust reader) and the join of records with the observations built from packets
  (`scribe-sensor-linux` `record` and `owners`, tested on every system); the eBPF samples in
  `testdata/events/linux-ebpf` rewritten in that layout with pcap fixtures (FUN-SN02).
- Linux eBPF sensor, steps 2–3: eBPF programs in C (`fentry/tcp_connect`, `fexit/udp_sendmsg` and
  `udpv6_sendmsg`, a socket filter for packets) built by `build.rs` with `libbpf-cargo`, and `EbpfSensor`
  (`linux-ebpf`): every flow gets its process from the kernel, short ones too, in scribed's pid namespace;
  no libpcap needed. Kernel 5.8+ (6.0+ on arm64), else the pcap fallback. `scribe daemon status` shows its
  hit rate. Linux builds need `clang`, `libelf-dev`, `zlib1g-dev` (build image, CI action
  `linux-build-deps`); `scripts/build/linux.sh run --privileged` runs the eBPF tests in the container;
  `deny.toml` allows BSD-2-Clause again (libbpf-rs).
- Linux eBPF sensor, privilege split: the eBPF programs read the executable path themselves
  (`struct scribe_flow` v2, 856 bytes: path walked through dentries and mount points), so flows of other
  users' processes keep their path after scribed drops root. With `[daemon] user`, one thread keeps
  `CAP_BPF`, `CAP_PERFMON` and `CAP_NET_RAW` (nothing else; every other thread has no capabilities) and
  restarts capture after hibernation; `RLIMIT_MEMLOCK` is lifted while still root (kernels before 5.11).
  Ring buffer 1 MiB. Root-only test `service::privileges_keeper_restarts_capture_as_a_user`, run alone in
  the Sensors workflow.

- Sensor tests job `kernels`: the eBPF sensor on Linux 5.8, 5.15, 6.1 and 6.18 (Ubuntu mainline builds booted
  with virtme-ng under KVM on the Ubuntu runner, `scripts/ci/kernel-check.sh` in the guest); a kernel without
  BTF is checked with the pcap sensor only and warned about.

- Windows ETW sensor (plan option 8A), step 1: Kernel-Network and DNS-Client events parsed from their
  bytes (`scribe-sensor-windows` `events`), DNS answers Windows decoded passed on as DNS messages for the
  cache (`dns`), and flows from the events alone for machines without Npcap (`flows`); tested on every
  system with synthetic samples in `testdata/events/windows-etw` (FUN-SN03).
- Windows ETW sensor, step 2: a real-time ETW session (`scribe-etw`, through `windows-sys`) on Kernel-Network
  and DNS-Client with an event-id filter, and `EtwSensor` (`windows-etw`): every connection with its process,
  host names from Windows' DNS answers, first bytes from Npcap when it is installed (flows from ETW alone
  otherwise). It is scribed's sensor on Windows, with pcap as the fallback; needs Administrator. Conformance
  test `etw_sensor_conforms` (`SuiteOptions.sees_payload` for sensors without packets); the Sensor tests
  Windows job runs the pcap test only where Npcap is installed.

### Changed
- Release keys (phase 13): the package OpenPGP key `packaging/scribe-packages.asc` (RSA 4096,
  `scribe packages <info@actuallytested.dev>`, fingerprint `F5A14FC9F1E2D9BD396256DC93F1CB352FAA4FAA`),
  a new password-protected Ed25519 minisign key `A0FF8FD7761B2C11` in `packaging/minisign.pub`
  (replaces `AE1E21F523BB4022`, whose secret was on GitHub), and the Apple team `3Y7CQWTSRS` in
  `packaging/macos/team-id`; a rehearsal with the real keys signed the packages, notarized the
  `.pkg` and signed `SHA256SUMS` on the owner's Mac (2026-12-19).
- Releases are signed on the owner's Mac, with no signing key stored on GitHub: the Release workflow
  now ends at a draft release with the attested archives and MSI; `scripts/release/sign-local.sh <tag>`
  checks the attestations, builds and gpg-signs the `.deb` / `.rpm` (a smartcard key works), builds,
  signs and notarizes the `.pkg` from the login keychain, signs `SHA256SUMS` with a password-protected
  Ed25519 minisign key, uploads to the draft and starts the new **Release check** workflow
  (`release-check.yml`, `scripts/release/check.sh`); the dry run tests the script with throwaway keys.
  `macos-pkg.sh` takes a notarytool keychain profile (`SCRIBE_NOTARY_PROFILE`). The release secrets
  (`MINISIGN_SECRET_KEY`, `PACKAGE_GPG_*`, `MACOS_DEVELOPER_ID_*`, `APPLE_NOTARY_*`) are no longer used.
- Fuzzing: six more clean Fuzz workflow runs on 2026-12-19 (`c913c08`, 3,695 M inputs); 7 in a row, NFR-11 met.
- Security review: the desktop app of phase 16 step 4 (capabilities, plugins, CSP, command input, export,
  settings) reviewed in `workfiles/security-review.md`; open: a navigation guard with step 5's `scribe://`
  links and a `cargo deny` / `npm audit` step for the app's own dependencies (step 7).
- `scribe kperf status` prints `perf: counters … · PMU … · drops …` when `perf = true` (the PMU state
  was only in `--json`). Phase 15 done: the manual PMU check on hardware Linux and a root
  `scribe-load --kperf` run on Linux (kperf spec 11 and 13, load-test.md); plan and status updated.
- UI spec: live-view additions borrowed from htop, atop and nettop (`workfiles/ui-spec.md` 2.6): rates
  since the last refresh, active only, follow the row, sort column in the header, colour past a limit,
  trend lines and marked rows (step 5b); program → host tree and grouping by domain (step 5c); column
  sets with kperf's quality columns (step 6); history, in / out and an interface filter after v1. Phase 16
  grows to 25–33.5 days (12–19 left); plan and status updated.
- UI tests workflow: a *Front end* job (Node 24: svelte-check, Vitest, Vite build; Playwright only
  once its tests exist) and a *Desktop app* job building and linting the Tauri app on Linux with
  WebKitGTK; the JavaScript and the Tauri crate stay out of the Tests workflow.
- `scripts/check-test-tags.sh` reads nextest's one-line listing with awk instead of JSON with
  Python, so it runs in Git Bash on Windows without Python; ignored tests still count.
- `scripts/remote/windows-host.ps1 -NoSleep` keeps sshd reachable: also no network adapter power-off,
  sshd restarted on failure, a `scribe-sshd-wake` task starting it after every wake; runs alone on a
  PC already set up; `-Check` reports it. Adapters are kept powered through `PnPCapabilities`
  (the cmdlet switch is missing on Windows 11 26300) and USB selective suspend is off. New `-NoAutoUpdate`: Windows Update no longer installs or
  restarts by itself (Pro policy), as update restarts cut off test runs.
- Tests, Sensor tests and End-to-end run on Ubuntu only by default (`os` input `ubuntu`): macOS is
  tested on the local Mac and Windows on the remote Windows host; `all`, `macos` or `windows`
  still run them on GitHub.
- `workfiles/windows-remote-host.md`: run `windows-host.ps1` in the same session (`& .\windows-host.ps1`),
  not through `powershell -File`, which can mangle the key; first real run recorded.
- Security review: the macOS privilege split passed the sensor conformance suite as root on a Mac
  (read-only BPF descriptor) and in Sensors run 49617998961, with the install-script and `.pkg`
  checks (scribed as `_scribe`, the helper as root).
- Plan: phase 14 at ~75 % (soak done with the time-squeezed run; left: macOS privilege split, more fuzz runs and a real-time soak before release), 45–62.5 days remaining.
- Load-test reports moved from `loadtests/` to `workfiles/loadtests/`.
- Readme and docs brought up to date: live capture works (the preview banner said it didn't), the
  encrypted DNS module, hardening results (load, fuzzing, security review), the kperf and interface
  plans, a fuller code layout and the load-test command; `docs/how-it-works.md` gains *What it costs*,
  `docs/tech-stack.md` a *Planned* table.
- First Fuzz workflow run (`49421848556`): the four packet parsers 30 minutes each, 735 million
  inputs, no crashes; recorded in the plan, status, test approach and security review.
- Fewer thread wake-ups per connection: sensors send straight into scribed's loop (`Sensor::start`
  takes a `scribe_core::ObservationSender`; no forwarding thread) and sink writers wake once per
  batch window. CPU at 50 new connections/s in the Linux build container falls from 2.0–2.2 % to
  1.4 %, so NFR-2 holds there too.
- NFR-2 restated: < 2 % of one core at 50 new connections/s (was at 1,000/s); `scribe-load --check`
  tests CPU only at rates up to 50/s and reports it otherwise.
- Host updates are batched: counters for the same host, process and hour are merged in memory and
  written together once a second (or every 500 hosts) in one transaction, instead of one transaction
  per connection. CPU at 1,000 new connections/s falls from 33 % to 19 % of one core. A crash can
  lose up to a second of host counters; `scribe hosts` and other reads always see every update.
  New `StateStore::upsert_hosts` (storage conformance case added); the in-memory test store now
  keeps the earliest `first_seen` like SQLite and Postgres.
- Less CPU under load (19 % → 12–14 % of one core at 1,000 new connections/s; 1.4 % at 50/s): SQLite
  reuses prepared statements for the host, alert-state and module-state writes, and the audit chain
  state (`audit.chain`) is written in place into one of two checked slots instead of a new file and
  a rename for every alert. A torn slot falls back to the other; the older one-line file is read and
  replaced on the next save.
- kperf draft spec: Linux perf events (software, tracepoint and hardware counters, scribed's own
  cost, packet drops by reason), checked in the build container; phase 15 now 11–15.5 days.
- Plan: the kernel metrics module (`kperf`) moves from *Not included* to phase 15 (10–14 days), with
  a draft spec in `workfiles/kperf-spec.md`.
- Plan: phase 14 gains an encrypted DNS detector module (`encdns`): it names DNS-over-TLS, -QUIC
  and -HTTPS resolvers and the processes using them (+1–1.5 days).
- Plan and status: the macOS `.pkg` and signed packages passed Sensor tests run 46307759734 and Release dry run
  46307762308.
- Plan and status: phase 12 (Postgres) marked done after Tests run 46300885280; 10.5–14 days remain
  (phases 13 and 14).
- Schema v6 (migration `0006_state_machine.sql`; a no-op for SQLite). The Tests workflow's
  `backend_conformance` input is gone: the Postgres job now runs every Postgres test.
- Install scripts: a build found in the repository's `target/` must be of the checked-out commit (an older one stopped
  the socket fixes from reaching a manual install); `--from` installs what it is given. On Linux and macOS the
  person who ran `sudo` joins the `scribe` group (`--no-join` skips it).
- `.gitignore`: `workfiles/notes/` holds local working notes and is not committed.
- Docs: release signing with the real key recorded as green (Release dry run 45930941832).
- `scripts/build/windows-msi.ps1` clears a partly kept `target\tools\wix-<version>` before installing WiX.
- Docs: the hardened systemd unit and the Release dry run with signing recorded as green (Sensor tests run
  45927716545, Release run 45927719670).
- The systemd unit is sandboxed: capability bounding set, read-only file system but for data, logs and the socket
  folder, no new privileges, private tmp and devices, kernel and cgroup protection, address-family and system-call
  filters. The package check asserts eBPF capture and process attribution under it.
- Docs: the Windows MSI recorded as green (Sensor tests run 45924956173).
- `install-service.ps1` creates the `scribe` and `scribe-admin` groups when they are missing (before, only
  `scripts\install\windows.ps1` did); that script refuses to run while the MSI is installed.
- Docs: the Linux packages recorded as green (Sensor tests run 45920143732).
- `scripts/install/linux.sh` refuses to run while the scribe package is installed.
- Release signing decided (open question 13): minisign-signed `SHA256SUMS` plus build-provenance attestations.
- Docs: the manual install scripts recorded as green on Linux, macOS and Windows (Sensor tests run 45751039049).
- Docs: phase 8 (8A) and milestone M2 marked done; the Npcap mode of the ETW sensor stays unchecked (deferred: no
  Npcap on hosted runners). Remaining 14.5–21 days (17.5–25 with buffer).
- The join of native sensors' connection reports with packet observations moved from `scribe-sensor-linux`
  to `scribe_process::join` (`Connection`, `Owners`, `Joiner` with the hold per sensor), for the Windows
  sensor too.
- Sensor tests `kernels` job: guests boot with their console shown (`vng -v`) and are stopped after 10 minutes;
  in run `45688320680` 6.1 passed, 5.15 and 6.18 hung silently and 5.8 stopped after 30 s.
  Guests now boot on QEMU's standard PC machine instead of microvm (5.15 and 6.18 hung at ACPI set-up
  there, run `45695681303`) and 5.8 mounts the host root over 9p (no virtiofs root found).
  In run `45705206686` 5.15, 6.1 and 6.18 passed; 5.8 boots with `psi=0` (5.8.0 oopses in `psi_trigger_create`
  when the runner's systemd-udevd writes a cgroup pressure file).
- `install-service.ps1` runs scribed as its virtual account `NT SERVICE\scribed` (member of Performance Log
  Users for the ETW session, read access to its folder, write access to `data` and `logs`) instead of
  LocalSystem; `-LocalSystem` keeps the old account, `-Writable` adds folders. `scribe` accepts a pipe server
  running as that account. Sensor tests check the installed service end to end on Windows
  (`scripts/ci/windows-service-check.ps1`).
- Windows service as `NT SERVICE\scribed`, from Sensor tests run `45726958181`: the installer also grants the
  account `TRACELOG_GUID_ENABLE` on Kernel-Network, DNS-Client and Kernel-Process and
  `TRACELOG_ACCESS_REALTIME` on the session, which now has a fixed GUID (Performance Log Users could start
  the session, but `EnableTraceEx2` was denied); `-Remove` takes those entries out again. scribed reads a
  pipe client's identity through the pipe when it can't open the client's process (every `scribe` call failed
  with "transport error").
- Plan and status record Sensor tests run `45737042676` as green: a standard user in the `scribe` group reads the
  status of scribed running as `NT SERVICE\scribed`.
- Windows: the API pipe's owner is scribed's own account, and `scribe` checks that owner when it may not open
  scribed's process, so standard users in the `scribe` group can use the CLI with scribed running as
  `NT SERVICE\scribed`. The Windows service check runs `scribe status` as such a user.
- Plan and status record Sensor tests run `45730673139` as green: scribed installed as `NT SERVICE\scribed` captures
  with ETW and names the process of another account's connection (8A step 3).
- Kernel-Process `ImageName` is found as the first NT path in the event (Windows 10 and later put sequence
  numbers, token elevation and a SID before it, so no path was read in Sensor tests run `45728815670`);
  `\SystemRoot\…` paths are mapped too, and the number of known paths is logged. The service check connects
  to `example.com` (Kernel-Network reports connections made, not failed attempts to `192.0.2.44`).
- The Windows service check prints scribed's logs (rotated names included), the service state, Service Control
  Manager events and folder access when it fails: Sensor tests run `45724811859` failed with no log shown.
- The ETW sensor takes process paths from Microsoft-Windows-Kernel-Process (start, stop and the rundown it asks
  for at start; NT paths turned into drive paths), so it needs no rights over other processes;
  `QueryFullProcessImageNameW` is only the fallback (FUN-SN03, 5 tests).
- Plan and status record Tests run `45722363836` and Sensor tests run `45722367989` as green: the ETW sensor passes conformance on
  the Windows runner (8A step 2).
- Plan and status record Tests run `45719108985` (8A step 1) as green on Linux, macOS and Windows.
- Plan and status record Sensor tests run `45712541202` as green: the eBPF sensor passes on Linux 5.8, 5.15, 6.1 and
  6.18 (phase 7 done).
- eBPF records are built in a per-CPU scratch map and copied to the ring buffer: on kernel 5.8 the verifier
  refused the reserved ring-buffer record once its pointer was kept on the stack (run `45712003763`).
- Plan and status record Tests run `45681530177` and Sensor tests run `45681534506` (privilege split on x86_64;
  Windows job fails only for lack of Npcap on the runner) as green.
- Plan and status record Tests run `45658820882` and Sensor tests run `45658825832` (eBPF sensor on x86_64) as green.
- Plan and status record Tests run `45648605321` (option 9B finished) as green on Linux, macOS and Windows.

### Security
- Security review against specs 12.1.1 (`workfiles/security-review.md`). `scribed` sets umask `0027`
  at start (Unix), so its database, spool and logs are no longer readable by others when launchd or a
  shell leaves `0022`; scribed and the clients refuse an API socket folder that group or others may
  write without the sticky bit.
- `serde_json` 1.0.154 → 1.0.157 for RUSTSEC-2026-0649 (`RawValue` decoded from a map skipped
  validation; scribe doesn't use `RawValue`, the update clears `cargo deny`).

- Windows: scribed no longer runs as LocalSystem when installed with `install-service.ps1`; it runs as
  `NT SERVICE\scribed` (service SID), with the ETW session through Performance Log Users (specs NFR-8).

### Fixed
- `macos-pkg.sh` printed the signature report on standard output with the package path, so
  `sign-local.sh` failed after a signed, notarized build; the report goes to standard error now.
- `packaging/postgres/roles.sql`: two runs at once (two admins, or the two role tests in the Postgres
  job) could both find a role missing and the second `CREATE ROLE` failed; the role block now takes an
  advisory lock first (Tests run `50504248805`).
- `scripts/soak.sh`: under umask 002 the data folder came out group-writable (775) and scribe-load
  refused to start; it is created 0750 now.
- `scribe tui` and the desktop app: a status-bar message that arrived between data redraws (an
  action's result: export, mode, acknowledge) waited for the refresh interval and, at 5 or 10 s,
  could end before it was ever drawn; a message that comes or goes now redraws at once (not while
  frozen). Found as a flaky desktop test (`export_is_written_by_the_app_to_the_chosen_path`, about 1
  run in 30 on Linux, where its fake clock runs 25 times faster); the test's wait is now under
  nextest's limit and reports what was pushed.
- kperf perf counters (Linux): under counter multiplexing (another program holding hardware counters)
  each interval was scaled by the cumulative `time_enabled / time_running`, which re-scaled the whole
  history and pulled the ratios towards it (IPC 12 % and the cache-miss ratio 86 % low on an
  i9-14900KF). Each reading now adds its own span scaled by that span's times
  (`sensor-linux::perf::Scaled`); found by the manual PMU check.
- UI tests workflow: a step name with `: ` in it made the file invalid YAML, so GitHub refused the
  workflow (run `50396917742`); the name is quoted now.
- `scribe_test_support::tmp::tempdir`: clippy `-D warnings` on Windows no longer fails on an unused
  `mut` (only Unix sets the folder's mode).
- scribed refused to start on a `data_dir` it had just created when started under umask `002`: it made
  the folder with the umask's mode (`0775`), then its own StrictModes check refused it. `data_dir` and
  the spool folder are now created `0750` whatever the umask (what the systemd unit's `UMask=0027`
  already gave); existing folders keep their mode.
- Tests pass under umask `002` (Ubuntu's default for an account with its own group): temporary
  directories come from the new `scribe_test_support::tempdir()`, mode `0700` whatever the umask, instead
  of `tempfile::tempdir()`, whose `0775` folders scribe rightly refused for its socket, keys and data,
  and config files from `scribe_test_support::write_private()` (`0600`). `clippy.toml` refuses
  `tempfile::tempdir` and `TempDir::new`. Found on the remote Linux test host,
  where about 70 tests failed.
- Windows ETW sensor with Npcap: about half the connections reached storage without their process,
  because packets waited only 1.5 s for ETW events that come 1.0–2.5 s later; they now wait up to
  3 s, and 5 s in the first 10 s after each start. Checked with Npcap 1.10.7 on Windows 11.
- Windows build warnings and a clippy error with Rust 1.100 (`let_unit_value` for the hangup signal,
  an unused test import, `scribe-sensor-pcap` as a Linux-only dependency of the Linux sensor, an unused
  workspace entry for `scribe-sensor-conformance`). `windows.sh`: the remote exit code comes through
  (it was 1 for any failure) and PowerShell's CLIXML error records show as plain text.
- kperf's eBPF probes load on Linux 5.8: no atomic instructions, which its verifier refuses
  (per-CPU counters instead).
- The `scribe notify` restart test no longer fails on Windows when the old pipe instance is still
  held for a moment (Tests run 49612476980); it retries the restart for up to 5 s.
- The time-squeezed soak's integration test no longer fails on a busy machine (it asked for 3 sample
  rows from a 1 s run; 2 are what it checks).
- `scribe-load` kept every 250 ms memory and lag sample, so a 24 h soak counted its own growing
  lists (6 MiB at 14 h, 12 MiB after 18 h) as memory growth. Lags now go into a fixed 1 ms histogram
  and memory samples are thinned to at most 4,096, both allocated at the start.
- Memory grew without limit under steady new-host traffic: the policy kept every alert's dedupe
  key forever. Keys whose window has ended are now dropped (acknowledged ones stay); found by the soak.
- macOS `.pkg` build: runs under macOS's own bash 3.2 (empty arrays with `set -u`), as on GitHub's runners.
- Two tests that use the macOS trust store and keychain took up to 6 s and were killed on a busy
  machine; they now get 15 s (`.config/nextest.toml`).
- scribed refused to start when a history sink (such as a central Postgres) was unreachable at start
  ("storage migration failed"). It now warns, spools that sink's events, and the Postgres sink
  creates or upgrades its tables when the database is back. The state store must still be reachable.
- Postgres errors from the server said only "db error"; they now carry the server's message.
- Docs and the shipped config named the Postgres password `keychain:scribe-postgres` and
  `dpapi:scribe-postgres`, which scribed refuses: keychain references are `keychain:<service>/<account>`
  (now `keychain:scribe/postgres`) and `dpapi:` takes an absolute file. The config check now reads
  `credentials` references, so a malformed one stops at load with its line instead of at the first write.
- Bump version: install the Linux build tools (clang, libelf, zlib) before `cargo check`, which failed on
  `libelf.h` since the eBPF sensor arrived. End-to-end checks its tag first (adds a missing `v`, clear error
  for an unknown tag or release) instead of failing in checkout.
- scribed run by a user who is not in the `scribe` group (tests, a user's own instance) could not open its socket
  once that group existed: handing the socket and its folder to the group is skipped when the system refuses it.
- The Unix API socket is `0660` with the `scribe` group: members of the group could not connect before
  (the umask left it without group write).
- scribed restarted as root (Linux, `[daemon] user`) no longer refuses `audit.key` and other `file:` secrets
  in a `data_dir` that belongs to that user: a secret owned by its folder's owner is accepted.

## [0.3.0-rc.1] - 2026-12-19

Tagged by mistake and never released: its changes are listed under 0.4.0-rc.1.

## [0.3.0-alpha.2] - 2026-11-25

### Added
- Postgres event sink (plan option 12C): history to a central Postgres over TLS with certificate checks
  (forced for any server not on this machine), password from `credentials`, optional `schema`, migrations
  under an advisory lock; passes the sink conformance suite and the new INT-15 against Postgres 16.
  `scribed` refuses Postgres as the state store until that part exists, and `sslmode=disable` for a
  remote server. `scribe_net::tls_config` is public.
- Process attribution from the OS socket table (plan option P): new `scribe-process` crate (Linux `/proc`,
  macOS `libproc`, Windows IP Helper) and an `Attributed` sensor wrapper; the pcap sensor now reports
  each new flow's process as `pcap+sockets`; `[sensor] process_lookup = true`.
- Phase 11 step 1: `scribe-alerts` crate with the alert `Dispatcher` (a thread, a bounded queue and a
  per-minute rate limit per output, with one summary of held-back alerts per minute) and `LogOutput`;
  new `[alerts]` config section (`log`, `max_per_minute`), applied live on reload.
- Phase 11 step 2: `scribe notify`, the desktop-notification agent for the user's session (rate limit,
  `--min-score`, `--print`, waits for scribed and shows missed alerts after a reconnect), with login
  autostart files for systemd, launchd and Windows in `packaging/` and the release archives;
  `scribe alerts --watch [--json]`; `MockApiServer::raise` feeds the alert stream.
- Phase 11 step 3: `[[alerts.webhooks]]` (`name`, `url`, `secret`, `pin_sha256`, `timeout`): each alert
  posted as JSON and signed in `X-Scribe-Signature` (HMAC-SHA256), with retries on network errors,
  429 and 5xx; new `scribe-net` crate for outgoing HTTPS (OS certificate verifier or a pin, http only to
  loopback, same-origin redirects, timeouts, size cap); `Secret` can be built from bytes.
- Phase 11 step 4: OS secret stores in `scribe-secrets`: `keychain:` (macOS), `dpapi:` (Windows, machine
  scope) and `secret-service:` (Linux, encrypted D-Bus session); `store()`; `scribed --set-secret
  <reference> [--generate]` stores a secret from standard input or a new random key.
- Phase 11 step 5: threat lists with a `url` are downloaded and refreshed in the background
  (`refresh`, default 24h) through `scribe-net`, checked against `sha256` or `minisign_key`
  (signature from `<url>.minisig`) and `max_entries`, and kept as a last good copy in
  `<data_dir>/threat-lists/` that is used at start and when a refresh fails; `ThreatSet::merge`.
- Phase 11 tests fixed for Windows (Tests run `45448523591`): `scribe notify` tests use a named pipe there,
  the webhook config test a Windows path, and the network tests allow for Windows retrying a refused
  connect for about 2 s; the TLS test server answers each connection on its own thread.
- Plan and status record Tests run `45452687480` (after phase 11) as green on Linux, macOS and Windows.
- Plan: options for the stubbed phases (7, 8, 9, 12, 13, 14, UI) with costs and recommendations, and a
  new cross-platform option P (process attribution from the OS socket tables); status links to them.
- Phase 11 done (milestone M1): plan, status (coverage re-measured, 89.7% of product code), readme,
  specs, test list and conventions updated.

### Changed
- Plan: macOS stays on the pcap sensor with `libproc` process attribution (option 9B, built with option P);
  the Network Extension (option 9A) moves to a new *Later options* section outside the totals; the
  entitlement request is no longer on the critical path. Remaining effort 40–51 days.
- Plan: the Linux eBPF sensor (phase 7) will use `libbpf-rs` with eBPF programs in C (option 7B) instead
  of `aya`; no minimum-Rust raise to 1.98 is expected any more; Linux builds will need `clang`,
  `libelf-dev` and `zlib1g-dev`. Totals updated for option P and the Postgres sink.
- Supply chain (plan phase 14): `deny.toml` and a *Dependencies* job in Tests (`cargo deny`: RustSec advisories,
  licenses, bans, sources); every GitHub Action pinned by commit SHA; the workspace is `publish = false`.
- Milestone M1 is released as `v0.3.0-alpha.2` (plan, status and conventions updated).
- Plan and status record Tests run `45533785706` as green: the new *Dependencies* job and the Postgres sink
  tests (conformance, INT-15) passed in CI for the first time.
- Plan and status record Tests run `45521781418` (option P) as green on Linux, macOS and Windows.
- Tests: the SQLite counter property runs 12 cases instead of 24 and the TLS tests connect to `127.0.0.1`,
  so neither comes near the 6 s limit on the Windows runner (Tests run `45520007761` timed out once).
- `AlertOutput::notify` returns a `Result` and gains `suppressed`; `RecordingAlertSink` records both.
- Plan, status and conventions record the first Release run (`45322623374`): `v0.2.0` published for four targets with `SHA256SUMS`.

## [0.2.0] - 2026-11-23

### Added
- Phase 10 step 1: `scribe-api` crate with the local API protocol (`proto/scribe/v1/api.proto`, generated
  without `protoc` through `protox`), the Unix socket transport, caller identity from the socket and the access
  policy for control calls, and transport limits.
- Phase 10 step 2: `scribed` serves the local API read calls (status with critical metrics, health and
  `grpc.health.v1`, hosts, alerts, alert stream, baseline, export, modules) on `[api] socket`; new `[api]`
  config section (`socket`, `admin_group`); `Storage::query`; per-module drop counts; `scribe_policy::alert_key_for`.
- Phase 10 step 3: the API control calls (mode, baseline edits, alert acknowledgement, reset with config reload,
  hibernate, wakeup) for root and `[api] admin_group`, each stored as an `audit` event with the caller, refusals
  too; `StateStore::remove_from_baseline` with a storage conformance case.
- Phase 10 step 4: every `scribe` command works over the local API: `status`, `hosts`, `mode`, `alerts` and
  `alerts ack`, `baseline` and `baseline add|rm`, `export`, `modules`, and `scribe daemon status|health|reset|
  hibernate|wakeup` with `--json`, `--watch`, `--timeout`, `--for` and the aliases; global `--socket` and
  `SCRIBE_SOCKET`; `scribe_core::time` (RFC 3339 and human durations).
- Phase 10 step 5a: `scribed` restores acknowledgements and the dedupe state of recent alerts at start
  (`StateStore::alert_states` with a conformance case); `scribe audit verify` (API `VerifyAudit`) checks the
  chain of stored audit and alert records and names gaps, changed records and a missing tail.
- Phase 10 step 5b: schema v4 with hourly counters per host (`host_hours`, FR-9), `StateStore::host_hours`
  and `prune_host_hours` with a conformance case, `[storage.hours] keep` (default `90d`), API `ListHostHours`
  and `scribe hosts --hourly <host> [--since]`; snapshots `sqlite/v4.db` and `postgres/v4_seed.sql`. The Postgres CI
  job now loads migrations 0003 and 0004 and their seeds too.
- Phase 10 step 6a: the local API on Windows over the named pipe `\\.\pipe\scribed` (access list, first
  instance only, no remote clients, caller identity from the client's process token, clients check the server
  runs as SYSTEM); `scribe_api::transport` hides the platform from the daemon and the CLI.
- Phase 10 step 6b: per-module API services: `scribe_module_api::RecordReader`, the URL module's
  `scribe.v1.modules.url.Url` service (served only while the module is enabled) and `scribe url list`;
  `scribe modules` shows the version of disabled modules too.
- Phase 10 step 7: `MockApiServer` and `scribe-mock-api` serve the UI mock scenarios over the real transport;
  the mocks now use the API's JSON (epoch-ms `*_ms` fields, `degraded` only as a health result) and a smoke
  test parses them against the protocol; CLI scenario tests play every UI scenario; specs, plan, status,
  test list, test approach and readme record phase 10 as done.
- Plan and status record Tests run `45226370809` (after phase 10) as green on Linux, macOS and Windows,
  named pipe and Postgres migrations 1–4 included.
- Phase 4 step 1: `scribe-policy` crate with the built-in signals (raw IP, TLD, Shannon entropy, usual ports)
  and threat lists (`domains`, `hosts`, `ips` with CIDR; subdomains match; bad lines skipped and counted).
- Phase 4 step 2: policy engine (`Policy::decide`): the specs 8.1 mode table, scoring with built-in and module
  signals, learn timer, dedupe per host + process from the last alert, acknowledgement, alert updates when a
  repeat brings new notes. `Alert` now carries the flow's notes.
- Phase 4 step 3: `[policy.scores]` takes module signal scores (`"<module>.<reason>" = 0–100`, module must be
  enabled; checked with line numbers). `scribed` builds the policy from its settings, reads the baseline and
  loads threat lists from files at start (a missing file stops it; `url` lists wait for phase 11).
- Phase 4 step 4: scenario runner (`tests/scenario`, YAML via `serde_yaml_ng`): one test per scenario file,
  played through `ModuleHost`, `Policy` and `MemoryStore`; 16 of 19 pass, 3 wait for phase 5 run states and
  per-process counters (ignored with the reason).
- Phase 4 step 5: the runner refuses bad scenario files with the line (SCN-26). Spec (rules settled in 8.3,
  FR-11–15), skill, plan (phase 4 done, rate limits to phase 11), status (coverage 92.1%), test list, test
  approach, scenario README and readme updated.
- Phase 5 step 1: `scribe_daemon::pipeline`: observation → DNS cache / enrichment → modules → policy → writes
  (flow and alert events, host deltas, learned baseline entries, alert state) and runtime counters; QUIC flows
  wait up to 1 s for a ClientHello split over several datagrams. `FlowKind::DnsResponse` carries DNS answers;
  alert records keep the port and the flow's notes.
- Phase 5 step 2: schema v3 (`0003_processes.sql`, SQLite and Postgres): per process + host counters
  (`process_hosts`, `StateStore::process_hosts`) and a sticky `hosts.unresolved` flag; snapshots `v3.db`,
  `v3_seed.sql`; two conformance cases.
- Phase 5 step 3: `scribed` runs the capture pipeline: sensor thread → bounded queue → pipeline → storage,
  alerts logged (`scribe::alert`), held QUIC flows judged every second, queued observations processed at
  shutdown; known processes loaded from storage. `serve_with` takes a sensor (tests). The scenario runner
  uses the real pipeline: `counters-exact` passes (17 of 19). Integration test INT-10.
- Phase 5 step 4: run states in the daemon: `Pipeline::hibernate` / `wakeup` (capped by the new
  `[daemon] max_hibernate`, `hibernated` alert, `audit` events, modules and the learn countdown paused, flows
  dropped and counted), timer wakeup on the tick, `reset` of counters and caches, a status snapshot, and
  `serve_controlled` with `Command`s that stop and restart the sensor. All 19 scenarios pass.
- Phase 5 step 5: config reload (`Command::Reload`, SIGHUP on Unix): the start file is re-read and checked;
  mode, profile, policy (threat files re-read), modules, `[daemon]` and the log level apply live; storage, sinks,
  limits and log output report "needs restart"; a broken file changes nothing. Spec 8.5.2 updated to match.
- Phase 5 step 6: tamper evidence and start checks: audit and alert records carry `seq` and `prev_hmac`
  (HMAC-SHA256, key `audit.key`, chain continues across restarts, `chain::verify` finds gaps and edits);
  `audit` events for start, stop and an unclean previous stop; `scribed` refuses to start when the config file
  or `data_dir` is writable by group or others.
- Phase 5 step 7: service integration: systemd `Type=notify` readiness, a systemd unit and a launchd plist,
  `scribed --service` for the Windows service control manager (`windows-service` 0.8) with an install script,
  service files in the release archives, and `[daemon] user` to drop root privileges on Unix.
- Phase 5 step 8: integration tests for module output and state across restarts (INT-05, INT-06), hosts and
  baseline across restarts (SCN-20) and isolated profiles (SCN-25). Spec, skill, plan (phase 5 done; hourly
  buckets and alert-state restore to phase 10), status (coverage 91.7%), test list, test approach, scenario
  README and readme updated.
- Plan: proposed local build scripts per host (macOS in Terminal or Xcode, Linux in a native `arm64` container or
  WSL2, Windows x64), risk 10 (Rosetta retirement after macOS 27) and an open decision on the
  `x86_64-apple-darwin` release target.
- Build scripts per system (`scripts/build/`): `macos.sh` (Terminal and Xcode, universal binaries),
  `linux.sh` (Apple `container`, docker or podman with a native arm64 image that cross-compiles x86_64, or
  `--native`), `windows.ps1` (PowerShell, Windows x64); shared `config`; `release` makes the same `dist/`
  archives and `SHA256SUMS` as the Release workflow. `dist/` is git-ignored.
- Phase 6 step 1: pcap sensor decoding (`scribe_sensor_pcap::decode`): Ethernet with VLAN tags, BSD loopback,
  raw IP, Linux cooked v1 / v2; IPv4 and IPv6 (extension headers skipped, fragments left out); TCP and UDP.
  A classic pcap file reader (`file`), both byte orders, µs / ns. Smoke test SMK-13 reads every fixture.
- Phase 6 step 2: flow tracking (`scribe_sensor_pcap::flows`): TCP flows from the client's SYN with their first
  bytes reassembled in or out of order (whole ClientHello, HTTP head, or first segment; reported after 1 s
  otherwise), later HTTP requests as `Payload` when modules need payload, UDP flows, QUIC follow-up Initials,
  DNS answers as `DnsResponse`, `Close` with the remaining bytes (FIN, RST, idle), local-address filtering, a
  bounded table, and `replay` for pcap files (FUN-SN01). The pipeline counts a `Close`'s bytes.
- Phase 6 step 3: live capture: libpcap / Npcap loaded at run time (`libloading`, `SCRIBE_LIBPCAP` to override;
  no SDK at build time), non-blocking reads so `stop` never waits for traffic, device choice (`[sensor]
  interface`, default Linux `any` or the first interface that is up), local addresses from every device.
  `scribed` falls back from the native sensors (Linux, Windows) to pcap when they can't start; macOS uses
  pcap. `Sensor::set_payload` tells sensors whether modules need payload.
- Fixed a flaky URL `hash` test: it failed when the random 6-digit hash contained "42"; it now checks that
  the query is gone.
- Phase 6 step 4: the sensor conformance suite stops and starts the sensor again; `names_flows` leaves host
  names and security to enrichment for pcap. The pcap sensor passes the suite live on Linux (`scripts/build/
  linux.sh run …` as root in the container). INT-09: every fixture through pcap replay and the daemon
  pipeline, replacing the test-side frame reader (INT-18).
- Phase 6 step 5: spec 8.4.1 (pcap sensor rules), FR-1 / FR-2 and fallback statuses, skill, plan (phase 6
  done), status (coverage 90.6%), test list, readme.

### Changed
- Workflows use the Node.js 24 action versions (`checkout@v5`, `upload-artifact@v6`, `download-artifact@v7`,
  `setup-node@v5`); the config template notes how to write Windows paths in TOML.
- Bump version works from the highest known version (latest tag by SemVer order, `Cargo.toml`, `changelog.md`),
  warns when they differ, refuses a version that is not newer, and turns Unreleased into the release section.
  `scripts/version.sh` gains `versions`, `highest`, `nearest-tag`, `changelog-version`, `newer`, `compare` and
  `changelog`; `latest-tag` is now the highest tag, not the nearest. Tests run `scripts/test-version.sh`.

### Fixed
- A learn mode set while hibernating no longer gets the time hibernated before the change added to its
  countdown at wakeup.
- Config, secrets and URL-module tests are portable to Windows (absolute paths, `\` joins, TOML escapes), the
  9 failures in Tests run 2; plan, status and skill no longer cite Version tracking run `45072299330` as green Tests.
- Plan, status and skill record Tests run `45202847881` as green on Linux, macOS and Windows.
- Changelog: the `0.1.0-alpha.1` release had no section (the workflow did not write one).
- Plan and status cited phase 4 commit ids from before the rebase onto the release commit.
- `Cargo.lock` listed `scribe-policy` at 0.1.1 after the rebase onto the release; `--locked` builds failed.
- Fuzz target `http_request` flagged any `@` in the URL as user info; it now checks the authority only. The
  parser was right (an `@` in a query is data). Regression test and an `at_in_query` fuzz seed added.

## [0.1.0-alpha.1] - 2026-11-22

Released by Bump version (tag `v0.1.0-alpha.1` on `24550a2`). The workflow started from `0.0.0` because the
`v0.1.1` tag was never pushed, so this version sorts below 0.1.1. Phases 0b to 3, the storage manager and
enrichment.

### Added
- Module framework (phase 0b):
  - `scribe-module-api` crate: `Module`, `Manifest`, `FlowHook`, `Source`, `Emitter`, `ModuleContext`.
  - `ConfigDoc` reads `[modules.<id>]` and keeps exact error lines.
  - Flow notes, module records and metric samples in `scribe-core`.
  - `scribe-module-conformance`: the suite every module must pass. It catches 7 injected faults.
  - Module test doubles: `TagModule`, `TicksModule`, `NoopModule`, `MisbehavingModule`, `RecordingEmitter`.
  - URL module skeleton `scribe-module-url`. Its parser stays a stub until phase 3.
  - `[modules]` config: `enabled = ["url"]` by default, one checked table per module.
  - `url` Cargo feature, on by default.
  - `ModuleHost` in `scribed`: hook time budget, panic isolation, source ticks, pause / resume / stop.
  - Bounded module output queue; drops are counted.
- Storage for module data:
  - `EventKind::Metric` and `EventKind::Module("<module>.<name>")`.
  - `StoredEvent::Metric` and `StoredEvent::Module`.
  - Module state in `StateStore` (`module_state`, `put_module_state`).
  - Schema v2: migration `0002_modules.sql`, `metrics` and `module_state` tables.
  - Snapshots `sqlite/v2.db` and `postgres/v2_seed.sql`.
  - Sinks can subscribe to `metric` and module kinds such as `url.request`.
- SQLite backend (phase 1):
  - `rusqlite` 0.43 with bundled SQLite.
  - Opens on first use; WAL mode, 5 s busy timeout.
  - Migration runner. Refuses a database newer than the build.
  - State store: delta counters, sticky flags, IP links, baselines, alert and module state.
  - Event sink: transactional batches, merged time-ordered queries with totals.
  - Passes both storage conformance suites. Reads the v1 and v2 snapshots.
- Shared row codec `scribe_storage_api::codec` for SQLite and Postgres. It reads schema 1 rows.
- `StorageError::Data` for unreadable records.
- `scribed` creates `state.db` and `events.db` and logs `storage ready`.
- `--check-config` prints each module's settings. The startup summary lists modules.
- Release smoke test checks that the shipped config enables the URL module.
- Spec and plan:
  - `scribe daemon` subcommands: `status`, `health`, `reset`, `hibernate [--for]`, `wakeup`.
  - Daemon run states and config reload rules.
  - Security design for every interaction (specs 12.1.1, NFR-17 – NFR-19).
  - Module framework design (specs 7.4) and SQLite backend notes (specs 10.4).
  - Secrets crate planned for phase 3.
  - "Decisions needed before a phase" table.
  - Risk 9: CI has never run on GitHub.
- Diagrams: module framework, daemon run states, schema v2 tables, local API trust boundary.
- `FlowEvent.ech` and `FlowEvent::unresolved()` (FR-5, FR-7); the builder gains `ech()`.
- Fixture `http_keepalive`: two HTTP requests on one connection. Fixture expectations gain `kind`.
- Sensor sample `linux-ebpf/http_keepalive.json`. Samples list `observations` (with client bytes) and `enriched`.
- 8 scenarios: unusual port (2), new TLD, threat list, acknowledged alert, module signal, hibernate cap, wakeup and reset.
- Scenario format: `api` actions (`ack`, `baseline_add`, `hibernate`, `wakeup`, `reset`), `ech`, `head_bytes`, `threat_list`, `scores`, `modules`.
- Scenario expectations: `notes`, `unresolved`, `processes`, `signals`, `run_state`, `runtime`.
- UI mocks: `hibernating`, `degraded-drops`, `module-failed`; statuses carry run state, counters, critical metrics, modules.
- Spec: `--json` for `scribe hosts` and `scribe alerts`; `scribe baseline` lists entries.
- `workfiles/test-list.md`: catalogue of the fast tests with tags (`smoke`, `functional`, `integration`,
  `scenario`), isolation and parallel rules, and a 60 s budget (120 s with contingency).
- Test tags: every test sits in `smoke::`, `functional::` or `integration::` (`scenario::` when the runner lands).
- `scripts/check-test-tags.sh` fails on untagged tests; it runs in the Tests workflow.
- `cargo-nextest` with `.config/nextest.toml`: per-test time limits, a `ci` profile with JUnit output.
- `scribe-tests` crate (`tests/`): smoke, integration and scenario test binaries, shared helpers, and test
  builds of `scribed` / `scribe`.
- `EventSink::delete_before` for retention (SQLite, in-memory doubles; Postgres in phase 12); the storage
  conformance suite checks it for sinks without native retention.
- Storage manager runs: `StorageManager::start` gives a `Storage` with one writer task per sink. Batches by
  size and time, non-blocking `publish` (full queues drop and count), hourly retention for sinks without their
  own, per-sink counters (`sink_status`), flush and shutdown.
- On-disk spool per sink (`storage.spool`): failed batches wait there, new batches queue behind them, replay
  is in order with doubling back-off (1 s to 60 s); size and free-disk limits drop the oldest and count; a spool
  left by an earlier run is replayed at start.
- State-store outage buffer (`storage.buffer`): failed writes and all later ones wait in order, the oldest is
  dropped at the count or memory limit, replay runs with back-off; IP links follow buffered hosts; writes that
  can never succeed are dropped on replay; health is degraded while buffering.
- Host and baseline cache (`storage.cache`): least recently used hosts evicted at the count or memory limit,
  writes update cached entries, `clear_cache` for reset. `Storage::health` gives the worst of state store and
  sinks (spooling or drops make a sink degraded).
- Storage tests: SQLite in-memory conformance, a counter property test, four writers on one SQLite file, and an
  integration test of the running storage (writers, spool, buffer, cache) over SQLite.
- Phase 3 step 1: TLS ClientHello parser in `scribe-enrich` (`parse_client_hello`): SNI (checked, lowercase),
  ECH flag, ALPN, TLS 1.3 offer; reassembles a hello split over several records; never panics. The test
  ClientHello builder can add ALPN.
- Phase 3 step 2: HTTP request heads in `scribe-enrich` (`parse_request_head`, `host_header`, `split_host_port`);
  the URL module parses requests (origin and proxy form, user info removed, odd ports kept) and applies
  `full`, `redact_values`, `strip` and `path_only` exactly as the specs 12.2 examples; `url.request` records
  carry `method` and `url`.
- Phase 3 step 3: DNS response parser (compressed names with a jump limit, A / AAAA / CNAME) and a `DnsCache`
  on `Clock` that maps answer IPs to the queried name through CNAME chains, with the shortest TTL on the chain,
  a one-day cap and an entry limit.
- Phase 3 step 4: `Enricher` sets security, the ECH flag and the host name (SNI, then `Host`, then the sensor's
  name, then the DNS cache); it learns from raw DNS responses or OS-decoded answers. Integration test INT-08.
- Phase 3 step 5: `scribe-secrets` crate: secret references (`file:` implemented with owner and mode checks and
  race-safe key creation; `keychain:`, `dpapi:`, `secret-service:` parsed, backends in phase 11).
  URL `query = "hash"` now works: HMAC-SHA256 (ring), first 6 hex digits, key from `[modules.url] hash_key`
  or `url_hash.key` in `data_dir`. `ModuleContext` gains `data_dir`.
- Phase 3 step 6: QUIC Initial decryption with `ring` (v1 and v2, header protection, AES-128-GCM, CRYPTO
  frame reassembly across packets); the enricher turns UDP flows with a client Initial into named QUIC flows.
  Checked against the RFC 9001 and RFC 9369 sample packets. Fixtures `quic_initial`, `quic_split_hello`.
- Phase 3 step 7: fuzz targets `dns_message` and `quic_initial` (plus `parse_client_hello` in `tls_client_hello`),
  their seeds in `fixtures.rs`, and a test that runs the seeds through the parsers. Fuzz workflow lists all four.
- Phase 3 step 8: every pcap fixture runs end to end through the enricher and the URL module (INT-18); UDP
  flows are classified (QUIC long header or plaintext). Spec, skill, plan (phase 3 done; OS secret stores
  moved to phase 11), status (coverage 91.7%), test list, test approach and diagram updated.
- Plan and status record the first green Tests workflow on GitHub (2026-11-22); risk 9 narrowed to the
  workflows that have not run yet.
- Readme rewritten for users: what scribe does, how it works (diagrams), privacy, configuration, status,
  CI badges; developer details moved to the end.

### Changed
- `FlowEvent.url` is now `FlowEvent.notes`; the URL module writes `notes.url`.
- `FlowKind::Request` is now `FlowKind::Payload`.
- Sensors send `Observation`s: the event plus up to 4 KiB of client bytes.
- `FakeSensor` replays on every start. The flow builder gains `payload`, `http_get`, `note`, `observe`.
- The sensor conformance suite checks client bytes instead of URLs.
- pcap fixtures expect `notes.url`.
- `SCHEMA_VERSION` is 2.
- The HTTP request parser and its fuzz target moved to the URL module. `scribe-enrich` keeps a `host_header` stub.
- `testdata/db/build.sh` only writes missing snapshots; `--force <version>` rebuilds one.
- Shipped `config/scribe.toml`: `[privacy]` replaced by `[modules]` and `[modules.url]`.
- `CLAUDE.md`: new modules must pass `scribe-module-conformance`.
- Plan: phases 0b and 1 done; phases 2, 3, 4 re-scoped. 101.5–127.5 days left (122–153 with buffer); M1 48–59.
- Diagrams and test approach updated after phase 1. Test workflows are described as manual.
- Status: 91.7% product test coverage.

- DoH fixture and `hostname-unresolved` use `doh.example.net` at 198.51.100.53, not a real resolver.
- `traffic.env` has no internet defaults; e2e scripts stop while a target is empty.
- E2e scripts upgrade from the previous release and check data, mode, schema, config and the URL module.
- E2e scripts check security (groups, file modes, socket dir, systemd hardening), daemon commands and uninstall data.
- E2e scripts read `--json` output and poll with a timeout instead of sleeping.
- `counters-exact` checks per-process counters; `caution-plaintext-known-host` checks the alert's URL note.
- v2 snapshot rebuilt (not yet released): its flow row has `src` and `ech`.
- Test data rules: no exceptions to documentation addresses and example names.
- Tests workflow: smoke first, then the fast run with nextest; fails over 120 s; doc examples run separately.
- `built_in_registry_has_sqlite` split into a smoke and an integration test; `catches_every_fault` into 7 tests.
- The module suite's quiet panic hook is thread-local, so parallel tests keep their panic output.
- `CLAUDE.md`: tag and isolation rules; nextest and the tag check before committing.
- Test layout (hybrid): 13 smoke and 5 integration tests moved to `tests/`; each crate's tests now form one
  `tests/functional/` binary; 51 source-file tests that use only public code moved there too. 49 tests that
  need private code stay in `src/`.
- Tag check reads `cargo nextest list`: a test's tag is its binary (`smoke`, `functional`, …) or its module.
- Sensor tests workflow selects `traffic_generator::` and `sensors::` inside the `functional` binary.
- SQLite runs on a worker thread per database; calls return futures that work on any executor and never
  block the async runtime.
- `scribed` publishes module output through the running storage and drains the writers on shutdown.
- Documents after phase 2: spec 0.10 (10.5 storage manager; FR-17, FR-19, FR-25, NFR-7 implemented), skill,
  plan (95.5–120.5 days left, M1 42–52), status (90.2% product coverage), test list and test approach.

### Deprecated
- `privacy.url_query`. Use `[modules.url] query`. The old key still works, with a warning, for one minor version.

### Fixed
- Tests workflow: the SQLite job always runs its tests. The manual input now adds only Postgres tests.
- Plan: stale header, progress and phase statuses after phase 1.
- Plan: removed "rare host"; it was in neither the spec nor the config.
- Plan totals were half a day too high after the `scribe daemon` change. Later totals are correct.
- Skill milestone figures were stale.
- Workspace version synced to 0.1.1 to match the `v0.1.1` tag.

## [0.1.1] - 2026-11-08

First tagged version (`v0.1.1` on `5ff4049`; no `v0.1.0` tag exists). Scaffold, test infrastructure,
design documents and phase 0.

### Added
- Workspace: `scribed` daemon, `scribe` CLI, core types, enrichment, sensor stubs, storage interfaces.
- SQLite and PostgreSQL backend stubs with v1 schemas.
- Test infrastructure: test doubles, packet builders, pcap writer, `gen-fixtures`.
- Storage and sensor conformance suites.
- Test data: 13 pcap fixtures, 11 scenarios, raw sensor samples, schema snapshots, fuzz targets, UI mocks.
- End-to-end scripts.
- Tag-based versioning (`scripts/version.sh`, `--version` on both binaries).
- 8 GitHub workflows; only Release and Version tracking run automatically.
- VSCodium configuration.
- Documents: plan, diagrams, test approach, status, spec, conventions skill, `CLAUDE.md`, this changelog.
- Config format v1 (`config/scribe.toml`) with every default.
- Units: durations, sizes and percentages with clear errors.
- Platform defaults: paths per OS, total RAM, volume size.
- Config loading: `--config`, `SCRIBE_CONFIG`, OS default, built-in defaults.
- Config errors name the file, line and column.
- Logging: level with `SCRIBE_LOG`, text or JSON, file rotation, journald, unified logging, stderr fallback.
- `scribed`: `--config`, `--check-config`, `--version`. Stops cleanly on Ctrl-C or SIGTERM.
- `scribed` exit codes: 0 ok, 1 failure, 2 usage or config error.
- `scribe` CLI parses all commands; only `version` works.
- Storage manager tests: registry, routing, errors.
- Release smoke test runs both binaries and checks the shipped config.

### Changed
- Phase 0 dependencies added. `StorageError` and `SensorError` use `thiserror`.
- Minimum Rust version policy: follow dependencies. Raised from 1.70 to 1.89.

### Fixed
- Restored spec sections 9.2 and 9.3, lost in an earlier edit.

### Removed
- `config/scribe.example.toml`, replaced by `config/scribe.toml`.

[Unreleased]: https://github.com/savex/scribe/compare/v0.4.0-rc.1...HEAD
[0.4.0-rc.1]: https://github.com/savex/scribe/releases/tag/v0.4.0-rc.1
[0.3.0-rc.1]: https://github.com/savex/scribe/releases/tag/v0.3.0-rc.1
[0.3.0-alpha.2]: https://github.com/savex/scribe/releases/tag/v0.3.0-alpha.2
[0.2.0]: https://github.com/savex/scribe/releases/tag/v0.2.0
[0.1.0-alpha.1]: https://github.com/savex/scribe/releases/tag/v0.1.0-alpha.1
[0.1.1]: https://github.com/savex/scribe/releases/tag/v0.1.1
