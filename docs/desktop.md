# The desktop app

The scribe desktop app shows scribed in a window, with an icon in the menu bar (macOS) or the
system tray (Linux, Windows) that tells you at a glance whether scribed is recording. It has the
same pages and keys as the [terminal UI](tui.md): the summary, hosts, alerts, programs and a page
for each module, plus an Overview with charts and a Settings page.

![The Overview of the desktop app](images/readme/desktop-overview.png)

The app only talks to scribed over its local socket, like the `scribe` command; it never connects
anywhere else. It is optional: scribed and `scribe` work without it, and servers don't need it.

## Install

First install scribe itself ([Install](install.md)) and be in the `scribe` group, so the app can
read scribed: the macOS `.pkg` and the Windows MSI add the person installing (from their next
sign-in); on Linux, add yourself (`sudo usermod -aG scribe $USER`). Downloads are on the [releases page](https://github.com/savex/scribe/releases);
[check them](check-a-download.md) before you install.

### Linux

A separate package, `scribe-desktop` (x86_64), next to the `scribe` package. It needs WebKitGTK
4.1, which the package manager installs with it:

```bash
sudo apt install ./scribe_<version>_amd64.deb ./scribe-desktop_<version>_amd64.deb
```

```bash
sudo dnf install ./scribe-<version>.x86_64.rpm ./scribe-desktop-<version>.x86_64.rpm
```

It adds *scribe* to the applications menu and registers `scribe://` links. The tray icon needs a
desktop with AppIndicator support (KDE, most others; on GNOME the *AppIndicator and KStatusNotifierItem
Support* extension).

### macOS

The `.pkg` installs the app with scribe: *Scribe.app* in `/Applications`, signed and notarized like
the rest. It is a choice under **Customize** in the installer, selected by default; unselect it to
install scribe without the app. From the command line, `installer` installs it too; to leave it out,
see [`packaging/README.md`](../packaging/README.md#running-scribed-as-a-service) (*macOS package*).

### Windows

The MSI has the app as a feature that is **off by default**, because the app is not code-signed yet
(Windows SmartScreen warns about unsigned apps). Open the MSI and pick *scribe desktop app* in the
feature list, or turn it on from the command line:

```powershell
msiexec /i scribe-<version>-x86_64-pc-windows-msvc.msi DESKTOP=1
```

It installs `scribe-desktop.exe` next to `scribe.exe`, adds *scribe* to the Start menu and registers
`scribe://` links. It needs the Microsoft Edge WebView2 Runtime, which Windows 10 and 11 normally
have; if it is missing, the installer stops and names Microsoft's download page (it never downloads
anything itself). An upgrade keeps the app if it was installed.

## Use

Open *scribe* from the applications menu, Launchpad or the Start menu, or run `scribe-desktop`.
Closing the window keeps the app in the tray; *Quit scribe* in the tray icon's menu ends it.

- **The tray icon** shows scribed's state: recording, hibernating, degraded (a sensor, store or
  module needs attention) or not reachable. Click it for a popover with the mode, today's
  connections, open alerts and the latest one, *Open scribe* and *Pause 1 h*.
- **Pages** are on the left: Overview, Hosts, Alerts, Programs, the modules, Settings and Doctor. A
  click on a host opens its details beside the list, with its programs, a chart and the URL requests
  the `url` module saw; drag their left edge to widen them, or expand them with the button by the
  close button (both are kept for the next start). On Programs, the icon next to a trend opens a
  larger chart under the row; Enter on a program lists its hosts, with the program shown by the
  Hosts title (its ✕ shows every program again, as the ✕ by a search clears it).
- **The last 24 hours**: on Hosts and Programs each row has a strip with a cell per hour; a shade
  stands for the same number of connections on every row (the legend is above the list). The chart
  above it shows all connections per hour, with the selected row's part in blue. With *PerSec* (`d`)
  the column shows the last refreshes instead. Programs' hours are counted from the version that
  brought them.
- **Modules** each have a page saying what the module is for, with an on/off switch (`e`). Modules
  built in but off are dimmed in the list. Turning one on or off asks for an administrator and
  restarts scribed.
- **Doctor** says why scribe might not be working and what to do: scribed not running or not
  reachable, the socket refused (not in the `scribe` group, or not signed in again since), different
  versions, Npcap missing on Windows, no adapter captured, no traffic, a sink or module in trouble.
  It works when scribed can't be reached.
- **Keys** work as in the terminal UI (`?` lists them), and switches apply after a 3-second
  countdown in the status bar (Enter applies now, Esc cancels). Sorting, filters and grouping apply at once. The mode is a choice: `m` asks
  which, Alt+L, Alt+C and Alt+A (Option on a Mac) pick learn, caution or alert directly. A key
  pressed on a page it isn't for changes nothing and says where it works.
- **Filters** that are on have a ✕: a click takes that one away and leaves the others. `X` clears them all,
  and the search.
- **Search**: `/` or *Search hosts…* / *Search programs…* by the title, then type and press Enter.
- **Clean up…** on Alerts deletes alerts older than the days you pick (3 unless you change it), after
  showing how many. Open ones go too; what you acknowledged or muted stays silent.
- **By domain**, beside the Hosts filters (or `g`), folds hosts under their domain; a second click
  shows single hosts again. With a host's details open, `↑` and `↓` go to the next host.
- **From Programs to Hosts and back**: Enter on a program (or a click on the selected one) shows its
  hosts, Enter on a host in its open tree that host's details. The arrow by the title, or Backspace, goes back to Programs as you left it.
- **A program's path**: in the host details, click a program's name for its whole path and a *Copy*
  button. A host's only program is open already.
- **What a value means**: rest the pointer on its label for three seconds.
- **Lists** (Hosts, Alerts, Programs) have filter buttons above them: Active / New / Flagged / All
  hosts, Open / Acknowledged / All alerts, Active / All programs. They scroll with the wheel, a
  trackpad or the scroll bar; the arrow keys bring the selected row back in sight. Columns keep their width while
  the numbers change; drag a column header's right edge to resize it, double-click there for the
  default width. A page that is still waiting for scribed says *Loading …* at the top.
- **Types**: the *Type* column on Hosts says what the connections are for (HTTPS, DNS, SSH, mail …),
  most common first; the picker beside the filter buttons lists the hosts of one type (`t`). A `?`
  marks a guess from the port, when the content didn't show it. The host's details count each type.
  In a narrow window the column is left out, and the details still show it.
- **Alerts**: click the circle in front of alerts to mark them (or Space), then *Acknowledge*; with
  none marked it acknowledges the selected one. *Mute…* silences the host and program for an hour, a
  day or a week instead of for good. Cmd+Z (Ctrl+Z on Windows and Linux) or `u` takes the last
  acknowledgement or mute back; on a selected silent alert it opens that one. *Details* opens a
  panel with everything known about the selected alert, and *Copy* there takes it as text. *Add to baseline*,
  *Show host*, *Show program* and *Mark all* do what they say; the arrow by the title goes back to
  Alerts.
- **Settings** shows the config as scribed reads it (secrets as `<set>`), and has the mode (learn,
  caution, alert), *Hibernate for 1 hour*, the resets, *Reload config*, the network adapters to
  capture on (*Capture*: a box per adapter, or *Every connected adapter*), export, start at login,
  *Text size* (90–150 %, kept for the next start) and About.
- **Editing the config:** *Edit* on the config card turns it into a text area. scribed checks the
  text as you type: problems show with their line, and the line under it says what a save would do
  (applied at once, or a restart of scribed). *Save…* asks for an administrator, writes the file
  (comments kept), reloads scribed and restarts it if needed; a `<set>` keeps the secret that is
  there. Settings that decide where data goes and who may use scribed (the data folder, `[api]`,
  the state store, the sinks' connections, the log file, secrets) can't be changed here: stop
  scribed and edit the file itself (see [configuration.md](configuration.md#editing-the-file)). The
  card lists both.
- **Mode** (in Settings) picks the mode and says what a restart does: a mode you pick is remembered until
  `mode` in scribe.toml changes. *Forget it* goes back to the one in scribe.toml.
- **History** (in Settings) shows how much disk the history takes and how long it stays. *Clean up now…*
  counts what is older than the time you pick and deletes it after a second click. *Keep longer* lists
  the keep rules; *Add a rule…* makes one by program, host, address, port, type or kind of host. Rules
  from scribe.toml are shown there but changed in the config. *Keep history* in a host's details, or for
  the selected program on Programs, keeps just that one for good; click it again to stop.
- **Start at login** (Settings, off by default) starts the app hidden in the tray when you log in.

Changes (mode, hibernate, the capture adapters, the baseline, acknowledging alerts, saving the
config, turning a module on or off) ask for an administrator's password,
as in the terminal UI: polkit on Linux, Authorization Services on macOS, a UAC prompt on Windows.
Members of `scribe-admin` are not asked.

## Links from notifications

`scribe notify` (see [Install](install.md#desktop-notifications)) puts a `scribe://alert/<id>` link
on each alert. On Linux, a click on the notification opens the alert in the app. On macOS and
Windows the notification can't carry a click action yet, but the link works from anywhere else,
such as a browser or `open scribe://alert/42` (macOS) / `start scribe://alert/42` (Windows).
`scribe://host/<name>` opens a host. A link only opens a page; it never changes anything.

## If it doesn't work

| What you see | What to do |
|---|---|
| *not reachable* | scribed is not running (`scribe status`), or the app uses another socket (`scribe-desktop --socket PATH`) |
| *refused by the socket* | scribed refused you: join the `scribe` group (`net localgroup scribe <you> /add` on Windows; see [Troubleshooting](troubleshooting.md#the-scribe-command-cant-reach-scribed)), then log out and in again. The installers add the person who installed scribe, but only from their next sign-in |
| *API version mismatch* | install the app of the same version as scribe |
| no tray icon (Linux) | see the AppIndicator note above |

## Remove

| How you installed | Remove the app |
|---|---|
| `.deb` | `sudo apt remove scribe-desktop` |
| `.rpm` | `sudo dnf remove scribe-desktop` |
| macOS `.pkg` | `sudo /usr/local/share/scribe/uninstall.sh uninstall` removes it with scribe, its settings and start at login; dragging *Scribe.app* to the Bin removes only the app |
| MSI | Settings > Apps > *scribe* > *Modify*: *Change* removes only the app (untick it in the feature list) and keeps scribed; *Remove* (or *Uninstall* in Apps) takes away scribe, the service and the app. From the command line: `msiexec /i scribe-<version>-x86_64-pc-windows-msvc.msi REMOVE=Desktop` with the MSI you installed |

The app keeps its view settings in `view.json` in your user config folder (on macOS the uninstaller
removes it). If you turned on start
at login, turn it off in Settings first, or delete `~/.config/autostart/scribe.desktop` (Linux),
`~/Library/LaunchAgents/scribe.plist` (macOS) or the *scribe* entry under Startup apps (Windows; the installer removes it with the app for
the person who runs it).
