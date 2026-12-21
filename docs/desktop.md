# The desktop app

The scribe desktop app shows scribed in a window, with an icon in the menu bar (macOS) or the
system tray (Linux, Windows) that tells you at a glance whether scribed is recording. It has the
same pages and keys as the [terminal UI](tui.md): the summary, hosts, alerts, programs and a page
for each module, plus an Overview with charts and a Settings page.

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
- **Pages** are on the left: Overview, Hosts, Alerts, Programs, the modules and Settings. A click on
  a host opens a drawer with its programs, a chart and the URL requests the `url` module saw.
- **Keys** work as in the terminal UI (`?` lists them), and switches apply after a 3-second
  countdown in the status bar (Enter applies now, Esc cancels). The mode is a choice: `m` asks
  which, Alt+L, Alt+C and Alt+A (Option on a Mac) pick learn, caution or alert directly.
- **Lists** (Hosts, Alerts, Programs) have filter buttons above them: Active / New / Flagged / All
  hosts, Open / Acknowledged / All alerts, Active / All programs. Columns keep their width while
  the numbers change; drag a column header's right edge to resize it, double-click there for the
  default width. A page that is still waiting for scribed says *Loading …* at the top.
- **Settings** shows the config as scribed reads it (secrets hidden), and has the mode (learn,
  caution, alert), *Hibernate for 1 hour*, the resets, *Reload config*, the network adapters to
  capture on (*Capture*: a box per adapter, or *Every connected adapter*), export, start at login
  and About.
- **Start at login** (Settings, off by default) starts the app hidden in the tray when you log in.

Changes (mode, hibernate, the capture adapters, the baseline, acknowledging alerts) ask for an administrator's password,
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
| macOS `.pkg` | `sudo /usr/local/share/scribe/uninstall.sh uninstall` removes it with scribe; or drag *Scribe.app* to the Bin |
| MSI | Settings > Apps > *scribe* > *Modify*: *Change* removes only the app (untick it in the feature list) and keeps scribed; *Remove* (or *Uninstall* in Apps) takes away scribe, the service and the app. From the command line: `msiexec /i scribe-<version>-x86_64-pc-windows-msvc.msi REMOVE=Desktop` with the MSI you installed |

The app keeps its view settings in `view.json` in your user config folder. If you turned on start
at login, turn it off in Settings first, or delete `~/.config/autostart/scribe.desktop` (Linux),
`~/Library/LaunchAgents/scribe.plist` (macOS) or the *scribe* entry under Startup apps (Windows).
