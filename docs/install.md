# Install and uninstall

scribe has two programs: **scribed**, the background service, and **scribe**, the command you type.
Installing sets up both, starts scribed at boot, and creates two groups:

- `scribe`: members may read (`scribe status`, `hosts`, `alerts`).
- `scribe-admin`: members may also change things (mode, known hosts, pause).

Members of `scribe` may also change things from `scribe tui` after an administrator's password: the
install adds the polkit policy (Linux) or the Authorization Services right (macOS) for that, and
uninstalling removes it (see [Who may call what](api.md#who-may-call-what)).

Downloads are on the [releases page](https://github.com/savex/scribe/releases). Check a download
before you install it: see [Check a download](check-a-download.md).

`scribe tui`, the terminal UI, comes with every install ([Terminal UI](tui.md)). The desktop and
tray app is optional: a `scribe-desktop` package on Linux, a choice in the macOS installer, a
feature of the Windows MSI that is off by default ([Desktop app](desktop.md)).

The install scripts below are in this repository under `scripts/install/`, and inside each release
archive as `install.sh` (`install.ps1` on Windows): unpack the archive and run
`sudo ./install.sh install` in its folder.

## Linux

Needs Linux 5.8 or newer for the native sensor (older kernels fall back to packet capture).

**With a package** (Ubuntu 24.04, Debian 13, Fedora 40 or newer, x86_64):

```bash
sudo apt install ./scribe_<version>_amd64.deb
```

```bash
sudo dnf install ./scribe-<version>.x86_64.rpm
```

The package starts scribed right away. Add yourself to the group, then log out and in again:

```bash
sudo usermod -aG scribe $USER
```

**With the install script** (any systemd Linux; from a release archive or a build of this repository):

```bash
sudo scripts/install/linux.sh install
```

The script adds the person who ran `sudo` to `scribe` (`--no-join` skips it). Run it again to upgrade.

## macOS

Needs macOS 11 or newer, Apple silicon or Intel.

**With the installer:** double-click `scribe-<version>-universal-apple-darwin.pkg`, or:

```bash
sudo installer -pkg scribe-<version>-universal-apple-darwin.pkg -target /
```

The package is signed with a Developer ID and notarized by Apple. It starts scribed right away and adds
you to the `scribe` group. Open a new terminal afterwards so the membership applies.

**With the install script** (from a release archive or a build of this repository):

```bash
sudo scripts/install/macos.sh install
```

Either way, scribed starts under launchd, opens packet capture and continues as the hidden user
`_scribe`; a small helper stays root only to open the capture device, look up which program owns
a connection and read the TCP counters macOS shows to root only (for `kperf`). Data goes to `/Library/Application Support/scribe/data`.

**Upgrading from a release where scribed ran as root:** your config is kept, so scribed keeps
running as root until you move the data and set the user (the installer prints this too):

```bash
sudo launchctl bootout system/io.github.savex.scribed
cd "/Library/Application Support/scribe"
sudo mkdir data
sudo find . -mindepth 1 -maxdepth 1 ! -name scribe.toml ! -name data -exec mv {} data/ \;
sudo chown -R _scribe:scribe data /var/log/scribe
```

Then add `data_dir = "/Library/Application Support/scribe/data"` at the top of `scribe.toml` and
`user = "_scribe"` under `[daemon]`, and install again. `--as-root` (install script) keeps root for
a new config.

## Windows

**With the installer:** double-click `scribe-<version>-x86_64-pc-windows-msvc.msi`, or:

```powershell
msiexec /i scribe-<version>-x86_64-pc-windows-msvc.msi /qn
```

It installs to `C:\Program Files\scribe`, adds it to the PATH, and runs scribed as the service
account `NT SERVICE\scribed`. It adds you (the person installing) to the `scribe` group; sign out and
in again so it applies. `NOJOIN=1` on the `msiexec` line leaves the groups alone. Add other people
with:

```powershell
net localgroup scribe <name> /add
```

**With the install script** (as Administrator):

```powershell
scripts\install\windows.ps1 install
```

The script adds the person who ran it to `scribe` too (`-NoJoin` skips it).

## Check that it works

```bash
scribe status
```

```bash
scribe daemon health
```

You should see `running` and, after a minute of use, hosts in `scribe hosts`. If not, see
[Troubleshooting](troubleshooting.md).

## Desktop notifications

scribed can't show notifications itself (system services have no desktop); `scribe notify` does, in
your session. On macOS the installer starts it for everyone logged in, and it starts at login after
that. On the other systems, turn it on for your user:

| System | Command |
|---|---|
| Linux | `systemctl --user enable --now scribe-notify` |
| Windows | run `install-notify.ps1` from the install folder (no Administrator needed) |

To turn it off on macOS, and on again (`enable`, then log out and in):

```bash
launchctl bootout gui/$(id -u)/io.github.savex.scribe-notify
```

```bash
launchctl disable gui/$(id -u)/io.github.savex.scribe-notify
```

## Where things go

| | Linux | macOS | Windows |
|---|---|---|---|
| Programs | `/usr/bin` | `/usr/local/bin` | `C:\Program Files\scribe` |
| Config | `/etc/scribe/scribe.toml` | `/Library/Application Support/scribe/scribe.toml` | next to the programs |
| Data | `/var/lib/scribe` | `/Library/Application Support/scribe` | `data\` next to the programs |
| Logs | `/var/log/scribe` | `/var/log/scribe`, `/Library/Logs/scribe` | `logs\` next to the programs |

## Upgrade

Install the new version the same way. Your config, known hosts, history and mode are kept.

## Uninstall

On Linux and Windows, uninstalling keeps your config, data and logs unless you ask to remove them. On
macOS it removes everything scribe made, unless you ask to keep them: the service, the programs and
*Scribe.app*, the config, history and logs, the `_scribe` user and the `scribe` groups, and for each
person on the Mac the app's settings, caches and start at login. Data or log folders you put elsewhere
in `scribe.toml` are named, not deleted; files you exported stay where you saved them. Dragging
*Scribe.app* to the Bin removes only the app.

| How you installed | Keep data | Remove everything |
|---|---|---|
| `.deb` | `sudo apt remove scribe` | `sudo apt purge scribe` |
| `.rpm` | `sudo dnf remove scribe` | then delete `/etc/scribe`, `/var/lib/scribe`, `/var/log/scribe` |
| Linux script | `sudo scripts/install/linux.sh uninstall` | add `--purge` |
| macOS `.pkg` | `sudo /usr/local/share/scribe/uninstall.sh uninstall --keep-data` | `sudo /usr/local/share/scribe/uninstall.sh uninstall` |
| macOS script | `sudo scripts/install/macos.sh uninstall --keep-data` | `sudo scripts/install/macos.sh uninstall` |
| MSI | Settings > Apps > scribe > Uninstall | then delete `C:\Program Files\scribe` |
| Desktop app | `scribe-desktop` package: `sudo apt remove scribe-desktop` / `sudo dnf remove scribe-desktop`; macOS and Windows: removed with scribe | see [Desktop app](desktop.md#remove) |
| Windows script | `scripts\install\windows.ps1 uninstall` | add `-Purge` |

On Windows, quit the desktop app first: right-click its icon next to the clock and choose *Quit scribe*
(closing the window only hides it). If it is still open, the uninstaller asks: *Retry* after you quit it,
*Ignore* to have it closed, *Cancel* to keep scribe.

More options (running scribed as root, a different install folder, a dry run) are in
[`packaging/README.md`](../packaging/README.md).
