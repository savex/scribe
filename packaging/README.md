# Running scribed as a service

**Linux packages:** each release has a `.deb` and an `.rpm` (x86_64), built with nfpm from
[`linux/nfpm.yaml`](linux/nfpm.yaml) by `scripts/build/linux-packages.sh` (also part of
`scripts/build/linux.sh release`). They need glibc 2.39 or newer (Ubuntu 24.04, Debian 13, Fedora 40)
and put the files where the table below says, with the units in `/usr/lib/systemd/` and
`/usr/lib/tmpfiles.d/scribe.conf`:

```sh
sudo apt install ./scribe_<version>_amd64.deb      # or: sudo dnf install ./scribe-<version>.x86_64.rpm
sudo apt remove scribe                             # keeps config, data and logs; `apt purge` removes them,
                                                   # the user and the groups (rpm -e keeps them)
```

The package creates the groups and the user `scribe`, ships the config with `user = "scribe"` (kept on
upgrades as a changed config file), and enables and starts scribed on a first install (on an upgrade it
restarts it if it runs; without systemd, as in containers, it only puts the files in place). The install
scripts below refuse to run while the package is installed.

**Windows MSI:** each release has `scribe-<version>-x86_64-pc-windows-msvc.msi`, built with WiX 6 from
[`windows/scribe.wxs`](windows/scribe.wxs) by `scripts/build/windows-msi.ps1` (also part of
`scripts\build\windows.ps1 release` when the .NET SDK is installed). It installs to
`C:\Program Files\scribe`, puts the folder on the system PATH and runs `install-service.ps1` there: the
groups, NT SERVICE\scribed with its ETW and folder grants, started. A newer MSI (or another build of the
same version) upgrades in place; uninstalling in Settings > Apps removes the service, the programs and
the PATH entry and keeps `scribe.toml`, `data\` and `logs\` (delete the folder to remove them).

```powershell
msiexec /i scribe-<version>-x86_64-pc-windows-msvc.msi /qn    # or double-click it
msiexec /x scribe-<version>-x86_64-pc-windows-msvc.msi /qn    # or Settings > Apps
```

**macOS package:** each release has `scribe-<version>-universal-apple-darwin.pkg` (Apple silicon and
Intel, macOS 11 or newer), built by `scripts/build/macos-pkg.sh` (also part of
`scripts/build/macos.sh release`) from [`macos/distribution.xml`](macos/distribution.xml) and the
scripts in [`macos/scripts/`](macos/scripts/). The programs are signed with a Developer ID Application
certificate and the hardened runtime, the package with a Developer ID Installer certificate, and it is
notarized with the ticket stapled. It installs what `scripts/install/macos.sh` does, starts scribed
and adds the person at the console to `scribe`; the default config and `uninstall.sh` are in
`/usr/local/share/scribe/`. Installing a newer one upgrades in place and keeps the config.

```sh
sudo installer -pkg scribe-<version>-universal-apple-darwin.pkg -target /   # or double-click it
sudo /usr/local/share/scribe/uninstall.sh uninstall    # keeps config, data and logs; --purge removes them
```

**The quick way without packages:** the install scripts put everything in place, from a release archive
(`install.sh` / `install.ps1` in it) or from this repository's release build, and take it out again. On
Windows `install.ps1` refuses to run while the MSI is installed.

```sh
sudo scripts/install/linux.sh install      # systemd; scribed continues as the user `scribe`
sudo scripts/install/macos.sh install      # launchd; scribed runs as root (pcap)
sudo scripts/install/linux.sh uninstall    # keeps config, data and logs; --purge removes them
```

```powershell
scripts\install\windows.ps1 install      # Administrator; C:\Program Files\scribe, NT SERVICE\scribed
scripts\install\windows.ps1 uninstall    # -Purge also removes config, data, logs and the groups
```

| | Linux | macOS | Windows |
|---|---|---|---|
| Programs | `/usr/bin` | `/usr/local/bin` | `C:\Program Files\scribe` (on the PATH) |
| Config | `/etc/scribe/scribe.toml` (`root:scribe 0640`) | `/Library/Application Support/scribe/scribe.toml` | next to the programs |
| Data / logs | `/var/lib/scribe`, `/var/log/scribe` (user `scribe`) | `/Library/Application Support/scribe`, `/var/log/scribe` | `data\`, `logs\` next to the programs |
| API socket | `/run/scribe` (`root:scribe 0750`, `tmpfiles.d`) | `/var/run/scribe` (group set by scribed) | `\\.\pipe\scribed` |

All three create the groups `scribe` (may read the API: `scribe status`, `hosts`, `alerts`) and `scribe-admin`
(may also control scribed), keep an existing config when run again (upgrade), and install the `scribe notify`
unit, agent or script for each user to enable. On Linux and macOS they also add the person who ran `sudo` to
`scribe` (`--no-join` skips it). A build found in this repository's `target/` must be of the checked-out
commit, or the script stops and says to rebuild (an older build installs older code). Options: `--from <dir>` /
`-From` (where the binaries are, installed as they are),
`--as-root` (Linux), `-LocalSystem` and `-Dir` (Windows), `--dry-run` (Linux, macOS). Sensor tests run all
three on GitHub's runners; on Ubuntu they also install, upgrade and purge the `.deb` and install and
remove the `.rpm` in a Fedora container (`scripts/ci/package-check.sh`), on macOS install, upgrade and
remove the `.pkg` (`scripts/ci/pkg-check.sh`, also run on every signed release), and on Windows install,
upgrade and uninstall the MSI (`scripts/ci/msi-check.ps1`).

**By hand**, with the service files:

| System | File | Install |
|---|---|---|
| Linux (systemd) | [linux/scribed.service](linux/scribed.service) | copy to `/etc/systemd/system/`, `systemctl enable --now scribed` |
| macOS (launchd) | [macos/io.github.savex.scribed.plist](macos/io.github.savex.scribed.plist) | copy to `/Library/LaunchDaemons/`, `launchctl bootstrap system <file>` |
| Windows | [windows/install-service.ps1](windows/install-service.ps1) | run as Administrator next to `scribed.exe` |

- **systemd:** `Type=notify`: scribed reports `READY=1` when it captures and `STOPPING=1` when it stops.
  `systemctl reload scribed` sends SIGHUP, which re-reads the config.
- **launchd:** runs scribed in the foreground and stops it with SIGTERM.
- **Windows:** the service runs `scribed.exe --service` as its virtual account `NT SERVICE\scribed` (in
  Performance Log Users for the ETW session; reads its folder, writes `data` and `logs`; `-Writable` adds
  folders for a `data_dir` or log file elsewhere). `-LocalSystem` installs it as LocalSystem instead, e.g. when
  Npcap is restricted to Administrators. Stop and system shutdown end it cleanly.
- **Privileges (Unix):** `[daemon] user = "scribe"` makes scribed continue as that user once storage and the
  sensor are open. `data_dir` must belong to it.

The packages install these files with a hardened unit (Linux), the `scribe` and `scribe-admin` groups
and the right file modes.

**Elevation for control calls:** the `.deb` / `.rpm`, the Linux archives and `install.sh` add the polkit
policy [linux/io.github.savex.scribe.policy](linux/io.github.savex.scribe.policy) to
`/usr/share/polkit-1/actions/`; the `.pkg` and `install.sh` on macOS write the right in
[macos/io.github.savex.scribe.control.plist](macos/io.github.savex.scribe.control.plist) with
`security authorizationdb write io.github.savex.scribe.control`. By hand: copy the policy, or run that
command with the plist on its standard input.

## Desktop notifications (`scribe notify`)

scribed runs as a system service, which can't show notifications in a desktop session on any of the
three systems. `scribe notify` runs in the user's session instead: it follows scribed's alert stream
and shows one notification per alert (at most 10 a minute by default, the rest as one summary),
waits while scribed is down and, after a reconnect, shows what it missed. The user must be able to
read scribed's socket (the `scribe` group).

| System | File | Install (as the desktop user) |
|---|---|---|
| Linux (systemd user unit) | [linux/scribe-notify.service](linux/scribe-notify.service) | copy to `/etc/systemd/user/`, `systemctl --user enable --now scribe-notify` |
| macOS (launchd agent) | [macos/io.github.savex.scribe-notify.plist](macos/io.github.savex.scribe-notify.plist) | copy to `/Library/LaunchAgents/`, `launchctl bootstrap gui/$(id -u) <file>` |
| Windows (logon) | [windows/install-notify.ps1](windows/install-notify.ps1) | run next to `scribe.exe`, no Administrator needed |

`scribe notify --print` prints the notifications instead, to check a setup.

## Checking a download

Each release has `SHA256SUMS`, signed with minisign (`SHA256SUMS.minisig`, public key
[`minisign.pub`](minisign.pub)), and a GitHub build-provenance attestation for every file:

```sh
minisign -Vm SHA256SUMS -p minisign.pub              # the signature
sha256sum -c SHA256SUMS --ignore-missing             # the files you downloaded (shasum -a 256 -c on macOS)
gh attestation verify scribe_<version>_amd64.deb -R savex/scribe   # built by this repository's Release workflow
```

The `.deb` and `.rpm` are also signed with OpenPGP (key `scribe-packages.asc` in the release and in
[`scribe-packages.asc`](scribe-packages.asc) here), so the package tools can check them:

```sh
sudo rpm --import scribe-packages.asc && rpm -K scribe-<version>.x86_64.rpm   # "digests signatures OK"
scripts/ci/package-signature-check.sh scribe-packages.asc scribe_<version>_amd64.deb   # debsigs origin signature
```

The macOS `.pkg` carries Apple's checks: `pkgutil --check-signature <pkg>` names the Developer ID, and
`spctl --assess --type install -v <pkg>` says `source=Notarized Developer ID`.

**Setting up the key (once, by the repository owner):**

```sh
minisign -G -W -p packaging/minisign.pub -s ~/scribe-minisign.key   # -W: no password (CI has no prompt)
gh secret set MINISIGN_SECRET_KEY < ~/scribe-minisign.key
git add packaging/minisign.pub
```

**The package key (once, by the repository owner):** an RSA 4096 key that only signs (RSA, because rpm on
RHEL 8 and older can't check Ed25519):

```sh
gpg --quick-gen-key "scribe packages <you@example.com>" rsa4096 sign 5y
gpg --armor --export "scribe packages" > packaging/scribe-packages.asc
gpg --armor --export-secret-keys "scribe packages" | gh secret set PACKAGE_GPG_KEY
gh secret set PACKAGE_GPG_PASSPHRASE          # the passphrase you chose (skip if none)
git add packaging/scribe-packages.asc
```

**Apple signing and notarization (once, by the repository owner; needs the Apple Developer Program):**

1. In the developer account, create a *Developer ID Application* and a *Developer ID Installer*
   certificate, and export each with its private key from Keychain Access as a `.p12` with a password.
2. In App Store Connect (Users and Access > Integrations > App Store Connect API), create a key with the
   *Developer* role and download its `.p8`; note the key ID and the issuer ID.
3. Store them as secrets and name the team (the 10-character Team ID in the certificates' names):

```sh
base64 -i developer-id-application.p12 | gh secret set MACOS_DEVELOPER_ID_APP_P12
gh secret set MACOS_DEVELOPER_ID_APP_PASSWORD
base64 -i developer-id-installer.p12 | gh secret set MACOS_DEVELOPER_ID_INSTALLER_P12
gh secret set MACOS_DEVELOPER_ID_INSTALLER_PASSWORD
gh secret set APPLE_NOTARY_KEY < AuthKey_<KEYID>.p8
gh secret set APPLE_NOTARY_KEY_ID          # the key ID
gh secret set APPLE_NOTARY_ISSUER          # the issuer ID
echo <TEAMID> > packaging/macos/team-id && git add packaging/macos/team-id
```

Locally, `scripts/build/macos-pkg.sh` signs and notarizes when `SCRIBE_SIGN_APP`, `SCRIBE_SIGN_INSTALLER`
and `SCRIBE_NOTARY_KEY` / `_KEY_ID` / `_ISSUER` are set (its header lists them).

Keep `scribe-minisign.key` offline (or delete it: the secret is the copy CI uses). Until
`minisign.pub` is in the repository, releases go out unsigned with a warning; once it is there, a release
without the secret fails. The same holds for `scribe-packages.asc` and `PACKAGE_GPG_KEY`, and for
`macos/team-id` and the Apple secrets (until `team-id` exists, releases have no `.pkg`). A dry run (Release, dispatched with *dry run* on a branch) builds, packages and
signs that branch without publishing (with throwaway keys if the secrets are missing; the `.pkg`
then unsigned) and leaves the files
as the run's artifact `release-dry-run`.

## The systemd sandbox

`linux/scribed.service` runs scribed with a capability bounding set (BPF, PERFMON, NET_RAW, NET_ADMIN,
SYS_RESOURCE, SETUID, SETGID, CHOWN, FOWNER, DAC_OVERRIDE, DAC_READ_SEARCH, SYS_PTRACE), a read-only file
system except `/var/lib/scribe`, `/var/log/scribe` and `/run/scribe`, no new privileges, private `/tmp` and
devices, kernel, cgroup and clock protection and a system-call filter; `systemd-analyze security scribed`
rates it. A `data_dir` or log file elsewhere needs a drop-in:

```sh
sudo systemctl edit scribed      # [Service] ReadWritePaths=/srv/scribe
```
