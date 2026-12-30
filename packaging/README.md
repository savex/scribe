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

The desktop app is a package of its own, `scribe-desktop` (phase 16 step 8, from
[`linux/nfpm-desktop.yaml`](linux/nfpm-desktop.yaml) by `scripts/build/linux-packages.sh --desktop`), so
servers never get a web engine: `/usr/bin/scribe-desktop`, the desktop entry
`/usr/share/applications/io.github.savex.scribe.desktop.desktop` (the menu item and the `scribe://`
handler) and its icons; it depends on `scribe`, WebKitGTK 4.1, GTK 3, libxdo and Ayatana AppIndicator.
The polkit policy for control calls ships with `scribe`. Both are signed like `scribe`; the Release
dry run and Release check install them in clean Ubuntu and Fedora containers
(`scripts/ci/desktop-package-check.sh`).

```sh
sudo apt install ./scribe-desktop_<version>_amd64.deb   # or: sudo dnf install ./scribe-desktop-<version>.x86_64.rpm
```

**Windows MSI:** each release has `scribe-<version>-x86_64-pc-windows-msvc.msi`, built with WiX 6 from
[`windows/scribe.wxs`](windows/scribe.wxs) by `scripts/build/windows-msi.ps1` (also part of
`scripts\build\windows.ps1 release` when the .NET SDK is installed). It installs to
`C:\Program Files\scribe`, puts the folder on the system PATH and runs `install-service.ps1` there: the
groups, NT SERVICE\scribed with its ETW and folder grants, started. A newer MSI (or another build of the
same version) upgrades in place; uninstalling in Settings > Apps removes the service, the programs and
the PATH entry and keeps `scribe.toml`, `data\` and `logs\` (delete the folder to remove them). The
person installing joins `scribe` (`install-service.ps1 -Join "[LogonUser]"`, from their next sign-in;
`NOJOIN=1` skips it; a system account, as with deployment tools, is skipped).

```powershell
msiexec /i scribe-<version>-x86_64-pc-windows-msvc.msi /qn    # or double-click it
msiexec /x scribe-<version>-x86_64-pc-windows-msvc.msi /qn    # or Settings > Apps
```

The desktop app is the MSI's feature `Desktop`, **off by default** until the app is Authenticode signed
(ui-spec decision 3). It installs
`scribe-desktop.exe` next to `scribe.exe` (whose elevated copy it runs for control calls: the UAC
prompt), a Start menu shortcut and the `scribe://` handler in `HKLM\Software\Classes\scribe`. Without
the WebView2 Runtime the install stops with Microsoft's download page in the message; it never
downloads anything. Upgrades keep the feature as it was.

With the desktop app open, uninstall, Modify and upgrades ask to quit it (Retry / Ignore / Cancel);
`/qn` closes it without asking.

An MSI built with the desktop feature (the release MSI) has dialogs when it is opened by hand: a
feature list (the app unticked) and, in Settings > Apps > *scribe* > *Modify*, *Change* (add or remove
only the app; scribed keeps running), *Repair* and *Remove* (everything, the service too). `/qn` shows
none of it. Change and Repair never touch the service: `install-service.ps1` runs only when the product
isn't installed yet (a first install or a major upgrade). An MSI built without `-Desktop` has no dialogs
and no *Modify*, as before.

```powershell
msiexec /i scribe-<version>-x86_64-pc-windows-msvc.msi DESKTOP=1 /qn   # with the desktop app
msiexec /i scribe-<version>-x86_64-pc-windows-msvc.msi REMOVE=Desktop  # the installed MSI again: app only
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
sudo /usr/local/share/scribe/uninstall.sh uninstall    # removes everything; --keep-data keeps config, data, logs and settings
```

The desktop app is an optional choice in the same `.pkg` (phase 16 step 8; component
`io.github.savex.scribe.desktop`, selected by default, under **Customize** in Installer):
`/Applications/Scribe.app`, put together by `macos-pkg.sh --desktop` from the two `scribe-desktop`
builds (universal, [`macos/desktop/Info.plist`](macos/desktop/Info.plist) registers `scribe://`),
signed and notarized with the rest. `uninstall.sh uninstall` removes it with its receipt. To install
from the command line without it, unselect the choice:

```sh
cat > no-desktop.plist <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><array><dict>
  <key>choiceIdentifier</key><string>io.github.savex.scribe.desktop</string>
  <key>choiceAttribute</key><string>selected</string>
  <key>attributeSetting</key><integer>0</integer>
</dict></array></plist>
EOF
sudo installer -pkg scribe-<version>-universal-apple-darwin.pkg -target / -applyChoiceChangesXML no-desktop.plist
```

Using the app: [docs/desktop.md](../docs/desktop.md); `scribe tui`: [docs/tui.md](../docs/tui.md).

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
unit, agent or script for each user to enable. They also add the person who ran them (`sudo` on Linux and
macOS) to `scribe` (`--no-join` / `-NoJoin` skips it). A build found in this repository's `target/` must be of the checked-out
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
| macOS (launchd agent) | [macos/io.github.savex.scribe-notify.plist](macos/io.github.savex.scribe-notify.plist) | the `.pkg` and `scripts/install/macos.sh` install it and start it for everyone logged in; by hand: copy to `/Library/LaunchAgents/`, `launchctl bootstrap gui/$(id -u) <file>` |
| Windows (logon) | [windows/install-notify.ps1](windows/install-notify.ps1) | run next to `scribe.exe`, no Administrator needed |

`scribe notify --print` prints the notifications instead, to check a setup.

## Checking a download

A step-by-step guide for users is in [docs/check-a-download.md](../docs/check-a-download.md).

Each release has `SHA256SUMS`, signed with minisign (`SHA256SUMS.minisig`, public key
[`minisign.pub`](minisign.pub)). The archives (`scribe-…` and the desktop app's `scribe-desktop-…`)
and the MSI also have a GitHub build-provenance attestation: this repository's Release workflow
built them. The `.deb`, `.rpm` (`scribe` and `scribe-desktop`) and `.pkg` are made from those
archives on the owner's Mac when the release is signed (below), so they are covered by the
signatures, not by an attestation:

```sh
minisign -Vm SHA256SUMS -p minisign.pub              # the signature
sha256sum -c SHA256SUMS --ignore-missing             # the files you downloaded (shasum -a 256 -c on macOS)
gh attestation verify scribe-<version>-x86_64-unknown-linux-gnu.tar.gz -R savex/scribe   # built by the Release workflow
```

The `.deb` and `.rpm` are also signed with OpenPGP (key `scribe-packages.asc` in the release and in
[`scribe-packages.asc`](scribe-packages.asc) here), so the package tools can check them:

```sh
sudo rpm --import scribe-packages.asc && rpm -K scribe-<version>.x86_64.rpm   # "digests signatures OK"
scripts/ci/package-signature-check.sh scribe-packages.asc scribe_<version>_amd64.deb   # debsigs origin signature
```

The macOS `.pkg` carries Apple's checks: `pkgutil --check-signature <pkg>` names the Developer ID, and
`spctl --assess --type install -v <pkg>` says `source=Notarized Developer ID`; once installed,
`spctl --assess -v /Applications/Scribe.app` says the same of the app. The Windows MSI and
`scribe-desktop.exe` are not Authenticode signed yet: check them with `SHA256SUMS` and the attestation.

## Signing a release (the repository owner, on a Mac)

No signing key is stored on GitHub (decided 2026-12-19). The Release workflow tests, builds the
archives, the desktop app's archives and the MSI (with the desktop feature), gives each file a build-provenance attestation and leaves them in a **draft**
release. The owner signs on their Mac with `scripts/release/sign-local.sh`, which:

1. downloads the draft's files and checks their attestations (built by `release.yml` from that tag);
2. builds the `.deb` and `.rpm` of `scribe` and `scribe-desktop` from the Linux archives and signs
   them with gpg (so a key on a smartcard such as a YubiKey works; gpg asks for the passphrase or PIN);
3. builds the universal `.pkg` with the optional *Scribe.app* from the four macOS archives, signs the
   programs, the app and the package with the Developer ID certificates in the login keychain and
   notarizes it;
4. writes `SHA256SUMS` and signs it with minisign (it asks for the key's password);
5. uploads the signed files to the draft and starts **Release check** (`release-check.yml`), which
   checks the draft on Linux and macOS as a user would.

Then publish the draft: `gh release edit <tag> --draft=false`.

### Setting up (once)

**Tools:** `brew install gh gnupg minisign rpm`, and Xcode's command line tools.

**Package key (OpenPGP):** RSA 4096, because rpm on RHEL 8 and older can't check Ed25519:

```sh
gpg --quick-gen-key "scribe packages <info@actuallytested.dev>" rsa4096 sign 5y
gpg --armor --export "scribe packages" > packaging/scribe-packages.asc
gpg --armor --export-secret-keys "scribe packages" > scribe-packages-secret.asc   # to an offline backup, then delete
git add packaging/scribe-packages.asc
```

**minisign key:** Ed25519 (`-E`; minisign 2 otherwise makes an SLH-DSA key that the minisign of the
Linux distributions can't check), with a password:

```sh
minisign -G -E -p packaging/minisign.pub -s ~/.minisign/scribe.key
git add packaging/minisign.pub
```

`sign-local.sh` reads `~/.minisign/scribe.key` (or `SCRIBE_MINISIGN_KEY`). Keep a backup offline.

**Apple (needs the Apple Developer Program):**

1. On developer.apple.com create a *Developer ID Application* and a *Developer ID Installer*
   certificate (CSR from Keychain Access) and install both: they stay in your login keychain.
2. In App Store Connect (Users and Access > Integrations > App Store Connect API) create a key with the
   *Developer* role, download its `.p8`, note the key ID and the issuer ID, and store it in the keychain
   for notarytool (then delete the `.p8`, or keep it offline):

```sh
xcrun notarytool store-credentials scribe-notary --key AuthKey_<KEYID>.p8 --key-id <KEYID> --issuer <ISSUER>
echo <TEAMID> > packaging/macos/team-id && git add packaging/macos/team-id   # the 10 characters in the certificates' names
```

Until `team-id` exists, releases have no `.pkg`. Other identities or a profile name other than
`scribe-notary`: `SCRIBE_SIGN_APP`, `SCRIBE_SIGN_INSTALLER`, `SCRIBE_NOTARY_PROFILE`.

### Each release

```sh
gh workflow run bump-version.yml -f bump=minor            # or push a v* tag; the Release workflow makes the draft
gh run watch $(gh run list --workflow release.yml -L 1 --json databaseId -q '.[0].databaseId')
scripts/release/sign-local.sh v<version>                  # signs, uploads, starts Release check
gh run watch $(gh run list --workflow release-check.yml -L 1 --json databaseId -q '.[0].databaseId')
gh release edit v<version> --draft=false
```

A rerun of `sign-local.sh` replaces the signed files on the draft. A dry run (Release, dispatched with
*dry run* on a branch) builds that branch, runs `sign-local.sh --from … --test-keys` on a macOS runner
(throwaway keys, unsigned `.pkg`, installed and removed there), checks the result on Linux and leaves
the files as the run's artifact `release-dry-run`. The same works locally on build files you have:
`scripts/release/sign-local.sh --from <folder> --test-keys --out <folder>`.

## The systemd sandbox

`linux/scribed.service` runs scribed with a capability bounding set (BPF, PERFMON, NET_RAW, NET_ADMIN,
SYS_RESOURCE, SETUID, SETGID, CHOWN, FOWNER, DAC_OVERRIDE, DAC_READ_SEARCH, SYS_PTRACE), a read-only file
system except `/var/lib/scribe`, `/var/log/scribe` and `/run/scribe`, no new privileges, private `/tmp` and
devices, kernel, cgroup and clock protection and a system-call filter; `systemd-analyze security scribed`
rates it. A `data_dir` or log file elsewhere needs a drop-in:

```sh
sudo systemctl edit scribed      # [Service] ReadWritePaths=/srv/scribe
```
