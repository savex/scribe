# Windows PC as a remote build and test host

Goal: build, test and run scribe on a real Windows PC from the Mac (or Linux) over SSH, for things
CI can't easily show: the ETW sensor live, the service as `NT SERVICE\scribed`, the MSI, Npcap.
Claude Code sessions use the same path (`scripts/remote/windows.sh …` through their shell).
The Linux counterpart is [linux-remote-host.md](linux-remote-host.md).

Scripts:

| Side | Script | Does |
|---|---|---|
| Windows (once, Administrator) | `scripts/remote/windows-host.ps1` | OpenSSH Server, key, login shell, sshd_config, firewall, optional sleep and toolchain |
| Mac / Linux | `scripts/remote/windows.sh` | key, `~/.ssh/config` entry, check, sync, run, `windows.ps1` commands |

## 1. Requirements

- Windows 10 1809+ or Windows 11, x64 (`scripts/build/windows.ps1` builds `x86_64-pc-windows-msvc`).
- An account that is in Administrators: the ETW sensor and `service-test` need an elevated session,
  and a key login of an Administrator gets one without UAC.
- The PC and the Mac on the same private network (or a VPN such as Tailscale; see 6).
- Disk: ~10 GB for Build Tools and Rust, ~5 GB for `target\`.

## 2. On the Mac: make a key

```bash
scripts/remote/windows.sh key
```

Makes `~/.ssh/scribe_windows` (ed25519, no passphrase so runs can be unattended; add one and use
`ssh-add --apple-use-keychain` if you prefer) and prints the exact command for step 3 with the public key in it.

## 3. On the PC: run the setup script

In an **Administrator** PowerShell, signed in as the account SSH will use:

```powershell
irm https://raw.githubusercontent.com/savex/scribe/main/scripts/remote/windows-host.ps1 -OutFile windows-host.ps1
Set-ExecutionPolicy -Scope Process Bypass -Force
& .\windows-host.ps1 -NoSleep -Toolchain -PublicKey 'ssh-ed25519 AAAA… scribe-remote'
```

Paste the key line `scripts/remote/windows.sh key` printed. Run the script in the same session (`&`)
rather than through `powershell -File`: a key handed to a second `powershell.exe` on its command line
can arrive mangled, and the script then refuses it as "not an OpenSSH public key line". The `Process`
scope lifts "running scripts is disabled" for this window only (`Unblock-File .\windows-host.ps1` also
helps when the downloaded file is blocked).

Options: `-AllowFrom 192.168.4.0/24` (accept SSH only from that subnet), `-Port 2222`,
`-KeepPasswords` (leave password login on), `-Check` (report only). Safe to run again.

What it changes:

1. Installs the OpenSSH Server capability; `sshd` starts at boot.
2. Adds the key to `C:\ProgramData\ssh\administrators_authorized_keys` (Administrators; ACL: SYSTEM and
   Administrators only, or sshd ignores it) or `~\.ssh\authorized_keys` (other accounts).
3. Login shell: PowerShell 7 if installed, else 5.1 (`HKLM\SOFTWARE\OpenSSH\DefaultShell`).
4. `sshd_config`: its own block at the top: key login on, password and keyboard-interactive login off;
   checked with `sshd -t`, the original kept as `sshd_config.scribe-backup`.
5. Firewall rule `scribe-remote-sshd` for Private and Domain networks only; the capability's own
   all-profile rule is turned off. Warns when the network is Public (then SSH stays blocked: set it Private
   if it is your own network).
6. `-NoSleep`: keeps the PC reachable: no sleep or hibernation on AC power, network adapters not
   turned off to save power (`PnPCapabilities = 24` in each adapter's driver key, from the next
   adapter restart or boot: `Set-NetAdapterPowerManagement` lacks the switch on Windows 11 26300),
   USB selective suspend off (a USB Ethernet adapter that idled kept answering ping but refused
   SSH when the display went off, 2026-12-16), sshd restarted when it stops or fails (service recovery), and the
   scheduled task `scribe-sshd-wake` starting sshd after every wake (sshd was found stopped after
   the PC slept, 2026-12-16). On a PC already set up, run only this step:
   `& .\windows-host.ps1 -NoSleep` (Administrator); `-Check` shows `Sleep on AC`, `USB suspend on
   AC`, `Adapter power-off`, `sshd recovery` and `Wake task`. Prefer the PC's built-in Ethernet
   port for the SSH address over a USB adapter.
   `-NoAutoUpdate`: Windows Update no longer downloads, installs or restarts by itself (policy values
   `NoAutoUpdate` and `NoAutoRebootWithLoggedOnUsers` = 1 under
   `HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU`; Pro and above), as two update restarts
   cut off a test run on 2026-12-16. Install updates by hand from Settings > Windows Update now and then.
   Also runs alone: `& .\windows-host.ps1 -NoAutoUpdate`; `-Check` shows `Auto updates`.
7. `-Toolchain` (winget, needs the desktop session, so run it here and not over SSH): Git, PowerShell 7,
   rustup + stable MSVC with clippy and rustfmt, VS 2022 Build Tools (C++ workload), .NET 8 SDK (WiX for the MSI).

At the end it prints the PC's addresses and the host key fingerprint. Optional by hand: Npcap from
npcap.com (pcap fallback sensor, SNI and URLs), installed from the desktop with the installer's
defaults (loopback support on; the free edition has no silent install). With it, an elevated SSH
session runs the Npcap mode's conformance test:

```bash
scripts/remote/windows.sh run 'cmd /c "cargo test -p scribe-sensor-conformance --test functional -- --ignored --exact sensors::etw_sensor_with_npcap_conforms sensors::pcap_sensor_conforms sensors::etw_sensor_conforms --test-threads 1 2>&1"'
```

Through `cmd /c` because Windows PowerShell stops on cargo's build output on stderr.
Green on the PC 2026-12-17 with Npcap 1.10.7, with `pcap_sensor_conforms` and `etw_sensor_conforms`.

No Python is needed: `check-all` includes the test-tag check, which uses awk from Git Bash
(green on the PC 2026-12-17: 755 tests, every check passed).

The user name for SSH is the local profile name (`$env:USERNAME`), also for a Microsoft account.

## 4. On the Mac: add the host and check

```bash
scripts/remote/windows.sh add 192.168.4.120 builder
```

```bash
ssh scribe-win
```

The first `ssh` asks to accept the host key: compare it with the fingerprint from step 3. Then:

```bash
scripts/remote/windows.sh check
```

It should show `Elevated: True` and versions for Git, rustup and cargo.

## 5. Day to day

```bash
scripts/remote/windows.sh doctor
```

```bash
scripts/remote/windows.sh test
```

```bash
scripts/remote/windows.sh check-all
```

```bash
scripts/remote/windows.sh run 'cargo run -p scribe-cli -- status'
```

To see what runs on the PC while it runs (your own commands, or a Claude session's), keep this
open in a terminal tab:

```bash
scripts/remote/windows.sh watch
```

Every remote command's output is appended to `target/remote/scribe-win.log`, between
`=== <time> <command>` and `=== exit <status>` lines, and `watch` follows that file (`watch 200`
starts with the last 200 lines). Ctrl-C stops watching, not the command. It shows only what was
started through `windows.sh` on this Mac. A command stops when its SSH connection closes: Windows
OpenSSH ends every process a session started, so a job can't be left running on the PC.

Each build command first runs `sync`: this checkout, with uncommitted changes to tracked files,
goes over as a git bundle (only the new commits after the first time) into `~\reps\scribe` on the PC,
checked out detached at `refs/remotes/mac/head`. Untracked files are not sent. Changes made on the PC
are dropped on the next sync; `target\` stays, so builds are incremental. Remote commands run in
Windows PowerShell 5.1, sent as `-EncodedCommand` so quotes survive. Several PCs: `SCRIBE_WINDOWS_HOST=other-pc`.

## 6. Security notes

- Only key login; the key is for this PC only (`IdentitiesOnly yes` in the ssh config entry).
- The session is a full Administrator: keep the PC on a private network, use `-AllowFrom`, and don't
  forward port 22 on the router. Away from home, use a VPN (Tailscale gives the PC a 100.x address;
  then `-AllowFrom 100.64.0.0/10`).
- Undo: `Stop-Service sshd; Set-Service sshd -StartupType Disabled; Remove-NetFirewallRule -Name scribe-remote-sshd`;
  `schtasks /Delete /TN scribe-sshd-wake /F` and `sc.exe failure sshd reset= 0 actions= ""` for `-NoSleep`;
  `Remove-ItemProperty HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU -Name NoAutoUpdate, NoAutoRebootWithLoggedOnUsers`
  for `-NoAutoUpdate`;
  remove the key line from the key file; restore `sshd_config.scribe-backup` if wanted.

## 7. Runs on real PCs

Written on macOS without a Windows PC at hand (2026-12-15). Record each real run here.

- 2026-12-16: `windows-host.ps1` ran on a Windows PC, run in the same session (step 3).
  `powershell -File … -PublicKey (irm …)` was refused as not a public key line. Password SSH login is
  off by design; log in with the key (`ssh scribe-win` after `windows.sh add`). `windows.sh check`,
  `doctor` and `test` against the PC: not recorded yet.
