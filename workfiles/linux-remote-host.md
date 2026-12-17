# Linux PC as a remote build and test host

Goal: build, test and run scribe on a real Linux PC from the Mac over SSH, for things the Mac's
container mode (`scripts/build/linux.sh` without `--native`) can't show: the eBPF sensor and kperf's
probes on a real kernel, the pcap sensor on a real interface, capture after `scribed` drops root, and
a machine whose settings differ from the CI runners' (umask `002`, see 7).
Claude Code sessions use the same path (`ssh scribe-linux …` through their shell).

Unlike the Windows host ([windows-remote-host.md](windows-remote-host.md)) there are no scripts yet:
the steps below are commands to paste, as run on the first PC on 2026-12-17.

| Side | Does |
|---|---|
| Linux PC (once, with sudo) | OpenSSH server, key, key-only `sshd` drop-in, firewall, passwordless sudo, no sleep, no automatic updates, toolchain |
| Mac | key, `~/.ssh/config` entry, sync with rsync, `scripts/build/linux.sh --native …` over SSH |

## 1. Requirements

- Ubuntu 24.04 (or Debian 12 and later; the package names below are Ubuntu's), x86_64. Kernel 5.8 or
  later with BTF (`/sys/kernel/btf/vmlinux`) for the eBPF sensor; without BTF only the pcap sensor runs.
- An account with sudo: the eBPF, capture and drop-root tests run as root.
- The PC and the Mac on the same private network (or a VPN such as Tailscale; see 6).
- Disk: ~3 GB for Rust, ~6 GB for `target/`.

## 2. On the Mac: make a key

```bash
ssh-keygen -t ed25519 -N '' -C scribe-remote -f ~/.ssh/scribe_linux
```

```bash
cat ~/.ssh/scribe_linux.pub
```

A key for this PC only, without a passphrase so runs can be unattended (add one and use
`ssh-add --apple-use-keychain` if you prefer).

## 3. On the PC: set it up

Signed in as the account SSH will use (`whoami`; `savex` below stands for it), at the PC's own
keyboard: step 3.3 turns password login off.

### 3.1 OpenSSH server and the key

```bash
sudo apt update && sudo apt install -y openssh-server
```

```bash
sudo systemctl enable --now ssh
```

Paste the line `cat ~/.ssh/scribe_linux.pub` printed:

```bash
mkdir -p ~/.ssh && chmod 700 ~/.ssh && echo 'ssh-ed25519 AAAA… scribe-remote' >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys
```

### 3.2 Check from the Mac first

Do step 4 now, while password login still works: if the key is refused, you can still get in to fix it.

### 3.3 Key login only

A drop-in instead of an edit of `sshd_config`, so undoing it is removing one file. `AllowUsers` must
name the account from `whoami`: with another name sshd refuses every login (2026-12-17: the drop-in named
an example user, and the key was refused with `Permission denied (publickey)`).

```bash
printf 'PubkeyAuthentication yes\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitRootLogin no\nAllowUsers savex\n' | sudo tee /etc/ssh/sshd_config.d/10-scribe-remote.conf
```

```bash
sudo sshd -t && sudo systemctl restart ssh
```

sshd restarted whenever it stops (Ubuntu's unit only restarts it on failure):

```bash
printf '[Service]\nRestart=always\nRestartSec=5\n' | sudo SYSTEMD_EDITOR=tee systemctl edit ssh
```

### 3.4 Firewall

SSH only from your own subnet (the counterpart of `-AllowFrom` on Windows):

```bash
sudo apt install -y ufw && sudo ufw allow from 192.168.4.0/24 to any port 22 proto tcp && sudo ufw enable
```

### 3.5 Passwordless sudo

The privileged tests run their binaries with `sudo` over SSH, where nobody can type a password:

```bash
echo 'savex ALL=(ALL) NOPASSWD: ALL' | sudo tee /etc/sudoers.d/scribe-remote && sudo chmod 440 /etc/sudoers.d/scribe-remote && sudo visudo -c
```

This makes the key as strong as root on the PC: see 6.

### 3.6 Keep the PC reachable

The Windows PC was lost to sleep, an idle USB Ethernet adapter and update restarts on 2026-12-16; the
same three, on Linux.

No sleep or hibernation, and closing the lid or idling does nothing:

```bash
sudo systemctl mask sleep.target suspend.target hibernate.target hybrid-sleep.target
```

```bash
sudo mkdir -p /etc/systemd/logind.conf.d && printf '[Login]\nHandleLidSwitch=ignore\nHandleLidSwitchExternalPower=ignore\nIdleAction=ignore\n' | sudo tee /etc/systemd/logind.conf.d/scribe-remote.conf
```

USB autosuspend off (from the next boot), in case the SSH address is on a USB Ethernet adapter. Prefer
the PC's built-in port:

```bash
sudo sed -i 's/^GRUB_CMDLINE_LINUX_DEFAULT="/&usbcore.autosuspend=-1 /' /etc/default/grub && sudo update-grub
```

No automatic updates or restarts. Install updates by hand now and then (`sudo apt upgrade`):

```bash
sudo systemctl disable --now unattended-upgrades apt-daily.timer apt-daily-upgrade.timer
```

### 3.7 Toolchain

The packages of `scripts/build/linux.Containerfile`, rustup with stable and the MSRV, and
cargo-nextest:

```bash
sudo apt install -y build-essential pkg-config git python3 curl ca-certificates xz-utils libpcap-dev clang libelf-dev zlib1g-dev rsync
```

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --component clippy,rustfmt && . ~/.cargo/env && rustup toolchain install 1.89 --profile minimal
```

```bash
curl -LsSf https://get.nexte.st/latest/linux | tar zxf - -C ~/.cargo/bin
```

Raise `1.89` with `rust-version` in `Cargo.toml`.

### 3.8 Address and host key

```bash
hostname -I; ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
```

## 4. On the Mac: add the host and check

With the PC's address and the account from `whoami`:

```bash
printf '\nHost scribe-linux\n  HostName 192.168.4.120\n  User savex\n  IdentityFile ~/.ssh/scribe_linux\n  IdentitiesOnly yes\n' >> ~/.ssh/config
```

The first `ssh` asks to accept the host key: compare it with the fingerprint from 3.8. Then:

```bash
ssh scribe-linux 'uname -a; sudo -n true && echo sudo ok; cargo --version; cargo nextest --version'
```

It should print the kernel, `sudo ok` and both versions. `Permission denied (publickey)` with the right
key offered (`ssh -v` shows `Offering public key: …/scribe_linux`) is the PC's side: the user name in the
entry, `AllowUsers`, or the modes of `~`, `~/.ssh` and `authorized_keys` (no group or other write);
`sudo journalctl -u ssh -n 20` on the PC says which.

## 5. Day to day

Sync this checkout: every file git tracks (with uncommitted changes) and untracked files git doesn't
ignore, into `~/reps/scribe`; `target/` stays on the PC, so builds are incremental:

```bash
git ls-files -z --cached --others --exclude-standard | rsync -az --from0 --files-from=- ./ scribe-linux:reps/scribe/
```

Not an rsync filter built from `.gitignore`: rsync doesn't read its `!` exceptions the way git does, and
`!testdata/db/**/*.db` was dropped, so the schema snapshots never reached the PC (2026-12-17). Files
deleted here stay on the PC until removed there; `.git` isn't sent.

Then, from the repository root on the Mac:

```bash
ssh scribe-linux 'cd reps/scribe && scripts/build/linux.sh --native doctor'
```

```bash
ssh scribe-linux 'cd reps/scribe && scripts/build/linux.sh --native check'
```

```bash
ssh scribe-linux 'cd reps/scribe && cargo run -p scribe-cli -- status'
```

The privileged tests, as the Linux job of `sensors.yml` runs them: built as your user (so nothing in
`target/` belongs to root), then only the binaries under `sudo`; the conformance suite one test at a
time, the drop-root test alone in its process (it drops the privileges of the whole binary):

```bash
ssh scribe-linux 'cd reps/scribe && cargo test -p scribe-sensor-conformance -p scribe-daemon --test functional --no-run --locked'
```

```bash
ssh scribe-linux 'cd reps/scribe && sudo $(ls -t target/debug/build/scribe-sensor-conformance/*/out/functional-* | grep -v "\.d$" | head -1) --ignored --test-threads 1 sensors::'
```

```bash
ssh scribe-linux 'cd reps/scribe && sudo $(ls -t target/debug/build/scribe-daemon/*/out/functional-* | grep -v "\.d$" | head -1) --ignored --exact service::privileges_keeper_restarts_capture_as_a_user'
```

The drop-root test prints libbpf `Couldn't load trivial BPF program … -EPERM` lines: that is the start
it expects to fail on a thread without capabilities, before the keeper thread's start succeeds.

Long runs: keep them in `tmux` on the PC, so a dropped connection doesn't end them:

```bash
ssh -t scribe-linux 'tmux new -A -s scribe'
```

Several PCs: one `Host` entry and key each, and the host name in the commands.

## 6. Security notes

- Only key login, for one account (`AllowUsers`); the key is for this PC only (`IdentitiesOnly yes`).
- With passwordless sudo the key is root on the PC: keep the PC on a private network, keep the ufw
  rule to your subnet, and don't forward port 22 on the router. Away from home, use a VPN (Tailscale
  gives the PC a 100.x address; then `sudo ufw allow from 100.64.0.0/10 to any port 22 proto tcp`).
- Undo:
  `sudo rm /etc/ssh/sshd_config.d/10-scribe-remote.conf /etc/sudoers.d/scribe-remote && sudo systemctl revert ssh && sudo systemctl restart ssh`;
  `sudo ufw delete allow from 192.168.4.0/24 to any port 22 proto tcp`;
  `sudo systemctl unmask sleep.target suspend.target hibernate.target hybrid-sleep.target` and
  `sudo rm /etc/systemd/logind.conf.d/scribe-remote.conf`;
  `sudo systemctl enable --now unattended-upgrades apt-daily.timer apt-daily-upgrade.timer`;
  remove `usbcore.autosuspend=-1` from `/etc/default/grub` and run `sudo update-grub`;
  remove the key line from `~/.ssh/authorized_keys`.

## 7. Runs on real PCs

Record each real run here.

- 2026-12-17, Ubuntu 24.04.4, kernel 6.8.0-137 (BTF present), x86_64, built-in Ethernet: set up with
  the steps above. Every step of 3 checked on the PC afterwards, except that the PC hadn't rebooted
  since the USB autosuspend change (not on `/proc/cmdline` yet). `linux.sh --native doctor`: all set.
  - First `check`: about 70 test failures from two causes. The `.gitignore`-filtered rsync left out
    `testdata/db/sqlite/*.db` (sync changed, 5). The account's umask is `002` (Ubuntu's default with a
    group per user), so test temp folders were `0775` and config files `0664`, which scribe refuses;
    and `scribed` refused a `data_dir` it had just created itself. Fixed in commit `3a62bed`
    (`scribe_test_support::tempdir()` / `write_private()`, `security::create_dir`, `clippy.toml`).
  - After the fix, `check` under umask `002`: all checks passed, 878 tests.
  - Privileged tests as root: `ebpf_sensor_conforms`, `kperf_probes_load_and_read`,
    `kperf_perf_counters_and_drops`, `kperf_step10_probes_count`, `pcap_sensor_conforms` and
    `privileges_keeper_restarts_capture_as_a_user` passed.
