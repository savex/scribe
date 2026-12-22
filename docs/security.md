# Security model

scribed runs with high rights and reads untrusted network data, so it is built to limit what can go
wrong. This page explains who can do what, and how scribe protects itself and its records.

## Who can do what

| Who | Can |
|---|---|
| root, Administrators | everything |
| `scribe-admin` group | change the mode, edit known hosts, acknowledge alerts, reset, pause and wake scribed |
| `scribe` group | read status, hosts, alerts, history and the config (secrets as `<set>`), and have scribed check a config edit; the changes above after an administrator's password (polkit on Linux, Authorization Services on macOS, from `scribe tui`) |
| anyone else | nothing: they can't open scribed's socket or pipe |

There are no passwords or tokens of scribe's own: the system tells scribed who is calling, and when a
`scribe` member asks for a change it is the system (polkit, Authorization Services) that asks for an
administrator's password and tells scribed the answer. On macOS the proof goes only to a scribed run
by root. There is no network port;
the API is reachable only from the same computer. Every change, and every refused attempt, is
recorded.

## Protecting against a fake scribed

Before sending anything, the `scribe` command checks the other side: the socket must belong to root,
or on Windows the pipe must be served by SYSTEM or `NT SERVICE\scribed`. A program that pretends to
be scribed is refused.

## Fewest rights needed

| System | How |
|---|---|
| Linux | As set up by the package or install script, scribed runs on as the user `scribe` once the capture starts, and keeps only the capture rights. The systemd unit adds a sandbox: read-only system, private `/tmp`, a list of allowed system calls (`systemd-analyze security scribed` rates it). |
| Windows | scribed runs as its own service account `NT SERVICE\scribed`, not SYSTEM, with only the rights to read the system's network events and write its own folders. |
| macOS | As set up by the installer or install script, scribed runs on as the hidden user `_scribe`. A small helper stays root for the two things that need it: opening the capture device and reading which program owns each connection. It reads no traffic itself: every packet is read by the unprivileged scribed. |

## Untrusted network data

Everything scribed reads from the network (DNS, TLS, QUIC, HTTP) is treated as hostile. The readers
are written in Rust, which rules out most memory bugs, and are tested with random inputs (fuzzing:
735 million inputs in the latest run, without a crash). Modules have a time budget; a module that crashes is turned off, not scribed.

## Records you can trust

- **Audit chain.** Every change to scribed and every alert is linked to the one before it with a
  keyed checksum (HMAC). If someone deletes or edits a record, `scribe audit verify` shows where.
  The key (`audit.key`) is readable by root only.
- **Stops are recorded.** Starts, stops and crashes are stored, so a gap is visible.
- **Pauses end on their own.** `scribe daemon hibernate` has a maximum (4 hours by default) and
  raises an alert when it starts, so it can't be used to silence scribed quietly.

## Files and secrets

- scribed never writes its own config file. Editing it from the desktop app, or turning a module on
  or off, runs the `scribe` command as an administrator (the system asks: UAC, the macOS
  administrator prompt, pkexec): it checks the edit with scribed, refuses a file that changed
  meanwhile, keeps the file's owner, permissions and comments, and keeps every secret the edit shows
  as `<set>`. It refuses changes to the settings that decide where data goes and who may use
  scribed (`data_dir`, `[daemon] user`, `[api]`, the state store, the spool folder, each sink's
  connection, the log file, and secrets): those are changed only in the file itself, with scribed
  stopped. The reload it asks for is audited like any other.
- scribed refuses to start if its config or data folder can be changed by other users, and creates
  its files closed to everyone but itself and its group (umask `0027`: files `0640`, folders `0750`).
- scribed and `scribe` refuse an API socket folder that other users can write to.
- Passwords and keys never go in the config file. They are kept in the system's secret store
  (macOS Keychain, Windows DPAPI, Linux Secret Service) or in a file only root can read, and the
  config names them, for example `credentials = "keychain:scribe/postgres"`.

## Connections scribed makes

| Connection | Protection |
|---|---|
| Webhooks | https only, certificates checked (or pinned), each request signed with HMAC so the receiver can check it |
| Threat-list downloads | https only, size limits, optional exact checksum or minisign signature; a bad download keeps the last good list |
| Postgres | always encrypted and certificate-checked when the server is on another machine (optionally against your own CA, with a client certificate); with [insert-only accounts](fleet-postgres.md#recommended-one-insert-only-account-per-computer) a computer can add rows only under its own name and can't read or delete any |

## Releases

Every released file is listed in `SHA256SUMS`, which is signed with minisign. The `.deb` and `.rpm`
are also signed with OpenPGP, and the macOS `.pkg` with an Apple Developer ID and notarized. All of
these signatures are made on the maintainer's computer, so no signing key is stored on GitHub. The
archives and the MSI also have a GitHub attestation that proves which workflow built them. See
[Checking a download](../packaging/README.md#checking-a-download). The tests also check dependencies for known
problems and licences (`cargo deny`).

## What scribe does not protect against

- **Root on the same computer.** Someone with root can stop scribed, change its files or its key.
  The audit chain shows tampering only if the records were copied elsewhere first (for example, to a
  central Postgres with insert-only accounts, which root on the computer can't erase).
- **Traffic scribed can't see:** inside VMs, or hidden behind a VPN or relay (see
  [Status and health](status-and-health.md#why-connections-have-no-program)).
- **Encrypted content.** scribed knows where data went, not what it was.

## Reporting a security problem

Please don't open a public issue. Contact the maintainer privately through
[GitHub](https://github.com/savex) and describe the problem; a fix comes before any public details.
