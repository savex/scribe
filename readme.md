# scribe

[![Tests](https://github.com/savex/scribe/actions/workflows/tests.yml/badge.svg)](https://github.com/savex/scribe/actions/workflows/tests.yml)
[![Release](https://github.com/savex/scribe/actions/workflows/release.yml/badge.svg)](https://github.com/savex/scribe/actions/workflows/release.yml)
[![Version tracking](https://github.com/savex/scribe/actions/workflows/version.yml/badge.svg)](https://github.com/savex/scribe/actions/workflows/version.yml)
[![Fuzz](https://github.com/savex/scribe/actions/workflows/fuzz.yml/badge.svg)](https://github.com/savex/scribe/actions/workflows/fuzz.yml)
![Rust 1.89+](https://img.shields.io/badge/rust-1.89%2B-orange.svg)
![Platforms](https://img.shields.io/badge/platforms-Linux%20%7C%20macOS%20%7C%20Windows-blue.svg)

**scribe watches every connection your computer makes to the outside world.**
It tells you which hosts are contacted, by which program, how often, and whether the traffic is encrypted.
It learns what is normal for your machine and warns you when something new or unusual appears.

> **Status: preview.** scribe captures live traffic on Linux, macOS and Windows and runs as a service.
> Signed packages come with each release. The terminal and desktop interfaces are written and packaged;
> hand checks of the desktop app remain. See [Project status](#project-status).

## Why use it

- **See everything.** Every outgoing connection is recorded, including connections to bare IP addresses.
- **Know who did it.** Each connection is linked to the program that opened it (with the native sensors).
- **Spot surprises.** After a learning period, scribe alerts you about hosts it has never seen.
- **Catch unencrypted traffic.** Plain HTTP and other unencrypted connections are flagged.
- **Keep your data private.** scribe stores connection details only, never the content of your traffic.

## How it works

scribe has two programs:

- **`scribed`** is a background service. It watches the network, records what it sees and raises alerts.
- **`scribe`** is the command-line tool. You use it to look at the data and change settings.

```mermaid
flowchart LR
    apps["Your programs"] -->|connect| os["Operating system"]
    os --> sensor["Sensor<br/>sees each new connection"]
    sensor --> enrich["Enrichment<br/>finds the host name"]
    enrich --> modules["Modules<br/>add details, e.g. the URL"]
    modules --> policy["Policy<br/>is this normal?"]
    policy --> storage[("Storage<br/>SQLite or PostgreSQL")]
    policy --> alerts["Alerts<br/>notification, log, webhook"]
    cli["scribe CLI"] <-->|local API| storage
```

### 1. The sensor sees a new connection

Each operating system has its own sensor. It reports the destination, the program and the first bytes the program sends.

| System | Sensor | Knows the program? |
|---|---|---|
| Linux | eBPF | Yes |
| Windows | ETW | Yes |
| macOS | Packet capture where macOS names the program of each packet, with the system's socket table as the fallback | Yes |
| Any of them | Packet capture (libpcap / Npcap) | No (fallback) |

### 2. Enrichment finds the host name

A connection starts with an IP address only. scribe looks for the real name in this order:

```mermaid
flowchart LR
    a["TLS server name<br/>(HTTPS, QUIC)"] -->|not found| b["HTTP Host header"]
    b -->|not found| c["Name from the sensor"]
    c -->|not found| d["Recent DNS answer<br/>for this IP"]
    d -->|not found| e["Keep the IP,<br/>mark it unresolved"]
```

It also notes how the traffic is protected: **TLS**, **QUIC** or **plaintext**.
This is decided from the first bytes of the connection, never from the port number.
Some sites hide their real name with Encrypted Client Hello (ECH).
scribe then records the public name it can see and marks the connection as `ech`.

### 3. Modules add details

Modules are built-in features that you can switch on or off.
**URL tracking** (on by default) records the address of each plain HTTP request.
**Encrypted DNS detection** (off by default) shows which programs look up names over DNS over
HTTPS, TLS or QUIC instead of the system's resolver.
**Heartbeats** (off by default) let a central database notice a computer that stops reporting.
**Kernel metrics** (`kperf`, off by default and not yet in default builds) adds connection quality per
host and system counters: about 10–30 MB a day at the default interval (see
[configuration](docs/configuration.md#modules-modules)).

### 4. The policy decides if it is normal

scribe keeps a list of known hosts, called the **baseline**. It works in one of three modes:

| Mode | What happens |
|---|---|
| **learn** | Records everything and fills the baseline. No alerts. |
| **caution** | Alerts on unknown hosts that look unusual, and on any unencrypted traffic. |
| **alert** | Alerts on every host that is not in the baseline. |

A typical setup learns for a week, then switches to caution by itself:

```mermaid
flowchart LR
    learn["learn<br/>(e.g. 7 days)"] -->|automatic| caution["caution"]
    caution -->|your choice| alert["alert"]
```

In caution mode, a host looks unusual when, for example, a program connects to a bare IP address,
uses an uncommon port, or uses a random-looking name.

### 5. Storage and alerts

- Data is kept in a local **SQLite** database by default. **PostgreSQL** can collect data from many machines.
- If storage is down for a while, scribe keeps the data on disk and sends it later.
- Alerts go to **desktop notifications** (`scribe notify`, started at login), the **log** and
  **webhooks** (JSON signed with HMAC-SHA256, HTTPS only). Repeated alerts for the same host are
  grouped, and each output is rate-limited, so you are not flooded.
- **Threat lists** can be local files or downloads, checked by a pinned hash or a minisign
  signature; a list that fails its checks never replaces the last good one.

## Privacy

- scribe never stores the content of your traffic. It stores who you talked to, when and how much.
- For plain HTTP, URL values are hidden by default. You choose how much of a URL is kept:

| Setting | `http://api.example.com/v1/users/1234?token=abc&lang=en` is stored as |
|---|---|
| `full` | `…/v1/users/1234?token=abc&lang=en` |
| `redact_values` (default) | `…/v1/users/1234?token=<redacted>&lang=<redacted>` |
| `strip` | `…/v1/users/1234` |
| `path_only` | `…/v1/…` |
| `hash` | `…/v1/users/1234?<hash:a41f9c>` (repeats can be matched, values cannot be read) |

- User names and passwords inside URLs are always removed.
- Data leaves the machine only if you set up a remote database or a webhook.
- Passwords and keys are never written in the config file. The config points to a protected file
  or to the system key store (macOS keychain, Windows DPAPI, Linux Secret Service);
  `scribed --set-secret <reference>` puts one there.

## Using scribe

Packages (`.deb`, `.rpm`, MSI, macOS `.pkg`) come with the next release; see [docs/install.md](docs/install.md).
Until then, build from source (see [For developers](#for-developers)).

Check your settings, then start the service:

```sh
scribed --check-config                     # show the settings in use and exit
scribed --config /etc/scribe/scribe.toml   # run until stopped
```

Daily use (`scribe` talks to `scribed` over a local socket; members of the `scribe` group may read,
root and `scribe-admin` may also change things, `scribe` members from `scribe tui` after an
administrator's password):

```sh
scribe status                       # is scribed running, and how busy is it?
scribe tui                          # full-screen view: hosts, alerts, programs, modules, live
scribe hosts                        # hosts seen, with counters and flags
scribe hosts --hourly example.com   # one host's traffic per hour
scribe hosts --only new --sort last_seen   # hosts not on the baseline, newest first
scribe hosts --type ssh             # hosts reached over SSH (SSH? = a guess from the port)
scribe programs                     # programs by connections, with their new hosts
scribe mode caution                 # switch mode
scribe storage status               # the history: size, how long it stays, keep rules
scribe storage prune --older-than 3d   # delete older connections now (shows what goes, then asks)
scribe interfaces                   # the network adapters capture uses; `set en0 en1` or `set --auto`
scribe alerts                       # list alerts, with the URL for plaintext requests
scribe alerts ack 12                # stop an alert from repeating
scribe alerts mute 12 --for 1d      # the same for a day only; `alerts unack 12` takes either back
scribe alerts --watch               # new alerts as they happen
scribe notify                       # desktop notifications (see packaging/README.md for login)
scribe baseline add example.com     # mark a host as known
scribe url list --host example.com  # plaintext requests the URL module stored
scribe encdns list                  # programs using encrypted DNS (encdns module)
scribe tlsproxy list                # full https addresses of programs pointed at its proxy (tlsproxy module)
scribe hosts --quality              # add round-trip time and retransmits per host (kperf)
scribe metrics show kperf.srtt_ms --host example.com   # a metric over time
scribe kperf status                 # what kperf collects and from where
scribe kperf live net sched         # kperf's counters as they change, nothing stored
scribe kperf capture --every 1s --for 5m   # store every second for five minutes
scribe daemon hibernate --for 30m   # pause processing for a while
scribe daemon health                # healthy / degraded / unhealthy, for scripts
scribe daemon config                # the running config, secrets shown as <set>
scribe audit verify                 # check the tamper-evident audit trail
```

Most commands take `--json`.

### Configuration

scribe reads one file, `scribe.toml`. An empty file is fine: every setting has a safe default.

| System | Default location |
|---|---|
| Linux | `/etc/scribe/scribe.toml` |
| macOS | `/Library/Application Support/scribe/scribe.toml` |
| Windows | `scribe.toml` next to `scribed.exe` |

A small example:

```toml
mode = "learn"

[policy]
learn_for = "7d"      # learn for a week ...
then = "caution"      # ... then switch to caution

[modules.url]
query = "redact_values"
```

Every setting is explained in [docs/configuration.md](docs/configuration.md), with all defaults in
[config/scribe.toml](config/scribe.toml).

## User interfaces

Besides the command line, scribe has two interfaces on the same local API (plan phase 16,
[ui-spec.md](workfiles/ui-spec.md)): `scribe tui` in the terminal, inside `scribe` everywhere
([guide](docs/tui.md)), and a desktop and tray app: the `scribe-desktop` package on Linux, a choice
in the macOS installer, a feature of the Windows MSI that is off by default until the app is code
signed ([guide](docs/desktop.md)). Both draw from one shared Rust crate, so they behave the
same. They are read-only for members of the `scribe` group; a change asks the system for an
administrator (polkit on Linux, Authorization Services on macOS, UAC on Windows). The examples
below come from the interfaces' tests, drawn from the mock API's made-up data: the desktop app's
screenshots (`ui/tests/visual/screens/`) and the terminal UI's expected screens (`testdata/ui/tui/`).

**Desktop and tray app** (Tauri 2 with Svelte 5; [mockup](workfiles/ui_mockup/tauri.html)): a five-line summary
at the top, one page per module, and switches such as mode that apply after a 3-second countdown
in the status bar. Changes ask for an administrator's password.

![Desktop app: the Hosts page with the summary, the host list, the status bar and the key line](ui/tests/visual/screens/darwin/hosts-light.png)

The tray icon's popover: the state, mode, connections, open alerts and the latest alert.

![Desktop app: the tray popover](ui/tests/visual/screens/darwin/tray-typical.png)

**Terminal UI** (`scribe tui`; [mockup](workfiles/ui_mockup/tui.html)): the same layout
for servers over SSH, with a `top`-style summary and a HIEW-style key line.

Both have the same live-view keys, after htop, atop and nettop: `d` shows connections and bytes
per second instead of totals, `x` hides hosts and programs with nothing new, `F` keeps the cursor
on its row while the order changes, `<` `>` change the sort column and `r` reverses it (on the
desktop a click on a column header does the same), Space marks rows and `U` clears the marks, so
`b` / `B` / `a` act on all of them after one confirmation, `→` / `←` open and close a program's
hosts in place, and `g` folds hosts under their domain. Items past a limit (drops, a sensor or
store not `ok`, a growing spool) turn yellow or red, and hosts, programs and new flows per second
have trend lines.

The Hosts page of `scribe tui` (100 × 30, blank lines left out):

```text
scribe 0.1.0 - 09:00:00 up 1d 0:00, ● running, mode caution, profile —, refresh 2s
Flows:  18,342 total, 2.4 new/s, 0.0 payload/s, 0.0 dns/s, 0 dropped, 0 quic held
Hosts:  5 total, 3 new, 2 plaintext, 1 unresolved, 1 alerts open, 1 acked
Sensor: linux-ebpf ok  Mods: url
Store:  state sqlite ok · local-history sqlite ok · central postgres degraded (spooling: 1,204 event
 1 Keys  2 Hosts  3 Alerts  4 Programs  5 Url
────────────────────────────────────────────────────────────────────────────────────────────────────
 host              type                conns     sent  last▼ security  last 24 h    flags
 api.example.com   HTTPS               1,532     7.0M  0s    tls       ······▒▒▒▓▓█
 198.51.100.7      Other                   4      64B  30s   plain     ···········░ new unres alert
 an-extremely-lon… HTTPS?                  1     517B  1m    tls       ···········░ new
 docs.example.com  HTTPS                   1     517B  5m    tls       ···········░ new
 plain.example.com HTTP, HTTPS            12      20K  50m   tls·plain ··········░░ alert
 5 hosts · sorted by last seen (s < > r) · filter all (f) · Enter details · b baseline · / search
────────────────────────────────────────────────────────────────────────────────────────────────────
 ! sink_spooling: central: spooling 1,204 events               connected · /var/run/scribe/api.sock
1Keys   2Hosts  3Alerts 4Procs  5Url    mMode   iIntvl  hHiber  dPerSec xActive FFollow qQuit
```

Both have a **kperf** page for the kernel metrics module ([kperf-spec.md](workfiles/kperf-spec.md)):
the summary and the sections (CPU, scheduler, system calls, file systems, disk, network, memory,
tracepoints) with their modes, the selected one's live view beside them with trend lines, and the
captures; `c` captures the selected section every second. The `v` switch shows other columns on
the host and program lists: *security* (TLS, ECH, score, flags) or *quality* (handshake time,
round-trip time and retransmits from kperf's last hour).

![Desktop app, dark: the kperf page with the sections, the summary and the captures](ui/tests/visual/screens/darwin/kperf-dark.png)

## Documentation

The [docs](docs/README.md) folder has guides in plain language:
[how scribe works](docs/how-it-works.md), [install](docs/install.md),
[the terminal UI](docs/tui.md), [the desktop app](docs/desktop.md),
[checking a download](docs/check-a-download.md),
[status and health](docs/status-and-health.md), [troubleshooting](docs/troubleshooting.md),
[configuration](docs/configuration.md), [privacy](docs/privacy.md), [security](docs/security.md),
[many computers with Postgres](docs/fleet-postgres.md), the [local API](docs/api.md),
[writing a module](docs/writing-a-module.md) and the [tech stack](docs/tech-stack.md).

## Project status

| Part | State |
|---|---|
| Configuration, logging, service start and stop | Done |
| Module framework and URL tracking | Done |
| Local storage (SQLite), buffering and retention | Done |
| Host names from TLS, QUIC, HTTP and DNS | Done |
| Policy engine and alert rules | Done |
| The daemon pipeline: counters, alerts, hibernation, config reload, audit trail | Done |
| Running as a service (systemd, launchd, Windows) | Done |
| Live capture with the pcap sensor (every system), with the process of each connection from the system's socket table | Done |
| Command-line queries and the local API (Unix socket, Windows named pipe) | Done |
| Alert outputs (notifications, log, webhook), threat-list downloads, OS key stores | Done |
| Native sensors for Linux (eBPF) and Windows (ETW); macOS uses packet capture with the program of each packet | Done |
| PostgreSQL: a central history and a shared state store | Done |
| Installers: `.deb`, `.rpm`, MSI, macOS `.pkg`; signed releases | Done (first signed release `v0.4.0-rc.1`, 2026-12-19) |
| Encrypted DNS detection module | Done |
| Hardening: load tests, fuzzing, security review | Mostly done: under 2 % of one core at 50 new connections/s on macOS and Linux, about 13–14 % at 1,000/s, about 31 MiB of memory at most; 735 million fuzz inputs without a crash; review against the security design done; a 24-hour soak test on Linux met the targets (2026-12-20) |
| Kernel metrics module (`kperf`) | Done (2026-12-18; built by default, off until enabled) |
| Full URLs inside TLS (`tlsproxy`) | Done (2026-12-29; a local proxy for programs and hosts you choose, off until enabled) |
| Terminal UI and desktop app | In progress (phase 16): `scribe tui` and the desktop app have every page, the live view, the kperf page and elevation for changes; tested with view models, browser flows and screenshots, and a smoke test of the built app; packaged (`scribe-desktop` on Linux, a choice in the macOS `.pkg`, an MSI feature off by default) and documented ([tui](docs/tui.md), [desktop](docs/desktop.md)). Checked by hand on macOS and Windows. Still to come: a hand check on Linux and the first release with it |

Details: [workfiles/status.md](workfiles/status.md), [workfiles/plan.md](workfiles/plan.md),
[load tests](workfiles/load-test.md) and the [security review](workfiles/security-review.md).
Changes: [changelog.md](changelog.md).

## For developers

scribe is a Rust workspace (Rust 1.89 or newer).

Build scripts for each system (`doctor` lists what's missing):

```sh
scripts/build/macos.sh check          # macOS, also from Xcode; release → dist/
scripts/build/linux.sh check          # Linux in a container on macOS (Apple container, docker or podman)
scripts/build/linux.sh --native test  # Linux directly (CI runner, WSL2)
```

```powershell
pwsh -File scripts\build\windows.ps1 check   # Windows x64
```

In VSCodium (or VS Code), **Terminal → Run Task** has the same commands: `local: …` runs this system's
script, `linux container: …` the Linux build container, and `ci: Tests workflow (local)` the checks to pass
before a commit. The debug configurations build and start `scribed`, `scribe` or a crate's tests under CodeLLDB.

Or with cargo directly:

```sh
cargo build                                           # SQLite storage only
cargo build --features postgres                       # add PostgreSQL
cargo nextest run --workspace --all-features          # all fast tests (or: cargo test)
cargo run -p scribe-test-support --bin gen-fixtures   # regenerate test captures and fuzz seeds
cargo run --release -p scribe-tests --bin scribe-load -- --rate 50 --check   # load test (NFR-1 – NFR-4)
scripts/soak.sh start                                 # 24 h soak (NFR-5); scripts/soak.sh status to check it
scripts/soak.sh start --squeeze 24                    # the same 24 h squeezed into 1 h (faster clock, 24x traffic)
```

For a local run, keep data in a folder you own and log to the terminal:

```toml
data_dir = "/tmp/scribe"
[log]
file = ""
```

```sh
SCRIBE_LOG=debug cargo run --bin scribed -- --config my.toml
```

Exit codes: `0` success, `1` failure, `2` usage or configuration error.

### Code layout

```
crates/
  core/                 shared types: flow events, modes, sensor interface, clock
  enrich/               host names from TLS, HTTP, DNS and QUIC; security detection
  policy/               modes, scoring, threat lists, alert dedupe
  alerts/               alert outputs: log, webhook, rate limits
  net/                  outgoing HTTPS for webhooks and threat lists
  secrets/              secret references and key generation
  process/              program of each connection from the system's socket table
  sensor-linux/         eBPF sensor (Linux)
  sensor-windows/       ETW sensor (Windows)
  sensor-pcap/          libpcap / Npcap fallback
  storage-api/          storage interfaces
  storage-manager/      writers, spool, outage buffer, cache
  storage-sqlite/       default storage
  storage-postgres/     PostgreSQL storage (feature `postgres`)
  module-api/           interface for modules
  module-url/           URL tracking module (feature `url`, on by default)
  module-heartbeat/     heartbeats for a central sink (feature `heartbeat`, enabled in config)
  module-encdns/        encrypted DNS detection (feature `encdns`, enabled in config)
  module-tlsproxy/      full URLs inside TLS through a local proxy (feature `tlsproxy`, off until enabled)
  *-conformance/        test suites every storage backend, sensor and module must pass
  test-support/         test helpers, packet builders, fixture generator
  daemon/               the scribed service
  api/                  local API: protocol, socket / named-pipe transport, caller identity
  cli/                  the scribe command
proto/                  gRPC protocol files
macos/                  Network Extension (optional, later)
ui/                     optional desktop app (Tauri 2 shell in src-tauri/, Svelte 5 front end)
config/                 default configuration
testdata/               sample captures, scenarios, database snapshots
fuzz/                   fuzz targets and seeds
tests/                  smoke, integration, scenario and end-to-end tests; the load tool scribe-load
workfiles/              specification, plan, diagrams, test approach, status
```

To add a feature, write a module in `crates/module-*` that passes `scribe-module-conformance`
(design: [workfiles/specs.md](workfiles/specs.md) section 7.4).
How tests are organised: [workfiles/test-approach.md](workfiles/test-approach.md) and
[workfiles/test-list.md](workfiles/test-list.md).
Agreed decisions and config values: [.claude/skills/scribe-conventions/SKILL.md](.claude/skills/scribe-conventions/SKILL.md).
Rules for AI assistants: [CLAUDE.md](CLAUDE.md).

### Versions and releases

Versions come from git tags (`v1.2.0`, `v1.3.0-rc.1`). `scribe --version` shows the nearest tag,
for example `1.2.0+3.gabc1234` three commits after `v1.2.0`.
Use [`scripts/version.sh`](scripts/version.sh) to check versions; `scripts/version.sh versions` shows whether
the latest tag, `Cargo.toml` and `changelog.md` agree.

To release, run the **Bump version** workflow. It picks the next version after the highest one it knows,
writes it to `Cargo.toml` and `changelog.md`, tags `main` and starts **Release**, which builds
Linux, macOS and Windows binaries and publishes a GitHub Release.

### CI workflows

| Workflow | Runs on | What it does |
|---|---|---|
| Tests | manual | Format, lint, minimum Rust version, tests on 3 systems, SQLite and PostgreSQL |
| Release | `v*` tag | Verify, test, build, publish |
| Version tracking | push to `main` | Checks `Cargo.toml` against tags |
| Bump version | manual | Next version, changelog section, tag, start Release |
| Sensor tests | manual | Sensor suite with real privileges on 3 systems |
| Fuzz | manual | Fuzzes the packet parsers |
| UI tests | manual | Desktop app against a mock API |
| End-to-end | manual | Install, modes, upgrade and uninstall from release packages |

## License

scribe is licensed under either of

- [Apache License, Version 2.0](LICENSE-APACHE)
- [MIT license](LICENSE-MIT)

at your option. The eBPF programs loaded into the Linux kernel (`crates/sensor-linux/src/bpf/`) are
`GPL-2.0-only OR BSD-2-Clause`, since the kernel only lets GPL-compatible programs use some of its helpers.

Unless you state otherwise, any contribution you submit for inclusion in scribe, as defined in the
Apache-2.0 license, is dual licensed as above, without any additional terms or conditions.
