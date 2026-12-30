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

> **Status: preview.** scribe captures live traffic on Linux, macOS and Windows and runs as a service,
> with a terminal and a desktop interface. The latest build is the pre-release `v0.4.0-rc.1`.
> See [Project status](#project-status).

![The scribe desktop app: hosts contacted, by how much, how safely and when](docs/images/readme/desktop-hosts.png)

## Why use it

- **See everything.** Every outgoing connection is recorded, including connections to bare IP addresses.
- **Know who did it.** Each connection is linked to the program that opened it (with the native sensors).
- **Spot surprises.** After a learning period, scribe alerts you about hosts it has never seen.
- **Catch unencrypted traffic.** Plain HTTP and other unencrypted connections are flagged.
- **Keep your data private.** scribe stores connection details only, never the content of your traffic.

## How it works

scribe has two programs:

- **`scribed`** is a background service. It watches the network, records what it sees and raises alerts.
- **`scribe`** is the command-line tool. You use it to look at the data and change settings;
  `scribe tui` is its full-screen view. The optional desktop app shows the same in a window.

```mermaid
flowchart LR
    apps["Your programs"] -->|connect| os["Operating system"]
    os --> sensor["Sensor<br/>sees each new connection"]
    sensor --> enrich["Enrichment<br/>finds the host name"]
    enrich --> modules["Modules<br/>add details, e.g. the URL"]
    modules --> policy["Policy<br/>is this normal?"]
    policy --> storage[("Storage<br/>SQLite or PostgreSQL")]
    policy --> alerts["Alerts<br/>notification, log, webhook"]
    cli["scribe, scribe tui,<br/>desktop app"] <-->|local API| storage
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

Modules are built-in features that you can switch on or off
([configuration](docs/configuration.md#modules-modules)):

| Module | Default | What it adds |
|---|---|---|
| **URL tracking** (`url`) | on | the address of each plain HTTP request |
| **Encrypted DNS detection** (`encdns`) | on | which programs look up names over DNS over HTTPS, TLS or QUIC instead of the system's resolver |
| **Heartbeats** (`heartbeat`) | on | lets a central database notice a computer that stops reporting |
| **Kernel metrics** (`kperf`) | off | connection quality per host, and system counters; about 10–30 MB a day |
| **Full URLs inside TLS** (`tlsproxy`) | off | full `https` addresses, through a local proxy, only for the programs and hosts you choose |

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
- **History has limits**: a new install keeps connections for 7 days and at most 500 MiB, and alerts for
  90 days. Keep rules hold what matters to you longer, by program, host, port or type.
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
- Your data leaves the machine only if you set up a remote database or a webhook.
- Passwords and keys are never written in the config file. The config points to a protected file
  or to the system key store (macOS keychain, Windows DPAPI, Linux Secret Service);
  `scribed --set-secret <reference>` puts one there.

## Using scribe

Packages (`.deb`, `.rpm`, MSI, macOS `.pkg`) are on the
[releases page](https://github.com/savex/scribe/releases); [docs/install.md](docs/install.md) explains the
steps, and [Check a download](docs/check-a-download.md) how to verify the signatures. To build from source,
see [For developers](#for-developers).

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
scribe storage keep add --program /usr/bin/ssh   # keep these connections longer than the rest
scribe mode caution                 # switch mode
scribe storage status               # the history: size, how long it stays, keep rules
scribe storage prune --older-than 3d   # delete older connections now (shows what goes, then asks)
scribe interfaces                   # the network adapters capture uses; `set en0 en1` or `set --auto`
scribe alerts                       # list alerts, with the URL for plaintext requests
scribe alerts ack 12                # stop an alert from repeating
scribe alerts mute 12 --for 1d      # the same for a day only; `alerts unack 12` takes either back
scribe alerts prune --older-than 30d   # delete older alerts (shows how many, then asks)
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

Besides the command line, scribe has two interfaces with the same pages and keys:

- **`scribe tui`** runs in the terminal and is part of `scribe` everywhere, so it works over SSH too
  ([guide](docs/tui.md)).
- **The desktop app**, with an icon in the menu bar or system tray, is optional: a choice in the macOS
  installer, the `scribe-desktop` package on Linux, and a feature of the Windows MSI that is off until
  the app is code signed ([guide](docs/desktop.md)).

Members of the `scribe` group can look at everything; a change asks for an administrator's password.
The pictures show made-up data (`scripts/gen-readme-screenshots.sh` makes them).

### Desktop app

**Overview**: is everything running, what happened lately, and who talks the most.

![Desktop app: the Overview with counters, the latest alerts, connections per hour and the busiest hosts](docs/images/readme/desktop-overview.png)

**Hosts** (the picture at the top): every host contacted, with the type of its connections, how they were
protected, and a strip of its last 24 hours. The chart above shows the selected host's part of all connections.

**Alerts**: what looked unusual and why. Acknowledge an alert, mute it for a while, add its host to the
baseline, or delete old ones with *Clean up…*.

![Desktop app: the Alerts page with one alert's details open](docs/images/readme/desktop-alerts.png)

**Programs**: which program opened the connections; open one to see its hosts.

![Desktop app: the Programs page with one program's hosts open](docs/images/readme/desktop-programs.png)

**Kperf**: how the computer and its network are doing, live (the page of the `kperf` module).

![Desktop app, dark: the kperf page with the sections and the live summary](docs/images/readme/desktop-kperf.png)

### Terminal UI

The same Hosts page in `scribe tui`: a `top`-style summary, the pages as tabs, and the keys at the bottom.

![Terminal UI: the Hosts page with the 24-hour chart and the host list](docs/images/readme/tui-hosts.png)

Filters apply at once. What narrows a list stands above it, each with a ✕ to click; `X` clears them all.

![Terminal UI: Hosts showing only new HTTPS hosts, grouped by domain](docs/images/readme/tui-filtered.png)

`C` deletes old connections, or old alerts on the Alerts page. It counts first and deletes only on Enter.

![Terminal UI: the clean-up panel with the ages, the count, the history's size and the keep rules](docs/images/readme/tui-cleanup.png)

### Keys worth knowing

| Key | Does |
|---|---|
| `?` | every key |
| `/` | search hosts or programs |
| `f`, `t`, `x` | filter by state, by type, only what is active now |
| `g` | group hosts by domain |
| `s`, `<` `>`, `r` | sort, sort by the column beside, reverse |
| `d` | connections and bytes per second instead of totals |
| `v` | other columns: traffic, security or quality (from `kperf`) |
| Space, then `a` `b` `B` | mark rows, then acknowledge, add to or remove from the baseline |
| `m` | choose the mode: learn, caution or alert |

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
| Terminal UI and desktop app | Nearly done (phase 16): both have every page, the live view, filters, clean-up, the kperf page and elevation for changes; packaged (`scribe-desktop` on Linux, a choice in the macOS `.pkg`, an MSI feature off by default) and documented ([tui](docs/tui.md), [desktop](docs/desktop.md)). Checked by hand on macOS and Windows. Still to come: a hand check of the desktop app on Linux |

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
  module-kperf/         kernel and network metrics (feature `kperf`, off until enabled)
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
