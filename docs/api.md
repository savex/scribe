# Local API

scribed serves a gRPC API to programs on the same computer. The `scribe` command uses it; so can your
own scripts and tools.

- **Definitions:** [`proto/scribe/v1/api.proto`](../proto/scribe/v1/api.proto) (service `scribe.v1.Scribe`)
  and [`proto/scribe/v1/modules/url.proto`](../proto/scribe/v1/modules/url.proto) (service `scribe.v1.modules.url.Url`).
- **API version:** 1 (`Status.api_version`). It goes up only on a change that breaks clients.

## Connecting

| System | Address |
|---|---|
| Linux | Unix socket `/run/scribe/api.sock` |
| macOS | Unix socket `/var/run/scribe/api.sock` |
| Windows | Named pipe `\\.\pipe\scribed` |

There is no network port. Set another path with `[api] socket`.

## Who may call what

The system tells scribed who is calling; no tokens or passwords.

| Caller | May |
|---|---|
| Members of `scribe` | read calls; control calls from `scribe tui` after an administrator's password (Linux, macOS) |
| Members of `scribe-admin` (`[api] admin_group`), root, Administrators | read and control calls |
| Anyone else | can't open the socket |

Every control call is stored as an audit event, refused ones too.

**Elevation.** A member of `scribe` who isn't root or in `scribe-admin` may still make a control call
once the system says yes; root and `scribe-admin` are never asked.

- **Linux:** scribed asks polkit about the calling process (action `io.github.savex.scribe.control`,
  policy in `/usr/share/polkit-1/actions/`). Your polkit agent asks for an administrator's password,
  which polkit then keeps for a few minutes. With no agent (an SSH session), run
  `pkttyagent --process <pid>` in another terminal; `scribe tui` names the pid. This applies to the
  `scribe` command too.
- **macOS:** `scribe tui` asks for an administrator's password (Authorization Services right
  `io.github.savex.scribe.control`, kept 5 minutes) and sends the proof with the call, only to a
  scribed run by root; scribed checks it without asking again. Without a desktop session (SSH) use
  `sudo` or join `scribe-admin`.
- **Windows:** start the terminal as administrator (Run as administrator); scribed asks nothing.

The audit event names how the call was allowed (`elevated=polkit`, `authorization` or `uac`). A refusal
is `permission denied` with the metadata `scribe-elevation` saying why: `denied`, `dismissed`,
`no-agent`, `no-proof`, `unavailable` or `timeout`.

## Conventions

- Times are Unix epoch milliseconds (`*_ms`); durations are whole seconds (`*_s`).
- Lists take `offset` and `limit` (`0` = all remaining) and return `total`.
- Limits per connection: messages up to 4 MiB, 16 calls at once, 8 open streams, 30 s per call.

## Read calls

| Call | Returns | CLI |
|---|---|---|
| `GetStatus` | Version, mode, sensor, storage, counters, warnings (`critical`), modules | `scribe status` |
| `Health` | `level` (healthy, degraded, unhealthy) and `reasons` | `scribe daemon health` |
| `ListHosts(name_contains, offset, limit, sort, filter, process, conn_type)` | Hosts with counters, programs, TLS/plaintext flags. `sort`: `name` (default), `last_seen`, `connections`, `sent` (newest / largest first); `filter`: `all`, `new` (not on the active profile's baseline), `plaintext`, `unresolved`, `alerted`; `process`: only hosts that program reached; `conn_type`: only hosts with a connection of that type (`Host.types`: `https`, `dns`, `ssh`, …, with how many the content showed) | `scribe hosts [--sort] [--only] [--process] [--type]` |
| `ListProcesses(offset, limit, sort)` | Programs with their host count, connections, bytes sent, hosts not on the baseline and first / last seen; `sort`: `connections` (default), `hosts`, `sent`, `new_hosts`, `last_seen`, `name` | `scribe programs` |
| `ListHostHours(host, since_ms)` | One host's counters per hour (default: last 24 h) | `scribe hosts --hourly` |
| `ListRowHours(kind, names, since_ms)` | The same counters for up to 2,000 `hosts` or `programs` (by path) in one call; names without traffic are left out | the lists of `scribe tui` and the desktop app |
| `ListAlerts(offset, limit, since_ms)` | Stored alerts | `scribe alerts` |
| `WatchAlerts` | Stream of new alerts | `scribe alerts --watch`, `scribe notify` |
| `GetBaseline(profile)` | Known hosts, each `learned` or `manual` | `scribe baseline` |
| `Export` | Stream of all hosts and baseline entries | `scribe export` |
| `VerifyAudit` | Checks the audit chain; lists gaps and changed records | `scribe audit verify` |
| `ListModules`, `GetModule(id)` | Module state, health, drops, what it is for (`description`), the module's own status as JSON (`details_json`, e.g. kperf's) and the conditions it raised (`conditions`: kperf's health checks, also in `Health` and `GetStatus`) | `scribe modules`, `scribe kperf status` |
| `WatchModule(module, views, every_ms)` | Stream of live frames (`ts_ms`, `samples`, `notes`) every step (250–10,000 ms, default 1,000) from a module's live view (`Module::live`); nothing is stored. The first frame answers the call: `NOT_FOUND` for no such module, `UNIMPLEMENTED` for one without a live view, `INVALID_ARGUMENT` for a view it refuses (kperf: a section that is `off`; its extra view `interval` beside a section adds the last interval's per-host times and run-queue latency), `FAILED_PRECONDITION` when it isn't running | `scribe kperf live` |
| `ListCaptures(module, since_ms)` | A module's captures: the running one, then those that ended, newest first (from each capture's stored summary `<module>.capture`; default: last 30 days) | `scribe kperf captures` |
| `QueryMetrics(name, labels, since_ms, until_ms, limit)` | Samples of one metric matching every label given, the newest `limit` (at most 20,000) oldest first, with the `total` that match (default: last hour) | `scribe metrics show`, `scribe hosts --quality` |
| `ListMetricSeries(prefix, since_ms)` | Stored series, one per name and label set, with sample count and time span (default: last day, at most 5,000) | `scribe metrics list` |
| `ListInterfaces` | The capture adapters (`name`, `description`, `addresses`, `connected`, `captured`), the adapters chosen (`chosen`, empty = every connected one) and where that choice comes from (`source`: `config`, `scribed` or `auto`); empty for a sensor without adapters | `scribe interfaces` |
| `GetStorage` | What each history sink takes (`bytes`, `file_bytes`, `records` by kind, `oldest_ms`), how long records stay (`history_s`, `alerts_s`, `audit_s`; 0 = forever), `max_size`, and the keep rules (`id` 0: from scribe.toml) | `scribe storage status` |
| `GetConfig` | The running config as TOML, secret values, references and URL passwords shown as `<set>`; its file and load time | `scribe daemon config` |
| `GetConfigFile` | The config file's own text (comments kept), secrets as `<set>`; its path, a SHA-256 `fingerprint` of its bytes and a `note` on which settings an editor may change (empty path: scribed runs with defaults) | `scribe daemon config file` |
| `CheckConfig(toml, fingerprint)` | Checks an edited text (at most 1 MiB) as scribed would load it, nothing written: `problems` (line, column, message; never quoting a secret), the sections a reload `applied` at once and those that `needs_restart`, the `locked` settings it changes (changed only in the file, with scribed stopped) and whether the file changed since that fingerprint (`stale`); `ok` when it may be saved | `scribe daemon config check` |
| `Url.List(host, limit, since_ms)` | Stored plaintext HTTP requests (URL module only) | `scribe url list` |
| `Encdns.List(resolver, since_ms)` | Encrypted DNS use per resolver, protocol and program, from the newest 10,000 connections (encdns module only) | `scribe encdns list` |
| `Tlsproxy.List(host, limit, since_ms)` | Stored requests of decrypted connections, with the program (tlsproxy module only) | `scribe tlsproxy list` |
| `Tlsproxy.Certificate` | The proxy's certificate as PEM, never its key (tlsproxy module only) | `scribe tlsproxy ca` |

The standard `grpc.health.v1.Health` service is served too, with the same answer as `Health`.

## Control calls

| Call | Does | CLI |
|---|---|---|
| `SetMode(mode)` | Switches to `learn`, `caution` or `alert` | `scribe mode <mode>` |
| `AckAlert(id)` | Acknowledges an alert so it stops repeating | `scribe alerts ack <id>` |
| `MuteAlert(id, for_s)` | Silences an alert's host and program for one minute to one year | `scribe alerts mute <id> --for 1d` |
| `UnackAlert(id)` | Opens an acknowledged or muted alert again | `scribe alerts unack <id>` |
| `EditBaseline(add, remove)` | Adds or removes known hosts | `scribe baseline add` / `rm` |
| `Reset(counters, caches, config)` | Zeroes counters, clears caches, reloads the config (none set = all); says which config keys need a restart | `scribe daemon reset` |
| `Hibernate(for_s)` | Pauses processing; wakes up on its own (default and maximum `[daemon] max_hibernate`) | `scribe daemon hibernate` |
| `Wakeup` | Resumes processing | `scribe daemon wakeup` |
| `SetInterfaces(names)` | Captures on these adapters (empty: every connected one) and keeps the choice across restarts until `[sensor] interfaces` changes; `INVALID_ARGUMENT` names an unknown adapter, `FAILED_PRECONDITION` when the sensor has none | `scribe interfaces set` |
| `PruneAlerts(older_than_s, filter, include_kept, dry_run)` | Deletes alerts now, open ones too: by age, or those `filter` picks; what a keep rule holds only with `include_kept`. Acknowledgements and mutes stay. `dry_run` only counts and is a read call | `scribe alerts prune` |
| `PruneHistory(older_than_s, max_size, filter, include_kept, compact, dry_run)` | Deletes connections and module records now: by age, down to a size, or what `filter` picks. Never alerts, the audit log or (without `include_kept`) what a keep rule holds. `dry_run` only counts and is a read call | `scribe storage prune` |
| `EditKeepRules(add, remove)` | Adds keep rules (the same filter again changes its time; `for_s` 0 = forever) and removes added ones by id | `scribe storage keep add` / `rm` |
| `StartCapture(module, views, every_ms, for_ms, dry_run)` | Starts a timed capture: the module's live view stored every step (250–60,000 ms) for `for_ms` (up to the module's `capture_max`), labelled `capture = <id>`; `dry_run` only checks it and returns the estimate (`series`, `expected_rows`). One at a time: `ALREADY_EXISTS` names the running one | `scribe kperf capture` |
| `StopCapture` | Ends the running capture early (`NOT_FOUND` when none runs) | `scribe kperf capture --stop` |

Saving a config edit and turning modules on or off are not API calls: scribed can't write its own
file. The `scribe` command does it as an administrator (`scribe daemon config save`, `scribe
modules enable|disable`): it checks with `CheckConfig`, replaces the file, then reloads with
`Reset(config)` (audited) and restarts scribed when needed.

## Example

With [grpcurl](https://github.com/fullstorydev/grpcurl) on Linux or macOS, from the repository root:

```bash
grpcurl -plaintext -unix -import-path proto -proto scribe/v1/api.proto /var/run/scribe/api.sock scribe.v1.Scribe/GetStatus
```

```bash
grpcurl -plaintext -unix -import-path proto -proto scribe/v1/api.proto -d '{"limit": 10}' /var/run/scribe/api.sock scribe.v1.Scribe/ListAlerts
```

Most commands also print JSON with `--json`, which is often simpler than calling the API.
