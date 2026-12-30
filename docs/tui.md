# The terminal UI (`scribe tui`)

`scribe tui` is a full-screen view of scribed in the terminal: a `top`-style summary, the hosts,
alerts and programs, and a page for each module. It is built into the `scribe` command in every
package, installer and archive, so there is nothing extra to install. It works over SSH, which
makes it the interface for servers. The [desktop app](desktop.md) shows the same pages in a window.

## Start it

```bash
scribe tui
```

![The Hosts page of scribe tui](images/readme/tui-hosts.png)

You need to be able to read scribed: be in the `scribe` group (see [Install](install.md)), or use
`sudo`. Press `q` to quit.

| Option | What it does |
|---|---|
| `--page N` | open on page N (1 Keys, 2 Hosts, 3 Alerts, 4 Programs, then the module pages) |
| `--socket PATH` | talk to scribed at another socket (default: `SCRIBE_SOCKET`, else the system's) |
| `--ascii` | ASCII only, for terminals without block and line characters |
| `--no-mouse` | leave the mouse to the terminal (to select text); otherwise tabs, rows and keys are clickable |

`NO_COLOR=1 scribe tui` draws without colour. Narrow and short terminals (72 columns, 20 lines)
get fewer columns and rows rather than a broken layout.

## What is on the screen

- **Summary** (top five lines): scribed's state and mode, flows per second, hosts (new, plaintext,
  unresolved, alerts), the sensor and modules, the storage backends.
- **Tabs**: the pages; press their number or click them. Every module built in has a page; the ones
  that are off are marked `·off`. On Hosts, the tab also shows the active search or the program the
  list is filtered by (Esc clears it). The last tab, **Doctor**, says why scribe might not be
  working and what to do, also when scribed can't be reached.
- **Page**: the list for that page. Enter opens a host's details (programs, a chart of its
  connections, the URL requests the `url` module saw) or a program's hosts.
- **What narrows a list** stands on a line of its own above it: filters, type, search, program, grouping,
  marks and *following*. Click one (✕) to take just that away; `X` clears the filters and the search.
- **Status bar**: what just happened (a switch counting down, an error, a warning from scribed) and
  where you are connected.
- **Key line** (bottom): the keys for this page.

Page 1 (`?` or F1) lists every key, and the switches with their values.

## Keys

| Key | Does |
|---|---|
| `j` `k` `↑` `↓`, PgUp PgDn Home End | move |
| Enter / Esc | open / go back (Esc also cancels a switch) |
| `/` | search hosts or programs by name |
| `X` | clear every filter and the search of the list |
| `C` | clean up: old alerts on Alerts, old connections on Hosts and Programs (see [below](#cleaning-up)) |
| `m`, then `l` `c` `a` | choose the mode: learn, caution, alert (Esc keeps it); counts down like a switch. A mode you pick stays after a restart; when scribe.toml has another one, the question names it, and picking that one forgets yours |
| Alt+L, Alt+C, Alt+A | the same in one go (Option on a Mac; in a terminal, Option has to send Esc+, as in iTerm2's or Terminal's "Use Option as Meta key") |
| `a` | acknowledge the selected alert |
| `M`, then `1` `2` `3` | on Alerts: mute the alert for an hour, a day or a week |
| `u` | on Alerts: undo the last acknowledgement or mute, or open the selected silent alert again |
| `D` | on Alerts: everything known about the selected alert (`D` or Esc closes it) |
| `Enter`, `p` | on Alerts: show the alert's host / its program (Backspace goes back) |
| `A` | on Alerts: mark all listed, or none |
| `b` / `B` | add the host to the baseline / remove it |
| Space, `U` | mark rows (then `a`, `b` or `B` act on all of them after one confirmation) / clear the marks |
| `<` `>`, `r` | sort by the column before / after, reverse the order |
| Backspace | back to the alert or program a page was opened from |
| `F` | keep the cursor on the selected row while the order changes |
| `→` / `←` | open / close a program's hosts in place (Programs) |
| `e` | on a module's page: the command that turns it on or off (`sudo scribe modules enable\|disable <id>`; it restarts scribed) |
| `q` | quit |

**Switches** change a setting after a 3-second countdown in the status bar: press the key again for
the next value, Enter to apply now, Esc to cancel. Sorting, filters and grouping (`s` `f` `t` `x` `g`)
apply at once. Those for a list work on the page that shows it: on
Hosts all of them, on Programs `s` `d` `x` `v`, on Alerts `f`; `w` in a host's details. A key pressed
elsewhere changes nothing and says where it works.

| Key | Switch | Values |
|---|---|---|
| `h` | hibernate (changes scribed) | off / 15m / 1h / 4h |
| `i` | refresh | 1s / 2s / 5s / 10s |
| `w` | chart window | 1h / 24h / 7d |
| `s` | sort, at once | last seen / connections / sent / name |
| `f` | host filter, at once (on Alerts: open / acknowledged / all) | all / new / plaintext / unresolved / alerted |
| `t` | only hosts with connections of one type, at once | all / https / http / dns / ssh / … |
| `z` | freeze | live / frozen (stop redrawing to read) |
| `d` | counters | totals / per second |
| `x` | show, at once | all / active (hide what has nothing new) |
| `g` | group hosts, at once | by host / by domain |
| `v` | columns | traffic / security / quality (from `kperf`) |

View settings (refresh, sort, columns and the like) are kept per user in `tui.toml` in your
config folder; they never change scribed.

## Cleaning up

`C` opens a panel that deletes old alerts (on Alerts) or old connections (on Hosts and Programs).
scribed counts first; nothing is deleted before you press Enter.

![The clean-up panel of scribe tui](images/readme/tui-cleanup.png)

- `←` `→`, or a click, choose the age: 1, 3 (the default), 7, 30 or 90 days.
- `k` says whether what a keep rule holds goes too. It stays unless you change this.
- Esc goes back without deleting. So does any other key, which then does its own work.

Open alerts go too, but what you acknowledged or muted stays silent. The panel for connections also
shows the history's size, how long it stays and the keep rules; add or remove rules with
`scribe storage keep`. For other ages and for one host or program, use `scribe storage prune` and
`scribe alerts prune`.

## Changing things

Reading needs the `scribe` group. Changes (mode, hibernate, the baseline, acknowledging alerts,
clean-up) are checked by scribed itself:

- members of `scribe-admin`, and root / Administrators, may change things without a prompt;
- other members of `scribe` are asked for an administrator's password: polkit on Linux (in the
  desktop's own dialog, or `pkttyagent` in the terminal; the Keys page says which), Authorization
  Services on macOS (needs a desktop session, so not over SSH);
- on Windows, a UAC prompt runs the matching `scribe` command elevated (an action with no `scribe`
  command says to use an elevated terminal).

The terminal UI shows the config (secrets as `<set>`) but doesn't edit it; use the desktop app or
`scribe daemon config save` (see [Editing the file](configuration.md#editing-the-file)).

Every change is written to scribed's audit log with who made it and how it was allowed. See
[Who may call what](api.md#who-may-call-what).
