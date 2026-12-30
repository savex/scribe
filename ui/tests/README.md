# UI tests

The UI talks to `scribed` only through the local API, so every UI test runs against
`MockApiServer` and never needs a daemon, capture rights or real traffic.

| Folder | Tool | Contents |
|---|---|---|
| `components/` | Vitest + Testing Library | Host table, counters, mode switch, alert list, live view, trees, kperf page; empty / loading / error states |
| `e2e/` | Playwright, Chromium | The built pages with the Tauri IPC mocked from the view-model fixtures (`e2e/app.ts`): switch mode, acknowledge an alert and add its host to the baseline, the confirmation of marked rows, search, filter, clicks and sort headers, the kperf page, column sets; each key or click must reach the app as its command |
| `visual/` | Playwright screenshots | The main pages light and dark, the smallest window (900 × 600), long host names, the tray popover; kept per platform in `visual/screens/<platform>/` |
| `readme/` | Playwright, own config | Not a test: writes the readme's pictures (`scripts/gen-readme-screenshots.sh`) |
| `smoke/` | `tauri-driver` (plain WebDriver) | The built app against `scribe-mock-api`: it opens, lists the hosts, applies a view switch (Linux and Windows in the UI tests workflow; macOS by hand) |
| `mocks/api-scenarios/` | JSON | What the mock API returns for each scenario below |
| `mocks/view-models/` | JSON | Desktop screens `scribe-ui-core` makes from the scenarios (generated, see below) |

```bash
npm test                                          # Vitest
npm run e2e                                       # Playwright: flows and screenshots (builds dist/ first)
npx playwright test tests/visual --update-snapshots   # after a deliberate change to how a page looks
```

Screenshots differ between systems (fonts), so each platform keeps its own; the UI tests workflow
checks the `linux` ones. When they are missing, the workflow writes them and uploads them as the
artifact `screenshots-linux` (also with the *update-screenshots* input): commit that folder. The
smoke test needs the built app and mock, `tauri-driver` and, on Windows, the `msedgedriver` of the
installed WebView2: `APP=… MOCK_API=… node tests/smoke/desktop.ts`.

View-model fixtures are written by `SCRIBE_WRITE_VIEW_MODELS=1 cargo nextest run -p
scribe-ui-desktop fixture` and checked by the same test; never edit them by hand.

## Mock API scenarios

Each JSON file sets the mock's responses. The API sections (`status`, `hosts`, `alerts`, `baseline`,
`processes` (a `ProcessPage`; without it the mock adds up the hosts each program reached), `config_file` (a `ConfigFile`: the redacted file the Settings editor opens; `CheckConfig` checks edits against it without scribed), `config` (a
`ConfigReply`), an alert `template`, a `status_override`, `live` (`LiveFrame` lists by `<module>` or
`<module>/<view>`, what `WatchModule` streams), `metrics` (`MetricPoint` lists by metric, what `QueryMetrics`
returns), `captures` (a `CaptureList`) and `capture_series`) are the messages of `proto/scribe/v1/api.proto` as JSON: same field
names, times as epoch milliseconds (`*_ms`). The smoke test `ui_mocks` parses every file against them and
refuses unknown fields, so the mocks change together with `proto/`. `degraded` is a health result, never a
`run_state` (`running` or `hibernating`).

`MockApiServer` (`crates/test-support`, feature `mock-api`) serves a scenario over the real transport;
control calls change its state. For UI development:

```bash
cargo run -p scribe-test-support --features mock-api --bin scribe-mock-api -- typical /tmp/scribe-mock.sock
```

then `SCRIBE_SOCKET=/tmp/scribe-mock.sock scribe status` (or point the UI at the socket). `connect`,
`stream` and `timeline` are for the UI's own harness and aren't played by the mock server.

| File | Proves the UI handles |
|---|---|
| `daemon-down.json` | Connection refused: clear message, retry, no crash |
| `empty-first-launch.json` | Learn mode, no hosts yet |
| `typical.json` | Normal day in caution mode with a few alerts |
| `many-hosts.json` | 10,000 generated hosts: paging and scrolling stay fast |
| `alert-burst.json` | 100 alerts per second for 10 s: list stays responsive, notifications grouped |
| `daemon-restart.json` | Stream drops and reconnects while the UI is open |
| `version-mismatch.json` | Daemon API newer than the UI: upgrade message |
| `hibernating.json` | Daemon hibernating on purpose: banner with the planned end, `hibernated` alert, wakeup action |
| `degraded-drops.json` | Degraded daemon: fallback sensor, spooling sink, drops; critical metrics listed first |
| `module-failed.json` | A module switched off after a fault; the rest keeps working |
| `showcase.json` | A busy, healthy computer: the pictures in the readme and guides (`scripts/gen-readme-screenshots.sh`) |
| `kperf.json` | kperf running: summary and section live views, stored connection times (quality columns), captures |

Status messages carry the run state, live counters, critical metrics and a per-module section
(`scribe daemon status`, specs 6.2.1); alerts carry module notes (the URL for plaintext alerts), and
hosts carry `unresolved` and `ech`.
