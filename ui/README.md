# Desktop app

The optional Tauri 2 desktop app (ui-spec 4, plan phase 16). It talks to `scribed` only through the
local API, so the daemon and CLI never depend on it. Design, tests and effort in
[workfiles/ui-spec.md](../workfiles/ui-spec.md). Step 4 (the skeleton) is done: layout, summary,
lists, status bar, key line and switches; full pages, tray and `scribe://` links are step 5.

| Folder | What |
|---|---|
| `src/` | Svelte 5 + TypeScript front end: draws the view models of `scribe-ui-core` and sends keys and clicks, nothing else |
| `src-tauri/` | Tauri shell (`scribe-desktop`), a Cargo workspace of its own (minimum Rust 1.94); the command layer is `crates/ui-desktop` in the main workspace |
| `tests/` | Vitest components, Playwright (step 7), mock API scenarios and view-model fixtures ([tests/README.md](tests/README.md)) |

Needs Node 22.12 or later; on Linux WebKitGTK 4.1 (`libwebkit2gtk-4.1-dev`) to build.

```bash
cd ui && npm ci
npm run check && npm test          # svelte-check, Vitest
cargo run -p scribe-test-support --features mock-api --bin scribe-mock-api -- --live typical /tmp/scribe-mock.sock
npx tauri build --debug --no-bundle
src-tauri/target/debug/scribe-desktop --socket /tmp/scribe-mock.sock
```

`npx tauri dev -- -- --socket /tmp/scribe-mock.sock` runs it with Vite's hot reload instead.
The app's view switches are kept in `view.json` in its config folder (identifier
`io.github.savex.scribe.desktop`). Security: the web view may call only the app's own commands
(`screen`, `key`, `click_row`, `set_rows`, `sort`, `control`, `export`, `app_info`, `set_autostart`,
`show_main`) and listen to its `screen` event; no shell,
fs, http or updater plugin; the save dialog is opened by the app; CSP `default-src 'self'` with no
inline script or style.

`--live` makes the mock's traffic move every second, for the live view (rates, trends, active only).

`tests/mocks/view-models/` is written by `scribe-ui-core`
(`SCRIBE_WRITE_VIEW_MODELS=1 cargo nextest run -p scribe-ui-desktop fixture`); never edit it by hand.
