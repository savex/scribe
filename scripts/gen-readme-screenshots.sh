#!/usr/bin/env bash
# Writes the pictures of readme.md, docs/desktop.md and docs/tui.md to docs/images/readme/, from
# the made-up "showcase" scenario (ui/tests/mocks/api-scenarios/showcase.json). Run it after a
# visible change to either interface; never edit the pictures by hand. Needs `npm ci` in ui/ and
# Playwright's Chromium (`npm --prefix ui exec playwright install chromium`).
set -euo pipefail
cd "$(dirname "$0")/.."
SCRIBE_README_HTML=$(mktemp -d)
export SCRIBE_README_HTML
trap 'rm -r "$SCRIBE_README_HTML"' EXIT
cargo test -p scribe-cli --test functional -- tui::the_showcase_shows_what_the_readme_says --exact
mkdir -p docs/images/readme
(cd ui && npx playwright test --config playwright.readme.config.ts)
git status --short docs/images/readme
