#!/usr/bin/env bash
# Writes the expected `scribe tui` screens in testdata/ui/tui/ from the UI mock scenarios
# (ui-spec 7). Run it after an intended change to the TUI or the mock data; never edit the
# screens by hand. The functional test `tui::every_screen_matches_the_expected_one` checks them.
set -euo pipefail
cd "$(dirname "$0")/.."
SCRIBE_WRITE_SCREENS=1 cargo test -p scribe-cli --test functional -- tui::every_screen_matches_the_expected_one --exact
git status --short testdata/ui/tui
