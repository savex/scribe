#!/usr/bin/env bash
# Every test has exactly one tag: smoke, functional, integration or scenario (workfiles/test-list.md).
#   - Tests in a test binary named after a tag take that tag: tests/smoke, tests/integration,
#     tests/scenario (crate scribe-tests) and crates/<crate>/tests/functional. Their own paths must not
#     contain another tag module.
#   - Tests inside source files (unit tests that need private code) sit in exactly one tag module,
#     e.g. `units::tests::functional::parses_sizes`.
# Prints the count per tag. Needs cargo-nextest and awk (Git Bash has it on Windows). Doc examples
# are not listed.
set -euo pipefail
cd "$(dirname "$0")/.."

# One line per test, ignored ones too: `<binary id> <test name>`; a binary id is `<crate>::<binary>` for a test
# binary and `<crate>` for a library's unit tests.
list=$(cargo nextest list --workspace --all-features --locked --run-ignored all --message-format oneline --color never 2>/dev/null)
[ -n "$list" ] || { echo "check-test-tags: cargo nextest list printed nothing" >&2; exit 1; }
printf '%s\n' "$list" | awk '
BEGIN { n = split("smoke functional integration scenario", order, " ")
        for (i = 1; i <= n; i++) { tag[order[i]] = 1; count[order[i]] = 0 } }
NF == 0 { next }
{
    id = $1; name = $2
    binary = id; sub(/^[^:]*::/, "", binary); if (binary == id) binary = ""
    parts = split(name, seg, "::"); found = 0; which = ""; list = ""
    for (i = 1; i < parts; i++) if (seg[i] in tag) { found++; which = seg[i]; list = list " " seg[i] }
    if (binary in tag) {
        if (found) { bad[++nbad] = id " " name ": tag module [" substr(list, 2) "] inside the " binary " binary"; next }
        count[binary]++
    } else if (found != 1) {
        bad[++nbad] = id " " name ": " found " tag modules, expected exactly 1"
    } else count[which]++
}
END {
    for (i = 1; i <= nbad; i++) print "check-test-tags: " bad[i] > "/dev/stderr"
    for (i = 1; i <= n; i++) printf "%-12s %d\n", order[i], count[order[i]]
    exit nbad ? 1 : 0
}'
