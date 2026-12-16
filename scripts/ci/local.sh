#!/usr/bin/env bash
# Run the jobs of the Tests workflow (.github/workflows/tests.yml) on this machine instead of on GitHub.
#
#   scripts/ci/local.sh [--os macos,linux,windows|all] [--jobs <job>[,<job>...]] [--fail-fast]
#   scripts/ci/local.sh --list
#
# Jobs (the workflow's, same steps and commands):
#   lint       fmt, clippy -D warnings, fixtures match the generator, version consistency, test tags
#   deny       cargo deny: advisories, licenses, banned crates, sources (deny.toml)
#   msrv       cargo check with the rust-version from Cargo.toml
#   test       per system in --os: smoke tests, the timed fast run (limit 120 s), doc examples, scribed
#              with default features only (SQLite)
#   sqlite     schema snapshots in testdata/db/sqlite are intact, SQLite conformance
#   postgres   a postgres:16 container; migrations (each twice) and the schema snapshot seeds load
#              cleanly; Postgres conformance; storage manager integration test (INT-15)
#
# Where each job runs:
#   lint, deny, msrv, sqlite, postgres, test macos   on this machine (GitHub runs lint, msrv, sqlite
#                                                    and postgres on Linux; `--os linux` adds clippy
#                                                    in the Linux container for Linux-only code)
#   test linux     in the build container of scripts/build/linux.sh (native arch; Apple `container`,
#                  docker or podman, SCRIBE_CTR picks one). SCRIBE_REQUIRE_SOCK_DIAG is not set there:
#                  Apple's container VM kernel has no CONFIG_INET_DIAG, so kperf's sock_diag test skips.
#                  On a Linux host it is 1, as on the runner (both unless set in the environment).
#   test windows   on the Windows PC of scripts/remote/windows.sh (synced first; set up once with
#                  scripts/remote/windows-host.ps1, workfiles/windows-remote-host.md)
#   postgres       its server runs in a container of the same tool; psql runs inside it
#
# Defaults: --os is this machine's system (plus linux when a container tool is there), every job.
# Each job's output is kept in target/local-ci/<job>.log; a summary with times is printed at the end.
# Exit status 1 when any job failed.
#
# Settings (environment):
#   SCRIBE_CTR                 container tool: container, docker or podman (default: as linux.sh picks)
#   SCRIBE_LOCAL_PG_PORT       host port for the Postgres container (default 55432)
#   SCRIBE_LOCAL_PG_KEEP=1     leave the Postgres container running afterwards (name scribe-local-ci-pg)
#   CONTAINER_MEMORY           memory of the Linux test container (default here 12G; linux.sh's is 8G,
#                              too little for linking every test binary at once)
#
# Not covered: x86_64 macOS tests (no Rosetta), the JUnit upload. Sensor, UI, fuzz and end-to-end
# workflows have their own commands (scripts/build/linux.sh run --privileged …, cargo +nightly fuzz …).
set -uo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT" || exit 2
LOG_DIR=$ROOT/target/local-ci
FAST_LIMIT=120
SMOKE_FILTER='binary(smoke) | test(/(^|::)smoke::/)'
PG_NAME=scribe-local-ci-pg
PG_PORT=${SCRIBE_LOCAL_PG_PORT:-55432}
ALL_JOBS="lint deny msrv test sqlite postgres"
export CARGO_TERM_COLOR=${CARGO_TERM_COLOR:-always}

say() { printf '\033[1m==> %s\033[0m\n' "$*" >&2; }
warn() { printf '\033[33mwarning:\033[0m %s\n' "$*" >&2; }
die() { printf 'error: %s\n' "$*" >&2; exit 2; }
usage() { sed -n '2,/^set -uo/p' "$0" | sed '$d; s/^# \{0,1\}//'; }

host_os() {
  case $(uname -s) in
    Darwin) echo macos ;;
    Linux) echo linux ;;
    MINGW* | MSYS* | CYGWIN*) echo windows ;;
    *) die "unknown system $(uname -s)" ;;
  esac
}

# Same choice as scripts/build/linux.sh container_tool, without dying when there is none.
container_tool() {
  if [[ -n ${SCRIBE_CTR:-} ]]; then echo "$SCRIBE_CTR"; return 0; fi
  if [[ $(uname -s) == Darwin ]] && command -v container >/dev/null; then echo container; return 0; fi
  local t
  for t in docker podman; do
    if command -v "$t" >/dev/null && "$t" info >/dev/null 2>&1; then echo "$t"; return 0; fi
  done
  return 1
}

msrv() { sed -n 's/^rust-version *= *"\(.*\)"/\1/p' Cargo.toml | head -1; }

# step <name> <command...>: one step of a job, like a workflow step.
step() {
  local name=$1
  shift
  say "$CURRENT: $name"
  "$@"
}

# ----------------------------------------------------------------------------------------- jobs

job_lint() {
  step "fmt" cargo fmt --all --check &&
    step "clippy" cargo clippy --workspace --all-targets --all-features --locked -- -D warnings &&
    step "fixtures match generator" cargo run -q --locked -p scribe-test-support --bin gen-fixtures -- --check &&
    step "version consistency" version_checks &&
    step "every test has one tag" scripts/check-test-tags.sh
}

version_checks() {
  scripts/version.sh check || return
  scripts/version.sh versions || warn "tag, Cargo.toml and changelog.md versions differ (see above)"
  scripts/test-version.sh
}

job_deny() {
  command -v cargo-deny >/dev/null || die "cargo-deny is missing: cargo install --locked cargo-deny"
  step "cargo deny" cargo deny --all-features --locked check
}

job_msrv() {
  local v
  v=$(msrv)
  [[ -n $v ]] || { echo "rust-version not found in Cargo.toml"; return 1; }
  if ! rustup toolchain list | grep -q "^$v"; then
    step "install toolchain $v" rustup toolchain install "$v" --profile minimal || return
  fi
  step "cargo +$v check" cargo "+$v" check --workspace --all-targets --all-features --locked
}

# The test job's steps as one shell script, for this machine and the Linux container.
test_script() {
  cat <<EOF
set -e
cargo nextest --version >/dev/null 2>&1 || cargo install --locked cargo-nextest
echo '==> smoke tests'
cargo nextest run --workspace --all-features --locked --profile ci -E '$SMOKE_FILTER'
echo '==> fast run (all tags, limit ${FAST_LIMIT} s)'
start=\$(date +%s)
cargo nextest run --workspace --all-features --locked --profile ci
took=\$(( \$(date +%s) - start ))
echo "fast run took \${took}s"
(( took <= $FAST_LIMIT )) || { echo "fast run took \${took}s, over the $FAST_LIMIT s limit (workfiles/test-list.md)"; exit 1; }
echo '==> doc examples'
cargo test --workspace --all-features --locked --doc
echo '==> default features only (SQLite)'
cargo nextest run -p scribe-daemon --locked --profile ci
EOF
}

job_test_macos() {
  [[ $(host_os) == macos ]] || die "test macos runs only on a Mac"
  bash -c "$(test_script)"
}

job_test_linux() {
  local script
  if [[ $(host_os) == linux ]]; then
    SCRIBE_REQUIRE_SOCK_DIAG=${SCRIBE_REQUIRE_SOCK_DIAG-1} bash -c "$(test_script)"
    return
  fi
  container_tool >/dev/null || { echo "no container tool (Apple container, docker or podman)"; return 1; }
  # Lint runs on Linux in the workflow: Linux-only code (the eBPF sensor, /proc readers) gets its
  # clippy pass here.
  script="set -e
export SCRIBE_REQUIRE_SOCK_DIAG=${SCRIBE_REQUIRE_SOCK_DIAG-}
echo '==> clippy (Linux)'
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
$(test_script)"
  # The fast run links every test binary of the workspace at once: 8 GiB (scripts/build/config) got
  # ld killed for memory, so this leg asks for more unless CONTAINER_MEMORY says otherwise.
  CONTAINER_MEMORY=${CONTAINER_MEMORY:-12G} scripts/build/linux.sh run bash -c "$script"
}

job_test_windows() {
  if [[ $(host_os) == windows ]]; then
    bash -c "$(test_script)"
    return
  fi
  step "sync to the Windows PC" scripts/remote/windows.sh sync || return
  # PowerShell: stop at the first failing cargo, time the fast run like the workflow does.
  scripts/remote/windows.sh run "
\$ErrorActionPreference = 'Stop'
function Run { & \$args[0] \$args[1..(\$args.Count - 1)]; if (\$LASTEXITCODE) { exit \$LASTEXITCODE } }
if (-not (Get-Command cargo-nextest -ErrorAction SilentlyContinue)) { Run cargo install --locked cargo-nextest }
Write-Host '==> smoke tests'
Run cargo nextest run --workspace --all-features --locked --profile ci -E '$SMOKE_FILTER'
Write-Host '==> fast run (all tags, limit $FAST_LIMIT s)'
\$sw = [Diagnostics.Stopwatch]::StartNew()
Run cargo nextest run --workspace --all-features --locked --profile ci
\$took = [int]\$sw.Elapsed.TotalSeconds
Write-Host \"fast run took \${took}s\"
if (\$took -gt $FAST_LIMIT) { Write-Host \"fast run took \${took}s, over the $FAST_LIMIT s limit\"; exit 1 }
Write-Host '==> doc examples'
Run cargo test --workspace --all-features --locked --doc
Write-Host '==> default features only (SQLite)'
Run cargo nextest run -p scribe-daemon --locked --profile ci
\$global:LASTEXITCODE = 0"
}

job_sqlite() {
  step "schema snapshots are intact" sqlite_snapshots &&
    step "conformance, migrations and snapshots" cargo test -p scribe-storage-sqlite --locked
}

sqlite_snapshots() {
  command -v sqlite3 >/dev/null || { echo "sqlite3 is missing"; return 1; }
  local db
  for db in testdata/db/sqlite/*.db; do
    echo "$db: $(sqlite3 "$db" 'PRAGMA integrity_check; PRAGMA user_version;' | tr '\n' ' ')"
    [[ $(sqlite3 "$db" 'PRAGMA integrity_check;') == ok ]] || return 1
  done
}

PG_CTR=""

pg_start() {
  PG_CTR=$(container_tool) || { echo "no container tool (Apple container, docker or podman)"; return 1; }
  "$PG_CTR" rm -f "$PG_NAME" >/dev/null 2>&1 || "$PG_CTR" delete --force "$PG_NAME" >/dev/null 2>&1 || true
  "$PG_CTR" run -d --name "$PG_NAME" -p "127.0.0.1:$PG_PORT:5432" \
    -e POSTGRES_USER=scribe -e POSTGRES_PASSWORD=scribe -e POSTGRES_DB=scribe_test \
    postgres:16 >/dev/null || return
  local i
  for ((i = 0; i < 60; i++)); do
    # pg_isready inside the container, then a real connection through the published port.
    if "$PG_CTR" exec "$PG_NAME" pg_isready -q -U scribe -h 127.0.0.1 2>/dev/null &&
      (exec 3<>"/dev/tcp/127.0.0.1/$PG_PORT") 2>/dev/null; then
      echo "postgres:16 ready on 127.0.0.1:$PG_PORT ($PG_CTR)"
      return 0
    fi
    sleep 1
  done
  echo "postgres did not get ready in 60 s"
  "$PG_CTR" logs "$PG_NAME" 2>&1 | tail -20
  return 1
}

pg_stop() {
  [[ -n $PG_CTR ]] || return 0
  if [[ ${SCRIBE_LOCAL_PG_KEEP:-} == 1 ]]; then
    say "postgres container $PG_NAME left running on 127.0.0.1:$PG_PORT"
    return 0
  fi
  "$PG_CTR" stop "$PG_NAME" >/dev/null 2>&1
  "$PG_CTR" rm -f "$PG_NAME" >/dev/null 2>&1 || "$PG_CTR" delete --force "$PG_NAME" >/dev/null 2>&1 || true
}

psql_in() { "$PG_CTR" exec -i "$PG_NAME" psql -U scribe -v ON_ERROR_STOP=1 -q "$@"; }

# Migrations in order, each applied twice (they must be idempotent), each followed by the seed of
# the schema version it brings: the workflow's list, read from the folders so it can't fall behind.
pg_snapshots() {
  psql_in -d scribe_test -c 'CREATE DATABASE scribe_snapshot' || return
  local m n seed
  for m in crates/storage-postgres/migrations/*.sql; do
    n=$(basename "$m" | sed 's/_.*//; s/^0*//')
    seed=testdata/db/postgres/v${n}_seed.sql
    echo "$m (twice), $seed"
    psql_in -d scribe_snapshot <"$m" || return
    psql_in -d scribe_snapshot <"$m" || return
    [[ -f $seed ]] || { echo "missing $seed"; return 1; }
    psql_in -d scribe_snapshot <"$seed" || return
  done
  psql_in -d scribe_snapshot -c 'SELECT count(*) AS hosts FROM hosts'
  psql_in -d scribe_snapshot -c 'SELECT count(*) AS hourly_buckets FROM host_hours'
  psql_in -d scribe_snapshot -c 'SELECT kind, module, count(*) FROM events GROUP BY 1, 2 ORDER BY 1'
  psql_in -d scribe_snapshot -c 'SELECT machine, count(*) FROM events GROUP BY 1 ORDER BY 1'
  psql_in -d scribe_snapshot -c 'SELECT machine, count(*) AS hosts FROM hosts GROUP BY 1 ORDER BY 1'
}

job_postgres() {
  local rc
  step "start postgres:16" pg_start || { pg_stop; return 1; }
  (
    export SCRIBE_TEST_POSTGRES_URL="postgres://scribe:scribe@127.0.0.1:$PG_PORT/scribe_test"
    step "migrations and schema snapshot load cleanly" pg_snapshots &&
      step "conformance" cargo test -p scribe-storage-postgres --locked &&
      step "through the storage manager (INT-15)" cargo test -p scribe-tests --test integration --locked postgres
  )
  rc=$?
  pg_stop
  return $rc
}

# ----------------------------------------------------------------------------------------- main

OSES=""
JOBS=""
FAIL_FAST=""
while (($#)); do
  case $1 in
    --os) OSES=${2:?--os needs a value}; shift ;;
    --os=*) OSES=${1#--os=} ;;
    --jobs) JOBS=${2:?--jobs needs a value}; shift ;;
    --jobs=*) JOBS=${1#--jobs=} ;;
    --fail-fast) FAIL_FAST=1 ;;
    --list) echo "$ALL_JOBS"; exit 0 ;;
    -h | --help) usage; exit 0 ;;
    *) die "unknown option $1 (see --help)" ;;
  esac
  shift
done

if [[ -z $OSES ]]; then
  OSES=$(host_os)
  if [[ $OSES != linux ]] && container_tool >/dev/null; then OSES="$OSES linux"; fi
elif [[ $OSES == all ]]; then
  OSES="macos linux windows"
fi
OSES=${OSES//,/ }
JOBS=${JOBS:-$ALL_JOBS}
JOBS=${JOBS//,/ }

for o in $OSES; do
  case $o in macos | linux | windows) ;; *) die "unknown system '$o' (macos, linux, windows, all)" ;; esac
done
for j in $JOBS; do
  [[ " $ALL_JOBS " == *" $j "* ]] || die "unknown job '$j' (jobs: $ALL_JOBS)"
done

# The run list: every job once, `test` once per system.
RUN=()
for j in $JOBS; do
  if [[ $j == test ]]; then
    for o in $OSES; do RUN+=("test-$o"); done
  else
    RUN+=("$j")
  fi
done

mkdir -p "$LOG_DIR"
trap 'pg_stop; exit 130' INT TERM

RESULTS=()
FAILED=0
say "jobs: ${RUN[*]}  (logs in target/local-ci/)"
for CURRENT in "${RUN[@]}"; do
  start=$(date +%s)
  log=$LOG_DIR/$CURRENT.log
  say "── $CURRENT"
  "job_${CURRENT//-/_}" 2>&1 | tee "$log"
  rc=${PIPESTATUS[0]}
  took=$(($(date +%s) - start))
  if ((rc == 0)); then
    RESULTS+=("$(printf '  \033[32mpass\033[0m  %-14s %5ss' "$CURRENT" "$took")")
  else
    FAILED=1
    RESULTS+=("$(printf '  \033[31mFAIL\033[0m  %-14s %5ss  target/local-ci/%s.log' "$CURRENT" "$took" "$CURRENT")")
    [[ -n $FAIL_FAST ]] && break
  fi
done

echo
say "summary"
printf '%s\n' "${RESULTS[@]}"
exit $FAILED
