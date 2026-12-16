#!/usr/bin/env bash
# Use a Windows PC as a remote build and test host for scribe, over SSH with a key, from macOS or
# Linux. The PC is prepared once with scripts/remote/windows-host.ps1; workfiles/windows-remote-host.md
# has the whole procedure.
#
#   scripts/remote/windows.sh key                       make ~/.ssh/scribe_windows (ed25519) if missing and
#                                                       print the command to run on the PC
#   scripts/remote/windows.sh add <address> <user> [port]
#                                                       add Host $SCRIBE_WINDOWS_HOST to ~/.ssh/config
#   scripts/remote/windows.sh check                     connection, account, elevation, toolchain on the PC
#   scripts/remote/windows.sh sync                      put this checkout on the PC (commits and uncommitted
#                                                       changes to tracked files; untracked files stay here)
#   scripts/remote/windows.sh run <command...>          run a PowerShell command in the PC's checkout
#   scripts/remote/windows.sh doctor|build|test|check-all|service-test
#                                                       sync, then scripts\build\windows.ps1 doctor / build /
#                                                       test / check / service-test there
#   scripts/remote/windows.sh watch [lines]             follow the output of every remote command, live, from
#                                                       any terminal (also what a Claude session runs there);
#                                                       Ctrl-C stops watching, not the command
#
# Every remote command's output (stdout and stderr) is also appended to target/remote/<host>.log,
# between '=== <time> <command>' and '=== exit <status>' lines. PowerShell's CLIXML error records are
# turned back into plain text on the way.
#
# Settings (environment):
#   SCRIBE_WINDOWS_HOST  ssh host name (default scribe-win)
#   SCRIBE_WINDOWS_DIR   checkout on the PC, relative to the account's home folder (default reps/scribe)
#   SCRIBE_WINDOWS_KEY   key file (default ~/.ssh/scribe_windows)
#
# The PC's checkout is a mirror: sync moves it to this checkout's state and drops changes made there.
# target\ stays between syncs, so builds there are incremental.
set -euo pipefail

HOST=${SCRIBE_WINDOWS_HOST:-scribe-win}
DIR=${SCRIBE_WINDOWS_DIR:-reps/scribe}
KEY=${SCRIBE_WINDOWS_KEY:-$HOME/.ssh/scribe_windows}
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
SYNC_REF=refs/remote-sync/head
RAW_URL=https://raw.githubusercontent.com/savex/scribe/main/scripts/remote/windows-host.ps1
LOG_DIR=$ROOT/target/remote
LOG=$LOG_DIR/$HOST.log
LABEL=remote

say() { printf '==> %s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

[[ $DIR == *"'"* ]] && die "SCRIBE_WINDOWS_DIR must not contain a quote"

# Windows PowerShell writes its error, warning and Write-Host records to a redirected stderr as CLIXML
# (one '#< CLIXML' line, then XML). Write-Host text reaches stdout as well, so keep only the error
# and warning text, decoded. Everything else passes through, line by line.
clixml_text() {
  perl -ne 'BEGIN { $| = 1 }
    next if /^#< CLIXML/;
    if (/^<Objs /) {
      while (/<S S="(?:Error|Warning)">(.*?)<\/S>/gi) {
        my $t = $1;
        $t =~ s/_x000D__x000A_/\n/g;
        $t =~ s/_x([0-9A-Fa-f]{4})_/chr(hex($1))/ge;
        $t =~ s/&lt;/</g; $t =~ s/&gt;/>/g; $t =~ s/&quot;/"/g; $t =~ s/&apos;/\x27/g; $t =~ s/&amp;/&/g;
        print $t;
      }
      next;
    }
    print'
}

# Run a PowerShell script on the PC. It goes as -EncodedCommand (UTF-16LE, base64) because Windows
# OpenSSH hands commands to the login shell on a command line, which mangles quotes. Windows
# PowerShell 5.1 is on every PC, and scripts\build\windows.ps1 works in it. Batch mode: never a
# password prompt. The script can use $Checkout (the PC's checkout) and Must (exit when the last
# program failed).
remote() {
  local script encoded
  script="\$ErrorActionPreference = 'Stop'; \$ProgressPreference = 'SilentlyContinue'
\$env:PATH = \"\$HOME\\.cargo\\bin;\$env:PATH\"
\$Checkout = Join-Path \$HOME '$DIR'
function Must { if (\$LASTEXITCODE) { exit \$LASTEXITCODE } }
$1"
  encoded=$(printf '%s' "$script" | iconv -f UTF-8 -t UTF-16LE | base64 | tr -d '\n')
  mkdir -p "$LOG_DIR"
  printf '\n=== %s %s\n' "$(date '+%F %T')" "$LABEL" >>"$LOG"
  # stdout and stderr stay apart (callers capture stdout); both are copied to the log. With pipefail
  # the status is ssh's; 'exit $LASTEXITCODE' makes the login shell (PowerShell) pass on the script's
  # own exit code instead of 1 for any failure.
  local status=0
  { { ssh -o BatchMode=yes -o ConnectTimeout=10 "$HOST" \
      "powershell -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand $encoded; exit \$LASTEXITCODE" \
      2>&1 1>&3 3>&-; } | clixml_text | tee -a "$LOG" >&2; } 3>&1 | tee -a "$LOG" || status=$?
  printf '=== exit %s\n' "$status" >>"$LOG"
  return "$status"
}

cmd_key() {
  if [[ ! -f $KEY ]]; then
    say "new key $KEY"
    ssh-keygen -t ed25519 -f "$KEY" -C "scribe-remote $(hostname -s)" -N ''
  fi
  local pub
  pub=$(cat "$KEY.pub")
  cat <<EOF

On the Windows PC, in an Administrator PowerShell, signed in as the account SSH will use:

  irm $RAW_URL -OutFile windows-host.ps1
  powershell -ExecutionPolicy Bypass -File .\\windows-host.ps1 -NoSleep -Toolchain -PublicKey '$pub'

Add -AllowFrom <this Mac's subnet, e.g. 192.168.4.0/24> to accept SSH from that subnet only.
Then here: scripts/remote/windows.sh add <PC address> <Windows user name>
EOF
}

cmd_add() {
  local addr=${1:-} user=${2:-} port=${3:-22} cfg=$HOME/.ssh/config
  [[ -n $addr && -n $user ]] || die "usage: windows.sh add <address> <user> [port]"
  [[ -f $KEY ]] || die "no key $KEY: run windows.sh key first"
  if [[ -f $cfg ]] && grep -Eq "^Host[[:space:]]+$HOST([[:space:]]|$)" "$cfg"; then
    die "$cfg already has Host $HOST: edit it there, or set SCRIBE_WINDOWS_HOST to another name"
  fi
  mkdir -p "$HOME/.ssh" && chmod 700 "$HOME/.ssh"
  cat >>"$cfg" <<EOF

# scribe remote Windows host (scripts/remote/windows.sh)
Host $HOST
  HostName $addr
  User $user
  Port $port
  IdentityFile $KEY
  IdentitiesOnly yes
  ServerAliveInterval 30
EOF
  chmod 600 "$cfg"
  say "added Host $HOST to $cfg"
  echo "Connect once by hand to check the host key against the fingerprint windows-host.ps1 printed:"
  echo "  ssh $HOST"
}

cmd_check() {
  LABEL=check
  say "ssh $HOST"
  if ! ssh -o BatchMode=yes -o ConnectTimeout=10 "$HOST" exit; then
    die "cannot log in to $HOST without a prompt: connect once with 'ssh $HOST' (new host key?) and check the key"
  fi
  # shellcheck disable=SC2016  # PowerShell, expanded on the PC
  remote '
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
$admin = (New-Object Security.Principal.WindowsPrincipal $id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$os = Get-CimInstance Win32_OperatingSystem
function V($cmd, $arg) {
  $c = Get-Command $cmd -ErrorAction SilentlyContinue
  if (-not $c) { return "missing" }
  $ErrorActionPreference = "Continue"
  return ((& $c.Source $arg 2>&1 | Select-Object -First 1) -join "")
}
$svc = Get-Service scribed -ErrorAction SilentlyContinue
[pscustomobject]@{
  Computer   = $env:COMPUTERNAME
  Windows    = "$($os.Caption) $($os.Version) $env:PROCESSOR_ARCHITECTURE"
  Account    = $id.Name
  Elevated   = $admin
  pwsh       = V pwsh --version
  Git        = V git --version
  Rustup     = V rustup --version
  Cargo      = V cargo --version
  Nextest    = V cargo-nextest --version
  Npcap      = if (Test-Path "$env:WINDIR\System32\Npcap\wpcap.dll") { "installed" } else { "missing (optional)" }
  Checkout   = if (Test-Path (Join-Path $Checkout ".git")) { $Checkout } else { "none yet (windows.sh sync)" }
  scribed    = if ($svc) { "service " + $svc.Status } else { "no service" }
} | Format-List'
}

cmd_watch() {
  mkdir -p "$LOG_DIR"
  touch "$LOG"
  say "following $LOG (Ctrl-C stops watching; the remote command keeps running)"
  tail -n "${1:-40}" -F "$LOG"
}

cmd_sync() {
  LABEL=sync
  cd "$ROOT"
  local rev have bundle tmp
  # A commit of the working tree with uncommitted changes to tracked files, or HEAD when there are none;
  # the index, the stash list and the working tree are left as they are.
  rev=$(git stash create)
  rev=${rev:-$(git rev-parse HEAD)}
  git update-ref "$SYNC_REF" "$rev"
  # shellcheck disable=SC2016
  have=$(remote '
if (Test-Path (Join-Path $Checkout ".git")) {
  $ErrorActionPreference = "Continue"
  git -C $Checkout rev-parse -q --verify refs/remotes/mac/head 2>$null
}
exit 0' | tr -d '\r') || die "cannot reach $HOST (windows.sh check)"
  if [[ $have != "$rev" ]]; then
    tmp=$(mktemp -d)
    bundle=$tmp/scribe-sync.bundle
    if [[ -n $have ]] && git cat-file -e "$have^{commit}" 2>/dev/null && git merge-base --is-ancestor "$have" "$rev"; then
      git bundle create -q "$bundle" "$SYNC_REF" "^$have"
    else
      git bundle create -q "$bundle" "$SYNC_REF"
    fi
    say "sync $(git rev-parse --short "$rev") to $HOST ($(du -h "$bundle" | cut -f1 | tr -d ' '))"
    scp -q -o BatchMode=yes "$bundle" "$HOST:scribe-sync.bundle"
    rm -rf "$tmp"
    remote "\$b = Join-Path \$HOME 'scribe-sync.bundle'
if (-not (Test-Path (Join-Path \$Checkout '.git'))) { git init -q \$Checkout; Must }
git -C \$Checkout fetch -q \$b '+$SYNC_REF:refs/remotes/mac/head'; Must
Remove-Item \$b"
  else
    say "$HOST already has $(git rev-parse --short "$rev")"
  fi
  # Always: the checkout may have been changed on the PC. clean keeps ignored files (target\).
  # shellcheck disable=SC2016
  remote '
git -C $Checkout checkout -q --force --detach refs/remotes/mac/head; Must
git -C $Checkout clean -fdq; Must'
}

cmd_run() {
  [[ $# -gt 0 ]] || die "usage: windows.sh run <PowerShell command>"
  LABEL="run $*"
  remote "Set-Location \$Checkout
$*
exit \$LASTEXITCODE"
}

build_script() {
  cmd_sync
  LABEL="windows.ps1 $1"
  remote "Set-Location \$Checkout
& .\\scripts\\build\\windows.ps1 $1
exit 0"
}

case ${1:-help} in
  key) cmd_key ;;
  add) shift; cmd_add "$@" ;;
  check) cmd_check ;;
  sync) cmd_sync ;;
  run) shift; cmd_run "$@" ;;
  watch) shift; cmd_watch "$@" ;;
  doctor | build | test | service-test) build_script "$1" ;;
  check-all) build_script check ;;
  help | -h | --help) sed -n '2,/^set -euo/p' "$0" | sed '$d; s/^# \{0,1\}//' ;;
  *) die "unknown command $1 (windows.sh help)" ;;
esac
