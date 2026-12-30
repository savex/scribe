#!/usr/bin/env bash
# Installs or removes scribed as a launchd daemon by hand. The .pkg (plan phase 13) does the same
# install and ships this script as /usr/local/share/scribe/uninstall.sh. Run with sudo.
#
#   scripts/install/macos.sh install [--from <dir>] [--as-root] [--no-join] [--dry-run]
#   scripts/install/macos.sh uninstall [--keep-data] [--dry-run]
#
# install    scribed and scribe to /usr/local/bin, the config to
#            /Library/Application Support/scribe/scribe.toml (kept if it is there), data in its
#            `data` folder, logs in /var/log/scribe and /Library/Logs/scribe, the groups `scribe`
#            (may read the API) and `scribe-admin` (may also control scribed), the hidden system
#            user `_scribe` that scribed continues as after start-up (`[daemon] user`; a root helper
#            keeps opening /dev/bpf and reading the socket table for it), the LaunchDaemon, loaded
#            and running. Run it again to upgrade. The `scribe notify` LaunchAgent goes to
#            /Library/LaunchAgents/ and is started for everyone logged in.
# uninstall  removes everything scribe made: the daemon, the agent, the binaries, what the .pkg
#            added (/usr/local/share/scribe, /Applications/Scribe.app, the receipts), the config,
#            data, logs, the user `_scribe` and the groups, and for each person on this Mac the
#            desktop app's and scribe tui's settings, web data, caches and start at login.
# --keep-data  keeps the config, data, logs, user, groups and each person's settings, to install
#            scribe again later. (--purge, once needed to remove them, is still accepted.)
# --from     the folder with scribed and scribe: an extracted release archive (the default when
#            this script sits in one), else this repository's release build
#            (target/<this Mac's arch>-apple-darwin/release, target/universal-apple-darwin/release,
#            target/release), which must be of this checkout (rebuild it otherwise).
# --as-root  a new config leaves scribed running as root (data in the config's folder, as
#            earlier releases did); an existing config is never changed: see the note it prints.
# --no-join  don't add the person who ran sudo to the scribe group (added by default).
# --dry-run  prints the commands instead of running them.
#
# Add other people to the groups with `sudo dseditgroup -o edit -a <name> -t user scribe`.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." 2>/dev/null && pwd || echo "$HERE")
BIN=/usr/local/bin
SUPPORT="/Library/Application Support/scribe"
LOGS=/var/log/scribe
STDERR_LOGS=/Library/Logs/scribe
LABEL=io.github.savex.scribed
DAEMON=/Library/LaunchDaemons/$LABEL.plist
AGENT_LABEL=io.github.savex.scribe-notify
AGENT=/Library/LaunchAgents/$AGENT_LABEL.plist
SHARE=/usr/local/share/scribe
RIGHT=io.github.savex.scribe.control
PKG_ID=io.github.savex.scribe
DESKTOP_PKG_ID=io.github.savex.scribe.desktop
DESKTOP_APP=/Applications/Scribe.app
ACCOUNT=_scribe
# What the .pkg's preinstall notes for its postinstall (left only when an install broke off).
PKG_NOTES=/private/var/tmp/io.github.savex.scribe.dirs
DATA="$SUPPORT/data"

DRY=""
say() { printf '\033[1m==> %s\033[0m\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }
run() {
  if [[ -n $DRY ]]; then printf '    %s\n' "$*"; else "$@"; fi
}

usage() { sed -n '2,31p' "$0" | sed 's/^# \{0,1\}//'; exit "${1:-0}"; }

find_bins() {
  local from=$1 arch dir
  if [[ -n $from ]]; then
    [[ -x $from/scribed && -x $from/scribe ]] || die "no scribed and scribe in $from"
    echo "$from"; return
  fi
  arch=$(uname -m)
  [[ $arch == arm64 ]] && arch=aarch64
  for dir in "$HERE" "$ROOT/target/$arch-apple-darwin/release" "$ROOT/target/universal-apple-darwin/release" "$ROOT/target/release"; do
    if [[ -x $dir/scribed && -x $dir/scribe ]]; then echo "$dir"; return; fi
  done
  die "no scribed found: pass --from <dir> (a release archive), or build with scripts/build/macos.sh build --release"
}

find_file() {
  local from=$1 archive=$2 repo=$3
  if [[ -f $from/$archive ]]; then echo "$from/$archive"
  elif [[ -f $ROOT/$repo ]]; then echo "$ROOT/$repo"
  else die "$archive not found next to the binaries or in this repository ($repo)"
  fi
}

# A build left in target/ by an older checkout installs old code: its version must be this
# checkout's. Only for builds found in this repository; --from installs what it is given.
check_fresh() {
  local bins=$1 have want
  [[ -x $ROOT/scripts/version.sh && $bins == "$ROOT"/target/* ]] || return 0
  have=$("$bins/scribed" --version | awk '{ print $2 }')
  # As the person who ran sudo: git refuses a repository that belongs to someone else.
  if [[ $(id -u) == 0 && -n ${SUDO_USER:-} && $SUDO_USER != root ]]; then
    want=$(sudo -u "$SUDO_USER" "$ROOT/scripts/version.sh" current 2>/dev/null) || want=""
  else
    want=$("$ROOT/scripts/version.sh" current 2>/dev/null) || want=""
  fi
  want=${want%.dirty}
  want=${want%+dirty}
  if [[ -z $want ]]; then
    echo "    note: can't tell this checkout's version; installing scribed $have"
  elif [[ $have != "$want" ]]; then
    die "$bins holds scribed $have, but this checkout is $want: rebuild (scripts/build/macos.sh build --release) or pass --from $bins to install it anyway"
  fi
}

# The person who ran `sudo … install` may read scribed's status without sudo.
join_group() {
  local who=${SUDO_USER:-}
  [[ -n $who && $who != root ]] || return 0
  if dseditgroup -o checkmember -m "$who" scribe >/dev/null 2>&1; then return 0; fi
  run dseditgroup -o edit -a "$who" -t user scribe
  echo "    added $who to the scribe group (new terminal windows have it; else log out and in; --no-join skips this)"
}

need_root() {
  [[ -n $DRY || $(id -u) == 0 ]] || die "run with sudo (sudo $0 $1 …)"
}

loaded() { launchctl print "system/$LABEL" >/dev/null 2>&1; }

# bootout returns before launchd has let go of the job; bootstrap fails until it has.
unloaded() {
  [[ -n $DRY ]] && return
  local i
  for i in $(seq 40); do
    loaded || return 0
    sleep 0.25
  done
  die "launchd still has $LABEL loaded"
}

# `scribe notify` for everyone logged in to a desktop now (others get it at their next login): loaded
# anew, so an upgrade runs the new program. Someone who turned it off (launchctl disable) keeps it
# off. Never fails the install.
start_agents() {
  local uid
  for uid in $(ps -axo uid=,comm= | awk '$1 >= 500 && /\/loginwindow$/ { print $1 }' | sort -u); do
    if launchctl print "gui/$uid/$AGENT_LABEL" >/dev/null 2>&1; then
      launchctl bootout "gui/$uid/$AGENT_LABEL" 2>/dev/null || true
      # bootout returns before launchd lets go of the job; bootstrap fails until it has.
      for _ in $(seq 40); do
        launchctl print "gui/$uid/$AGENT_LABEL" >/dev/null 2>&1 || break
        sleep 0.25
      done
    fi
    if launchctl bootstrap "gui/$uid" "$AGENT" 2>/dev/null; then
      echo "    notifications are on for $(id -un "$uid")"
    else
      echo "    notifications not started for $(id -un "$uid"): turned off, or on again at the next login"
    fi
  done
}

make_group() {
  local name=$1 what=$2
  if ! dseditgroup -o read "$name" >/dev/null 2>&1; then
    run dseditgroup -o create -r "$what" "$name"
  fi
}

# A free id for a hidden system user (200–399, as Apple's own daemons use).
free_uid() {
  local used id
  used=$(dscl . -list /Users UniqueID | awk '{ print $2 }')
  for id in $(seq 399 -1 200); do
    grep -qx "$id" <<<"$used" || { echo "$id"; return; }
  done
  die "no free user id between 200 and 399"
}

# The hidden user scribed continues as: no login, no home, primary group scribe.
make_user() {
  id -u "$ACCOUNT" >/dev/null 2>&1 && return 0
  local uid gid
  uid=$(free_uid)
  gid=$(dscl . -read /Groups/scribe PrimaryGroupID 2>/dev/null | awk '{ print $2 }')
  [[ -n $gid || -n $DRY ]] || die "the scribe group has no id"
  run dscl . -create "/Users/$ACCOUNT"
  run dscl . -create "/Users/$ACCOUNT" UniqueID "$uid"
  run dscl . -create "/Users/$ACCOUNT" PrimaryGroupID "${gid:-<scribe>}"
  run dscl . -create "/Users/$ACCOUNT" UserShell /usr/bin/false
  run dscl . -create "/Users/$ACCOUNT" NFSHomeDirectory /var/empty
  run dscl . -create "/Users/$ACCOUNT" RealName "scribe daemon"
  run dscl . -create "/Users/$ACCOUNT" IsHidden 1
  run dscl . -create "/Users/$ACCOUNT" Password '*'
  echo "    created the user $ACCOUNT (uid $uid)"
}

install_scribed() {
  local from="" join=1 as_root=
  while [[ $# -gt 0 ]]; do
    case $1 in
      --from) from=${2:?--from needs a folder}; shift 2 ;;
      --as-root) as_root=1; shift ;;
      --no-join) join=""; shift ;;
      --dry-run) DRY=1; shift ;;
      *) usage 2 ;;
    esac
  done
  need_root install
  local bins daemon agent config right
  bins=$(find_bins "$from")
  [[ -n $from ]] || check_fresh "$bins"
  daemon=$(find_file "$bins" "service/$LABEL.plist" "packaging/macos/$LABEL.plist")
  agent=$(find_file "$bins" service/io.github.savex.scribe-notify.plist packaging/macos/io.github.savex.scribe-notify.plist)
  config=$(find_file "$bins" scribe.toml config/scribe.toml)
  right=$(find_file "$bins" "service/$RIGHT.plist" "packaging/macos/$RIGHT.plist")
  say "installing $("$bins/scribed" --version) from $bins"
  if xattr -p com.apple.quarantine "$bins/scribed" >/dev/null 2>&1; then
    echo "    note: $bins/scribed is quarantined (downloaded from an archive, which isn't notarized:"
    echo "    the .pkg is); if launchd can't start it, check System Settings → Privacy & Security"
  fi

  say "groups"
  make_group scribe "scribe API (read)"
  make_group scribe-admin "scribe API (control)"
  [[ -z $join ]] || join_group
  [[ -n $as_root ]] || { say "user $ACCOUNT"; make_user; }

  if loaded; then
    say "stopping the running scribed"
    run launchctl bootout "system/$LABEL"
    unloaded
  fi

  say "binaries to $BIN"
  run install -d -m 0755 -o root -g wheel "$BIN"
  run install -m 0755 -o root -g wheel "$bins/scribed" "$bins/scribe" "$BIN/"

  say "config in $SUPPORT"
  # Root's: scribed reads it as root at every start, so the user it continues as must not be able
  # to change it. Readable by that user (group scribe) for reloads.
  run install -d -m 0750 -o root -g scribe "$SUPPORT"
  local owner=root
  if [[ -e $SUPPORT/scribe.toml ]]; then
    echo "    config kept (it exists)"
    if grep -Eq '^[[:space:]]*user[[:space:]]*=[[:space:]]*"'"$ACCOUNT"'"' "$SUPPORT/scribe.toml"; then
      owner=$ACCOUNT
    elif [[ -z $as_root ]]; then
      echo "    note: scribed keeps running as root with this config; to leave root, stop it, move the"
      echo "    data into $DATA (sudo chown -R $ACCOUNT:scribe it) and set, then reinstall:"
      echo "        data_dir = \"$DATA\"   (top level)"
      echo "        user = \"$ACCOUNT\"   (under [daemon])"
    fi
  else
    run install -m 0640 -o root -g scribe "$config" "$SUPPORT/scribe.toml"
    if [[ -z $as_root ]]; then
      owner=$ACCOUNT
      run sed -i '' -e "s|^# user = \"scribe\"$|user = \"$ACCOUNT\"|" \
        -e "s|^# data_dir = \"/var/lib/scribe\"$|data_dir = \"$DATA\"|" "$SUPPORT/scribe.toml"
    fi
  fi
  run chown root:scribe "$SUPPORT/scribe.toml"
  run chmod 0640 "$SUPPORT/scribe.toml"
  run install -d -m 0750 -o "$owner" -g scribe "$LOGS"
  if [[ $owner != root ]]; then
    say "data $DATA, logs $LOGS (the user $ACCOUNT's)"
    run install -d -m 0750 -o "$ACCOUNT" -g scribe "$DATA"
    # Written while scribed ran as root: they belong to the user it now continues as.
    run chown -R "$ACCOUNT:scribe" "$DATA" "$LOGS"
  fi
  run install -d -m 0750 -o root -g wheel "$STDERR_LOGS"
  # /var/run is emptied at boot: scribed creates /var/run/scribe with the scribe group itself.
  if [[ -d /var/run/scribe ]]; then
    run chgrp scribe /var/run/scribe
  fi

  # Control calls from scribe members after an administrator's password (ui-spec 2.4).
  say "authorization right $RIGHT"
  if [[ -n $DRY ]]; then
    echo "    security authorizationdb write $RIGHT < $right"
  else
    security authorizationdb write "$RIGHT" <"$right" >/dev/null 2>&1 || die "cannot add the authorization right $RIGHT"
  fi

  say "launchd"
  run install -m 0644 -o root -g wheel "$daemon" "$DAEMON"
  run install -m 0644 -o root -g wheel "$agent" "$AGENT"
  run launchctl bootstrap system "$DAEMON"

  if [[ -z $DRY ]]; then
    local i
    for i in $(seq 30); do
      [[ -S /var/run/scribe/api.sock ]] && break
      sleep 1
    done
    loaded && [[ -S /var/run/scribe/api.sock ]] ||
      die "scribed did not start: see $LOGS/ and $STDERR_LOGS/scribed.stderr.log"
  fi
  say "scribed is running"
  if [[ -n $DRY ]]; then echo "    launchctl bootstrap gui/<uid> $AGENT   (everyone logged in)"; else start_agents; fi
  echo "    status:        scribe status   (with sudo, or as a member of the scribe group)"
  echo "    give access:   sudo dseditgroup -o edit -a <name> -t user scribe   (control calls: an administrator's password in scribe tui, or scribe-admin)"
}

# Lists what the desktop app, `scribe tui` and the web view left in a person's home, caches and
# temporary folder. Runs as that person, with their HOME. Exact names only: `*scribe*` would also
# match Apple's own `…Subscriber` files. (The names with scribe-desktop are from an app run outside
# its bundle.)
USER_FILES='
shopt -s nullglob
id=io.github.savex.scribe.desktop
cache=$(getconf DARWIN_USER_CACHE_DIR 2>/dev/null) tmp=$(getconf DARWIN_USER_TEMP_DIR 2>/dev/null)
lib=$HOME/Library
set -- "$HOME/.config/scribe" "$lib/Application Support/$id" "$lib/Preferences/$id.plist" \
  "$lib/Preferences/scribe-desktop.plist" "$lib/Saved Application State/$id.savedState" "$lib/Logs/$id"
for name in "$id" scribe-desktop; do
  set -- "$@" "$lib/WebKit/$name" "$lib/Caches/$name" "$lib/HTTPStorages/$name" \
    "$lib/HTTPStorages/$name.binarycookies" "$lib/Cookies/$name.binarycookies"
done
for dir in "$cache" "$tmp"; do
  [[ $dir == /*/* ]] || continue
  dir=${dir%/}
  set -- "$@" "$dir/$id" "$dir/scribe-desktop" "$dir"/com.apple.WebKit.*+"$id" \
    "$dir"/com.apple.WebKit.*+scribe_desktop-* "$dir"/scribe-config-*.toml
done
for f; do [[ ! -e $f && ! -L $f ]] || printf "%s\n" "$f"; done
'

# Everyone with a login on this Mac: "<name> <uid> <home>".
people() {
  local name uid home
  dscl . -list /Users UniqueID | while read -r name uid; do
    [[ $uid -ge 500 ]] || continue
    home=$(dscl . -read "/Users/$name" NFSHomeDirectory 2>/dev/null | sed -n 's/^NFSHomeDirectory: //p')
    [[ $home == /*/* && $home != /var/* && -d $home ]] || continue
    printf '%s %s %s\n' "$name" "$uid" "$home"
  done
}

# Stops what runs in each person's session (the app, the notify agent) and removes start at login:
# all of it would fail without the programs. Without --keep-data their files go too, removed as
# that person, so a link in a home folder can't lead root elsewhere.
clean_people() {
  local keep=$1 name uid home login file
  while read -r name uid home <&3; do
    if launchctl print "gui/$uid/$AGENT_LABEL" >/dev/null 2>&1; then
      run launchctl bootout "gui/$uid/$AGENT_LABEL" || true
    fi
    login=$home/Library/LaunchAgents/scribe.plist
    if sudo -u "$name" grep -q scribe-desktop "$login" 2>/dev/null; then
      if launchctl print "gui/$uid/scribe" >/dev/null 2>&1; then
        run launchctl bootout "gui/$uid/scribe" || true
      fi
      run sudo -u "$name" rm -f "$login"
    fi
    if pgrep -U "$uid" -x scribe-desktop >/dev/null; then
      run pkill -U "$uid" -x scribe-desktop || true
      [[ -n $DRY ]] || sleep 1
    fi
    [[ -z $keep ]] || continue
    while IFS= read -r file; do
      run sudo -u "$name" rm -rf "$file" </dev/null || echo "    could not remove $file"
    done < <(cd / && sudo -u "$name" env HOME="$home" /bin/bash -c "$USER_FILES" </dev/null)
  done 3< <(people)
}

# Folders and files the config puts elsewhere are the admin's choice: named, not deleted.
elsewhere() {
  local path
  [[ -r $SUPPORT/scribe.toml ]] || return 0
  sed -nE 's/^[[:space:]]*(data_dir|file|path|dir)[[:space:]]*=[[:space:]]*"(\/[^"]*)".*/\2/p' "$SUPPORT/scribe.toml" |
    while IFS= read -r path; do
      case $path in
        "$SUPPORT" | "$SUPPORT"/* | "$LOGS"/* | "$STDERR_LOGS"/*) ;;
        *) [[ ! -e $path ]] || echo "    left: $path (set in scribe.toml; delete it yourself if nothing else uses it)" ;;
      esac
    done
}

uninstall_scribed() {
  local keep=""
  while [[ $# -gt 0 ]]; do
    case $1 in
      --keep-data) keep=1; shift ;;
      --purge) keep=""; shift ;;
      --dry-run) DRY=1; shift ;;
      *) usage 2 ;;
    esac
  done
  need_root uninstall
  say "stopping scribed, the desktop app and the notify agent"
  if loaded; then
    run launchctl bootout "system/$LABEL"
    unloaded
  fi
  clean_people "$keep"
  say "removing the programs"
  run rm -f "$DAEMON" "$AGENT" "$BIN/scribed" "$BIN/scribe"
  if [[ -n $DRY ]] || security authorizationdb read "$RIGHT" >/dev/null 2>&1; then
    run security authorizationdb remove "$RIGHT"
  fi
  # The desktop app, the .pkg's optional choice (phase 16 step 8): only the one it installed.
  if [[ -n $DRY ]] || pkgutil --pkg-info "$DESKTOP_PKG_ID" >/dev/null 2>&1; then
    run rm -rf "$DESKTOP_APP"
    run pkgutil --forget "$DESKTOP_PKG_ID"
  fi
  if [[ -z $keep ]]; then
    say "removing config, data, logs, the user and the groups"
    elsewhere
    run rm -rf "$SUPPORT" "$LOGS" "$STDERR_LOGS" /var/run/scribe "$PKG_NOTES"
    if [[ -n $DRY ]] || id -u "$ACCOUNT" >/dev/null 2>&1; then
      # The caches and temporary folder macOS made for that user.
      local dir
      while IFS= read -r dir; do
        run rm -rf "$dir"
      done < <(find /private/var/folders -mindepth 2 -maxdepth 2 -type d -user "$ACCOUNT" 2>/dev/null)
      run dscl . -delete "/Users/$ACCOUNT"
    fi
    if [[ -n $DRY ]] || dseditgroup -o read scribe-admin >/dev/null 2>&1; then run dseditgroup -o delete scribe-admin; fi
    if [[ -n $DRY ]] || dseditgroup -o read scribe >/dev/null 2>&1; then run dseditgroup -o delete scribe; fi
  else
    echo "    kept: $SUPPORT, $LOGS, $STDERR_LOGS, the user $ACCOUNT, the groups and each person's settings"
  fi
  # Installed from the .pkg: its shared files (this script too) and the receipt, so Installer sees
  # no scribe left. Last, so a run that stopped half way can be repeated.
  if [[ -n $DRY || -d $SHARE ]]; then run rm -rf "$SHARE"; fi
  if [[ -n $DRY ]] || pkgutil --pkg-info "$PKG_ID" >/dev/null 2>&1; then run pkgutil --forget "$PKG_ID"; fi
  say "scribed removed"
}

case ${1:-} in
  install) shift; install_scribed "$@" ;;
  uninstall) shift; uninstall_scribed "$@" ;;
  -h | --help | help) usage ;;
  *) usage 2 ;;
esac
