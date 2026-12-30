#!/usr/bin/env bash
# macOS runner (sudo): the .pkg from scripts/build/macos-pkg.sh. Installer installs it and
# scribed runs from the LaunchDaemon with universal binaries; a member of the scribe group reads its
# status; installing it again upgrades in place and keeps the config;
# /usr/local/share/scribe/uninstall.sh uninstall --keep-data keeps the config and people's settings;
# without it nothing is left behind, not even the receipt or a person's own scribe files.
# With --signed, the programs and the package must carry Developer ID signatures and, with
# --notarized, the package a stapled notarization ticket that Gatekeeper accepts.
# With --desktop (phase 16 step 8), the package must offer the desktop app as a choice the user can
# unselect, install /Applications/Scribe.app by default (universal, claiming scribe:// links, signed
# like the programs) and the uninstall must remove it with its receipt.
#
#   pkg-check.sh [--signed] [--notarized] [--desktop] <scribe-…-universal-apple-darwin.pkg>
set -euo pipefail

signed="" notarized="" desktop=""
while [[ $# -gt 1 ]]; do
  case $1 in
    --signed) signed=1; shift ;;
    --notarized) signed=1 notarized=1; shift ;;
    --desktop) desktop=1; shift ;;
    *) break ;;
  esac
done
[[ $# == 1 ]] || { sed -n '2,14p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
pkg=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
me=$(id -un)
config="/Library/Application Support/scribe/scribe.toml"
fail() { echo "::error::$*"; exit 1; }

[[ $(uname -s) == Darwin ]] || fail "pkg-check.sh runs on macOS"
[[ ! -e /usr/local/bin/scribed ]] || fail "/usr/local/bin/scribed exists (a manual install?)"
app=/Applications/Scribe.app
[[ -z $desktop || ! -e $app ]] || fail "$app exists"

cleanup() {
  local status=$?
  if [[ $status != 0 ]]; then
    echo "--- logs"
    sudo sh -c 'tail -n 60 /var/log/scribe/* /Library/Logs/scribe/* 2>/dev/null' || true
    echo "--- install.log (scribe)"
    grep -iE 'scribe|installer\[' /var/log/install.log 2>/dev/null | tail -40 || true
  fi
  if [[ -x /usr/local/share/scribe/uninstall.sh ]]; then
    sudo /usr/local/share/scribe/uninstall.sh uninstall >/dev/null 2>&1 || true
  fi
  exit "$status"
}
trap cleanup EXIT

if [[ -n $signed ]]; then
  pkgutil --check-signature "$pkg" | tee /dev/stderr | grep -q 'Developer ID Installer' \
    || fail "the package is not signed with a Developer ID Installer certificate"
fi
if [[ -n $notarized ]]; then
  xcrun stapler validate "$pkg" || fail "no stapled notarization ticket"
  spctl --assess --type install --verbose=2 "$pkg" 2>&1 | tee /dev/stderr | grep -q 'source=Notarized Developer ID' \
    || fail "Gatekeeper does not accept the package as notarized"
fi

choices=$(installer -showChoiceChangesXML -pkg "$pkg" -target /)
if [[ -n $desktop ]]; then
  grep -q '<string>io.github.savex.scribe.desktop</string>' <<<"$choices" \
    || fail "the package has no desktop choice: $choices"
else
  ! grep -q 'io.github.savex.scribe.desktop' <<<"$choices" || fail "the package has a desktop choice (check it with --desktop)"
fi

sudo installer -pkg "$pkg" -target / -verboseR | tail -5
if [[ -n $desktop ]]; then
  [[ -d $app ]] || fail "$app was not installed by default"
  archs=$(lipo -archs "$app/Contents/MacOS/scribe-desktop")
  [[ $archs == *arm64* && $archs == *x86_64* ]] || fail "scribe-desktop is not universal: $archs"
  [[ $(plutil -extract CFBundleIdentifier raw "$app/Contents/Info.plist") == io.github.savex.scribe.desktop ]] \
    || fail "Scribe.app has the wrong bundle identifier"
  [[ $(plutil -extract CFBundleURLTypes.0.CFBundleURLSchemes.0 raw "$app/Contents/Info.plist") == scribe ]] \
    || fail "Scribe.app does not claim scribe:// links"
  codesign --verify --strict --deep "$app" || fail "Scribe.app: signature broken"
  if [[ -n $signed ]]; then
    codesign -dvv "$app" 2>&1 | grep -q 'Authority=Developer ID Application' \
      || fail "Scribe.app is not signed with a Developer ID Application certificate"
    codesign -dvv "$app" 2>&1 | grep -q 'flags=.*runtime' || fail "Scribe.app lacks the hardened runtime"
  fi
  if [[ -n $notarized ]]; then
    spctl --assess --type execute --verbose=2 "$app" 2>&1 | tee /dev/stderr | grep -q 'source=Notarized Developer ID' \
      || fail "Gatekeeper does not accept Scribe.app as notarized"
  fi
  pkgutil --pkg-info io.github.savex.scribe.desktop >/dev/null || fail "no receipt for io.github.savex.scribe.desktop"
fi
for b in scribed scribe; do
  archs=$(lipo -archs "/usr/local/bin/$b")
  [[ $archs == *arm64* && $archs == *x86_64* ]] || fail "/usr/local/bin/$b is not universal: $archs"
  if [[ -n $signed ]]; then
    codesign --verify --strict "/usr/local/bin/$b" || fail "$b: signature broken"
    codesign -dvv "/usr/local/bin/$b" 2>&1 | grep -q 'Authority=Developer ID Application' \
      || fail "$b is not signed with a Developer ID Application certificate"
    codesign -dvv "/usr/local/bin/$b" 2>&1 | grep -q 'flags=.*runtime' || fail "$b lacks the hardened runtime"
  fi
done
pkgutil --pkg-info io.github.savex.scribe >/dev/null || fail "no receipt for io.github.savex.scribe"
launchctl print system/io.github.savex.scribed >/dev/null || fail "the LaunchDaemon is not loaded"
[[ -S /var/run/scribe/api.sock ]] || fail "scribed is not running (no API socket)"
[[ -f /Library/LaunchAgents/io.github.savex.scribe-notify.plist ]] || fail "the notify LaunchAgent is missing"
# Runs for whoever is logged in to a desktop; the runner may have no one.
agent=gui/$(id -u)/io.github.savex.scribe-notify
agent_pid() { launchctl print "$agent" 2>/dev/null | awk '$1 == "pid" { print $3; exit }'; }
desktop_session=""
if pgrep -U "$(id -u)" -x loginwindow >/dev/null; then desktop_session=1; fi
agent_before=""
if [[ -n $desktop_session ]]; then
  launchctl print "$agent" >/dev/null || fail "the notify LaunchAgent is not loaded"
  agent_before=$(agent_pid)
fi
right=$(security authorizationdb read io.github.savex.scribe.control 2>/dev/null) || fail "the authorization right is missing"
grep -q '<integer>300</integer>' <<<"$right" || fail "the authorization right does not keep the password 5 minutes"
mode=$(sudo stat -f '%Lp %Su:%Sg' "$config")
[[ $mode == "640 root:scribe" ]] || fail "$config is $mode, not 640 root:scribe"
# The privilege split: scribed as _scribe, its helper (capture, socket table) as root.
procs=$(ps -axo user=,command= | grep '[/]scribed' || true)
echo "$procs"
grep -Eq '^_scribe +[^ ]*/scribed( |$)' <<<"$procs" || fail "scribed does not run as _scribe"
grep -Eq '^root +[^ ]*/scribed --privileged-helper' <<<"$procs" || fail "no privileged helper running as root"

# The runner has no one at the console: join the group as the install would for that person.
sudo dseditgroup -o edit -a "$me" -t user scribe
status=$(sudo -u "$me" /usr/local/bin/scribe status)
echo "$status"
grep -q '^sensor ' <<<"$status" || fail "a member of the scribe group cannot read scribed's status"

# Upgrade in place: the config stays and scribed comes back.
echo "# kept across upgrades" | sudo tee -a "$config" >/dev/null
sudo installer -pkg "$pkg" -target / | tail -2
sudo grep -q 'kept across upgrades' "$config" || fail "the upgrade replaced $config"
sudo -u "$me" /usr/local/bin/scribe status >/dev/null || fail "scribed did not come back after the upgrade"
if [[ -n $desktop_session ]]; then
  launchctl print "$agent" >/dev/null || fail "the notify LaunchAgent is not loaded after the upgrade"
  [[ -z $agent_before || $(agent_pid) != "$agent_before" ]] || fail "the upgrade left the old scribe notify running"
fi

# What the app and scribe tui leave in a home folder, and a file of someone else's that only looks alike.
id=io.github.savex.scribe.desktop
tmp=$(getconf DARWIN_USER_TEMP_DIR)
mine=("$HOME/.config/scribe/tui.toml" "$HOME/Library/Application Support/$id/view.json"
  "$HOME/Library/WebKit/$id/x" "$HOME/Library/Caches/$id/x" "$HOME/Library/Preferences/$id.plist"
  "${tmp%/}/com.apple.WebKit.GPU+$id/x")
other="${tmp%/}/com.example.Subscriber"
login="$HOME/Library/LaunchAgents/scribe.plist"
for f in "${mine[@]}" "$login"; do mkdir -p "$(dirname "$f")"; echo scribe-desktop >"$f"; done
echo keep >"$other"

# --keep-data: the programs and start at login go, the config, data and settings stay.
sudo /usr/local/share/scribe/uninstall.sh uninstall --keep-data
[[ ! -e /usr/local/bin/scribed && ! -e $login ]] || fail "programs or start at login left after uninstall --keep-data"
sudo grep -q 'kept across upgrades' "$config" || fail "uninstall --keep-data removed $config"
for f in "${mine[@]}"; do [[ -e $f ]] || fail "uninstall --keep-data removed $f"; done
sudo installer -pkg "$pkg" -target / | tail -2
sudo grep -q 'kept across upgrades' "$config" || fail "installing again replaced the kept $config"

caches=$(sudo find /private/var/folders -mindepth 2 -maxdepth 2 -user _scribe 2>/dev/null || true)
sudo /usr/local/share/scribe/uninstall.sh uninstall
for f in "${mine[@]}"; do [[ ! -e $f ]] || fail "$f left after uninstall"; done
[[ ! -d $HOME/.config/scribe && ! -d $HOME/Library/WebKit/$id ]] || fail "folders left in $HOME"
[[ -e $other ]] || fail "uninstall removed $other, which is not scribe's"
rm -f "$other"
while IFS= read -r f; do
  sudo test ! -e "$f" || fail "$f (_scribe's) left after uninstall"
done < <(grep . <<<"$caches" || true)
for f in /usr/local/bin/scribed /usr/local/bin/scribe /usr/local/share/scribe \
  /Library/LaunchDaemons/io.github.savex.scribed.plist \
  /Library/LaunchAgents/io.github.savex.scribe-notify.plist "/Library/Application Support/scribe" \
  /var/log/scribe /Library/Logs/scribe /var/run/scribe; do
  sudo test ! -e "$f" || fail "$f left after uninstall"
done
! pkgutil --pkg-info io.github.savex.scribe >/dev/null 2>&1 || fail "the receipt is left"
if [[ -n $desktop ]]; then
  [[ ! -e $app ]] || fail "$app left after uninstall"
  ! pkgutil --pkg-info io.github.savex.scribe.desktop >/dev/null 2>&1 || fail "the desktop receipt is left"
  # The choice unselected, as packaging/README.md shows it: scribe without the app.
  cat >"${TMPDIR:-/tmp}/no-desktop.plist" <<'XML'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><array><dict>
  <key>choiceIdentifier</key><string>io.github.savex.scribe.desktop</string>
  <key>choiceAttribute</key><string>selected</string>
  <key>attributeSetting</key><integer>0</integer>
</dict></array></plist>
XML
  sudo installer -pkg "$pkg" -target / -applyChoiceChangesXML "${TMPDIR:-/tmp}/no-desktop.plist" | tail -2
  [[ -x /usr/local/bin/scribed ]] || fail "scribed not installed with the desktop choice unselected"
  [[ ! -e $app ]] || fail "$app installed although its choice was unselected"
  sudo /usr/local/share/scribe/uninstall.sh uninstall >/dev/null
fi
! security authorizationdb read io.github.savex.scribe.control >/dev/null 2>&1 || fail "the authorization right is left"
! dseditgroup -o read scribe >/dev/null 2>&1 || fail "group scribe left"
! id -u _scribe >/dev/null 2>&1 || fail "user _scribe left"
echo "pkg check passed"
