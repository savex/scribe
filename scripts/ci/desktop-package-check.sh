#!/usr/bin/env bash
# The scribe-desktop .deb and .rpm (phase 16 step 8) in clean containers (docker): the package
# installs with its dependencies next to `scribe`, every library the app links is there, its
# desktop entry is valid and claims scribe:// links, and removing it leaves `scribe` installed.
#   .deb in ubuntu:26.04 (the release is built on ubuntu-latest, 26.04)
#   .rpm in fedora:44
#
#   desktop-package-check.sh <folder with scribe and scribe-desktop .deb and .rpm>
#
# Used by the Release dry run and Release check. Needs docker.
set -euo pipefail

UBUNTU=ubuntu:26.04
FEDORA=fedora:44
[[ $# == 1 ]] || { sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
dir=$(cd "$1" && pwd)
fail() { echo "::error::$*"; exit 1; }
one() {
  local found
  found=$(cd "$dir" && compgen -G "$1" || true)
  [[ $(wc -l <<<"$found") == 1 && -n $found ]] || fail "want one $1 in $dir, found: ${found:-none}"
  echo "$found"
}
deb=$(one 'scribe_*.deb')
desktop_deb=$(one 'scribe-desktop_*.deb')
rpm=$(one 'scribe-[0-9]*.rpm')
desktop_rpm=$(one 'scribe-desktop-[0-9]*.rpm')

# Shared by both containers: the app's libraries, the desktop entry, the icon.
checks='
  missing=$(ldd /usr/bin/scribe-desktop | grep "not found" || true)
  [ -z "$missing" ] || { echo "::error::scribe-desktop: libraries missing: $missing"; exit 1; }
  entry=/usr/share/applications/io.github.savex.scribe.desktop.desktop
  desktop-file-validate "$entry"
  grep -qx "MimeType=x-scheme-handler/scribe;" "$entry" || { echo "::error::the desktop entry does not claim scribe://"; exit 1; }
  test -f /usr/share/icons/hicolor/128x128/apps/io.github.savex.scribe.desktop.png
  test -f /usr/share/polkit-1/actions/io.github.savex.scribe.policy
'

echo "::group::.deb in $UBUNTU"
docker run --rm -v "$dir:/dist:ro" -e DEB="$deb" -e DESKTOP_DEB="$desktop_deb" -e CHECKS="$checks" \
  "$UBUNTU" bash -euc '
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -q >/dev/null
  apt-get install -y -q --no-install-recommends desktop-file-utils >/dev/null
  apt-get install -y -q --no-install-recommends "/dist/$DEB" "/dist/$DESKTOP_DEB" >/dev/null
  dpkg-query -W scribe scribe-desktop
  eval "$CHECKS"
  apt-get remove -y -q scribe-desktop >/dev/null
  test ! -e /usr/bin/scribe-desktop
  test -x /usr/bin/scribe
  echo "ok  .deb"
'
echo "::endgroup::"

echo "::group::.rpm in $FEDORA"
docker run --rm -v "$dir:/dist:ro" -e RPM="$rpm" -e DESKTOP_RPM="$desktop_rpm" -e CHECKS="$checks" \
  "$FEDORA" bash -euc '
  dnf install -y -q desktop-file-utils >/dev/null
  dnf install -y -q --nogpgcheck "/dist/$RPM" "/dist/$DESKTOP_RPM" >/dev/null
  rpm -q scribe scribe-desktop
  eval "$CHECKS"
  rpm -e scribe-desktop
  test ! -e /usr/bin/scribe-desktop
  test -x /usr/bin/scribe
  echo "ok  .rpm"
'
echo "::endgroup::"
echo "desktop package check passed"
