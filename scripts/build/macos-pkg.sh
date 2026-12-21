#!/usr/bin/env bash
# Builds the scribe macOS installer (plan phase 13): one universal .pkg for Apple silicon and Intel
# Macs, macOS 11 or later.
#
#   scripts/build/macos-pkg.sh [--desktop <arm64 folder> <x86_64 folder>] <arm64 folder> <x86_64 folder> [<version>]
#
# The folders hold scribed and scribe for aarch64- and x86_64-apple-darwin (release builds or
# extracted release archives). Writes dist/scribe-<version>-universal-apple-darwin.pkg and prints its
# path (the only line on standard output). <version> defaults to SCRIBE_VERSION, else the one this checkout builds.
#
# Installs /usr/local/bin/scribed and scribe (joined with lipo), the LaunchDaemon and the
# `scribe notify` LaunchAgent, and /usr/local/share/scribe/ (the default config, docs and
# uninstall.sh); packaging/macos/scripts/postinstall makes the groups and folders, copies the
# config if there is none and starts scribed.
# --desktop adds the desktop app (phase 16 step 8) as an optional choice, selected by default:
# /Applications/Scribe.app from scribe-desktop in those folders (joined with lipo, Info.plist from
# packaging/macos/desktop/, which registers scribe:// links), its own component
# io.github.savex.scribe.desktop. Without it the .pkg has no choices, as before.
#
# Signing, each step only when its settings are there (else the .pkg is unsigned and says so):
#   SCRIBE_SIGN_APP        "Developer ID Application: …" identity: scribed and scribe signed with
#                          the hardened runtime and a timestamp (notarization needs both)
#   SCRIBE_SIGN_INSTALLER  "Developer ID Installer: …" identity: the .pkg signed
#   SCRIBE_KEYCHAIN        the keychain holding those identities (default: the search list)
#   SCRIBE_NOTARY_KEY, SCRIBE_NOTARY_KEY_ID, SCRIBE_NOTARY_ISSUER
#                          an App Store Connect API key (.p8 file, key ID, issuer ID): the signed
#                          .pkg is notarized with notarytool and the ticket stapled
#   SCRIBE_NOTARY_PROFILE  instead of the three above: a notarytool keychain profile
#                          (`xcrun notarytool store-credentials`), as scripts/release/sign-local.sh uses
set -euo pipefail
# Runs under macOS's bash 3.2 too: empty arrays are expanded as ${a[@]+"${a[@]}"} (set -u).
# shellcheck source=common.sh
source "$(dirname "$0")/common.sh"

desk_arm="" desk_intel=""
if [[ ${1:-} == --desktop ]]; then
  [[ $# -ge 3 ]] || die "--desktop needs the arm64 and x86_64 folders with scribe-desktop"
  desk_arm=$(cd "$2" && pwd)
  desk_intel=$(cd "$3" && pwd)
  shift 3
  for d in "$desk_arm" "$desk_intel"; do
    [[ -x $d/scribe-desktop ]] || die "no scribe-desktop in $d"
  done
fi
[[ $# -ge 2 ]] || { sed -n '2,30p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
[[ $(uname -s) == Darwin ]] || die "macos-pkg.sh runs on macOS (pkgbuild, productbuild, lipo)"
arm=$(cd "$1" && pwd)
intel=$(cd "$2" && pwd)
version=${3:-${SCRIBE_VERSION:-$(build_version)}}
for d in "$arm" "$intel"; do
  [[ -x $d/scribed && -x $d/scribe ]] || die "no scribed and scribe in $d"
done
[[ $version != *[!A-Za-z0-9.+~-]* ]] || die "odd characters in version '$version'"

IDENTIFIER=io.github.savex.scribe
keychain=()
[[ -n ${SCRIBE_KEYCHAIN:-} ]] && keychain=(--keychain "$SCRIBE_KEYCHAIN")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
root=$work/root

say "staging $version"
install -d "$root/usr/local/bin" "$root/usr/local/share/scribe" \
  "$root/Library/LaunchDaemons" "$root/Library/LaunchAgents"
for b in scribed scribe; do
  lipo -create "$arm/$b" "$intel/$b" -output "$root/usr/local/bin/$b"
  archs=$(lipo -archs "$root/usr/local/bin/$b")
  [[ $archs == *arm64* && $archs == *x86_64* ]] || die "$b is not universal: $archs"
  chmod 0755 "$root/usr/local/bin/$b"
done
install -m 0644 "$ROOT/packaging/macos/io.github.savex.scribed.plist" "$root/Library/LaunchDaemons/"
install -m 0644 "$ROOT/packaging/macos/io.github.savex.scribe-notify.plist" "$root/Library/LaunchAgents/"
share=$root/usr/local/share/scribe
install -m 0644 "$ROOT/config/scribe.toml" "$ROOT/readme.md" "$ROOT/LICENSE-MIT" "$ROOT/LICENSE-APACHE" "$share/"
install -m 0644 "$ROOT/packaging/README.md" "$share/packaging.md"
install -m 0644 "$ROOT/packaging/macos/io.github.savex.scribe.control.plist" "$share/"
install -m 0755 "$ROOT/scripts/install/macos.sh" "$share/uninstall.sh"

# The desktop app: Scribe.app put together here (the Tauri bundler is not used, ui-spec 6).
app=""
if [[ -n $desk_arm ]]; then
  app=$work/desktop/Applications/Scribe.app
  install -d "$app/Contents/MacOS" "$app/Contents/Resources"
  lipo -create "$desk_arm/scribe-desktop" "$desk_intel/scribe-desktop" -output "$app/Contents/MacOS/scribe-desktop"
  archs=$(lipo -archs "$app/Contents/MacOS/scribe-desktop")
  [[ $archs == *arm64* && $archs == *x86_64* ]] || die "scribe-desktop is not universal: $archs"
  chmod 0755 "$app/Contents/MacOS/scribe-desktop"
  sed -e "s/@VERSION@/$version/" -e "s/@SHORT_VERSION@/${version%%[-+~]*}/" \
    "$ROOT/packaging/macos/desktop/Info.plist" >"$app/Contents/Info.plist"
  plutil -lint -s "$app/Contents/Info.plist" || die "packaging/macos/desktop/Info.plist is not a valid plist"
  printf 'APPL????' >"$app/Contents/PkgInfo"
  install -m 0644 "$ROOT/ui/src-tauri/icons/icon.icns" "$app/Contents/Resources/"
fi

# Extended attributes (quarantine, provenance) would become ._* files in the payload.
xattr -cr "$root"
[[ -z $app ]] || xattr -cr "$app"

if [[ -n ${SCRIBE_SIGN_APP:-} ]]; then
  say "signing the programs ($SCRIBE_SIGN_APP)"
  for b in scribed scribe; do
    codesign --force --timestamp --options runtime --identifier "io.github.savex.$b" \
      --sign "$SCRIBE_SIGN_APP" ${keychain[@]+"${keychain[@]}"} "$root/usr/local/bin/$b"
    codesign --verify --strict --verbose=2 "$root/usr/local/bin/$b"
  done
  if [[ -n $app ]]; then
    codesign --force --timestamp --options runtime --sign "$SCRIBE_SIGN_APP" \
      ${keychain[@]+"${keychain[@]}"} "$app"
    codesign --verify --strict --deep --verbose=2 "$app"
  fi
else
  say "programs not signed (no SCRIBE_SIGN_APP)"
  # Apple silicon runs only signed code: an ad-hoc signature seals the bundle with its Info.plist.
  [[ -z $app ]] || codesign --force --sign - "$app"
fi

say "pkgbuild"
pkgbuild --root "$root" --scripts "$ROOT/packaging/macos/scripts" --identifier "$IDENTIFIER" \
  --version "$version" --install-location / --ownership recommended \
  "$work/scribe-component.pkg" >/dev/null
if [[ -n $app ]]; then
  # Installed where it is, never moved to a copy the user put elsewhere (BundleIsRelocatable).
  pkgbuild --analyze --root "$work/desktop" "$work/desktop.plist" >/dev/null
  plutil -replace 0.BundleIsRelocatable -bool NO "$work/desktop.plist"
  pkgbuild --root "$work/desktop" --component-plist "$work/desktop.plist" \
    --scripts "$ROOT/packaging/macos/desktop-scripts" --identifier "$IDENTIFIER.desktop" \
    --version "$version" --install-location / --ownership recommended \
    "$work/scribe-desktop-component.pkg" >/dev/null
  sed -e "s/@VERSION@/$version/g" -e 's/@CUSTOMIZE@/allow/' -e '/<!--\/\{0,1\}DESKTOP-->/d' \
    "$ROOT/packaging/macos/distribution.xml" >"$work/distribution.xml"
else
  sed -e "s/@VERSION@/$version/g" -e 's/@CUSTOMIZE@/never/' -e '/<!--DESKTOP-->/,/<!--\/DESKTOP-->/d' \
    "$ROOT/packaging/macos/distribution.xml" >"$work/distribution.xml"
fi

mkdir -p "$ROOT/dist"
out=$ROOT/dist/scribe-$version-universal-apple-darwin.pkg
sign=()
if [[ -n ${SCRIBE_SIGN_INSTALLER:-} ]]; then
  sign=(--sign "$SCRIBE_SIGN_INSTALLER" ${keychain[@]+"${keychain[@]}"} --timestamp)
  say "productbuild, signed ($SCRIBE_SIGN_INSTALLER)"
else
  say "productbuild, not signed (no SCRIBE_SIGN_INSTALLER)"
fi
productbuild --distribution "$work/distribution.xml" --package-path "$work" \
  --resources "$ROOT/packaging/macos/resources" ${sign[@]+"${sign[@]}"} "$out" >/dev/null
[[ ${#sign[@]} == 0 ]] || pkgutil --check-signature "$out" | sed 's/^/    /' >&2

notary=()
if [[ -n ${SCRIBE_NOTARY_PROFILE:-} ]]; then
  notary=(--keychain-profile "$SCRIBE_NOTARY_PROFILE")
elif [[ -n ${SCRIBE_NOTARY_KEY:-} ]]; then
  : "${SCRIBE_NOTARY_KEY_ID:?SCRIBE_NOTARY_KEY needs SCRIBE_NOTARY_KEY_ID}" "${SCRIBE_NOTARY_ISSUER:?SCRIBE_NOTARY_KEY needs SCRIBE_NOTARY_ISSUER}"
  notary=(--key "$SCRIBE_NOTARY_KEY" --key-id "$SCRIBE_NOTARY_KEY_ID" --issuer "$SCRIBE_NOTARY_ISSUER")
fi
if [[ ${#notary[@]} -gt 0 ]]; then
  [[ -n ${SCRIBE_SIGN_APP:-} && -n ${SCRIBE_SIGN_INSTALLER:-} ]] || die "notarization needs SCRIBE_SIGN_APP and SCRIBE_SIGN_INSTALLER"
  say "notarizing (this waits for Apple)"
  result=$(xcrun notarytool submit "$out" "${notary[@]}" --wait --timeout 30m --output-format json) || true
  status=$(plutil -extract status raw -o - - <<<"$result" 2>/dev/null || echo unknown)
  id=$(plutil -extract id raw -o - - <<<"$result" 2>/dev/null || echo "")
  if [[ $status != Accepted ]]; then
    [[ -n $id ]] && xcrun notarytool log "$id" "${notary[@]}" >&2 || true
    die "notarization: $status ($result)"
  fi
  xcrun stapler staple "$out" >/dev/null
  xcrun stapler validate "$out" >/dev/null
  spctl --assess --type install --verbose=2 "$out" 2>&1 | sed 's/^/    /' >&2
  say "notarized and stapled"
fi
say "packaged ${out#"$ROOT"/}"
echo "$out"
