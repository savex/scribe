#!/usr/bin/env bash
# Checks a signed scribe release folder on Linux, as a user would (plan phase 13):
#   - SHA256SUMS.minisig against the minisign public key, then every file against SHA256SUMS, and
#     no file in the folder that SHA256SUMS leaves out (other than the signature and *.test keys)
#   - the .deb and .rpm OpenPGP signatures (scripts/ci/package-signature-check.sh), scribe-desktop's
#     included, and the desktop app's archives (phase 16 step 8)
#
#   check.sh <release folder> <scribe-packages.asc> <minisign.pub>
#
# Used by the Release check workflow on a draft and by the Release dry run.
# Needs minisign, sha256sum, gpgv, ar and rpmkeys.
set -euo pipefail

[[ $# == 3 ]] || { sed -n '2,11p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
dir=$(cd "$1" && pwd)
gpg_pub=$(cd "$(dirname "$2")" && pwd)/$(basename "$2")
minisign_pub=$(cd "$(dirname "$3")" && pwd)/$(basename "$3")
fail() { echo "::error::$*"; exit 1; }
here=$(cd "$(dirname "$0")" && pwd)

cd "$dir"
minisign -V -p "$minisign_pub" -x SHA256SUMS.minisig -m SHA256SUMS || fail "SHA256SUMS: the minisign signature does not check"
sha256sum -c --strict SHA256SUMS || fail "a file does not match SHA256SUMS"
for f in *; do
  case $f in SHA256SUMS | SHA256SUMS.minisig | *.test) continue ;; esac
  grep -q "  $f\$" SHA256SUMS || fail "$f is not in SHA256SUMS"
done
for want in 'scribe_*.deb' 'scribe-[0-9]*.rpm' 'scribe-desktop_*.deb' 'scribe-desktop-[0-9]*.rpm' '*.msi' \
  'scribe-[0-9]*-x86_64-unknown-linux-gnu.tar.gz' 'scribe-desktop-*-x86_64-unknown-linux-gnu.tar.gz' \
  'scribe-desktop-*-apple-darwin.tar.gz' 'scribe-desktop-*-x86_64-pc-windows-msvc.zip'; do
  compgen -G "$want" >/dev/null || fail "no $want in the release"
done
"$here/../ci/package-signature-check.sh" "$gpg_pub" ./*.deb ./*.rpm
echo "ok  $(wc -l <SHA256SUMS | tr -d ' ') files, SHA256SUMS signed"
