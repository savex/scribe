#!/usr/bin/env bash
# Checks the OpenPGP signatures of the scribe .deb and .rpm (scripts/build/linux-packages.sh with
# SCRIBE_PACKAGE_KEY) against a public key, as a user would:
#   .rpm  `rpmkeys --checksig` after importing the key (into a throwaway rpm database)
#   .deb  the debsigs origin signature: `_gpgorigin` over debian-binary, control.tar.* and data.tar.*
#         in archive order, checked with gpgv (what debsig-verify does, without its policy files)
#
#   package-signature-check.sh <public key (.asc)> <package>…
#
# Needs gpgv (gnupg), ar (binutils) and, for an .rpm, rpmkeys (the rpm package). Linux only.
set -euo pipefail

[[ $# -ge 2 ]] || { sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
pub=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
shift
fail() { echo "::error::$*"; exit 1; }
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

mkdir -m 700 "$work/gnupg"
gpg --batch --quiet --homedir "$work/gnupg" --import "$pub"
gpg --batch --quiet --homedir "$work/gnupg" --export >"$work/keyring.gpg"

for pkg in "$@"; do
  pkg=$(cd "$(dirname "$pkg")" && pwd)/$(basename "$pkg")
  case $pkg in
    *.rpm)
      mkdir -p "$work/rpmdb"
      rpmkeys --dbpath "$work/rpmdb" --import "$pub"
      out=$(rpmkeys --dbpath "$work/rpmdb" --checksig -v "$pkg" 2>&1) || fail "rpm signature: $out"
      grep -qi 'signature.*OK' <<<"$out" || fail "$pkg has no signature rpm checked: $out"
      ! grep -qi 'NOKEY\|NOT OK\|BAD' <<<"$out" || fail "rpm signature: $out"
      echo "ok  $(basename "$pkg") (rpm signature)"
      ;;
    *.deb)
      dir=$work/deb
      rm -rf "$dir" && mkdir -p "$dir"
      mapfile -t members < <(ar t "$pkg")
      [[ " ${members[*]} " == *" _gpgorigin "* ]] || fail "$pkg has no _gpgorigin signature"
      (cd "$dir" && ar x "$pkg")
      signed=()
      for m in "${members[@]}"; do
        case $m in debian-binary | control.tar* | data.tar*) signed+=("$dir/$m") ;; esac
      done
      [[ ${#signed[@]} == 3 ]] || fail "$pkg: unexpected members: ${members[*]}"
      cat "${signed[@]}" >"$dir/signed"
      gpgv --keyring "$work/keyring.gpg" "$dir/_gpgorigin" "$dir/signed" 2>&1 \
        || fail "$pkg: the origin signature does not match the key"
      echo "ok  $(basename "$pkg") (debsigs origin signature)"
      ;;
    *) fail "not a .deb or .rpm: $pkg" ;;
  esac
done
