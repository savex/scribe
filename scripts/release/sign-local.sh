#!/usr/bin/env bash
# Signs a scribe release on the owner's Mac (plan phase 13): no signing key is stored on GitHub.
#
#   scripts/release/sign-local.sh <tag>                      the draft release the Release workflow made
#   scripts/release/sign-local.sh --from <dir> [--test-keys] [--out <dir>]
#
# With a tag: downloads the draft's build files (archives, the desktop app's archives and the MSI), checks their GitHub
# build-provenance attestations (made by .github/workflows/release.yml from that tag), signs, uploads
# the signed files to the draft and starts the Release check workflow; you publish the draft after it.
# With --from: takes the build files from a folder (a Release dry run's `release-build` artifact) and
# uploads nothing. --test-keys makes throwaway keys and leaves the .pkg unsigned (the dry run does).
#
# It makes from the build files, as the Release workflow did before:
#   scribe_<v>_amd64.deb, scribe-<v>.x86_64.rpm  scripts/build/linux-packages.sh, then signed with
#                       gpg (debsigs origin signature `_gpgorigin`; rpmsign), so a smartcard key works
#   scribe-desktop_<v>_amd64.deb, scribe-desktop-<v>.x86_64.rpm   the same for the desktop app
#                       (linux-packages.sh --desktop, from scribe-desktop-<v>-x86_64-unknown-linux-gnu)
#   scribe-<v>-universal-apple-darwin.pkg       scripts/build/macos-pkg.sh --desktop: Developer ID
#                       signed (Scribe.app too), notarized and stapled (skipped, with a warning, while
#                       packaging/macos/team-id is missing)
#   scribe-packages.asc  the package key, copied from packaging/
#   SHA256SUMS, SHA256SUMS.minisig              every file, signed with minisign
#
# Keys and settings (packaging/README.md, "Signing a release"):
#   gpg secret key for packaging/scribe-packages.asc   in your keyring (or on a smartcard)
#   SCRIBE_MINISIGN_KEY    minisign secret key for packaging/minisign.pub (default ~/.minisign/scribe.key)
#   Developer ID Application / Installer identities of the team in packaging/macos/team-id, in the
#                          login keychain (override with SCRIBE_SIGN_APP / SCRIBE_SIGN_INSTALLER)
#   SCRIBE_NOTARY_PROFILE  notarytool keychain profile (default scribe-notary; made once with
#                          `xcrun notarytool store-credentials scribe-notary`)
# Tools: gh, gpg, minisign, rpmsign and rpmkeys (Homebrew: gnupg, minisign, rpm), Xcode tools.
set -euo pipefail
# Runs under macOS's bash 3.2 too: no mapfile, no associative arrays.

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
say() { echo "sign-local: $*" >&2; }
die() { echo "sign-local: error: $*" >&2; exit 1; }
usage() { sed -n '2,33p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }

tag="" from="" out="" test_keys="" upload=1
while [[ $# -gt 0 ]]; do
  case $1 in
    --from) from=${2:?--from needs a folder}; shift 2 ;;
    --out) out=${2:?--out needs a folder}; shift 2 ;;
    --test-keys) test_keys=1; shift ;;
    --no-upload) upload=""; shift ;;
    -h | --help) usage ;;
    -*) die "unknown option $1" ;;
    *) [[ -z $tag ]] || usage; tag=$1; shift ;;
  esac
done
[[ -n $tag || -n $from ]] || usage
[[ -z $tag || -z $from ]] || die "give a tag or --from, not both"
[[ -z $test_keys || -n $from ]] || die "--test-keys only with --from (never for a real release)"
[[ -n $tag ]] || upload=""
[[ $(uname -s) == Darwin ]] || die "runs on macOS (the .pkg needs pkgbuild, codesign and notarytool)"

need() { command -v "$1" >/dev/null || die "$1 not found ($2)"; }
need gpg "brew install gnupg"
need gpgv "brew install gnupg"
need minisign "brew install minisign"
need rpmsign "brew install rpm"
need rpmkeys "brew install rpm"
[[ -z $tag ]] || need gh "brew install gh"

work=$(mktemp -d)
cleanup() {
  [[ -n ${test_gnupg:-} ]] && gpgconf --homedir "$test_gnupg" --kill all 2>/dev/null || true
  rm -rf "$work"
}
trap cleanup EXIT
in=$work/in
mkdir -p "$in"

# ---- build files -------------------------------------------------------------------------------
if [[ -n $tag ]]; then
  repo=$(cd "$ROOT" && gh repo view --json nameWithOwner -q .nameWithOwner)
  draft=$(gh release view "$tag" -R "$repo" --json isDraft -q .isDraft 2>/dev/null) \
    || die "no release $tag on $repo (the Release workflow makes the draft)"
  [[ $draft == true ]] || die "$tag is already published; signed files are only added to a draft"
  say "downloading the build files of $tag"
  gh release download "$tag" -R "$repo" -D "$work/dl" -p '*.tar.gz' -p '*.zip' -p '*.msi'
  for f in "$work/dl"/*; do
    gh attestation verify "$f" -R "$repo" --signer-workflow "$repo/.github/workflows/release.yml" \
      --source-ref "refs/tags/$tag" >/dev/null 2>&1 \
      || die "$(basename "$f") has no build-provenance attestation from release.yml at $tag"
    say "attested  $(basename "$f")"
    mv "$f" "$in/"
  done
else
  from=$(cd "$from" && pwd)
  for f in "$from"/*.tar.gz "$from"/*.zip "$from"/*.msi; do
    [[ -f $f ]] && cp "$f" "$in/"
  done
fi

# The version from the Linux archive's name (not the desktop one's); it must match the tag.
linux_archive=$(cd "$in" && ls scribe-[0-9]*-x86_64-unknown-linux-gnu.tar.gz 2>/dev/null | head -1)
[[ -n $linux_archive ]] || die "no scribe-<version>-x86_64-unknown-linux-gnu.tar.gz among the build files"
version=${linux_archive#scribe-}
version=${version%-x86_64-unknown-linux-gnu.tar.gz}
[[ $version != *[!A-Za-z0-9.+~-]* ]] || die "odd characters in version '$version'"
[[ -z $tag || $tag == "v$version" ]] || die "the build files are version $version, not $tag"
for t in aarch64-apple-darwin x86_64-apple-darwin; do
  [[ -f $in/scribe-$version-$t.tar.gz ]] || die "no scribe-$version-$t.tar.gz among the build files"
done
for t in x86_64-unknown-linux-gnu aarch64-apple-darwin x86_64-apple-darwin; do
  [[ -f $in/scribe-desktop-$version-$t.tar.gz ]] || die "no scribe-desktop-$version-$t.tar.gz among the build files"
done
say "version $version"

out=${out:-$ROOT/dist/release-$version}
mkdir -p "$out"
out=$(cd "$out" && pwd)
rm -f "$out"/*

# ---- keys --------------------------------------------------------------------------------------
gpg_pub=$ROOT/packaging/scribe-packages.asc
minisign_pub=$ROOT/packaging/minisign.pub
minisign_key=${SCRIBE_MINISIGN_KEY:-$HOME/.minisign/scribe.key}
team="" app="" installer=""
if [[ -n $test_keys ]]; then
  say "throwaway keys (test only)"
  test_gnupg=$work/gnupg
  mkdir -m 700 "$test_gnupg"
  export GNUPGHOME=$test_gnupg
  gpg --batch --quiet --pinentry-mode loopback --passphrase '' \
    --quick-gen-key "scribe test packages <packages@example.com>" rsa4096 sign 1d 2>/dev/null
  gpg_pub=$out/scribe-packages.asc.test
  gpg --batch --armor --export >"$gpg_pub"
  minisign_pub=$out/minisign.pub.test
  minisign_key=$work/minisign.key
  minisign -G -E -W -f -p "$minisign_pub" -s "$minisign_key" >/dev/null
else
  [[ -f $gpg_pub ]] || die "no packaging/scribe-packages.asc (packaging/README.md, 'Signing a release')"
  [[ -f $minisign_pub ]] || die "no packaging/minisign.pub"
  [[ -f $minisign_key ]] || die "no minisign secret key at $minisign_key (set SCRIBE_MINISIGN_KEY)"
  # Ed25519 (base64 "RW…"): what minisign 0.x in the distributions checks; minisign 2 makes SLH-DSA
  # keys unless given -E.
  [[ $(sed -n 2p "$minisign_pub") == RW* ]] || die "packaging/minisign.pub is not an Ed25519 key (make it with minisign -G -E)"
  [[ -f $ROOT/packaging/macos/team-id ]] && team=$(tr -d '[:space:]' <"$ROOT/packaging/macos/team-id")
fi
fpr=$(gpg --batch --with-colons --import-options show-only --import "$gpg_pub" 2>/dev/null \
  | awk -F: '$1 == "fpr" { print $10; exit }')
[[ -n $fpr ]] || die "no key in $gpg_pub"
gpg --batch --list-secret-keys "$fpr" >/dev/null 2>&1 \
  || die "the secret key of $gpg_pub ($fpr) is not in your keyring or on a connected card"
say "package key $fpr"

if [[ -n $team ]]; then
  app=${SCRIBE_SIGN_APP:-$(security find-identity -v -p codesigning \
    | sed -n "s/.*\"\(Developer ID Application: .* ($team)\)\"\$/\1/p" | head -1)}
  installer=${SCRIBE_SIGN_INSTALLER:-$(security find-identity -v \
    | sed -n "s/.*\"\(Developer ID Installer: .* ($team)\)\"\$/\1/p" | head -1)}
  [[ -n $app ]] || die "no 'Developer ID Application: … ($team)' identity in your keychain"
  [[ -n $installer ]] || die "no 'Developer ID Installer: … ($team)' identity in your keychain"
  [[ $app == *"($team)" && $installer == *"($team)" ]] || die "the identities are not from team $team"
  say "Apple identities of team $team"
elif [[ -z $test_keys ]]; then
  say "warning: no packaging/macos/team-id: this release gets no .pkg"
fi

# ---- Linux packages ----------------------------------------------------------------------------
tar xzf "$in/$linux_archive" -C "$work"
linux_bins=$work/scribe-$version-x86_64-unknown-linux-gnu
pkgs=$(cd "$ROOT" && env -u SCRIBE_PACKAGE_KEY scripts/build/linux-packages.sh "$linux_bins" \
  x86_64-unknown-linux-gnu "$version")
deb=$(grep '\.deb$' <<<"$pkgs")
rpm=$(grep '\.rpm$' <<<"$pkgs")
[[ -f $deb && -f $rpm ]] || die "linux-packages.sh made no .deb and .rpm: $pkgs"
# The package versions keep `~` (it sorts a pre-release before the release in dpkg and rpm), but
# GitHub turns `~` in asset names into `.`, so the files are named with `-` instead.
deb_name=$(basename "$deb" | tr '~' '-')
rpm_name=$(basename "$rpm" | tr '~' '-')
mv "$deb" "$out/$deb_name"
mv "$rpm" "$out/$rpm_name"
deb=$out/$deb_name
rpm=$out/$rpm_name

# The desktop app's packages (phase 16 step 8), named and signed the same way.
tar xzf "$in/scribe-desktop-$version-x86_64-unknown-linux-gnu.tar.gz" -C "$work"
pkgs=$(cd "$ROOT" && env -u SCRIBE_PACKAGE_KEY scripts/build/linux-packages.sh --desktop \
  "$work/scribe-desktop-$version-x86_64-unknown-linux-gnu" x86_64-unknown-linux-gnu "$version")
desktop_deb=$(grep '\.deb$' <<<"$pkgs")
desktop_rpm=$(grep '\.rpm$' <<<"$pkgs")
[[ -f $desktop_deb && -f $desktop_rpm ]] || die "linux-packages.sh --desktop made no .deb and .rpm: $pkgs"
mv "$desktop_deb" "$out/$(basename "$desktop_deb" | tr '~' '-')"
mv "$desktop_rpm" "$out/$(basename "$desktop_rpm" | tr '~' '-')"
desktop_deb=$out/$(basename "$desktop_deb" | tr '~' '-')
desktop_rpm=$out/$(basename "$desktop_rpm" | tr '~' '-')

keyring=$work/keyring.gpg
gpg --batch --dearmor <"$gpg_pub" >"$keyring"

# debsigs origin signature: a detached gpg signature over debian-binary, control.tar.* and data.tar.*
# in archive order, appended as the ar member `_gpgorigin` (what nfpm and debsigs write).
sign_deb() {
  local pkg=$1 d=$work/deb members m size
  rm -rf "$d" && mkdir -p "$d"
  members=$(ar t "$pkg")
  ! grep -qx _gpgorigin <<<"$members" || die "$(basename "$pkg") is already signed"
  (cd "$d" && ar x "$pkg")
  : >"$d/signed"
  for m in $members; do
    case $m in debian-binary | control.tar* | data.tar*) cat "$d/$m" >>"$d/signed" ;; esac
  done
  gpg --local-user "$fpr" --armor --detach-sign --output "$d/_gpgorigin" "$d/signed"
  size=$(wc -c <"$d/_gpgorigin" | tr -d ' ')
  printf '%-16s%-12s%-6s%-6s%-8s%-10s`\n' _gpgorigin "$(date +%s)" 0 0 100644 "$size" >>"$pkg"
  cat "$d/_gpgorigin" >>"$pkg"
  [[ $((size % 2)) == 0 ]] || printf '\n' >>"$pkg"
  # Check it as package-signature-check.sh does.
  rm -rf "$d" && mkdir -p "$d"
  (cd "$d" && ar x "$pkg")
  : >"$d/signed"
  for m in $(ar t "$pkg"); do
    case $m in debian-binary | control.tar* | data.tar*) cat "$d/$m" >>"$d/signed" ;; esac
  done
  gpgv --keyring "$keyring" "$d/_gpgorigin" "$d/signed" >/dev/null 2>&1 \
    || die "$(basename "$pkg"): the origin signature does not check"
  say "signed    $(basename "$pkg") (debsigs origin signature)"
}

sign_rpm() {
  local pkg=$1 db=$work/rpmdb check
  local defs=(--define "_gpg_name $fpr" --define "__gpg $(command -v gpg)")
  [[ -n ${GNUPGHOME:-} ]] && defs+=(--define "_gpg_path $GNUPGHOME")
  rpmsign "${defs[@]}" --addsign "$pkg" >/dev/null
  rm -rf "$db" && mkdir -p "$db"
  rpmkeys --dbpath "$db" --import "$gpg_pub"
  check=$(rpmkeys --dbpath "$db" --checksig -v "$pkg" 2>&1) || die "rpm signature: $check"
  grep -qi 'signature.*OK' <<<"$check" && ! grep -qi 'NOKEY\|NOT OK\|BAD' <<<"$check" \
    || die "rpm signature: $check"
  say "signed    $(basename "$pkg") (rpm signature)"
}

GPG_TTY=$(tty 2>/dev/null) || GPG_TTY=""
export GPG_TTY # gpg's pinentry asks on this terminal when no graphical one is set up
sign_deb "$deb"
sign_rpm "$rpm"
sign_deb "$desktop_deb"
sign_rpm "$desktop_rpm"

# ---- macOS package -----------------------------------------------------------------------------
if [[ -n $team || -n $test_keys ]]; then
  for t in aarch64 x86_64; do
    tar xzf "$in/scribe-$version-$t-apple-darwin.tar.gz" -C "$work"
    tar xzf "$in/scribe-desktop-$version-$t-apple-darwin.tar.gz" -C "$work"
  done
  pkg=$(cd "$ROOT" && env -u SCRIBE_NOTARY_KEY -u SCRIBE_NOTARY_KEY_ID -u SCRIBE_NOTARY_ISSUER \
    -u SCRIBE_KEYCHAIN SCRIBE_SIGN_APP="$app" SCRIBE_SIGN_INSTALLER="$installer" \
    SCRIBE_NOTARY_PROFILE="${team:+${SCRIBE_NOTARY_PROFILE:-scribe-notary}}" \
    scripts/build/macos-pkg.sh --desktop "$work/scribe-desktop-$version-aarch64-apple-darwin" \
    "$work/scribe-desktop-$version-x86_64-apple-darwin" "$work/scribe-$version-aarch64-apple-darwin" \
    "$work/scribe-$version-x86_64-apple-darwin" "$version" | tail -1)
  [[ -f $pkg ]] || die "macos-pkg.sh made no .pkg: $pkg"
  mv "$pkg" "$out/"
  say "packaged  $(basename "$pkg")${team:+ (signed, notarized)}"
fi

# ---- checksums ---------------------------------------------------------------------------------
cp "$in"/* "$out/"
if [[ -n $test_keys ]]; then cp "$gpg_pub" "$out/scribe-packages.asc"; else cp "$gpg_pub" "$out/"; fi
(
  cd "$out"
  files=$(ls | grep -v -e '^SHA256SUMS' -e '\.test$' | sort)
  # shellcheck disable=SC2086
  shasum -a 256 $files >SHA256SUMS
)
say "signing SHA256SUMS (minisign asks for its password)"
minisign -S -s "$minisign_key" -x "$out/SHA256SUMS.minisig" -m "$out/SHA256SUMS" \
  -t "scribe $version SHA256SUMS" >/dev/null
minisign -V -q -p "$minisign_pub" -x "$out/SHA256SUMS.minisig" -m "$out/SHA256SUMS" \
  || die "SHA256SUMS signature does not check"
say "signed    SHA256SUMS"
ls -l "$out" | sed 's/^/    /' >&2

# ---- upload ------------------------------------------------------------------------------------
if [[ -n $upload ]]; then
  for f in "$out"/*; do
    case $(basename "$f") in
      *[!A-Za-z0-9._-]*) die "$(basename "$f"): GitHub would rename it (only letters, digits, . _ - keep)" ;;
    esac
  done
  signed=("$deb" "$rpm" "$desktop_deb" "$desktop_rpm" "$out/scribe-packages.asc" "$out/SHA256SUMS" "$out/SHA256SUMS.minisig")
  for p in "$out"/*.pkg; do [[ -f $p ]] && signed+=("$p"); done
  # A rerun replaces what an earlier run uploaded, whatever its names were.
  old_assets=$(gh release view "$tag" -R "$repo" --json assets -q '.assets[].name' \
    | grep -E '\.(deb|rpm|pkg)$|^SHA256SUMS|^scribe-packages\.asc$' || true)
  for a in $old_assets; do
    gh release delete-asset "$tag" "$a" -R "$repo" --yes >/dev/null
    say "removed   $a (from an earlier run)"
  done
  say "uploading the signed files to the draft $tag"
  gh release upload "$tag" -R "$repo" "${signed[@]}" --clobber
  gh workflow run release-check.yml -R "$repo" --ref main -f tag="$tag"
  say "started the Release check workflow: gh run list -R $repo --workflow release-check.yml"
  say "when it passes, publish:  gh release edit $tag -R $repo --draft=false"
fi
echo "$out"
