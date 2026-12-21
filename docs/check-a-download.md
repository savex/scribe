# Check a download

Before you install scribe, check that the files are the ones the project released and that nobody
changed them on the way. Each release has:

| File | What it proves |
|---|---|
| `SHA256SUMS` | the checksum of every file in the release |
| `SHA256SUMS.minisig` | `SHA256SUMS` was signed with the project's minisign key ([`minisign.pub`](../packaging/minisign.pub)) |
| `scribe-packages.asc` | the OpenPGP key that signs the `.deb` and `.rpm` packages |
| build attestations | the archives and the MSI were built by this repository's Release workflow on GitHub |

The `.pkg` for macOS is also signed with a Developer ID and notarized by Apple. The MSI and the
desktop app on Windows are not code-signed yet, so the checksum and the attestation are what you
can check there.

## 1. The signature and the checksums (every system)

Get `minisign` (Linux: `apt install minisign` / `dnf install minisign`; macOS: `brew install
minisign`; Windows: `scoop install minisign`, or the release on minisign's GitHub page), and
`minisign.pub` from this repository. In the folder with your downloads and `SHA256SUMS`:

```bash
minisign -Vm SHA256SUMS -p minisign.pub
```

It must say `Signature and comment signature verified` and show the trusted comment
`scribe <version> SHA256SUMS`. Then compare your files with `SHA256SUMS`:

```bash
sha256sum -c SHA256SUMS --ignore-missing             # Linux
```

```bash
shasum -a 256 -c SHA256SUMS --ignore-missing         # macOS
```

On Windows, compare the hash with the line for the file in `SHA256SUMS`:

```powershell
(Get-FileHash scribe-<version>-x86_64-pc-windows-msvc.msi).Hash.ToLower()
```

## 2. Where it was built (archives and MSI)

With the GitHub CLI (`gh`), check that the Release workflow built a file:

```bash
gh attestation verify scribe-<version>-x86_64-pc-windows-msvc.msi -R savex/scribe
```

This works for the archives (`scribe-…` and `scribe-desktop-…`, `.tar.gz` and `.zip`) and the MSI.
The `.deb`, `.rpm` and `.pkg` are made from those archives when the release is signed, so the
signatures cover them instead.

## 3. The package signatures

**Linux packages** (`scribe` and `scribe-desktop`) are signed with `scribe-packages.asc`:

```bash
sudo rpm --import scribe-packages.asc
rpm -K scribe-<version>.x86_64.rpm scribe-desktop-<version>.x86_64.rpm     # "digests signatures OK"
```

For a `.deb`, `scripts/ci/package-signature-check.sh scribe-packages.asc <file>.deb` (in this
repository) checks its origin signature; `SHA256SUMS` covers it either way.

**The macOS package:**

```bash
pkgutil --check-signature scribe-<version>-universal-apple-darwin.pkg    # names the Developer ID
spctl --assess --type install -v scribe-<version>-universal-apple-darwin.pkg   # source=Notarized Developer ID
```

More detail, and how the project signs a release, is in
[`packaging/README.md`](../packaging/README.md#checking-a-download).
