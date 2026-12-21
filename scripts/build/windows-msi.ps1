<#
.SYNOPSIS
  Builds the scribe MSI (plan phase 13) with WiX from packaging\windows\scribe.wxs.

.DESCRIPTION
  scripts\build\windows-msi.ps1 -Bins <folder with scribed.exe and scribe.exe> [-Desktop <folder with scribe-desktop.exe>] [-Version <version>] [-Out <file>]

  Writes dist\scribe-<version>-x86_64-pc-windows-msvc.msi (or -Out) and prints its path; the caller
  adds checksums (scripts\build\windows.ps1 release, .github\workflows\release.yml). -Version
  defaults to SCRIBE_VERSION, else the version scribed.exe reports; the MSI's own version is its x.y.z (MSI versions are numbers only),
  and every build gets a new ProductCode, so any build upgrades any other of the same version.
  WiX WIX_VERSION (scripts\build\config) is installed as a .NET tool into target\tools\ when
  missing, with the Util and UI extensions of the same version. Needs the .NET SDK (8 or newer).
  -Desktop adds the desktop app as the feature Desktop, off by default (phase 16 step 8;
  packaging\windows\scribe.wxs), and the installer's dialogs: a feature choice when it is run by
  hand, and Modify in Settings > Apps to remove only the app or everything; msiexec ... DESKTOP=1
  installs it silently.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string]$Bins,
    [string]$Desktop,
    [string]$Version = $env:SCRIBE_VERSION,
    [string]$Out
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$Config = @{}
foreach ($line in Get-Content (Join-Path $PSScriptRoot 'config')) {
    if ($line -match '^\s*#' -or $line -notmatch '=') { continue }
    $key, $value = $line -split '=', 2
    $fromEnv = [Environment]::GetEnvironmentVariable($key)
    if ($fromEnv) { $Config[$key] = $fromEnv } else { $Config[$key] = $value }
}
$wixVersion = $Config['WIX_VERSION']

$Bins = (Resolve-Path $Bins).Path
foreach ($exe in 'scribed.exe', 'scribe.exe') {
    if (-not (Test-Path (Join-Path $Bins $exe))) { throw "no $exe in $Bins" }
}
$desktopArgs = @()
if ($Desktop) {
    $Desktop = (Resolve-Path $Desktop).Path
    if (-not (Test-Path (Join-Path $Desktop 'scribe-desktop.exe'))) { throw "no scribe-desktop.exe in $Desktop" }
    $desktopArgs = @('-d', "Desktop=$Desktop")
}
if (-not $Version) {
    # The version the binary reports: `scribed <version>`.
    $Version = ((& (Join-Path $Bins 'scribed.exe') --version) -split ' ', 2)[1]
    if (-not $Version) { throw 'pass -Version: scribed.exe --version printed nothing' }
}
if ($Version -notmatch '^(\d+)\.(\d+)\.(\d+)') { throw "version $Version does not start with x.y.z" }
$msiVersion = $Matches[0]
if (-not $Out) { $Out = Join-Path $Root "dist\scribe-$Version-x86_64-pc-windows-msvc.msi" }
New-Item -ItemType Directory -Force -Path (Split-Path $Out) | Out-Null

# WiX as a .NET tool in target\tools\wix-<version>, its extensions in the same folder (WIX_EXTENSIONS).
$tools = Join-Path $Root "target\tools\wix-$wixVersion"
$wix = Join-Path $tools 'wix.exe'
if (-not (Test-Path $wix)) {
    Write-Host "==> installing WiX $wixVersion" -ForegroundColor Cyan
    # A folder without wix.exe is a leftover (an interrupted install, a build cache that kept part of
    # target\): dotnet tool install refuses it.
    if (Test-Path $tools) { Remove-Item -Recurse -Force $tools }
    & dotnet tool install wix --version $wixVersion --tool-path $tools | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "dotnet tool install wix $wixVersion failed ($LASTEXITCODE)" }
}
$env:WIX_EXTENSIONS = $tools
# Util for WixQuietExec; UI for the dialogs of a build with the desktop feature.
$exts = @()
foreach ($name in 'WixToolset.Util.wixext', 'WixToolset.UI.wixext') {
    $ext = "$name/$wixVersion"
    & $wix extension add -g $ext | Out-Host
    if ($LASTEXITCODE -ne 0 -and -not (& $wix extension list -g | Select-String -SimpleMatch $name)) {
        throw "wix extension add $ext failed ($LASTEXITCODE)"
    }
    $exts += '-ext', $ext
}

$with = if ($Desktop) { ', with the desktop feature' } else { '' }
Write-Host "==> building $(Split-Path -Leaf $Out) (MSI version $msiVersion$with)" -ForegroundColor Cyan
& $wix build (Join-Path $Root 'packaging\windows\scribe.wxs') -arch x64 @exts `
    -d "Version=$msiVersion" -d "Bins=$Bins" -d "Root=$Root" @desktopArgs -o $Out | Out-Host
if ($LASTEXITCODE -ne 0) { throw "wix build failed ($LASTEXITCODE)" }
Remove-Item -Force -ErrorAction SilentlyContinue ([IO.Path]::ChangeExtension($Out, '.wixpdb'))
Write-Output $Out
