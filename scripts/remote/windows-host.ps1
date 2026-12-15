<#
.SYNOPSIS
  Prepares a Windows PC as a remote build and test host for scribe, reached from a Mac or Linux
  machine over SSH with a key (scripts/remote/windows.sh on that side). Run it once from an
  Administrator PowerShell, signed in as the account the SSH sessions will use.

.DESCRIPTION
  scripts\remote\windows-host.ps1 -PublicKey '<ssh-ed25519 AAAA... comment>'
      [-AllowFrom <address or subnet>[,...]] [-Port 22] [-Toolchain] [-NoSleep] [-KeepPasswords]
  scripts\remote\windows-host.ps1 -Check

  Steps, each safe to run again:
    1. OpenSSH Server (Windows capability) installed; sshd started and set to start at boot.
    2. The public key added for this account: to C:\ProgramData\ssh\administrators_authorized_keys
       when the account is an Administrator (the file the stock sshd_config reads for them; only
       SYSTEM and Administrators may access it), else to ~\.ssh\authorized_keys.
    3. Login shell: PowerShell 7 (pwsh) when installed, else Windows PowerShell 5.1.
    4. sshd_config: key login on, password login off (-KeepPasswords leaves it on), -Port; checked
       with `sshd -t` before sshd restarts. The first run keeps a copy as sshd_config.scribe-backup.
    5. Firewall: inbound TCP on -Port for the Private and Domain profiles only, and only from
       -AllowFrom when given (e.g. 192.168.4.0/24). Warns when this PC's network is Public.
    6. -NoSleep: no sleep while on AC power, so builds over SSH aren't cut off.
    7. -Toolchain: Git, PowerShell 7, rustup with the stable MSVC toolchain, Visual Studio Build
       Tools with the C++ workload, the .NET 8 SDK (WiX, for the MSI), through winget. Run this here
       rather than over SSH: winget needs a desktop session. scripts\build\windows.ps1 doctor
       then reports anything still missing (MSRV toolchain, cargo-nextest come with `check`).

  -Check prints what is set up without changing anything.

  An Administrator signed in with a key gets an elevated session (no UAC prompt), which the ETW
  sensor and `scripts\build\windows.ps1 service-test` need. Keep the key for this PC only.

  Get this script onto a PC without a checkout:
    irm https://raw.githubusercontent.com/savex/scribe/main/scripts/remote/windows-host.ps1 -OutFile windows-host.ps1
    powershell -ExecutionPolicy Bypass -File .\windows-host.ps1 -PublicKey '...'
#>
[CmdletBinding()]
param(
    [string]$PublicKey,
    [string[]]$AllowFrom,
    [ValidateRange(1, 65535)]
    [int]$Port = 22,
    [switch]$Toolchain,
    [switch]$NoSleep,
    [switch]$KeepPasswords,
    [switch]$Check
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$SshDir = Join-Path $env:ProgramData 'ssh'
$SshdConfig = Join-Path $SshDir 'sshd_config'
$AdminKeys = Join-Path $SshDir 'administrators_authorized_keys'
$Sshd = Join-Path $env:WINDIR 'System32\OpenSSH\sshd.exe'
$RuleName = 'scribe-remote-sshd'
$Marker = '# scribe remote host (scripts/remote/windows-host.ps1)'
$Pwsh = Join-Path $env:ProgramFiles 'PowerShell\7\pwsh.exe'
$WinPs = Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'

function Say([string]$Text) { Write-Host "==> $Text" -ForegroundColor Cyan }

function Test-Elevated {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    return (New-Object Security.Principal.WindowsPrincipal $id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

# Whether this account belongs to Administrators (S-1-5-32-544) at all, elevated or not: sshd decides by
# group membership which key file it reads.
function Test-AdminAccount {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    return [bool]($id.Groups | Where-Object { $_.Value -eq 'S-1-5-32-544' })
}

function Get-KeyFile {
    if (Test-AdminAccount) { return $AdminKeys }
    return (Join-Path $env:USERPROFILE '.ssh\authorized_keys')
}

function Show-State {
    $cap = Get-WindowsCapability -Online -Name 'OpenSSH.Server*' | Select-Object -First 1
    $svc = Get-Service sshd -ErrorAction SilentlyContinue
    $keyFile = Get-KeyFile
    $keys = 0
    if (Test-Path $keyFile) { $keys = @(Get-Content $keyFile | Where-Object { $_ -match '^\s*(ssh-|ecdsa-)' }).Count }
    $shell = (Get-ItemProperty 'HKLM:\SOFTWARE\OpenSSH' -Name DefaultShell -ErrorAction SilentlyContinue)
    $managed = (Test-Path $SshdConfig) -and (Select-String -Path $SshdConfig -SimpleMatch $Marker -Quiet)
    $rule = Get-NetFirewallRule -Name $RuleName -ErrorAction SilentlyContinue
    $profiles = Get-NetConnectionProfile | ForEach-Object { "$($_.InterfaceAlias)=$($_.NetworkCategory)" }
    $addrs = Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' } |
        ForEach-Object { $_.IPAddress }
    [pscustomobject]@{
        'OpenSSH Server'   = if ($cap) { $cap.State } else { 'unknown' }
        'sshd service'     = if ($svc) { "$($svc.Status), $($svc.StartType)" } else { 'not installed' }
        'Account'          = "$env:USERDOMAIN\$env:USERNAME" + $(if (Test-AdminAccount) { ' (Administrator)' } else { '' })
        'Key file'         = "$keyFile ($keys keys)"
        'Login shell'      = if ($shell) { $shell.DefaultShell } else { 'cmd.exe (default)' }
        'sshd_config'      = if ($managed) { 'managed by this script' } else { 'stock' }
        'Firewall rule'    = if ($rule) { "$RuleName, $($rule.Profile), enabled=$($rule.Enabled)" } else { 'none from this script' }
        'Networks'         = $profiles -join '; '
        'IPv4 addresses'   = $addrs -join ', '
    } | Format-List
}

if ($Check) { Show-State; return }

if (-not (Test-Elevated)) { throw 'run this from an Administrator PowerShell' }
if (-not $PublicKey) { throw "give -PublicKey '<ssh-ed25519 AAAA... comment>' (scripts/remote/windows.sh key prints it)" }
$PublicKey = $PublicKey.Trim()
if ($PublicKey -notmatch '^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)|sk-ssh-ed25519@openssh\.com) [A-Za-z0-9+/=]+( .*)?$') {
    throw 'that is not an OpenSSH public key line (the contents of the .pub file)'
}
if ($PublicKey -match '^ssh-rsa ') { Write-Warning 'an ed25519 key is preferred (scripts/remote/windows.sh key makes one)' }

# 1. OpenSSH Server
Say 'OpenSSH Server'
$cap = Get-WindowsCapability -Online -Name 'OpenSSH.Server*' | Select-Object -First 1
if (-not $cap) { throw 'this Windows has no OpenSSH.Server capability (Windows 10 1809 or later needed)' }
if ($cap.State -ne 'Installed') { Add-WindowsCapability -Online -Name $cap.Name | Out-Null }
Set-Service sshd -StartupType Automatic
Start-Service sshd   # the first start writes the stock sshd_config and host keys
if (-not (Test-Path $SshdConfig)) { throw "sshd did not create $SshdConfig" }

# 2. Key
$keyFile = Get-KeyFile
Say "key for $env:USERNAME -> $keyFile"
$keyDir = Split-Path $keyFile
if (-not (Test-Path $keyDir)) { New-Item -ItemType Directory -Path $keyDir | Out-Null }
$existing = @()
if (Test-Path $keyFile) { $existing = @(Get-Content $keyFile) }
$keyBody = ($PublicKey -split ' ')[0..1] -join ' '
if (-not ($existing | Where-Object { $_ -like "$keyBody*" })) {
    # sshd reads the file as UTF-8 without a BOM; Add-Content in 5.1 would write the ANSI code page.
    [IO.File]::WriteAllLines($keyFile, [string[]]($existing + $PublicKey), (New-Object Text.UTF8Encoding $false))
}
if ($keyFile -eq $AdminKeys) {
    # sshd refuses this file unless only SYSTEM and Administrators can access it. SIDs, not names:
    # the group names are translated on non-English Windows.
    & icacls.exe $AdminKeys /inheritance:r /grant '*S-1-5-32-544:F' /grant '*S-1-5-18:F' | Out-Null
} else {
    & icacls.exe $keyFile /inheritance:r /grant "${env:USERDOMAIN}\${env:USERNAME}:F" /grant '*S-1-5-18:F' | Out-Null
}
if ($LASTEXITCODE -ne 0) { throw "icacls failed on $keyFile" }

# 3. Login shell
$shell = if (Test-Path $Pwsh) { $Pwsh } else { $WinPs }
Say "login shell $shell"
if (-not (Test-Path 'HKLM:\SOFTWARE\OpenSSH')) { New-Item 'HKLM:\SOFTWARE\OpenSSH' | Out-Null }
New-ItemProperty 'HKLM:\SOFTWARE\OpenSSH' -Name DefaultShell -Value $shell -PropertyType String -Force | Out-Null

# 4. sshd_config: a block of our own at the top (sshd keeps the first value it reads for a keyword,
# and the stock file ends in a Match block where global keywords would not apply).
Say 'sshd_config'
$backup = "$SshdConfig.scribe-backup"
if (-not (Test-Path $backup)) { Copy-Item $SshdConfig $backup }
$lines = @(Get-Content $SshdConfig)
$start = [Array]::IndexOf($lines, $Marker)
if ($start -ge 0) {
    $end = $start
    while ($end + 1 -lt $lines.Count -and $lines[$end + 1] -ne '') { $end++ }
    $lines = @($lines | Select-Object -First $start) + @($lines | Select-Object -Skip ($end + 2))
}
$block = @(
    $Marker,
    "Port $Port",
    'PubkeyAuthentication yes',
    "PasswordAuthentication $(if ($KeepPasswords) { 'yes' } else { 'no' })",
    'KbdInteractiveAuthentication no',
    'PermitEmptyPasswords no',
    ''
)
[IO.File]::WriteAllLines($SshdConfig, [string[]]($block + $lines), (New-Object Text.UTF8Encoding $false))
& $Sshd -t
if ($LASTEXITCODE -ne 0) {
    Copy-Item $backup $SshdConfig -Force
    throw 'sshd -t refused the new sshd_config; the backup was put back'
}
Restart-Service sshd

# 5. Firewall: our rule on Private and Domain only; the capability's own rule (any profile) is turned off.
Say "firewall: TCP $Port, Private and Domain networks"
Get-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -ErrorAction SilentlyContinue | Disable-NetFirewallRule
Remove-NetFirewallRule -Name $RuleName -ErrorAction SilentlyContinue
$ruleArgs = @{
    Name = $RuleName; DisplayName = 'scribe remote host: OpenSSH Server'; Direction = 'Inbound'
    Protocol = 'TCP'; LocalPort = $Port; Action = 'Allow'; Profile = 'Private,Domain'; Program = $Sshd
}
if ($AllowFrom) { $ruleArgs.RemoteAddress = $AllowFrom }
New-NetFirewallRule @ruleArgs | Out-Null
$public = @(Get-NetConnectionProfile | Where-Object { $_.NetworkCategory -eq 'Public' })
foreach ($p in $public) {
    Write-Warning ("network '$($p.InterfaceAlias)' is Public, so SSH is blocked on it. If it is your own network: " +
        "Set-NetConnectionProfile -InterfaceAlias '$($p.InterfaceAlias)' -NetworkCategory Private")
}

# 6. Sleep
if ($NoSleep) {
    Say 'no sleep on AC power'
    & powercfg.exe /change standby-timeout-ac 0
    & powercfg.exe /change hibernate-timeout-ac 0
}

# 7. Toolchain
if ($Toolchain) {
    if (-not (Get-Command winget -ErrorAction SilentlyContinue)) { throw 'winget is missing: install "App Installer" from the Microsoft Store' }
    $packages = @(
        @{ Id = 'Git.Git' },
        @{ Id = 'Microsoft.PowerShell' },
        @{ Id = 'Rustlang.Rustup' },
        @{ Id = 'Microsoft.VisualStudio.2022.BuildTools'
           Override = '--wait --quiet --norestart --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended' },
        @{ Id = 'Microsoft.DotNet.SDK.8' }
    )
    foreach ($p in $packages) {
        Say "winget $($p.Id)"
        $wingetArgs = @('install', '--id', $p.Id, '--exact', '--silent', '--accept-package-agreements', '--accept-source-agreements')
        if ($p.ContainsKey('Override')) { $wingetArgs += @('--override', $p.Override) }
        & winget @wingetArgs
        # -1978335189: already installed and no newer version.
        if ($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne -1978335189) { Write-Warning "winget $($p.Id) exited with $LASTEXITCODE" }
    }
    $rustup = Join-Path $env:USERPROFILE '.cargo\bin\rustup.exe'
    if (Test-Path $rustup) {
        Say 'Rust stable (MSVC)'
        & $rustup toolchain install stable-x86_64-pc-windows-msvc --profile minimal --component clippy,rustfmt
        & $rustup default stable-x86_64-pc-windows-msvc
    }
    # pwsh may be new: make it the login shell.
    if (Test-Path $Pwsh) {
        New-ItemProperty 'HKLM:\SOFTWARE\OpenSSH' -Name DefaultShell -Value $Pwsh -PropertyType String -Force | Out-Null
    }
}

Say 'done'
Show-State
$fp = & (Join-Path $env:WINDIR 'System32\OpenSSH\ssh-keygen.exe') -lf (Join-Path $SshDir 'ssh_host_ed25519_key.pub')
Write-Host "Host key (compare with what ssh shows on the first connection): $fp"
Write-Host "On the Mac: scripts/remote/windows.sh add <name> <address> $env:USERNAME, then scripts/remote/windows.sh check"
