<#
.SYNOPSIS
  Prepares a Windows PC as a remote build and test host for scribe, reached from a Mac or Linux
  machine over SSH with a key (scripts/remote/windows.sh on that side). Run it once from an
  Administrator PowerShell, signed in as the account the SSH sessions will use.

.DESCRIPTION
  scripts\remote\windows-host.ps1 -PublicKey '<ssh-ed25519 AAAA... comment>'
      [-AllowFrom <address or subnet>[,...]] [-Port 22] [-Toolchain] [-NoSleep] [-NoAutoUpdate]
      [-KeepPasswords]
  scripts\remote\windows-host.ps1 [-NoSleep] [-NoAutoUpdate]
                                                    (only those steps, on a PC already set up)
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
    6. -NoSleep: keeps the PC reachable, so builds over SSH aren't cut off: no sleep or hibernation
       on AC power; Windows may not turn the network adapters off to save power (PnPCapabilities,
       from the next adapter restart or boot) and USB selective suspend is off; sshd restarts
       when it stops or fails (service recovery), and a scheduled task, scribe-sshd-wake, starts it
       again after every wake from sleep (System log, Power-Troubleshooter event 1), since sshd
       was found stopped after the PC had slept (2026-12-16).
       -NoAutoUpdate: Windows Update no longer downloads, installs or restarts by itself (policy
       NoAutoUpdate = 1, NoAutoRebootWithLoggedOnUsers = 1 under
       HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU), after update restarts cut off
       test runs (2026-12-16). Updates are then installed by hand: Settings > Windows Update >
       Check for updates.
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
    [switch]$NoAutoUpdate,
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

# Step 6: everything that keeps sshd reachable across sleep.
$WakeTask = 'scribe-sshd-wake'
$UsbSubgroup = '2a737441-1930-4402-8d77-b2bebba308a3'
$UsbSuspend = '48e6b7a6-50f5-4782-a5d4-53bb8f07e226'
$NetClass = 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}'

# The driver key of a network adapter (its NetCfgInstanceId is the adapter's interface GUID).
function Get-AdapterKey($Adapter) {
    $guid = "$($Adapter.InterfaceGuid)"
    Get-ChildItem $NetClass -ErrorAction SilentlyContinue |
        Where-Object { (Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue).NetCfgInstanceId -eq $guid } |
        Select-Object -First 1 -ExpandProperty PSPath
}
function Set-StayReachable {
    Say 'no sleep or hibernation on AC power'
    & powercfg.exe /change standby-timeout-ac 0
    & powercfg.exe /change hibernate-timeout-ac 0

    Say 'network adapters stay powered'
    # "Allow the computer to turn off this device" off: PnPCapabilities = 24 in the adapter's
    # driver key. Set-NetAdapterPowerManagement can't do it on every build (no
    # -AllowComputerToTurnOffDevice on Windows 11 26300), and a USB adapter that powers down
    # still answers ping while refusing TCP (2026-12-16). Applies when the adapter restarts.
    foreach ($a in @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue)) {
        $key = Get-AdapterKey $a
        if ($key) {
            Set-ItemProperty -Path $key -Name PnPCapabilities -Value 24 -Type DWord
        } else {
            Write-Warning "adapter '$($a.Name)': no driver key found, power management left as it is"
        }
    }
    Say 'USB selective suspend off on AC power'
    & powercfg.exe /setacvalueindex SCHEME_CURRENT $UsbSubgroup $UsbSuspend 0
    & powercfg.exe /setactive SCHEME_CURRENT

    Say 'sshd: start at boot, restart on failure'
    Set-Service -Name sshd -StartupType Automatic
    # Restart after 5 s, 5 s, then 30 s; the failure count resets after a day. Also when sshd
    # stops with an error code, not only when it crashes.
    & sc.exe failure sshd reset= 86400 actions= restart/5000/restart/5000/restart/30000 | Out-Null
    & sc.exe failureflag sshd 1 | Out-Null

    Say "scheduled task ${WakeTask}: start sshd after every wake"
    $query = "*[System[Provider[@Name='Microsoft-Windows-Power-Troubleshooter'] and EventID=1]]"
    # No double quotes inside: Windows PowerShell 5.1 hands them to native programs unescaped.
    $command = 'powershell.exe -NoProfile -NonInteractive -Command Start-Sleep -Seconds 5; Start-Service sshd'
    & schtasks.exe /Create /F /TN $WakeTask /RU SYSTEM /RL HIGHEST /SC ONEVENT /EC System /MO $query /TR $command | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "schtasks /Create $WakeTask failed ($LASTEXITCODE)" }

    Start-Service sshd
}

# Step 6b: no automatic updates (Windows 11 Pro and above honour the policy).
$UpdatePolicy = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'
function Set-NoAutoUpdate {
    Say 'Windows Update: no automatic download, install or restart'
    New-Item -Path $UpdatePolicy -Force | Out-Null
    Set-ItemProperty -Path $UpdatePolicy -Name NoAutoUpdate -Value 1 -Type DWord
    Set-ItemProperty -Path $UpdatePolicy -Name NoAutoRebootWithLoggedOnUsers -Value 1 -Type DWord
    $edition = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').EditionID
    if ($edition -match '^Core') {
        Write-Warning "Windows edition $edition ignores the update policy: pause updates in Settings instead"
    }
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
    $standby = (& powercfg.exe /query SCHEME_CURRENT SUB_SLEEP STANDBYIDLE) -match 'Current AC Power Setting Index: 0x([0-9a-f]+)' |
        Select-Object -First 1
    $wake = Get-ScheduledTask -TaskName $WakeTask -ErrorAction SilentlyContinue
    $recovery = (& sc.exe qfailure sshd) -match 'RESTART' | Select-Object -First 1
    $usb = (& powercfg.exe /query SCHEME_CURRENT $UsbSubgroup $UsbSuspend) -match 'Current AC Power Setting Index: 0x([0-9a-f]+)' |
        Select-Object -First 1
    $poweroff = @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Where-Object Status -eq 'Up' | ForEach-Object {
        $key = Get-AdapterKey $_
        $caps = if ($key) { (Get-ItemProperty $key -ErrorAction SilentlyContinue).PnPCapabilities } else { $null }
        "$($_.Name)=" + $(if ($caps -eq 24) { 'never' } else { 'allowed' })
    })
    $au = Get-ItemProperty -Path $UpdatePolicy -ErrorAction SilentlyContinue
    $addrs = Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' } |
        ForEach-Object { $_.IPAddress }
    [pscustomobject]@{
        'OpenSSH Server'   = if ($cap) { $cap.State } else { 'unknown' }
        'sshd service'     = if ($svc) { "$($svc.Status), $($svc.StartType)" } else { 'not installed' }
        'Account'          = "$env:USERDOMAIN\$env:USERNAME" + $(if (Test-AdminAccount) { ' (Administrator)' } else { '' })
        'Key file'         = "$keyFile ($keys keys)"
        'Login shell'      = if ($shell) { $shell.DefaultShell } else { 'cmd.exe (default)' }
        'sshd_config'      = if ($managed) { 'managed by this script' } else { 'stock' }
        'Sleep on AC'      = if ($standby -match '0x00000000') { 'never' } else { 'allowed' }
        'USB suspend on AC' = if ($usb -match '0x00000000') { 'off' } else { 'on' }
        'Adapter power-off' = $poweroff -join '; '
        'sshd recovery'    = if ($recovery) { 'restarts on failure' } else { 'none' }
        'Auto updates'     = if ($au -and $au.PSObject.Properties['NoAutoUpdate'] -and $au.NoAutoUpdate -eq 1) { 'off (by hand only)' } else { 'on' }
        'Wake task'        = if ($wake) { "$WakeTask, $($wake.State)" } else { 'none' }
        'Firewall rule'    = if ($rule) { "$RuleName, $($rule.Profile), enabled=$($rule.Enabled)" } else { 'none from this script' }
        'Networks'         = $profiles -join '; '
        'IPv4 addresses'   = $addrs -join ', '
    } | Format-List
}

if ($Check) { Show-State; return }

if (-not (Test-Elevated)) { throw 'run this from an Administrator PowerShell' }
if (($NoSleep -or $NoAutoUpdate) -and -not $PublicKey) {
    if ($NoSleep) { Set-StayReachable }
    if ($NoAutoUpdate) { Set-NoAutoUpdate }
    Show-State
    return
}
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

# 6. Sleep and updates
if ($NoSleep) { Set-StayReachable }
if ($NoAutoUpdate) { Set-NoAutoUpdate }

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
