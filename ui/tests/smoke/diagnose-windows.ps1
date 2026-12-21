# Runs after a failed Windows smoke test (UI tests workflow): finds out whether the app itself
# opens WebView2's DevTools endpoint, and what msedgedriver does when it starts the app.
# Env: APP (scribe-desktop.exe), NATIVE_DRIVER (msedgedriver.exe). Writes to $env:RUNNER_TEMP\smoke-diag.
$ErrorActionPreference = 'Continue'
$out = Join-Path $env:RUNNER_TEMP 'smoke-diag'
New-Item -ItemType Directory -Force $out | Out-Null

function Show($title, $path) {
    Write-Host "----- $title"
    if (Test-Path $path) { Get-Content $path -Tail 80 } else { Write-Host '(none)' }
}

# 1. The app on its own, with the debugging port msedgedriver asks WebView2 for.
Write-Host '===== 1. The app started directly with --remote-debugging-port=9222'
$data = Join-Path $out 'webview2-data'
$env:WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS = '--remote-debugging-port=9222'
$env:WEBVIEW2_USER_DATA_FOLDER = $data
$app = Start-Process -FilePath $env:APP -ArgumentList '--socket', '\\.\pipe\scribe-diag' -PassThru `
    -RedirectStandardOutput (Join-Path $out 'app.out') -RedirectStandardError (Join-Path $out 'app.err')
Remove-Item Env:WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS, Env:WEBVIEW2_USER_DATA_FOLDER
$version = $null
for ($i = 0; $i -lt 30 -and -not $app.HasExited; $i++) {
    Start-Sleep -Seconds 1
    try { $version = Invoke-RestMethod 'http://127.0.0.1:9222/json/version' -TimeoutSec 2; break } catch {}
}
if ($app.HasExited) { Write-Host "The app exited with code $($app.ExitCode)" } else { Write-Host 'The app is running' }
if ($version) {
    Write-Host 'DevTools endpoint:'; $version | ConvertTo-Json
    try { Invoke-RestMethod 'http://127.0.0.1:9222/json/list' -TimeoutSec 2 | ConvertTo-Json } catch { Write-Host "json/list: $_" }
} else { Write-Host 'No DevTools endpoint on 9222 within 30 s' }
Write-Host 'User data folder:'
Get-ChildItem -Force -Recurse -Depth 1 $data -ErrorAction SilentlyContinue | Select-Object -First 30 FullName | Format-Table -HideTableHeaders
Get-Process -Name msedgewebview2 -ErrorAction SilentlyContinue | Select-Object Id, StartTime | Format-Table
if (-not $app.HasExited) { Stop-Process -Id $app.Id -Force }
Get-Process -Name msedgewebview2 -ErrorAction SilentlyContinue | Stop-Process -Force
Show 'app stdout' (Join-Path $out 'app.out')
Show 'app stderr' (Join-Path $out 'app.err')

# 2. msedgedriver alone, verbose, with the capabilities tauri-driver 2.2.0 sends it.
Write-Host '===== 2. msedgedriver started directly (verbose)'
$log = Join-Path $out 'msedgedriver.log'
$driver = Start-Process -FilePath $env:NATIVE_DRIVER -ArgumentList '--port=9516', '--verbose', "--log-path=$log" -PassThru
Start-Sleep -Seconds 2
$caps = @{ capabilities = @{ alwaysMatch = @{
    browserName = 'webview2'; 'ms:edgeChromium' = $true
    'ms:edgeOptions' = @{ binary = $env:APP; args = @('--socket', '\\.\pipe\scribe-diag') }
} } } | ConvertTo-Json -Depth 6
try {
    $session = Invoke-RestMethod -Method Post 'http://127.0.0.1:9516/session' -Body $caps -ContentType 'application/json' -TimeoutSec 90
    Write-Host "Session created: $($session.value.sessionId)"
    Invoke-RestMethod -Method Delete "http://127.0.0.1:9516/session/$($session.value.sessionId)" | Out-Null
} catch {
    Write-Host "Session failed: $_"
    if ($_.ErrorDetails) { Write-Host $_.ErrorDetails.Message.Substring(0, [Math]::Min(600, $_.ErrorDetails.Message.Length)) }
}
Stop-Process -Id $driver.Id -Force -ErrorAction SilentlyContinue
Get-Process -Name scribe-desktop, msedgewebview2 -ErrorAction SilentlyContinue | Stop-Process -Force
Write-Host '----- msedgedriver log (launch, environment, DevTools, exit lines)'
if (Test-Path $log) {
    Select-String -Path $log -Pattern 'Launch|WEBVIEW2|DevTools|user-data|exit|crash|error|binary' |
        Select-Object -First 60 | ForEach-Object { $_.Line.Substring(0, [Math]::Min(300, $_.Line.Length)) }
}
exit 0
