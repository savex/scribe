# Sensors workflow, Windows (Administrator), kperf step 3a (workfiles/kperf-spec.md section 11,
# question 5): which Microsoft-Windows-Kernel-Network events report TCP retransmits, and with
# which fields. An ETW session on the provider (all keywords, no event-id filter) runs while
#   (a) connects to unreachable documentation addresses (192.0.2.1:9, [2001:db8::1]:9) retry
#       their SYN, and
#   (b) a few MB go to a listener on the runner's own IPv4 address while a firewall rule drops the
#       traffic for a moment mid-transfer, forcing data retransmits.
# The session is decoded with tracerpt and every event id is printed with its count and sample
# fields (events of this script's connections first). The system retransmit counters before and
# after tell "no retransmit happened" from "no event for it". Expected: 14 (IPv4) and 30 (IPv6)
# with PID, size, addresses and ports, like the classic TcpIp Retransmit event.
#
# Exploratory: it fails only when the session or the decoding can't be set up, never on what the
# events turn out to be. The result goes into the scribe-conventions skill.
#
#   etw-retransmit-check.ps1
$ErrorActionPreference = 'Stop'

function Fail([string]$Text) {
    Write-Host "::error::$Text"
    throw $Text
}

function Get-Retransmits {
    $v4 = (Get-CimInstance Win32_PerfRawData_Tcpip_TCPv4).SegmentsRetransmittedPersec
    $v6 = (Get-CimInstance Win32_PerfRawData_Tcpip_TCPv6).SegmentsRetransmittedPersec
    [pscustomobject]@{ V4 = [uint64]$v4; V6 = [uint64]$v6 }
}

$session = 'scribe-kperf-retransmit'
$dir = Join-Path $env:RUNNER_TEMP 'etw-retransmit'
New-Item -ItemType Directory -Force -Path $dir | Out-Null
$etl = Join-Path $dir 'kernel-network.etl'
$xml = Join-Path $dir 'kernel-network.xml'
$port = 47913
$ruleOut = 'scribe-kperf-retransmit-out'
$ruleIn = 'scribe-kperf-retransmit-in'

# The runner's own IPv4 address on the interface of the default route: traffic to it isn't
# 127.0.0.1, so the firewall rule below has a chance to apply.
$ifIndex = (Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Sort-Object RouteMetric | Select-Object -First 1).InterfaceIndex
$local = (Get-NetIPAddress -InterfaceIndex $ifIndex -AddressFamily IPv4 | Select-Object -First 1).IPAddress
if (-not $local) { Fail 'no IPv4 address on the default route interface' }
Write-Host "listener address: ${local}:$port"

$profiles = Get-NetFirewallProfile | Select-Object Name, Enabled
Write-Host "firewall profiles: $(($profiles | ForEach-Object { "$($_.Name)=$($_.Enabled)" }) -join ', ')"
$disabled = @($profiles | Where-Object { -not $_.Enabled } | ForEach-Object Name)

logman stop $session -ets 2>&1 | Out-Null
$before = Get-Retransmits
logman start $session -p 'Microsoft-Windows-Kernel-Network' 0xffffffffffffffff 0xff -o $etl -ets -bs 1024 -nb 16 128 | Out-Host
if ($LASTEXITCODE -ne 0) { Fail "logman could not start the session ($LASTEXITCODE)" }

$listener = $null
try {
    # (a) SYN retries to addresses that never answer.
    foreach ($target in @(@('192.0.2.1', 9), @('2001:db8::1', 9))) {
        $client = [System.Net.Sockets.TcpClient]::new([System.Net.IPAddress]::Parse($target[0]).AddressFamily)
        try {
            $done = $client.ConnectAsync($target[0], $target[1]).Wait(8000)
            Write-Host "(a) connect $($target[0]):$($target[1]): $(if ($done) { 'connected?!' } else { 'no answer after 8 s' })"
        } catch {
            Write-Host "(a) connect $($target[0]):$($target[1]): $($_.Exception.GetBaseException().Message)"
        } finally {
            $client.Dispose()
        }
    }

    # (b) Data retransmits: a listener that reads and discards, a writer, and a firewall block of
    # about 1.5 s in the middle of the transfer.
    $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Parse($local), $port)
    $listener.Start()
    $reader = Start-ThreadJob -ArgumentList $listener -ScriptBlock {
        param($listener)
        $conn = $listener.AcceptTcpClient()
        $stream = $conn.GetStream()
        $buf = New-Object byte[] 65536
        $total = 0
        while (($n = $stream.Read($buf, 0, $buf.Length)) -gt 0) { $total += $n }
        $conn.Dispose()
        $total
    }
    $writer = [System.Net.Sockets.TcpClient]::new()
    $writer.NoDelay = $true
    $writer.Connect($local, $port)
    $stream = $writer.GetStream()
    $chunk = New-Object byte[] 65536
    foreach ($i in 1..32) { $stream.Write($chunk, 0, $chunk.Length) }   # 2 MB before the block

    if ($disabled.Count -gt 0) { Set-NetFirewallProfile -Name $disabled -Enabled True }
    New-NetFirewallRule -DisplayName $ruleOut -Direction Outbound -Action Block -Protocol TCP `
        -RemoteAddress $local -RemotePort $port | Out-Null
    New-NetFirewallRule -DisplayName $ruleIn -Direction Inbound -Action Block -Protocol TCP `
        -LocalAddress $local -LocalPort $port | Out-Null
    $rest = New-Object byte[] (4MB)
    $pending = $stream.WriteAsync($rest, 0, $rest.Length)
    Start-Sleep -Milliseconds 1500
    Remove-NetFirewallRule -DisplayName $ruleOut, $ruleIn
    if ($disabled.Count -gt 0) { Set-NetFirewallProfile -Name $disabled -Enabled False }
    $written = $pending.Wait(60000)
    $writer.Client.Shutdown([System.Net.Sockets.SocketShutdown]::Send)
    $received = if (Wait-Job -Job $reader -Timeout 60) { Receive-Job -Job $reader } else { "(listener still reading after 60 s)" }
    Remove-Job -Job $reader -Force
    $writer.Dispose()
    Write-Host "(b) transfer: write finished: $written, listener received $received bytes of $(2MB + 4MB)"
} finally {
    Remove-NetFirewallRule -DisplayName $ruleOut, $ruleIn -ErrorAction SilentlyContinue
    if ($disabled.Count -gt 0) { Set-NetFirewallProfile -Name $disabled -Enabled False -ErrorAction SilentlyContinue }
    if ($listener) { $listener.Stop() }
    Start-Sleep -Seconds 1
    logman stop $session -ets | Out-Host
}
$after = Get-Retransmits
Write-Host "system retransmitted segments during the run: IPv4 +$($after.V4 - $before.V4), IPv6 +$($after.V6 - $before.V6)"

tracerpt $etl -o $xml -of XML -y | Out-Null
if ($LASTEXITCODE -ne 0 -or -not (Test-Path $xml)) { Fail "tracerpt could not decode the session ($LASTEXITCODE)" }
$doc = New-Object System.Xml.XmlDocument
$doc.Load($xml)

# Ours: to the unreachable targets, or from or to the listener port (the runner's own address is
# in every event, so it doesn't tell). tracerpt pads numbers with spaces.
$ours = @('192.0.2.1', '2001:db8::1')
$byId = @{}
foreach ($ev in $doc.DocumentElement.ChildNodes) {
    if ($ev.LocalName -ne 'Event') { continue }
    $sys = $ev.ChildNodes | Where-Object LocalName -eq 'System'
    $id = [int](($sys.ChildNodes | Where-Object LocalName -eq 'EventID').InnerText)
    $data = $ev.ChildNodes | Where-Object LocalName -eq 'EventData'
    $fields = [ordered]@{}
    if ($data) {
        foreach ($d in $data.ChildNodes) { if ($d.LocalName -eq 'Data') { $fields[$d.GetAttribute('Name')] = $d.InnerText } }
    }
    $render = $ev.ChildNodes | Where-Object LocalName -eq 'RenderingInfo'
    $task = if ($render) { (($render.ChildNodes | Where-Object LocalName -eq 'Task').InnerText) } else { '' }
    $opcode = if ($render) { (($render.ChildNodes | Where-Object LocalName -eq 'Opcode').InnerText) } else { '' }
    $mine = ($ours -contains "$($fields['daddr'])".Trim()) -or "$($fields['dport'])".Trim() -eq "$port" -or "$($fields['sport'])".Trim() -eq "$port"
    if (-not $byId.ContainsKey($id)) {
        $byId[$id] = [pscustomobject]@{ Id = $id; Count = 0; Mine = 0; Name = "$task $opcode".Trim(); Samples = [System.Collections.Generic.List[object]]::new() }
    }
    $entry = $byId[$id]
    $entry.Count++
    if ($mine) { $entry.Mine++ }
    $text = ($fields.GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)" }) -join ' '
    if ($mine -and @($entry.Samples | Where-Object Mine).Count -lt 3) {
        $entry.Samples.Add([pscustomobject]@{ Mine = $true; Text = $text })
    } elseif (-not $mine -and $entry.Samples.Count -lt 1) {
        $entry.Samples.Add([pscustomobject]@{ Mine = $false; Text = $text })
    }
}

Write-Host ''
Write-Host 'Kernel-Network events seen (id, count, of them for this script''s addresses, name):'
foreach ($entry in $byId.Values | Sort-Object Id) {
    Write-Host ("{0,4}  {1,8}  {2,6}  {3}" -f $entry.Id, $entry.Count, $entry.Mine, $entry.Name)
    foreach ($s in $entry.Samples | Sort-Object { -not $_.Mine }) {
        Write-Host "        $(if ($s.Mine) { 'ours ' } else { 'other' })  $($s.Text)"
    }
}
Write-Host ''
foreach ($id in 14, 30) {
    if ($byId.ContainsKey($id)) {
        Write-Host "event $id seen: $($byId[$id].Count) times ($($byId[$id].Mine) for this script), '$($byId[$id].Name)'"
    } else {
        Write-Host "::warning::event $id not seen"
    }
}
if (($after.V4 - $before.V4) -eq 0) {
    Write-Host '::warning::the IPv4 retransmit counter did not move: no retransmit was forced, so a missing event says nothing'
}
