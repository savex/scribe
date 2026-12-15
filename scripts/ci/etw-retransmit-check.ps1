# Sensors workflow, Windows (Administrator), kperf step 3a (workfiles/kperf-spec.md section 11,
# question 5): which Microsoft-Windows-Kernel-Network events report TCP retransmits, and with
# which fields. An ETW session on the provider (all keywords, no event-id filter) runs while
#   (a) connects to unreachable documentation addresses (192.0.2.1:9, [2001:db8::1]:9) retry
#       their SYN, and
#   (b) on open connections to example.com:80 an HTTP request goes out while its packets are
#       dropped for about 3 s, forcing data retransmits: once by a firewall rule added after the
#       connection is set up, then by a /32 route to an unused next hop on the runner's subnet, then
#       by one onto the loopback interface (the routes don't depend on the firewall reauthorizing
#       open connections; Azure may forward by destination whatever the next hop).
# Traffic to the computer's own address can't be used: the firewall doesn't drop it (first run,
# Sensor tests 49639305895). The session is decoded with tracerpt and every event id is printed
# with its count and sample fields (events of this script's connections first). The system
# retransmit counters around each part tell "no retransmit happened" from "no event for it".
# Expected: 14 (IPv4) and 30 (IPv6) with PID, size, addresses and ports, like the classic TcpIp
# Retransmit event; SYN retries came as 16 in the first run.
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

function ConvertTo-UInt32([string]$Ip) {
    $b = [System.Net.IPAddress]::Parse($Ip).GetAddressBytes()
    [Array]::Reverse($b)
    [BitConverter]::ToUInt32($b, 0)
}

function ConvertFrom-UInt32([uint32]$N) {
    $b = [BitConverter]::GetBytes($N)
    [Array]::Reverse($b)
    ([System.Net.IPAddress]::new($b)).ToString()
}

# Opens a connection to the peer, starts dropping its packets with $Drop, sends an HTTP request,
# waits, stops dropping with $Undrop and reads what comes back. Prints the retransmit counter
# change for this part alone.
function Test-DataRetransmit([string]$Label, [scriptblock]$Drop, [scriptblock]$Undrop) {
    $start = Get-Retransmits
    $client = [System.Net.Sockets.TcpClient]::new([System.Net.Sockets.AddressFamily]::InterNetwork)
    $dropping = $false
    try {
        $client.Connect($peer, 80)
        $sport = ([System.Net.IPEndPoint]$client.Client.LocalEndPoint).Port
        & $Drop
        $dropping = $true
        $stream = $client.GetStream()
        $request = [Text.Encoding]::ASCII.GetBytes("GET / HTTP/1.1`r`nHost: $peerName`r`nConnection: close`r`n`r`n")
        $stream.Write($request, 0, $request.Length)
        Start-Sleep -Seconds 3
        & $Undrop
        $dropping = $false
        $stream.ReadTimeout = 15000
        $buf = New-Object byte[] 4096
        $got = 0
        try { while (($n = $stream.Read($buf, 0, $buf.Length)) -gt 0) { $got += $n } } catch { }
        $now = Get-Retransmits
        Write-Host "(b) $Label, local port ${sport}: $got bytes of response, IPv4 retransmits +$($now.V4 - $start.V4)"
    } catch {
        Write-Host "(b) ${Label}: $($_.Exception.GetBaseException().Message)"
    } finally {
        if ($dropping) { try { & $Undrop } catch { } }
        $client.Dispose()
    }
}

$session = 'scribe-kperf-retransmit'
$dir = Join-Path $env:RUNNER_TEMP 'etw-retransmit'
New-Item -ItemType Directory -Force -Path $dir | Out-Null
$etl = Join-Path $dir 'kernel-network.etl'
$xml = Join-Path $dir 'kernel-network.xml'
$ruleOut = 'scribe-kperf-retransmit-out'
$ruleIn = 'scribe-kperf-retransmit-in'

$peerName = 'example.com'
$peer = ([System.Net.Dns]::GetHostAddresses($peerName) | Where-Object AddressFamily -eq 'InterNetwork' | Select-Object -First 1).IPAddressToString
if (-not $peer) { Fail "no IPv4 address for $peerName" }

# The default route's interface, and an address on its subnet that nothing uses (the last host
# address) as a next hop that never forwards.
$route = Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Sort-Object RouteMetric | Select-Object -First 1
$ifIndex = $route.InterfaceIndex
$addr = Get-NetIPAddress -InterfaceIndex $ifIndex -AddressFamily IPv4 | Select-Object -First 1
if (-not $addr) { Fail 'no IPv4 address on the default route interface' }
$hostBits = ([uint64]1 -shl (32 - $addr.PrefixLength)) - 1
$network = [uint64](ConvertTo-UInt32 $addr.IPAddress) -band ([uint64]4294967295 - $hostBits)
$blackhole = ConvertFrom-UInt32 ([uint32]($network + $hostBits - 1))
$loopback = (Get-NetIPInterface -AddressFamily IPv4 | Where-Object InterfaceAlias -like 'Loopback*' | Select-Object -First 1).InterfaceIndex
Write-Host "peer: $peerName $peer; runner $($addr.IPAddress)/$($addr.PrefixLength), gateway $($route.NextHop), unused next hop $blackhole, loopback interface $loopback"

$profiles = Get-NetFirewallProfile | Select-Object Name, Enabled
Write-Host "firewall profiles: $(($profiles | ForEach-Object { "$($_.Name)=$($_.Enabled)" }) -join ', ')"
$disabled = @($profiles | Where-Object { -not $_.Enabled } | ForEach-Object Name)

logman stop $session -ets 2>&1 | Out-Null
$before = Get-Retransmits
logman start $session -p 'Microsoft-Windows-Kernel-Network' 0xffffffffffffffff 0xff -o $etl -ets -bs 1024 -nb 16 128 | Out-Host
if ($LASTEXITCODE -ne 0) { Fail "logman could not start the session ($LASTEXITCODE)" }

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

    # (b) Data retransmits on open connections to the peer.
    Test-DataRetransmit 'firewall rule' {
        if ($disabled.Count -gt 0) { Set-NetFirewallProfile -Name $disabled -Enabled True }
        New-NetFirewallRule -DisplayName $ruleOut -Direction Outbound -Action Block -Protocol TCP `
            -RemoteAddress $peer -RemotePort 80 | Out-Null
        New-NetFirewallRule -DisplayName $ruleIn -Direction Inbound -Action Block -Protocol TCP `
            -RemoteAddress $peer -RemotePort 80 | Out-Null
    } {
        Remove-NetFirewallRule -DisplayName $ruleOut, $ruleIn
        if ($disabled.Count -gt 0) { Set-NetFirewallProfile -Name $disabled -Enabled False }
    }
    Test-DataRetransmit 'route to an unused next hop' {
        New-NetRoute -DestinationPrefix "$peer/32" -InterfaceIndex $ifIndex -NextHop $blackhole `
            -RouteMetric 1 -PolicyStore ActiveStore | Out-Null
    } {
        Remove-NetRoute -DestinationPrefix "$peer/32" -InterfaceIndex $ifIndex -NextHop $blackhole -Confirm:$false
    }
    Test-DataRetransmit 'route onto the loopback interface' {
        New-NetRoute -DestinationPrefix "$peer/32" -InterfaceIndex $loopback -NextHop '0.0.0.0' `
            -RouteMetric 1 -PolicyStore ActiveStore | Out-Null
    } {
        Remove-NetRoute -DestinationPrefix "$peer/32" -InterfaceIndex $loopback -Confirm:$false
    }
} finally {
    Remove-NetFirewallRule -DisplayName $ruleOut, $ruleIn -ErrorAction SilentlyContinue
    if ($disabled.Count -gt 0) { Set-NetFirewallProfile -Name $disabled -Enabled False -ErrorAction SilentlyContinue }
    Remove-NetRoute -DestinationPrefix "$peer/32" -Confirm:$false -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 1
    logman stop $session -ets | Out-Host
}
$after = Get-Retransmits
Write-Host "system retransmitted segments during the run: IPv4 +$($after.V4 - $before.V4), IPv6 +$($after.V6 - $before.V6)"

tracerpt $etl -o $xml -of XML -y | Out-Null
if ($LASTEXITCODE -ne 0 -or -not (Test-Path $xml)) { Fail "tracerpt could not decode the session ($LASTEXITCODE)" }
$doc = New-Object System.Xml.XmlDocument
$doc.Load($xml)

# Ours: to the unreachable targets or the peer (the runner's own address is in every event, so it
# doesn't tell). tracerpt pads numbers with spaces.
$ours = @('192.0.2.1', '2001:db8::1', $peer)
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
    $mine = $ours -contains "$($fields['daddr'])".Trim()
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
