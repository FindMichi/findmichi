# SPDX-License-Identifier: Apache-2.0
# CI: silent MSI install, pair through the running service, connect, full tunnel, silent
# uninstall, then verify nothing is left behind (service, adapter, routes, filters, files).
param([Parameter(Mandatory)][string]$Msi, [Parameter(Mandatory)][string]$Server, [Parameter(Mandatory)][string]$Code)
$ErrorActionPreference = 'Stop'
$install = Join-Path $env:ProgramFiles 'FindMichi'
$exe = Join-Path $install 'findmichi.exe'
$log = Join-Path $env:RUNNER_TEMP 'msi.log'
function Fail($m) { Write-Host "FAIL $m"; if (Test-Path $log) { Get-Content $log -Tail 40 }; throw $m }
function Run($file, $argList) {
  $p = Start-Process -FilePath $file -ArgumentList $argList -Wait -PassThru -NoNewWindow
  return $p.ExitCode
}
function Wfp { netsh wfp show filters file="$env:RUNNER_TEMP\wfp.xml" | Out-Null; return (Select-String -Path "$env:RUNNER_TEMP\wfp.xml" -Pattern 'WireGuard' -AllMatches | Measure-Object).Count }
function Status { (& $exe status 2>&1 | Out-String) }

# --- install
$before = (Get-NetRoute -AddressFamily IPv4 | Measure-Object).Count
if ((Run 'msiexec.exe' @('/i', "`"$Msi`"", '/qn', '/l*v', "`"$log`"")) -ne 0) { Fail 'msiexec /i failed' }
if (-not (Test-Path $exe)) { Fail 'findmichi.exe not installed' }
foreach ($f in 'findmichi-tray.exe', 'wintun.dll', 'LICENSE-wintun.txt') { if (-not (Test-Path (Join-Path $install $f))) { Fail "$f missing" } }
if ((Get-Service FindMichi).Status -ne 'Running') { Fail 'service not running' }
if (-not (Get-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run').FindMichi) { Fail 'tray autostart missing' }
if (-not (Test-Path "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\FindMichi.lnk")) { Fail 'start menu entry missing' }
if ((Status) -notmatch 'unpaired') { Fail ("expected an unpaired service, got: " + (Status)) }
Write-Host 'PASS msi installed: files, service (waiting for pairing), autostart, start menu'

# --- pair through the service (the tray window uses the same path); the test server is plain http
$envKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\FindMichi'
Set-ItemProperty -Path $envKey -Name Environment -Type MultiString -Value @('FINDMICHI_ALLOW_HTTP=1')
Restart-Service FindMichi; Start-Sleep 3
$out = & $exe pair $Server $Code 2>&1 | Out-String
Write-Host $out
if ($out -notmatch 'service connects now') { Fail 'pairing through the service failed' }
# A new device routes everything through the server by default; the runner itself must keep
# its own connection, so turn the exit off right away and on again only for the checks below.
Start-Sleep 3
& $exe exit off | Out-Null
Start-Sleep 5
if ((Status) -notmatch 'state:\s+connected') { Fail ("not connected: " + (Status)) }
$ip = Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -like '10.88.*' }
if (-not $ip) { Fail 'tunnel address missing' }
$tif = $ip.InterfaceAlias
if (-not (Test-Connection 10.88.0.1 -Count 3 -Quiet)) { Fail 'gateway ping failed' }
if (-not (Resolve-DnsName -Name example.com -Server 10.88.0.1 -Type A -DnsOnly)) { Fail 'tunnel DNS failed' }
Write-Host "PASS paired from the service and connected (adapter $tif)"

# --- full tunnel on: stays on while uninstalling
& $exe exit on | Out-Null; Start-Sleep 3
if (-not (Get-NetRoute -InterfaceAlias $tif -DestinationPrefix 0.0.0.0/1 -ErrorAction SilentlyContinue)) { Fail 'split route missing' }
$filters = Wfp
if ($filters -lt 1) { Fail 'no firewall filters while the kill switch is on' }
Write-Host "PASS full tunnel: split route, DNS, $filters filter entries"
try { Start-Process (Join-Path $install 'findmichi-tray.exe') | Out-Null; Start-Sleep 3 } catch { Write-Host "(tray not started: $_)" }

# --- uninstall
if ((Run 'msiexec.exe' @('/x', "`"$Msi`"", '/qn', '/l*v', "`"$log`"")) -ne 0) { Fail 'msiexec /x failed' }
Start-Sleep 3
if (Get-Service FindMichi -ErrorAction SilentlyContinue) { Fail 'service still registered' }
if (Get-NetAdapter -Name $tif -ErrorAction SilentlyContinue) { Fail 'adapter left behind' }
if (Get-NetRoute -DestinationPrefix 0.0.0.0/1 -ErrorAction SilentlyContinue) { Fail 'split route left behind' }
if ((Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -like '10.88.*' })) { Fail 'tunnel address left behind' }
if ((Wfp) -ne 0) { Fail 'firewall filters left behind' }
if (Get-Process findmichi-tray -ErrorAction SilentlyContinue) { Fail 'tray still running' }
if (Test-Path $install) { Fail 'program folder left behind' }
if (Test-Path "$env:ProgramData\FindMichi") { Fail 'device key / configuration left behind' }
if ((Get-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run').FindMichi) { Fail 'autostart left behind' }
if (Test-Path "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\FindMichi.lnk") { Fail 'start menu entry left behind' }
Invoke-WebRequest -UseBasicParsing https://github.com -TimeoutSec 20 | Out-Null
Write-Host "PASS msi uninstalled cleanly (routes before: $before, after: $((Get-NetRoute -AddressFamily IPv4 | Measure-Object).Count)); network works"
