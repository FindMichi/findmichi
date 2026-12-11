# SPDX-License-Identifier: Apache-2.0
# Removes the FindMichi service, tray autostart, program files and (with -Purge) the
# configuration including the device key. Run in an elevated PowerShell.
param([switch]$Purge)
$ErrorActionPreference = 'Continue'
$dest = Join-Path $env:ProgramFiles 'FindMichi'
$exe = Join-Path $dest 'findmichi.exe'
if ($Purge) { & $exe teardown --purge } else { & $exe teardown }
Remove-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'FindMichi' -ErrorAction SilentlyContinue
Start-Sleep -Seconds 2
Remove-Item -Recurse -Force $dest
Write-Host 'FindMichi removed.'
