# SPDX-License-Identifier: Apache-2.0
# Removes the FindMichi service, tray autostart, program files and (with -Purge) the
# configuration including the device key. Run in an elevated PowerShell.
param([switch]$Purge)
$ErrorActionPreference = 'Continue'
$dest = Join-Path $env:ProgramFiles 'FindMichi'
Get-Process findmichi-tray -ErrorAction SilentlyContinue | Stop-Process -Force
& (Join-Path $dest 'findmichi.exe') service uninstall
Remove-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'FindMichi' -ErrorAction SilentlyContinue
Start-Sleep -Seconds 2
Remove-Item -Recurse -Force $dest
if ($Purge) { Remove-Item -Recurse -Force (Join-Path $env:ProgramData 'FindMichi') }
Write-Host 'FindMichi removed.'
