# SPDX-License-Identifier: Apache-2.0
# FindMichi for Windows: run in an elevated PowerShell from the unzipped folder.
#   .\install.ps1 -Server https://vpn.example.org -Code XXXXX-XXXXX-XXXXX-XXXXX
param([Parameter(Mandatory)][string]$Server, [Parameter(Mandatory)][string]$Code)
$ErrorActionPreference = 'Stop'
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw 'Run this script as administrator.'
}
$dest = Join-Path $env:ProgramFiles 'FindMichi'
New-Item -ItemType Directory -Force -Path $dest | Out-Null
Copy-Item -Force -Path (Join-Path $PSScriptRoot '*') -Destination $dest -Include 'findmichi.exe','findmichi-tray.exe','wintun.dll','LICENSE*','README*'
& (Join-Path $dest 'findmichi.exe') pair $Server $Code
if ($LASTEXITCODE -ne 0) { throw 'pairing failed' }
& (Join-Path $dest 'findmichi.exe') service install
if ($LASTEXITCODE -ne 0) { throw 'service installation failed' }
$run = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
Set-ItemProperty -Path $run -Name 'FindMichi' -Value ('"' + (Join-Path $dest 'findmichi-tray.exe') + '"')
Start-Process (Join-Path $dest 'findmichi-tray.exe')
Write-Host 'FindMichi is installed and running.'
