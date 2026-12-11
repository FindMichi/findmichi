# Desktop clients (Windows, macOS)

Status: preview. The packages are **unsigned**; Windows SmartScreen and macOS
Gatekeeper warn about this. Always check the SHA-256 checksum first.

## Downloads and checksums

The packages are built in CI (`.github/workflows/clients.yml`) and published as
GitHub release assets on `client-v*` tags, together with `SHA256SUMS.txt`:

| File | Platform |
|---|---|
| `findmichi-windows-amd64.zip` | Windows 10/11, x64 |
| `findmichi-windows-arm64.zip` | Windows 11, ARM |
| `findmichi-macos-universal.pkg` | macOS 12+, Intel and Apple silicon |

Verify before opening:

```powershell
Get-FileHash .\findmichi-windows-amd64.zip -Algorithm SHA256   # compare with SHA256SUMS.txt
```

```sh
shasum -a 256 findmichi-macos-universal.pkg                      # compare with SHA256SUMS.txt
```

Nothing in the clients phones home: there is no telemetry, no update check and
no built-in server. The client talks only to the server you pair it with.

## Windows

The zip contains `findmichi.exe` (the service and CLI), `findmichi-tray.exe`,
`wintun.dll` (the unmodified Wintun driver DLL, see `LICENSE-wintun.txt`),
`install.ps1` and `uninstall.ps1`.

1. Unzip to a folder. If Windows marks the files as downloaded, right-click the
   zip first → Properties → **Unblock** (only after the checksum matched).
2. Create a pairing code in the panel (Native devices → New pairing code).
3. Open PowerShell **as administrator** (a UAC prompt appears) in that folder:
   ```powershell
   Set-ExecutionPolicy -Scope Process Bypass
   .\install.ps1 -Server https://vpn.example.org -Code XXXXX-XXXXX-XXXXX-XXXXX
   ```
   SmartScreen may say "Windows protected your PC": choose **More info → Run
   anyway** only if the checksum matched.
4. The tray icon (FindMichi mark; dark/light follows the Windows theme) offers
   Connect/Disconnect, Internet exit, Kill switch and the FindMichi window.

What runs where:

* `FindMichi` Windows service (LocalSystem, auto start, restarts on failure)
  owns the Wintun adapter `findmichi`, routes, DNS and firewall filters.
* The tray runs as you. It talks to the service only over the named pipe
  `\\.\pipe\findmichi` (SYSTEM and Administrators full, interactive users may
  send the fixed command set; stopping the service is not possible over the pipe).
* Configuration and device key: `%ProgramData%\FindMichi` (SYSTEM and
  Administrators only).

Kill switch: Windows Filtering Platform filters in a dynamic session owned by
the service. Everything outside the tunnel is blocked except the server
itself, loopback, DHCP and IPv6 neighbour discovery. **LAN access is blocked
while the kill switch is on** (turn the kill switch off to reach local
devices). If the service crashes the filters disappear with it; the service
manager restarts it within seconds and the filters are re-applied.

Uninstall (elevated PowerShell): `.\uninstall.ps1` (keeps the device key) or
`.\uninstall.ps1 -Purge`. Then revoke the device in the panel. Manual repair:
`findmichi.exe cleanup --all` restores routes, DNS and firewall.

## macOS

1. Open the `.pkg`. Gatekeeper says it "cannot be opened because it is from an
   unidentified developer": Control-click → **Open** → Open, or System Settings →
   Privacy & Security → **Open Anyway** (only if the checksum matched).
2. In Terminal:
   ```sh
   sudo findmichi pair https://vpn.example.org XXXXX-XXXXX-XXXXX-XXXXX
   sudo findmichi service install
   open /Applications/FindMichi.app
   ```

* The launchd daemon `com.findmichi.client` (root) owns the `utun` interface,
  routes, DNS (via `networksetup`, originals saved) and the pf anchor
  `com.apple/250.FindMichi`.
* The menu-bar app runs as you and uses `/var/run/findmichi/findmichi.sock`
  (root:admin, 0660), so only administrator accounts can control the tunnel.
  Stopping the daemon needs `sudo`.
* Configuration and device key: `/Library/Application Support/FindMichi`
  (root only).

Kill switch: pf blocks everything outside the tunnel except the server, LAN
(if allowed) and DHCP; DNS (port 53) is only allowed through the tunnel. The
pf rules **stay in place if the daemon crashes** (fail closed) until it is
restarted or `sudo findmichi cleanup --all` runs.

Uninstall: `sudo findmichi service uninstall && sudo findmichi cleanup --all`,
then remove `/usr/local/bin/findmichi`, `/Applications/FindMichi.app` and
`/Library/Application Support/FindMichi`, and revoke the device in the panel.

## The FindMichi window

"Open FindMichi" in the tray serves a small page on `127.0.0.1` on a random
port behind a random 256-bit token, opened in your browser. It shows status
and the same switches, follows the system day/night mode (with a manual
toggle) and only accepts requests carrying the token, the exact Host and a
same-origin `Origin` header.
